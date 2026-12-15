// Command op-credential-provider serves substrate's CredentialProvider API
// for secrets kept in 1Password.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/1password/onepassword-sdk-go"
	"go.ate.dev/substrate/api/credprovider/v1"
	"google.golang.org/grpc"

	"github.com/KamorionLabs/credprovider-1password/internal/mtls"
	"github.com/KamorionLabs/credprovider-1password/internal/provider"
)

var (
	listenAddr       = flag.String("listen-address", ":50051", "gRPC listen address")
	healthAddr       = flag.String("health-address", ":9090", "HTTP listen address for /healthz and /readyz")
	serverBundle     = flag.String("server-cred-bundle", "", "credential bundle (PKCS#8 key and certificate chain) presented for serving TLS (required)")
	clientCAFile     = flag.String("client-ca-file", "", "trust bundle the caller's client certificate must chain to (required)")
	injectorIdentity = flag.String("injector-identity", "", "SPIFFE ID the caller's client certificate must carry: substrate's egress gateway (required)")
	vaultPolicyFile  = flag.String("vault-policy-file", "", "path to the atespace -> vaults authorization YAML (required)")
	logLevel         = flag.String("log-level", "info", "one of debug, info, warn, error")
	drainGrace       = flag.Duration("drain-grace", 5*time.Second, "how long to wait for in-flight RPCs on shutdown")
	fetchTimeout     = flag.Duration("fetch-timeout", 3*time.Second, "how long one 1Password read may take; keep it under the egress gateway's ext_proc message timeout")
	secretCacheTTL   = flag.Duration("secret-cache-ttl", 5*time.Minute, "how long a resolved secret is reused; bounds how long a rotated secret keeps its old value, and the 1Password request rate; 0 disables the cache")
	sessionMaxAge    = flag.Duration("session-max-age", 30*time.Minute, "age at which the 1Password session is replaced, in the background; the SDK does not renew an expired service account session itself; 0 renews only on expiry")
	connectTimeout   = flag.Duration("connect-timeout", 30*time.Second, "how long opening a 1Password session may take")
)

// tokenEnv holds the 1Password service account token.
const tokenEnv = "OP_SERVICE_ACCOUNT_TOKEN"

func main() {
	flag.Parse()
	var level slog.Level
	if err := level.UnmarshalText([]byte(*logLevel)); err != nil {
		fmt.Fprintf(os.Stderr, "invalid --log-level %q: %v\n", *logLevel, err)
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	slog.Info("starting op-credential-provider", slog.String("version", buildVersion()))
	if err := run(context.Background()); err != nil {
		slog.Error("op-credential-provider exited with error", slog.Any("err", err))
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	switch {
	case *serverBundle == "":
		return errors.New("--server-cred-bundle is required")
	case *clientCAFile == "":
		return errors.New("--client-ca-file is required")
	case *injectorIdentity == "":
		return errors.New("--injector-identity is required")
	case *vaultPolicyFile == "":
		return errors.New("--vault-policy-file is required")
	case *fetchTimeout <= 0:
		return fmt.Errorf("--fetch-timeout must be positive, got %v", *fetchTimeout)
	case *secretCacheTTL < 0:
		return fmt.Errorf("--secret-cache-ttl must not be negative, got %v", *secretCacheTTL)
	case *sessionMaxAge < 0:
		return fmt.Errorf("--session-max-age must not be negative, got %v", *sessionMaxAge)
	case *connectTimeout <= 0:
		return fmt.Errorf("--connect-timeout must be positive, got %v", *connectTimeout)
	}
	token := os.Getenv(tokenEnv)
	if token == "" {
		return fmt.Errorf("%s is required", tokenEnv)
	}
	// Kept in memory to open new sessions (the SDK keeps it too), but out of
	// the environment of anything this process might start.
	_ = os.Unsetenv(tokenEnv)

	authz, err := provider.LoadVaultAuthorizer(*vaultPolicyFile)
	if err != nil {
		return fmt.Errorf("vault policy: %w", err)
	}
	creds, err := mtls.ServerCredentials(mtls.Config{
		ServerBundle:   *serverBundle,
		ClientCAFile:   *clientCAFile,
		CallerIdentity: *injectorIdentity,
	})
	if err != nil {
		return fmt.Errorf("server credentials: %w", err)
	}
	slog.Info("admitting callers", slog.String("required_san", *injectorIdentity))

	connect := func(ctx context.Context) (provider.Resolver, error) {
		client, err := onepassword.NewClient(ctx,
			onepassword.WithServiceAccountToken(token),
			onepassword.WithIntegrationInfo("credprovider-1password", buildVersion()),
		)
		if err != nil {
			return nil, err
		}
		return client.Secrets(), nil
	}
	sessionExpired := func(err error) bool {
		var e *onepassword.AuthExpiredError
		return errors.As(err, &e)
	}
	resolver, err := provider.NewRenewingResolver(ctx, connect, sessionExpired, *sessionMaxAge, *connectTimeout)
	if err != nil {
		return fmt.Errorf("1Password client: %w", err)
	}

	srv := grpc.NewServer(grpc.Creds(creds))
	credprovider.RegisterCredentialProviderServer(srv,
		provider.NewServer(resolver, authz, *fetchTimeout, *secretCacheTTL))

	grpcLis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *listenAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *listenAddr, err)
	}
	healthLis, err := (&net.ListenConfig{}).Listen(ctx, "tcp", *healthAddr)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", *healthAddr, err)
	}
	var ready atomic.Bool
	healthSrv := &http.Server{Handler: healthHandler(&ready), ReadHeaderTimeout: 10 * time.Second}
	healthDone := make(chan error, 1)
	go func() { healthDone <- healthSrv.Serve(healthLis) }()

	shutdownCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	shutdownErr := make(chan error, 1)
	go func() {
		var err error
		select {
		case <-shutdownCtx.Done():
			slog.Info("shutting down")
		case err = <-healthDone:
			err = fmt.Errorf("health server: %w", err)
		}
		ready.Store(false)
		gracefulStop(srv, *drainGrace)
		_ = healthSrv.Close()
		shutdownErr <- err
	}()

	ready.Store(true)
	slog.Info("listening", slog.String("address", grpcLis.Addr().String()), slog.String("health_address", healthLis.Addr().String()))
	if err := srv.Serve(grpcLis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		return fmt.Errorf("serving: %w", err)
	}
	return <-shutdownErr
}

func healthHandler(ready *atomic.Bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	return mux
}

func gracefulStop(srv *grpc.Server, grace time.Duration) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(grace):
		slog.Warn("graceful shutdown timed out; forcing stop", slog.Duration("grace", grace))
		srv.Stop()
	}
}

func buildVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "devel"
}
