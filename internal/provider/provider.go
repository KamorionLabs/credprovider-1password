package provider

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"go.ate.dev/substrate/api/credprovider/v1"
	"golang.org/x/sync/singleflight"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Resolver reads one secret from 1Password by its op:// reference.
type Resolver interface {
	Resolve(ctx context.Context, reference string) (string, error)
}

// Server implements credprovider.CredentialProviderServer.
type Server struct {
	credprovider.UnimplementedCredentialProviderServer

	resolver     Resolver
	authz        *VaultAuthorizer
	fetchTimeout time.Duration
	cacheTTL     time.Duration

	mu     sync.Mutex
	cache  map[string]cached
	flight singleflight.Group
	now    func() time.Time
}

type cached struct {
	value   []byte
	expires time.Time
}

// NewServer returns a provider resolving through r, authorizing with authz.
// A cacheTTL of 0 disables the cache.
func NewServer(r Resolver, authz *VaultAuthorizer, fetchTimeout, cacheTTL time.Duration) *Server {
	return &Server{
		resolver:     r,
		authz:        authz,
		fetchTimeout: fetchTimeout,
		cacheTTL:     cacheTTL,
		cache:        make(map[string]cached),
		now:          time.Now,
	}
}

// FetchSecret resolves req's URI for the actor named in req. The egress
// gateway answers NotFound and PermissionDenied with a 403, Unavailable and
// DeadlineExceeded with a retryable 503.
func (s *Server) FetchSecret(ctx context.Context, req *credprovider.FetchSecretRequest) (*credprovider.FetchSecretResponse, error) {
	ref, err := ParseURI(req.GetUri())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	actor := req.GetActorSpiffeId()
	atespace, err := actorAtespace(actor)
	if err != nil {
		slog.WarnContext(ctx, "denied: unusable actor identity", slog.Any("err", err))
		return nil, status.Errorf(codes.PermissionDenied, "actor identity is required: %v", err)
	}
	if !s.authz.Allowed(atespace, ref.Vault) {
		slog.WarnContext(ctx, "denied: vault not allowed for atespace",
			slog.String("actor", actor), slog.String("atespace", atespace), slog.String("vault", ref.Vault))
		return nil, status.Errorf(codes.PermissionDenied, "atespace %q may not resolve secrets from vault %q", atespace, ref.Vault)
	}
	value, hit, err := s.value(ctx, ref)
	if err != nil {
		slog.WarnContext(ctx, "resolution failed", slog.String("actor", actor), slog.String("vault", ref.Vault),
			slog.String("item", ref.Item), slog.String("field", ref.Field), slog.String("code", status.Code(err).String()))
		return nil, err
	}
	// Never the value.
	slog.InfoContext(ctx, "resolved", slog.String("actor", actor), slog.String("vault", ref.Vault),
		slog.String("item", ref.Item), slog.String("field", ref.Field), slog.Bool("cached", hit))
	return &credprovider.FetchSecretResponse{OpaqueBytes: value}, nil
}

func (s *Server) value(ctx context.Context, ref SecretRef) ([]byte, bool, error) {
	key := ref.OpReference()
	if v, ok := s.cached(key); ok {
		return v, true, nil
	}
	ch := s.flight.DoChan(key, func() (any, error) {
		if v, ok := s.cached(key); ok {
			return v, nil
		}
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.fetchTimeout)
		defer cancel()
		v, err := s.resolver.Resolve(rctx, key)
		if err != nil {
			// The SDK's message names references, never values. It stays in
			// this log; the gateway gets only the code.
			slog.WarnContext(ctx, "1Password read failed", slog.String("reference", key), slog.String("err", err.Error()))
			return nil, resolveError(rctx, err)
		}
		if v == "" {
			return nil, status.Errorf(codes.NotFound, "field %s of item %s is empty", ref.Field, ref.Item)
		}
		b := []byte(v)
		if s.cacheTTL > 0 {
			s.mu.Lock()
			s.cache[key] = cached{value: b, expires: s.now().Add(s.cacheTTL)}
			s.mu.Unlock()
		}
		return b, nil
	})
	select {
	case <-ctx.Done():
		return nil, false, status.FromContextError(ctx.Err()).Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, false, res.Err
		}
		return res.Val.([]byte), false, nil
	}
}

func (s *Server) cached(key string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cache[key]
	if !ok {
		return nil, false
	}
	if !s.now().Before(c.expires) {
		delete(s.cache, key)
		return nil, false
	}
	return c.value, true
}

// resolveError maps a 1Password error to a gRPC code. The SDK has no typed
// errors. Observed with onepassword-sdk-go v0.5.0, all for a reference that a
// retry cannot fix:
//
//	no vault matched the secret reference query   (also for an unknown item ID)
//	no item matched the secret reference query
//	the specified field cannot be found within the item
//
// Anything else is treated as transient.
func resolveError(ctx context.Context, err error) error {
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "1Password did not answer in time")
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "no vault matched"), strings.Contains(msg, "no item matched"),
		strings.Contains(msg, "cannot be found"), strings.Contains(msg, "not found"):
		return status.Error(codes.NotFound, "secret not found in 1Password")
	case strings.Contains(msg, "forbidden"), strings.Contains(msg, "permission"), strings.Contains(msg, "unauthorized"):
		return status.Error(codes.PermissionDenied, "1Password refused the read")
	default:
		// The SDK's message is not returned to the gateway: it may name items.
		return status.Error(codes.Unavailable, "1Password is unavailable")
	}
}
