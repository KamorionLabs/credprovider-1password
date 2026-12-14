package provider

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.ate.dev/substrate/api/credprovider/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	vaultA = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	vaultB = "bbbbbbbbbbbbbbbbbbbbbbbbbb"
	itemX  = "xxxxxxxxxxxxxxxxxxxxxxxxxx"
	actor  = "spiffe://substrate-actor.local/actor/team-a/bot"
)

func uri(vault string) string {
	return "ate-secret://" + ProviderName + "/vaults/" + vault + "/items/" + itemX + "/fields/credential"
}

type fakeResolver struct {
	calls atomic.Int32
	value string
	err   error
}

func (f *fakeResolver) Resolve(_ context.Context, ref string) (string, error) {
	f.calls.Add(1)
	if ref != "op://"+vaultA+"/"+itemX+"/credential" {
		return "", errors.New("error resolving secret reference: no item matched the secret reference query")
	}
	return f.value, f.err
}

func newTestServer(t *testing.T, r Resolver, ttl time.Duration) *Server {
	t.Helper()
	authz, err := newVaultAuthorizer(vaultPolicyFile{Policies: []atespaceVaultPolicy{{Atespace: "team-a", AllowedVaults: []string{vaultA}}}})
	if err != nil {
		t.Fatal(err)
	}
	return NewServer(r, authz, time.Second, ttl)
}

func TestFetchSecret(t *testing.T) {
	r := &fakeResolver{value: "s3cret"}
	s := newTestServer(t, r, time.Minute)
	for range 3 {
		resp, err := s.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{Uri: uri(vaultA), ActorSpiffeId: actor})
		if err != nil {
			t.Fatal(err)
		}
		if string(resp.GetOpaqueBytes()) != "s3cret" {
			t.Fatalf("got %q", resp.GetOpaqueBytes())
		}
	}
	if n := r.calls.Load(); n != 1 {
		t.Fatalf("1Password read %d times, want 1 (cache)", n)
	}
}

func TestCacheExpires(t *testing.T) {
	r := &fakeResolver{value: "v"}
	s := newTestServer(t, r, time.Minute)
	now := time.Now()
	s.now = func() time.Time { return now }
	req := &credprovider.FetchSecretRequest{Uri: uri(vaultA), ActorSpiffeId: actor}
	_, _ = s.FetchSecret(context.Background(), req)
	now = now.Add(2 * time.Minute)
	_, _ = s.FetchSecret(context.Background(), req)
	if n := r.calls.Load(); n != 2 {
		t.Fatalf("1Password read %d times, want 2", n)
	}
}

func TestFetchSecretErrors(t *testing.T) {
	tests := []struct {
		name  string
		uri   string
		actor string
		r     *fakeResolver
		want  codes.Code
	}{
		{"vault of another atespace", uri(vaultB), actor, &fakeResolver{value: "v"}, codes.PermissionDenied},
		{"unknown atespace", uri(vaultA), "spiffe://substrate-actor.local/actor/team-b/bot", &fakeResolver{value: "v"}, codes.PermissionDenied},
		{"no actor", uri(vaultA), "", &fakeResolver{value: "v"}, codes.PermissionDenied},
		{"wrong trust domain", uri(vaultA), "spiffe://cluster.local/actor/team-a/bot", &fakeResolver{value: "v"}, codes.PermissionDenied},
		{"title instead of ID", "ate-secret://" + ProviderName + "/vaults/Agent/items/" + itemX + "/fields/credential", actor, &fakeResolver{}, codes.InvalidArgument},
		{"other provider", "ate-secret://secretmanager.googleapis.com/vaults/" + vaultA + "/items/" + itemX + "/fields/credential", actor, &fakeResolver{}, codes.InvalidArgument},
		{"query", uri(vaultA) + "?x=1", actor, &fakeResolver{}, codes.InvalidArgument},
		{"empty field", uri(vaultA), actor, &fakeResolver{value: ""}, codes.NotFound},
		{"missing item", uri(vaultA), actor, &fakeResolver{err: errors.New("error resolving secret reference: no vault matched the secret reference query")}, codes.NotFound},
		{"missing field", uri(vaultA), actor, &fakeResolver{err: errors.New("error resolving secret reference: the specified field cannot be found within the item")}, codes.NotFound},
		{"1Password down", uri(vaultA), actor, &fakeResolver{err: errors.New("connection reset")}, codes.Unavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t, tt.r, 0)
			_, err := s.FetchSecret(context.Background(), &credprovider.FetchSecretRequest{Uri: tt.uri, ActorSpiffeId: tt.actor})
			if got := status.Code(err); got != tt.want {
				t.Fatalf("code %v, want %v (%v)", got, tt.want, err)
			}
		})
	}
}

func TestVaultPolicyRejectsNames(t *testing.T) {
	_, err := newVaultAuthorizer(vaultPolicyFile{Policies: []atespaceVaultPolicy{{Atespace: "team-a", AllowedVaults: []string{"Agent"}}}})
	if err == nil {
		t.Fatal("vault name accepted, want an ID")
	}
}
