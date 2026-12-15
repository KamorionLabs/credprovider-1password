package provider

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errExpired = errors.New("auth expired")

// session is one fake 1Password session: it answers until it is expired.
type session struct {
	id      int
	expired atomic.Bool
}

func (s *session) Resolve(context.Context, string) (string, error) {
	if s.expired.Load() {
		return "", errExpired
	}
	return "value", nil
}

type fakeConnector struct {
	mu       sync.Mutex
	sessions []*session
	fail     bool
}

func (f *fakeConnector) connect(context.Context) (Resolver, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail {
		return nil, errors.New("1Password unreachable")
	}
	s := &session{id: len(f.sessions)}
	f.sessions = append(f.sessions, s)
	return s, nil
}

func (f *fakeConnector) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sessions)
}

func (f *fakeConnector) last() *session {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions[len(f.sessions)-1]
}

func isExpired(err error) bool { return errors.Is(err, errExpired) }

func newTestResolver(t *testing.T, f *fakeConnector, maxAge time.Duration) *RenewingResolver {
	t.Helper()
	r, err := NewRenewingResolver(context.Background(), f.connect, isExpired, maxAge, time.Second)
	if err != nil {
		t.Fatalf("NewRenewingResolver: %v", err)
	}
	return r
}

func TestRenewingResolverFirstSessionFailure(t *testing.T) {
	f := &fakeConnector{fail: true}
	if _, err := NewRenewingResolver(context.Background(), f.connect, isExpired, 0, time.Second); err == nil {
		t.Fatal("want an error when the first session cannot be opened")
	}
}

func TestRenewingResolverReconnectsOnExpiry(t *testing.T) {
	f := &fakeConnector{}
	r := newTestResolver(t, f, 0)
	f.last().expired.Store(true)

	v, err := r.Resolve(context.Background(), "op://v/i/f")
	if err != nil || v != "value" {
		t.Fatalf("Resolve = %q, %v; want the value from a new session", v, err)
	}
	if n := f.count(); n != 2 {
		t.Fatalf("sessions opened = %d, want 2", n)
	}
}

func TestRenewingResolverKeepsOtherErrors(t *testing.T) {
	f := &fakeConnector{}
	r := newTestResolver(t, f, 0)
	other := errors.New("no item matched the secret reference query")
	r.current = resolverFunc(func(context.Context, string) (string, error) { return "", other })

	if _, err := r.Resolve(context.Background(), "op://v/i/f"); !errors.Is(err, other) {
		t.Fatalf("Resolve error = %v, want %v", err, other)
	}
	if n := f.count(); n != 1 {
		t.Fatalf("sessions opened = %d, want 1: only an expired session is replaced", n)
	}
}

func TestRenewingResolverReconnectFailureReturnsReadError(t *testing.T) {
	f := &fakeConnector{}
	r := newTestResolver(t, f, 0)
	f.last().expired.Store(true)
	f.mu.Lock()
	f.fail = true
	f.mu.Unlock()

	if _, err := r.Resolve(context.Background(), "op://v/i/f"); !errors.Is(err, errExpired) {
		t.Fatalf("Resolve error = %v, want the read's own error", err)
	}
}

func TestRenewingResolverConcurrentExpiryEndsOnOneSession(t *testing.T) {
	f := &fakeConnector{}
	r := newTestResolver(t, f, 0)
	f.last().expired.Store(true)

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := r.Resolve(context.Background(), "op://v/i/f"); err != nil {
				t.Errorf("Resolve: %v", err)
			}
		}()
	}
	wg.Wait()
	cur, gen, _ := r.session()
	if gen != 2 {
		t.Fatalf("generation = %d, want 2: one new session kept", gen)
	}
	if cur.(*session).expired.Load() {
		t.Fatal("current session is the expired one")
	}
}

func TestRenewingResolverRenewsOldSessionInBackground(t *testing.T) {
	f := &fakeConnector{}
	r := newTestResolver(t, f, 30*time.Minute)
	now := time.Now()
	r.mu.Lock()
	r.now = func() time.Time { return now }
	r.connected = now.Add(-31 * time.Minute)
	r.attempted = now.Add(-31 * time.Minute)
	r.mu.Unlock()

	if _, err := r.Resolve(context.Background(), "op://v/i/f"); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for f.count() < 2 {
		if time.Now().After(deadline) {
			t.Fatal("old session was not renewed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestRenewingResolverSpacesFailedRenewals(t *testing.T) {
	f := &fakeConnector{}
	r := newTestResolver(t, f, 30*time.Minute)
	now := time.Now()
	r.mu.Lock()
	r.now = func() time.Time { return now }
	r.connected = now.Add(-31 * time.Minute)
	r.attempted = now.Add(-10 * time.Second) // a renewal just failed
	r.mu.Unlock()

	if _, _, old := r.session(); old {
		t.Fatal("a renewal was started less than retryAfter after a failed one")
	}
}

type resolverFunc func(context.Context, string) (string, error)

func (f resolverFunc) Resolve(ctx context.Context, ref string) (string, error) { return f(ctx, ref) }
