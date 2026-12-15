package provider

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Connect opens a new 1Password session and returns its resolver.
type Connect func(ctx context.Context) (Resolver, error)

// RenewingResolver keeps a 1Password session usable for the life of the
// process. A service account session of the 1Password SDK (v0.5.0) expires
// after a while and the SDK does not reconnect it: every later read fails.
// So the session is replaced when it reaches maxAge, and at once when a read
// fails with an error expired says is an expired session, which is then
// retried once on the new session.
type RenewingResolver struct {
	connect        Connect
	expired        func(error) bool
	maxAge         time.Duration
	connectTimeout time.Duration
	now            func() time.Time

	mu        sync.Mutex
	current   Resolver
	gen       uint64    // bumped on every new session
	connected time.Time // when current was opened
	attempted time.Time // last renewal attempt, failed ones included
	renewing  bool
}

// retryAfter spaces the background renewals while 1Password refuses them.
const retryAfter = time.Minute

// NewRenewingResolver opens the first session; it fails if that does.
func NewRenewingResolver(ctx context.Context, connect Connect, expired func(error) bool, maxAge, connectTimeout time.Duration) (*RenewingResolver, error) {
	r := &RenewingResolver{connect: connect, expired: expired, maxAge: maxAge, connectTimeout: connectTimeout, now: time.Now}
	if err := r.renew(ctx); err != nil {
		return nil, err
	}
	return r, nil
}

// Resolve reads one secret, renewing the session as described on the type.
func (r *RenewingResolver) Resolve(ctx context.Context, reference string) (string, error) {
	cur, gen, old := r.session()
	if old {
		// In the background: a read never waits for a renewal it did not need.
		go func() {
			if err := r.renew(context.Background()); err != nil {
				slog.Warn("1Password session renewal failed, keeping the current one", slog.Any("err", err))
			}
		}()
	}
	v, err := cur.Resolve(ctx, reference)
	if err == nil || !r.expired(err) {
		return v, err
	}
	slog.Info("1Password session expired, reconnecting")
	if rerr := r.renewFrom(ctx, gen); rerr != nil {
		slog.Warn("1Password reconnection failed", slog.Any("err", rerr))
		return "", err
	}
	cur, _, _ = r.session()
	return cur.Resolve(ctx, reference)
}

// session returns the current resolver, its generation, and whether the
// caller should start a renewal: it is past maxAge, no renewal is running and
// the last attempt is not too recent.
func (r *RenewingResolver) session() (Resolver, uint64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	old := r.maxAge > 0 && !r.renewing && now.Sub(r.connected) >= r.maxAge && now.Sub(r.attempted) >= retryAfter
	if old {
		r.renewing = true
	}
	return r.current, r.gen, old
}

func (r *RenewingResolver) renew(ctx context.Context) error {
	r.mu.Lock()
	gen := r.gen
	r.mu.Unlock()
	return r.renewFrom(ctx, gen)
}

// renewFrom opens a new session unless one newer than generation gen exists
// already, so that reads which all saw the same session expire end up on one
// new session. The connection itself is made outside the lock.
func (r *RenewingResolver) renewFrom(ctx context.Context, gen uint64) error {
	r.mu.Lock()
	if r.gen != gen {
		r.mu.Unlock()
		return nil
	}
	r.mu.Unlock()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.connectTimeout)
	defer cancel()
	next, err := r.connect(cctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.renewing = false
	r.attempted = r.now()
	if err != nil {
		return err
	}
	if r.gen != gen {
		return nil // another renewal won meanwhile
	}
	r.current, r.connected = next, r.now()
	r.gen++
	slog.Info("1Password session opened")
	return nil
}
