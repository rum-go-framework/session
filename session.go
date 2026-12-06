// Package session provides a secure-default preset for
// github.com/alexedwards/scs, plus the glue that makes a session an
// authn.Authenticator.
//
// It is deliberately thin: NewSessionManager returns the real
// *scs.SessionManager so callers keep the full scs API. Pick your own scs.Store
// (redis, postgres, ...).
package session

import (
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2"
)

// Option mutates a *scs.SessionManager. It exposes the upstream type so callers
// can tweak anything scs supports without a bespoke API.
type Option func(*scs.SessionManager)

// WithLifetime sets the absolute session lifetime.
func WithLifetime(d time.Duration) Option {
	return func(sm *scs.SessionManager) { sm.Lifetime = d }
}

// WithIdleTimeout expires a session that has seen no request for d.
func WithIdleTimeout(d time.Duration) Option {
	return func(sm *scs.SessionManager) { sm.IdleTimeout = d }
}

// NewSessionManager returns an *scs.SessionManager backed by store, with secure
// cookie defaults applied. The store is mandatory (scs.New would silently fall
// back to an in-memory store, which is wrong for production and multi-instance
// deploys), so a nil store panics: it is a programmer error. Session tokens are
// stored hashed (HashTokenInStore).
func NewSessionManager(store scs.Store, opts ...Option) *scs.SessionManager {
	if store == nil {
		panic("session: NewSessionManager requires a non-nil store")
	}
	sm := scs.New()
	sm.Store = store

	// A leaked or read-only store dump must not yield replayable cookies.
	sm.HashTokenInStore = true

	sm.Cookie.HttpOnly = true
	sm.Cookie.Secure = true
	sm.Cookie.SameSite = http.SameSiteLaxMode

	for _, opt := range opts {
		opt(sm)
	}
	return sm
}
