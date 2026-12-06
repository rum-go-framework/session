package session

import (
	"net/http"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
)

func TestNewSessionManagerUsesProvidedStore(t *testing.T) {
	store := memstore.New()

	sm := NewSessionManager(store)

	if sm.Store != scs.Store(store) {
		t.Fatalf("expected provided store to be wired, got %#v", sm.Store)
	}
}

func TestNewSessionManagerPanicsOnNilStore(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected panic for nil store")
		}
	}()
	NewSessionManager(nil)
}

func TestNewSessionManagerAppliesSecureCookieDefaults(t *testing.T) {
	sm := NewSessionManager(memstore.New())

	if !sm.Cookie.HttpOnly {
		t.Error("expected Cookie.HttpOnly to be true")
	}
	if !sm.Cookie.Secure {
		t.Error("expected Cookie.Secure to be true")
	}
	if sm.Cookie.SameSite != http.SameSiteLaxMode {
		t.Errorf("expected SameSite Lax, got %v", sm.Cookie.SameSite)
	}
	if !sm.HashTokenInStore {
		t.Error("expected HashTokenInStore to be true")
	}
}

func TestNewSessionManagerOptions(t *testing.T) {
	sm := NewSessionManager(memstore.New(), WithLifetime(2*time.Hour), WithIdleTimeout(15*time.Minute))

	if sm.Lifetime != 2*time.Hour {
		t.Errorf("Lifetime = %v, want 2h", sm.Lifetime)
	}
	if sm.IdleTimeout != 15*time.Minute {
		t.Errorf("IdleTimeout = %v, want 15m", sm.IdleTimeout)
	}
}
