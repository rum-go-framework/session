package session

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/rum-go-framework/authn"
	"github.com/rum-go-framework/password"
)

// newApp mounts LoadAndSave around handlers that exercise the package. Requests
// are replayed with explicit cookies because the manager marks them Secure.
func newApp(t *testing.T) (http.Handler, *scs.SessionManager) {
	t.Helper()
	sm := NewSessionManager(memstore.New())
	auth := NewAuthenticator(sm)

	mux := http.NewServeMux()
	mux.HandleFunc("/touch", func(w http.ResponseWriter, r *http.Request) {
		sm.Put(r.Context(), "visited", true)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if err := Login(r.Context(), sm, "u1"); err != nil {
			http.Error(w, err.Error(), 500)
		}
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		if err := Logout(r.Context(), sm); err != nil {
			http.Error(w, err.Error(), 500)
		}
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		s, err := auth.Authenticate(r)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Write([]byte(s.Method + ":" + s.ID))
	})
	return sm.LoadAndSave(mux), sm
}

func do(h http.Handler, path string, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	if c != nil {
		r.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func sessionCookie(t *testing.T, rec *httptest.ResponseRecorder, sm *scs.SessionManager) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == sm.Cookie.Name {
			return c
		}
	}
	t.Fatal("response did not set a session cookie")
	return nil
}

func TestLoginRenewsTokenAndAuthenticates(t *testing.T) {
	h, sm := newApp(t)

	anon := sessionCookie(t, do(h, "/touch", nil), sm)
	if got := do(h, "/whoami", anon).Body.String(); got != ":" {
		t.Fatalf("anonymous session authenticated as %q", got)
	}

	loggedIn := sessionCookie(t, do(h, "/login", anon), sm)
	if loggedIn.Value == anon.Value {
		t.Fatal("login did not renew the session token (session fixation)")
	}
	if got := do(h, "/whoami", loggedIn).Body.String(); got != "session:u1" {
		t.Errorf("whoami after login = %q, want session:u1", got)
	}
	if got := do(h, "/whoami", anon).Body.String(); got != ":" {
		t.Errorf("pre-login token still valid after login: %q", got)
	}
}

func TestLoginWithoutPriorSession(t *testing.T) {
	h, sm := newApp(t)

	c := sessionCookie(t, do(h, "/login", nil), sm)

	if got := do(h, "/whoami", c).Body.String(); got != "session:u1" {
		t.Errorf("whoami = %q, want session:u1", got)
	}
}

func TestLoginRejectsEmptyID(t *testing.T) {
	sm := NewSessionManager(memstore.New())
	ctx, err := sm.Load(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := Login(ctx, sm, ""); err == nil {
		t.Error("Login accepted an empty user id")
	}
	if got := sm.GetString(ctx, subjectKey); got != "" {
		t.Errorf("empty id was stored: %q", got)
	}
}

func TestAuthenticatorWithoutCookie(t *testing.T) {
	h, _ := newApp(t)

	if got := do(h, "/whoami", nil).Body.String(); got != ":" {
		t.Errorf("whoami = %q, want zero subject", got)
	}
}

func TestAuthenticatorSatisfiesAuthn(t *testing.T) {
	var _ authn.Authenticator = NewAuthenticator(NewSessionManager(memstore.New()))
}

func TestLogoutClearsSession(t *testing.T) {
	h, sm := newApp(t)
	c := sessionCookie(t, do(h, "/login", nil), sm)

	rec := do(h, "/logout", c)

	if cleared := sessionCookie(t, rec, sm); cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Errorf("logout cookie = %+v, want expired and empty", cleared)
	}
	if got := do(h, "/whoami", c).Body.String(); got != ":" {
		t.Errorf("old token still authenticates after logout: %q", got)
	}
}

type fakeCreds struct {
	id, hash string
	err      error
}

func (f fakeCreds) FindByLogin(context.Context, string) (string, string, error) {
	return f.id, f.hash, f.err
}

func TestCheckCredentials(t *testing.T) {
	hash, err := password.HashWithParams(password.Params{Memory: 8, Iterations: 1, Parallelism: 1, SaltLength: 16, KeyLength: 32}, "right")
	if err != nil {
		t.Fatal(err)
	}
	storeErr := errors.New("db down")

	tests := []struct {
		name    string
		store   fakeCreds
		pw      string
		wantID  string
		wantErr error
	}{
		{"ok", fakeCreds{id: "u1", hash: hash}, "right", "u1", nil},
		{"wrong password", fakeCreds{id: "u1", hash: hash}, "wrong", "", ErrInvalidCredentials},
		{"unknown user", fakeCreds{err: ErrUserNotFound}, "right", "", ErrInvalidCredentials},
		{"unknown user wrapped", fakeCreds{err: errors.Join(errors.New("sql: no rows"), ErrUserNotFound)}, "right", "", ErrInvalidCredentials},
		{"store error", fakeCreds{err: storeErr}, "right", "", storeErr},
		{"corrupt stored hash", fakeCreds{id: "u1", hash: "garbage"}, "right", "", password.ErrInvalidHash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, err := CheckCredentials(context.Background(), tt.store, "alice", tt.pw)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if id != tt.wantID {
				t.Errorf("id = %q, want %q", id, tt.wantID)
			}
		})
	}
}

func TestCheckCredentialsHidesStoreErrorBehindInvalidCredentials(t *testing.T) {
	_, err := CheckCredentials(context.Background(), fakeCreds{err: ErrUserNotFound}, "ghost", "x")

	if errors.Is(err, ErrUserNotFound) {
		t.Error("ErrUserNotFound leaked to the caller; it would reveal account existence")
	}
}
