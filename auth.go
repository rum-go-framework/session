package session

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/alexedwards/scs/v2"
	"github.com/rum-go-framework/authn"
	"github.com/rum-go-framework/password"
)

// Method is the authn.Subject.Method set by the authenticator.
const Method = "session"

const subjectKey = "authn.subject_id"

var (
	// ErrUserNotFound is returned by a CredentialStore for an unknown login.
	ErrUserNotFound = errors.New("session: user not found")
	// ErrInvalidCredentials covers both an unknown login and a wrong password, so
	// callers cannot tell which one happened.
	ErrInvalidCredentials = errors.New("session: invalid credentials")
)

// CredentialStore looks up a user by login name.
type CredentialStore interface {
	// FindByLogin returns the user's ID and password hash in PHC format. An
	// unknown login must be reported as ErrUserNotFound (wrapping is fine).
	FindByLogin(ctx context.Context, login string) (id, phcHash string, err error)
}

// NewAuthenticator returns an authn.Authenticator that reads the user ID stored
// by Login. It yields a zero Subject when the session has none. The scs
// LoadAndSave middleware must run upstream, or scs panics.
func NewAuthenticator(sm *scs.SessionManager) authn.Authenticator {
	return authn.AuthenticatorFunc(func(r *http.Request) (authn.Subject, error) {
		id := sm.GetString(r.Context(), subjectKey)
		if id == "" {
			return authn.Subject{}, nil
		}
		return authn.Subject{Method: Method, ID: id}, nil
	})
}

// Login binds the session to id. The token is renewed first so that a session
// ID planted before authentication (session fixation) is useless afterwards.
// An empty id is rejected: NewAuthenticator treats it as "not logged in".
func Login(ctx context.Context, sm *scs.SessionManager, id string) error {
	if id == "" {
		return errors.New("session: login requires a non-empty user id")
	}
	if err := sm.RenewToken(ctx); err != nil {
		return fmt.Errorf("session: renew token: %w", err)
	}
	sm.Put(ctx, subjectKey, id)
	return nil
}

// Logout destroys the session.
func Logout(ctx context.Context, sm *scs.SessionManager) error {
	if err := sm.Destroy(ctx); err != nil {
		return fmt.Errorf("session: destroy: %w", err)
	}
	return nil
}

// dummyHash is verified against when the login is unknown, so that response
// time does not reveal which accounts exist. Generated lazily because hashing
// is deliberately slow.
var dummyHash = sync.OnceValues(func() (string, error) {
	return password.Hash("rum-session-dummy-password")
})

// CheckCredentials verifies login and pw against store and returns the user ID.
// Unknown login and wrong password both yield ErrInvalidCredentials, after the
// same amount of hashing work. Store failures are returned wrapped.
func CheckCredentials(ctx context.Context, store CredentialStore, login, pw string) (id string, err error) {
	id, hash, err := store.FindByLogin(ctx, login)
	switch {
	case errors.Is(err, ErrUserNotFound):
		dummy, err := dummyHash()
		if err != nil {
			return "", fmt.Errorf("session: dummy hash: %w", err)
		}
		_, _ = password.Verify(dummy, pw)
		return "", ErrInvalidCredentials
	case err != nil:
		return "", fmt.Errorf("session: find user: %w", err)
	}

	ok, err := password.Verify(hash, pw)
	if err != nil {
		return "", fmt.Errorf("session: verify password: %w", err)
	}
	if !ok {
		return "", ErrInvalidCredentials
	}
	return id, nil
}
