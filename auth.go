package session

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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

const (
	subjectKey     = "authn.subject_id"
	fingerprintKey = "session.password_fingerprint"
)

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

// Identity is who CheckCredentials verified, and which version of their
// password it verified against.
type Identity struct {
	ID string
	// Fingerprint identifies the exact password hash that was verified; see
	// PasswordFingerprint.
	Fingerprint string
}

// PasswordFingerprint returns a stable, non-secret stand-in for a password
// hash in PHC format: it changes whenever the hash does, so it tells "the
// password this was made for" from "the password now". It is a domain-separated
// SHA-256 and never contains the hash itself, which has no business sitting in
// a session or link store. Plain SHA-256 is enough: a PHC string carries a
// random salt and a 256-bit key, so there is nothing to guess.
func PasswordFingerprint(phcHash string) string {
	sum := sha256.Sum256([]byte("rum-go-framework/session password v1\x00" + phcHash))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Login binds the session to who. The token is renewed first so that a session
// ID planted before authentication (session fixation) is useless afterwards.
// An empty ID or fingerprint is rejected: NewAuthenticator treats an empty ID
// as "not logged in", and a session without fingerprint can never pass
// MatchesPassword.
func Login(ctx context.Context, sm *scs.SessionManager, who Identity) error {
	if who.ID == "" || who.Fingerprint == "" {
		return errors.New("session: login requires a non-empty user id and fingerprint")
	}
	if err := sm.RenewToken(ctx); err != nil {
		return fmt.Errorf("session: renew token: %w", err)
	}
	sm.Put(ctx, subjectKey, who.ID)
	sm.Put(ctx, fingerprintKey, who.Fingerprint)
	return nil
}

// MatchesPassword reports whether the session was opened with the password
// whose current hash is phcHash. Call it on every authenticated request, with
// the hash loaded from your user table: changing the password then ends every
// session opened with the old one, wherever it is stored.
//
// Deleting sessions from the store instead does not work: with an idle timeout
// scs saves the session again at the end of each request, so a request that
// was in flight would bring a deleted session back.
func MatchesPassword(ctx context.Context, sm *scs.SessionManager, phcHash string) bool {
	got := sm.GetString(ctx, fingerprintKey)
	want := PasswordFingerprint(phcHash)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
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

// CheckCredentials verifies login and pw against store and returns who it
// verified. Unknown login, empty stored hash and wrong password all yield
// ErrInvalidCredentials, after the same amount of hashing work. Store failures
// are returned wrapped.
//
// The fingerprint comes from the very hash pw was verified against, so a login
// that raced with a password change is bound to the old password and refused by
// MatchesPassword.
func CheckCredentials(ctx context.Context, store CredentialStore, login, pw string) (Identity, error) {
	id, hash, err := store.FindByLogin(ctx, login)
	if err != nil && !errors.Is(err, ErrUserNotFound) {
		return Identity{}, fmt.Errorf("session: find user: %w", err)
	}
	// An invited user has no password yet: indistinguishable from an unknown one.
	if err != nil || hash == "" {
		dummy, err := dummyHash()
		if err != nil {
			return Identity{}, fmt.Errorf("session: dummy hash: %w", err)
		}
		_, _ = password.Verify(dummy, pw)
		return Identity{}, ErrInvalidCredentials
	}

	ok, err := password.Verify(hash, pw)
	if err != nil {
		return Identity{}, fmt.Errorf("session: verify password: %w", err)
	}
	if !ok {
		return Identity{}, ErrInvalidCredentials
	}
	return Identity{ID: id, Fingerprint: PasswordFingerprint(hash)}, nil
}
