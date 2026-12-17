package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/alexedwards/scs/v2"
)

// ErrInvalidLink is returned for a token that is malformed, unknown, expired,
// already used or superseded by a password change. They are one error on
// purpose: telling them apart would help whoever is guessing tokens.
var ErrInvalidLink = errors.New("session: invalid or expired link")

const tokenBytes = 32

// Links issues and redeems one-time tokens for setting a password: a reset
// mailed to a user who forgot theirs, or an invitation to one who never had
// one (their stored hash is simply empty). Only the SHA-256 of a token is
// stored, so a leaked store yields nothing to redeem.
type Links struct {
	store scs.CtxStore
}

// NewLinks returns Links backed by store. Give it a store of its own, not the
// one holding sessions: with Redis, goredisstore.NewWithPrefix(client,
// "pwlink:"). Sharing a namespace would let a token be looked up as a session
// key or the reverse. A nil store panics: it is a programmer error.
func NewLinks(store scs.CtxStore) *Links {
	if store == nil {
		panic("session: NewLinks requires a non-nil store")
	}
	return &Links{store: store}
}

type linkValue struct {
	ID          string `json:"id"`
	Fingerprint string `json:"fp"`
}

// Issue returns a new token for userID, valid for ttl, bound to the password
// whose current hash is phcHash ("" for a user who has none). It stops working
// as soon as that hash changes. Choose ttl by purpose: short for a reset, long
// for an invitation.
func (l *Links) Issue(ctx context.Context, userID, phcHash string, ttl time.Duration) (token string, err error) {
	if userID == "" || ttl <= 0 {
		return "", errors.New("session: issuing a link requires a user id and a positive ttl")
	}
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: generating link token: %w", err)
	}
	token = base64.RawURLEncoding.EncodeToString(b)

	v, err := json.Marshal(linkValue{ID: userID, Fingerprint: PasswordFingerprint(phcHash)})
	if err != nil {
		return "", fmt.Errorf("session: encoding link: %w", err)
	}
	if err := l.store.CommitCtx(ctx, linkKey(token), v, time.Now().Add(ttl)); err != nil {
		return "", fmt.Errorf("session: storing link: %w", err)
	}
	return token, nil
}

// Resolve checks token and returns the user it was issued for and that user's
// current password hash. currentHash loads the hash by user ID and reports an
// unknown user as ErrUserNotFound (wrapping is fine). Every way a token can be
// unusable yields ErrInvalidLink; other errors are infrastructure failures.
//
// Resolve does not consume the token, so a password the caller refuses (too
// weak) leaves the link usable for another try. Single use is the job of the
// write that sets the password: make it conditional on the hash still being
// the one returned here (UPDATE ... WHERE password_hash = $old) and treat zero
// rows as ErrInvalidLink, then call Delete. Delete alone cannot guarantee it:
// two requests can both resolve before either deletes.
func (l *Links) Resolve(ctx context.Context, token string, currentHash func(ctx context.Context, id string) (string, error)) (id, phcHash string, err error) {
	if !validToken(token) {
		return "", "", ErrInvalidLink
	}
	b, found, err := l.store.FindCtx(ctx, linkKey(token))
	if err != nil {
		return "", "", fmt.Errorf("session: finding link: %w", err)
	}
	var v linkValue
	if !found || json.Unmarshal(b, &v) != nil {
		return "", "", ErrInvalidLink
	}

	phcHash, err = currentHash(ctx, v.ID)
	if errors.Is(err, ErrUserNotFound) {
		return "", "", ErrInvalidLink
	}
	if err != nil {
		return "", "", fmt.Errorf("session: loading current password: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(v.Fingerprint), []byte(PasswordFingerprint(phcHash))) != 1 {
		return "", "", ErrInvalidLink
	}
	return v.ID, phcHash, nil
}

// Delete removes token. Call it once the password is set; failure leaves a
// token that no longer resolves anyway, because the hash it was bound to is
// gone.
func (l *Links) Delete(ctx context.Context, token string) error {
	if !validToken(token) {
		return nil
	}
	if err := l.store.DeleteCtx(ctx, linkKey(token)); err != nil {
		return fmt.Errorf("session: deleting link: %w", err)
	}
	return nil
}

// validToken rejects anything Issue could not have produced, so arbitrary
// client input never reaches the store.
func validToken(token string) bool {
	if len(token) != base64.RawURLEncoding.EncodedLen(tokenBytes) {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(b) == tokenBytes
}

func linkKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
