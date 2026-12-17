# session

Cookie sessions for `net/http`: a secure-default preset for [scs](https://github.com/alexedwards/scs) (HttpOnly, Secure, SameSite=Lax, mandatory store), an [`authn.Authenticator`](https://github.com/rum-go-framework/authn) backed by the session, and login/logout helpers that handle session fixation and credential checking (Argon2id via [password](https://github.com/rum-go-framework/password)).

Use it for browser apps that log users in with a login and password. For machine clients use an API-key authenticator instead; combine both with `authn.AnyOf`.

Sessions are bound to the password they were opened with, so changing a password ends every session opened with the old one. One-time links let a user set a password after a reset or an invitation.

It is deliberately thin: `NewSessionManager` returns the real `*scs.SessionManager`. The whole scs API (`Put`, `Get`, `Clear`, `RememberMe`, ...) stays available.

## Install

```sh
go get github.com/rum-go-framework/session
```

## Usage

This example wires login, logout and a protected route around one session manager.

```go
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	// dev only, see "Choosing a store"
	"github.com/alexedwards/scs/v2/memstore"
	"github.com/rum-go-framework/authn"
	"github.com/rum-go-framework/session"
)

// users implements session.CredentialStore on top of your database.
type users struct{}

func (users) FindByLogin(
	ctx context.Context, login string,
) (id, phcHash string, err error) {
	// SELECT id, password_hash ...
	// Return session.ErrUserNotFound when there is no row.
	return "", "", session.ErrUserNotFound
}

type userCtx struct{ ID string }

// currentHash loads the user's current password hash by ID.
func currentHash(ctx context.Context, id string) (string, error) {
	return "", session.ErrUserNotFound
}

func main() {
	sm := session.NewSessionManager(memstore.New(),
		session.WithLifetime(12*time.Hour),
		session.WithIdleTimeout(30*time.Minute),
	)

	// Runs on every request that carries a session. Return an error
	// wrapping authn.ErrUnauthenticated for deleted or suspended
	// users, and for a session opened with a password that has
	// since changed (-> 401).
	build := func(ctx context.Context, s authn.Subject) (userCtx, error) {
		hash, err := currentHash(ctx, s.ID) // SELECT password_hash ...
		if err != nil || !session.MatchesPassword(ctx, sm, hash) {
			return userCtx{}, authn.ErrUnauthenticated
		}
		return userCtx{ID: s.ID}, nil
	}
	requireUser := authn.Middleware(
		session.NewAuthenticator(sm), build, true)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(
		w http.ResponseWriter, r *http.Request,
	) {
		who, err := session.CheckCredentials(r.Context(), users{},
			r.PostFormValue("login"), r.PostFormValue("password"))
		switch {
		case errors.Is(err, session.ErrInvalidCredentials):
			http.Error(w, "invalid credentials",
				http.StatusUnauthorized)
			return
		case err != nil:
			log.Println("login:", err)
			http.Error(w,
				http.StatusText(http.StatusInternalServerError),
				http.StatusInternalServerError)
			return
		}
		// Login must run before anything is written to w,
		// see "Anti-patterns".
		if err := session.Login(r.Context(), sm, who); err != nil {
			log.Println("login:", err)
			http.Error(w,
				http.StatusText(http.StatusInternalServerError),
				http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.Handle("POST /logout", requireUser(http.HandlerFunc(func(
		w http.ResponseWriter, r *http.Request,
	) {
		if err := session.Logout(r.Context(), sm); err != nil {
			http.Error(w,
				http.StatusText(http.StatusInternalServerError),
				http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})))

	// LoadAndSave must wrap everything that reads or writes the
	// session. Use ListenAndServeTLS or a TLS proxy: the cookie
	// is Secure.
	log.Fatal(http.ListenAndServe(":8443", sm.LoadAndSave(mux)))
}
```

## API

| Name | Description |
|---|---|
| `NewSessionManager` | scs manager with secure defaults. |
| `WithLifetime` | Absolute session lifetime. |
| `WithIdleTimeout` | Expire after a period without a request. |
| `Option` | Configures the scs manager. |
| `NewAuthenticator` | `authn.Authenticator` backed by the session. |
| `Login` | Renews the session token, then stores the identity. |
| `Logout` | Destroys the session. |
| `CheckCredentials` | Verifies a password against the stored hash. |
| `Identity` | Who `CheckCredentials` verified, and against which hash. |
| `MatchesPassword` | Whether the session still matches the current password hash. |
| `PasswordFingerprint` | Non-secret stand-in for a password hash. |
| `CredentialStore` | Your login lookup. |
| `NewLinks` | One-time password links: `Issue`, `Resolve`, `Delete`. |
| `ErrInvalidLink` | Any unusable link. |
| `Method` | `"session"`, the `Subject.Method` it sets. |

### NewSessionManager

```go
func NewSessionManager(
	store scs.Store, opts ...Option,
) *scs.SessionManager
```

Returns an scs manager with the defaults below, tokens stored hashed. It panics on a nil store.

### WithLifetime and WithIdleTimeout

```go
func WithLifetime(d time.Duration) Option
func WithIdleTimeout(d time.Duration) Option
```

`WithLifetime` sets the absolute session lifetime (scs default: 24h). `WithIdleTimeout` expires the session after `d` without a request (scs default: none).

### Option

```go
type Option func(*scs.SessionManager)
```

Write your own for anything else.

### NewAuthenticator

```go
func NewAuthenticator(sm *scs.SessionManager) authn.Authenticator
```

Returns `Subject{Method: session.Method, ID: <id>}` for a logged-in session, a zero `Subject` otherwise. It never returns an error.

### Login

```go
func Login(
	ctx context.Context, sm *scs.SessionManager, who Identity,
) error
```

Renews the session token, then stores the user ID and the password fingerprint. It rejects an empty ID or fingerprint with an error.

### Logout

```go
func Logout(ctx context.Context, sm *scs.SessionManager) error
```

Destroys the session.

### CheckCredentials

```go
func CheckCredentials(
	ctx context.Context, store CredentialStore, login, pw string,
) (Identity, error)

type Identity struct{ ID, Fingerprint string }
```

Verifies a password against the stored Argon2id hash. The fingerprint is taken from the very hash that was verified, so a login that raced with a password change is bound to the old password. A user whose stored hash is empty (invited, no password yet) gets `ErrInvalidCredentials`, like an unknown login.

### MatchesPassword

```go
func MatchesPassword(
	ctx context.Context, sm *scs.SessionManager, phcHash string,
) bool
func PasswordFingerprint(phcHash string) string
```

`MatchesPassword` reports whether the session was opened with the password whose current hash is `phcHash`. A session without a fingerprint (one created before this existed) never matches: those users log in once more. The comparison is constant-time. `PasswordFingerprint` is a domain-separated SHA-256 of the PHC string, never the hash itself.

### CredentialStore

```go
FindByLogin(ctx context.Context, login string) (id, phcHash string, err error)
```

Your lookup of a login to its ID and stored hash.

### Errors

Check these with `errors.Is`:

- `ErrInvalidCredentials`: unknown login or wrong password. Same error, and the same hashing work, for both, so neither the response nor its timing reveals which accounts exist.
- `ErrInvalidLink`: see "Password links".
- `ErrUserNotFound`: returned **by your** `CredentialStore` for an unknown login (wrapping is fine). `CheckCredentials` never returns it.
- Anything else (store failure, `password.ErrInvalidHash` for a corrupt stored hash) is an infrastructure problem: log it, answer 500, never echo it to the client.

## Cookie and session settings

`NewSessionManager` starts from `scs.New()` and sets:

| Setting | Value |
|---|---|
| `Cookie.HttpOnly` | `true` (not readable from JavaScript) |
| `Cookie.Secure` | `true` (only sent over HTTPS) |
| `Cookie.SameSite` | `Lax` |
| `Cookie.Name` | `session` (scs default) |
| `Cookie.Path` | `/` (scs default) |
| `Cookie.Domain` | unset, host-only (scs default) |
| `Cookie.Persist` | `true` (scs default) |
| `Lifetime` | 24h (scs default) |
| `HashTokenInStore` | `true` |

With `Persist`, the cookie survives browser restarts until the lifetime ends. With `HashTokenInStore`, the store holds a hash of the token, so a leaked store dump cannot be replayed as cookies.

Everything else is plain scs configuration on the returned manager, set after construction:

```go
sm := session.NewSessionManager(store)

// Host-only prefix: needs Secure, Path=/ and no Domain,
// which is what you get.
sm.Cookie.Name = "__Host-session"

// The cookie is dropped when the browser closes.
sm.Cookie.Persist = false
```

`Secure` means browsers will not send the cookie over plain HTTP (localhost is exempt in current browsers). For a local non-TLS setup set `sm.Cookie.Secure = false` explicitly, in development only.

Enabling `HashTokenInStore` by default makes sessions stored with raw tokens unreadable after an upgrade (users log in once more). Set `sm.HashTokenInStore = false` to keep the old behaviour.

`SameSite=Lax` is not CSRF protection by itself: it still sends the cookie on top-level cross-site GET navigations. This module ships no CSRF defence, so never change state on GET. Protect state-changing routes yourself (for example `http.NewCrossOriginProtection()`, Go 1.25+).

## Login, renewal and logout

### Login

`Login` rejects an empty ID (the authenticator would read it back as "not logged in") and calls `RenewToken` before storing the ID.

The old token is deleted from the store, a new one is issued and the absolute lifetime restarts. A session ID an attacker planted before authentication (session fixation) is useless afterwards.

Any other values already in the session are kept; call `sm.Clear(ctx)` before `Login` if pre-login data must not carry over.

### Logout

`Logout` calls `Destroy`: the server-side session is deleted and the cookie is expired, so a stolen copy of the old token stops working immediately. Only the current session is destroyed; to end every session of a user, change their password, see "Ending sessions when the password changes".

### Other behaviour

- The session stores the user ID and a fingerprint of the password it was opened with. This module does not re-check either against your user table.
- A deleted or suspended user keeps authenticating until the session expires, unless the `build` callback of `authn.Middleware` rejects them (return an error wrapping `authn.ErrUnauthenticated`).
- With `WithIdleTimeout`, scs re-saves the session to the store on every request to push the expiry forward.
- `CheckCredentials` verifies with `password.Verify`; it does not upgrade hashes.
- Call `password.NeedsRehash` after a successful check if you want to migrate parameters.

## Ending sessions when the password changes

The current password hash is the version of a user's credentials, so nothing is added to your users table. `Login` stores a fingerprint of the hash that was verified; on every authenticated request your `build` callback loads the user's current hash and calls `MatchesPassword`. After a password change the hash differs, the fingerprint no longer matches, and every session opened with the old password gets a 401 on its next request, whichever store holds it. A long-lived connection that rechecks credentials (a WebSocket) is closed the same way, if the recheck runs your `build` callback.

The module does not delete sessions from the store. With an idle timeout, scs saves the session at the end of every request, so a request in flight during the deletion would bring the session back. Comparing against the user's current hash has no such window. It does cost one lookup per authenticated request.

## Password links

A reset and an invitation are the same thing: a one-time link to a page where the user sets a password. An invited user is a user whose stored hash is empty.

```go
// A store of its own: never the one holding sessions.
links := session.NewLinks(
	goredisstore.NewWithPrefix(client, "pwlink:"))

// Reset: short ttl. Invitation: long ttl, and hash is "".
token, err := links.Issue(ctx, id, currentPHCHash, time.Hour)
// Mail <public url>/set-password#token=<token>. The URL comes
// from configuration, never from the Host header.

// On submit:
id, oldHash, err := links.Resolve(ctx, token, currentHash)
if errors.Is(err, session.ErrInvalidLink) { /* 400 */ }
// Check the password policy here: a refusal must not use up the link.
newHash, _ := password.Hash(newPassword)
// UPDATE users SET password_hash = $new
//   WHERE id = $id AND password_hash = $old
// Zero rows: treat as ErrInvalidLink.
_ = links.Delete(ctx, token)
```

```go
func NewLinks(store scs.CtxStore) *Links
func (l *Links) Issue(
	ctx context.Context, userID, phcHash string, ttl time.Duration,
) (token string, err error)
func (l *Links) Resolve(
	ctx context.Context, token string,
	currentHash func(ctx context.Context, id string) (string, error),
) (id, phcHash string, err error)
func (l *Links) Delete(ctx context.Context, token string) error
```

- The token is 32 random bytes in base64url. Only its SHA-256 is stored, with the user ID and the fingerprint of the password hash at issue time. Give the links their own store (`goredisstore.NewWithPrefix(client, "pwlink:")`); `memstore` does not implement `scs.CtxStore`, so wrap it in tests.
- `Resolve` returns `ErrInvalidLink` for a malformed, unknown, expired, used or superseded token, and for a user who no longer exists: one error, so nothing tells a guesser which. A token stops resolving as soon as the user's hash changes, which also invalidates the older links of a user who asked twice.
- `currentHash` loads the hash by user ID and returns `ErrUserNotFound` (wrapping is fine) for an unknown one. `Resolve` returns that hash so your update can be conditional on it.
- Single use comes from your database, not from `Delete`: two requests can both resolve before either deletes. Make the write conditional on the old hash and treat zero rows as `ErrInvalidLink`. `Delete` is best effort cleanup.
- `Resolve` does not consume the token. Validate the password policy after it and before the write, so a refused weak password leaves the link usable.
- Hash the new password only after `Resolve` succeeded: Argon2id is expensive, and the link check is what keeps anonymous requests from spending it.
- Rate limit issuing per IP and per email, and always answer the same way whether the account exists.
- Changing the password also ends the sessions opened with the old one, see above. The link does not log anyone in.

## Choosing a store

The store is mandatory: `scs.New()` would silently fall back to an in-memory store, which loses every session on restart and is not shared between instances. A `nil` store panics at startup instead.

- Production: any shared `scs.Store`, such as the scs Redis (`redisstore`, `goredisstore`) or PostgreSQL (`pgxstore`) stores.
- Development and tests: `github.com/alexedwards/scs/v2/memstore`.

The production stores are separate modules; see the [scs README](https://github.com/alexedwards/scs#installation) for the list. This module does not depend on them.

## Concurrency

`*scs.SessionManager` is safe for concurrent use and is meant to be created once. Session data is per request and guarded by a mutex inside scs.

## Anti-patterns

### Writing the user ID yourself

This is session fixation: writing the user ID yourself skips token renewal.

```go
// Wrong: keeps the pre-login token, and is not read by
// NewAuthenticator.
sm.Put(r.Context(), "user_id", id)

// Right
session.Login(r.Context(), sm, who)
```

### Changing the session after the response has started

scs writes the cookie and saves the session when the handler first calls `Write` or `WriteHeader` (`http.Error` and `http.Redirect` do), and ignores later changes. A late `Login` or `Logout` is silently lost: the old token is already gone but the new one is never saved.

```go
http.Redirect(w, r, "/", http.StatusSeeOther)
// Wrong: too late
session.Login(r.Context(), sm, who)
```

```go
// Right: first
session.Login(r.Context(), sm, who)
http.Redirect(w, r, "/", http.StatusSeeOther)
```

### Leaking account existence

Telling the client why a login failed exposes which accounts exist.

```go
// Wrong: may expose store or hash errors
http.Error(w, err.Error(), http.StatusUnauthorized)

// Right, only for ErrInvalidCredentials
http.Error(w, "invalid credentials", http.StatusUnauthorized)
```

### Not mounting LoadAndSave above everything

Not mounting `sm.LoadAndSave` above the authenticator (or `Login`/`Logout`): scs panics because there is no session data in the context.

### Weakening the cookie in production

Setting `Secure = false` or `SameSite = None` in production to make something work. Fix the cause (TLS termination, cross-site flow) instead.

### Leaving rate limiting out

Rate limiting is the application's job: `CheckCredentials` is deliberately slow per call but does not throttle attempts. Limit the login route per IP and per login.

### Sharing the session store with password links

Links in the session store share its namespace. Give `NewLinks` its own store or prefix.

### Using scs.New() or memstore in production

Use a shared store instead, see "Choosing a store".

## Testing

No test helpers are shipped. Use `memstore.New()` as the store and call the handler through `httptest`.

The cookie is `Secure`, so a `cookiejar` will not send it back over `http://`; read it from `rec.Result().Cookies()` and attach it to the next request with `r.AddCookie`. See `auth_test.go` for a worked example.
