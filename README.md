# session

Cookie sessions for `net/http`: a secure-default preset for [scs](https://github.com/alexedwards/scs) (HttpOnly, Secure, SameSite=Lax, mandatory store), an [`authn.Authenticator`](https://github.com/rum-go-framework/authn) backed by the session, and login/logout helpers that handle session fixation and credential checking (Argon2id via [password](https://github.com/rum-go-framework/password)).

Use it for browser apps that log users in with a login and password. For machine clients use an API-key authenticator instead; combine both with `authn.AnyOf`.

It is deliberately thin: `NewSessionManager` returns the real `*scs.SessionManager`, so the whole scs API (`Put`, `Get`, `Clear`, `RememberMe`, ...) stays available.

## Install

```sh
go get github.com/rum-go-framework/session
```

## Usage

```go
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/alexedwards/scs/v2/memstore" // dev only, see "Choosing a store"
	"github.com/rum-go-framework/authn"
	"github.com/rum-go-framework/session"
)

// users implements session.CredentialStore on top of your database.
type users struct{}

func (users) FindByLogin(ctx context.Context, login string) (id, phcHash string, err error) {
	// SELECT id, password_hash ...; return session.ErrUserNotFound when there is no row.
	return "", "", session.ErrUserNotFound
}

type userCtx struct{ ID string }

func main() {
	sm := session.NewSessionManager(memstore.New(),
		session.WithLifetime(12*time.Hour),
		session.WithIdleTimeout(30*time.Minute),
	)

	// Runs on every request that carries a session; return an error wrapping
	// authn.ErrUnauthenticated for deleted or suspended users (-> 401).
	build := func(ctx context.Context, s authn.Subject) (userCtx, error) {
		return userCtx{ID: s.ID}, nil
	}
	requireUser := authn.Middleware(session.NewAuthenticator(sm), build, true)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", func(w http.ResponseWriter, r *http.Request) {
		id, err := session.CheckCredentials(r.Context(), users{}, r.PostFormValue("login"), r.PostFormValue("password"))
		switch {
		case errors.Is(err, session.ErrInvalidCredentials):
			http.Error(w, "invalid credentials", http.StatusUnauthorized)
			return
		case err != nil:
			log.Println("login:", err)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		// Login must run before anything is written to w, see "Anti-patterns".
		if err := session.Login(r.Context(), sm, id); err != nil {
			log.Println("login:", err)
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.Handle("POST /logout", requireUser(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := session.Logout(r.Context(), sm); err != nil {
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	})))

	// LoadAndSave must wrap everything that reads or writes the session.
	log.Fatal(http.ListenAndServe(":8443", sm.LoadAndSave(mux))) // use ListenAndServeTLS or a TLS proxy: the cookie is Secure
}
```

## API

| Name | Description |
|---|---|
| `NewSessionManager(store scs.Store, opts ...Option) *scs.SessionManager` | scs manager with the defaults below, tokens stored hashed. Panics on a nil store. |
| `WithLifetime(d)` | Absolute session lifetime. scs default: 24h. |
| `WithIdleTimeout(d)` | Expire after `d` without a request. scs default: none. |
| `Option` | `func(*scs.SessionManager)`; write your own for anything else. |
| `NewAuthenticator(sm) authn.Authenticator` | Returns `Subject{Method: session.Method, ID: <id>}` for a logged-in session, a zero `Subject` otherwise. Never returns an error. |
| `Login(ctx, sm, id) error` | Renews the session token, then stores `id`. Rejects an empty `id` with an error. |
| `Logout(ctx, sm) error` | Destroys the session. |
| `CheckCredentials(ctx, store, login, pw) (id string, err error)` | Verifies a password against the stored Argon2id hash. |
| `CredentialStore` | `FindByLogin(ctx, login) (id, phcHash string, err error)`; your lookup. |
| `Method` | `"session"`, the `Subject.Method` set by the authenticator. |

Errors to check with `errors.Is`:

- `ErrInvalidCredentials`: unknown login or wrong password. Same error, and the same hashing work, for both, so neither the response nor its timing reveals which accounts exist.
- `ErrUserNotFound`: returned **by your** `CredentialStore` for an unknown login (wrapping is fine). `CheckCredentials` never returns it.
- Anything else (store failure, `password.ErrInvalidHash` for a corrupt stored hash) is an infrastructure problem: log it, answer 500, never echo it to the client.

## Cookie and session settings

`NewSessionManager` starts from `scs.New()` and sets:

| Setting | Value |
|---|---|
| `Cookie.HttpOnly` | `true` (not readable from JavaScript) |
| `Cookie.Secure` | `true` (only sent over HTTPS) |
| `Cookie.SameSite` | `Lax` |
| `Cookie.Name` / `Path` / `Domain` | `session` / `/` / unset (host-only), scs defaults |
| `Cookie.Persist` | `true`, scs default: the cookie survives browser restarts until the lifetime ends |
| `Lifetime` | 24h, scs default |
| `HashTokenInStore` | `true`: the store holds a hash of the token, so a leaked store dump cannot be replayed as cookies |

Everything else is plain scs configuration on the returned manager, set after construction:

```go
sm := session.NewSessionManager(store)
sm.Cookie.Name = "__Host-session"  // host-only prefix: needs Secure, Path=/ and no Domain, which is what you get
sm.Cookie.Persist = false          // cookie is dropped when the browser closes
```

`Secure` means browsers will not send the cookie over plain HTTP (localhost is exempt in current browsers). For a local non-TLS setup set `sm.Cookie.Secure = false` explicitly, in development only.

Enabling `HashTokenInStore` by default makes sessions stored with raw tokens unreadable after an upgrade (users log in once more); set `sm.HashTokenInStore = false` to keep the old behaviour.

`SameSite=Lax` is not CSRF protection by itself: it still sends the cookie on top-level cross-site GET navigations. This module ships no CSRF defence, so never change state on GET, and protect state-changing routes yourself (for example `http.NewCrossOriginProtection()`, Go 1.25+).

## Login, renewal and logout

- `Login` rejects an empty ID (the authenticator would read it back as "not logged in") and calls `RenewToken` before storing the ID: the old token is deleted from the store, a new one is issued and the absolute lifetime restarts. A session ID an attacker planted before authentication (session fixation) is useless afterwards. Any other values already in the session are kept; call `sm.Clear(ctx)` before `Login` if pre-login data must not carry over.
- `Logout` calls `Destroy`: the server-side session is deleted and the cookie is expired, so a stolen copy of the old token stops working immediately. Only the current session is destroyed; the module has no "log out everywhere".
- The session stores only the user ID. It is not re-checked against your user table by this module, so a deleted or suspended user keeps authenticating until the session expires, unless the `build` callback of `authn.Middleware` rejects them (return an error wrapping `authn.ErrUnauthenticated`).
- With `WithIdleTimeout`, scs re-saves the session to the store on every request to push the expiry forward.
- `CheckCredentials` verifies with `password.Verify`; it does not upgrade hashes. Call `password.NeedsRehash` after a successful check if you want to migrate parameters.

## Choosing a store

The store is mandatory: `scs.New()` would silently fall back to an in-memory store, which loses every session on restart and is not shared between instances. A `nil` store panics at startup instead.

- Production: any shared `scs.Store`, such as the scs Redis (`redisstore`, `goredisstore`) or PostgreSQL (`pgxstore`) stores. They are separate modules; see the [scs README](https://github.com/alexedwards/scs#installation) for the list. This module does not depend on them.
- Development and tests: `github.com/alexedwards/scs/v2/memstore`.

## Concurrency

`*scs.SessionManager` is safe for concurrent use and is meant to be created once. Session data is per request and guarded by a mutex inside scs.

## Testing

No test helpers are shipped. Use `memstore.New()` as the store and call the handler through `httptest`. The cookie is `Secure`, so a `cookiejar` will not send it back over `http://`; read it from `rec.Result().Cookies()` and attach it to the next request with `r.AddCookie`. See `auth_test.go` for a worked example.

## Anti-patterns

Session fixation: writing the user ID yourself skips token renewal.

```go
sm.Put(r.Context(), "user_id", id) // wrong: keeps the pre-login token, and is not read by NewAuthenticator
session.Login(r.Context(), sm, id) // right
```

Changing the session after the response has started. scs writes the cookie and saves the session when the handler first calls `Write` or `WriteHeader` (`http.Error` and `http.Redirect` do), and ignores later changes. A late `Login` or `Logout` is silently lost: the old token is already gone but the new one is never saved.

```go
http.Redirect(w, r, "/", http.StatusSeeOther)
session.Login(r.Context(), sm, id) // wrong: too late
```

```go
session.Login(r.Context(), sm, id) // right: first
http.Redirect(w, r, "/", http.StatusSeeOther)
```

Leaking account existence: telling the client why a login failed.

```go
http.Error(w, err.Error(), http.StatusUnauthorized) // wrong: may expose store or hash errors
http.Error(w, "invalid credentials", http.StatusUnauthorized) // right, only for ErrInvalidCredentials
```

Other traps:

- Not mounting `sm.LoadAndSave` above the authenticator (or `Login`/`Logout`): scs panics because there is no session data in the context.
- Weakening the cookie (`Secure = false`, `SameSite = None`) in production to make something work. Fix the cause (TLS termination, cross-site flow) instead.
- Rate limiting is the application's job: `CheckCredentials` is deliberately slow per call but does not throttle attempts. Limit the login route per IP and per login.
- Using `scs.New()` directly or `memstore` in production, see "Choosing a store".
