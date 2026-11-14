# session

A secure-default preset for [scs](https://github.com/alexedwards/scs) (HttpOnly, Secure, SameSite=Lax, mandatory store) plus an `authn.Authenticator` backed by the session.

```go
sm := session.NewSessionManager(store, session.WithLifetime(24*time.Hour), session.WithIdleTimeout(30*time.Minute))
handler := sm.LoadAndSave(mux) // must wrap everything that uses the authenticator

auth := session.NewAuthenticator(sm)

// login handler: parse the request yourself, then
id, err := session.CheckCredentials(r.Context(), credentialStore, login, pw) // ErrInvalidCredentials for unknown user and wrong password alike
if err == nil {
	err = session.Login(r.Context(), sm, id) // renews the token first (session fixation)
}

// logout handler
session.Logout(r.Context(), sm)
```

Rate limiting the login route is the application's job.
