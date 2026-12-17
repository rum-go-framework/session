package session

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alexedwards/scs/v2"
	"github.com/alexedwards/scs/v2/memstore"
)

// ctxStore adapts memstore, which only implements scs.Store, to scs.CtxStore.
type ctxStore struct{ *memstore.MemStore }

func (s ctxStore) FindCtx(_ context.Context, token string) ([]byte, bool, error) {
	return s.Find(token)
}

func (s ctxStore) CommitCtx(_ context.Context, token string, b []byte, expiry time.Time) error {
	return s.Commit(token, b, expiry)
}

func (s ctxStore) DeleteCtx(_ context.Context, token string) error { return s.Delete(token) }

func newLinks(t *testing.T) (*Links, ctxStore) {
	t.Helper()
	store := ctxStore{memstore.NewWithCleanupInterval(0)}
	return NewLinks(store), store
}

// users maps user IDs to their current password hash.
type users map[string]string

func (u users) hash(_ context.Context, id string) (string, error) {
	h, ok := u[id]
	if !ok {
		return "", fmt.Errorf("sql: no rows: %w", ErrUserNotFound)
	}
	return h, nil
}

func TestLinkResolve(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name      string
		issueHash string
		users     users
		ttl       time.Duration
		wait      time.Duration
		tamper    func(token string) string
		wantID    string
		wantHash  string
		wantErr   error
	}{
		{name: "reset", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantID: "u1", wantHash: "h1"},
		{name: "invitation of a user without password", issueHash: "", users: users{"u1": ""}, ttl: time.Hour, wantID: "u1", wantHash: ""},
		{name: "password changed since", issueHash: "h1", users: users{"u1": "h2"}, ttl: time.Hour, wantErr: ErrInvalidLink},
		{name: "invitee set a password since", issueHash: "", users: users{"u1": "h2"}, ttl: time.Hour, wantErr: ErrInvalidLink},
		{name: "user deleted", issueHash: "h1", users: users{}, ttl: time.Hour, wantErr: ErrInvalidLink},
		{name: "expired", issueHash: "h1", users: users{"u1": "h1"}, ttl: 10 * time.Millisecond, wait: 30 * time.Millisecond, wantErr: ErrInvalidLink},
		{name: "unknown token", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantErr: ErrInvalidLink,
			tamper: func(string) string { return strings.Repeat("A", 43) }},
		{name: "one character off", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantErr: ErrInvalidLink,
			tamper: func(tok string) string {
				if tok[0] == 'A' {
					return "B" + tok[1:]
				}
				return "A" + tok[1:]
			}},
		{name: "empty", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantErr: ErrInvalidLink,
			tamper: func(string) string { return "" }},
		{name: "too long", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantErr: ErrInvalidLink,
			tamper: func(tok string) string { return tok + tok }},
		{name: "not base64url", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantErr: ErrInvalidLink,
			tamper: func(string) string { return strings.Repeat("+", 43) }},
		{name: "non canonical trailing bits", issueHash: "h1", users: users{"u1": "h1"}, ttl: time.Hour, wantErr: ErrInvalidLink,
			tamper: func(tok string) string { return tok[:42] + "B" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			links, _ := newLinks(t)
			token, err := links.Issue(ctx, "u1", tt.issueHash, tt.ttl)
			if err != nil {
				t.Fatal(err)
			}
			if tt.tamper != nil {
				token = tt.tamper(token)
			}
			time.Sleep(tt.wait)

			id, hash, err := links.Resolve(ctx, token, tt.users.hash)

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
			if id != tt.wantID || hash != tt.wantHash {
				t.Errorf("got (%q, %q), want (%q, %q)", id, hash, tt.wantID, tt.wantHash)
			}
		})
	}
}

func TestLinkStoreHoldsNoSecrets(t *testing.T) {
	ctx := context.Background()
	links, store := newLinks(t)
	token, err := links.Issue(ctx, "u1", "$argon2id$secret-hash", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	all, _ := store.All()
	if len(all) != 1 {
		t.Fatalf("store has %d entries, want 1", len(all))
	}
	for key, val := range all {
		if strings.Contains(key, token) || strings.Contains(string(val), "secret-hash") {
			t.Errorf("store holds the token or the hash: %q = %q", key, val)
		}
	}
	if _, ok, _ := store.Find(token); ok {
		t.Error("token is a key of the store")
	}
}

func TestLinkTokensAreUnique(t *testing.T) {
	links, _ := newLinks(t)
	seen := map[string]bool{}
	for range 100 {
		tok, err := links.Issue(context.Background(), "u1", "h", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if seen[tok] {
			t.Fatalf("token %q issued twice", tok)
		}
		seen[tok] = true
	}
}

func TestLinkDelete(t *testing.T) {
	ctx := context.Background()
	links, _ := newLinks(t)
	u := users{"u1": "h1"}
	token, err := links.Issue(ctx, "u1", "h1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	if err := links.Delete(ctx, token); err != nil {
		t.Fatal(err)
	}
	if _, _, err := links.Resolve(ctx, token, u.hash); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("deleted link resolves: %v", err)
	}
	if err := links.Delete(ctx, "garbage"); err != nil {
		t.Errorf("deleting a malformed token: %v", err)
	}
}

func TestLinkResolveInfrastructureErrors(t *testing.T) {
	ctx := context.Background()
	links, _ := newLinks(t)
	token, err := links.Issue(ctx, "u1", "h1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dbDown := errors.New("db down")

	_, _, err = links.Resolve(ctx, token, func(context.Context, string) (string, error) { return "", dbDown })

	if !errors.Is(err, dbDown) || errors.Is(err, ErrInvalidLink) {
		t.Errorf("err = %v, want the store failure, not ErrInvalidLink", err)
	}
}

func TestLinkIssueRejectsBadInput(t *testing.T) {
	links, store := newLinks(t)
	for _, tt := range []struct {
		id  string
		ttl time.Duration
	}{{"", time.Hour}, {"u1", 0}, {"u1", -time.Second}} {
		if _, err := links.Issue(context.Background(), tt.id, "h", tt.ttl); err == nil {
			t.Errorf("Issue(%q, %v) succeeded", tt.id, tt.ttl)
		}
	}
	if all, _ := store.All(); len(all) != 0 {
		t.Errorf("rejected Issue stored %d entries", len(all))
	}
}

func TestNewLinksPanicsOnNilStore(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("expected panic for nil store")
		}
	}()
	NewLinks(nil)
}

func TestLinksConcurrent(t *testing.T) {
	ctx := context.Background()
	links, _ := newLinks(t)
	u := users{"u1": "h1"}
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := links.Issue(ctx, "u1", "h1", time.Hour)
			if err != nil {
				t.Error(err)
				return
			}
			if _, _, err := links.Resolve(ctx, tok, u.hash); err != nil {
				t.Error(err)
			}
			if err := links.Delete(ctx, tok); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

var _ scs.CtxStore = ctxStore{}
