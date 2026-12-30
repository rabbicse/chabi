package service_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

const apiURL = "https://id.test/api/v1/users/me"

// One request may be checked many times (GraphQL, field by field), but its
// refusal is logged once.
func TestProofRefusalIsLoggedOncePerRequest(t *testing.T) {
	var log bytes.Buffer
	clock := testutil.NewClock()
	svc, err := service.New(memory.New(), testutil.KeyRing(t), &mailer.Recorder{},
		service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, Clock: clock.Now},
		slog.New(slog.NewTextHandler(&log, nil)))
	must(t, err)
	w := &world{Env: &testutil.Env{Svc: svc, Clock: clock}, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	w.register("ada@example.com")
	key := dpopKey(t)
	T := w.boundLogin(key).AccessToken

	for reason, m := range map[string]service.Meta{
		"missing":      apiCall(true),
		"key_mismatch": apiCall(true, w.apiProof(dpopKey(t), "GET", apiURL, T)),
		"token":        apiCall(true, w.apiProof(key, "GET", apiURL, "")),
		"malformed":    apiCall(true, "garbage"),
	} {
		t.Run(reason, func(t *testing.T) {
			log.Reset()
			var wg sync.WaitGroup
			errs := make([]error, 8)
			for i := range errs {
				wg.Go(func() { _, errs[i] = svc.AuthenticateRequest(ctx, T, m) })
			}
			wg.Wait()
			for _, err := range errs {
				wantReason(t, nil, err, reason)
			}
			if out := log.String(); strings.Count(out, "dpop proof refused") != 1 || !strings.Contains(out, "reason="+reason) {
				t.Fatalf("want one refusal in the log, got %q", out)
			}
		})
	}
}

// roleStore can fail the read of a user's roles.
type roleStore struct {
	*proofStore
	err error
}

func (r *roleStore) ListEffectiveUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.EffectiveRole, error) {
	if r.err != nil {
		return nil, r.err
	}
	return r.proofStore.ListEffectiveUserRoles(ctx, tenantID, userID)
}

// accessWorld has a user, ada, and a store that counts the proof records.
func accessWorld(t *testing.T) (*world, *roleStore, *domain.User) {
	t.Helper()
	st := &roleStore{proofStore: &proofStore{Store: memory.New()}}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, st, w.register("ada@example.com")
}

// boundLogin signs ada in with a proof by key.
func (w *world) boundLogin(key *ecdsa.PrivateKey) *service.Tokens {
	w.t.Helper()
	tok, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, w.proofMeta(key))
	must(w.t, err)
	return tok
}

// apiProof signs a proof for method and url, with the ath of accessToken
// unless that is "".
func (w *world) apiProof(key *ecdsa.PrivateKey, method, url, accessToken string) string {
	w.t.Helper()
	c := jwt.DPoPClaims{ID: rand.Text(), Method: method, URL: url, IssuedAt: w.Clock.Now().Unix()}
	if accessToken != "" {
		c.AccessTokenHash = jwt.AccessTokenHash(accessToken)
	}
	p, err := jwt.SignDPoP(key, c)
	must(w.t, err)
	return p
}

// apiCall is the Meta of a new GET request to apiURL that carries the proofs.
func apiCall(scheme bool, proofs ...string) service.Meta {
	m := meta
	m.DPoP = service.NewDPoP(proofs, "GET", apiURL, scheme)
	return m
}

func wantNoPrincipal(t *testing.T, p *service.Principal, err error, reason string) {
	t.Helper()
	if p != nil {
		t.Fatalf("got a principal: %+v", p)
	}
	wantReason(t, nil, err, reason)
}

func TestBoundTokenNeedsItsProof(t *testing.T) {
	w, st, ada := accessWorld(t)
	a, b := dpopKey(t), dpopKey(t)
	tok := w.boundLogin(a)
	second := w.boundLogin(a)
	T := tok.AccessToken

	t.Run("with_its_proof", func(t *testing.T) {
		st.calls.Store(0)
		m := apiCall(true, w.apiProof(a, "GET", apiURL, T))
		// One request may identify its caller more than once.
		for range 2 {
			p, err := w.Svc.AuthenticateRequest(ctx, T, m)
			must(t, err)
			if p.UserID != ada.ID || p.SessionID != tok.SessionID {
				t.Fatalf("got %+v", p)
			}
		}
		if n := st.calls.Load(); n != 1 {
			t.Fatalf("%d proof records asked for, want 1", n)
		}
	})
	// A proof that does not fit the token is refused and never recorded.
	for name, c := range map[string]struct {
		m      service.Meta
		reason string
	}{
		"no_proof":             {apiCall(true), "missing"},
		"no_request":           {meta, "missing"},
		"bearer_scheme":        {apiCall(false, w.apiProof(a, "GET", apiURL, T)), "missing"},
		"garbage":              {apiCall(true, "garbage"), "malformed"},
		"two_proofs":           {apiCall(true, w.apiProof(a, "GET", apiURL, T), w.apiProof(a, "GET", apiURL, T)), "malformed"},
		"other_key":            {apiCall(true, w.apiProof(b, "GET", apiURL, T)), "key_mismatch"},
		"no_ath":               {apiCall(true, w.apiProof(a, "GET", apiURL, "")), "token"},
		"ath_of_another_token": {apiCall(true, w.apiProof(a, "GET", apiURL, second.AccessToken)), "token"},
		"other_url":            {apiCall(true, w.apiProof(a, "GET", "https://id.test/other", T)), "url"},
		"other_method":         {apiCall(true, w.apiProof(a, "POST", apiURL, T)), "method"},
	} {
		t.Run(name, func(t *testing.T) {
			st.calls.Store(0)
			for range 2 {
				p, err := w.Svc.AuthenticateRequest(ctx, T, c.m)
				wantNoPrincipal(t, p, err, c.reason)
			}
			if n := st.calls.Load(); n != 0 {
				t.Fatalf("%d proof records asked for by a refused proof", n)
			}
		})
	}
	t.Run("replayed", func(t *testing.T) {
		raw := w.apiProof(a, "GET", apiURL, T)
		_, err := w.Svc.AuthenticateRequest(ctx, T, apiCall(true, raw))
		must(t, err)
		p, err := w.Svc.AuthenticateRequest(ctx, T, apiCall(true, raw))
		wantNoPrincipal(t, p, err, "replayed")
	})
	t.Run("store_failure", func(t *testing.T) {
		down := errors.New("down")
		st.proofStore.err = down
		defer func() { st.proofStore.err = nil }()
		p, err := w.Svc.AuthenticateRequest(ctx, T, apiCall(true, w.apiProof(a, "GET", apiURL, T)))
		if p != nil || !errors.Is(err, down) {
			t.Fatalf("got %+v, %v, want the store's error", p, err)
		}
	})
	// The proof is recorded last: a call that fails for another reason leaves it.
	t.Run("roles_unreadable", func(t *testing.T) {
		st.calls.Store(0)
		st.err = errors.New("down")
		p, err := w.Svc.AuthenticateRequest(ctx, T, apiCall(true, w.apiProof(a, "GET", apiURL, T)))
		if p != nil || !errors.Is(err, st.err) {
			t.Fatalf("got %+v, %v, want the store's error", p, err)
		}
		st.err = nil
		if n := st.calls.Load(); n != 0 {
			t.Fatalf("%d proof records asked for", n)
		}
	})
	t.Run("revoked_session", func(t *testing.T) {
		must(t, w.Svc.Logout(ctx, w.app, tok.RefreshToken, meta))
		st.calls.Store(0)
		p, err := w.Svc.AuthenticateRequest(ctx, T, apiCall(true, w.apiProof(a, "GET", apiURL, T)))
		if p != nil {
			t.Fatalf("got %+v", p)
		}
		wantErr(t, err, domain.ErrInvalidToken)
		if n := st.calls.Load(); n != 0 {
			t.Fatalf("%d proof records asked for by a dead token", n)
		}
	})
}

// GraphQL identifies the caller in several fields of one request at once.
func TestOneProofIdentifiesTheCallerInParallel(t *testing.T) {
	w, st, _ := accessWorld(t)
	key := dpopKey(t)
	T := w.boundLogin(key).AccessToken
	st.calls.Store(0)
	m := apiCall(true, w.apiProof(key, "GET", apiURL, T))
	var wg sync.WaitGroup
	errs := make([]error, 16)
	for i := range errs {
		wg.Go(func() { _, errs[i] = w.Svc.AuthenticateRequest(ctx, T, m) })
	}
	wg.Wait()
	must(t, errors.Join(errs...))
	if n := st.calls.Load(); n != 1 {
		t.Fatalf("%d proof records asked for, want 1", n)
	}
}

func TestAuthenticateWithoutARequestRefusesBoundTokens(t *testing.T) {
	w, _, ada := accessWorld(t)
	p, err := w.Svc.Authenticate(ctx, w.boundLogin(dpopKey(t)).AccessToken)
	wantNoPrincipal(t, p, err, "missing")

	p, err = w.Svc.Authenticate(ctx, w.login("ada@example.com").AccessToken)
	must(t, err)
	if p.UserID != ada.ID {
		t.Fatalf("got %+v", p)
	}
}

func TestUnboundTokenIsRefusedUnderTheDPoPScheme(t *testing.T) {
	w, st, _ := accessWorld(t)
	T := w.login("ada@example.com").AccessToken
	for name, m := range map[string]service.Meta{
		"no_proof":    apiCall(true),
		"valid_proof": apiCall(true, w.apiProof(dpopKey(t), "GET", apiURL, T)),
	} {
		t.Run(name, func(t *testing.T) {
			p, err := w.Svc.AuthenticateRequest(ctx, T, m)
			if p != nil {
				t.Fatalf("got %+v", p)
			}
			wantErr(t, err, domain.ErrInvalidToken)
		})
	}
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("%d proof records asked for", n)
	}
}

func TestIntrospectionReportsTheBinding(t *testing.T) {
	w, _, _ := accessWorld(t)
	key := dpopKey(t)
	introspect := func(token string) (*service.Introspection, string) {
		t.Helper()
		in, err := w.Svc.Introspect(ctx, w.app, token)
		must(t, err)
		raw, err := json.Marshal(in)
		must(t, err)
		return in, string(raw)
	}
	bound := func(token string) {
		t.Helper()
		in, raw := introspect(token)
		if !in.Active || in.Confirmation == nil || in.Confirmation.JKT != thumbprint(t, key) || in.TokenType != "DPoP" {
			t.Fatalf("got %s", raw)
		}
		if !strings.Contains(raw, `"cnf":{"jkt":"`+thumbprint(t, key)+`"}`) {
			t.Fatalf("no cnf in %s", raw)
		}
	}
	unbound := func(token string) {
		t.Helper()
		in, raw := introspect(token)
		if !in.Active || in.Confirmation != nil || in.TokenType != "Bearer" || strings.Contains(raw, "cnf") {
			t.Fatalf("got %s", raw)
		}
	}
	tok := w.boundLogin(key)
	bound(tok.AccessToken)
	unbound(w.login("ada@example.com").AccessToken)
	machine, err := w.Svc.ClientCredentials(ctx, w.app, w.proofMeta(key))
	must(t, err)
	bound(machine.AccessToken)
	machine, err = w.Svc.ClientCredentials(ctx, w.app, meta)
	must(t, err)
	unbound(machine.AccessToken)

	must(t, w.Svc.Logout(ctx, w.app, tok.RefreshToken, meta))
	if _, raw := introspect(tok.AccessToken); raw != `{"active":false}` {
		t.Fatalf("inactive answer = %s", raw)
	}
}
