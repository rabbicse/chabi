package service_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/jwt"
)

// Where DPoP meets the limit on the size of a token: the cnf claim counts.

// fillToken gives u roles with which an access token of w.app still fits as a
// bearer token, by fewer bytes than a cnf claim needs. The returned function
// takes the larger role away again.
func (w *world) fillToken(u *domain.User) (undo func()) {
	w.t.Helper()
	must(w.t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, w.role(u.TenantID, "r1", "a:b").ID, meta))
	parts := strings.Split(w.login(u.Email).AccessToken, ".")
	room := base64.RawURLEncoding.DecodedLen(jwt.MaxTokenBytes - len(parts[0]) - len(parts[2]) - 2)
	left := room - base64.RawURLEncoding.DecodedLen(len(parts[1])) - len(`,"r2"`)
	var names []string
	for left > 20 {
		// A name costs its length, two quotes and a comma.
		n := min(left-3, 90)
		name := fmt.Sprintf("fill%03d:", len(names))
		names = append(names, name+strings.Repeat("x", max(n-len(name), 1)))
		left -= n + 3
	}
	r := w.role(u.TenantID, "r2", names...)
	must(w.t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, r.ID, meta))
	return func() {
		w.t.Helper()
		must(w.t, w.Svc.UnassignRole(ctx, u.TenantID, u.ID, r.ID, meta))
	}
}

func metaWith(proof string) service.Meta {
	m := meta
	m.DPoP = oneProof(proof)
	return m
}

func sizedProofWorld(t *testing.T) (*world, *proofStore, *domain.User) {
	w, st := proofWorld(t)
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, st, w.register("ada@example.com")
}

func TestOversizeBoundTokenLoginOpensNothing(t *testing.T) {
	w, st, u := sizedProofWorld(t)
	undo := w.fillToken(u)
	sessions, signIns := w.sessionsOf(u.ID), w.events("user.login.succeeded")
	key := dpopKey(t)
	raw := w.rawProof(key, "one", "POST", proofURL, 0)

	tok, _, err := w.Svc.Login(ctx, w.app, u.Email, password, metaWith(raw))
	wantErr(t, err, domain.ErrTokenTooLarge)
	if tok != nil || w.sessionsOf(u.ID) != sessions || w.events("user.login.succeeded") != signIns {
		t.Fatal("a refused sign-in opened something")
	}
	if n := w.events("token.refused"); n != 1 {
		t.Fatalf("%d token.refused events, want 1", n)
	}
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("the refused sign-in recorded %d proofs", n)
	}
	// The same grants fit without cnf.
	w.wantBearer(w.login(u.Email))

	undo()
	tok, _, err = w.Svc.Login(ctx, w.app, u.Email, password, metaWith(raw))
	must(t, err)
	w.wantBound(w.app, tok, key)
}

func TestOversizeBoundTokenRefreshKeepsTheRefreshToken(t *testing.T) {
	w, st, u := sizedProofWorld(t)
	first, second := w.login(u.Email).RefreshToken, w.login(u.Email).RefreshToken
	undo := w.fillToken(u)
	key := dpopKey(t)
	raw := w.rawProof(key, "one", "POST", proofURL, 0)

	for range 2 {
		tok, err := w.Svc.Refresh(ctx, w.app, first, metaWith(raw))
		wantErr(t, err, domain.ErrTokenTooLarge)
		if tok != nil || w.storedRefresh(first).UsedAt != nil {
			t.Fatal("a refused refresh issued tokens or spent the token")
		}
	}
	if w.events("token.reuse_detected") != 0 || w.events("token.refused") != 2 || st.calls.Load() != 0 {
		t.Fatalf("%d reuses, %d refusals, %d proofs recorded",
			w.events("token.reuse_detected"), w.events("token.refused"), st.calls.Load())
	}
	// The same grants fit without cnf.
	tok, err := w.Svc.Refresh(ctx, w.app, second, meta)
	must(t, err)
	w.wantBearer(tok)

	undo()
	tok, err = w.Svc.Refresh(ctx, w.app, first, metaWith(raw))
	must(t, err)
	w.wantBound(w.app, tok, key)
}

// Whoever holds a bound refresh token without its key learns nothing about
// the size of the user's token.
func TestProofIsCheckedBeforeTheSizeAtRefresh(t *testing.T) {
	w, _, u := sizedProofWorld(t)
	app := w.publicDPoPApp()
	key := dpopKey(t)
	first, _, err := w.Svc.Login(ctx, app, u.Email, password, w.proofMeta(key))
	must(t, err)
	w.fillToken(u)

	tok, err := w.Svc.Refresh(ctx, app, first.RefreshToken, meta)
	wantNoTokens(t, tok, err, "missing")
	tok, err = w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(dpopKey(t)))
	wantNoTokens(t, tok, err, "key_mismatch")
	if n := w.events("token.refused"); n != 0 {
		t.Fatalf("%d token.refused events", n)
	}
	_, err = w.Svc.Refresh(ctx, app, first.RefreshToken, w.proofMeta(key))
	wantErr(t, err, domain.ErrTokenTooLarge)
	if w.storedRefresh(first.RefreshToken).UsedAt != nil {
		t.Fatal("a refused refresh spent the token")
	}
}

// Nothing says at the authorization that the exchange will carry a proof,
// unless the application requires one: then no code is issued.
func TestOversizeBoundTokenCodeExchange(t *testing.T) {
	w, _, u := sizedProofWorld(t)
	app := w.codeApp()
	w.fillToken(u)
	active := func() int {
		t.Helper()
		list, _, err := w.Store.ListSessions(ctx, u.TenantID, store.SessionFilter{UserID: u.ID, ActiveOnly: true, Now: w.Clock.Now()}, store.Page{})
		must(t, err)
		return len(list)
	}
	before := active()

	code, verifier := w.authCode(app, u.Email)
	tok, _, err := w.Svc.ExchangeCode(ctx, app, code, oauthCallback, verifier, w.proofMeta(dpopKey(t)))
	wantErr(t, err, domain.ErrTokenTooLarge)
	if tok != nil || active() != before {
		t.Fatal("a refused exchange left its session open")
	}

	w.requireDPoP(app, true)
	req, _ := authRequest(app)
	_, err = w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if active() != before {
		t.Fatal("a refused authorization left a session")
	}
}
