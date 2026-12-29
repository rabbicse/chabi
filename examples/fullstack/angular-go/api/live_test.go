package main

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"example.com/chabi-fullstack-angular-go/chabi"
)

// TestLive runs the backend's Chabi client against a real Chabi on every
// transport. It needs:
//
//	CHABI_EXAMPLE_LIVE_URL          Chabi's HTTP base URL, e.g. http://127.0.0.1:8080
//	CHABI_EXAMPLE_LIVE_GRPC_TARGET  Chabi's gRPC listener (default 127.0.0.1:9090)
//	CHABI_CLIENT_ID, CHABI_CLIENT_SECRET   a confidential application; read from
//	                                examples/.env (examples/setup.sh writes it) when unset
//
// Chabi must trust X-Forwarded-For (CHABI_TRUST_PROXY_HEADERS=true), as
// contract/run-stack.sh chabi-only starts it. Without CHABI_EXAMPLE_LIVE_URL
// the test is skipped; with CHABI_EXAMPLE_REQUIRE_LIVE=1 it fails instead, so
// a run that must reach Chabi never passes by skipping.
func TestLive(t *testing.T) {
	base := strings.TrimRight(os.Getenv("CHABI_EXAMPLE_LIVE_URL"), "/")
	if base == "" {
		if os.Getenv("CHABI_EXAMPLE_REQUIRE_LIVE") == "1" {
			t.Fatal("CHABI_EXAMPLE_REQUIRE_LIVE=1 but CHABI_EXAMPLE_LIVE_URL is not set")
		}
		t.Skip("set CHABI_EXAMPLE_LIVE_URL to run against a real Chabi")
	}
	target := os.Getenv("CHABI_EXAMPLE_LIVE_GRPC_TARGET")
	if target == "" {
		target = "127.0.0.1:9090"
	}
	id, secret := liveCredentials(t)

	for _, transport := range []string{"rest", "graphql", "grpc"} {
		t.Run(transport, func(t *testing.T) {
			c, err := chabi.New(chabi.Config{Transport: transport, URL: base, ClientID: id, ClientSecret: secret,
				GRPCTarget: target, Stack: stackID})
			if err != nil {
				t.Fatal(err)
			}
			l := &live{t: t, c: c, transport: transport}
			t.Run("SignUpSignIn", func(t *testing.T) { l.with(t).signUpSignIn() })
			t.Run("MFA", func(t *testing.T) { l.with(t).mfa() })
			t.Run("RefreshRotation", func(t *testing.T) { l.with(t).refreshRotation() })
			t.Run("Sessions", func(t *testing.T) { l.with(t).sessions() })
			t.Run("Logout", func(t *testing.T) { l.with(t).logout() })
		})
	}
}

type live struct {
	t         *testing.T
	c         chabi.Client
	transport string
}

func (l *live) with(t *testing.T) *live { return &live{t: t, c: l.c, transport: l.transport} }

// browser is the ClientMeta of one made-up browser on this transport.
func (l *live) browser(n int) chabi.ClientMeta {
	return chabi.ClientMeta{UserAgent: fmt.Sprintf("LiveTest/%s-%d", l.transport, n), ForwardedFor: fmt.Sprintf("203.0.113.%d", n)}
}

func (l *live) ctx(m chabi.ClientMeta) context.Context {
	return chabi.WithMeta(context.Background(), m)
}

// user registers a new account and signs it in.
func (l *live) user(scenario string) (email, password string, u chabi.User, tok chabi.Tokens) {
	l.t.Helper()
	email = fmt.Sprintf("live-%s-%s-%s@example.com", l.transport, strings.ToLower(scenario), randomHex(l.t))
	password = "correct horse battery " + randomHex(l.t)
	m := l.browser(1)
	u, err := l.c.Register(l.ctx(m), chabi.Register{Email: email, Password: password, Name: "Live " + scenario})
	if err != nil {
		l.t.Fatalf("Register: %v", err)
	}
	if u.ID == "" {
		l.t.Fatal("Register returned no user ID")
	}
	tok, err = l.c.Login(l.ctx(m), email, password, m)
	if err != nil {
		l.t.Fatalf("Login: %v", err)
	}
	return email, password, u, tok
}

func (l *live) wantError(err error, code string, status int) *chabi.Error {
	l.t.Helper()
	var e *chabi.Error
	if !errors.As(err, &e) {
		l.t.Fatalf("got %v, want %s", err, code)
	}
	if e.Code != code || e.Status != status {
		l.t.Fatalf("got %s %d (%s), want %s %d", e.Code, e.Status, e.Message, code, status)
	}
	return e
}

func (l *live) signUpSignIn() {
	t := l.t
	email, password, u, tok := l.user("SignUpSignIn")
	if tok.AccessToken == "" || tok.RefreshToken == "" || tok.ExpiresIn <= 0 || tok.RefreshExpiresIn <= 0 || tok.SessionID == "" {
		t.Fatalf("incomplete tokens: expires_in %d refresh_expires_in %d session %q", tok.ExpiresIn, tok.RefreshExpiresIn, tok.SessionID)
	}
	m := l.browser(1)
	p, err := l.c.Me(l.ctx(m), tok.AccessToken)
	if err != nil {
		t.Fatalf("Me: %v", err)
	}
	if p.Sub != u.ID || p.Email != email || p.Name != "Live SignUpSignIn" {
		t.Errorf("Me = %+v, want %s %s", p, u.ID, email)
	}
	in, err := l.c.Introspect(l.ctx(m), tok.AccessToken)
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if !in.Active || in.Sub != u.ID || in.Email != email || in.SessionID != tok.SessionID {
		t.Errorf("Introspect = %+v", in)
	}
	_, err = l.c.Login(l.ctx(m), email, password+"x", m)
	l.wantError(err, "invalid_credentials", 401)
	_, err = l.c.Register(l.ctx(m), chabi.Register{Email: "not-an-address", Password: password})
	if e := l.wantError(err, "validation_failed", 400); e.Details["email"] == "" {
		t.Errorf("validation_failed details %v do not name email", e.Details)
	}
}

func (l *live) mfa() {
	t := l.t
	email, password, _, tok := l.user("MFA")
	m := l.browser(2)
	st, err := l.c.MFA(l.ctx(m), tok.AccessToken)
	if err != nil || st.Enabled {
		t.Fatalf("MFA before = %+v, %v", st, err)
	}
	setup, err := l.c.BeginTOTP(l.ctx(m), tok.AccessToken, password)
	if err != nil {
		t.Fatalf("BeginTOTP: %v", err)
	}
	if setup.Secret == "" || !strings.HasPrefix(setup.OTPAuthURI, "otpauth://totp/") {
		t.Fatalf("BeginTOTP returned no secret or URI")
	}
	code, err := totpNow(setup.OTPAuthURI, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	recovery, err := l.c.ConfirmTOTP(l.ctx(m), tok.AccessToken, code)
	if err != nil {
		t.Fatalf("ConfirmTOTP: %v", err)
	}
	if len(recovery) != 10 {
		t.Fatalf("%d recovery codes, want 10", len(recovery))
	}
	if st, err := l.c.MFA(l.ctx(m), tok.AccessToken); err != nil || !st.Enabled || st.RecoveryCodesLeft != 10 {
		t.Fatalf("MFA after = %+v, %v", st, err)
	}

	_, err = l.c.Login(l.ctx(m), email, password, m)
	e := l.wantError(err, "mfa_required", 401)
	if e.Details["mfa_token"] == "" {
		t.Fatal("mfa_required without mfa_token")
	}
	if n, err := strconv.Atoi(e.Details["expires_in"]); err != nil || n <= 0 {
		t.Errorf("mfa_required expires_in %q", e.Details["expires_in"])
	}
	// A recovery code, so the test never depends on the authenticator's
	// time step (a TOTP code is accepted once per step).
	tok2, err := l.c.LoginMFA(l.ctx(m), e.Details["mfa_token"], recovery[0], m)
	if err != nil {
		t.Fatalf("LoginMFA: %v", err)
	}
	if tok2.AccessToken == "" || tok2.RefreshToken == "" || tok2.SessionID == "" || tok2.SessionID == tok.SessionID {
		t.Errorf("LoginMFA tokens incomplete or the old session")
	}
	if st, err := l.c.MFA(l.ctx(m), tok2.AccessToken); err != nil || st.RecoveryCodesLeft != 9 {
		t.Errorf("after a recovery code: %+v, %v", st, err)
	}
	// The mfa_token works once: after a success it is spent, even with a
	// code that has not been used.
	_, err = l.c.LoginMFA(l.ctx(m), e.Details["mfa_token"], recovery[1], m)
	l.wantError(err, "invalid_mfa_token", 401)
	// A recovery code works once too: a fresh mfa_token with the used code.
	_, err = l.c.Login(l.ctx(m), email, password, m)
	e = l.wantError(err, "mfa_required", 401)
	_, err = l.c.LoginMFA(l.ctx(m), e.Details["mfa_token"], recovery[0], m)
	l.wantError(err, "invalid_mfa_code", 401)
	_, err = l.c.LoginMFA(l.ctx(m), "not-an-mfa-token", recovery[1], m)
	l.wantError(err, "invalid_mfa_token", 401)
}

func (l *live) refreshRotation() {
	t := l.t
	_, _, _, t1 := l.user("RefreshRotation")
	m := l.browser(3)
	t2, err := l.c.Refresh(l.ctx(m), t1.RefreshToken, m)
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if t2.RefreshToken == "" || t2.RefreshToken == t1.RefreshToken || t2.SessionID != t1.SessionID || t2.ExpiresIn <= 0 {
		t.Fatalf("Refresh did not rotate within the session")
	}
	if _, err := l.c.Me(l.ctx(m), t2.AccessToken); err != nil {
		t.Errorf("Me with the new access token: %v", err)
	}
	_, err = l.c.Refresh(l.ctx(m), t1.RefreshToken, m)
	l.wantError(err, "refresh_token_reused", 401)
	// Reuse ends the session: its newest refresh token stops working too.
	_, err = l.c.Refresh(l.ctx(m), t2.RefreshToken, m)
	var e *chabi.Error
	if !errors.As(err, &e) || e.Status != 401 {
		t.Errorf("the session's newest refresh token after reuse: %v", err)
	}
}

func (l *live) sessions() {
	t := l.t
	email, password, _, t1 := l.user("Sessions") // browser 1
	m4 := l.browser(4)
	t4, err := l.c.Login(l.ctx(m4), email, password, m4)
	if err != nil {
		t.Fatalf("second Login: %v", err)
	}
	list, err := l.c.Sessions(l.ctx(m4), t4.AccessToken)
	if err != nil {
		t.Fatalf("Sessions: %v", err)
	}
	byID := map[string]chabi.Session{}
	for _, s := range list {
		byID[s.ID] = s
	}
	for _, c := range []struct {
		tok chabi.Tokens
		m   chabi.ClientMeta
	}{{t1, l.browser(1)}, {t4, m4}} {
		s, ok := byID[c.tok.SessionID]
		if !ok {
			t.Fatalf("session %s not listed", c.tok.SessionID)
		}
		if s.IP != c.m.ForwardedFor {
			t.Errorf("session IP %q, want the forwarded %q", s.IP, c.m.ForwardedFor)
		}
		// gRPC carries the channel's user agent, not the browser's
		// (CONTRACT.md section 4.4).
		if l.transport == "grpc" {
			if !strings.HasPrefix(s.UserAgent, "chabi-example/"+stackID) {
				t.Errorf("session user agent %q, want the channel's chabi-example/%s", s.UserAgent, stackID)
			}
		} else if s.UserAgent != c.m.UserAgent {
			t.Errorf("session user agent %q, want %q", s.UserAgent, c.m.UserAgent)
		}
		if s.CreatedAt.IsZero() || time.Since(s.CreatedAt) > time.Hour || time.Until(s.CreatedAt) > time.Minute {
			t.Errorf("session created_at %v", s.CreatedAt)
		}
	}
	if err := l.c.RevokeSession(l.ctx(m4), t4.AccessToken, t1.SessionID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	list, err = l.c.Sessions(l.ctx(m4), t4.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range list {
		if s.ID == t1.SessionID {
			t.Error("the ended session is still listed")
		}
	}
	_, err = l.c.Refresh(l.ctx(l.browser(1)), t1.RefreshToken, l.browser(1))
	if e := new(chabi.Error); !errors.As(err, &e) || e.Status != 401 {
		t.Errorf("refresh in the ended session: %v", err)
	}
	err = l.c.RevokeSession(l.ctx(m4), t4.AccessToken, "00000000-0000-4000-8000-000000000000")
	l.wantError(err, "not_found", 404)
}

func (l *live) logout() {
	t := l.t
	_, _, _, tok := l.user("Logout")
	m := l.browser(5)
	if err := l.c.Logout(l.ctx(m), tok.RefreshToken, m); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	_, err := l.c.Refresh(l.ctx(m), tok.RefreshToken, m)
	if e := new(chabi.Error); !errors.As(err, &e) || e.Status != 401 {
		t.Errorf("refresh after Logout: %v", err)
	}
	in, err := l.c.Introspect(l.ctx(m), tok.AccessToken)
	if err != nil {
		t.Fatalf("Introspect: %v", err)
	}
	if in.Active {
		t.Error("the access token of a signed-out session is still active")
	}
}

// liveCredentials reads the application from the environment, or from
// examples/.env.
func liveCredentials(t *testing.T) (id, secret string) {
	id, secret = os.Getenv("CHABI_CLIENT_ID"), os.Getenv("CHABI_CLIENT_SECRET")
	if id != "" && secret != "" {
		return id, secret
	}
	f, err := os.Open("../../../.env")
	if err != nil {
		t.Fatalf("set CHABI_CLIENT_ID and CHABI_CLIENT_SECRET, or run examples/setup.sh: %v", err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		switch k {
		case "CHABI_CLIENT_ID":
			id = v
		case "CHABI_CLIENT_SECRET":
			secret = v
		}
	}
	if id == "" || secret == "" {
		t.Fatal("examples/.env has no CHABI_CLIENT_ID or CHABI_CLIENT_SECRET")
	}
	return id, secret
}

func randomHex(t *testing.T) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", b)
}

// totpNow is the RFC 6238 code for the otpauth:// URI at time now.
func totpNow(uri string, now time.Time) (string, error) {
	u, err := url.Parse(uri)
	if err != nil {
		return "", err
	}
	q := u.Query()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(q.Get("secret"), "=")))
	if err != nil {
		return "", fmt.Errorf("otpauth secret: %w", err)
	}
	digits, period := 6, 30
	if d := q.Get("digits"); d != "" {
		if digits, err = strconv.Atoi(d); err != nil {
			return "", err
		}
	}
	if p := q.Get("period"); p != "" {
		if period, err = strconv.Atoi(p); err != nil {
			return "", err
		}
	}
	newHash := map[string]func() hash.Hash{"": sha1.New, "SHA1": sha1.New, "SHA256": sha256.New, "SHA512": sha512.New}[strings.ToUpper(q.Get("algorithm"))]
	if newHash == nil {
		return "", fmt.Errorf("otpauth algorithm %q", q.Get("algorithm"))
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(now.Unix()/int64(period)))
	mac := hmac.New(newHash, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, n%mod), nil
}
