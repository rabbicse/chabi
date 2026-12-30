package service_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

const proofURL = "https://id.test/api/v1/auth/login"

// proofStore counts the proof records asked for, and can fail or panic
// instead of writing one.
type proofStore struct {
	store.Store
	calls   atomic.Int64
	err     error
	panics  bool
	expires atomic.Pointer[time.Time]
}

func (p *proofStore) UseDPoPProof(ctx context.Context, id string, expiresAt time.Time) error {
	p.calls.Add(1)
	p.expires.Store(&expiresAt)
	// A database gives up when the request is cancelled.
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.panics {
		panic("store")
	}
	if p.err != nil {
		return p.err
	}
	return p.Store.UseDPoPProof(ctx, id, expiresAt)
}

func proofWorld(t *testing.T) (*world, *proofStore) {
	t.Helper()
	st := &proofStore{Store: memory.New()}
	return &world{Env: testutil.NewEnv(t, st, nil), t: t}, st
}

func dpopKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	return key
}

// rawProof signs a proof issued at the world's clock plus skew.
func (w *world) rawProof(key *ecdsa.PrivateKey, jti, method, url string, skew time.Duration) string {
	w.t.Helper()
	p, err := jwt.SignDPoP(key, jwt.DPoPClaims{ID: jti, Method: method, URL: url, IssuedAt: w.Clock.Now().Add(skew).Unix()})
	must(w.t, err)
	return p
}

func (w *world) proofFor(key *ecdsa.PrivateKey, method, url, accessToken string) *service.DPoP {
	w.t.Helper()
	c := jwt.DPoPClaims{ID: rand.Text(), Method: method, URL: url, IssuedAt: w.Clock.Now().Unix()}
	if accessToken != "" {
		c.AccessTokenHash = jwt.AccessTokenHash(accessToken)
	}
	p, err := jwt.SignDPoP(key, c)
	must(w.t, err)
	return service.NewDPoP([]string{p}, method, url, accessToken != "")
}

func oneProof(p string) *service.DPoP {
	return service.NewDPoP([]string{p}, "POST", proofURL, false)
}

func wantReason(t *testing.T, p *jwt.DPoPProof, err error, reason string) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || !errors.Is(err, domain.ErrInvalidDPoPProof) {
		t.Fatalf("got %v, want invalid_dpop_proof (%s)", err, reason)
	}
	if de.Kind != domain.KindUnauthenticated || de.Details["reason"] != reason {
		t.Fatalf("got kind %v reason %q, want unauthenticated %q", de.Kind, de.Details["reason"], reason)
	}
	if p != nil {
		t.Fatalf("a refused proof was returned: %+v", p)
	}
}

func TestProofReplayIsRefused(t *testing.T) {
	w, st := proofWorld(t)
	key := dpopKey(t)
	raw := w.rawProof(key, "one", "POST", proofURL, 0)

	p, err := w.Svc.ProofForTest(ctx, oneProof(raw))
	must(t, err)
	if p == nil || p.ID != "one" {
		t.Fatalf("got %+v", p)
	}
	// The record lasts as long as the proof could be accepted.
	if got, want := *st.expires.Load(), w.Clock.Now().Add(service.DPoPMaxAge+service.DPoPLeeway); !got.Equal(want) {
		t.Fatalf("record expires %v, want %v", got, want)
	}
	p, err = w.Svc.ProofForTest(ctx, oneProof(raw))
	wantReason(t, p, err, "replayed")

	// The same jti signed again is the same record, whatever it names.
	other := service.NewDPoP([]string{w.rawProof(key, "one", "GET", proofURL, time.Second)}, "GET", proofURL, false)
	p, err = w.Svc.ProofForTest(ctx, other)
	wantReason(t, p, err, "replayed")

	_, err = w.Svc.ProofForTest(ctx, oneProof(w.rawProof(key, "two", "POST", proofURL, 0)))
	must(t, err)
	// The key is part of the record: nobody can spend another client's jti.
	_, err = w.Svc.ProofForTest(ctx, oneProof(w.rawProof(dpopKey(t), "one", "POST", proofURL, 0)))
	must(t, err)

	// A proof at the far edge of the window stays refused while it is valid.
	early := w.rawProof(key, "early", "POST", proofURL, service.DPoPLeeway)
	_, err = w.Svc.ProofForTest(ctx, oneProof(early))
	must(t, err)
	w.Clock.Advance(service.DPoPMaxAge + service.DPoPLeeway)
	_, err = w.Store.DeleteExpired(ctx, w.Clock.Now())
	must(t, err)
	p, err = w.Svc.ProofForTest(ctx, oneProof(early))
	wantReason(t, p, err, "replayed")
}

// inParallel asks for the proof of d from 32 goroutines at once.
func inParallel(w *world, d *service.DPoP) (proofs [32]*jwt.DPoPProof, errs [32]error) {
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range proofs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			proofs[i], errs[i] = w.Svc.ProofForTest(ctx, d)
		}()
	}
	close(start)
	wg.Wait()
	return proofs, errs
}

func TestProofIsSpentOncePerRequest(t *testing.T) {
	w, st := proofWorld(t)
	proofs, errs := inParallel(w, w.proofFor(dpopKey(t), "POST", proofURL, ""))
	for i := range proofs {
		if errs[i] != nil || proofs[i] == nil || proofs[i] != proofs[0] {
			t.Fatalf("call %d: got %v, %v", i, proofs[i], errs[i])
		}
	}
	if n := st.calls.Load(); n != 1 {
		t.Fatalf("%d proof records asked for, want 1", n)
	}

	st.calls.Store(0)
	bad := service.NewDPoP([]string{"not a proof"}, "POST", proofURL, false)
	proofs, errs = inParallel(w, bad)
	for i := range proofs {
		wantReason(t, proofs[i], errs[i], "malformed")
		if errs[i] != errs[0] {
			t.Fatalf("call %d got another error", i)
		}
	}
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("%d proof records asked for by an invalid proof", n)
	}
}

// A panic under the first call must not leave "this request sent no proof"
// for the next one.
func TestProofCheckThatPanicsStaysRefused(t *testing.T) {
	w, st := proofWorld(t)
	st.panics = true
	d := w.proofFor(dpopKey(t), "POST", proofURL, "")
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected the store to panic")
			}
		}()
		w.Svc.ProofForTest(ctx, d)
	}()
	p, err := w.Svc.ProofForTest(ctx, d)
	if p != nil || err == nil {
		t.Fatalf("got %v, %v, want an error", p, err)
	}
}

func TestTwoProofsAreRefused(t *testing.T) {
	w, st := proofWorld(t)
	key := dpopKey(t)
	a := w.rawProof(key, "a", "POST", proofURL, 0)
	b := w.rawProof(key, "b", "POST", proofURL, 0)
	p, err := w.Svc.ProofForTest(ctx, service.NewDPoP([]string{a, b}, "POST", proofURL, false))
	wantReason(t, p, err, "malformed")
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("%d proof records asked for", n)
	}
	for _, raw := range []string{a, b} {
		_, err := w.Svc.ProofForTest(ctx, oneProof(raw))
		must(t, err)
	}
}

// withPart returns the proof with one of its three parts replaced.
func withPart(proof string, i int, part string) string {
	parts := strings.Split(proof, ".")
	parts[i] = part
	return strings.Join(parts, ".")
}

// withHeader returns the proof with its header changed by edit.
func withHeader(t *testing.T, proof string, edit func(map[string]any)) string {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(strings.Split(proof, ".")[0])
	must(t, err)
	var h map[string]any
	must(t, json.Unmarshal(b, &h))
	edit(h)
	b, err = json.Marshal(h)
	must(t, err)
	return withPart(proof, 0, base64.RawURLEncoding.EncodeToString(b))
}

func TestProofReasons(t *testing.T) {
	cases := []struct {
		name, reason string
		proof        func(w *world, key *ecdsa.PrivateKey) string
		wait         time.Duration
	}{
		{name: "malformed", reason: "malformed", proof: func(*world, *ecdsa.PrivateKey) string { return "nonsense" }},
		{name: "empty header value", reason: "malformed", proof: func(*world, *ecdsa.PrivateKey) string { return "" }},
		{name: "algorithm", reason: "algorithm", proof: func(w *world, k *ecdsa.PrivateKey) string {
			return withHeader(w.t, w.rawProof(k, "j", "POST", proofURL, 0), func(h map[string]any) { h["alg"] = "HS256" })
		}},
		{name: "key", reason: "key", proof: func(w *world, k *ecdsa.PrivateKey) string {
			return withHeader(w.t, w.rawProof(k, "j", "POST", proofURL, 0), func(h map[string]any) {
				h["jwk"].(map[string]any)["d"] = "AAAA"
			})
		}},
		{name: "signature", reason: "signature", proof: func(w *world, k *ecdsa.PrivateKey) string {
			return withPart(w.rawProof(k, "j", "POST", proofURL, 0), 2, base64.RawURLEncoding.EncodeToString(make([]byte, 64)))
		}},
		{name: "method", reason: "method", proof: func(w *world, k *ecdsa.PrivateKey) string {
			return w.rawProof(k, "j", "GET", proofURL, 0)
		}},
		{name: "url", reason: "url", proof: func(w *world, k *ecdsa.PrivateKey) string {
			return w.rawProof(k, "j", "POST", "https://id.test/other", 0)
		}},
		{name: "too old", reason: "time", wait: 61 * time.Second, proof: func(w *world, k *ecdsa.PrivateKey) string {
			return w.rawProof(k, "j", "POST", proofURL, 0)
		}},
		{name: "from the future", reason: "time", proof: func(w *world, k *ecdsa.PrivateKey) string {
			return w.rawProof(k, "j", "POST", proofURL, 11*time.Second)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w, st := proofWorld(t)
			w.t = t
			raw := c.proof(w, dpopKey(t))
			w.Clock.Advance(c.wait)
			p, err := w.Svc.ProofForTest(ctx, oneProof(raw))
			wantReason(t, p, err, c.reason)
			if n := st.calls.Load(); n != 0 {
				t.Fatalf("a refused proof was recorded")
			}
		})
	}
}

func TestNoProofIsNotAnError(t *testing.T) {
	w, st := proofWorld(t)
	for _, d := range []*service.DPoP{nil, service.NewDPoP(nil, "POST", proofURL, true)} {
		p, err := w.Svc.ProofForTest(ctx, d)
		if p != nil || err != nil {
			t.Fatalf("got %v, %v", p, err)
		}
		if d.Sent() {
			t.Fatal("Sent without a value")
		}
	}
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("%d proof records asked for", n)
	}
	var none *service.DPoP
	if none.Scheme() || !service.NewDPoP(nil, "POST", proofURL, true).Scheme() {
		t.Fatal("Scheme is wrong")
	}
}

func TestProofStoreFailureIsNotAProofError(t *testing.T) {
	w, st := proofWorld(t)
	st.err = errors.New("down")
	d := w.proofFor(dpopKey(t), "POST", proofURL, "")
	for range 2 {
		p, err := w.Svc.ProofForTest(ctx, d)
		if p != nil || !errors.Is(err, st.err) || errors.Is(err, domain.ErrInvalidDPoPProof) {
			t.Fatalf("got %v, %v, want the store's error", p, err)
		}
	}
}

// Verifying alone writes nothing, and passing it accepts nothing: only proof
// hands out a proof, and it records first.
func TestCheckingAProofWritesNothing(t *testing.T) {
	w, st := proofWorld(t)
	raw := w.rawProof(dpopKey(t), "one", "POST", proofURL, 0)
	d := oneProof(raw)
	for range 3 {
		must(t, w.Svc.CheckProofForTest(d))
	}
	if n := st.calls.Load(); n != 0 {
		t.Fatalf("verifying asked for %d proof records", n)
	}
	// Another request spends the proof first: having checked it is worth
	// nothing.
	_, err := w.Svc.ProofForTest(ctx, oneProof(raw))
	must(t, err)
	must(t, w.Svc.CheckProofForTest(d))
	p, err := w.Svc.ProofForTest(ctx, d)
	wantReason(t, p, err, "replayed")
	if n := st.calls.Load(); n != 2 {
		t.Fatalf("%d proof records asked for, want 2", n)
	}

	bad := oneProof("nonsense")
	wantReason(t, nil, w.Svc.CheckProofForTest(bad), "malformed")
	p, err = w.Svc.ProofForTest(ctx, bad)
	wantReason(t, p, err, "malformed")
	must(t, w.Svc.CheckProofForTest(nil))
	if n := st.calls.Load(); n != 2 {
		t.Fatalf("an invalid proof was recorded")
	}
}

// A request cancelled while its proof is recorded is refused, and stays so.
func TestProofRecordingOnACancelledContextStaysRefused(t *testing.T) {
	w, st := proofWorld(t)
	d := w.proofFor(dpopKey(t), "POST", proofURL, "")
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	p, err := w.Svc.ProofForTest(cancelled, d)
	if p != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, %v", p, err)
	}
	p, err = w.Svc.ProofForTest(ctx, d)
	if p != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("asked again: got %v, %v", p, err)
	}
	if n := st.calls.Load(); n != 1 {
		t.Fatalf("%d proof records asked for, want 1", n)
	}
}

// A refusal is logged once, with its reason and nothing of the proof.
func TestProofRefusalLog(t *testing.T) {
	var log bytes.Buffer
	clock := testutil.NewClock()
	svc, err := service.New(memory.New(), testutil.KeyRing(t), &mailer.Recorder{},
		service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, Clock: clock.Now},
		slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	must(t, err)
	w := &world{Env: &testutil.Env{Svc: svc, Clock: clock}, t: t}
	raw := w.rawProof(dpopKey(t), "secret-jti-value", "POST", proofURL, 0)

	_, err = svc.ProofForTest(ctx, oneProof(raw))
	must(t, err)
	d := oneProof(raw)
	d.RequestID = "req-42"
	for range 3 {
		p, err := svc.ProofForTest(ctx, d)
		wantReason(t, p, err, "replayed")
	}
	out := log.String()
	if strings.Count(out, "dpop proof refused") != 1 || !strings.Contains(out, "reason=replayed") || !strings.Contains(out, "level=INFO") ||
		!strings.Contains(out, "request_id=req-42") {
		t.Fatalf("unexpected log: %q", out)
	}
	for _, secret := range append(strings.Split(raw, "."), raw, "secret-jti-value") {
		if strings.Contains(out, secret) {
			t.Fatalf("the log holds part of the proof: %q", out)
		}
	}

	log.Reset()
	d = oneProof("nonsense")
	d.RequestID = "req-43"
	wantReason(t, nil, svc.CheckProofForTest(d), "malformed")
	_, err = svc.ProofForTest(ctx, d)
	wantReason(t, nil, err, "malformed")
	out = log.String()
	if strings.Count(out, "dpop proof refused") != 1 || !strings.Contains(out, "request_id=req-43") {
		t.Fatalf("unexpected log: %q", out)
	}
}
