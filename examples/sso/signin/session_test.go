package signin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

func cookieReq(rec *httptest.ResponseRecorder) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	for _, c := range rec.Result().Cookies() {
		r.AddCookie(c)
	}
	return r
}

func TestRotateChangesID(t *testing.T) {
	s := NewSessions(time.Now, "")
	rec := httptest.NewRecorder()
	b := s.Start(rec)
	oldReq := cookieReq(rec)
	id, _ := s.AddRequest(b, &Pending{Params: url.Values{"a": {"1"}}})

	rec2 := httptest.NewRecorder()
	nb := s.Rotate(rec2, b)
	if nb.ID == b.ID {
		t.Fatal("ID did not change")
	}
	if s.Get(oldReq) != nil {
		t.Fatal("old cookie still works")
	}
	got := s.Get(cookieReq(rec2))
	if got == nil || got.ID != nb.ID {
		t.Fatal("new cookie not found")
	}
	if !s.HasRequest(got, id) {
		t.Fatal("pending requests lost")
	}
}

func TestEndRemovesSession(t *testing.T) {
	s := NewSessions(time.Now, "")
	rec := httptest.NewRecorder()
	b := s.Start(rec)
	req := cookieReq(rec)
	s.End(httptest.NewRecorder(), b)
	if s.Get(req) != nil {
		t.Fatal("session survived End")
	}
}

func TestPendingSingleUseAndExpiry(t *testing.T) {
	now := time.Now()
	s := NewSessions(func() time.Time { return now }, "")
	b := s.Start(httptest.NewRecorder())
	id, _ := s.AddRequest(b, &Pending{})
	if _, ok := s.TakeRequest(b, id); !ok {
		t.Fatal("first take failed")
	}
	if _, ok := s.TakeRequest(b, id); ok {
		t.Fatal("second take succeeded")
	}
	id, _ = s.AddRequest(b, &Pending{})
	now = now.Add(10*time.Minute + time.Second)
	if _, ok := s.TakeRequest(b, id); ok {
		t.Fatal("expired request taken")
	}
}

func TestSealerRoundTripAndTamper(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	sl, err := NewSealer(key)
	if err != nil {
		t.Fatal(err)
	}
	const tok = "secret-token-value"
	sealed := sl.Seal(tok)
	got, err := sl.Open(sealed)
	if err != nil || got != tok {
		t.Fatalf("round trip: %q %v", got, err)
	}
	if bytes.Contains(sealed, []byte(tok)) {
		t.Fatal("sealed bytes contain plaintext")
	}
	sealed[len(sealed)-1] ^= 1
	if _, err := sl.Open(sealed); err == nil {
		t.Fatal("tampered bytes opened")
	}
	if _, err := NewSealer(make([]byte, 16)); err == nil {
		t.Fatal("16-byte key accepted")
	}
}

func TestStaleBrowserAfterRotate(t *testing.T) {
	s := NewSessions(time.Now, "")
	b := s.Start(httptest.NewRecorder())
	id, _ := s.AddRequest(b, &Pending{})
	nb := s.Rotate(httptest.NewRecorder(), b)
	if _, ok := s.TakeRequest(b, id); ok {
		t.Fatal("stale browser took a request")
	}
	if _, err := s.AddRequest(b, &Pending{}); err == nil {
		t.Fatal("stale browser added a request")
	}
	if s.SetAccount(b, &Account{Email: "x"}) || s.Account(b) != nil {
		t.Fatal("stale browser touched the account")
	}
	if s.Rotate(httptest.NewRecorder(), b) != nil {
		t.Fatal("stale browser rotated")
	}
	if _, ok := s.TakeRequest(nb, id); !ok {
		t.Fatal("new browser lost the request")
	}
}

func TestIdleExpiry(t *testing.T) {
	now := time.Now()
	s := NewSessions(func() time.Time { return now }, "")
	rec := httptest.NewRecorder()
	s.Start(rec)
	req := cookieReq(rec)
	now = now.Add(IdleLife - time.Minute)
	if s.Get(req) == nil {
		t.Fatal("session expired early")
	}
	now = now.Add(IdleLife - time.Minute) // idle clock restarted by the Get
	if s.Get(req) == nil {
		t.Fatal("use did not extend the session")
	}
	now = now.Add(IdleLife + time.Second)
	if s.Get(req) != nil {
		t.Fatal("idle session still valid")
	}
	if len(s.m) != 0 {
		t.Fatal("expired session not removed")
	}
}

func TestStartDropsIdleSessions(t *testing.T) {
	now := time.Now()
	s := NewSessions(func() time.Time { return now }, "")
	s.Start(httptest.NewRecorder())
	now = now.Add(IdleLife + time.Second)
	s.Start(httptest.NewRecorder())
	if len(s.m) != 1 {
		t.Fatalf("%d sessions kept", len(s.m))
	}
}

func TestPendingCapAndSweep(t *testing.T) {
	now := time.Now()
	s := NewSessions(func() time.Time { return now }, "")
	b := s.Start(httptest.NewRecorder())
	first, _ := s.AddRequest(b, &Pending{})
	for i := 0; i < MaxPending; i++ {
		now = now.Add(time.Second)
		s.AddRequest(b, &Pending{})
	}
	if s.HasRequest(b, first) {
		t.Fatal("oldest request kept past the cap")
	}
	if len(b.requests) != MaxPending {
		t.Fatalf("%d pending", len(b.requests))
	}
	now = now.Add(PendingLife + time.Minute)
	s.AddRequest(b, &Pending{})
	if len(b.requests) != 1 {
		t.Fatalf("expired requests kept: %d", len(b.requests))
	}
}

func TestCookieNameConfigured(t *testing.T) {
	s := NewSessions(time.Now, "__Host-other")
	rec := httptest.NewRecorder()
	s.Start(rec)
	if c := rec.Result().Cookies(); len(c) != 1 || c[0].Name != "__Host-other" {
		t.Fatalf("cookies %v", c)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("name without __Host- accepted")
		}
	}()
	NewSessions(time.Now, "signin")
}

func TestConcurrentBrowserUse(t *testing.T) {
	s := NewSessions(time.Now, "")
	b := s.Start(httptest.NewRecorder())
	var mu sync.Mutex // guards cur, the caller's view of the latest Browser
	cur := b
	latest := func() *Browser { mu.Lock(); defer mu.Unlock(); return cur }
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				x := latest()
				id, err := s.AddRequest(x, &Pending{})
				if err == nil {
					s.TakeRequest(x, id)
				}
				s.SetAccount(x, &Account{Email: "a"})
				s.Account(x)
				if j%20 == 0 {
					mu.Lock()
					if nb := s.Rotate(httptest.NewRecorder(), cur); nb != nil {
						cur = nb
					}
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
}
