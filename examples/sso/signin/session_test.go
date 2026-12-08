package signin

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	s := NewSessions(time.Now)
	rec := httptest.NewRecorder()
	b := s.Start(rec)
	oldReq := cookieReq(rec)
	id := s.AddRequest(b, &Pending{Params: url.Values{"a": {"1"}}})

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
	if _, ok := got.Requests[id]; !ok {
		t.Fatal("pending requests lost")
	}
}

func TestEndRemovesSession(t *testing.T) {
	s := NewSessions(time.Now)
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
	s := NewSessions(func() time.Time { return now })
	b := s.Start(httptest.NewRecorder())
	id := s.AddRequest(b, &Pending{})
	if _, ok := s.TakeRequest(b, id); !ok {
		t.Fatal("first take failed")
	}
	if _, ok := s.TakeRequest(b, id); ok {
		t.Fatal("second take succeeded")
	}
	id = s.AddRequest(b, &Pending{})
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
