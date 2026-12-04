package socialtest_test

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

func TestFakeConcurrentCounters(t *testing.T) {
	f := socialtest.New(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, _ := http.NewRequest(http.MethodGet, f.Endpoints.GoogleJWKS, nil)
			req.Header.Set("User-Agent", "chabi")
			resp, err := http.DefaultClient.Do(req)
			if err == nil {
				resp.Body.Close()
			}
			post, _ := http.NewRequest(http.MethodPost, f.Endpoints.GitHubToken, strings.NewReader(url.Values{"code": {"x"}}.Encode()))
			post.Header.Set("User-Agent", "chabi")
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if resp, err := http.DefaultClient.Do(post); err == nil {
				resp.Body.Close()
			}
			_ = f.JWKSFetches()
			_ = f.TokenRequests()
		}()
	}
	wg.Wait()
	if f.JWKSFetches() != 20 || len(f.TokenRequests()) != 20 {
		t.Fatalf("fetches=%d requests=%d", f.JWKSFetches(), len(f.TokenRequests()))
	}
}

func TestFakeRotateKeyServesOnlyTheNewKey(t *testing.T) {
	f := socialtest.New(t)
	if kid := f.RotateKey(); kid == "k1" || kid == "" {
		t.Fatalf("kid = %q", kid)
	}
	req, _ := http.NewRequest(http.MethodGet, f.Endpoints.GoogleJWKS, nil)
	req.Header.Set("User-Agent", "chabi")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if strings.Contains(b.String(), `"k1"`) || !strings.Contains(b.String(), `"k2"`) {
		t.Fatalf("jwks = %s", b.String())
	}
	_ = time.Now
}
