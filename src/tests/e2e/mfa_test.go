package e2e

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"
)

// totpCode computes a code without Chabi's own code, as an authenticator app
// would (RFC 6238: HMAC-SHA-1, 30-second steps, six digits).
func totpCode(secret []byte, step int64) string {
	h := hmac.New(sha1.New, secret)
	_ = binary.Write(h, binary.BigEndian, step)
	sum := h.Sum(nil)
	at := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff)%1_000_000)
}

// totpStep returns the current step of the real clock, for a test that then
// uses the codes of the steps around it in order (step-1, step, step+1, or a
// later one last).
//
// About once in a million times, two steps in a row have the same six digits.
// Chabi then records the later step when the code is used, so the same digits
// are refused as "the next code": that is its replay rule, not a fault. These
// tests cannot move the servers' clock, so if two of the steps from step-1 to
// step+3 have the same digits, totpStep waits for the next step and looks
// again. For one repeated pair that wait is up to four steps (about two
// minutes), about once in a hundred thousand runs.
func totpStep(t *testing.T, secret []byte) int64 {
	t.Helper()
	step, ok := settledStep(secret, time.Now, time.Sleep)
	if !ok {
		t.Fatal("no TOTP step without repeated digits near it")
	}
	return step
}

// settledStep is totpStep with the clock passed in.
func settledStep(secret []byte, now func() time.Time, sleep func(time.Duration)) (int64, bool) {
	for range 20 {
		step := now().Unix() / 30
		seen, repeat := map[string]bool{}, false
		for s := step - 1; s <= step+3; s++ {
			code := totpCode(secret, s)
			repeat = repeat || seen[code]
			seen[code] = true
		}
		if !repeat {
			return step, true
		}
		sleep(time.Unix((step+1)*30, 0).Sub(now()))
	}
	return 0, false
}

// TestTOTPStepWaitsOutRepeatedDigits needs no server. With this secret, steps
// 58952688 and 58952689 have the same code.
func TestTOTPStepWaitsOutRepeatedDigits(t *testing.T) {
	secret, n := []byte("totp-collision-key08"), int64(58952688)
	if totpCode(secret, n) != totpCode(secret, n+1) {
		t.Fatalf("steps %d and %d do not have the same code", n, n+1)
	}
	run := func(start time.Time) (step int64, slept []time.Duration) {
		now := start
		step, ok := settledStep(secret, func() time.Time { return now },
			func(d time.Duration) { slept = append(slept, d); now = now.Add(d) })
		if !ok {
			t.Fatal("no step found")
		}
		return step, slept
	}
	// Steps n-3 and earlier use codes up to n at most: no wait.
	if step, slept := run(time.Unix((n-3)*30, 0)); step != n-3 || len(slept) != 0 {
		t.Fatalf("from step n-3: step n%+d after %v, want n-3 and no wait", step-n, slept)
	}
	// From n-2 a test could use the codes of n and n+1: wait until n+2.
	step, slept := run(time.Unix((n-2)*30+7, 0))
	if want := []time.Duration{23 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second}; step != n+2 || !slices.Equal(slept, want) {
		t.Fatalf("from step n-2: step n%+d after %v, want n+2 after %v", step-n, slept, want)
	}
}

// checkInstancesShareMFA checks that two servers act as one for MFA: each
// accepts what the other started, a code works once across both, and both
// count wrong codes together. The servers must share a database, issuer, admin
// key and CHABI_MFA_KEY. As in checkInstancesShareState, failures contain only
// the step, the server and a status code.
func checkInstancesShareMFA(t *testing.T, pa, pb *process, adminKey string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	A, B := instance{"A", pa}, instance{"B", pb}
	c := &apiClient{t: t, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()

	var tn struct{ ID string }
	slug := "mfa-" + randomHex(t, 6)
	c.want(ctx, "MFA setup: create the tenant on A", A, "POST", "/api/v1/tenants", adminKey,
		map[string]string{"slug": slug, "name": slug}, http.StatusCreated, &tn)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "MFA setup: create the application on A", A, "POST", "/api/v1/tenants/"+tn.ID+"/applications", adminKey,
		map[string]string{"name": "mfa-app", "type": "confidential"}, http.StatusCreated, &app)
	email, password := "u-"+randomHex(t, 6)+"@e2e.test", randomHex(t, 16)
	body := func(kv ...string) map[string]string {
		m := map[string]string{"client_id": app.ClientID, "client_secret": app.ClientSecret}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	var user struct{ ID string }
	c.want(ctx, "MFA setup: register on A", A, "POST", "/api/v1/auth/register", "",
		body("email", email, "password", password), http.StatusCreated, &user)
	var first tokenPair
	c.want(ctx, "MFA setup: sign in on A", A, "POST", "/api/v1/auth/login", "",
		body("email", email, "password", password), http.StatusOK, &first)

	// Three codes are accepted at any time: the previous, current and next
	// steps'. Using them in that order needs no waiting for a new step, but
	// there must be time left before the previous one stops working.
	if left := 30 - time.Now().Unix()%30; left < 12 {
		select {
		case <-ctx.Done():
			t.Fatal("MFA setup: timed out")
		case <-time.After(time.Duration(left) * time.Second):
		}
	}
	var setup struct{ Secret string }
	c.want(ctx, "MFA step 1: start setup on A", A, "POST", "/api/v1/users/me/mfa/totp", first.Access,
		map[string]string{"password": password}, http.StatusOK, &setup)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil || len(secret) != 20 {
		t.Fatal("MFA step 1: A returned no usable secret")
	}
	step := totpStep(t, secret)
	var codes struct {
		Recovery []string `json:"recovery_codes"`
	}
	c.want(ctx, "MFA step 1: confirm setup on B", B, "POST", "/api/v1/users/me/mfa/totp/confirm", first.Access,
		map[string]string{"mfa_code": totpCode(secret, step-1)}, http.StatusOK, &codes)
	if len(codes.Recovery) != 10 {
		t.Fatalf("MFA step 1: B returned %d recovery codes, want 10", len(codes.Recovery))
	}

	challenge := func(name string, on instance) string {
		t.Helper()
		status, raw, ok := c.send(ctx, on, "POST", "/api/v1/auth/login", "", body("email", email, "password", password))
		var out struct {
			Data  json.RawMessage
			Error struct {
				Code    string
				Details struct {
					Token string `json:"mfa_token"`
				}
			}
		}
		if !ok || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("%s: %s sent no readable response", name, on.name)
		}
		if status != http.StatusUnauthorized || out.Error.Code != "mfa_required" || out.Error.Details.Token == "" || out.Data != nil {
			t.Fatalf("%s: %s returned %d, want 401 with only an mfa_token", name, on.name, status)
		}
		return out.Error.Details.Token
	}
	// race sends one request for each code, all at once, to A and B in turn. It
	// returns how many requests got each status.
	race := func(token string, codes ...string) map[int]int {
		got, start := map[int]int{}, make(chan struct{})
		var mu sync.Mutex
		var wg sync.WaitGroup
		for i, code := range codes {
			wg.Go(func() {
				<-start
				status, _ := c.call(ctx, []instance{A, B}[i%2], "POST", "/api/v1/auth/login/mfa", "",
					body("mfa_token", token, "mfa_code", code), nil)
				mu.Lock()
				got[status]++
				mu.Unlock()
			})
		}
		close(start)
		wg.Wait()
		return got
	}
	once := func(name, code string, on instance) {
		t.Helper()
		if got := race(challenge(name, on), code, code); got[http.StatusOK] != 1 || got[http.StatusUnauthorized] != 1 {
			t.Fatalf("%s: one code sent to both servers returned %v, want one 200 and one 401", name, got)
		}
	}

	// Step 2: a code sent to both servers at once works on only one. Each
	// success clears the count of wrong codes, so these never lock the user.
	once("MFA step 2: app code", totpCode(secret, step), A)
	once("MFA step 2: next app code", totpCode(secret, step+1), B)
	for i, code := range codes.Recovery[:6] {
		once(fmt.Sprintf("MFA step 2: recovery code %d", i+1), code, []instance{A, B}[i%2])
	}
	// An mfa_token works once: with two different right codes, one sent to
	// each server at once, only one signs in. The loser's code is still
	// unused, and step 4 needs one.
	good := codes.Recovery[6:]
	unused := ""
	{
		token := challenge("MFA step 2: one token, two codes", A)
		pair := good[2:4]
		var statuses [2]int
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i, code := range pair {
			wg.Go(func() {
				<-start
				statuses[i], _ = c.call(ctx, []instance{A, B}[i], "POST", "/api/v1/auth/login/mfa", "",
					body("mfa_token", token, "mfa_code", code), nil)
			})
		}
		close(start)
		wg.Wait()
		switch statuses {
		case [2]int{http.StatusOK, http.StatusUnauthorized}:
			unused = pair[1]
		case [2]int{http.StatusUnauthorized, http.StatusOK}:
			unused = pair[0]
		default:
			t.Fatalf("MFA step 2: one token with two right codes returned %v, want one 200 and one 401", statuses)
		}
	}

	// Step 3: the servers count wrong codes together, even if they all arrive
	// at once. A success has just cleared the count, apart from at most one
	// failure from the last race. This success clears that too, and spends
	// its token, so the guesses use a new one.
	token := challenge("MFA step 3", A)
	c.want(ctx, "MFA step 3: clear the count", B, "POST", "/api/v1/auth/login/mfa", "",
		body("mfa_token", token, "mfa_code", good[0]), http.StatusOK, nil)
	token = challenge("MFA step 3: a new token", B)
	wrong := make([]string, 20)
	for i := range wrong {
		wrong[i] = "AAAA-AAAA-AAAA-AAAA" // well formed, but not one of the codes
	}
	if got := race(token, wrong...); got[http.StatusUnauthorized] != 5 || got[http.StatusLocked] != 15 {
		t.Fatalf("MFA step 3: 20 wrong codes returned %v, want five 401 and fifteen 423", got)
	}
	for _, on := range []instance{A, B} {
		c.want(ctx, "MFA step 3: a right code while locked", on, "POST", "/api/v1/auth/login/mfa", "",
			body("mfa_token", token, "mfa_code", good[1]), http.StatusLocked, nil)
	}
	userPath := "/api/v1/tenants/" + tn.ID + "/users/" + user.ID
	c.want(ctx, "MFA step 3: unlock on A", A, "POST", userPath+"/unlock", adminKey, nil, http.StatusOK, nil)
	c.want(ctx, "MFA step 3: the same code after the unlock", B, "POST", "/api/v1/auth/login/mfa", "",
		body("mfa_token", token, "mfa_code", good[1]), http.StatusOK, nil)

	// Step 4: a reset on one server applies on the other at once. The token
	// is new and the code unused, so only the reset can refuse them, and it
	// must be as invalid_mfa_token.
	token = challenge("MFA step 4", B)
	c.want(ctx, "MFA step 4: reset on A", A, "DELETE", userPath+"/mfa", adminKey, nil, http.StatusNoContent, nil)
	status, raw, ok := c.send(ctx, B, "POST", "/api/v1/auth/login/mfa", "", body("mfa_token", token, "mfa_code", unused))
	var refused struct {
		Error struct{ Code string }
	}
	if !ok || json.Unmarshal(raw, &refused) != nil || status != http.StatusUnauthorized || refused.Error.Code != "invalid_mfa_token" {
		t.Fatalf("MFA step 4: an mfa_token from before the reset returned %d %q, want 401 invalid_mfa_token", status, refused.Error.Code)
	}
	c.want(ctx, "MFA step 4: sign in with the password on B", B, "POST", "/api/v1/auth/login", "",
		body("email", email, "password", password), http.StatusOK, nil)
}
