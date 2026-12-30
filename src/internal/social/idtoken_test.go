package social

import (
	"testing"
	"time"
)

// A claim written twice has its last value, the checked ones included.
func TestOIDCDuplicateClaims(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := OIDCProvider{Issuer: "https://i.example", ClientID: "c"}
	const rest = `"iss":"https://i.example","aud":"c","exp":1800000060,"iat":1800000000,"nonce":"n","email":"a@example.com"`
	id, f := oidcIdentity([]byte(`{`+rest+`,"sub":"first","sub":"second"}`), p, "n", now)
	if f != nil || id.Subject != "second" {
		t.Fatalf("identity %+v, failure %v", id, f)
	}
	for member, reason := range map[string]string{
		`"iss":"https://other.example"`: "id_token_issuer",
		`"aud":"other"`:                 "id_token_audience",
		`"nonce":"other"`:               "nonce_mismatch",
		`"exp":1`:                       "id_token_expired",
	} {
		if _, f := oidcIdentity([]byte(`{`+rest+`,"sub":"s",`+member+`}`), p, "n", now); f == nil || f.Reason != reason {
			t.Errorf("%s last: failure %v, want %s", member, f, reason)
		}
	}
}
