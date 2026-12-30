package chabi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestTheChallengeIsTheVerifiersSHA256(t *testing.T) {
	// The pair of RFC 7636, appendix B.
	if got := challengeOf(NewSecret("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")); got != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Errorf("the challenge of the RFC's verifier is %q", got)
	}
	seen := map[string]bool{}
	for range 1000 {
		pair := NewPKCE()
		verifier := pair.Verifier.Reveal()
		if len(verifier) != 43 || strings.Trim(verifier, base64URLAlphabet) != "" {
			t.Fatalf("a verifier is not 43 characters of base64url: it has %d", len(verifier))
		}
		sum := sha256.Sum256([]byte(verifier))
		if pair.Challenge != base64.RawURLEncoding.EncodeToString(sum[:]) || pair.Method != "S256" {
			t.Fatalf("the challenge %q or the method %q is wrong", pair.Challenge, pair.Method)
		}
		seen[verifier] = true
	}
	if len(seen) != 1000 {
		t.Errorf("%d different verifiers of 1000", len(seen))
	}

	// A server keeps the pair until the user is back.
	pair := NewPKCE()
	encoded, err := json.Marshal(pair)
	if err != nil {
		t.Fatal(err)
	}
	var back PKCE
	if err := json.Unmarshal(encoded, &back); err != nil || back.Verifier.Reveal() != pair.Verifier.Reveal() || back.Challenge != pair.Challenge || back.Method != pair.Method {
		t.Errorf("a pair did not survive json.Marshal and json.Unmarshal: %v", err)
	}
}

func TestRandomTokensHaveTheirLength(t *testing.T) {
	for _, n := range []int{16, 32, 33} {
		text, other := randomToken(n).Reveal(), randomToken(n).Reveal()
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(text)
		if err != nil || len(decoded) != n || text == other {
			t.Errorf("%d bytes gave %d (%v), or the same twice", n, len(decoded), err)
		}
	}
}

func TestSameStringComparesAllOfBoth(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"", "", true}, {"state", "state", true}, {"state", "State", false}, {"state", "stat", false}, {"stat", "state", false},
		{"state", "", false}, {"", "state", false}, {"xtate", "state", false}, {"\u00e9", "e", false},
	} {
		if sameString(c.a, c.b) != c.same {
			t.Errorf("sameString(%q, %q) is not %v", c.a, c.b, c.same)
		}
	}
}

func TestTheSourceUsesCryptoRand(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	imports := map[string][]string{}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			imports[path] = append(imports[path], entry.Name())
		}
	}
	for _, path := range []string{"math/rand", "math/rand/v2"} {
		if files := imports[path]; files != nil {
			t.Errorf("%s is imported by %v", path, files)
		}
	}
	// The files were read: this is where the random values come from.
	if files := strings.Join(imports["crypto/rand"], " "); !strings.Contains(files, "pkce.go") {
		t.Errorf("crypto/rand is imported by %q, and not by pkce.go", files)
	}
}
