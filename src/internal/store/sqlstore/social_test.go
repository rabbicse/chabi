package sqlstore

import (
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// TestProviderJSONFitsItsMySQLColumns needs no server. A claim name may hold
// any printable ASCII and a scope most of it, so the longest lists the service
// accepts must fit the columns of migration 0013 as they are written.
func TestProviderJSONFitsItsMySQLColumns(t *testing.T) {
	name := strings.Repeat(`"\`, 32)
	mapping := providerJSON(domain.ClaimMapping{Email: name, EmailVerified: name, Name: name})
	if len(mapping) > 512 {
		t.Errorf("claim_mapping takes %d characters, the column holds 512", len(mapping))
	}
	var scopes []string
	for range 20 {
		scopes = append(scopes, strings.Repeat("<&>x", 16))
	}
	if got := providerJSON(scopes); len(got) > 2048 {
		t.Errorf("scopes takes %d characters, the column holds 2048", len(got))
	}
}
