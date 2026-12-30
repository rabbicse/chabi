package httpapi

import (
	"net/http/httptest"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// An empty tenant ID means the server-wide webhooks to the gate and the
// service. The router lets none through today; should one arrive on a tenant's
// route, it must be refused there, even for the root key.
func TestEmptyTenantIsNotServerWide(t *testing.T) {
	const root = "test-admin-key-0123456789abcdef0123456789"
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) { o.WebhookKey = []byte("0123456789abcdef0123456789abcdef") })
	a := New(env.Svc, Config{AdminKey: root}, testutil.Logger())
	for pattern, allowed := range map[string]bool{
		"GET " + serverWebhooks:                         true,
		"GET " + serverWebhooks + "/{id}":               true,
		"GET " + tenantPath + "/webhooks":               false,
		"POST " + tenantPath + "/webhooks/{id}/test":    false,
		"GET /api/v1/webhooks-of-somebody/{tenant_id}/": false,
		"": false,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Pattern = pattern
		r.Header.Set("Authorization", "Bearer "+root)
		tenantID, _, err := a.webhookAdmin(r)
		if tenantID != "" || allowed != (err == nil) {
			t.Errorf("%q: tenant %q, error %v; allowed should be %t", pattern, tenantID, err, allowed)
		}
		if de, ok := err.(*domain.Error); err != nil && (!ok || de.Code != "validation_failed" || de.Details["tenant_id"] == "") {
			t.Errorf("%q: %v", pattern, err)
		}
	}
}
