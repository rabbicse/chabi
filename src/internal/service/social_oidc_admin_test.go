package service_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
)

var standardClaims = domain.ClaimMapping{Email: "email", EmailVerified: "email_verified", Name: "name"}

// set calls SetIdentityProvider for the world's tenant.
func (w *socialWorld) set(name string, in service.IdentityProviderInput) (*service.IdentityProviderView, error) {
	return w.Svc.SetIdentityProvider(ctx, w.tenant.ID, name, in, meta)
}

// providers are the names of the tenant's stored providers.
func (w *socialWorld) providers() []string {
	w.t.Helper()
	ps, err := w.rec.Store.ListIdentityProviders(ctx, w.tenant.ID)
	must(w.t, err)
	var names []string
	for _, p := range ps {
		names = append(names, p.Provider)
	}
	return names
}

// discoveryFailed wants provider_discovery_failed with reason.
func discoveryFailed(t *testing.T, err error, reason string) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "provider_discovery_failed" || de.Kind != domain.KindUnprocessable ||
		len(de.Details) != 1 || de.Details["reason"] != reason {
		t.Fatalf("got %#v, want provider_discovery_failed with reason %s", err, reason)
	}
}

func TestGenericProviderAdministration(t *testing.T) {
	w := newGenericWorld(t)
	if !w.Svc.OIDCProvidersEnabled() {
		t.Fatal("generic providers should be on")
	}
	v := w.configureOIDC("acme-sso", nil)
	want := service.IdentityProviderView{Provider: "acme-sso", ClientID: "cid-acme-sso", ClientSecretSet: true, Enabled: true,
		AllowedDomains: []string{}, Issuer: w.oidc.Issuer, Scopes: []string{"openid", "email", "profile"},
		ClaimMapping: standardClaims, DisplayName: "acme-sso", CreatedAt: w.Clock.Now(), UpdatedAt: w.Clock.Now()}
	if !reflect.DeepEqual(*v, want) {
		t.Fatalf("created %+v, want %+v", *v, want)
	}
	if n := w.oidc.Hits("discovery"); n != 1 {
		t.Fatalf("%d discovery requests, want 1", n)
	}

	// Past the hour a document is cached for, so a request would be seen.
	w.Clock.Advance(2 * time.Hour)
	update := func(in service.IdentityProviderInput) *service.IdentityProviderView {
		t.Helper()
		v, err := w.set("acme-sso", in)
		must(t, err)
		return v
	}
	v = update(service.IdentityProviderInput{Scopes: &[]string{"groups", "email", "groups"}})
	if !slices.Equal(v.Scopes, []string{"openid", "groups", "email"}) || v.ClaimMapping != standardClaims || v.Issuer != w.oidc.Issuer {
		t.Fatalf("scopes updated: %+v", v)
	}
	if v = update(service.IdentityProviderInput{Scopes: &[]string{"email", "openid"}}); !slices.Equal(v.Scopes, []string{"openid", "email"}) {
		t.Fatalf("openid must come first: %v", v.Scopes)
	}
	// An empty list asks for nothing but openid, however a transport decodes it.
	for _, none := range [][]string{{}, nil} {
		if v = update(service.IdentityProviderInput{Scopes: &none}); !slices.Equal(v.Scopes, []string{"openid"}) {
			t.Fatalf("no scopes: %v", v.Scopes)
		}
	}
	update(service.IdentityProviderInput{Scopes: &[]string{"email"}})
	v = update(service.IdentityProviderInput{ClaimMapping: &domain.ClaimMapping{Email: "upn"}})
	if v.ClaimMapping != (domain.ClaimMapping{Email: "upn", EmailVerified: "email_verified", Name: "name"}) {
		t.Fatalf("mapping %+v", v.ClaimMapping)
	}
	// A mapping replaces the whole one: what is left out is the default again.
	v = update(service.IdentityProviderInput{ClaimMapping: &domain.ClaimMapping{Name: "display"}, DisplayName: ptr("  Acme SSO ")})
	if v.ClaimMapping != (domain.ClaimMapping{Email: "email", EmailVerified: "email_verified", Name: "display"}) || v.DisplayName != "Acme SSO" {
		t.Fatalf("mapping or display name: %+v", v)
	}
	v = update(service.IdentityProviderInput{DisplayName: ptr("")})
	if v.DisplayName != "acme-sso" || !v.CreatedAt.Equal(want.CreatedAt) || !slices.Equal(v.Scopes, []string{"openid", "email"}) {
		t.Fatalf("display name: %+v", v)
	}
	if n := w.oidc.Hits("discovery"); n != 1 {
		t.Fatalf("an update made %d discovery requests", n-1)
	}
	stored, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
	must(t, err)
	if stored.Issuer != w.oidc.Issuer || !slices.Equal(stored.Scopes, v.Scopes) || stored.ClaimMapping != v.ClaimMapping {
		t.Fatalf("the defaults must be stored: %+v", stored)
	}

	evs := auditOf(w.world, "identity_provider.updated")
	if len(evs) != 9 {
		t.Fatalf("%d events, want one per write", len(evs))
	}
	for _, e := range evs {
		if !reflect.DeepEqual(e.Metadata, map[string]string{"provider": "acme-sso", "issuer": w.oidc.Issuer}) {
			t.Fatalf("event %+v", e)
		}
	}

	// The preconditions work as for the built-in providers.
	m := meta
	m.IfMatch = service.ETag(*v)
	_, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "acme-sso", service.IdentityProviderInput{Enabled: ptr(true)}, m)
	must(t, err)
	_, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "acme-sso", service.IdentityProviderInput{Enabled: ptr(true)}, m)
	wantErr(t, err, service.ErrPreconditionFailed)

	w.configure(w.tenant.ID, "google", false)
	w.configure(w.tenant.ID, "github", false)
	list, err := w.Svc.ListIdentityProviders(ctx, w.tenant.ID)
	must(t, err)
	if len(list) != 3 || list[0].Provider != "acme-sso" || list[1].Provider != "github" || list[2].Provider != "google" ||
		list[0].Issuer != w.oidc.Issuer {
		t.Fatalf("list %+v", list)
	}
	must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "acme-sso", meta))
	if got := w.providers(); !slices.Equal(got, []string{"github", "google"}) {
		t.Fatalf("left %v", got)
	}
}

func TestGenericProviderValidation(t *testing.T) {
	w := newGenericWorld(t)
	try := func(name, field string, mod func(*service.IdentityProviderInput)) {
		t.Helper()
		in := w.oidcInput("x")
		if mod != nil {
			mod(&in)
		}
		_, err := w.set(name, in)
		wantField(t, err, field)
	}
	for _, name := range []string{"", "ab", "Acme", "acme_sso", "-acme", "acme-", "1acme", strings.Repeat("a", 33), "acme sso",
		"acmé-sso", "acme/sso", "acme-sso\n"} {
		try(name, "provider", nil)
	}
	try("acme-sso", "issuer", func(in *service.IdentityProviderInput) { in.Issuer = nil })
	for _, issuer := range []string{"", "acme", "ftp://a.example", w.oidc.Issuer + "?x=1", w.oidc.Issuer + "#f",
		"https://user@a.example", "https://a.example/" + strings.Repeat("a", 255)} {
		try("acme-sso", "issuer", func(in *service.IdentityProviderInput) { in.Issuer = &issuer })
	}
	try("acme-sso", "client_id", func(in *service.IdentityProviderInput) { in.ClientID = nil })
	try("acme-sso", "client_secret", func(in *service.IdentityProviderInput) { in.ClientSecret = nil })

	many := func(n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("scope%d", i))
		}
		return out
	}
	// openid is one of the 20.
	for _, scopes := range [][]string{many(21), many(20), {"a b"}, {""}, {strings.Repeat("a", 65)}, {`a"b`}, {`a\b`}, {"a\x01"}, {"é"}, {"a\x7f"}} {
		try("acme-sso", "scopes", func(in *service.IdentityProviderInput) { in.Scopes = &scopes })
	}
	for _, name := range []string{"iss", "sub", "aud", "exp", "nbf", "iat", "jti", "nonce", "azp", "at_hash", "c_hash", "acr",
		"amr", "auth_time", strings.Repeat("a", 65), "e mail", "e\x01", "e\n", "e\x7f", "é", "e\u2028", "e\xff"} {
		for _, m := range []domain.ClaimMapping{{Email: name}, {EmailVerified: name}, {Name: name}} {
			try("acme-sso", "claim_mapping", func(in *service.IdentityProviderInput) { in.ClaimMapping = &m })
		}
	}
	for _, name := range []string{"a\x01b", "a\nb", "a\u0085b", "a\xffb", strings.Repeat("é", 65),
		"https://evil.example", "Acme://", "=?utf-8?q?Acme?=", "Acme =?"} {
		try("acme-sso", "display_name", func(in *service.IdentityProviderInput) { in.DisplayName = &name })
	}
	try("acme-sso", "allowed_domains", func(in *service.IdentityProviderInput) { in.AllowedDomains = &[]string{"example.com"} })
	if got := w.providers(); got != nil || w.events("identity_provider.updated") != 0 {
		t.Fatalf("a refused call stored %v", got)
	}
	if n := w.oidc.Hits("discovery"); n != 0 {
		t.Fatalf("a refused call made %d discovery requests", n)
	}

	// The limits themselves are accepted.
	v := w.configureOIDC("abc", func(in *service.IdentityProviderInput) {
		s := append(many(18), strings.Repeat("a", 64))
		in.Scopes, in.AllowedDomains, in.DisplayName = &s, &[]string{}, ptr(strings.Repeat("\U0001F511", 64))
		in.ClaimMapping = &domain.ClaimMapping{Email: strings.Repeat(`"`, 64), EmailVerified: strings.Repeat(`\`, 64), Name: "https://acme.example/name"}
	})
	if len(v.Scopes) != 20 || v.ClaimMapping != (domain.ClaimMapping{Email: strings.Repeat(`"`, 64),
		EmailVerified: strings.Repeat(`\`, 64), Name: "https://acme.example/name"}) {
		t.Fatalf("stored %+v", v)
	}
	// What the view shows can be sent back.
	_, err := w.set("abc", service.IdentityProviderInput{Issuer: &v.Issuer, Scopes: &v.Scopes, ClaimMapping: &v.ClaimMapping,
		DisplayName: &v.DisplayName, AllowedDomains: &v.AllowedDomains, TrustEmailVerified: &v.TrustEmailVerified})
	must(t, err)

	w.configureOIDC(strings.Repeat("a", 32), nil)
	for i := range 18 {
		w.configureOIDC(fmt.Sprintf("sso-%d", i), nil)
	}
	try("one-more", "provider", nil)
	_, err = w.set("sso-0", service.IdentityProviderInput{Enabled: ptr(false)}) // an update is not counted
	must(t, err)
	if n := len(w.providers()); n != 20 {
		t.Fatalf("%d providers, want 20", n)
	}

	strict := newGenericWorldWith(t, func(_ *socialtest.Fake, o *socialtest.OIDCFake) *social.Client {
		return o.StrictClient(time.Second)
	})
	_, err = strict.set("acme-sso", strict.oidcInput("acme-sso")) // http
	wantField(t, err, "issuer")
	_, err = w.Svc.SetIdentityProvider(ctx, "nope", "acme-sso", w.oidcInput("x"), meta)
	wantErr(t, err, domain.ErrNotFound)
}

// The subject is always sub (S15).
// Discovery takes time: the provider is dated when it is stored.
func TestGenericProviderIsDatedAfterDiscovery(t *testing.T) {
	w := newGenericWorld(t)
	w.oidc.TamperDiscovery = func(map[string]any) { w.Clock.Advance(3 * time.Second) }
	v := w.configureOIDC("acme-sso", nil)
	if now := w.Clock.Now(); !v.CreatedAt.Equal(now) || !v.UpdatedAt.Equal(now) {
		t.Fatalf("created %v, updated %v, stored at %v", v.CreatedAt, v.UpdatedAt, now)
	}
}

func TestClaimMappingCannotReplaceSubject(t *testing.T) {
	w := newGenericWorld(t)
	for _, m := range []domain.ClaimMapping{{Email: "sub"}, {EmailVerified: "sub"}, {Name: "sub"}} {
		in := w.oidcInput("acme-sso")
		in.ClaimMapping = &m
		_, err := w.set("acme-sso", in)
		wantField(t, err, "claim_mapping")
	}
	for _, typ := range []reflect.Type{reflect.TypeFor[service.IdentityProviderInput](), reflect.TypeFor[domain.ClaimMapping]()} {
		for i := range typ.NumField() {
			if strings.Contains(typ.Field(i).Name, "Subject") {
				t.Errorf("%s has %s", typ, typ.Field(i).Name)
			}
		}
	}
}

func TestAllowSignUpNeedsTrustedEmail(t *testing.T) {
	w := newGenericWorld(t)
	in := w.oidcInput("acme-sso")
	in.AllowSignUp = ptr(true)
	_, err := w.set("acme-sso", in)
	wantField(t, err, "allow_sign_up")
	if w.providers() != nil {
		t.Fatal("a refused provider was stored")
	}
	in.TrustEmailVerified = ptr(true)
	v, err := w.set("acme-sso", in)
	must(t, err)
	if !v.AllowSignUp || !v.TrustEmailVerified {
		t.Fatalf("view %+v", v)
	}
	_, err = w.set("acme-sso", service.IdentityProviderInput{TrustEmailVerified: ptr(false)})
	wantField(t, err, "allow_sign_up")
	p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
	must(t, err)
	if !p.AllowSignUp || !p.TrustEmailVerified {
		t.Fatalf("a refused update was stored: %+v", p)
	}
	_, err = w.set("acme-sso", service.IdentityProviderInput{TrustEmailVerified: ptr(false), AllowSignUp: ptr(false)})
	must(t, err)
	_, err = w.set("acme-sso", service.IdentityProviderInput{AllowSignUp: ptr(true)})
	wantField(t, err, "allow_sign_up")
}

func TestIssuerCannotBeChanged(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", nil)
	other := socialtest.NewOIDC(t)
	for _, issuer := range []string{other.Issuer, "", w.oidc.Issuer + "/", strings.ToUpper(w.oidc.Issuer)} {
		_, err := w.set("acme-sso", service.IdentityProviderInput{Issuer: &issuer, ClientID: ptr("changed")})
		wantField(t, err, "issuer")
	}
	p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
	must(t, err)
	if p.Issuer != w.oidc.Issuer || p.ClientID != "cid-acme-sso" || other.Hits("discovery") != 0 {
		t.Fatalf("stored %+v", p)
	}
	_, err = w.set("acme-sso", service.IdentityProviderInput{Issuer: ptr(w.oidc.Issuer), ClientID: ptr("changed")})
	must(t, err)
}

func TestProviderDiscoveryIsCheckedAtCreation(t *testing.T) {
	for reason, set := range map[string]func(*socialtest.OIDCFake){
		"provider_status":   func(o *socialtest.OIDCFake) { o.Fail["discovery"] = 500 },
		"discovery_invalid": func(o *socialtest.OIDCFake) { o.DiscoveryBody = `{"secret-looking":"body"}` },
		"issuer_mismatch": func(o *socialtest.OIDCFake) {
			o.TamperDiscovery = func(doc map[string]any) { doc["issuer"] = "https://other.example" }
		},
	} {
		t.Run(reason, func(t *testing.T) {
			w := newGenericWorld(t)
			set(w.oidc)
			_, err := w.set("acme-sso", w.oidcInput("acme-sso"))
			discoveryFailed(t, err, reason)
			if w.providers() != nil || w.events("identity_provider.updated") != 0 {
				t.Fatal("a refused provider was stored or audited")
			}
			if domain.ErrProviderDiscoveryFailed.Details != nil {
				t.Fatal("the shared error value was changed")
			}
			logs := w.logs.String()
			for _, want := range []string{"reason=" + reason, "tenant_id=" + w.tenant.ID, "provider=acme-sso"} {
				if !strings.Contains(logs, want) {
					t.Errorf("the log lacks %s: %s", want, logs)
				}
			}
			if strings.Contains(logs, "other.example") || strings.Contains(logs, "secret-looking") {
				t.Errorf("the log has what the provider sent: %s", logs)
			}
		})
	}
}

// Between the read and the conditional write, another administrator can create,
// change or delete the provider. Whatever happens, an issuer that was not
// checked is never stored and a stored issuer is never changed.
func TestGenericProviderWriteRaces(t *testing.T) {
	// once makes hook run for the first call only.
	once := func(hook *func(), f func()) {
		*hook = func() { *hook = nil; f() }
	}
	stored := func(t *testing.T, w *socialWorld) *domain.IdentityProvider {
		t.Helper()
		p, err := w.rec.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
		must(t, err)
		return p
	}
	// recreate replaces the provider by one at issuer, as another request does.
	recreate := func(t *testing.T, w *socialWorld, issuer string) {
		t.Helper()
		if err := w.rec.Store.DeleteIdentityProvider(ctx, w.tenant.ID, "acme-sso"); err != nil && !errors.Is(err, domain.ErrNotFound) {
			t.Fatal(err)
		}
		w.Clock.Advance(time.Second)
		must(t, w.rec.Store.PutIdentityProvider(ctx, &domain.IdentityProvider{TenantID: w.tenant.ID, Provider: "acme-sso",
			ClientID: "theirs", ClientSecret: "their-sealed", Enabled: true, Issuer: issuer, Scopes: []string{"openid"},
			ClaimMapping: standardClaims, CreatedAt: w.Clock.Now(), UpdatedAt: w.Clock.Now()}, store.PutCondition{MustNotExist: true}))
	}

	t.Run("created_with_another_issuer", func(t *testing.T) {
		w := newGenericWorld(t)
		once(&w.rec.beforePutProvider, func() { recreate(t, w, "https://theirs.example") })
		_, err := w.set("acme-sso", w.oidcInput("acme-sso"))
		wantField(t, err, "issuer")
		if p := stored(t, w); p.Issuer != "https://theirs.example" || p.ClientID != "theirs" || p.ClientSecret != "their-sealed" {
			t.Fatalf("their provider was changed: %+v", p)
		}
	})
	t.Run("created_with_the_same_issuer", func(t *testing.T) {
		w := newGenericWorld(t)
		once(&w.rec.beforePutProvider, func() { recreate(t, w, w.oidc.Issuer) })
		v, err := w.set("acme-sso", w.oidcInput("acme-sso"))
		must(t, err)
		if v.Issuer != w.oidc.Issuer || v.ClientID != "cid-acme-sso" {
			t.Fatalf("view %+v", v)
		}
	})
	t.Run("deleted_before_the_write", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", nil)
		once(&w.rec.beforePutProvider, func() {
			must(t, w.rec.Store.DeleteIdentityProvider(ctx, w.tenant.ID, "acme-sso"))
		})
		_, err := w.set("acme-sso", w.oidcInput("acme-sso"))
		wantErr(t, err, domain.ErrNotFound)
		if w.providers() != nil {
			t.Fatal("the deleted provider came back")
		}
	})
	// The first read finds a provider, so nothing is checked; the write finds
	// it changed; the second read finds none, so this is now a create.
	for name, c := range map[string]struct {
		issuer func(w *socialWorld) string
		want   func(t *testing.T, err error)
	}{
		"issuer_shape":     {func(*socialWorld) string { return "ftp://never.checked" }, func(t *testing.T, err error) { t.Helper(); wantField(t, err, "issuer") }},
		"issuer_discovery": {func(w *socialWorld) string { return w.oidc.Issuer }, func(t *testing.T, err error) { t.Helper(); discoveryFailed(t, err, "provider_status") }},
	} {
		t.Run("deleted_between_attempts_"+name, func(t *testing.T) {
			w := newGenericWorld(t)
			w.oidc.Fail["discovery"] = 500
			recreate(t, w, c.issuer(w))
			once(&w.rec.beforePutProvider, func() {
				recreate(t, w, c.issuer(w))
				once(&w.rec.beforeGetProvider, func() {
					must(t, w.rec.Store.DeleteIdentityProvider(ctx, w.tenant.ID, "acme-sso"))
				})
			})
			in := w.oidcInput("acme-sso")
			in.Issuer = ptr(c.issuer(w))
			_, err := w.set("acme-sso", in)
			c.want(t, err)
			if got := w.providers(); got != nil {
				t.Fatalf("an unchecked issuer was stored: %v", got)
			}
		})
	}
	// The new client secret was meant for the issuer first read. Stored with
	// another one, it would be sent there.
	t.Run("recreated_during_an_update", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", nil)
		once(&w.rec.beforePutProvider, func() { recreate(t, w, "https://theirs.example") })
		_, err := w.set("acme-sso", service.IdentityProviderInput{ClientSecret: ptr("for the first issuer")})
		wantErr(t, err, domain.ErrConflict)
		if p := stored(t, w); p.Issuer != "https://theirs.example" || p.ClientSecret != "their-sealed" {
			t.Fatalf("their provider was changed: %+v", p)
		}
	})
	t.Run("changed_during_an_update", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", nil)
		once(&w.rec.beforePutProvider, func() { recreate(t, w, w.oidc.Issuer) })
		v, err := w.set("acme-sso", service.IdentityProviderInput{DisplayName: ptr("Acme")})
		must(t, err)
		if v.ClientID != "theirs" || v.DisplayName != "Acme" || v.Issuer != w.oidc.Issuer {
			t.Fatalf("want the change made on the current record: %+v", v)
		}
	})
}

// blockedWorld's client accepts the fake's issuer (http) but may not connect to
// its address.
func blockedWorld(t *testing.T) *socialWorld {
	t.Helper()
	return newGenericWorldWith(t, func(f *socialtest.Fake, _ *socialtest.OIDCFake) *social.Client {
		return social.NewWithEgress(f.Endpoints, time.Second, social.Egress{AllowHTTP: true})
	})
}

// wantNotBlocked checks that no audit event of the tenant says "blocked", and
// that the server's log does.
func wantNotBlocked(t *testing.T, w *socialWorld) {
	t.Helper()
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 100})
	must(t, err)
	for _, e := range evs {
		if b, _ := json.Marshal(e); strings.Contains(string(b), "blocked") {
			t.Errorf("the audit trail tells: %s", b)
		}
	}
	if !strings.Contains(w.logs.String(), "reason=provider_address_blocked") {
		t.Errorf("the log does not have the real reason: %s", w.logs)
	}
	if w.oidc.Hits("discovery") != 0 {
		t.Error("the refused address was connected to")
	}
}

func TestBlockedAddressIsReportedAsUnreachable(t *testing.T) {
	t.Run("administration", func(t *testing.T) {
		w := blockedWorld(t)
		_, err := w.set("acme-sso", w.oidcInput("acme-sso"))
		discoveryFailed(t, err, "provider_unreachable")
		if strings.Contains(fmt.Sprintf("%#v", err), "blocked") {
			t.Fatalf("the error tells: %#v", err)
		}
		wantNotBlocked(t, w)
	})

	t.Run("sign_in", func(t *testing.T) {
		w := blockedWorld(t)
		// A provider configured while its name had a public address.
		on := newGenericWorld(t)
		on.configureOIDC("acme-sso", nil)
		p, err := on.Store.GetIdentityProvider(ctx, on.tenant.ID, "acme-sso")
		must(t, err)
		p.TenantID, p.Issuer = w.tenant.ID, w.oidc.Issuer
		p.ClientSecret = service.SealProviderSecret(w.Svc, w.tenant.ID, "acme-sso", "s3cret")
		must(t, w.Store.PutIdentityProvider(ctx, p, store.PutCondition{}))
		_, err = w.Svc.StartExternalLogin(ctx, w.app, "acme-sso", socialCallback, meta)
		wantErr(t, err, domain.ErrExternalSignInFailed)
		if strings.Contains(fmt.Sprintf("%#v", err), "blocked") || w.failures(w.tenant.ID, "provider_unreachable") != 1 {
			t.Fatalf("got %#v", err)
		}
		wantNotBlocked(t, w)
	})

	// The address can change between the start and the finish.
	t.Run("finish", func(t *testing.T) {
		var public atomic.Bool
		public.Store(true)
		w := newGenericWorldWith(t, func(f *socialtest.Fake, _ *socialtest.OIDCFake) *social.Client {
			return social.NewWithEgress(f.Endpoints, time.Second, social.Egress{AllowHTTP: true, Allow: func(netip.Addr) bool { return public.Load() }})
		})
		w.configureOIDC("acme-sso", signUpOn)
		code, state := w.oidc.Consent(w.start(w.app, "acme-sso").AuthorizationURL, oidcAda)
		public.Store(false)
		_, _, err := w.Svc.FinishExternalLogin(ctx, w.app, "acme-sso", state, code, meta)
		wantErr(t, err, domain.ErrExternalSignInFailed)
		if w.oidc.Hits("token") != 0 || w.failures(w.tenant.ID, "provider_unreachable") != 1 || w.failures(w.tenant.ID, "provider_address_blocked") != 0 {
			t.Fatalf("events %+v", auditOf(w.world, "user.external.failed"))
		}
		if !strings.Contains(w.logs.String(), "reason=provider_address_blocked") {
			t.Fatal("the log does not have the real reason")
		}
	})
}

func TestGenericProviderSecretNeverShown(t *testing.T) {
	w := newGenericWorld(t)
	for _, secret := range []string{"m4rker-secret-one", "m4rker-secret-two"} {
		in := service.IdentityProviderInput{ClientSecret: ptr(secret)}
		if w.providers() == nil {
			in = w.oidcInput("acme-sso")
			in.ClientSecret = ptr(secret)
		}
		v, err := w.set("acme-sso", in)
		must(t, err)
		list, err := w.Svc.ListIdentityProviders(ctx, w.tenant.ID)
		must(t, err)
		evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 100})
		must(t, err)
		b, err := json.Marshal([]any{v, list, evs})
		must(t, err)
		if strings.Contains(string(b), "m4rker") || !v.ClientSecretSet {
			t.Fatalf("a view or an event has the secret: %s", b)
		}
		p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
		must(t, err)
		if p.ClientSecret == "" || strings.Contains(p.ClientSecret, "m4rker") {
			t.Fatalf("the stored secret is not sealed: %q", p.ClientSecret)
		}
		got, s, err := service.ProviderSettings(w.Svc, ctx, w.tenant.ID, "acme-sso")
		must(t, err)
		if s.ClientSecret != secret || s.ClientID != "cid-acme-sso" || !got.Generic() {
			t.Fatalf("settings %+v", got)
		}
	}
	// Refusals, too.
	w.oidc.Fail["discovery"] = 500
	in := w.oidcInput("other-sso")
	in.ClientSecret = ptr("m4rker-secret-three")
	w.Clock.Advance(2 * time.Hour)
	_, err := w.set("other-sso", in)
	if err == nil || strings.Contains(fmt.Sprintf("%#v", err), "m4rker") {
		t.Fatalf("got %#v", err)
	}
	if strings.Contains(w.logs.String(), "m4rker") {
		t.Fatal("the log has the secret")
	}

	// Sealed for its tenant and name.
	p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "acme-sso")
	must(t, err)
	other, _, _ := w.newTenant("globex")
	for _, at := range [][2]string{{other.ID, "acme-sso"}, {w.tenant.ID, "acme-two"}} {
		moved := *p
		moved.TenantID, moved.Provider = at[0], at[1]
		must(t, w.Store.PutIdentityProvider(ctx, &moved, store.PutCondition{}))
		if _, _, err := service.ProviderSettings(w.Svc, ctx, at[0], at[1]); err == nil || errors.Is(err, domain.ErrProviderNotConfigured) {
			t.Fatalf("the secret opened, or was not tried, as %v: %v", at, err)
		}
	}
}

func TestGenericProvidersAreOffByDefault(t *testing.T) {
	w := newGenericWorld(t, func(o *service.Options) { o.SocialOIDC = false })
	if w.Svc.OIDCProvidersEnabled() {
		t.Fatal("generic providers should be off")
	}
	for _, name := range []string{"acme-sso", "Not A Name"} {
		_, err := w.set(name, w.oidcInput(name))
		wantField(t, err, "provider")
		var de *domain.Error
		if errors.As(err, &de); de.Details["provider"] != "must be google or github" {
			t.Fatalf("details %v", de.Details)
		}
	}
	// A record from while it was on.
	on := newGenericWorld(t)
	on.configureOIDC("acme-sso", nil)
	p, err := on.Store.GetIdentityProvider(ctx, on.tenant.ID, "acme-sso")
	must(t, err)
	p.TenantID = w.tenant.ID
	must(t, w.Store.PutIdentityProvider(ctx, p, store.PutCondition{}))
	_, err = w.Svc.StartExternalLogin(ctx, w.app, "acme-sso", socialCallback, meta)
	wantErr(t, err, domain.ErrProviderNotConfigured)
	_, err = w.set("acme-sso", service.IdentityProviderInput{Enabled: ptr(true)})
	wantField(t, err, "provider")
	if w.oidc.Hits("discovery") != 0 {
		t.Fatal("the server fetched a tenant's URL while the switch is off")
	}
	must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "acme-sso", meta))

	w.configure(w.tenant.ID, "google", true)
	_, _, err = w.signInWith(w.app, googleAda)
	must(t, err)

	if _, err := service.New(w.Store, w.Svc.Keys(), nil, service.Options{Issuer: "https://id.test", SocialOIDC: true}, nil); err == nil ||
		err.Error() != "service: SocialOIDC needs SocialKey" {
		t.Fatalf("SocialOIDC without SocialKey: %v", err)
	}
}

func TestBuiltInProvidersRefuseOIDCFields(t *testing.T) {
	w := newGenericWorld(t)
	for provider, name := range map[string]string{"google": "Google", "github": "GitHub"} {
		w.configure(w.tenant.ID, provider, true) // sign-up needs no trust here
		for field, in := range map[string]service.IdentityProviderInput{
			"issuer":               {Issuer: ptr("")},
			"scopes":               {Scopes: &[]string{}},
			"claim_mapping":        {ClaimMapping: &domain.ClaimMapping{}},
			"trust_email_verified": {TrustEmailVerified: ptr(false)},
			"display_name":         {DisplayName: ptr(name)},
		} {
			_, err := w.set(provider, in)
			wantField(t, err, field)
		}
		v, err := w.set(provider, service.IdentityProviderInput{Enabled: ptr(true)})
		must(t, err)
		if v.Issuer != "" || v.Scopes == nil || len(v.Scopes) != 0 || v.ClaimMapping != (domain.ClaimMapping{}) ||
			v.TrustEmailVerified || v.DisplayName != name || !v.AllowSignUp {
			t.Fatalf("view %+v", v)
		}
	}
	for _, e := range auditOf(w.world, "identity_provider.updated") {
		if len(e.Metadata) != 1 {
			t.Fatalf("metadata %v", e.Metadata)
		}
	}
	// A record whose name and kind do not match is never used.
	for name, issuer := range map[string]string{"google": w.oidc.Issuer, "acme-sso": ""} {
		w.configureOIDC("source", nil)
		p, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "source")
		must(t, err)
		p.Provider, p.Issuer = name, issuer
		must(t, w.Store.PutIdentityProvider(ctx, p, store.PutCondition{}))
		_, _, err = service.ProviderSettings(w.Svc, ctx, w.tenant.ID, name)
		wantErr(t, err, domain.ErrProviderNotConfigured)
	}
}
