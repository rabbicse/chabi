package service_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

var socialKey = bytes.Repeat([]byte{7}, 32)

func withSocial(o *service.Options) { o.SocialKey = socialKey }

func newSocialWorld(t *testing.T) *world {
	t.Helper()
	return newWorld(t, withSocial)
}

func TestIdentityProviders(t *testing.T) {
	w := newSocialWorld(t)
	if !w.Svc.SocialEnabled() {
		t.Fatal("social login should be on")
	}
	list, err := w.Svc.ListIdentityProviders(ctx, w.tenant.ID)
	must(t, err)
	if list == nil || len(list) != 0 {
		t.Fatalf("empty list: %#v", list)
	}

	v, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "google", service.IdentityProviderInput{
		ClientID: ptr("cid"), ClientSecret: ptr("s3cret"), AllowedDomains: ptr([]string{"Example.com"})}, meta)
	must(t, err)
	if v.Provider != "google" || v.ClientID != "cid" || !v.ClientSecretSet || !v.Enabled || v.AllowSignUp ||
		!slices.Equal(v.AllowedDomains, []string{"example.com"}) || v.CreatedAt.IsZero() {
		t.Fatalf("created: %+v", v)
	}
	w.Clock.Advance(time.Second)
	v, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "google", service.IdentityProviderInput{AllowSignUp: ptr(true), Enabled: ptr(false)}, meta)
	must(t, err)
	if v.ClientID != "cid" || !v.ClientSecretSet || v.Enabled || !v.AllowSignUp ||
		!slices.Equal(v.AllowedDomains, []string{"example.com"}) || !v.UpdatedAt.After(v.CreatedAt) {
		t.Fatalf("merged: %+v", v)
	}
	_, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "github", service.IdentityProviderInput{ClientID: ptr("g"), ClientSecret: ptr("x")}, meta)
	must(t, err)
	list, err = w.Svc.ListIdentityProviders(ctx, w.tenant.ID)
	must(t, err)
	if len(list) != 2 || list[0].Provider != "github" || list[1].Provider != "google" {
		t.Fatalf("list: %+v", list)
	}
	must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "github", meta))
	wantErr(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "github", meta), domain.ErrNotFound)

	if n := w.events("identity_provider.updated"); n != 3 {
		t.Errorf("updated events: %d", n)
	}
	if n := w.events("identity_provider.deleted"); n != 1 {
		t.Errorf("deleted events: %d", n)
	}
	evs, _, _ := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "identity_provider.deleted"}, store.Page{Limit: 5})
	if len(evs) != 1 || len(evs[0].Metadata) != 1 || evs[0].Metadata["provider"] != "github" {
		t.Errorf("metadata: %+v", evs)
	}
}

func TestIdentityProviderValidation(t *testing.T) {
	w := newSocialWorld(t)
	set := func(provider string, in service.IdentityProviderInput) error {
		_, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, provider, in, meta)
		return err
	}
	ok := func() service.IdentityProviderInput {
		return service.IdentityProviderInput{ClientID: ptr("cid"), ClientSecret: ptr("sec")}
	}
	wantField(t, set("facebook", ok()), "provider")
	wantField(t, set("google", service.IdentityProviderInput{ClientSecret: ptr("s")}), "client_id")
	wantField(t, set("google", service.IdentityProviderInput{ClientID: ptr("c")}), "client_secret")
	wantField(t, set("google", service.IdentityProviderInput{ClientID: ptr("")}), "client_id")
	in := ok()
	in.ClientID = ptr(strings.Repeat("a", 256))
	wantField(t, set("google", in), "client_id")
	in = ok()
	in.ClientID = ptr("a\x00b")
	wantField(t, set("google", in), "client_id")
	in = ok()
	in.ClientSecret = ptr(strings.Repeat("a", 513))
	wantField(t, set("google", in), "client_secret")
	in = ok()
	in.ClientSecret = ptr("a\nb")
	wantField(t, set("google", in), "client_secret")
	in = ok()
	in.AllowedDomains = ptr([]string{"example.com"})
	wantField(t, set("github", in), "allowed_domains")
	in.AllowedDomains = ptr([]string{})
	must(t, set("github", in)) // the view returns [], so putting it back must work
	in = ok()
	for _, bad := range []string{"a\u0085b", "a\xffb"} {
		in.ClientID = ptr(bad)
		wantField(t, set("google", in), "client_id")
	}
	in = ok()
	for _, bad := range []string{"", "not a host", "a..b", "https://example.com", "exa mple.com", "-a.com", "a\x01.com"} {
		in = ok()
		in.AllowedDomains = ptr([]string{bad})
		wantField(t, set("google", in), "allowed_domains")
	}
	in = ok()
	var many []string
	for i := range 21 {
		many = append(many, fmt.Sprintf("d%d.example.com", i))
	}
	in.AllowedDomains = ptr(many)
	wantField(t, set("google", in), "allowed_domains")
	in.AllowedDomains = ptr(many[:20])
	must(t, set("google", in))
	if l, _ := w.Svc.ListIdentityProviders(ctx, w.tenant.ID); len(l) != 2 {
		t.Fatalf("only the valid call should store: %+v", l)
	}
	// Unknown tenant.
	_, err := w.Svc.SetIdentityProvider(ctx, "nope", "google", ok(), meta)
	wantErr(t, err, domain.ErrNotFound)
}

func TestIdentityProviderSecretNeverShown(t *testing.T) {
	var logs bytes.Buffer
	st := memory.New()
	const secret = "sup3r-s3cret-value-xyz"
	env := testutil.NewEnv(t, st, withSocial)
	// A second service on the same store with a capturing logger.
	w := &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	svc, err := service.New(st, testutil.KeyRing(t), env.Mail, service.Options{Issuer: "https://id.test", SocialKey: socialKey,
		Clock: env.Clock.Now, SynchronousMail: true}, slog.New(slog.NewTextHandler(&logs, nil)))
	must(t, err)

	v, err := svc.SetIdentityProvider(ctx, w.tenant.ID, "github", service.IdentityProviderInput{ClientID: ptr("cid"), ClientSecret: ptr(secret)}, meta)
	must(t, err)
	b, _ := json.Marshal(v)
	if strings.Contains(string(b), secret) || !v.ClientSecretSet {
		t.Fatalf("view leaks or lacks flag: %s", b)
	}
	list, _ := svc.ListIdentityProviders(ctx, w.tenant.ID)
	b, _ = json.Marshal(list)
	if strings.Contains(string(b), secret) {
		t.Fatalf("list leaks: %s", b)
	}
	stored, err := st.GetIdentityProvider(ctx, w.tenant.ID, "github")
	must(t, err)
	if stored.ClientSecret == "" || strings.Contains(stored.ClientSecret, secret) {
		t.Fatalf("stored secret not sealed: %q", stored.ClientSecret)
	}
	evs, _, _ := st.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 100})
	for _, e := range evs {
		if strings.Contains(fmt.Sprint(e.Metadata), secret) || strings.Contains(fmt.Sprint(*e), secret) {
			t.Fatalf("audit leaks: %+v", e)
		}
	}
	_ = svc.DeleteIdentityProvider(ctx, w.tenant.ID, "github", meta)
	if strings.Contains(logs.String(), secret) {
		t.Fatal("log leaks the secret")
	}
}

func TestSocialUnavailableWithoutKey(t *testing.T) {
	w := newWorld(t, nil)
	if w.Svc.SocialEnabled() {
		t.Fatal("social login should be off")
	}
	// Before any validation: bad provider and empty input still say unavailable.
	_, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "facebook", service.IdentityProviderInput{}, meta)
	wantErr(t, err, domain.ErrSocialLoginUnavailable)
	_, err = w.Svc.ListIdentityProviders(ctx, w.tenant.ID)
	wantErr(t, err, domain.ErrSocialLoginUnavailable)
	wantErr(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "google", meta), domain.ErrSocialLoginUnavailable)
}

func TestSocialOptionNeedsKey(t *testing.T) {
	_, err := service.New(memory.New(), testutil.KeyRing(t), nil, service.Options{Issuer: "https://id.test", Social: social.Default()}, nil)
	if err == nil {
		t.Fatal("Social without SocialKey must fail")
	}
}

func TestProviderSettings(t *testing.T) {
	w := newSocialWorld(t)
	put := func(provider string, enabled bool) {
		_, err := w.Svc.SetIdentityProvider(ctx, w.tenant.ID, provider, service.IdentityProviderInput{
			ClientID: ptr("cid-" + provider), ClientSecret: ptr("sec-" + provider), Enabled: ptr(enabled)}, meta)
		must(t, err)
	}
	put("google", true)
	put("github", true)
	for _, p := range []string{"google", "github"} {
		got, set, err := service.ProviderSettings(w.Svc, ctx, w.tenant.ID, p)
		must(t, err)
		if set.ClientSecret != "sec-"+p || set.ClientID != "cid-"+p || got.ClientID != "cid-"+p {
			t.Fatalf("%s: %+v", p, set)
		}
	}
	// A sealed secret is bound to its tenant and provider: the same bytes
	// stored for another tenant, or for another provider, do not open.
	src, err := w.Store.GetIdentityProvider(ctx, w.tenant.ID, "google")
	must(t, err)
	other, _, _ := w.newTenant("globex")
	moved := *src
	moved.TenantID = other.ID
	must(t, w.Store.PutIdentityProvider(ctx, &moved, store.PutCondition{}))
	if _, _, err := service.ProviderSettings(w.Svc, ctx, other.ID, "google"); err == nil || errors.Is(err, domain.ErrProviderNotConfigured) {
		t.Fatalf("a secret sealed for another tenant opened, or was not tried: %v", err)
	}
	swapped := *src
	swapped.Provider = "github"
	swapped.ClientSecret = src.ClientSecret
	must(t, w.Store.PutIdentityProvider(ctx, &swapped, store.PutCondition{}))
	if _, _, err := service.ProviderSettings(w.Svc, ctx, w.tenant.ID, "github"); err == nil || errors.Is(err, domain.ErrProviderNotConfigured) {
		t.Fatalf("a secret sealed for another provider opened, or was not tried: %v", err)
	}
	put("github", true) // restore the real github row
	_, _, err = service.ProviderSettings(w.Svc, ctx, w.tenant.ID, "facebook")
	wantErr(t, err, domain.ErrProviderNotConfigured)
	_, err = w.Svc.SetIdentityProvider(ctx, w.tenant.ID, "github", service.IdentityProviderInput{Enabled: ptr(false)}, meta)
	must(t, err)
	_, _, err = service.ProviderSettings(w.Svc, ctx, w.tenant.ID, "github")
	wantErr(t, err, domain.ErrProviderNotConfigured)
	must(t, w.Svc.DeleteIdentityProvider(ctx, w.tenant.ID, "google", meta))
	_, _, err = service.ProviderSettings(w.Svc, ctx, w.tenant.ID, "google")
	wantErr(t, err, domain.ErrProviderNotConfigured)

	off := newWorld(t, nil)
	_, _, err = service.ProviderSettings(off.Svc, ctx, off.tenant.ID, "google")
	wantErr(t, err, domain.ErrSocialLoginUnavailable)
}
