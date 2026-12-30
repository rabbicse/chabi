// Package service implements Chabi's use cases. It depends on the storage
// port, the key ring and a mailer, and knows nothing about HTTP.
package service

import (
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/webhook"
	"github.com/rabbicse/chabi/src/jwt"
)

// Options tunes policy. Zero values fall back to safe defaults.
type Options struct {
	// Lookup finds the calling application and its tenant when an application
	// signs in. It may return copies that are slightly out of date. Everything
	// else reads the main database. The default is the store itself.
	Lookup store.Lookup

	Issuer string
	// AccessTokenAlg defaults to RS512. IDTokenAlg defaults to RS256, which
	// OpenID Connect requires providers to support.
	AccessTokenAlg jwt.Algorithm
	IDTokenAlg     jwt.Algorithm

	AccessTokenTTL           time.Duration
	RefreshTokenTTL          time.Duration
	PasswordMinLength        int
	PBKDF2Iterations         int
	MaxFailedLogins          int
	LockoutDuration          time.Duration
	RequireEmailVerification bool
	EmailVerificationURL     string
	PasswordResetURL         string
	// InvitationURL is the link in an invitation mail: {token} is replaced, and
	// {tenant}, by the slug. Empty, the mail has the bare token.
	InvitationURL string
	// MFAKey encrypts MFA data. Without it, nobody can set up MFA, and users
	// who already have it cannot sign in. Every instance needs the same key,
	// and it must not change while anyone uses MFA.
	MFAKey string
	// OPAQUE and OPAQUEKey turn on OPAQUE sign-in and must be set together:
	// OPAQUEKey is CHABI_OPAQUE_KEY, which seals the state of a sign-in in
	// progress. Both nil means the feature is off.
	OPAQUE    pake.Server
	OPAQUEKey []byte
	// SocialKey is CHABI_SOCIAL_KEY: it turns on social sign-in and seals
	// provider client secrets. Social is the provider client; nil means
	// social.Default() once SocialKey is set, and it needs SocialKey.
	SocialKey []byte
	Social    *social.Client
	// WebhookKey is CHABI_WEBHOOK_KEY: it turns on webhooks and seals their
	// signing secrets. Webhooks sends the requests; nil means
	// webhook.Default() once WebhookKey is set, and it needs WebhookKey.
	// WebhookJitter lengthens the wait before a retry; nil adds up to 10% at
	// random.
	WebhookKey    []byte
	Webhooks      webhook.Sender
	WebhookJitter func(time.Duration) time.Duration
	// SocialOIDC is CHABI_SOCIAL_OIDC: it lets tenants name their own OpenID
	// Connect providers, whose URLs the server then fetches. It needs
	// SocialKey.
	SocialOIDC bool
	// WebAuthn turns on security keys as a second factor. Nil means off.
	WebAuthn fido.Verifier
	// Passkeys turns on passwordless sign-in with passkeys. It needs WebAuthn.
	Passkeys      bool
	EmailTokenTTL time.Duration
	ResetTokenTTL time.Duration
	// SSOTTL is how long a shared sign-in lasts after the user signed in
	// (default 8 hours); using it never extends that. SSOIdleTTL ends it
	// sooner if it is not used. It cannot be longer than SSOTTL. When it is
	// left at zero, New uses 1 hour, or SSOTTL if that is shorter; Chabi's
	// configuration always sets it (CHABI_SSO_IDLE_TTL, default 1 hour) and
	// refuses to start if it is longer than CHABI_SSO_TTL.
	SSOTTL     time.Duration
	SSOIdleTTL time.Duration
	// SynchronousMail sends email inline instead of in the background.
	SynchronousMail bool
	Clock           func() time.Time
}

// Meta carries request context into the audit trail.
type Meta struct {
	IP        string
	UserAgent string
	RequestID string
	ActorType string // "user", "application", "root", "anonymous", "system"
	ActorID   string
	// DeviceToken is the device_token a sign-in sent, or "". It must never be
	// logged or audited.
	DeviceToken string
	// DPoP is the request's proof of possession, nil when the transport built
	// none. Every Meta of one request shares it. It must never be logged.
	DPoP *DPoP
	// RememberDevice asks the MFA step of a sign-in to remember the device.
	RememberDevice bool
	// IfMatch and IfNoneMatch are the raw If-Match and If-None-Match values
	// (or GraphQL/gRPC arguments) of a write; "" means absent. The writes
	// that support them say so; the others never read them.
	IfMatch     string
	IfNoneMatch string
	// IdempotencyKey is the Idempotency-Key of a create (or its GraphQL/gRPC
	// argument); "" means none. Only the creates that call idempotent read it.
	IdempotencyKey string
	// Replayed, when not nil, is set to true by a create that returned the
	// resource an earlier request with the same key created.
	Replayed *bool

	// method names a first step that is not the password, for the audit of
	// the sign-in ("passkey"); "" means a password or the like.
	method string
	// mfaID is the MFA record whose step this sign-in has just completed.
	mfaID string
	// deviceID is the device the session is to be opened on.
	deviceID string
	// skippedOn is the remembered device on which the sign-in skipped the MFA
	// step. The session must be opened on that device, or not at all.
	skippedOn string
	// loginPending means the first step passed but the sign-in is recorded
	// (last_login_at) only once its session is open, because it skipped MFA.
	loginPending bool
	// pendingFactor is the first step of a sign-in with loginPending: only
	// after the password does recording it clear the count of wrong passwords.
	pendingFactor firstFactor
	// authMethods is how the sign-in was done so far (domain.AuthPassword,
	// domain.AuthTOTP and so on). The session it opens stores it.
	authMethods []string
	// grants are what this request read to check that the user's token fits,
	// for the sign-in that follows the check; else nil.
	grants *grants
	// tokenFor is the application whose token a shared sign-in leads to, set
	// before its first step; nil when it is the one the user signs in to.
	tokenFor *domain.Application
	// answersUser is set by a sign-in that answers with the user, for the step
	// that completes it to make view before it uses anything up or records the
	// sign-in (prepareView).
	answersUser bool
	view        *UserView
	// recoveryCodes are the codes of an enrolment this sign-in finished, to
	// be returned with its answer. They must never be logged or audited.
	recoveryCodes []string
}

type Service struct {
	store  store.Store
	lookup store.Lookup
	keys   *security.KeyRing
	hasher security.PasswordHasher
	mail   mailer.Mailer
	opt    Options
	vault  *security.Vault // nil if MFAKey is not set
	// opaque and opaqueVault are nil unless OPAQUE sign-in is on.
	opaque      pake.Server
	opaqueVault *security.Vault
	// socialVault and social are nil unless social sign-in is on.
	socialVault *security.Vault
	social      *social.Client
	// webhookVault and webhooks are nil unless webhooks are on.
	webhookVault *security.Vault
	webhooks     webhook.Sender
	// socialOIDC is true when generic providers are on (needs socialVault).
	socialOIDC bool
	// discoveries limits the creates of generic providers in progress.
	discoveries discoverySlots
	// webauthn is nil unless security keys are on.
	webauthn fido.Verifier
	// passkeys is true when passwordless passkeys are on (needs webauthn).
	passkeys bool
	log      *slog.Logger
	// dummyHash is verified against when a login names an unknown user, so
	// both paths cost one PBKDF2 computation and do not differ in timing.
	dummyHash string
	legacy    *legacyState
	// originsVersion changes whenever an application's allowed origins may
	// have changed, so CORS caches in any transport know to reload.
	originsVersion atomic.Uint64
}

func New(st store.Store, keys *security.KeyRing, mail mailer.Mailer, opt Options, log *slog.Logger) (*Service, error) {
	if opt.Issuer == "" {
		return nil, errors.New("service: issuer is required")
	}
	if opt.AccessTokenAlg == "" {
		opt.AccessTokenAlg = jwt.DefaultAlgorithm
	}
	if opt.IDTokenAlg == "" {
		opt.IDTokenAlg = jwt.RS256
	}
	if !opt.AccessTokenAlg.Supported() || !opt.IDTokenAlg.Supported() {
		return nil, errors.New("service: unsupported token signing algorithm")
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&opt.AccessTokenTTL, 15*time.Minute)
	def(&opt.RefreshTokenTTL, 30*24*time.Hour)
	def(&opt.LockoutDuration, 15*time.Minute)
	def(&opt.EmailTokenTTL, 24*time.Hour)
	def(&opt.ResetTokenTTL, time.Hour)
	def(&opt.SSOTTL, 8*time.Hour)
	def(&opt.SSOIdleTTL, min(time.Hour, opt.SSOTTL))
	if opt.SSOIdleTTL > opt.SSOTTL {
		return nil, errors.New("service: SSOIdleTTL cannot be longer than SSOTTL")
	}
	if opt.PasswordMinLength < 8 {
		opt.PasswordMinLength = 8
	}
	if opt.MaxFailedLogins < 1 {
		opt.MaxFailedLogins = 5
	}
	if opt.Clock == nil {
		opt.Clock = time.Now
	}
	if opt.Lookup == nil {
		opt.Lookup = st
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Service{store: st, lookup: opt.Lookup, keys: keys, mail: mail, opt: opt, log: log, legacy: newLegacyState(),
		hasher: security.PasswordHasher{Iterations: opt.PBKDF2Iterations}}
	if opt.MFAKey != "" {
		v, err := security.NewVault(opt.MFAKey)
		if err != nil {
			return nil, err
		}
		s.vault = v
	}
	if opt.OPAQUE != nil || len(opt.OPAQUEKey) > 0 {
		if opt.OPAQUE == nil || len(opt.OPAQUEKey) == 0 {
			return nil, errors.New("service: OPAQUE and OPAQUEKey must be set together")
		}
		secret, err := hkdf.Key(sha256.New, opt.OPAQUEKey, nil, "chabi opaque vault v1", 32)
		if err != nil {
			return nil, errors.New("service: cannot derive the OPAQUE vault key")
		}
		v, err := security.NewVault(hex.EncodeToString(secret))
		if err != nil {
			return nil, err
		}
		s.opaque, s.opaqueVault = opt.OPAQUE, v
	}
	if len(opt.SocialKey) > 0 {
		secret, err := hkdf.Key(sha256.New, opt.SocialKey, nil, "chabi social vault v1", 32)
		if err != nil {
			return nil, errors.New("service: cannot derive the social vault key")
		}
		v, err := security.NewVault(hex.EncodeToString(secret))
		if err != nil {
			return nil, err
		}
		s.socialVault, s.social = v, opt.Social
		if s.social == nil {
			s.social = social.Default()
		}
	} else if opt.Social != nil {
		return nil, errors.New("service: Social needs SocialKey")
	}
	if len(opt.WebhookKey) > 0 {
		secret, err := hkdf.Key(sha256.New, opt.WebhookKey, nil, "chabi webhook vault v1", 32)
		if err != nil {
			return nil, errors.New("service: cannot derive the webhook vault key")
		}
		v, err := security.NewVault(hex.EncodeToString(secret))
		if err != nil {
			return nil, err
		}
		s.webhookVault, s.webhooks = v, opt.Webhooks
		if s.webhooks == nil {
			s.webhooks = webhook.Default()
		}
		if s.opt.WebhookJitter == nil {
			s.opt.WebhookJitter = defaultWebhookJitter
		}
	} else if opt.Webhooks != nil {
		return nil, errors.New("service: Webhooks needs WebhookKey")
	}
	if opt.SocialOIDC && s.socialVault == nil {
		return nil, errors.New("service: SocialOIDC needs SocialKey")
	}
	s.socialOIDC = opt.SocialOIDC
	if opt.Passkeys && opt.WebAuthn == nil {
		return nil, errors.New("service: Passkeys needs WebAuthn")
	}
	s.webauthn, s.passkeys = opt.WebAuthn, opt.Passkeys
	h, err := s.hasher.Hash(security.NewToken(""))
	if err != nil {
		return nil, err
	}
	s.dummyHash = h
	return s, nil
}

func (s *Service) now() time.Time { return s.opt.Clock().UTC().Truncate(time.Millisecond) }

// Store exposes the underlying store for health checks.
func (s *Service) Store() store.Store { return s.store }

// Issuer returns the configured issuer identifier.
func (s *Service) Issuer() string { return s.opt.Issuer }

// Keys exposes the key ring for the JWKS endpoint.
func (s *Service) Keys() *security.KeyRing { return s.keys }

// auditTimeout limits the write of one audit event. It is longer than the 15
// seconds that the MongoDB store gives an operation by default, which were
// chosen to outlast the election of a new primary: an event written while one
// is elected should wait for it, not be lost.
const auditTimeout = 20 * time.Second

// audit records a security event. Failing to write the trail must not turn a
// successful operation into an error, so failures are logged instead. The write
// goes on if the request is cancelled or past its deadline, but for at most
// auditTimeout from now: a database that does not answer must not hold the
// request without limit.
func (s *Service) audit(ctx context.Context, tenantID, typ string, m Meta, targetID string, md map[string]string) {
	if m.ActorType == "" {
		m.ActorType = "anonymous"
	}
	e := &domain.AuditEvent{
		ID: security.NewID(), TenantID: tenantID, Type: typ, ActorType: m.ActorType, ActorID: m.ActorID,
		TargetID: targetID, IP: m.IP, UserAgent: truncate(m.UserAgent, 256), RequestID: m.RequestID,
		Metadata: md, CreatedAt: s.now(),
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.appendAudit(ctx, e); err != nil {
		s.log.Error("audit event not recorded", "type", typ, "tenant_id", tenantID, "error", err)
	}
}

func (s *Service) deliver(ctx context.Context, msg mailer.Message) {
	send := func(ctx context.Context) {
		if err := s.mail.Send(ctx, msg); err != nil {
			s.log.Error("email delivery failed", "subject", msg.Subject, "error", err)
		}
	}
	if s.opt.SynchronousMail {
		send(ctx)
		return
	}
	// Sent in the background so response time does not reveal whether the
	// address belongs to an account.
	go func() {
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		send(bg)
	}()
}

// ---- validation ----

var (
	slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.\-]{0,99}$`)
)

// truncate makes text a caller chose, such as a User-Agent, fit to store: what
// is not UTF-8 is replaced (PostgreSQL and MySQL refuse it, which would fail
// the sign-in and lose its audit event), and the result is at most n bytes,
// cut between characters.
func truncate(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func normalizeEmail(raw string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 {
		return "", domain.Invalid("email", "must be a valid email address")
	}
	addr, err := mail.ParseAddress(email)
	if err != nil || addr.Address != email || addr.Name != "" {
		return "", domain.Invalid("email", "must be a valid email address")
	}
	return email, nil
}

// validatePassword checks a new password. minLength is the tenant's
// effective minimum (tenantPolicy); the other checks are the same for every
// tenant.
func (s *Service) validatePassword(password, email string, minLength int) error {
	switch {
	case len([]rune(password)) < minLength:
		return domain.Invalid("password", "must be at least "+itoa(minLength)+" characters")
	case len(password) > security.MaxPasswordBytes:
		return domain.Invalid("password", "must be at most "+itoa(security.MaxPasswordBytes)+" bytes")
	case email != "" && strings.EqualFold(password, email):
		return domain.Invalid("password", "must not be the same as the email address")
	case email != "" && strings.EqualFold(password, email[:max(strings.LastIndexByte(email, '@'), 0)]):
		return domain.Invalid("password", "must not be the same as the email address")
	case repeatsOneCharacter(password):
		return domain.Invalid("password", "must not repeat a single character")
	case security.IsCommonPassword(password):
		return domain.Invalid("password", "is too common; it appears on lists of breached passwords")
	}
	return nil
}

func repeatsOneCharacter(s string) bool {
	for _, r := range s {
		return strings.Trim(s, string(r)) == ""
	}
	return false
}

func validateDisplayName(field, v string, required bool) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" && required {
		return "", domain.Invalid(field, "is required")
	}
	if len(v) > 200 {
		return "", domain.Invalid(field, "must be at most 200 characters")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "", domain.Invalid(field, "must not contain control characters")
		}
	}
	return v, nil
}

// validateText bounds free-form text and rejects control characters (which
// includes NUL, something PostgreSQL cannot store).
func validateText(field, v string, max int) (string, error) {
	v = strings.TrimSpace(v)
	if len(v) > max {
		return "", domain.Invalid(field, "must be at most "+itoa(max)+" characters")
	}
	for _, r := range v {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f {
			return "", domain.Invalid(field, "must not contain control characters")
		}
	}
	return v, nil
}

func validateOrigins(origins []string) ([]string, error) {
	out := []string{}
	for _, o := range origins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
			u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
			return nil, domain.Invalid("allowed_origins", "each origin must look like https://app.example.com with no path")
		}
		out = append(out, u.Scheme+"://"+u.Host)
	}
	if len(out) > 50 {
		return nil, domain.Invalid("allowed_origins", "at most 50 origins")
	}
	return out, nil
}

func validateRedirectURIs(uris []string) ([]string, error) {
	out := []string{}
	for _, raw := range uris {
		u, err := url.Parse(raw)
		if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(raw, "*") ||
			((u.Scheme == "http" || u.Scheme == "https") && u.Host == "") {
			return nil, domain.Invalid("redirect_uris", "each URI must be absolute, without fragment or wildcard")
		}
		out = append(out, raw)
	}
	if len(out) > 50 {
		return nil, domain.Invalid("redirect_uris", "at most 50 redirect URIs")
	}
	return out, nil
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
