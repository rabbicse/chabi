package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"example.com/chabi-fullstack-go-htmx/chabi"
)

// app is the program: the pages, the browser API (/bff) and the bearer API
// (/api). The browser only ever holds a sealed cookie; the
// tokens and the client secret stay here.
type app struct {
	cfg      Config
	chabi    chabi.Client
	verifier *verifier
	notes    *noteStore
	cookies  *cookieJar
	refresh  *refresher
	pages    *pageSet
	mux      *http.ServeMux // /healthz, /bff and /api; the page handlers call it directly
	now      func() time.Time
	log      *log.Logger
}

func newApp(cfg Config, c chabi.Client, notes *noteStore, now func() time.Time) (*app, error) {
	jar, err := newCookieJar(cfg, now)
	if err != nil {
		return nil, err
	}
	pages, err := newPageSet(cfg)
	if err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, chabi: c, pages: pages, verifier: newVerifier(cfg, now), notes: notes, cookies: jar, now: now,
		log: log.New(os.Stderr, "", log.LstdFlags)}
	// The refresh call carries the browser of the request that started it.
	a.refresh = newRefresher(func(ctx context.Context, rt string) (chabi.Tokens, error) {
		t, err := c.Refresh(ctx, rt, chabi.MetaFrom(ctx))
		if err == nil && t.SessionID == "" {
			// Unusable (CONTRACT.md section 4.2): an upstream_error, which the
			// refresher does not remember, as it is not a refusal.
			return chabi.Tokens{}, chabi.Upstream("Chabi's tokens have no session ID")
		}
		return t, err
	}, now)
	return a, nil
}

// methods routes one path by method, answering 405 with Allow for others.
type methods map[string]http.HandlerFunc

func (m methods) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	method := r.Method
	if method == http.MethodHead {
		method = http.MethodGet
	}
	if h, ok := m[method]; ok {
		h(w, r)
		return
	}
	var allow []string
	for _, k := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		if _, ok := m[k]; ok || (k == "HEAD" && m["GET"] != nil) {
			allow = append(allow, k)
		}
	}
	w.Header().Set("Allow", strings.Join(allow, ", "))
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "this path does not take "+r.Method)
}

// handler is every route, wrapped in the CSRF check, the security headers
// and the access log.
func (a *app) handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/healthz", methods{"GET": func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}})

	// Browser API (CONTRACT.md section 5).
	mux.Handle("/bff/info", methods{"GET": a.info})
	mux.Handle("/bff/signup", methods{"POST": a.signUp})
	mux.Handle("/bff/signin", methods{"POST": a.signIn})
	mux.Handle("/bff/signin/mfa", methods{"POST": a.signInMFA})
	mux.Handle("/bff/signout", methods{"POST": a.signOut})
	mux.Handle("/bff/me", methods{"GET": a.session(a.me)})
	mux.Handle("/bff/me/live", methods{"GET": a.session(a.meLive)})
	mux.Handle("/bff/sessions", methods{"GET": a.session(a.sessions)})
	mux.Handle("/bff/sessions/{id}", methods{"DELETE": a.revokeSession})
	mux.Handle("/bff/mfa", methods{"GET": a.session(a.mfa)})
	mux.Handle("/bff/mfa/totp", methods{"POST": a.session(a.beginTOTP)})
	mux.Handle("/bff/mfa/totp/confirm", methods{"POST": a.session(a.confirmTOTP)})
	mux.Handle("/bff/notes", methods{"GET": a.session(a.listNotes), "POST": a.session(a.addNote)})
	mux.Handle("/bff/notes/{id}", methods{"DELETE": a.session(a.deleteNote)})
	mux.Handle("/bff/reports", methods{"GET": a.session(a.reports)})

	// Bearer API (CONTRACT.md section 6): same notes, token instead of cookie.
	mux.Handle("/api/me", methods{"GET": a.bearer(a.apiMe)})
	mux.Handle("/api/notes", methods{"GET": a.bearer(a.listNotes), "POST": a.bearer(a.addNote)})
	mux.Handle("/api/notes/{id}", methods{"DELETE": a.bearer(a.deleteNote)})
	mux.Handle("/api/reports", methods{"GET": a.bearer(a.reports)})

	notFound := func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
	}
	mux.HandleFunc("/bff/", notFound)
	mux.HandleFunc("/api/", notFound)
	mux.HandleFunc("/", notFound) // /bff and /api themselves

	a.mux = mux

	// Everything else is a page or a static file. They bypass the mux, which
	// would answer a path such as /../x with a redirect; the page router
	// matches exact paths itself.
	routes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAPIPath(r.URL.Path) || r.URL.Path == "/healthz" {
			mux.ServeHTTP(w, r)
			return
		}
		a.pageRouter(w, r)
	})
	return a.accessLog(securityHeaders(a.cfg.Secure(), a.recoverer(a.canonicalPath(a.csrf(routes)))))
}

// csrf is CONTRACT.md section 4.1, run before routing, reading the body or
// opening a cookie: a state-changing request must come from a page of
// APP_ORIGIN (Origin byte for byte). Under /bff it must also be JSON, which a
// cross-site form cannot send without a CORS preflight this program never
// grants. The page routes (outside /bff and /api) are form posts, so they
// must be application/x-www-form-urlencoded instead. /api has no check: it
// ignores cookies and needs a bearer token.
func (a *app) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			bff := r.URL.Path == "/bff" || strings.HasPrefix(r.URL.Path, "/bff/")
			if bff || !isAPIPath(r.URL.Path) {
				origins := r.Header.Values("Origin")
				ok := len(origins) == 1 && origins[0] == a.cfg.AppOrigin
				if bff {
					ok = ok && isJSON(r.Header.Get("Content-Type"))
				} else {
					ok = ok && isForm(r.Header.Get("Content-Type"))
				}
				if !ok {
					if bff {
						writeError(w, http.StatusForbidden, "forbidden_origin", "cross-site request refused")
					} else {
						a.errorPage(w, r, http.StatusForbidden, "forbidden_origin")
					}
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// recoverer answers a panic with 500 internal_error in the section 8.1 shape.
// Only the panic's type is logged: its value can hold request data.
func (a *app) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				a.log.Printf("panic while serving %s %s: %T", r.Method, r.URL.Path, v)
				writeError(w, http.StatusInternalServerError, "internal_error", "something went wrong")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// canonicalPath refuses, before CSRF and the mux, any spelling of an API path
// that is not the canonical one: percent-encoding (/%62ff/signin), dot or empty
// segments (/bff/./signin, //bff/signin), another case (/BFF/signin) and a
// path parameter on the first segment (/api;x/me) would
// otherwise reach a handler under a different name than the one CSRF and the
// routes were written for. Such a request is answered 404, whatever its Origin.
func (a *app) canonicalPath(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _, _ := strings.Cut(r.RequestURI, "?")
		if raw == "" {
			raw = r.URL.EscapedPath()
		}
		p := r.URL.Path
		// API-bound: the first segment, cut at the first ';' and folded to
		// lower case, is api or bff. Such a path must be spelled exactly.
		first, _, _ := strings.Cut(strings.TrimPrefix(path.Clean("/"+p), "/"), "/")
		first, _, _ = strings.Cut(strings.ToLower(first), ";")
		if (first == "api" || first == "bff") && (raw != p || p != path.Clean(p) || !isAPIPath(p)) {
			writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
			return
		}
		// A page is reached by its exact spelling too (a trailing slash,
		// percent-encoding, dot or empty segments are not other names for it).
		if raw != p || p != path.Clean(p) {
			a.errorPage(w, r, http.StatusNotFound, "not_found")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// clientMeta is who the browser is, for Chabi (CONTRACT.md section 4.4).
func (a *app) clientMeta(r *http.Request) chabi.ClientMeta {
	ua := r.Header.Get("User-Agent")
	if len(ua) > 512 {
		ua = ua[:512]
	}
	return chabi.ClientMeta{UserAgent: ua, ForwardedFor: a.clientAddr(r)}
}

// clientAddr is the socket peer, or with TRUST_PROXY_HEADERS=true the
// right-most entry of the last X-Forwarded-For line: the one the proxy in
// front added. Entries further left are whatever the browser sent.
func (a *app) clientAddr(r *http.Request) string {
	if a.cfg.TrustProxyHeaders {
		if lines := r.Header.Values("X-Forwarded-For"); len(lines) > 0 {
			last := lines[len(lines)-1]
			entry := strings.TrimSpace(last[strings.LastIndex(last, ",")+1:])
			if ip, err := netip.ParseAddr(entry); err == nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return host
}

// withMeta puts the browser's description in the request context, where the
// Chabi client and the refresher find it.
func (a *app) withMeta(r *http.Request) context.Context {
	return chabi.WithMeta(r.Context(), a.clientMeta(r))
}

// session wraps a "session" endpoint (CONTRACT.md section 5): the cookie must
// open, the tokens are refreshed when they are about to expire (section 4.2)
// and the access token is verified (section 4.3).
func (a *app) session(next func(w http.ResponseWriter, r *http.Request, c claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s, ok := a.sessionFor(w, r)
		if !ok {
			return
		}
		c, err := a.verifier.verify(r.Context(), s.AccessToken, []string{a.cfg.ClientID})
		if err == errKeysUnavailable {
			// Not a verdict on the session: the cookie stays.
			writeError(w, http.StatusServiceUnavailable, chabi.CodeUnavailable, "the sign-in service is unavailable")
			return
		}
		if err != nil {
			a.cookies.clear(w, a.cookies.name)
			writeError(w, http.StatusUnauthorized, err.Error(), "the session's access token is not valid")
			return
		}
		next(w, r.WithContext(withSession(r.Context(), s)), c)
	}
}

type sessionKey struct{}

func withSession(ctx context.Context, s sessionData) context.Context {
	return context.WithValue(ctx, sessionKey{}, s)
}

func sessionFrom(ctx context.Context) sessionData {
	s, _ := ctx.Value(sessionKey{}).(sessionData)
	return s
}

// sessionFor opens the session cookie and refreshes it when fewer than
// SESSION_REFRESH_LEEWAY_SECONDS remain. On false it has answered.
func (a *app) sessionFor(w http.ResponseWriter, r *http.Request) (sessionData, bool) {
	s, ok := a.cookies.readSession(w, r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing_session", "sign in first")
		return s, false
	}
	now := a.now()
	if s.ExpiresAt-now.Unix() >= int64(a.cfg.RefreshLeeway/time.Second) {
		return s, true
	}
	t, err := a.refresh.Do(a.withMeta(r), s.RefreshToken, s.SessionID)
	switch {
	case err == nil:
		// An answer without a session ID is an upstream_error by now (see
		// newApp), handled by the "Not now" case below.
		next := sessionData{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken,
			ExpiresAt: now.Unix() + t.ExpiresIn, SessionID: t.SessionID}
		if err := a.cookies.writeSession(w, next, t.RefreshExpiresIn); err != nil {
			a.log.Printf("sealing the session cookie failed")
			writeError(w, http.StatusInternalServerError, "internal_error", "the session could not be stored")
			return s, false
		}
		return next, true
	case refused(err):
		// The session is over (refresh token spent, revoked, or reused).
		a.cookies.clear(w, a.cookies.name)
		a.writeChabiError(w, err)
		return s, false
	case now.Unix() < s.ExpiresAt:
		// Not now (rate limited, Chabi unreachable) but the token still works.
		return s, true
	default:
		a.writeChabiError(w, err)
		return s, false
	}
}

// userFail answers a failed user call. invalid_token or unauthenticated from
// Chabi means the session ended there (revoked, say), so the cookie goes too.
func (a *app) userFail(w http.ResponseWriter, err error) {
	var e *chabi.Error
	if errors.As(err, &e) && (e.Code == "invalid_token" || e.Code == "unauthenticated") {
		a.cookies.clear(w, a.cookies.name)
	}
	a.writeChabiError(w, err)
}

func (a *app) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, struct {
		Stack     string `json:"stack"`
		Backend   string `json:"backend"`
		Transport string `json:"transport"`
	}{stackID, "go", a.chabi.Name()}) // the client in use, so the badge cannot disagree with it
}

type status struct {
	Status string `json:"status"`
}

// signedIn stores fresh tokens in the session cookie and drops any MFA
// cookie the request carried.
func (a *app) signedIn(w http.ResponseWriter, r *http.Request, t chabi.Tokens, code int) {
	s := sessionData{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken,
		ExpiresAt: a.now().Unix() + t.ExpiresIn, SessionID: t.SessionID}
	if !s.valid() {
		a.writeChabiError(w, chabi.Upstream("Chabi's tokens have no session ID"))
		return
	}
	if err := a.cookies.writeSession(w, s, t.RefreshExpiresIn); err != nil {
		a.log.Printf("sealing the session cookie failed")
		writeError(w, http.StatusInternalServerError, "internal_error", "the session could not be stored")
		return
	}
	if hasCookie(r, a.cookies.mfaName) {
		a.cookies.clear(w, a.cookies.mfaName)
	}
	writeJSON(w, code, status{"signed_in"})
}

func (a *app) signUp(w http.ResponseWriter, r *http.Request) {
	in, ok := readBody(w, r, "name", "email", "password")
	if !ok {
		return
	}
	ctx := a.withMeta(r)
	if _, err := a.chabi.Register(ctx, chabi.Register{Email: in["email"], Password: in["password"], Name: in["name"]}); err != nil {
		a.writeChabiError(w, err)
		return
	}
	t, err := a.chabi.Login(ctx, in["email"], in["password"], chabi.MetaFrom(ctx))
	if err != nil {
		var e *chabi.Error
		if errors.As(err, &e) {
			switch e.Code {
			// Chabi hides whether the address already had an account, so a
			// sign-up that cannot sign in reads the same either way.
			case "invalid_credentials", "email_not_verified", chabi.CodeMFARequired, "account_locked":
				writeJSON(w, http.StatusAccepted, status{"check_email"})
				return
			}
		}
		a.writeChabiError(w, err)
		return
	}
	a.signedIn(w, r, t, http.StatusCreated)
}

func (a *app) signIn(w http.ResponseWriter, r *http.Request) {
	in, ok := readBody(w, r, "email", "password")
	if !ok {
		return
	}
	t, err := a.chabi.Login(r.Context(), in["email"], in["password"], a.clientMeta(r))
	var e *chabi.Error
	if errors.As(err, &e) && e.Code == chabi.CodeMFARequired {
		a.mfaRequired(w, e)
		return
	}
	if err != nil {
		a.writeChabiError(w, err)
		return
	}
	a.signedIn(w, r, t, http.StatusOK)
}

// mfaRequired keeps Chabi's MFA token in the sealed MFA cookie; the browser
// only learns that a code is needed.
func (a *app) mfaRequired(w http.ResponseWriter, e *chabi.Error) {
	token := e.Details["mfa_token"]
	if token == "" {
		a.writeChabiError(w, chabi.Upstream("mfa_required without an MFA token"))
		return
	}
	life := int64(mfaCookieSeconds)
	if raw, present := e.Details["expires_in"]; present {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 { // not a number, or a token already over
			a.writeChabiError(w, chabi.Upstream("mfa_required with an unusable expires_in"))
			return
		}
		life = min(life, n)
	}
	if err := a.cookies.writeMFA(w, mfaData{MFAToken: token, ExpiresAt: a.now().Unix() + life}); err != nil {
		a.log.Printf("sealing the MFA cookie failed")
		writeError(w, http.StatusInternalServerError, "internal_error", "the sign-in could not be stored")
		return
	}
	writeJSON(w, http.StatusOK, status{"mfa_required"})
}

func (a *app) signInMFA(w http.ResponseWriter, r *http.Request) {
	in, ok := readBody(w, r, "code")
	if !ok {
		return
	}
	m, ok := a.cookies.readMFA(r)
	if !ok {
		a.cookies.clear(w, a.cookies.mfaName)
		writeError(w, http.StatusUnauthorized, "invalid_mfa_token", "sign in again")
		return
	}
	t, err := a.chabi.LoginMFA(r.Context(), m.MFAToken, in["code"], a.clientMeta(r))
	if err != nil {
		var e *chabi.Error
		if errors.As(err, &e) && (e.Code == "invalid_mfa_token" || e.Code == "account_locked") {
			a.cookies.clear(w, a.cookies.mfaName) // this sign-in attempt is over
		}
		// invalid_mfa_code keeps the cookie: the user may try another code.
		a.writeChabiError(w, err)
		return
	}
	a.signedIn(w, r, t, http.StatusOK)
}

// signOut always succeeds for the browser: both cookies go, and Chabi is
// told to end the session with the newest refresh token known.
func (a *app) signOut(w http.ResponseWriter, r *http.Request) {
	if s, ok := a.cookies.readSession(w, r); ok {
		// The browser may already have gone (closing the tab right after the
		// click); the session must still end at Chabi. So these calls keep
		// the request's values but not its cancellation, under the upstream
		// timeout.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), chabi.Timeout)
		defer cancel()
		// A refresh of this cookie in flight is about to spend its refresh
		// token: wait for it and log out with the new one.
		rt := a.refresh.newest(ctx, s.RefreshToken)
		a.refresh.forget(s.SessionID)
		if err := a.chabi.Logout(ctx, rt, a.clientMeta(r)); err != nil {
			var e *chabi.Error
			code := "unknown"
			if errors.As(err, &e) {
				code = e.Code
			}
			a.log.Printf("sign-out: Chabi's logout failed (%s); the cookies are cleared anyway", code)
		}
	}
	a.cookies.clear(w, a.cookies.name)
	a.cookies.clear(w, a.cookies.mfaName)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) me(w http.ResponseWriter, r *http.Request, _ claims) {
	s := sessionFrom(r.Context())
	p, err := a.chabi.Me(a.withMeta(r), s.AccessToken)
	if err != nil {
		a.userFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Sub         string   `json:"sub"`
		Email       string   `json:"email"`
		Name        string   `json:"name"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		SessionID   string   `json:"session_id"`
	}{p.Sub, p.Email, p.Name, list(p.Roles), list(p.Permissions), s.SessionID})
}

// meLive asks Chabi whether the session's token is still live, which a local
// verification cannot tell (a revoked session's token verifies until it expires).
func (a *app) meLive(w http.ResponseWriter, r *http.Request, _ claims) {
	s := sessionFrom(r.Context())
	in, err := a.chabi.Introspect(a.withMeta(r), s.AccessToken)
	if err != nil {
		a.userFail(w, err)
		return
	}
	if !in.Active {
		a.cookies.clear(w, a.cookies.name)
		writeError(w, http.StatusUnauthorized, "invalid_token", "the session has ended")
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Active      bool     `json:"active"`
		Sub         string   `json:"sub"`
		Email       string   `json:"email"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		SessionID   string   `json:"session_id"`
	}{true, in.Sub, in.Email, list(in.Roles), list(in.Permissions), in.SessionID})
}

type sessionView struct {
	ID        string `json:"id"`
	IP        string `json:"ip"`
	UserAgent string `json:"user_agent"`
	CreatedAt string `json:"created_at"`
	Current   bool   `json:"current"`
}

func (a *app) sessions(w http.ResponseWriter, r *http.Request, _ claims) {
	s := sessionFrom(r.Context())
	list, err := a.chabi.Sessions(a.withMeta(r), s.AccessToken)
	if err != nil {
		a.userFail(w, err)
		return
	}
	items := make([]sessionView, len(list))
	for i, x := range list {
		items[i] = sessionView{x.ID, x.IP, x.UserAgent, rfc3339(x.CreatedAt), x.ID == s.SessionID}
	}
	writeJSON(w, http.StatusOK, struct {
		Items []sessionView `json:"items"`
	}{items})
}

var sessionIDRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (a *app) revokeSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !sessionIDRE.MatchString(id) {
		writeError(w, http.StatusNotFound, "not_found", "no such session")
		return
	}
	a.session(func(w http.ResponseWriter, r *http.Request, _ claims) {
		s := sessionFrom(r.Context())
		if err := a.chabi.RevokeSession(a.withMeta(r), s.AccessToken, id); err != nil {
			a.userFail(w, err)
			return
		}
		if id == s.SessionID {
			// Ending this browser's own session is signing out.
			a.refresh.forget(id)
			a.cookies.clear(w, a.cookies.name)
		}
		w.WriteHeader(http.StatusNoContent)
	})(w, r)
}

func (a *app) mfa(w http.ResponseWriter, r *http.Request, _ claims) {
	m, err := a.chabi.MFA(a.withMeta(r), sessionFrom(r.Context()).AccessToken)
	if err != nil {
		a.userFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Enabled           bool `json:"enabled"`
		RecoveryCodesLeft int  `json:"recovery_codes_left"`
	}{m.Enabled, m.RecoveryCodesLeft})
}

// beginTOTP is one of the two answers that show the user a secret of their
// own: the authenticator secret, once.
func (a *app) beginTOTP(w http.ResponseWriter, r *http.Request, _ claims) {
	in, ok := readBody(w, r, "password")
	if !ok {
		return
	}
	t, err := a.chabi.BeginTOTP(a.withMeta(r), sessionFrom(r.Context()).AccessToken, in["password"])
	if err != nil {
		a.userFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}{t.Secret, t.OTPAuthURI})
}

// confirmTOTP answers the recovery codes, once.
func (a *app) confirmTOTP(w http.ResponseWriter, r *http.Request, _ claims) {
	in, ok := readBody(w, r, "code")
	if !ok {
		return
	}
	codes, err := a.chabi.ConfirmTOTP(a.withMeta(r), sessionFrom(r.Context()).AccessToken, in["code"])
	if err != nil {
		a.userFail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}{list(codes)})
}
