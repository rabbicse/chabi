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
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
)

// app is the console backend: the browser API (/bff) and the built
// frontend's files. The browser only ever holds a sealed cookie; the tokens,
// the tenant and the client secret stay here.
type app struct {
	cfg      Config
	chabi    chabi.Client
	verifier *verifier
	cookies  *cookieJar
	refresh  *refresher
	now      func() time.Time
	log      *log.Logger
}

func newApp(cfg Config, c chabi.Client, now func() time.Time) (*app, error) {
	jar, err := newCookieJar(cfg, now)
	if err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, chabi: c, verifier: newVerifier(cfg, now), cookies: jar, now: now,
		log: log.New(os.Stderr, "", log.LstdFlags)}
	// The refresh call carries the browser of the request that started it.
	a.refresh = newRefresher(func(ctx context.Context, rt string) (chabi.Tokens, error) {
		return c.Refresh(ctx, rt, chabi.MetaFrom(ctx))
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

	// Browser API: sign-in, then the management routes of manage.go, each
	// one method and path of Chabi's management API under the signed-in
	// tenant. Nothing else under /bff reaches Chabi.
	mux.Handle("/bff/signin", methods{"POST": a.signIn})
	mux.Handle("/bff/signin/mfa", methods{"POST": a.signInMFA})
	mux.Handle("/bff/signout", methods{"POST": a.signOut})
	mux.Handle("/bff/me", methods{"GET": a.session(a.me)})
	a.manageRoutes(mux)

	notFound := func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
	}
	mux.HandleFunc("/bff/", notFound)
	mux.HandleFunc("/api/", notFound)
	mux.HandleFunc("/", notFound) // /bff and /api themselves
	// /api stays API-bound (the canonical-path rule) but serves nothing: the
	// console has no bearer API.

	// Everything else is the frontend. It bypasses the mux, which would
	// answer a path such as /../x with a redirect; static cleans paths itself.
	files := methods{"GET": a.static}
	routes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isAPIPath(r.URL.Path) || r.URL.Path == "/healthz" {
			mux.ServeHTTP(w, r)
			return
		}
		files.ServeHTTP(w, r)
	})
	return a.accessLog(securityHeaders(a.cfg.Secure(), a.recoverer(a.canonicalPath(a.csrf(routes)))))
}

// csrf is CONTRACT.md section 4.1, run before routing, reading the body or
// opening a cookie: a state-changing /bff request must come from a page of
// APP_ORIGIN (Origin byte for byte) and be JSON, which a cross-site form
// cannot send without a CORS preflight this backend never grants.
func (a *app) csrf(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.URL.Path == "/bff" || strings.HasPrefix(r.URL.Path, "/bff/")) &&
			r.Method != http.MethodGet && r.Method != http.MethodHead {
			origins := r.Header.Values("Origin")
			if len(origins) != 1 || origins[0] != a.cfg.AppOrigin || !isJSON(r.Header.Get("Content-Type")) {
				writeError(w, http.StatusForbidden, "forbidden_origin", "cross-site request refused")
				return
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
		// A token must name the tenant introspection gave at sign-in; one
		// naming another tenant, or none, is not this session's.
		if err == nil && c.TenantID != s.TenantID {
			err = errInvalidToken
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
		next := sessionData{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken,
			ExpiresAt: now.Unix() + t.ExpiresIn, SessionID: t.SessionID, TenantID: s.TenantID}
		if next.SessionID == "" {
			a.writeChabiError(w, chabi.Upstream("Chabi's tokens have no session ID"))
			return s, false
		}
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

// signedIn stores fresh tokens and the tenant in the session cookie and
// drops any MFA cookie the request carried.
func (a *app) signedIn(w http.ResponseWriter, r *http.Request, t chabi.Tokens, tenantID string) {
	s := sessionData{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken,
		ExpiresAt: a.now().Unix() + t.ExpiresIn, SessionID: t.SessionID, TenantID: tenantID}
	if !s.valid() {
		a.endSession(r, t.RefreshToken, t.SessionID)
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
	writeJSON(w, http.StatusOK, signInAnswer{MFARequired: false})
}

// signInAnswer is the body of a sign-in step: whether a code is needed next.
type signInAnswer struct {
	MFARequired bool `json:"mfa_required"`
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
	a.admit(w, r, t)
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
	writeJSON(w, http.StatusOK, signInAnswer{MFARequired: true})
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
	a.admit(w, r, t)
}

// endSession ends a session at Chabi with the newest refresh token known.
// The browser may already have gone (closing the tab right after the click);
// the session must still end at Chabi, so the calls keep the request's values
// but not its cancellation, under the upstream timeout. A failure is logged
// by its code only.
func (a *app) endSession(r *http.Request, refreshToken, sessionID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), chabi.Timeout)
	defer cancel()
	// A refresh of this cookie in flight is about to spend its refresh
	// token: wait for it and log out with the new one.
	rt := a.refresh.newest(ctx, refreshToken)
	a.refresh.forget(sessionID)
	if err := a.chabi.Logout(ctx, rt, a.clientMeta(r)); err != nil {
		var e *chabi.Error
		code := "unknown"
		if errors.As(err, &e) {
			code = e.Code
		}
		a.log.Printf("Chabi's logout failed (%s); the cookies are cleared anyway", code)
	}
}

// signOut always succeeds for the browser: both cookies go, and Chabi is
// told to end the session.
func (a *app) signOut(w http.ResponseWriter, r *http.Request) {
	if s, ok := a.cookies.readSession(w, r); ok {
		a.endSession(r, s.RefreshToken, s.SessionID)
	}
	a.cookies.clear(w, a.cookies.name)
	a.cookies.clear(w, a.cookies.mfaName)
	w.WriteHeader(http.StatusNoContent)
}
