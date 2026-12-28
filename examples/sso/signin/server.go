package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"example.com/chabi-sso-example/internal/devtls"
	"example.com/chabi-sso-example/internal/web"
)

// config is the sign-in app's settings, from SIGNIN_* and the other
// environment variables (see main.go). run checks it.
type config struct {
	Addr         string // SIGNIN_ADDR, default :4000
	ChabiURL     string // CHABI_URL
	ClientID     string // SIGNIN_CLIENT_ID
	ClientSecret string // SIGNIN_CLIENT_SECRET
	TokenKey     string // SIGNIN_TOKEN_KEY: 32 bytes, base64
	Cookie       string // SIGNIN_COOKIE, default __Host-signin
	TLSCert      string // TLS_CERT, optional
	TLSKey       string // TLS_KEY, optional
}

var cookieNameRE = regexp.MustCompile(`^__Host-[A-Za-z0-9_-]+$`)

// check fills the defaults and returns the sealing key, or says what is wrong.
func (c *config) check() ([]byte, error) {
	if c.Addr == "" {
		c.Addr = ":4000"
	}
	if c.Cookie == "" {
		c.Cookie = DefaultCookieName
	}
	var missing []string
	for _, v := range []struct{ name, value string }{
		{"CHABI_URL", c.ChabiURL}, {"SIGNIN_CLIENT_ID", c.ClientID},
		{"SIGNIN_CLIENT_SECRET", c.ClientSecret}, {"SIGNIN_TOKEN_KEY", c.TokenKey},
	} {
		if v.value == "" {
			missing = append(missing, v.name)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	if u, err := url.Parse(c.ChabiURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("CHABI_URL must be an http or https URL")
	}
	key, err := base64.StdEncoding.DecodeString(c.TokenKey)
	if err != nil || len(key) != 32 {
		return nil, errors.New("SIGNIN_TOKEN_KEY must be 32 bytes, base64 encoded (openssl rand -base64 32)")
	}
	if !cookieNameRE.MatchString(c.Cookie) {
		return nil, errors.New("SIGNIN_COOKIE must start with __Host- and use only letters, digits, _ and -")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return nil, errors.New("set both TLS_CERT and TLS_KEY, or neither")
	}
	return key, nil
}

// run checks cfg and serves HTTPS until ctx ends.
func run(ctx context.Context, cfg config, logger *log.Logger) error {
	s, err := newServer(cfg, logger, nil)
	if err != nil {
		return err
	}
	tlsCfg, err := devtls.Config(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return fmt.Errorf("TLS: %w", err)
	}
	addr := cfg.Addr
	if addr == "" {
		addr = ":4000"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// The request log (route, status, Chabi error code) is the only log;
		// net/http's own messages carry client addresses and are dropped.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			return err
		}
		if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}
}

// server is the sign-in app.
type server struct {
	sessions *Sessions
	sealer   *Sealer
	chabi    *Chabi
	log      *log.Logger
	bg       sync.WaitGroup // background calls to Chabi (idle sign-outs)
}

// newServer checks cfg and builds the app. hc is the client for calls to
// Chabi (nil for the default).
func newServer(cfg config, logger *log.Logger, hc *http.Client) (*server, error) {
	key, err := cfg.check()
	if err != nil {
		return nil, err
	}
	sealer, err := NewSealer(key)
	if err != nil {
		return nil, err
	}
	s := &server{
		sessions: NewSessions(time.Now, cfg.Cookie),
		sealer:   sealer,
		chabi:    newChabi(cfg.ChabiURL, cfg.ClientID, cfg.ClientSecret, hc),
		log:      logger,
	}
	s.sessions.OnIdleDrop = s.endIdle
	return s, nil
}

// idleLogoutTimeout bounds the background sign-outs of idle browsers.
const idleLogoutTimeout = 10 * time.Second

// endIdle ends, at Chabi, the shared sign-ins of browsers dropped for being
// idle: without the browser session nobody could press "Sign out everywhere"
// for them any more. It is best effort, in the background, and errors are
// ignored (never logged: they would be about a token).
func (s *server) endIdle(sealed [][]byte) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), idleLogoutTimeout)
		defer cancel()
		for _, b := range sealed {
			if tok, err := s.sealer.Open(b); err == nil {
				_ = s.chabi.Logout(ctx, tok)
			}
		}
	}()
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	s.handle(mux, "GET /authorize", "/authorize", s.authorize)
	s.handle(mux, "POST /login", "/login", s.login)
	s.handle(mux, "POST /mfa", "/mfa", s.mfa)
	s.handle(mux, "GET /{$}", "/", s.account)
	s.handle(mux, "POST /logout", "/logout", s.logout)
	s.handle(mux, "GET /style.css", "/style.css", serveCSS)
	return web.Secure(s.logged(mux))
}

// Request log: one line per request with the route, the status, the Chabi
// error code and, for an error whose redirect_to was refused, that it was.

type logKey struct{}

type logEntry struct {
	route, code string
	refused     bool // Chabi's redirect_to for an error
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

func (s *server) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e := &logEntry{route: "unmatched"}
		sw := &statusWriter{ResponseWriter: w}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), logKey{}, e)))
		if sw.status == 0 {
			sw.status = http.StatusOK
		}
		line := fmt.Sprintf("route=%s status=%d chabi_code=%s", e.route, sw.status, e.code)
		if e.refused {
			line += " redirect_to=refused"
		}
		s.log.Print(line)
	})
}

func (s *server) handle(mux *http.ServeMux, pattern, route string, h http.HandlerFunc) {
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		if e, ok := r.Context().Value(logKey{}).(*logEntry); ok {
			e.route = route
		}
		h(w, r)
	})
}

// noteCode records Chabi's error code for the request log.
func noteCode(r *http.Request, code string) {
	if e, ok := r.Context().Value(logKey{}).(*logEntry); ok {
		e.code = code
	}
}

// noteRefused records for the request log that an address from Chabi did not
// lead back to the app. The address itself is never logged.
func noteRefused(r *http.Request) {
	if e, ok := r.Context().Value(logKey{}).(*logEntry); ok {
		e.refused = true
	}
}

func asChabi(err error) *ChabiError {
	var ce *ChabiError
	if errors.As(err, &ce) {
		return ce
	}
	return &ChabiError{Code: "chabi_unreachable"}
}

// Pages.

func (s *server) fail(w http.ResponseWriter, status int, title, message, code string) {
	render(w, status, "error", page{Title: title, Message: message, Code: code})
}

func (s *server) chabiFailed(w http.ResponseWriter, r *http.Request, ce *ChabiError) {
	noteCode(r, ce.Code)
	status := http.StatusBadRequest
	if ce.Status == 0 || ce.Status >= 500 || ce.Code == "unexpected_response" {
		status = http.StatusBadGateway
	}
	s.fail(w, status, "Sign-in did not finish", "Chabi did not give a code for this request.", ce.Code)
}

func (s *server) staleBrowser(w http.ResponseWriter) {
	s.fail(w, http.StatusConflict, "Sign-in did not finish",
		"This browser's session changed while the request was running.", "")
}

func (s *server) loginForm(w http.ResponseWriter, status int, b *Browser, id, message, typed string) {
	p := page{Title: "Sign in", Message: message, Request: id, CSRF: b.CSRF, TypedEmail: typed}
	if a := s.sessions.Account(b); a != nil {
		p.Email = a.Email
	}
	render(w, status, "login", p)
}

func (s *server) mfaForm(w http.ResponseWriter, status int, b *Browser, id, message string) {
	render(w, status, "mfa", page{Title: "Two-step sign-in", Message: message, Request: id, CSRF: b.CSRF})
}

// The authorization request.

// required are the parameters an authorization request must have.
var required = []string{"client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method"}

// maxAgeRE is a JSON number Chabi can take: no sign, no leading zero.
var maxAgeRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,17})$`)

// checkRequest returns the request's parameters unchanged, or false. Only the
// parameters Chabi takes are allowed, each once: anything else (an sso_token
// or an email in the URL, say) is refused, never dropped or passed on.
func checkRequest(q url.Values) (url.Values, bool) {
	allowed := map[string]bool{}
	for _, k := range forwarded {
		allowed[k] = true
	}
	out := url.Values{}
	for k, v := range q {
		if !allowed[k] || len(v) != 1 {
			return nil, false
		}
		out[k] = []string{v[0]}
	}
	for _, k := range required {
		if out.Get(k) == "" {
			return nil, false
		}
	}
	if out.Get("code_challenge_method") != "S256" {
		return nil, false
	}
	if v, ok := out["max_age"]; ok && !maxAgeRE.MatchString(v[0]) {
		return nil, false
	}
	return out, true
}

func promptNone(params url.Values) bool {
	for _, p := range strings.Fields(params.Get("prompt")) {
		if p == "none" {
			return true
		}
	}
	return false
}

// GET /authorize: an app's authorization request.
func (s *server) authorize(w http.ResponseWriter, r *http.Request) {
	params, ok := checkRequest(r.URL.Query())
	if !ok {
		s.fail(w, http.StatusBadRequest, "This sign-in request is not valid",
			"It needs client_id, redirect_uri, state, code_challenge and code_challenge_method=S256, each once, and nothing else.", "")
		return
	}
	b := s.sessions.Get(r)
	if b == nil {
		b = s.sessions.Start(w)
	}
	id, err := s.sessions.AddRequest(b, &Pending{Params: params})
	if err != nil {
		s.staleBrowser(w)
		return
	}
	code, silent := "login_required", promptNone(params)
	// With prompt=none Chabi is asked also when there is no shared sign-in: the
	// app expects the answer at its redirect_uri, and only Chabi knows whether
	// that address is the app's.
	if tok := s.token(b); tok != "" || silent {
		auth, err := s.chabi.Authorize(r.Context(), params, Credentials{}, tok)
		if err == nil {
			s.sessions.TakeRequest(b, id)
			s.redirect(w, r, params, auth)
			return
		}
		ce := asChabi(err)
		noteCode(r, ce.Code)
		if silent && leadsBack(ce.RedirectTo, params) {
			s.sessions.TakeRequest(b, id)
			seeOther(w, ce.RedirectTo)
			return
		}
		if silent && ce.RedirectTo != "" {
			noteRefused(r)
		}
		if ce.Code != "login_required" && ce.Code != "account_selection_required" {
			s.sessions.TakeRequest(b, id)
			s.chabiFailed(w, r, ce)
			return
		}
		code = ce.Code
	}
	if silent {
		// The app asked for no page, and Chabi gave no address that leads back
		// to it: show an error, never the form.
		s.sessions.TakeRequest(b, id)
		s.fail(w, http.StatusBadRequest, "Sign-in needed", "The app asked to sign in without showing anything, and that is not possible now.", code)
		return
	}
	s.loginForm(w, http.StatusOK, b, id, "", "")
}

// token opens the browser's sso_token, or returns "".
func (s *server) token(b *Browser) string {
	a := s.sessions.Account(b)
	if a == nil {
		return ""
	}
	tok, err := s.sealer.Open(a.SealedToken)
	if err != nil {
		return ""
	}
	return tok
}

// postForm parses a form post and checks its CSRF token. On failure it has
// answered 403. A login or MFA page from before a sign-in in another tab (the
// session, and with it the CSRF token, changed) is shown again for the same
// request, so that tab can still finish; nothing is sent to Chabi.
func (s *server) postForm(w http.ResponseWriter, r *http.Request, form string) (*Browser, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.fail(w, http.StatusBadRequest, "The form could not be read", "", "")
		return nil, false
	}
	b := s.sessions.Get(r)
	if b != nil && web.CSRFOK(b.CSRF, r.PostForm.Get("csrf")) {
		return b, true
	}
	const again = "This page was out of date. Please try again."
	if id := r.PostForm.Get("request"); b != nil && id != "" && s.sessions.HasRequest(b, id) {
		switch form {
		case "login":
			s.loginForm(w, http.StatusForbidden, b, id, again, "")
			return nil, false
		case "mfa":
			s.mfaForm(w, http.StatusForbidden, b, id, again)
			return nil, false
		}
	}
	s.fail(w, http.StatusForbidden, "This form cannot be used",
		"It has expired or did not come from this site. Go back to the app and start again.", "")
	return nil, false
}

func (s *server) requestGone(w http.ResponseWriter) {
	s.fail(w, http.StatusBadRequest, "This sign-in request is no longer valid",
		"It was already used or has expired. Go back to the app and start again.", "")
}

// POST /login: email and password for a pending request.
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	b, ok := s.postForm(w, r, "login")
	if !ok {
		return
	}
	p, ok := s.sessions.TakeRequest(b, r.PostForm.Get("request"))
	if !ok || p.MFAToken != "" {
		s.requestGone(w)
		return
	}
	email := strings.TrimSpace(r.PostForm.Get("email"))
	// The old sso_token goes with the credentials, so that Chabi ends the old
	// shared sign-in when another account signs in.
	auth, err := s.chabi.Authorize(r.Context(), p.Params,
		Credentials{Email: email, Password: r.PostForm.Get("password")}, s.token(b))
	s.signedIn(w, r, b, p, email, auth, err)
}

// POST /mfa: the code for a pending request that needs the second step.
func (s *server) mfa(w http.ResponseWriter, r *http.Request) {
	b, ok := s.postForm(w, r, "mfa")
	if !ok {
		return
	}
	p, ok := s.sessions.TakeRequest(b, r.PostForm.Get("request"))
	if !ok || p.MFAToken == "" {
		s.requestGone(w)
		return
	}
	auth, err := s.chabi.Authorize(r.Context(), p.Params,
		Credentials{MFAToken: p.MFAToken, MFACode: strings.TrimSpace(r.PostForm.Get("code"))}, s.token(b))
	s.signedIn(w, r, b, p, p.Email, auth, err)
}

// signedIn handles Chabi's answer to a sign-in. Each form shown again gets a
// new request ID for the same parameters, because every ID is single use.
func (s *server) signedIn(w http.ResponseWriter, r *http.Request, b *Browser, p *Pending, email string, auth *Authorization, err error) {
	if err != nil {
		ce := asChabi(err)
		noteCode(r, ce.Code)
		var next *Pending
		switch {
		case ce.Code == "mfa_required" && ce.MFAToken != "":
			next = &Pending{Params: p.Params, MFAToken: ce.MFAToken, Email: email}
		case ce.Code == "invalid_mfa_code" && p.MFAToken != "":
			next = &Pending{Params: p.Params, MFAToken: p.MFAToken, Email: p.Email}
		case ce.Code == "invalid_credentials" && p.MFAToken == "":
			next = &Pending{Params: p.Params}
		default:
			s.chabiFailed(w, r, ce)
			return
		}
		id, err := s.sessions.AddRequest(b, next)
		if err != nil {
			s.staleBrowser(w)
			return
		}
		switch ce.Code {
		case "mfa_required":
			s.mfaForm(w, http.StatusOK, b, id, "")
		case "invalid_mfa_code":
			s.mfaForm(w, http.StatusUnauthorized, b, id, "The code is not right.")
		default:
			s.loginForm(w, http.StatusUnauthorized, b, id, "The email or password is not right.", email)
		}
		return
	}
	if auth.SSOToken == "" {
		s.chabiFailed(w, r, &ChabiError{Status: http.StatusOK, Code: "unexpected_response"})
		return
	}
	// A new session ID at every sign-in.
	nb := s.sessions.Rotate(w, b)
	if nb == nil {
		s.staleBrowser(w)
		return
	}
	// The token is kept sealed, also after it expires, so "sign out
	// everywhere" can still end it.
	if !s.sessions.SetAccount(nb, &Account{Email: email, SealedToken: s.sealer.Seal(auth.SSOToken), ExpiresAt: auth.SSOExpiresAt}) {
		s.staleBrowser(w)
		return
	}
	s.redirect(w, r, p.Params, auth)
}

// leadsBack reports whether to, a redirect_to from Chabi, is the request's
// redirect_uri followed by a query, with no fragment, space or line break. It
// is the one rule for sending a browser anywhere, for a code or an error.
func leadsBack(to string, params url.Values) bool {
	base := params.Get("redirect_uri")
	return base != "" && strings.HasPrefix(to, base+"?") && !strings.ContainsAny(to, "\r\n\t #")
}

func seeOther(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// redirect sends the browser to Chabi's redirect_to if it leads back to the
// app that asked. Otherwise it shows a page.
func (s *server) redirect(w http.ResponseWriter, r *http.Request, params url.Values, auth *Authorization) {
	if !leadsBack(auth.RedirectTo, params) {
		noteCode(r, "unexpected_redirect")
		s.fail(w, http.StatusBadGateway, "Sign-in did not finish",
			"Chabi's answer did not lead back to the app that asked.", "unexpected_redirect")
		return
	}
	seeOther(w, auth.RedirectTo)
}

// GET /: the account page.
func (s *server) account(w http.ResponseWriter, r *http.Request) {
	p := page{Title: "Your account"}
	if b := s.sessions.Get(r); b != nil {
		if a := s.sessions.Account(b); a != nil {
			p.Email, p.ExpiresAt, p.CSRF = a.Email, a.ExpiresAt, b.CSRF
		}
	}
	render(w, http.StatusOK, "account", p)
}

// POST /logout: sign out everywhere. The token is kept until Chabi confirms.
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	b, ok := s.postForm(w, r, "")
	if !ok {
		return
	}
	a := s.sessions.Account(b)
	if a != nil {
		tok, err := s.sealer.Open(a.SealedToken)
		if err != nil {
			err = &ChabiError{Code: "token_unreadable"} // not Chabi's, but logged the same way
		} else {
			err = s.chabi.Logout(r.Context(), tok)
		}
		if err != nil {
			ce := asChabi(err)
			noteCode(r, ce.Code)
			render(w, http.StatusBadGateway, "account", page{Title: "Your account",
				Message: "Sign-out did not finish; try again.", Email: a.Email, ExpiresAt: a.ExpiresAt, CSRF: b.CSRF})
			return
		}
	}
	s.sessions.End(w, b)
	render(w, http.StatusOK, "account", page{Title: "Signed out everywhere"})
}
