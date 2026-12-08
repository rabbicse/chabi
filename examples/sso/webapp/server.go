package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"example.com/chabi-sso-example/internal/devtls"
	"example.com/chabi-sso-example/internal/web"
)

// config is the web app's settings, from the environment (see main.go). run
// checks it.
type config struct {
	Name         string // APP_NAME, shown as the page heading
	Addr         string // APP_ADDR, default the port of APP_ORIGIN
	Origin       string // APP_ORIGIN, e.g. https://localhost:4001
	ClientID     string // APP_CLIENT_ID
	ClientSecret string // APP_CLIENT_SECRET
	Cookie       string // APP_COOKIE, e.g. __Host-app-a
	SigninURL    string // SIGNIN_URL, the sign-in app
	ChabiURL     string // CHABI_URL, where this server reaches Chabi
	Issuer       string // CHABI_ISSUER, Chabi's issuer value
	OtherAppURL  string // OTHER_APP_URL, optional: a link only
	TLSCert      string // TLS_CERT, optional
	TLSKey       string // TLS_KEY, optional
}

var cookieNameRE = regexp.MustCompile(`^__Host-[A-Za-z0-9_-]+$`)

func httpURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil
}

// check fills the defaults, or says what is wrong.
func (c *config) check() error {
	var missing []string
	for _, v := range []struct{ name, value string }{
		{"APP_NAME", c.Name}, {"APP_ORIGIN", c.Origin}, {"APP_CLIENT_ID", c.ClientID},
		{"APP_CLIENT_SECRET", c.ClientSecret}, {"APP_COOKIE", c.Cookie}, {"SIGNIN_URL", c.SigninURL},
		{"CHABI_URL", c.ChabiURL}, {"CHABI_ISSUER", c.Issuer},
	} {
		if v.value == "" {
			missing = append(missing, v.name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing %s", strings.Join(missing, ", "))
	}
	c.Origin = strings.TrimSuffix(c.Origin, "/")
	u, err := url.Parse(c.Origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("APP_ORIGIN must be an https origin with no path, like https://localhost:4001")
	}
	if c.Addr == "" {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		c.Addr = ":" + port
	}
	if !cookieNameRE.MatchString(c.Cookie) {
		return errors.New("APP_COOKIE must start with __Host- and use only letters, digits, _ and -")
	}
	for _, v := range []struct{ name, value string }{
		{"SIGNIN_URL", c.SigninURL}, {"CHABI_URL", c.ChabiURL}, {"CHABI_ISSUER", c.Issuer},
	} {
		if !httpURL(v.value) {
			return fmt.Errorf("%s must be an http or https URL", v.name)
		}
	}
	if c.OtherAppURL != "" && !httpURL(c.OtherAppURL) {
		return errors.New("OTHER_APP_URL must be an http or https URL")
	}
	c.SigninURL = strings.TrimRight(c.SigninURL, "/")
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("set both TLS_CERT and TLS_KEY, or neither")
	}
	return nil
}

// run checks cfg and serves HTTPS until ctx ends.
func run(ctx context.Context, cfg config, logger *log.Logger) error {
	s, err := newServer(cfg, logger, nil)
	if err != nil {
		return err
	}
	tlsCfg, err := devtls.Config(s.cfg.TLSCert, s.cfg.TLSKey)
	if err != nil {
		return fmt.Errorf("TLS: %w", err)
	}
	ln, err := net.Listen("tcp", s.cfg.Addr)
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
		// The request log (route, status, error code) is the only log;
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

// server is the web app.
type server struct {
	cfg      config
	sessions *Sessions
	chabi    *Chabi
	log      *log.Logger
}

// newServer checks cfg and builds the app. hc is the client for calls to
// Chabi (nil for the default).
func newServer(cfg config, logger *log.Logger, hc *http.Client) (*server, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	c, err := newChabi(cfg.ChabiURL, cfg.Issuer, cfg.ClientID, cfg.ClientSecret, hc)
	if err != nil {
		return nil, err
	}
	return &server{cfg: cfg, sessions: NewSessions(time.Now, cfg.Cookie), chabi: c, log: logger}, nil
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	s.handle(mux, "GET /{$}", "/", s.home)
	s.handle(mux, "GET /login", "/login", s.login)
	s.handle(mux, "GET /callback", "/callback", s.callback)
	s.handle(mux, "POST /check", "/check", s.check)
	s.handle(mux, "POST /refresh", "/refresh", s.refresh)
	s.handle(mux, "POST /logout", "/logout", s.logout)
	s.handle(mux, "GET /style.css", "/style.css", serveCSS)
	return web.Secure(s.logged(mux))
}

// Request log: one line per request with the route, the status and an error
// code, and nothing else (no token, code, state or secret).

type logKey struct{}

type logEntry struct{ route, code string }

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
		s.log.Printf("route=%s status=%d code=%s", e.route, sw.status, e.code)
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

// noteCode records an error code (Chabi's or this app's) for the request log.
func noteCode(r *http.Request, code string) {
	if e, ok := r.Context().Value(logKey{}).(*logEntry); ok {
		e.code = code
	}
}

// Pages.

func (s *server) page() page { return page{App: s.cfg.Name, OtherApp: s.cfg.OtherAppURL} }

func (s *server) fail(w http.ResponseWriter, r *http.Request, status int, title, detail, code string) {
	if code != "" {
		noteCode(r, code)
	}
	p := s.page()
	p.Title, p.Detail, p.Code = title, detail, code
	render(w, status, "error", p)
}

// signInFailed is the page for every callback that starts no session.
func (s *server) signInFailed(w http.ResponseWriter, r *http.Request, status int, detail, code string) {
	s.fail(w, r, status, "Sign-in did not finish", detail, code)
}

// show renders the home page for b (signed in or not) with a message.
func (s *server) show(w http.ResponseWriter, status int, b *Browser, message string) {
	p := s.page()
	p.Message = message
	if a := s.sessions.Account(b); a != nil {
		p.Email, p.CSRF = a.Email, b.CSRF
	}
	render(w, status, "home", p)
}

// GET /: who is signed in here.
func (s *server) home(w http.ResponseWriter, r *http.Request) {
	s.show(w, http.StatusOK, s.sessions.Get(r), "")
}

// GET /login: start a sign-in at the sign-in app.
func (s *server) login(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	prompt := q.Get("prompt")
	if len(q["prompt"]) > 1 || (prompt != "" && prompt != "login" && prompt != "none") {
		s.fail(w, r, http.StatusBadRequest, "This sign-in link is not valid", "prompt may only be login or none.", "")
		return
	}
	b := s.sessions.Get(r)
	if b == nil {
		b = s.sessions.Start(w)
	}
	state, nonce, verifier := web.RandomID(), web.RandomID(), web.RandomID()
	if !s.sessions.AddAttempt(b, state, &Attempt{Nonce: nonce, Verifier: verifier}) {
		s.fail(w, r, http.StatusConflict, "Sign-in did not start", "This browser's session changed while the request was running. Try again.", "")
		return
	}
	params := url.Values{
		"client_id":             {s.cfg.ClientID},
		"redirect_uri":          {s.redirectURI()},
		"response_type":         {"code"},
		"scope":                 {"openid email"},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge(verifier)},
		"code_challenge_method": {"S256"},
	}
	if prompt != "" {
		params.Set("prompt", prompt)
	}
	w.Header().Set("Location", s.cfg.SigninURL+"/authorize?"+params.Encode())
	w.WriteHeader(http.StatusSeeOther)
}

func (s *server) redirectURI() string { return s.cfg.Origin + "/callback" }

// GET /callback: the sign-in app sends the browser back with a code. The
// attempt is taken (used up) first, so a state works once and only in the
// browser that started it; then nothing else is trusted until it checks out.
func (s *server) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	b := s.sessions.Get(r)
	att, ok := s.sessions.TakeAttempt(b, q.Get("state"))
	if !ok {
		s.signInFailed(w, r, http.StatusBadRequest,
			"This answer does not belong to a sign-in started in this browser, was already used or has expired. Start again.", "")
		return
	}
	// iss is checked first, also for an error answer (RFC 9207, section 2.4).
	if q.Get("iss") != s.cfg.Issuer {
		s.signInFailed(w, r, http.StatusBadRequest, "The answer did not come from the expected Chabi.", "wrong_issuer")
		return
	}
	if e := q.Get("error"); e != "" {
		code := "unexpected_response"
		if codeRE.MatchString(e) {
			code = e
		}
		s.signInFailed(w, r, http.StatusBadRequest, "The sign-in was refused.", code)
		return
	}
	code := q.Get("code")
	if code == "" {
		s.signInFailed(w, r, http.StatusBadRequest, "The answer had no code.", "missing_code")
		return
	}
	tokens, err := s.chabi.Exchange(r.Context(), code, att.Verifier, s.redirectURI())
	if err != nil {
		ce := asChabi(err)
		s.signInFailed(w, r, statusFor(ce), "Chabi did not give tokens for this code.", ce.Code)
		return
	}
	acct, err := s.chabi.Verify(r.Context(), tokens, att.Nonce, "")
	if err != nil {
		ce := asChabi(err)
		// Best effort: end the Chabi session these tokens opened.
		s.chabi.Logout(r.Context(), tokens.RefreshToken)
		s.signInFailed(w, r, statusFor(ce), "Chabi's tokens did not pass the checks.", ce.Code)
		return
	}
	// A new session ID at every sign-in.
	if s.sessions.SignIn(w, b, acct) == nil {
		s.signInFailed(w, r, http.StatusConflict, "This browser's session changed while the request was running.", "")
		return
	}
	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
}

func statusFor(ce *ChabiError) int {
	if ce.Status == 0 || ce.Status >= 500 || ce.Status == http.StatusOK || ce.Code == "unexpected_response" {
		return http.StatusBadGateway
	}
	return http.StatusBadRequest
}

// postForm parses a form post and checks its CSRF token against this
// browser's session. On failure it has answered 403.
func (s *server) postForm(w http.ResponseWriter, r *http.Request) (*Browser, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "The form could not be read", "", "")
		return nil, false
	}
	b := s.sessions.Get(r)
	if b != nil && web.CSRFOK(b.CSRF, r.PostForm.Get("csrf")) {
		return b, true
	}
	s.fail(w, r, http.StatusForbidden, "This form cannot be used",
		"It has expired or did not come from this site. Go back and try again.", "")
	return nil, false
}

// POST /check: ask Chabi whether the access token is still good.
func (s *server) check(w http.ResponseWriter, r *http.Request) {
	b, ok := s.postForm(w, r)
	if !ok {
		return
	}
	a := s.sessions.Account(b)
	if a == nil {
		s.show(w, http.StatusOK, b, "")
		return
	}
	switch st := s.chabi.UserInfo(r.Context(), a.AccessToken); st {
	case http.StatusOK:
		s.show(w, http.StatusOK, b, "Chabi accepted the session")
	case http.StatusUnauthorized, http.StatusForbidden:
		noteCode(r, "refused")
		s.show(w, http.StatusOK, b, "Chabi refused the session")
	default:
		noteCode(r, "chabi_unreachable")
		s.show(w, http.StatusBadGateway, b, "Chabi did not answer the check; try again.")
	}
}

// POST /refresh: new tokens for the refresh token. When Chabi says the
// refresh token is no good (invalid_grant: the session was ended), this app's
// session ends too.
func (s *server) refresh(w http.ResponseWriter, r *http.Request) {
	b, ok := s.postForm(w, r)
	if !ok {
		return
	}
	b.ops.Lock()
	defer b.ops.Unlock()
	a := s.sessions.Account(b)
	if a == nil {
		s.show(w, http.StatusOK, b, "")
		return
	}
	t, err := s.chabi.Refresh(r.Context(), a.RefreshToken)
	if err != nil {
		ce := asChabi(err)
		noteCode(r, ce.Code)
		if ce.Code == "invalid_grant" {
			s.sessions.End(w, b)
			s.show(w, http.StatusOK, nil, "Refresh failed: signed out")
			return
		}
		s.show(w, http.StatusBadGateway, b, "Refresh did not finish; try again.")
		return
	}
	na, err := s.chabi.Verify(r.Context(), t, "", a.Subject)
	if err != nil {
		// The old refresh token is used up and the new tokens are not
		// trusted, so this session cannot go on.
		noteCode(r, asChabi(err).Code)
		s.chabi.Logout(r.Context(), t.RefreshToken)
		s.sessions.End(w, b)
		s.show(w, http.StatusBadGateway, nil, "Refresh failed: signed out")
		return
	}
	if na.Email == "" {
		na.Email = a.Email
	}
	if !s.sessions.SetAccount(b, na) {
		s.show(w, http.StatusConflict, nil, "This browser's session ended while the request was running.")
		return
	}
	s.show(w, http.StatusOK, b, "Tokens refreshed")
}

// POST /logout: end this app's session at Chabi and here. Other apps, and
// the shared sign-in at the sign-in app, are not touched. The session is kept
// until Chabi confirms.
func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	b, ok := s.postForm(w, r)
	if !ok {
		return
	}
	b.ops.Lock()
	defer b.ops.Unlock()
	if a := s.sessions.Account(b); a != nil {
		if err := s.chabi.Logout(r.Context(), a.RefreshToken); err != nil {
			noteCode(r, asChabi(err).Code)
			s.show(w, http.StatusBadGateway, b, "Sign-out did not finish; try again.")
			return
		}
	}
	s.sessions.End(w, b)
	s.show(w, http.StatusOK, nil, "")
}
