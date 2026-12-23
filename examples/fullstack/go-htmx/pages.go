package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The pages are rendered on the server from templates/*.html (html/template,
// which escapes every value for the place it lands in). Each page handler
// calls the same /bff handlers a JavaScript front end would call, in process
// (pageReq.call), so the session cookie, the refresh and every other rule
// live in one place. Forms post application/x-www-form-urlencoded to the
// page routes below and are answered with a 303 to a page path, so everything
// works with JavaScript off; htmx (hx-boost on <body>) only makes the same
// requests without a full page load.

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static/htmx.min.js static/styles.css
var staticFS embed.FS

type pageSet struct {
	byName    map[string]*template.Template
	transport string
}

var pageNames = []string{"home", "signin", "mfa", "signup", "dashboard", "sessions", "security", "reports", "error"}

func newPageSet(cfg Config) (*pageSet, error) {
	funcs := template.FuncMap{"when": when}
	ps := &pageSet{byName: map[string]*template.Template{}, transport: transportLabel(cfg.Transport)}
	for _, name := range pageNames {
		t, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		ps.byName[name] = t
	}
	return ps, nil
}

func transportLabel(t string) string {
	switch t {
	case "rest":
		return "REST"
	case "graphql":
		return "GraphQL"
	case "grpc":
		return "gRPC"
	}
	return ""
}

// when formats an RFC 3339 time the way the other front ends do.
func when(iso string) string {
	t, err := time.Parse(time.RFC3339, iso)
	if err != nil {
		return iso
	}
	return t.UTC().Format("02/01/2006, 15:04:05") + " UTC"
}

// The fixed texts of CONTRACT.md section 9.6. A page never shows text from the
// server or from the URL: a code in the URL picks one of these.
var errorTexts = map[string]string{
	"invalid_credentials":  "Wrong email or password.",
	"invalid_mfa_code":     "That code did not work. Try another one.",
	"invalid_mfa_token":    "The sign-in took too long. Sign in again.",
	"account_locked":       "Too many attempts. Try again later.",
	"rate_limited":         "Too many requests. Wait a moment and try again.",
	"email_taken":          "An account with this email already exists.",
	"email_not_verified":   "Verify your email address first.",
	"account_disabled":     "This account is disabled.",
	"validation_password":  "Choose a longer, less common password.",
	"validation_email":     "Enter a valid email address.",
	"validation_name":      "Enter a shorter name.",
	"validation_text":      "A note is 1 to 500 characters.",
	"validation_failed":    "Check the form and try again.",
	"mfa_already_enabled":  "Two-step sign-in is already on.",
	"mfa_not_started":      "The setup expired. Start again.",
	"mfa_unavailable":      "Two-step sign-in is not available on this server.",
	"mfa_busy":             "Something changed meanwhile. Try again.",
	"forbidden":            "You do not have permission to do that.",
	"forbidden_origin":     "This request was refused.",
	"not_found":            "Not found.",
	"chabi_unavailable":    "The sign-in service is unavailable. Try again later.",
	"payload_too_large":    "Check the form and try again.",
	"invalid_json":         "Check the form and try again.",
	"method_not_allowed":   "Something went wrong. Try again.",
	"only_editors_reports": "Only editors can see reports.",
	"no_role":              "No role yet: you cannot read notes.",
}

const genericError = "Something went wrong. Try again."

func errorText(key string) string {
	if t, ok := errorTexts[key]; ok {
		return t
	}
	return genericError
}

var noticeTexts = map[string]string{
	"signed_out":          "You are signed out.",
	"check_email":         "Check your email to finish creating your account.",
	"session_ended":       "Your session ended. Sign in again.",
	"session_ended_other": "Session ended.",
	"totp_on_signed_out":  "Two-step sign-in is on. Save these recovery codes now: they are shown once. Your session ended, so sign in again.",
	"totp_on":             "Two-step sign-in is on. Save these recovery codes now: they are shown once.",
}

// errorKey is the code a failed /bff call is shown as: validation_failed is
// narrowed to the field the user can fix, in the order of section 9.6.
func errorKey(res bffResult) string {
	if res.Code == "validation_failed" {
		for _, f := range []string{"password", "email", "name", "text"} {
			if _, ok := res.Details[f]; ok {
				return "validation_" + f
			}
		}
	}
	return res.Code
}

// endsSession is the codes that mean the signed-in session is over.
func endsSession(code string) bool {
	return code == "missing_session" || code == "invalid_token" || code == "unauthenticated" || code == "token_expired" ||
		strings.HasPrefix(code, "invalid_refresh") || strings.HasSuffix(code, "_reused")
}

// ---- calling the /bff handlers

// recorder is a response writer that keeps what a /bff handler wrote.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
}
func (r *recorder) Write(b []byte) (int, error) {
	r.WriteHeader(http.StatusOK)
	return r.body.Write(b)
}

type bffResult struct {
	Status  int
	Code    string
	Details map[string]string
	body    []byte
}

func (b bffResult) ok() bool { return b.Status >= 200 && b.Status < 300 }

func (b bffResult) into(v any) bool { return json.Unmarshal(b.body, v) == nil }

// pageReq is one browser request being answered with a page. Its cookies are
// the browser's, updated by every /bff call: a refresh in the first call is
// seen by the second, and every Set-Cookie goes to the browser.
type pageReq struct {
	a       *app
	w       http.ResponseWriter
	r       *http.Request
	cookies []*http.Cookie
}

func (a *app) newPageReq(w http.ResponseWriter, r *http.Request) *pageReq {
	return &pageReq{a: a, w: w, r: r, cookies: r.Cookies()}
}

func (p *pageReq) hasCookie(name string) bool {
	for _, c := range p.cookies {
		if c.Name == name {
			return true
		}
	}
	return false
}

// call runs a /bff handler (the CSRF check was done on the page request) with
// the browser's cookies and returns its answer.
func (p *pageReq) call(method, path string, body map[string]string) bffResult {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(p.r.Context(), method, path, rd)
	if err != nil {
		return bffResult{Status: http.StatusInternalServerError, Code: "internal_error"}
	}
	req.RemoteAddr = p.r.RemoteAddr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", p.a.cfg.AppOrigin)
	for _, h := range []string{"User-Agent", "X-Forwarded-For"} {
		for _, v := range p.r.Header.Values(h) {
			req.Header.Add(h, v)
		}
	}
	for _, c := range p.cookies {
		req.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	rec := &recorder{header: http.Header{}}
	p.a.mux.ServeHTTP(rec, req)
	p.takeCookies(rec.header)

	res := bffResult{Status: rec.status, body: rec.body.Bytes()}
	if !res.ok() {
		var e errorBody
		if json.Unmarshal(res.body, &e) != nil || e.Error.Code == "" {
			res.Code = "internal_error"
		} else {
			res.Code, res.Details = e.Error.Code, e.Error.Details
		}
	}
	return res
}

// takeCookies passes the Set-Cookie lines of a /bff answer to the browser
// (one per cookie name: the last wins) and applies them to the cookies later
// calls carry.
func (p *pageReq) takeCookies(h http.Header) {
	for _, c := range (&http.Response{Header: h}).Cookies() {
		kept := p.cookies[:0:0]
		for _, o := range p.cookies {
			if o.Name != c.Name {
				kept = append(kept, o)
			}
		}
		p.cookies = kept
		if c.MaxAge >= 0 && c.Value != "" {
			p.cookies = append(p.cookies, &http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	out := p.w.Header()
	for _, line := range h.Values("Set-Cookie") {
		name, _, _ := strings.Cut(line, "=")
		lines := out.Values("Set-Cookie")
		out.Del("Set-Cookie")
		for _, l := range lines {
			if !strings.HasPrefix(l, name+"=") {
				out.Add("Set-Cookie", l)
			}
		}
		out.Add("Set-Cookie", line)
	}
}

// ---- rendering

type navLink struct {
	Path, Label string
	Current     bool
}

type viewer struct {
	Sub, Email, Name string
	Roles            []string
	Permissions      []string
	SessionID        string `json:"session_id"`
}

func (v *viewer) has(list []string, name string) bool {
	for _, x := range list {
		if x == name {
			return true
		}
	}
	return false
}

type noteItem struct {
	ID, Text, Author string
	CreatedAt        string `json:"created_at"`
	CanDelete        bool   `json:"can_delete"`
}

type sessionItem struct {
	ID, IP    string
	UserAgent string `json:"user_agent"`
	CreatedAt string `json:"created_at"`
	Current   bool
}

type authorCount struct {
	Email string
	Count int
}

// view is everything a template may show.
type view struct {
	Title, Heading string
	Transport      string
	Viewer         *viewer
	Nav            []navLink
	Notice, Error  string

	CanRead, CanWrite bool
	Notes             []noteItem
	Sessions          []sessionItem
	MFAKnown          bool
	MFAEnabled        bool
	CodesLeft         int
	Confirm           bool // the code step of turning two-step sign-in on
	Secret            string
	RecoveryCodes     []string
	IsEditor          bool
	ReportKnown       bool
	ReportNotes       int
	Authors           []authorCount
}

func (p *pageReq) view(title, path string, v *viewer) *view {
	vm := &view{Title: title + " - Chabi Notes", Transport: p.a.pages.transport, Viewer: v}
	if v != nil {
		for _, l := range [][2]string{{"/dashboard", "Dashboard"}, {"/sessions", "Sessions"}, {"/security", "Security"}, {"/reports", "Reports"}} {
			vm.Nav = append(vm.Nav, navLink{l[0], l[1], l[0] == path})
		}
	}
	if p.r.Method == http.MethodGet || p.r.Method == http.MethodHead {
		q := p.r.URL.Query()
		vm.Notice = noticeTexts[q.Get("notice")]
		if k := q.Get("error"); k != "" {
			vm.Error = errorText(k)
		}
	}
	return vm
}

// render answers with a page. The answer is built first, so a template
// failure is a clean 500 and not half a page. Pages hold personal data and
// are never cached.
func (a *app) render(w http.ResponseWriter, status int, name string, vm *view) {
	var buf bytes.Buffer
	if err := a.pages.byName[name].ExecuteTemplate(&buf, "layout", vm); err != nil {
		a.log.Printf("rendering %s failed: %T", name, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// errorPage answers with a page for a status, before any cookie is opened.
func (a *app) errorPage(w http.ResponseWriter, r *http.Request, status int, code string) {
	vm := &view{Title: "Chabi Notes", Transport: a.pages.transport, Error: errorText(code)}
	switch status {
	case http.StatusNotFound:
		vm.Heading = "Not found"
		vm.Error = ""
	case http.StatusForbidden:
		vm.Heading = "Request refused"
	case http.StatusMethodNotAllowed:
		vm.Heading = "Not allowed"
	default:
		vm.Heading = "Something went wrong"
	}
	a.render(w, status, "error", vm)
}

// redirect answers 303 to a path of this app (never built from the request).
func redirect(w http.ResponseWriter, path string, q url.Values) {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	h := w.Header()
	h.Set("Location", path)
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusSeeOther)
}

// ---- who is looking

// viewerOf asks the /bff handlers who the cookie belongs to, which also
// refreshes the session when it is about to expire.
func (p *pageReq) viewerOf() (*viewer, bffResult) {
	res := p.call("GET", "/bff/me", nil)
	if !res.ok() {
		return nil, res
	}
	var v viewer
	if !res.into(&v) {
		return nil, bffResult{Status: http.StatusBadGateway, Code: "upstream_error"}
	}
	return &v, res
}

// optional is the signed-in user on a page that also works signed out. A
// request without the session cookie is signed out without a Chabi call.
func (p *pageReq) optional() *viewer {
	if !p.hasCookie(p.a.cookies.name) {
		return nil
	}
	v, _ := p.viewerOf()
	return v
}

// required is the signed-in user on a page for signed-in users. On false it
// has answered: a redirect to /signin, or an error page when Chabi is out of
// reach (which does not end the session).
func (p *pageReq) required() (*viewer, bool) {
	v, res := p.viewerOf()
	if v != nil {
		return v, true
	}
	p.refuse(res, "")
	return nil, false
}

// refuse answers a failed /bff call that ended the session (a redirect to
// /signin with its notice) or otherwise with the error page, or, when back is
// set, with a redirect to that page showing the error.
func (p *pageReq) refuse(res bffResult, back string) {
	switch {
	case res.Code == "missing_session" && p.r.Method == http.MethodGet:
		redirect(p.w, "/signin", nil)
	case endsSession(res.Code):
		redirect(p.w, "/signin", url.Values{"notice": {"session_ended"}})
	case back != "":
		redirect(p.w, back, url.Values{"error": {errorKey(res)}})
	default:
		p.a.errorPage(p.w, p.r, res.Status, errorKey(res))
	}
}

// ---- routes

type pageHandler func(*app, http.ResponseWriter, *http.Request)

type pageRoute struct{ get, post pageHandler }

var pageRoutes = map[string]pageRoute{
	"/":                      {get: (*app).homePage},
	"/signin":                {get: (*app).signInPage, post: (*app).signInPost},
	"/signin/mfa":            {get: (*app).mfaPage, post: (*app).mfaPost},
	"/signup":                {get: (*app).signUpPage, post: (*app).signUpPost},
	"/signout":               {post: (*app).signOutPost},
	"/dashboard":             {get: (*app).dashboardPage},
	"/notes":                 {post: (*app).addNotePost},
	"/sessions":              {get: (*app).sessionsPage},
	"/security":              {get: (*app).securityPage},
	"/security/totp":         {post: (*app).beginTOTPPost},
	"/security/totp/confirm": {post: (*app).confirmTOTPPost},
	"/reports":               {get: (*app).reportsPage},
}

var idRE = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

// idRoute matches /notes/{id}/delete and /sessions/{id}/delete.
func idRoute(path string) (pageRoute, bool) {
	parts := strings.Split(path, "/") // "", kind, id, "delete"
	if len(parts) != 4 || parts[0] != "" || parts[3] != "delete" || !idRE.MatchString(parts[2]) {
		return pageRoute{}, false
	}
	id := parts[2]
	switch parts[1] {
	case "notes":
		return pageRoute{post: func(a *app, w http.ResponseWriter, r *http.Request) { a.deleteNotePost(w, r, id) }}, true
	case "sessions":
		return pageRoute{post: func(a *app, w http.ResponseWriter, r *http.Request) { a.endSessionPost(w, r, id) }}, true
	}
	return pageRoute{}, false
}

// pageRouter matches the exact paths of the pages and the static files.
// Anything else is a 404 page.
func (a *app) pageRouter(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/static/") {
		a.staticFile(w, r)
		return
	}
	route, ok := pageRoutes[r.URL.Path]
	if !ok {
		route, ok = idRoute(r.URL.Path)
	}
	if !ok {
		a.errorPage(w, r, http.StatusNotFound, "not_found")
		return
	}
	var h pageHandler
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h = route.get
	case http.MethodPost:
		h = route.post
	}
	if h == nil {
		var allow []string
		if route.get != nil {
			allow = append(allow, "GET", "HEAD")
		}
		if route.post != nil {
			allow = append(allow, "POST")
		}
		w.Header().Set("Allow", strings.Join(allow, ", "))
		a.errorPage(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	h(a, w, r)
}

// staticFile serves the two embedded files, by exact name: no directory
// listing, nothing outside the embedded files.
func (a *app) staticFile(w http.ResponseWriter, r *http.Request) {
	var ctype string
	switch r.URL.Path {
	case "/static/htmx.min.js":
		ctype = "text/javascript; charset=utf-8"
	case "/static/styles.css":
		ctype = "text/css; charset=utf-8"
	default:
		a.errorPage(w, r, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		a.errorPage(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	b, err := staticFS.ReadFile(strings.TrimPrefix(r.URL.Path, "/"))
	if err != nil {
		a.errorPage(w, r, http.StatusNotFound, "not_found")
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(b)
}

// ---- forms

const maxForm = 16 << 10

// postForm reads the urlencoded body (the content type was checked by csrf).
// On false it has answered.
func (p *pageReq) postForm() (url.Values, bool) {
	p.r.Body = http.MaxBytesReader(p.w, p.r.Body, maxForm)
	if err := p.r.ParseForm(); err != nil {
		p.a.errorPage(p.w, p.r, http.StatusRequestEntityTooLarge, "payload_too_large")
		return nil, false
	}
	return p.r.PostForm, true
}

// ---- pages for anyone

func (a *app) homePage(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	a.render(w, http.StatusOK, "home", p.view("Chabi notes", "/", p.optional()))
}

// authPage renders a sign-in page, or sends a signed-in user to the dashboard.
func (a *app) authPage(w http.ResponseWriter, r *http.Request, name, title string) {
	p := a.newPageReq(w, r)
	if v := p.optional(); v != nil {
		redirect(w, "/dashboard", nil)
		return
	}
	a.render(w, http.StatusOK, name, p.view(title, r.URL.Path, nil))
}

func (a *app) signInPage(w http.ResponseWriter, r *http.Request) {
	a.authPage(w, r, "signin", "Sign in")
}
func (a *app) mfaPage(w http.ResponseWriter, r *http.Request) {
	a.authPage(w, r, "mfa", "Two-step sign-in")
}
func (a *app) signUpPage(w http.ResponseWriter, r *http.Request) {
	a.authPage(w, r, "signup", "Create an account")
}

func (a *app) signInPost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	f, ok := p.postForm()
	if !ok {
		return
	}
	res := p.call("POST", "/bff/signin", map[string]string{"email": f.Get("email"), "password": f.Get("password")})
	if !res.ok() {
		redirect(w, "/signin", url.Values{"error": {errorKey(res)}})
		return
	}
	var st status
	if res.into(&st) && st.Status == "mfa_required" {
		redirect(w, "/signin/mfa", nil)
		return
	}
	redirect(w, "/dashboard", nil)
}

func (a *app) mfaPost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	f, ok := p.postForm()
	if !ok {
		return
	}
	res := p.call("POST", "/bff/signin/mfa", map[string]string{"code": f.Get("code")})
	if !res.ok() && res.Code == "invalid_mfa_token" {
		// The two-step sign-in is over (expired, or never begun): start again
		// on the page that has the password form.
		redirect(w, "/signin", url.Values{"error": {"invalid_mfa_token"}})
		return
	}
	if !res.ok() {
		redirect(w, "/signin/mfa", url.Values{"error": {errorKey(res)}})
		return
	}
	redirect(w, "/dashboard", nil)
}

func (a *app) signUpPost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	f, ok := p.postForm()
	if !ok {
		return
	}
	res := p.call("POST", "/bff/signup", map[string]string{"name": f.Get("name"), "email": f.Get("email"), "password": f.Get("password")})
	if !res.ok() {
		redirect(w, "/signup", url.Values{"error": {errorKey(res)}})
		return
	}
	var st status
	if res.into(&st) && st.Status == "check_email" {
		redirect(w, "/signin", url.Values{"notice": {"check_email"}})
		return
	}
	redirect(w, "/dashboard", nil)
}

func (a *app) signOutPost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	p.call("POST", "/bff/signout", nil) // always succeeds for the browser
	redirect(w, "/signin", url.Values{"notice": {"signed_out"}})
}

// ---- pages for signed-in users

func (a *app) dashboardPage(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	v, ok := p.required()
	if !ok {
		return
	}
	vm := p.view("Notes", "/dashboard", v)
	vm.CanRead, vm.CanWrite = v.has(v.Permissions, "notes:read"), v.has(v.Permissions, "notes:write")
	if vm.CanRead {
		res := p.call("GET", "/bff/notes", nil)
		var list struct{ Items []noteItem }
		if !res.ok() {
			if endsSession(res.Code) {
				p.refuse(res, "")
				return
			}
			vm.Error = errorText(errorKey(res))
		} else if res.into(&list) {
			vm.Notes = list.Items
		}
	} else if vm.Error == "" {
		vm.Error = errorTexts["no_role"]
	}
	a.render(w, http.StatusOK, "dashboard", vm)
}

func (a *app) addNotePost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	f, ok := p.postForm()
	if !ok {
		return
	}
	// Browsers send a textarea's line breaks as CRLF; notes keep plain LF.
	text := strings.ReplaceAll(f.Get("text"), "\r\n", "\n")
	res := p.call("POST", "/bff/notes", map[string]string{"text": text})
	if !res.ok() {
		p.refuse(res, "/dashboard")
		return
	}
	redirect(w, "/dashboard", nil)
}

func (a *app) deleteNotePost(w http.ResponseWriter, r *http.Request, id string) {
	p := a.newPageReq(w, r)
	if _, ok := p.postForm(); !ok {
		return
	}
	res := p.call("DELETE", "/bff/notes/"+id, nil)
	if !res.ok() {
		p.refuse(res, "/dashboard")
		return
	}
	redirect(w, "/dashboard", nil)
}

func (a *app) sessionsPage(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	v, ok := p.required()
	if !ok {
		return
	}
	vm := p.view("Sessions", "/sessions", v)
	res := p.call("GET", "/bff/sessions", nil)
	var list struct{ Items []sessionItem }
	if !res.ok() {
		if endsSession(res.Code) {
			p.refuse(res, "")
			return
		}
		vm.Error = errorText(errorKey(res))
	} else if res.into(&list) {
		vm.Sessions = list.Items
	}
	a.render(w, http.StatusOK, "sessions", vm)
}

func (a *app) endSessionPost(w http.ResponseWriter, r *http.Request, id string) {
	p := a.newPageReq(w, r)
	if _, ok := p.postForm(); !ok {
		return
	}
	res := p.call("DELETE", "/bff/sessions/"+id, nil)
	if !res.ok() {
		p.refuse(res, "/sessions")
		return
	}
	if !p.hasCookie(a.cookies.name) { // it was this browser's own session
		redirect(w, "/signin", url.Values{"notice": {"signed_out"}})
		return
	}
	redirect(w, "/sessions", url.Values{"notice": {"session_ended_other"}})
}

func (a *app) securityPage(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	v, ok := p.required()
	if !ok {
		return
	}
	vm := p.view("Security", "/security", v)
	if !p.loadMFA(vm) {
		return
	}
	vm.Confirm = !vm.MFAEnabled && r.URL.Query().Get("step") == "confirm"
	a.render(w, http.StatusOK, "security", vm)
}

// loadMFA fills in the two-step sign-in state. On false it has answered.
func (p *pageReq) loadMFA(vm *view) bool {
	res := p.call("GET", "/bff/mfa", nil)
	if endsSession(res.Code) {
		p.refuse(res, "")
		return false
	}
	p.applyMFA(vm, res)
	return true
}

// applyMFA puts the answer of GET /bff/mfa (or its error) into the view.
func (p *pageReq) applyMFA(vm *view, res bffResult) {
	var m struct {
		Enabled           bool `json:"enabled"`
		RecoveryCodesLeft int  `json:"recovery_codes_left"`
	}
	if !res.ok() {
		vm.Error = errorText(errorKey(res))
		return
	}
	if res.into(&m) {
		vm.MFAKnown, vm.MFAEnabled, vm.CodesLeft = true, m.Enabled, m.RecoveryCodesLeft
	}
}

// beginTOTPPost answers with the page itself (not a redirect): the
// authenticator secret is shown once and must not travel in a URL.
func (a *app) beginTOTPPost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	f, ok := p.postForm()
	if !ok {
		return
	}
	v, ok := p.required()
	if !ok {
		return
	}
	res := p.call("POST", "/bff/mfa/totp", map[string]string{"password": f.Get("password")})
	if !res.ok() {
		p.refuse(res, "/security")
		return
	}
	var t struct{ Secret string }
	if !res.into(&t) {
		a.errorPage(w, r, http.StatusBadGateway, "upstream_error")
		return
	}
	vm := p.view("Security", "/security", v)
	vm.MFAKnown, vm.Secret, vm.Confirm = true, t.Secret, true
	w.Header().Set("HX-Replace-Url", "/security")
	a.render(w, http.StatusOK, "security", vm)
}

// confirmTOTPPost answers with the page itself: the recovery codes are shown
// once. A wrong code goes back to the code step (the key is already in the
// authenticator app).
func (a *app) confirmTOTPPost(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	f, ok := p.postForm()
	if !ok {
		return
	}
	v, ok := p.required()
	if !ok {
		return
	}
	res := p.call("POST", "/bff/mfa/totp/confirm", map[string]string{"code": f.Get("code")})
	if !res.ok() {
		k := errorKey(res)
		if !endsSession(res.Code) && (k == "invalid_mfa_code" || k == "validation_failed") {
			redirect(w, "/security", url.Values{"step": {"confirm"}, "error": {k}})
			return
		}
		p.refuse(res, "/security")
		return
	}
	var c struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if !res.into(&c) {
		a.errorPage(w, r, http.StatusBadGateway, "upstream_error")
		return
	}
	vm := p.view("Security", "/security", v)
	vm.Notice = noticeTexts["totp_on"]
	vm.RecoveryCodes = c.RecoveryCodes
	w.Header().Set("HX-Replace-Url", "/security")
	// The codes are shown once and cannot be fetched again, so they are
	// rendered even when the session ends while the page is built.
	if res := p.call("GET", "/bff/mfa", nil); endsSession(res.Code) {
		vm.Viewer, vm.Nav = nil, nil
		vm.MFAKnown, vm.MFAEnabled = true, true
		vm.Notice = noticeTexts["totp_on_signed_out"]
	} else {
		p.applyMFA(vm, res)
	}
	a.render(w, http.StatusOK, "security", vm)
}

func (a *app) reportsPage(w http.ResponseWriter, r *http.Request) {
	p := a.newPageReq(w, r)
	v, ok := p.required()
	if !ok {
		return
	}
	vm := p.view("Reports", "/reports", v)
	vm.IsEditor = v.has(v.Roles, "editor")
	if vm.IsEditor {
		res := p.call("GET", "/bff/reports", nil)
		var rep struct {
			Notes   int
			Authors []authorCount
		}
		switch {
		case res.ok() && res.into(&rep):
			vm.ReportKnown, vm.ReportNotes, vm.Authors = true, rep.Notes, rep.Authors
		case res.Code == "forbidden":
			vm.IsEditor = false
		case endsSession(res.Code):
			p.refuse(res, "")
			return
		default:
			vm.Error = errorText(errorKey(res))
		}
	}
	if !vm.IsEditor {
		vm.Error = errorTexts["only_editors_reports"]
	}
	a.render(w, http.StatusOK, "reports", vm)
}
