package main

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"time"
)

//go:embed static/style.css
var static embed.FS

// The pages. html/template escapes every value; nothing secret is ever put in
// one (no sso_token, mfa_token, password or client secret).
var pages = template.Must(template.New("").Parse(`
{{define "top"}}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · Sign-in app</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header><span class="brand">Sign-in app</span> <span class="tag">Chabi single sign-on example (not ready)</span></header>
<main>
<h1>{{.Title}}</h1>
{{if .Message}}<p class="message" role="alert">{{.Message}}</p>{{end}}
{{end}}

{{define "bottom"}}</main>
<footer>Not ready: single sign-on is still being built and has not been independently reviewed.</footer>
</body>
</html>
{{end}}

{{define "error"}}{{template "top" .}}
{{if .Code}}<p>Error code: <code>{{.Code}}</code></p>{{end}}
<p>Go back to the app you came from and start again.</p>
{{template "bottom" .}}{{end}}

{{define "login"}}{{template "top" .}}
{{if .Email}}<p class="who">Signed in as {{.Email}}</p>
<p class="note"><strong>Use another account:</strong> sign in below with its email and password. The current shared sign-in then ends.</p>{{end}}
<form method="post" action="/login">
<input type="hidden" name="request" value="{{.Request}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="email">Email</label>
<input id="email" name="email" type="email" autocomplete="username" required value="{{.TypedEmail}}">
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit">Sign in</button>
</form>
{{template "bottom" .}}{{end}}

{{define "mfa"}}{{template "top" .}}
<p>Enter the code from your authenticator app, or a recovery code.</p>
<form method="post" action="/mfa">
<input type="hidden" name="request" value="{{.Request}}">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label for="code">Code</label>
<input id="code" name="code" autocomplete="one-time-code" required>
<button type="submit">Continue</button>
</form>
{{template "bottom" .}}{{end}}

{{define "account"}}{{template "top" .}}
{{if .Email}}<p class="who">Signed in as {{.Email}}</p>
{{if not .ExpiresAt.IsZero}}<p>The shared sign-in ends by {{.ExpiresAt.UTC.Format "2006-01-02 15:04 MST"}}.</p>{{end}}
<form method="post" action="/logout">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<button type="submit">Sign out everywhere</button>
</form>
{{else}}<p>Not signed in. Open an app and choose Sign in.</p>{{end}}
{{template "bottom" .}}{{end}}
`))

// page is the data every template takes.
type page struct {
	Title      string
	Message    string
	Code       string
	Email      string // the signed-in account
	TypedEmail string // what the user typed, kept after a wrong password
	Request    string
	CSRF       string
	ExpiresAt  time.Time
}

func render(w http.ResponseWriter, status int, name string, p page) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, p); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func serveCSS(w http.ResponseWriter, _ *http.Request) {
	b, err := static.ReadFile("static/style.css")
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Write(b)
}
