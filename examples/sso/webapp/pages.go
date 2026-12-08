package main

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
)

//go:embed static/style.css
var static embed.FS

// The pages. html/template escapes every value; no token, code, verifier or
// client secret is ever put in one.
var pages = template.Must(template.New("").Parse(`
{{define "top"}}<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.App}}</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header><span class="brand">{{.App}}</span> <span class="tag">Chabi single sign-on example (not ready)</span></header>
<main>
<h1>{{.App}}</h1>
{{if .Message}}<p class="message" role="status">{{.Message}}</p>{{end}}
{{end}}

{{define "bottom"}}{{if .OtherApp}}<p class="other"><a href="{{.OtherApp}}">Open the other app</a></p>{{end}}
</main>
<footer>Not ready: single sign-on is still being built and has not been independently reviewed.</footer>
</body>
</html>
{{end}}

{{define "error"}}{{template "top" .}}
<h2>{{.Title}}</h2>
{{if .Detail}}<p>{{.Detail}}</p>{{end}}
{{if .Code}}<p>Error code: <code>{{.Code}}</code></p>{{end}}
<p><a href="/">Back to {{.App}}</a></p>
{{template "bottom" .}}{{end}}

{{define "home"}}{{template "top" .}}
{{if .Email}}<p class="who">Signed in as {{.Email}}</p>
<div class="actions">
<form method="post" action="/check"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Check with Chabi</button></form>
<form method="post" action="/refresh"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit">Refresh tokens</button></form>
<form method="get" action="/login"><input type="hidden" name="prompt" value="login"><button type="submit" class="secondary">Sign in again</button></form>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button type="submit" class="secondary">Sign out of {{.App}}</button></form>
</div>
{{else}}<p class="who">Signed out</p>
<form method="get" action="/login"><button type="submit">Sign in</button></form>
{{end}}
{{template "bottom" .}}{{end}}
`))

// page is the data every template takes.
type page struct {
	App      string
	OtherApp string
	Message  string
	Title    string // error pages
	Detail   string // error pages
	Code     string // error pages: an error code, never a token
	Email    string // the signed-in account
	CSRF     string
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
