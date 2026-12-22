package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"example.com/chabi-fullstack-go-htmx/chabi"
)

// The policy of CONTRACT.md section 4.5: everything from this origin only,
// no inline script or style, no plugins, no <base>, no framing.
const contentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// securityHeaders sets the response headers every answer carries, before the
// handler runs so that errors and files get them too. It sets no
// Access-Control-* header: the browser API is same-origin only, and mobile
// apps are not browsers.
func securityHeaders(secure bool, next http.Handler) http.Handler {
	policy := contentSecurityPolicy
	if secure {
		policy += "; upgrade-insecure-requests"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		// HTML pages send same-origin: under no-referrer a browser sends
		// "Origin: null" on a plain form post (JavaScript off), which the
		// CSRF check must refuse. Everything else keeps no-referrer.
		if isPagePath(r.URL.Path) {
			h.Set("Referrer-Policy", "same-origin")
		} else {
			h.Set("Referrer-Policy", "no-referrer")
		}
		if secure {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if isAPIPath(r.URL.Path) {
			h.Set("Cache-Control", "no-store") // answers hold personal data
		}
		next.ServeHTTP(w, r)
	})
}

// isPagePath is a path answered with an HTML page: not /bff, /api, /healthz or a static file.
func isPagePath(p string) bool {
	return !isAPIPath(p) && p != "/healthz" && !strings.HasPrefix(p, "/static/")
}

func isAPIPath(p string) bool {
	return p == "/bff" || p == "/api" || strings.HasPrefix(p, "/bff/") || strings.HasPrefix(p, "/api/")
}

// statusRecorder remembers the status for the access log.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// accessLog logs method, path, status and duration: never headers (cookies,
// Authorization), query strings or bodies, which can hold secrets.
func (a *app) accessLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		a.log.Printf("%s %s %d %s", r.Method, r.URL.Path, rec.status, time.Since(start).Round(time.Millisecond))
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // text is returned exactly; the frontend escapes it
	if err := enc.Encode(v); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

type errorBody struct {
	Error struct {
		Code    string            `json:"code"`
		Message string            `json:"message"`
		Details map[string]string `json:"details,omitempty"`
	} `json:"error"`
}

// writeError writes the error shape of CONTRACT.md section 8.1. A 401 carries
// WWW-Authenticate, which /api clients use and browsers ignore.
func writeError(w http.ResponseWriter, status int, code, message string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	}
	var b errorBody
	b.Error.Code, b.Error.Message = code, message
	writeJSON(w, status, b)
}

// writeValidation is validation_failed with field names as detail keys.
func writeValidation(w http.ResponseWriter, details map[string]string) {
	var b errorBody
	b.Error.Code, b.Error.Message, b.Error.Details = "validation_failed", "check the fields named in details", details
	writeJSON(w, http.StatusBadRequest, b)
}

// writeChabiError answers with a failure from a Chabi call. Chabi's details
// are passed on only for validation_failed (field names); any other details,
// such as the MFA token of mfa_required, stay here.
func (a *app) writeChabiError(w http.ResponseWriter, err error) {
	var e *chabi.Error
	if !errors.As(err, &e) {
		a.log.Printf("chabi call failed: %T", err) // the type only: messages can echo input
		e = chabi.Upstream("unexpected failure")
	}
	if e.Code == chabi.CodeMFARequired {
		// Only sign-in turns this into a status; anywhere else it is unexpected.
		e = chabi.Upstream("unexpected mfa_required")
	}
	if (e.Status == http.StatusTooManyRequests || e.Status == http.StatusLocked) && e.Details["retry_after_seconds"] != "" {
		w.Header().Set("Retry-After", e.Details["retry_after_seconds"])
	}
	if e.Code == "validation_failed" && len(e.Details) > 0 {
		var b errorBody
		b.Error.Code, b.Error.Message, b.Error.Details = e.Code, e.Message, e.Details
		writeJSON(w, e.Status, b)
		return
	}
	writeError(w, e.Status, e.Code, e.Message)
}

const maxBody = 16 << 10

// readBody reads a JSON object of at most 16 KiB and returns the named
// string members; a missing member is "", unknown members are ignored. On
// failure it has answered (413, 400 invalid_json or 400 validation_failed).
func readBody(w http.ResponseWriter, r *http.Request, fields ...string) (map[string]string, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "the body could not be read")
		return nil, false
	}
	if len(raw) > maxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "the body is over 16 KiB")
		return nil, false
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil { // obj is nil for "null"
		writeError(w, http.StatusBadRequest, "invalid_json", "the body must be a JSON object")
		return nil, false
	}
	out := make(map[string]string, len(fields))
	bad := map[string]string{}
	for _, f := range fields {
		v, ok := obj[f]
		if !ok {
			out[f] = ""
			continue
		}
		var s string
		if string(v) == "null" || json.Unmarshal(v, &s) != nil {
			bad[f] = "must be a string"
			continue
		}
		out[f] = s
	}
	if len(bad) > 0 {
		writeValidation(w, bad)
		return nil, false
	}
	return out, true
}

// isForm reports whether a Content-Type header is
// application/x-www-form-urlencoded, in any case and with any parameters.
func isForm(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/x-www-form-urlencoded"
}

// isJSON reports whether a Content-Type header is application/json, in any
// case and with any parameters.
func isJSON(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "application/json"
}
