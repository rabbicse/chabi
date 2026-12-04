package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

// TestETagsSurviveTheStore checks, against a real server on SQLite, that for
// every resource with an entity tag the tag a write answers is the tag the
// next read answers, and that an If-Match with the tag of the previous write
// succeeds. A field whose empty form changes on its way through the database
// (an empty list read back as null) would break both: the write's tag would
// never match again, and the client's next conditional write would get 412.
func TestETagsSurviveTheStore(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(randomHex(t, 16)))
	p := startProcess(t, map[string]string{"CHABI_SOCIAL_KEY": key})
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()

	type reply struct {
		status int
		tag    string
		raw    []byte
		data   json.RawMessage
	}
	call := func(step, method, path, bearer string, body any, hdr ...string) reply {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequest(method, p.HTTPURL+path, rd)
		if err != nil {
			t.Fatal(err)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if rd != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var env struct{ Data json.RawMessage }
		_ = json.Unmarshal(raw, &env)
		return reply{res.StatusCode, res.Header.Get("ETag"), raw, env.Data}
	}
	want := func(step string, r reply, status int) reply {
		t.Helper()
		if r.status != status {
			t.Fatalf("%s: got %d %s, want %d", step, r.status, r.raw, status)
		}
		if r.tag == "" && r.status != http.StatusNoContent {
			t.Fatalf("%s: no ETag", step)
		}
		return r
	}
	id := func(r reply) string {
		var v struct{ ID string }
		_ = json.Unmarshal(r.data, &v)
		return v.ID
	}
	admin := p.AdminKey

	// chain checks one resource: the write's tag equals the next read's, and
	// each update with If-Match set to the previous write's tag succeeds.
	chain := func(name string, first reply, read func() reply, update func(n int, ifMatch string) reply) {
		t.Helper()
		tag := first.tag
		for n := 0; ; n++ {
			got := read()
			if got.tag != tag {
				t.Errorf("%s: write %d answered ETag %s, the next read %s\nwrite: %s\nread:  %s", name, n, tag, got.tag, first.raw, got.raw)
				return
			}
			if n == 2 {
				return
			}
			first = want(name+": update with the previous write's tag", update(n, tag), http.StatusOK)
			tag = first.tag
		}
	}

	// Tenant.
	tn := want("create tenant", call("create tenant", "POST", "/api/v1/tenants", admin,
		map[string]any{"slug": "etag-rt", "name": "Round trip"}, "Idempotency-Key", "rt-tenant"), http.StatusCreated)
	tenant := "/api/v1/tenants/" + id(tn)
	if r := want("replay tenant", call("replay tenant", "POST", "/api/v1/tenants", admin,
		map[string]any{"slug": "etag-rt", "name": "Round trip"}, "Idempotency-Key", "rt-tenant"), http.StatusCreated); r.tag != tn.tag {
		t.Errorf("tenant: create ETag %s, replay %s", tn.tag, r.tag)
	}
	chain("tenant", tn, func() reply { return want("read tenant", call("read", "GET", tenant, admin, nil), http.StatusOK) },
		func(n int, tag string) reply {
			return call("update tenant", "PATCH", tenant, admin, map[string]any{"name": []string{"T one", "T two"}[n]}, "If-Match", tag)
		})

	// Applications: one with every list empty, one confidential with a
	// redirect URI and security keys turned on.
	for _, a := range []struct {
		name, key string
		body      map[string]any
	}{
		{"public application", "public-app", map[string]any{"name": "Public", "type": "public"}},
		{"confidential application", "conf-app", map[string]any{"name": "Conf", "type": "confidential",
			"redirect_uris": []string{"https://app.example.test/cb"}, "allowed_origins": []string{"https://app.example.test"},
			"webauthn_rp_id": "app.example.test", "webauthn_origins": []string{"https://app.example.test"}}},
	} {
		created := want("create "+a.name, call("create", "POST", tenant+"/applications", admin, a.body, "Idempotency-Key", "rt-"+a.key), http.StatusCreated)
		if r := want("replay "+a.name, call("replay", "POST", tenant+"/applications", admin, a.body, "Idempotency-Key", "rt-"+a.key), http.StatusCreated); r.tag != created.tag {
			t.Errorf("%s: create ETag %s, replay %s", a.name, created.tag, r.tag)
		}
		path := tenant + "/applications/" + id(created)
		chain(a.name, created, func() reply { return want("read "+a.name, call("read", "GET", path, admin, nil), http.StatusOK) },
			func(n int, tag string) reply {
				return call("update", "PATCH", path, admin, map[string]any{"name": a.key + []string{" one", " two"}[n]}, "If-Match", tag)
			})
	}

	// User.
	const email, password = "round.trip@example.test", "a long enough password 1"
	u := want("create user", call("create user", "POST", tenant+"/users", admin,
		map[string]any{"email": email, "password": password}, "Idempotency-Key", "rt-user"), http.StatusCreated)
	user := tenant + "/users/" + id(u)
	chain("user", u, func() reply { return want("read user", call("read", "GET", user, admin, nil), http.StatusOK) },
		func(n int, tag string) reply {
			return call("update user", "PATCH", user, admin, map[string]any{"name": []string{"U one", "U two"}[n]}, "If-Match", tag)
		})

	// Roles: one without permissions, one with.
	if r := call("create permission", "POST", tenant+"/permissions", admin, map[string]any{"name": "docs:read"}); r.status != http.StatusCreated {
		t.Fatalf("create permission: %d %s", r.status, r.raw)
	}
	for _, rl := range []struct {
		name, key string
		body      map[string]any
	}{
		{"role without permissions", "empty-role", map[string]any{"name": "empty"}},
		{"role with permissions", "reader-role", map[string]any{"name": "reader", "permissions": []string{"docs:read"}}},
	} {
		created := want("create "+rl.name, call("create", "POST", tenant+"/roles", admin, rl.body, "Idempotency-Key", "rt-"+rl.key), http.StatusCreated)
		path := tenant + "/roles/" + id(created)
		chain(rl.name, created, func() reply { return want("read "+rl.name, call("read", "GET", path, admin, nil), http.StatusOK) },
			func(n int, tag string) reply {
				if n == 0 {
					return call("update", "PATCH", path, admin, map[string]any{"description": "changed"}, "If-Match", tag)
				}
				return call("set permissions", "PUT", path+"/permissions", admin, map[string]any{"permissions": []string{}}, "If-Match", tag)
			})
	}

	// Identity provider: the only read is the list, whose items carry tags.
	idp := tenant + "/identity-providers"
	readIdP := func() reply {
		r := call("list identity providers", "GET", idp, admin, nil)
		if r.status != http.StatusOK {
			t.Fatalf("list identity providers: %d %s", r.status, r.raw)
		}
		var items []struct {
			Provider string `json:"provider"`
			ETag     string `json:"etag"`
		}
		if err := json.Unmarshal(r.data, &items); err != nil {
			t.Fatalf("identity provider list: %v: %s", err, r.raw)
		}
		for _, it := range items {
			if it.Provider == "google" {
				return reply{status: http.StatusOK, tag: it.ETag, raw: r.raw}
			}
		}
		t.Fatalf("identity provider list has no google: %s", r.raw)
		return reply{}
	}
	g := want("configure google", call("configure", "PUT", idp+"/google", admin,
		map[string]any{"client_id": "rt.apps.example", "client_secret": "rt-secret-value", "enabled": true}), http.StatusOK)
	chain("identity provider", g, readIdP, func(n int, tag string) reply {
		return call("update provider", "PUT", idp+"/google", admin, map[string]any{"enabled": n == 1}, "If-Match", tag)
	})

	// The signed-in user's profile.
	app := want("create login application", call("create", "POST", tenant+"/applications", admin,
		map[string]any{"name": "Login", "type": "confidential"}), http.StatusCreated)
	var creds struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	_ = json.Unmarshal(app.data, &creds)
	login := call("login", "POST", "/api/v1/auth/login", "", map[string]any{"client_id": creds.ClientID,
		"client_secret": creds.ClientSecret, "email": email, "password": password})
	if login.status != http.StatusOK {
		t.Fatalf("login: %d %s", login.status, errorCode(login.raw))
	}
	var tok struct {
		Access string `json:"access_token"`
	}
	_ = json.Unmarshal(login.data, &tok)
	me := want("read profile", call("me", "GET", "/api/v1/users/me", tok.Access, nil), http.StatusOK)
	chain("profile", me, func() reply {
		return want("read profile", call("me", "GET", "/api/v1/users/me", tok.Access, nil), http.StatusOK)
	},
		func(n int, tag string) reply {
			return call("update profile", "PATCH", "/api/v1/users/me", tok.Access, map[string]any{"name": []string{"Me one", "Me two"}[n]}, "If-Match", tag)
		})
}
