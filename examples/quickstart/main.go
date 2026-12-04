// Chabi quick start in Go 1.24 or newer. Standard library only, no go.mod needed.
//
//	export CHABI_ADMIN_KEY=...   # the key Chabi was started with
//	go run main.go
//
// It creates a tenant and an application, signs a user up and in, and asks
// Chabi who the access token belongs to. Every run uses new names, so you can
// run it as often as you like.
package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
)

var chabiURL = strings.TrimRight(envOr("CHABI_URL", "http://localhost:8080"), "/")

func main() {
	adminKey := os.Getenv("CHABI_ADMIN_KEY")
	if adminKey == "" {
		fail("CHABI_ADMIN_KEY is not set. Set it to the admin key you started Chabi with.")
	}

	// A short random suffix keeps names unique, so reruns never clash.
	b := make([]byte, 3)
	rand.Read(b)
	suffix := hex.EncodeToString(b)
	admin := "Bearer " + adminKey

	// Step 1. As the administrator, create a tenant (an isolated set of users)
	// and an application in it. A "confidential" application runs on a server
	// and has a secret; your backend would keep these values in its configuration.
	tenant := call("POST", "/api/v1/tenants", admin, map[string]string{
		"slug": "quickstart-" + suffix, "name": "Quick start " + suffix,
	})
	app := call("POST", "/api/v1/tenants/"+tenant["id"].(string)+"/applications", admin, map[string]string{
		"name": "quickstart-app", "type": "confidential",
	})
	clientID, clientSecret := app["client_id"].(string), app["client_secret"].(string)
	fmt.Printf("1. Created tenant \"quickstart-%s\" and application %s\n", suffix, clientID)

	// The application proves who it is with its client ID and secret (HTTP Basic).
	client := "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret))

	// Step 2. Sign a user up: the request your own sign-up form would send.
	email := "ada-" + suffix + "@example.com"
	password := "purple otter lamp 42"
	creds := map[string]string{"email": email, "password": password}
	call("POST", "/api/v1/auth/register", client, creds)
	fmt.Printf("2. Signed up %s\n", email)

	// Step 3. Sign in with the same email and password. Chabi returns an
	// access token: a short-lived, signed proof of who the user is.
	login := call("POST", "/api/v1/auth/login", client, creds)
	token := login["access_token"].(string)
	fmt.Printf("3. Signed in and got an access token (%s..., %d characters)\n", token[:8], len(token))

	// Step 4. Use the token like your app would, and ask Chabi whose it is.
	me := call("GET", "/api/v1/users/me", "Bearer "+token, nil)
	fmt.Printf("4. The token belongs to %s (status: %s)\n", me["email"], me["status"])

	// Step 5. Done.
	fmt.Println(`5. Chabi works! Next:
   - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples
   - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api
   - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md`)
}

// call sends one request. Chabi answers with JSON: {"data": ...} when it
// works, and {"error": {"code": ..., "message": ...}} when it does not.
func call(method, path, auth string, body any) map[string]any {
	var payload []byte
	if body != nil {
		payload, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest(method, chabiURL+path, bytes.NewReader(payload))
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fail("Chabi is not reachable at " + chabiURL + ". Is it running?")
	}
	defer resp.Body.Close()

	var answer struct {
		Data  map[string]any `json:"data"`
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	json.NewDecoder(resp.Body).Decode(&answer)
	if resp.StatusCode >= 300 {
		code := answer.Error.Code
		if code == "" {
			code = "unknown_error"
		}
		fail(fmt.Sprintf("%s %s failed (HTTP %d): %s: %s", method, path, resp.StatusCode, code, answer.Error.Message))
	}
	return answer.Data
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "Error: "+message)
	os.Exit(1)
}
