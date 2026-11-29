package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rabbicse/keyora/src/internal/config"
	"github.com/rabbicse/keyora/src/internal/server"
)

// Turning on KEYORA_KEYS_ENCRYPTION_KEY encrypts the keys a server already
// has, without invalidating the tokens they signed; after that, the server
// refuses to start without the secret.
func TestSigningKeyEncryptionAtRest(t *testing.T) {
	dir := t.TempDir()
	secret := map[string]string{"KEYORA_KEYS_ENCRYPTION_KEY": "an-encryption-secret-of-at-least-32-chars"}

	in := start(t, dir, nil)
	_, tenant := in.call("POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	_, app := in.call("POST", "/api/v1/tenants/"+tenant["id"].(string)+"/applications", testAdminKey, map[string]any{"name": "web"})
	client := fmt.Sprint(app["client_id"], ":", app["client_secret"])
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	in.call("POST", "/api/v1/auth/register", client, creds)
	_, login := in.call("POST", "/api/v1/auth/login", client, creds)
	access := login["access_token"].(string)
	in.stop()

	keys, _ := filepath.Glob(filepath.Join(dir, "keys", "*.pem"))
	if len(keys) != 1 {
		t.Fatalf("expected one signing key, found %d", len(keys))
	}
	if data, _ := os.ReadFile(keys[0]); !strings.Contains(string(data), "BEGIN PRIVATE KEY") {
		t.Fatal("without a secret the key should be plaintext PKCS#8")
	}

	in = start(t, dir, secret)
	if status, me := in.call("GET", "/api/v1/users/me", access, nil); status != 200 || me["email"] != "ada@example.com" {
		t.Fatalf("a token signed before encryption was rejected after it: %d %v", status, me)
	}
	in.stop()
	data, _ := os.ReadFile(keys[0])
	if !strings.Contains(string(data), "BEGIN KEYORA ENCRYPTED PRIVATE KEY") {
		t.Fatalf("the existing key was not encrypted at startup:\n%.80s", data)
	}

	t.Setenv("KEYORA_KEYS_ENCRYPTION_KEY", "")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	err = server.Run(context.Background(), cfg, "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err == nil || !strings.Contains(err.Error(), "KEYORA_KEYS_ENCRYPTION_KEY") {
		t.Fatalf("started without the secret for encrypted keys: %v", err)
	}
}
