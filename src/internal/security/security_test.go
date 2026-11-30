package security

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

func TestPasswordHashing(t *testing.T) {
	h := PasswordHasher{Iterations: 1000}
	a, err := h.Hash("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := h.Hash("correct horse battery staple")
	if a == b {
		t.Fatal("two hashes of the same password are identical: salt is not random")
	}
	if !strings.HasPrefix(a, "pbkdf2-sha256$i=1000$") || strings.Contains(a, "correct") {
		t.Fatalf("unexpected encoding %q", a)
	}
	if ok, rehash := h.Verify("correct horse battery staple", a); !ok || rehash {
		t.Fatalf("ok=%v rehash=%v", ok, rehash)
	}
	if ok, _ := h.Verify("correct horse battery stapl", a); ok {
		t.Fatal("wrong password accepted")
	}
	if ok, _ := h.Verify("", a); ok {
		t.Fatal("empty password accepted")
	}
	// A stronger configured work factor flags old hashes for upgrade.
	if ok, rehash := (PasswordHasher{Iterations: 5000}).Verify("correct horse battery staple", a); !ok || !rehash {
		t.Fatalf("ok=%v rehash=%v, want true,true", ok, rehash)
	}
	if _, err := h.Hash(strings.Repeat("x", MaxPasswordBytes+1)); err == nil {
		t.Fatal("oversized password hashed")
	}
	if ok, _ := h.Verify(strings.Repeat("x", MaxPasswordBytes+1), a); ok {
		t.Fatal("oversized password verified")
	}
}

func TestCommonPasswords(t *testing.T) {
	for _, p := range []string{"password", "PASSWORD1", "12345678", "qwertyuiop", "iloveyou", "Sunshine1"} {
		if !IsCommonPassword(p) {
			t.Errorf("%q should be reported as common", p)
		}
	}
	for _, p := range []string{"correct horse battery staple", "", "Tr0ub4dor&3-chabi", "pass word"} {
		if IsCommonPassword(p) {
			t.Errorf("%q should not be reported as common", p)
		}
	}
	list := commonList()
	if len(list) < 40_000 {
		t.Fatalf("the embedded list has %d entries; expected the full list", len(list))
	}
	for i, p := range list {
		if len(p) < 8 || p != strings.ToLower(p) || strings.TrimSpace(p) != p || (i > 0 && list[i-1] >= p) {
			t.Fatalf("entry %d (%q) breaks the list format: 8+ chars, lowercase, trimmed, sorted, unique", i, p)
		}
	}
}

func TestDefaultIterationsMeetOWASP(t *testing.T) {
	if (PasswordHasher{}).iterations() < 600_000 {
		t.Fatal("default PBKDF2-SHA256 work factor is below the OWASP recommendation")
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	h := PasswordHasher{Iterations: 1000}
	for _, enc := range []string{"", "plaintext", "$$$", "pbkdf2-sha256$i=0$AA$AA", "pbkdf2-sha256$i=-5$AA$AA",
		"pbkdf2-sha256$i=99999999999$AA$AA", "pbkdf2-sha256$i=1000$!!$AA", "pbkdf2-sha256$i=1000$AA$", "bcrypt$i=1000$AA$AA",
		"pbkdf2-sha256$1000$AA$AA", "pbkdf2-sha256$i=1000$AA$AA$extra"} {
		if ok, _ := h.Verify("pw", enc); ok {
			t.Fatalf("malformed hash %q verified", enc)
		}
	}
}

func FuzzPasswordVerify(f *testing.F) {
	h := PasswordHasher{Iterations: 10}
	good, _ := h.Hash("secret-password")
	f.Add("secret-password", good)
	f.Add("x", "pbkdf2-sha256$i=10$AA$AA")
	f.Add("", "$$$")
	f.Fuzz(func(t *testing.T, password, encoded string) {
		if len(encoded) > 4096 {
			return
		}
		// Keep the fuzzer from asking for enormous work factors.
		if i := strings.Index(encoded, "i="); i >= 0 && len(encoded) > i+6 {
			return
		}
		h.Verify(password, encoded) // must not panic
	})
}

func TestRandomness(t *testing.T) {
	uuid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		id, tok := NewID(), NewToken("chr_")
		if !uuid.MatchString(id) {
			t.Fatalf("not a v4 UUID: %s", id)
		}
		if len(tok) != 4+43 || seen[id] || seen[tok] {
			t.Fatalf("bad or repeated value: %s %s", id, tok)
		}
		seen[id], seen[tok] = true, true
	}
	if HashToken("a") == HashToken("b") || len(HashToken("a")) != 64 {
		t.Fatal("HashToken is not SHA-256 hex")
	}
	if !ConstantTimeEqual("abc", "abc") || ConstantTimeEqual("abc", "abd") || ConstantTimeEqual("abc", "ab") {
		t.Fatal("ConstantTimeEqual is wrong")
	}
}

func TestKeyRingLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	ring, created, err := LoadOrCreateKeyRing(dir, 2048)
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	first := ring.ActiveKeyID()
	info, _ := os.Stat(filepath.Join(dir, first+".pem"))
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key permissions are %v, want 0600", info.Mode().Perm())
	}
	oldToken, _ := ring.Signer(jwt.DefaultAlgorithm).Sign(jwt.Claims{Subject: "u", ExpiresAt: time.Now().Add(time.Hour).Unix()})

	// Rotation: a newer key becomes active, the old one keeps verifying.
	later := time.Now().Add(time.Hour)
	second, err := GenerateKeyFile(dir, 2048, later)
	if err != nil {
		t.Fatal(err)
	}
	// Same timestamp means the same file name: it must refuse, not overwrite.
	if _, err := GenerateKeyFile(dir, 2048, later); err == nil {
		t.Fatal("an existing key file was overwritten")
	}
	ring, created, err = LoadOrCreateKeyRing(dir, 2048)
	if err != nil || created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	if ring.ActiveKeyID() != second || second <= first {
		t.Fatalf("active=%s, want the newest key %s", ring.ActiveKeyID(), second)
	}
	if len(ring.JWKS().Keys) != 2*len(jwt.Algorithms()) {
		t.Fatal("JWKS must publish every loaded key for every algorithm")
	}
	if _, err := jwt.Verify(oldToken, ring.PublicKey, jwt.Validation{}); err != nil {
		t.Fatalf("token signed before rotation no longer verifies: %v", err)
	}
	newToken, _ := ring.Signer(jwt.DefaultAlgorithm).Sign(jwt.Claims{Subject: "u", ExpiresAt: time.Now().Add(time.Hour).Unix()})
	if _, err := jwt.Verify(newToken, ring.JWKS().KeyFunc(), jwt.Validation{}); err != nil {
		t.Fatal(err)
	}
}

func TestKeyLoadingRejectsBadInput(t *testing.T) {
	if _, err := GenerateKeyFile(t.TempDir(), 1024, time.Now()); err == nil {
		t.Fatal("generated a 1024-bit key")
	}
	if _, err := LoadKeyRing(t.TempDir()); err == nil {
		t.Fatal("empty directory produced a key ring")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "junk.pem"), []byte("not pem"), 0o600)
	if _, err := LoadKeyRing(dir); err == nil {
		t.Fatal("junk file loaded")
	}
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "weak.pem"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weak)}), 0o600)
	if _, err := LoadKeyRing(dir); err == nil {
		t.Fatal("1024-bit key loaded")
	}
	// PKCS#1 files written by the original tutorial's keygen still load.
	legacy, _ := rsa.GenerateKey(rand.Reader, 2048)
	dir = t.TempDir()
	os.WriteFile(filepath.Join(dir, "2026-02-07T17-33-16.pem"), pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(legacy)}), 0o600)
	ring, err := LoadKeyRing(dir)
	if err != nil || ring.ActiveKeyID() != "2026-02-07T17-33-16" {
		t.Fatalf("legacy PKCS#1 key not loaded: %v", err)
	}
}

func TestEncryptedKeys(t *testing.T) {
	const secret = "a-key-encryption-secret-of-32-chars-or-more"
	dir := filepath.Join(t.TempDir(), "keys")
	enc := KeyDir{Path: dir, Secret: secret, iterations: 1000}

	ring, created, err := enc.LoadOrCreate(2048)
	if err != nil || !created {
		t.Fatalf("created=%v err=%v", created, err)
	}
	kid := ring.ActiveKeyID()
	file := filepath.Join(dir, kid+".pem")
	data, _ := os.ReadFile(file)
	if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
		t.Fatalf("encrypted key permissions are %v, want 0600", info.Mode().Perm())
	}
	if !strings.Contains(string(data), "BEGIN CHABI ENCRYPTED PRIVATE KEY") || strings.Contains(string(data), "BEGIN PRIVATE KEY") {
		t.Fatalf("the key was not written encrypted:\n%s", data)
	}
	block, _ := pem.Decode(data)
	if _, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		t.Fatal("the encrypted bytes parse as a plaintext key")
	}
	again, err := enc.Load()
	if err != nil || again.JWKS().Keys[0].N != ring.JWKS().Keys[0].N {
		t.Fatalf("the encrypted key did not round-trip: %v", err)
	}

	// Without the secret, or with the wrong one, it does not load.
	if _, err := LoadKeyRing(dir); !errors.Is(err, ErrKeySecretRequired) {
		t.Fatalf("loaded an encrypted key without a secret: %v", err)
	}
	if _, err := (KeyDir{Path: dir, Secret: secret + "x"}).Load(); err == nil || !strings.Contains(err.Error(), "cannot decrypt") {
		t.Fatalf("loaded with the wrong secret: %v", err)
	}
	// The key ID is bound to the ciphertext: a renamed file is rejected.
	moved := t.TempDir()
	os.WriteFile(filepath.Join(moved, "29990101T000000Z.pem"), data, 0o600)
	if _, err := (KeyDir{Path: moved, Secret: secret}).Load(); err == nil {
		t.Fatal("a renamed encrypted key loaded under another key ID")
	}
	// A flipped ciphertext byte is detected.
	tampered := t.TempDir()
	block.Bytes[len(block.Bytes)-1] ^= 1
	os.WriteFile(filepath.Join(tampered, kid+".pem"), pem.EncodeToMemory(block), 0o600)
	if _, err := (KeyDir{Path: tampered, Secret: secret}).Load(); err == nil {
		t.Fatal("a tampered encrypted key loaded")
	}
}

func TestEncryptExistingKeys(t *testing.T) {
	const secret = "a-key-encryption-secret-of-32-chars-or-more"
	dir := t.TempDir()
	first, _ := GenerateKeyFile(dir, 2048, time.Now())
	second, _ := GenerateKeyFile(dir, 2048, time.Now().Add(time.Hour))
	plain, _ := LoadKeyRing(dir)
	if n, err := (KeyDir{Path: dir}).EncryptExisting(); n != 0 || err != nil {
		t.Fatalf("encrypted without a secret: n=%d err=%v", n, err)
	}

	enc := KeyDir{Path: dir, Secret: secret, iterations: 1000}
	n, err := enc.EncryptExisting()
	if n != 2 || err != nil {
		t.Fatalf("n=%d err=%v, want both keys encrypted", n, err)
	}
	if n, err := enc.EncryptExisting(); n != 0 || err != nil {
		t.Fatalf("second run converted %d files (err %v); it must be idempotent", n, err)
	}
	for _, kid := range []string{first, second} {
		data, _ := os.ReadFile(filepath.Join(dir, kid+".pem"))
		if !strings.Contains(string(data), encryptedKeyType) {
			t.Fatalf("%s is still plaintext", kid)
		}
		if info, _ := os.Stat(filepath.Join(dir, kid+".pem")); info.Mode().Perm() != 0o600 {
			t.Fatalf("%s permissions are %v after encryption", kid, info.Mode().Perm())
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.tmp")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
	ring, err := enc.Load()
	if err != nil || ring.ActiveKeyID() != second || len(ring.JWKS().Keys) != 2*len(jwt.Algorithms()) || ring.JWKS().Keys[0].N != plain.JWKS().Keys[0].N {
		t.Fatalf("keys changed during encryption: %v", err)
	}
}
