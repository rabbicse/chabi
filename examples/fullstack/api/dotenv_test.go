package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	content := `# a comment

KEYORA_TEST_PLAIN=http://localhost:8080
export KEYORA_TEST_EXPORTED=yes
KEYORA_TEST_DOUBLE="quoted value"
KEYORA_TEST_SINGLE='single'
KEYORA_TEST_EMPTY=
KEYORA_TEST_KEEP=from-file
not a setting
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"KEYORA_TEST_PLAIN", "KEYORA_TEST_EXPORTED", "KEYORA_TEST_DOUBLE", "KEYORA_TEST_SINGLE", "KEYORA_TEST_EMPTY"} {
		t.Setenv(k, "") // registers cleanup
		os.Unsetenv(k)
	}
	t.Setenv("KEYORA_TEST_KEEP", "from-environment")

	if err := loadDotEnv(path); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"KEYORA_TEST_PLAIN":    "http://localhost:8080",
		"KEYORA_TEST_EXPORTED": "yes",
		"KEYORA_TEST_DOUBLE":   "quoted value",
		"KEYORA_TEST_SINGLE":   "single",
		"KEYORA_TEST_EMPTY":    "",
		"KEYORA_TEST_KEEP":     "from-environment", // the environment wins
	}
	for k, v := range want {
		got, ok := os.LookupEnv(k)
		if !ok || got != v {
			t.Errorf("%s = %q (set %v), want %q", k, got, ok, v)
		}
	}
}

func TestLoadDotEnvMissingFile(t *testing.T) {
	if err := loadDotEnv(filepath.Join(t.TempDir(), "absent")); err != nil {
		t.Fatalf("a missing .env must not be an error, got %v", err)
	}
}
