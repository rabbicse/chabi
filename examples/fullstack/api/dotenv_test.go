package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	content := `# a comment

CHABI_TEST_PLAIN=http://localhost:8080
export CHABI_TEST_EXPORTED=yes
CHABI_TEST_DOUBLE="quoted value"
CHABI_TEST_SINGLE='single'
CHABI_TEST_EMPTY=
CHABI_TEST_KEEP=from-file
not a setting
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"CHABI_TEST_PLAIN", "CHABI_TEST_EXPORTED", "CHABI_TEST_DOUBLE", "CHABI_TEST_SINGLE", "CHABI_TEST_EMPTY"} {
		t.Setenv(k, "") // registers cleanup
		os.Unsetenv(k)
	}
	t.Setenv("CHABI_TEST_KEEP", "from-environment")

	if err := loadDotEnv(path); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"CHABI_TEST_PLAIN":    "http://localhost:8080",
		"CHABI_TEST_EXPORTED": "yes",
		"CHABI_TEST_DOUBLE":   "quoted value",
		"CHABI_TEST_SINGLE":   "single",
		"CHABI_TEST_EMPTY":    "",
		"CHABI_TEST_KEEP":     "from-environment", // the environment wins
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
