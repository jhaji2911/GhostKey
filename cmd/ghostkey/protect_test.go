package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jhaji2911/ghostkey/internal/keystore"
	"github.com/jhaji2911/ghostkey/internal/scan"
)

var (
	testKey1 = "sk-proj-" + strings.Repeat("q7W3e9R1", 5)
	testKey2 = "sk-proj-" + strings.Repeat("m2N8b4V6", 5)
	testAWS  = "AKIA" + "QZ7RT2LMN4PX8KWD"
)

// A vault whose GHOST::openai already holds testKey1.
func testVault(t *testing.T) (*keyVault, keystore.Memory) {
	t.Helper()
	secrets := filepath.Join(t.TempDir(), "secrets.yaml")
	if err := os.WriteFile(secrets, []byte("mappings:\n  GHOST::openai: \"keychain:\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ks := keystore.Memory{"GHOST::openai": testKey1}
	kv, err := newKeyVault(secrets, ks)
	if err != nil {
		t.Fatal(err)
	}
	return kv, ks
}

func TestProtectFilesStoresBeforeRewriting(t *testing.T) {
	kv, ks := testVault(t)
	root := t.TempDir()
	envPath := filepath.Join(root, ".env")
	body := "OPENAI_API_KEY=" + testKey2 + "\nAWS_ACCESS_KEY_ID=" + testAWS + "\n"
	if err := os.WriteFile(envPath, []byte(body), 0o640); err != nil { //nolint:gosec // a mode other than 0600, to check it is kept
		t.Fatal(err)
	}
	r, err := scan.Files(root, scan.Options{})
	if err != nil || len(r.Findings) != 2 {
		t.Fatalf("scan: %+v %v", r, err)
	}
	fixed, err := protectFiles(kv, root, r.Findings)
	if err != nil {
		t.Fatal(err)
	}
	if len(fixed) != 1 || len(remaining(r.Findings, fixed)) != 1 {
		t.Fatalf("fixed %+v", fixed)
	}
	// GHOST::openai holds a different key, so this one gets the next name.
	if ks["GHOST::openai"] != testKey1 || ks["GHOST::openai-2"] != testKey2 {
		t.Errorf("keystore: %v", ks)
	}
	data, _ := os.ReadFile(envPath) //nolint:gosec // a temp file created by the test
	if string(data) != "OPENAI_API_KEY=GHOST::openai-2\nAWS_ACCESS_KEY_ID="+testAWS+"\n" {
		t.Errorf(".env = %q (the AWS key must stay: GhostKey can't stand in for it)", data)
	}
	if st, _ := os.Stat(envPath); st.Mode().Perm() != 0o640 {
		t.Errorf("file mode changed to %v", st.Mode().Perm())
	}
	sf, _ := loadSecretsFile(kv.path)
	if sf.Mappings["GHOST::openai-2"] != keystore.Ref {
		t.Errorf("secrets.yaml mappings: %v", sf.Mappings)
	}
}

func TestProtectFilesLeavesFilesAloneWhenStoringFails(t *testing.T) {
	kv, err := newKeyVault(filepath.Join(t.TempDir(), "secrets.yaml"), failingStore{})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	envPath := filepath.Join(root, ".env")
	if err := os.WriteFile(envPath, []byte("K="+testKey1+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, _ := scan.Files(root, scan.Options{})
	if _, err := protectFiles(kv, root, r.Findings); err == nil {
		t.Error("want an error when the keychain refuses the key")
	}
	if data, _ := os.ReadFile(envPath); !strings.Contains(string(data), testKey1) { //nolint:gosec // a temp file created by the test
		t.Error("the key was removed from the file without being stored anywhere")
	}
}

func TestProtectEnv(t *testing.T) {
	kv, ks := testVault(t)
	env := []string{"OPENAI_API_KEY=" + testKey1, "AWS_ACCESS_KEY_ID=" + testAWS, "HOME=/home/me", "ANTHROPIC_API_KEY=GHOST::anthropic"}
	got, changed, err := protectEnv(kv, env)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"OPENAI_API_KEY=GHOST::openai", "AWS_ACCESS_KEY_ID=" + testAWS, "HOME=/home/me", "ANTHROPIC_API_KEY=GHOST::anthropic"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("env = %q", got)
	}
	if len(changed) != 1 || kv.changed || len(ks) != 1 {
		t.Errorf("a key already in the vault should be reused, not stored again: changed %v, keystore %v", changed, ks)
	}

	_, _, err = protectEnv(kv, []string{"OPENAI_API_KEY=" + testKey2})
	if err != nil || ks["GHOST::openai-2"] != testKey2 || !kv.changed {
		t.Errorf("a new key should be stored under a new name: %v %v", ks, err)
	}
}

type failingStore struct{}

func (failingStore) Name() string               { return "broken store" }
func (failingStore) Get(string) (string, error) { return "", keystore.ErrNotFound }
func (failingStore) Set(string, string) error   { return os.ErrPermission }
func (failingStore) Delete(string) error        { return nil }
