package scan

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jhaji2911/ghostkey/internal/policy"
)

// Secrets are assembled at run time so this file never holds one a scanner (ours
// or GitHub's) would flag.
var (
	openaiKey  = "sk-proj-" + strings.Repeat("a1B2c3D4", 5)
	openaiKey2 = "sk-proj-" + strings.Repeat("z9Y8x7W6", 5)
	awsKey     = "AKIA" + "QZ7RT2LMN4PX8KWD"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFindsMasksAndNamesKeys(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "OPENAI_API_KEY="+openaiKey+"\nAWS_ACCESS_KEY_ID="+awsKey+"\n")
	write(t, dir, "config/app.yaml", "primary: "+openaiKey+"\nbackup: "+openaiKey2+"\n")
	write(t, dir, "docs.md", "example: AKIAIOSFODNN7EXAMPLE\nfake: sk-proj-abcdefghijklmnopqrstuvwxyz\nkey: "+openaiKey2+" # "+IgnoreMarker+"\n")
	write(t, dir, "node_modules/pkg/.env", "K="+openaiKey+"\n")

	r, err := Files(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Files != 3 || len(r.Findings) != 4 {
		t.Fatalf("files %d, findings %+v", r.Files, r.Findings)
	}
	ghosts := map[string]string{}
	for _, f := range r.Findings {
		if strings.Contains(f.Masked, f.Value()[8:]) {
			t.Errorf("mask %q reveals the key", f.Masked)
		}
		if prev, ok := ghosts[f.Value()]; ok && prev != f.Ghost {
			t.Errorf("same key got two ghost names: %s and %s", prev, f.Ghost)
		}
		ghosts[f.Value()] = f.Ghost
	}
	if ghosts[openaiKey] != "GHOST::openai" || ghosts[openaiKey2] != "GHOST::openai-2" {
		t.Errorf("ghost names: %v", ghosts)
	}
	if ghosts[awsKey] != "" {
		t.Errorf("an AWS key can't be ghosted, got %s", ghosts[awsKey])
	}
	if f := r.Findings[0]; f.File != ".env" || f.Line != 1 {
		t.Errorf("not sorted by file and line: %+v", f)
	}
}

func TestEveryGhostSuffixHasAHostPreset(t *testing.T) {
	for _, r := range credentialRules {
		if r.ghost == "" {
			if r.advice == "" {
				t.Errorf("%s: no ghost and no advice", r.kind)
			}
			continue
		}
		if _, src := policy.Resolve("GHOST::"+r.ghost, nil); src != policy.SourcePreset {
			t.Errorf("%s: GHOST::%s has no host preset, so the proxy would never inject it", r.kind, r.ghost)
		}
	}
}

func TestIdentify(t *testing.T) {
	if kind, ghost, ok := Identify(openaiKey); !ok || ghost != "openai" || kind != "OpenAI API key" {
		t.Errorf("Identify(openai) = %q %q %v", kind, ghost, ok)
	}
	if _, ghost, ok := Identify(awsKey); !ok || ghost != "" {
		t.Errorf("Identify(aws) = %q %v", ghost, ok)
	}
	for _, v := range []string{"hello", "GHOST::openai", "Bearer " + openaiKey, "sk-proj-abcdefghijklmnopqrstuvwxyz"} {
		if _, _, ok := Identify(v); ok {
			t.Errorf("Identify(%q) should not match", v)
		}
	}
}

func TestPrivateKeys(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	dir := t.TempDir()
	write(t, dir, "deploy/server.key", "\n"+string(keyPEM))
	r, err := Files(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Findings) != 1 {
		t.Fatalf("got %+v", r.Findings)
	}
	f := r.Findings[0]
	if f.Kind != "Private key (RSA-2048)" || f.Line != 2 || f.Ghost != "" || f.Advice == "" {
		t.Errorf("finding: %+v", f)
	}
	if f.Value() != "" || strings.Contains(f.Masked, "MII") {
		t.Error("private key material leaked into the finding")
	}
}

func TestMaxFiles(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"a", "b", "c"} {
		write(t, dir, n, "x\n")
	}
	r, _ := Files(dir, Options{MaxFiles: 2})
	if r.Files != 2 || !r.Truncated {
		t.Errorf("files %d truncated %v", r.Files, r.Truncated)
	}
}

func TestReportNeverSerializesSecrets(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, ".env", "OPENAI_API_KEY="+openaiKey+"\n")
	r, _ := Files(dir, Options{})
	r.Generated = time.Now()

	path := filepath.Join(t.TempDir(), "scans", "latest.json")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path) //nolint:gosec // a temp file created by the test
	if strings.Contains(string(data), openaiKey) {
		t.Fatal("report contains the real key")
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Errorf("report mode %v, want 0600", st.Mode().Perm())
	}
	back, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.Findings) != 1 || back.Findings[0].Ghost != "GHOST::openai" || back.Findings[0].Value() != "" {
		t.Errorf("round trip: %+v", back.Findings)
	}
}
