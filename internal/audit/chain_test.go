package audit

import (
	"os"
	"strings"
	"testing"
)

func writeEvents(t *testing.T, path string, n int) {
	t.Helper()
	a, err := New(true, path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		a.Log(Event{EventType: EventIntercept, GhostTokens: []string{"GHOST::openai"}, Upstream: "api.openai.com:443", Rewrites: 1})
	}
	_ = a.Close()
}

func lines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func TestChainVerifiesAndContinuesAcrossRestarts(t *testing.T) {
	path := t.TempDir() + "/audit.ndjson"
	writeEvents(t, path, 3)
	writeEvents(t, path, 2) // a restart must continue the same chain
	r, err := Verify(path)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if r.Events != 5 || r.LastHash == "" {
		t.Errorf("got %+v", r)
	}
}

func TestChainDetectsEdits(t *testing.T) {
	path := t.TempDir() + "/audit.ndjson"
	writeEvents(t, path, 4)
	l := lines(t, path)
	l[1] = strings.Replace(l[1], "api.openai.com", "api.attacker.net", 1)
	_ = os.WriteFile(path, []byte(strings.Join(l, "\n")+"\n"), 0600)
	if _, err := Verify(path); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("edit not detected: %v", err)
	}
}

func TestChainDetectsDeletion(t *testing.T) {
	path := t.TempDir() + "/audit.ndjson"
	writeEvents(t, path, 4)
	l := lines(t, path)
	l = append(l[:1], l[2:]...)
	_ = os.WriteFile(path, []byte(strings.Join(l, "\n")+"\n"), 0600)
	if _, err := Verify(path); err == nil {
		t.Fatal("deleted line not detected")
	}
}

func TestLegacyUnchainedLinesAreReported(t *testing.T) {
	path := t.TempDir() + "/audit.ndjson"
	_ = os.WriteFile(path, []byte(`{"ts":"2026-01-01T00:00:00Z","event":"intercept","ghost_tokens":null,"upstream":"x","rewrites":1}`+"\n"), 0600)
	writeEvents(t, path, 2)
	r, err := Verify(path)
	if err != nil || r.Unchain != 1 || r.Events != 3 {
		t.Fatalf("got %+v, %v", r, err)
	}
}
