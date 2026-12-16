package dashboard

import (
	"bufio"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jhaji2911/ghostkey/internal/audit"
	"github.com/jhaji2911/ghostkey/internal/scan"
)

func writeLog(t *testing.T) string {
	t.Helper()
	path := t.TempDir() + "/audit.ndjson"
	a, err := audit.New(true, path)
	if err != nil {
		t.Fatal(err)
	}
	a.Log(audit.Event{EventType: audit.EventIntercept, GhostTokens: []string{"GHOST::openai"}, Upstream: "api.openai.com:443", Rewrites: 1, Kex: "X25519MLKEM768"})
	a.Log(audit.Event{EventType: audit.EventIntercept, GhostTokens: []string{"GHOST::github"}, Upstream: "api.github.com:443", Rewrites: 2, Kex: "X25519"})
	a.Log(audit.Event{EventType: audit.EventBlocked, GhostTokens: []string{"GHOST::openai"}, Upstream: "evil.example:443", Reason: "host is not in the token's policy"})
	a.Log(audit.Event{EventType: audit.EventScrub, Upstream: "api.openai.com:443", Rewrites: 1, Kex: "X25519MLKEM768"})
	_ = a.Close()
	return path
}

func TestSummarize(t *testing.T) {
	s, err := Summarize(writeLog(t), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c := s.Today
	if c.Injections != 3 || c.Requests != 2 || c.Blocked != 1 || c.Scrubbed != 1 || c.PQ != 1 || c.TLS != 2 {
		t.Fatalf("got %+v", c)
	}
	if s.ByToken["GHOST::openai"].LastUsed.IsZero() || !s.ByToken["GHOST::github"].LastUsed.After(s.ByToken["GHOST::openai"].LastUsed.Add(-time.Second)) {
		t.Fatalf("last used not recorded: %+v", s.ByToken)
	}
	if !s.Chain.OK || s.Chain.Events != 4 {
		t.Fatalf("chain: %+v", s.Chain)
	}
	if s.ByToken["GHOST::openai"].Blocked != 1 || s.ByHost["api.github.com"].Injections != 2 {
		t.Fatalf("breakdowns wrong: %+v %+v", s.ByToken, s.ByHost)
	}
}

func TestRejectsNonLoopbackHost(t *testing.T) {
	srv := httptest.NewServer(New("", writeLog(t), nil).srv.Handler)
	defer srv.Close()
	// A page on attacker.example that rebinds its DNS to 127.0.0.1 still sends its own Host.
	req, _ := http.NewRequest("GET", srv.URL+"/api/summary", nil)
	req.Host = "attacker.example"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("got %d", resp.StatusCode)
	}
	req, _ = http.NewRequest("GET", srv.URL+"/api/summary", nil)
	req.Host = "localhost:9877"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("localhost should be served with a CSP, got %d", resp.StatusCode)
	}
}

func TestEventsStreamNewLines(t *testing.T) {
	path := writeLog(t)
	srv := httptest.NewServer(New("", path, nil).srv.Handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/api/events", nil)
	req.Host = "127.0.0.1"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	r := bufio.NewReader(resp.Body)
	if line, _ := r.ReadString('\n'); !strings.HasPrefix(line, ": connected") {
		t.Fatalf("got %q", line)
	}
	a, _ := audit.New(true, path)
	a.Log(audit.Event{EventType: audit.EventBlocked, GhostTokens: []string{"GHOST::openai"}, Upstream: "exfil.example:443"})
	_ = a.Close()
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("stream ended without the new event: %v", err)
		}
		if strings.HasPrefix(line, "data: ") && strings.Contains(line, "exfil.example") {
			return
		}
	}
}

func TestScanReport(t *testing.T) {
	path := t.TempDir() + "/latest.json"
	srv := httptest.NewServer(New("", writeLog(t), nil).WithScanReport(path).srv.Handler)
	defer srv.Close()
	get := func() (int, string) {
		resp, err := http.Get(srv.URL + "/api/scan")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, _ := get(); code != http.StatusNotFound {
		t.Fatalf("before any scan: got %d, want 404", code)
	}
	r := &scan.Report{Root: "/work/acme", Files: 3, Findings: []scan.Finding{{Kind: "OpenAI API key", File: ".env", Line: 1, Masked: "sk-proj-…(48 chars)", Ghost: "GHOST::openai"}}}
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	code, body := get()
	if code != http.StatusOK || !strings.Contains(body, `"ghost":"GHOST::openai"`) {
		t.Fatalf("got %d %s", code, body)
	}
}
