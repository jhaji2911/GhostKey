// Package dashboard serves GhostKey's local dashboard: each protected key and where
// it was used, what the proxy blocked and scrubbed, which connections were
// quantum-safe, whether the audit log is intact, and which real keys the latest
// scan found in files.
//
// It only ever reads the audit log and the scan report, neither of which contains
// real credentials. It binds
// to localhost and refuses requests whose Host header isn't a loopback name, so a
// web page using DNS rebinding can't read it.
package dashboard

import (
	"bufio"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/jhaji2911/ghostkey/internal/audit"
	"github.com/jhaji2911/ghostkey/internal/scan"
)

//go:embed static
var static embed.FS

// Token describes one registered ghost token for display. Never a real value.
type Token struct {
	Ghost  string   `json:"ghost"`
	Env    []string `json:"env,omitempty"` // variables `ghostkey run` sets to this token
	Hosts  []string `json:"hosts"`
	In     []string `json:"in"`
	Source string   `json:"source"` // explicit, preset or none
	Stored string   `json:"stored"` // keychain, file or env
}

// Info is the live configuration the page shows next to the log.
type Info struct {
	Version       string   `json:"version"`
	ProxyAddr     string   `json:"proxy_addr"`
	ProxyUp       bool     `json:"proxy_up"`
	Store         string   `json:"store,omitempty"` // e.g. "macOS Keychain"
	InspectAll    bool     `json:"inspect_all"`
	RequirePQ     bool     `json:"require_pq"`
	CAConstrained bool     `json:"ca_constrained"`
	CAHosts       []string `json:"ca_hosts,omitempty"`
	Tokens        []Token  `json:"tokens"`
}

// Server is the dashboard HTTP server.
type Server struct {
	auditPath string
	scanPath  string
	info      func() Info
	srv       *http.Server
}

// New builds a dashboard for the audit log at auditPath. info is called on each page
// load to describe the current tokens and settings.
func New(addr, auditPath string, info func() Info) *Server {
	s := &Server{auditPath: auditPath, info: info}
	mux := http.NewServeMux()
	sub, _ := fs.Sub(static, "static")
	mux.Handle("GET /", http.FileServer(http.FS(sub)))
	mux.HandleFunc("GET /api/summary", s.summary)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/scan", s.scan)
	s.srv = &http.Server{Addr: addr, Handler: guard(mux), ReadHeaderTimeout: 5 * time.Second}
	return s
}

// WithScanReport shows the scan report at path, as written by `ghostkey scan`.
func (s *Server) WithScanReport(path string) *Server {
	s.scanPath = path
	return s
}

// ListenAndServe serves until Shutdown.
func (s *Server) ListenAndServe() error {
	if err := s.srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Serve serves on an existing listener.
func (s *Server) Serve(ln net.Listener) error {
	if err := s.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Shutdown stops the server.
func (s *Server) Shutdown(ctx context.Context) error { return s.srv.Shutdown(ctx) }

// guard allows only loopback Host headers and sets a strict content policy.
func guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data: blob:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// Counts are totals for one period.
type Counts struct {
	Injections int `json:"injections"` // credentials swapped in on the way out
	Requests   int `json:"requests"`   // requests that carried at least one credential
	Blocked    int `json:"blocked"`    // requests refused
	Scrubbed   int `json:"scrubbed"`   // real keys removed from responses
	PQ         int `json:"pq"`         // forwarded requests that used post-quantum key exchange
	TLS        int `json:"tls"`        // forwarded requests with a known key exchange
	// LastUsed is the newest forwarded request that carried a credential.
	LastUsed time.Time `json:"last_used,omitzero"`
}

// Summary is everything the page renders.
type Summary struct {
	Info      Info              `json:"info"`
	Today     Counts            `json:"today"`
	Week      Counts            `json:"week"`
	All       Counts            `json:"all"`
	ByToken   map[string]Counts `json:"by_token"`
	ByHost    map[string]Counts `json:"by_host"`
	Recent    []audit.Event     `json:"recent"`
	Chain     Chain             `json:"chain"`
	Since     time.Time         `json:"since"`
	Generated time.Time         `json:"generated"`
}

// Chain reports the audit log's integrity.
type Chain struct {
	OK       bool   `json:"ok"`
	Events   int    `json:"events"`
	Unchain  int    `json:"unchained"`
	LastHash string `json:"last_hash"`
	Error    string `json:"error,omitempty"`
}

// IsPQ reports whether a TLS key exchange name is a post-quantum hybrid.
func IsPQ(kex string) bool { return strings.Contains(strings.ToUpper(kex), "MLKEM") }

func add(c *Counts, e audit.Event) {
	switch e.EventType {
	case audit.EventIntercept:
		c.Requests++
		c.Injections += e.Rewrites
		if e.Timestamp.After(c.LastUsed) {
			c.LastUsed = e.Timestamp
		}
	case audit.EventBlocked:
		c.Blocked++
	case audit.EventScrub:
		c.Scrubbed += e.Rewrites
	}
	// Only forwarded requests count toward the quantum-safe share; blocks and scrubs
	// ride on the same connections and would double count them.
	if e.EventType == audit.EventIntercept && e.Kex != "" {
		c.TLS++
		if IsPQ(e.Kex) {
			c.PQ++
		}
	}
}

// Summarize reads the audit log and totals it.
func Summarize(path string, now time.Time) (Summary, error) {
	sum := Summary{ByToken: map[string]Counts{}, ByHost: map[string]Counts{}, Generated: now}
	f, err := os.Open(path) //nolint:gosec // the configured audit log
	if errors.Is(err, os.ErrNotExist) {
		sum.Chain = Chain{OK: true}
		return sum, nil
	}
	if err != nil {
		return sum, err
	}
	defer func() { _ = f.Close() }()

	y, m, d := now.Date()
	dayStart := time.Date(y, m, d, 0, 0, 0, 0, now.Location())
	weekStart := now.Add(-7 * 24 * time.Hour)
	var recent []audit.Event
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		var e audit.Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if sum.Since.IsZero() || e.Timestamp.Before(sum.Since) {
			sum.Since = e.Timestamp
		}
		add(&sum.All, e)
		if !e.Timestamp.Before(weekStart) {
			add(&sum.Week, e)
		}
		if !e.Timestamp.Before(dayStart) {
			add(&sum.Today, e)
		}
		host := e.Upstream
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		hc := sum.ByHost[host]
		add(&hc, e)
		sum.ByHost[host] = hc
		for _, g := range e.GhostTokens {
			tc := sum.ByToken[g]
			add(&tc, e)
			sum.ByToken[g] = tc
		}
		recent = append(recent, e)
		if len(recent) > 200 {
			recent = recent[len(recent)-100:]
		}
	}
	if err := sc.Err(); err != nil {
		return sum, err
	}
	sort.SliceStable(recent, func(i, j int) bool { return recent[i].Timestamp.After(recent[j].Timestamp) })
	if len(recent) > 50 {
		recent = recent[:50]
	}
	sum.Recent = recent

	r, verr := audit.Verify(path)
	sum.Chain = Chain{OK: verr == nil, Events: r.Events, Unchain: r.Unchain, LastHash: r.LastHash}
	if verr != nil {
		sum.Chain.Error = verr.Error()
	}
	return sum, nil
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	sum, err := Summarize(s.auditPath, time.Now())
	if err != nil {
		http.Error(w, "could not read the audit log", http.StatusInternalServerError)
		return
	}
	if s.info != nil {
		sum.Info = s.info()
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(sum)
}

// scan returns the latest scan report, or 404 if there isn't one yet.
func (s *Server) scan(w http.ResponseWriter, r *http.Request) {
	if s.scanPath == "" {
		http.NotFound(w, r)
		return
	}
	rep, err := scan.Load(s.scanPath)
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "could not read the scan report", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rep)
}

// events streams new audit events as server-sent events until the client leaves.
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")

	var offset int64
	if st, err := os.Stat(s.auditPath); err == nil {
		offset = st.Size()
	}
	_, _ = io.WriteString(w, ": connected\n\n")
	fl.Flush()

	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	var partial []byte
	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
		f, err := os.Open(s.auditPath)
		if err != nil {
			continue
		}
		st, _ := f.Stat()
		if st != nil && st.Size() < offset {
			offset = 0 // the log was rotated or truncated
		}
		if _, err := f.Seek(offset, io.SeekStart); err == nil {
			data, _ := io.ReadAll(f)
			offset += int64(len(data))
			partial = append(partial, data...)
		}
		_ = f.Close()
		for {
			i := strings.IndexByte(string(partial), '\n')
			if i < 0 {
				break
			}
			line := strings.TrimSpace(string(partial[:i]))
			partial = partial[i+1:]
			if line == "" || !json.Valid([]byte(line)) {
				continue
			}
			if _, err := io.WriteString(w, "data: "+line+"\n\n"); err != nil {
				return
			}
		}
		fl.Flush()
	}
}
