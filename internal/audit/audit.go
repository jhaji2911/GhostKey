// Package audit provides a tamper-evident structured audit log for GhostKey.
//
// Every credential interception is recorded as an NDJSON event. Real tokens are
// NEVER stored — only ghost tokens and metadata.
//
// Security guarantee: grep the audit log for any real token and it will never appear.
//
// Tamper evidence: each line carries the SHA-256 of its own content and the hash of
// the line before it. Editing, deleting or reordering any line breaks the chain from
// that point on, and Verify reports where. (Truncating the end of the file can't be
// detected from the file alone; ship the latest hash somewhere else if that matters.)
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sync"
	"time"
)

// EventType constants for the audit log.
const (
	EventIntercept = "intercept" // A ghost token was found and replaced.
	EventRotate    = "rotate"    // A credential was rotated in the vault.
	EventBlocked   = "blocked"   // A request tried to use a token somewhere its policy forbids.
	EventScrub     = "scrub"     // A real credential in a response was replaced with its ghost token.
	EventError     = "error"     // An internal error occurred.
)

// Event is a single audit log entry.
// Real tokens are intentionally absent — audit logs must be safe to share.
type Event struct {
	Timestamp   time.Time `json:"ts"`
	EventType   string    `json:"event"`
	GhostTokens []string  `json:"ghost_tokens"`        // ghost tokens seen (NEVER real tokens)
	Upstream    string    `json:"upstream"`            // e.g. "api.openai.com:443"
	Method      string    `json:"method,omitempty"`    // HTTP method
	Path        string    `json:"path,omitempty"`      // URL path (already scrubbed)
	Locations   []string  `json:"locations,omitempty"` // where tokens were found
	AgentPID    int       `json:"agent_pid,omitempty"`
	Rewrites    int       `json:"rewrites"` // count of substitutions made
	Reason      string    `json:"reason,omitempty"`
	Kex         string    `json:"kex,omitempty"`  // TLS key exchange with the upstream, e.g. X25519MLKEM768
	Prev        string    `json:"prev,omitempty"` // hash of the previous event
	Hash        string    `json:"hash,omitempty"` // must stay last: see Verify
}

// Auditor writes structured NDJSON audit events to a file or stdout.
// All writes are serialized with a mutex; the Auditor is safe for concurrent use.
type Auditor struct {
	mu      sync.Mutex
	out     *os.File
	enabled bool
	last    string // hash of the last event written
}

// New creates an Auditor. If filePath is empty, events are written to stdout.
// If enabled is false, all Log calls are no-ops (zero overhead).
func New(enabled bool, filePath string) (*Auditor, error) {
	if !enabled {
		return &Auditor{enabled: false}, nil
	}

	var f *os.File
	last := ""
	if filePath == "" {
		f = os.Stdout
	} else {
		var err error
		if last, err = lastHash(filePath); err != nil {
			return nil, err
		}
		f, err = os.OpenFile(filePath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600) //nolint:gosec // path comes from trusted config
		if err != nil {
			return nil, fmt.Errorf("audit: open %q: %w", filePath, err)
		}
	}
	return &Auditor{out: f, enabled: true, last: last}, nil
}

// lastHash returns the hash of the last chained event in an existing log, so new
// events continue the chain across restarts.
func lastHash(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // path comes from trusted config
	if os.IsNotExist(err) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("audit: open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	last := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		if m := hashSuffix.FindSubmatch(sc.Bytes()); m != nil {
			last = string(m[1])
		}
	}
	return last, sc.Err()
}

// hashSuffix matches the hash field, which json.Marshal always writes last.
var hashSuffix = regexp.MustCompile(`,"hash":"([0-9a-f]{64})"}$`)

func digest(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// Log writes an audit event as a single NDJSON line.
// If e.Timestamp is zero, it is set to now (UTC).
func (a *Auditor) Log(e Event) {
	if !a.enabled {
		return
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	e.Prev, e.Hash = a.last, ""
	content, err := json.Marshal(e)
	if err != nil {
		// Cannot log the failure — silently drop to avoid recursive loops.
		return
	}
	// The hash covers the exact bytes of the event without its own hash field.
	e.Hash = digest(content)
	data, err := json.Marshal(e)
	if err != nil {
		return
	}
	if _, err := a.out.Write(append(data, '\n')); err == nil {
		a.last = e.Hash
	}
}

// VerifyResult summarises a chain check.
type VerifyResult struct {
	Events   int    // lines checked
	Unchain  int    // lines written before hash chaining existed (no hash field)
	LastHash string // hash of the final event; record it elsewhere to detect truncation
}

// Verify checks the hash chain of an audit log. It returns an error naming the first
// line whose content or link doesn't match.
func Verify(path string) (VerifyResult, error) {
	var r VerifyResult
	f, err := os.Open(path) //nolint:gosec // path comes from trusted config
	if err != nil {
		return r, fmt.Errorf("audit: open %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	prev, line, chained := "", 0, false
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		r.Events++
		m := hashSuffix.FindSubmatchIndex(raw)
		if m == nil {
			if chained {
				return r, fmt.Errorf("line %d: no hash after the chain began; a line was inserted or edited", line)
			}
			r.Unchain++
			continue
		}
		chained = true
		content := append(append([]byte{}, raw[:m[0]]...), '}')
		want := string(raw[m[2]:m[3]])
		if got := digest(content); got != want {
			return r, fmt.Errorf("line %d: content does not match its hash; the line was edited", line)
		}
		var e Event
		if err := json.Unmarshal(raw, &e); err != nil {
			return r, fmt.Errorf("line %d: not valid JSON: %w", line, err)
		}
		if e.Prev != prev {
			return r, fmt.Errorf("line %d: does not follow the previous line; a line was removed, reordered or inserted", line)
		}
		prev = want
	}
	if err := sc.Err(); err != nil {
		return r, err
	}
	r.LastHash = prev
	return r, nil
}

// Close closes the underlying log file. Calling Close on a stdout-backed Auditor is a no-op.
func (a *Auditor) Close() error {
	if a.out != nil && a.out != os.Stdout {
		return a.out.Close()
	}
	return nil
}

// TailFile streams an NDJSON audit log file to the returned channel in real time.
// It first replays all existing events, then follows new lines as they are appended.
// The returned error channel receives at most one error; both channels are closed when done.
func TailFile(path string) (<-chan Event, <-chan error) {
	events := make(chan Event, 64)
	errs := make(chan error, 1)

	go func() {
		defer close(events)
		defer close(errs)

		f, err := os.Open(path) //nolint:gosec // path comes from trusted config
		if err != nil {
			errs <- fmt.Errorf("audit: open %q: %w", path, err)
			return
		}
		defer func() { _ = f.Close() }()

		for {
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				var e Event
				if jsonErr := json.Unmarshal(scanner.Bytes(), &e); jsonErr == nil {
					events <- e
				}
			}
			if err := scanner.Err(); err != nil {
				errs <- err
				return
			}
			// Pause before checking for new lines (tail -f behaviour).
			time.Sleep(200 * time.Millisecond)
		}
	}()

	return events, errs
}
