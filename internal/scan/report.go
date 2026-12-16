// Package scan finds real credentials an AI agent could read: API keys and private
// keys sitting in files in the directory it works in.
//
// Reports never contain a real secret. Findings carry a masked preview; the value
// itself stays in memory so the caller can move it into the keychain.
package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Finding is one credential in one place.
type Finding struct {
	Kind string `json:"kind"` // e.g. "OpenAI API key", "Private key (RSA-2048)"
	File string `json:"file"`
	Line int    `json:"line"`
	// Masked is a preview that is safe to print: the first few characters and the
	// length.
	Masked string `json:"masked"`
	// Ghost is the ghost token that can stand in for this key. It is empty when
	// GhostKey can't stand in for it (see Advice).
	Ghost string `json:"ghost,omitempty"`
	// Advice says what to do instead when Ghost is empty.
	Advice string `json:"advice,omitempty"`

	value string // the real secret; never serialized
}

// Value returns the real secret behind a finding, or "" for a private key.
func (f Finding) Value() string { return f.value }

// Where is the finding's location for display.
func (f Finding) Where() string { return fmt.Sprintf("%s:%d", f.File, f.Line) }

// Report is the result of one scan.
type Report struct {
	Generated time.Time `json:"generated"`
	Root      string    `json:"root"`
	Files     int       `json:"files"`
	Truncated bool      `json:"truncated,omitempty"` // stopped at Options.MaxFiles
	Findings  []Finding `json:"findings"`
}

// Sort orders findings by file and line.
func (r *Report) Sort() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
}

// Save writes the report as JSON, readable only by the owner.
func (r *Report) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load reads a report written by Save.
func Load(path string) (*Report, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the configured report path
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Mask shows enough of a secret to recognize it (a vendor prefix such as "sk-proj-")
// and its length, never enough to use it.
func Mask(v string) string {
	n := len(v)
	show := min(n/4, 8)
	return fmt.Sprintf("%s…(%d chars)", v[:show], n)
}
