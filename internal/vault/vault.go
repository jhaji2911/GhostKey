// Package vault stores the mapping from ghost tokens to real credentials.
// It supports hot-reload so the proxy never needs to restart when credentials rotate.
//
// Ghost token format: GHOST::<identifier>
// where identifier is [a-zA-Z0-9_-]+. Examples:
//   - GHOST::openai-prod
//   - GHOST::github-ci
//   - GHOST::aws-dev
//
// The GHOST:: prefix is intentionally distinctive — no real API ever generates it,
// making false positives impossible.
package vault

import (
	"fmt"
	"regexp"
	"sync"

	"github.com/jhaji2911/ghostkey/internal/policy"
)

// ghostTokenRE validates the GHOST:: token format.
var ghostTokenRE = regexp.MustCompile(`^GHOST::[a-zA-Z0-9_-]+$`)

// GhostTokenScanRE matches GHOST:: tokens anywhere in a string (used by intercept layer).
var GhostTokenScanRE = regexp.MustCompile(`GHOST::[a-zA-Z0-9_-]+`)

// Vault stores the mapping from ghost tokens to real credentials.
// Implementations must be safe for concurrent use.
type Vault interface {
	// Resolve returns the real credential for a ghost token.
	// Returns ("", false) if the ghost token is not registered.
	Resolve(ghostToken string) (realToken string, ok bool)

	// Register adds or updates a ghost→real mapping at runtime.
	Register(ghostToken, realToken string)

	// Revoke removes a ghost token mapping.
	Revoke(ghostToken string)

	// ListGhosts returns all registered ghost tokens. Real tokens are NEVER returned.
	ListGhosts() []string

	// Policies returns the explicit host bindings, keyed by ghost token.
	// Tokens without an entry fall back to provider presets (see package policy).
	Policies() map[string]policy.Policy

	// SetPolicy adds or replaces the explicit binding for a ghost token.
	SetPolicy(ghostToken string, p policy.Policy)
}

// policyStore is the shared policy map embedded by every backend. Policies set at
// startup (from ghostkey.yaml) and policies loaded from the secrets file are kept
// apart, so a hot reload of the file never drops the startup ones.
type policyStore struct {
	pmu    sync.RWMutex
	set    map[string]policy.Policy // from SetPolicy
	loaded map[string]policy.Policy // from the secrets file; wins on conflict
}

// Policies returns a copy of the explicit policies.
func (s *policyStore) Policies() map[string]policy.Policy {
	s.pmu.RLock()
	defer s.pmu.RUnlock()
	out := make(map[string]policy.Policy, len(s.set)+len(s.loaded))
	for k, v := range s.set {
		out[k] = v
	}
	for k, v := range s.loaded {
		out[k] = v
	}
	return out
}

// SetPolicy adds or replaces the explicit policy for ghostToken.
func (s *policyStore) SetPolicy(ghostToken string, p policy.Policy) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	if s.set == nil {
		s.set = make(map[string]policy.Policy)
	}
	s.set[ghostToken] = p
}

func (s *policyStore) replacePolicies(m map[string]policy.Policy) {
	s.pmu.Lock()
	defer s.pmu.Unlock()
	s.loaded = m
}

// ValidateGhostToken returns an error if token does not match the GHOST:: format.
func ValidateGhostToken(token string) error {
	if !ghostTokenRE.MatchString(token) {
		return fmt.Errorf("vault: invalid ghost token %q — must match GHOST::[a-zA-Z0-9_-]+", token)
	}
	return nil
}

// MemoryVault is a thread-safe in-memory implementation of Vault.
type MemoryVault struct {
	policyStore
	mu       sync.RWMutex
	mappings map[string]string // ghost → real
}

// NewMemoryVault creates an empty MemoryVault.
func NewMemoryVault() *MemoryVault {
	return &MemoryVault{mappings: make(map[string]string)}
}

// NewMemoryVaultFromMap creates a MemoryVault pre-loaded with the given mappings.
func NewMemoryVaultFromMap(m map[string]string) *MemoryVault {
	v := &MemoryVault{mappings: make(map[string]string, len(m))}
	for k, val := range m {
		v.mappings[k] = val
	}
	return v
}

// Resolve returns the real credential for a ghost token.
func (m *MemoryVault) Resolve(ghostToken string) (string, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	real, ok := m.mappings[ghostToken]
	return real, ok
}

// Register adds or updates a ghost→real mapping.
func (m *MemoryVault) Register(ghostToken, realToken string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mappings[ghostToken] = realToken
}

// Revoke removes a ghost token mapping.
func (m *MemoryVault) Revoke(ghostToken string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.mappings, ghostToken)
}

// ListGhosts returns all registered ghost tokens. Real tokens are never returned.
func (m *MemoryVault) ListGhosts() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ghosts := make([]string, 0, len(m.mappings))
	for ghost := range m.mappings {
		ghosts = append(ghosts, ghost)
	}
	return ghosts
}
