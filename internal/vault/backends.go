package vault

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/fsnotify/fsnotify"
	"go.uber.org/zap"
	"gopkg.in/yaml.v3"

	"github.com/jhaji2911/ghostkey/internal/keystore"
	"github.com/jhaji2911/ghostkey/internal/policy"
)

// secretsFile is the on-disk YAML structure for a secrets file.
type secretsFile struct {
	Mappings map[string]string        `yaml:"mappings"`
	Policies map[string]policy.Policy `yaml:"policies,omitempty"`
}

// FileVault is a Vault backed by a YAML file with optional hot-reload via fsnotify.
//
// Hot-reload allows credential rotation without restarting the proxy: edit secrets.yaml
// and the in-memory map is updated atomically within milliseconds.
type FileVault struct {
	policyStore
	mu       sync.RWMutex
	mappings map[string]string
	path     string
	logger   *zap.Logger
	watcher  *fsnotify.Watcher
	done     chan struct{}
	store    keystore.Store // resolves "keychain:" values; nil if none are used
	inStore  int            // how many credentials live in the OS store
	refs     map[string]bool
}

// NewFileVault creates a FileVault that reads from the given YAML file.
// If watch is true, the file is monitored for changes and auto-reloaded.
func NewFileVault(path string, watch bool, logger *zap.Logger) (*FileVault, error) {
	return NewFileVaultWithStore(path, watch, logger, nil)
}

// NewFileVaultWithStore is NewFileVault with an OS secret store for values written
// as "keychain:" in the secrets file. Only the ghost names and policies stay in the
// file; the real credentials stay in the store.
func NewFileVaultWithStore(path string, watch bool, logger *zap.Logger, store keystore.Store) (*FileVault, error) {
	fv := &FileVault{
		path:   path,
		logger: logger,
		done:   make(chan struct{}),
		store:  store,
	}
	if err := fv.reload(); err != nil {
		return nil, fmt.Errorf("vault: file backend: initial load: %w", err)
	}
	if watch {
		w, err := fsnotify.NewWatcher()
		if err != nil {
			return nil, fmt.Errorf("vault: file backend: fsnotify: %w", err)
		}
		// Watch the directory, not the file: GhostKey writes secrets.yaml by renaming
		// a temp file over it, and a watch on the old file doesn't follow the rename
		// on Linux.
		if err := w.Add(filepath.Dir(path)); err != nil {
			_ = w.Close()
			return nil, fmt.Errorf("vault: file backend: watch %q: %w", path, err)
		}
		fv.watcher = w
		go fv.watchLoop()
	}
	return fv, nil
}

// reload reads the secrets file and atomically replaces the in-memory map.
func (f *FileVault) reload() error {
	data, err := os.ReadFile(f.path)
	if err != nil {
		return fmt.Errorf("vault: read %q: %w", f.path, err)
	}
	var sf secretsFile
	if err := yaml.Unmarshal(data, &sf); err != nil {
		return fmt.Errorf("vault: parse %q: %w", f.path, err)
	}
	if sf.Mappings == nil {
		sf.Mappings = make(map[string]string)
	}
	inStore := 0
	refs := map[string]bool{}
	for ghost, val := range sf.Mappings {
		if !keystore.IsRef(val) {
			continue
		}
		refs[ghost] = true
		if f.store == nil {
			return fmt.Errorf("vault: %s is stored in the OS keychain but no keychain is available", ghost)
		}
		real, err := f.store.Get(ghost)
		if err != nil {
			return fmt.Errorf("vault: %s: %w", ghost, err)
		}
		sf.Mappings[ghost] = real
		inStore++
	}
	for ghost, p := range sf.Policies {
		if err := p.Validate(); err != nil {
			return fmt.Errorf("vault: %q in %q: %w", ghost, f.path, err)
		}
	}
	if sf.Policies == nil {
		sf.Policies = make(map[string]policy.Policy)
	}
	f.mu.Lock()
	f.mappings = sf.Mappings
	f.inStore = inStore
	f.refs = refs
	f.mu.Unlock()
	f.replacePolicies(sf.Policies)
	f.logger.Info("vault: credentials loaded",
		zap.String("file", f.path),
		zap.Int("count", len(sf.Mappings)),
		zap.Int("policies", len(sf.Policies)),
	)
	return nil
}

func (f *FileVault) watchLoop() {
	defer func() { _ = f.watcher.Close() }()
	for {
		select {
		case event, ok := <-f.watcher.Events:
			if !ok {
				return
			}
			if filepath.Base(event.Name) != filepath.Base(f.path) {
				continue // another file in the same directory
			}
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
				f.logger.Info("vault: secrets file changed, reloading",
					zap.String("file", f.path))
				if err := f.reload(); err != nil {
					f.logger.Error("vault: hot-reload failed", zap.Error(err))
				}
			}
		case err, ok := <-f.watcher.Errors:
			if !ok {
				return
			}
			f.logger.Error("vault: fsnotify error", zap.Error(err))
		case <-f.done:
			return
		}
	}
}

// StoredSecurely reports how many credentials come from the OS secret store and how
// many sit in the secrets file as plain text.
func (f *FileVault) StoredSecurely() (inStore, plain int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.inStore, len(f.mappings) - f.inStore
}

// InStore reports whether ghost's real value lives in the OS secret store.
func (f *FileVault) InStore(ghost string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.refs[ghost]
}

// Close stops the file watcher goroutine.
func (f *FileVault) Close() {
	select {
	case <-f.done:
	default:
		close(f.done)
	}
}

// Resolve returns the real credential for a ghost token.
func (f *FileVault) Resolve(ghostToken string) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	real, ok := f.mappings[ghostToken]
	return real, ok
}

// Register adds or updates a ghost→real mapping in memory.
// Note: this does NOT write back to the secrets file.
func (f *FileVault) Register(ghostToken, realToken string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mappings[ghostToken] = realToken
}

// Revoke removes a ghost token mapping from memory.
// Note: this does NOT write back to the secrets file.
func (f *FileVault) Revoke(ghostToken string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.mappings, ghostToken)
}

// ListGhosts returns all registered ghost tokens. Real tokens are never returned.
func (f *FileVault) ListGhosts() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	ghosts := make([]string, 0, len(f.mappings))
	for ghost := range f.mappings {
		ghosts = append(ghosts, ghost)
	}
	return ghosts
}

// EnvVault resolves ghost tokens to real credentials stored in environment variables.
// Mappings in this vault map ghost tokens to environment variable NAMES (not values),
// e.g.: "GHOST::openai" → "OPENAI_API_KEY".
type EnvVault struct {
	policyStore
	mu       sync.RWMutex
	mappings map[string]string // ghost → env var name
}

// NewEnvVault creates an EnvVault with the provided ghost→envvar-name mappings.
func NewEnvVault(mappings map[string]string) *EnvVault {
	m := make(map[string]string, len(mappings))
	for k, v := range mappings {
		m[k] = v
	}
	return &EnvVault{mappings: m}
}

// Resolve looks up the env var name for the ghost token and returns its current value.
func (e *EnvVault) Resolve(ghostToken string) (string, bool) {
	e.mu.RLock()
	envVar, ok := e.mappings[ghostToken]
	e.mu.RUnlock()
	if !ok {
		return "", false
	}
	val := os.Getenv(envVar)
	if val == "" {
		return "", false
	}
	return val, true
}

// Register maps a ghost token to an environment variable name.
func (e *EnvVault) Register(ghostToken, envVarName string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.mappings[ghostToken] = envVarName
}

// Revoke removes a ghost token mapping.
func (e *EnvVault) Revoke(ghostToken string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.mappings, ghostToken)
}

// ListGhosts returns all registered ghost tokens.
func (e *EnvVault) ListGhosts() []string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	ghosts := make([]string, 0, len(e.mappings))
	for ghost := range e.mappings {
		ghosts = append(ghosts, ghost)
	}
	return ghosts
}
