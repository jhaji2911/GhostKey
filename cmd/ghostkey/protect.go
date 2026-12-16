package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jhaji2911/ghostkey/internal/config"
	"github.com/jhaji2911/ghostkey/internal/keystore"
	"github.com/jhaji2911/ghostkey/internal/policy"
	"github.com/jhaji2911/ghostkey/internal/scan"
)

// keyVault is where protected keys go: the OS keychain, with secrets.yaml holding
// only "keychain:" references, or secrets.yaml itself when no keychain exists.
type keyVault struct {
	path    string
	ks      keystore.Store // nil: real values are written to path
	sf      *secretsFile
	changed bool
}

func openKeyVault(cfg *config.Config) (*keyVault, error) {
	if cfg.Vault.Backend != "file" || cfg.Vault.FilePath == "" {
		return nil, fmt.Errorf("protecting keys needs vault.backend: file with a file_path")
	}
	var ks keystore.Store
	if cfg.Vault.Store == "keychain" {
		var err error
		if ks, err = keystore.Default(); err != nil {
			return nil, err
		}
	}
	return newKeyVault(cfg.Vault.FilePath, ks)
}

func newKeyVault(path string, ks keystore.Store) (*keyVault, error) {
	sf, err := loadSecretsFile(path)
	if err != nil {
		return nil, err
	}
	return &keyVault{path: path, ks: ks, sf: sf}, nil
}

// Where real values end up, for messages.
func (kv *keyVault) storeName() string {
	if kv.ks != nil {
		return "the " + kv.ks.Name()
	}
	return kv.path
}

func (kv *keyVault) current(ghost string) (string, bool) {
	v, ok := kv.sf.Mappings[ghost]
	if ok && keystore.IsRef(v) && kv.ks != nil {
		got, err := kv.ks.Get(ghost)
		return got, err == nil
	}
	return v, ok
}

// protect returns the ghost token for value, storing it first if it's new. It
// reuses a ghost that already holds this value and never overwrites one that
// holds a different value: GHOST::openai taken means GHOST::openai-2.
func (kv *keyVault) protect(suggested, value string) (ghost string, added bool, err error) {
	for g := range kv.sf.Mappings {
		if policy.Provider(g) == policy.Provider(suggested) {
			if have, ok := kv.current(g); ok && have == value {
				return g, false, nil
			}
		}
	}
	ghost = suggested
	for i := 2; ; i++ {
		if _, taken := kv.sf.Mappings[ghost]; !taken {
			break
		}
		ghost = fmt.Sprintf("%s-%d", suggested, i)
	}
	stored := value
	if kv.ks != nil {
		if err := storeAndCheck(kv.ks, ghost, value); err != nil {
			return "", false, err
		}
		stored = keystore.Ref
	}
	kv.sf.Mappings[ghost] = stored
	kv.changed = true
	return ghost, true, nil
}

func (kv *keyVault) save() error {
	if !kv.changed {
		return nil
	}
	if err := writeSecretsFile(kv.path, kv.sf); err != nil {
		return err
	}
	kv.changed = false
	return nil
}

// protectEnv swaps every recognized key in env for its ghost token. It returns
// the new environment and the variables it changed. Keys GhostKey can't stand in
// for (AWS, Slack, ...) are left alone.
func protectEnv(kv *keyVault, env []string) ([]string, []string, error) {
	out := make([]string, 0, len(env))
	var changed []string
	for _, kvp := range env {
		name, val, ok := strings.Cut(kvp, "=")
		if !ok {
			out = append(out, kvp)
			continue
		}
		_, suffix, known := scan.Identify(val)
		if !known || suffix == "" {
			out = append(out, kvp)
			continue
		}
		ghost, _, err := kv.protect("GHOST::"+suffix, val)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, name+"="+ghost)
		changed = append(changed, name+" → "+ghost)
	}
	return out, changed, nil
}

// protectFiles stores every ghostable key the scan found and then, only once it is
// stored, swaps the key for its ghost token in the files. A key is never removed
// from a file before it is saved somewhere else. It returns the findings it fixed.
func protectFiles(kv *keyVault, root string, findings []scan.Finding) ([]scan.Finding, error) {
	secretsAbs, _ := filepath.Abs(kv.path)
	final := map[string]string{} // value → ghost
	for _, f := range findings {
		v := f.Value()
		if v == "" || f.Ghost == "" || final[v] != "" {
			continue
		}
		if abs, _ := filepath.Abs(filepath.Join(root, f.File)); abs == secretsAbs {
			continue // the vault's own file; `ghostkey vault migrate` handles it
		}
		ghost, _, err := kv.protect(f.Ghost, v)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Where(), err)
		}
		final[v] = ghost
	}
	if err := kv.save(); err != nil {
		return nil, err
	}

	byFile := map[string][]scan.Finding{}
	for _, f := range findings {
		if final[f.Value()] != "" {
			byFile[f.File] = append(byFile[f.File], f)
		}
	}
	var fixed []scan.Finding
	for rel, fs := range byFile {
		path := filepath.Join(root, rel)
		st, err := os.Stat(path)
		if err != nil {
			continue
		}
		data, err := os.ReadFile(path) //nolint:gosec // a file the scan just read under root
		if err != nil {
			return fixed, err
		}
		content := string(data)
		for _, f := range fs {
			content = strings.ReplaceAll(content, f.Value(), final[f.Value()])
		}
		if err := os.WriteFile(path, []byte(content), st.Mode().Perm()); err != nil { //nolint:gosec // keeps the file's own mode
			return fixed, err
		}
		for i := range fs {
			fs[i].Ghost = final[fs[i].Value()]
		}
		fixed = append(fixed, fs...)
	}
	return fixed, nil
}

// remaining drops the findings protectFiles fixed.
func remaining(all, fixed []scan.Finding) []scan.Finding {
	gone := map[string]bool{}
	for _, f := range fixed {
		gone[f.Where()+"\x00"+f.Value()] = true
	}
	var out []scan.Finding
	for _, f := range all {
		if !gone[f.Where()+"\x00"+f.Value()] {
			out = append(out, f)
		}
	}
	return out
}
