// Package keystore keeps real credentials in the operating system's secret store
// instead of a plain-text file: the login Keychain on macOS, the Secret Service
// (GNOME Keyring, KWallet) on Linux.
//
// Secrets are passed to the OS tools on stdin, never as command-line arguments,
// because any local process can read another process's arguments.
package keystore

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// Service is the service name every GhostKey item is stored under.
const Service = "ghostkey"

// Ref is the value written to secrets.yaml in place of a real credential that
// lives in the OS store.
const Ref = "keychain:"

// ErrNotFound means the store has no item for that ghost token.
var ErrNotFound = errors.New("keystore: no such item")

// Store reads and writes credentials in an OS secret store.
type Store interface {
	Name() string
	Get(ghost string) (string, error)
	Set(ghost, secret string) error
	Delete(ghost string) error
}

// Default returns the secret store for this platform, or an error explaining why
// none is available.
func Default() (Store, error) {
	switch runtime.GOOS {
	case "darwin":
		if _, err := exec.LookPath("security"); err != nil {
			return nil, fmt.Errorf("keystore: macOS 'security' tool not found")
		}
		return macKeychain{}, nil
	case "linux":
		if _, err := exec.LookPath("secret-tool"); err != nil {
			return nil, fmt.Errorf("keystore: 'secret-tool' not found; install libsecret-tools, or use vault.store: file")
		}
		return secretService{}, nil
	default:
		return nil, fmt.Errorf("keystore: no OS secret store support on %s yet; use vault.store: file", runtime.GOOS)
	}
}

// ghostName is the only shape of name passed to the OS tools.
var ghostName = regexp.MustCompile(`^GHOST::[a-zA-Z0-9_-]+$`)

func checkName(ghost string) error {
	if !ghostName.MatchString(ghost) {
		return fmt.Errorf("keystore: %q is not a ghost token name", ghost)
	}
	return nil
}

// IsRef reports whether a secrets.yaml value points at the OS store.
func IsRef(v string) bool { return v == Ref }

func validSecret(s string) error {
	if s == "" {
		return errors.New("keystore: empty secret")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return errors.New("keystore: secret contains a line break or NUL")
	}
	return nil
}

// ---------- macOS Keychain ----------

type macKeychain struct{}

func (macKeychain) Name() string { return "macOS Keychain" }

// quote escapes a value for the 'security -i' command reader.
func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (macKeychain) Set(ghost, secret string) error {
	if err := checkName(ghost); err != nil {
		return err
	}
	if err := validSecret(secret); err != nil {
		return err
	}
	// 'security -i' reads commands from stdin, so the secret never appears in argv.
	cmd := exec.Command("security", "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -s %s -a %s -l %s -w %s\n",
		quote(Service), quote(ghost), quote("GhostKey "+ghost), quote(secret)))
	out, err := cmd.CombinedOutput()
	if err != nil || bytes.Contains(out, []byte("error")) {
		return fmt.Errorf("keystore: save %s to Keychain: %v %s", ghost, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (macKeychain) Get(ghost string) (string, error) {
	if err := checkName(ghost); err != nil {
		return "", err
	}
	out, err := exec.Command("security", "find-generic-password", "-s", Service, "-a", ghost, "-w").Output() //nolint:gosec // fixed binary, no shell, validated name
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == 44 { // errSecItemNotFound
			return "", ErrNotFound
		}
		return "", fmt.Errorf("keystore: read %s from Keychain: %w", ghost, err)
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (macKeychain) Delete(ghost string) error {
	if err := checkName(ghost); err != nil {
		return err
	}
	err := exec.Command("security", "delete-generic-password", "-s", Service, "-a", ghost).Run() //nolint:gosec // fixed binary, no shell, validated name
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 44 {
		return ErrNotFound
	}
	return err
}

// ---------- Linux Secret Service ----------

type secretService struct{}

func (secretService) Name() string { return "Secret Service" }

func (secretService) Set(ghost, secret string) error {
	if err := checkName(ghost); err != nil {
		return err
	}
	if err := validSecret(secret); err != nil {
		return err
	}
	cmd := exec.Command("secret-tool", "store", "--label=GhostKey "+ghost, "service", Service, "account", ghost) //nolint:gosec // fixed binary, no shell, validated name
	cmd.Stdin = strings.NewReader(secret)                                                                        // read from stdin, not argv
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("keystore: save %s: %v %s", ghost, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (secretService) Get(ghost string) (string, error) {
	if err := checkName(ghost); err != nil {
		return "", err
	}
	out, err := exec.Command("secret-tool", "lookup", "service", Service, "account", ghost).Output() //nolint:gosec // fixed binary, no shell, validated name
	if err != nil {
		return "", ErrNotFound
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (secretService) Delete(ghost string) error {
	if err := checkName(ghost); err != nil {
		return err
	}
	return exec.Command("secret-tool", "clear", "service", Service, "account", ghost).Run() //nolint:gosec // fixed binary, no shell, validated name
}

// Memory is an in-memory Store for tests.
type Memory map[string]string

func (m Memory) Name() string { return "memory" }
func (m Memory) Get(g string) (string, error) {
	if v, ok := m[g]; ok {
		return v, nil
	}
	return "", ErrNotFound
}
func (m Memory) Set(g, s string) error {
	if err := validSecret(s); err != nil {
		return err
	}
	m[g] = s
	return nil
}
func (m Memory) Delete(g string) error { delete(m, g); return nil }
