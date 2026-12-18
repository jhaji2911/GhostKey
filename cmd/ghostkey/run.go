package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"golang.org/x/term"

	"github.com/jhaji2911/ghostkey/internal/config"
	"github.com/jhaji2911/ghostkey/internal/keystore"
	"github.com/jhaji2911/ghostkey/internal/policy"
	"github.com/jhaji2911/ghostkey/internal/proxy"
	"github.com/jhaji2911/ghostkey/internal/scan"
)

// ----------------------------------------------------------------------------
// ghostkey run
// ----------------------------------------------------------------------------

func runCmd() *cobra.Command {
	var cfgFile string
	var envMappings []string
	var yes, noFiles bool
	cmd := &cobra.Command{
		Use:     "run -- <command> [args...]",
		Aliases: []string{"wrap"},
		GroupID: groupMain,
		Short:   "Run an AI agent with ghost tokens in place of your real keys",
		Long: `Run an AI agent, or any program, without giving it your real API keys.

GhostKey sets itself up on first use, then on every run:

  1. Moves the API keys it recognizes in your environment into the OS keychain
     and gives the agent ghost tokens instead (OPENAI_API_KEY=GHOST::openai).
  2. Offers to do the same for keys in files in this folder, such as .env.
  3. Starts the proxy in the background if it isn't running (ghostkey stop ends
     it). On the way out, the proxy swaps each ghost for the real key, only for
     that key's own API host.
  4. Points the agent's HTTP clients at GhostKey's certificate, with no
     system-wide install.

  ghostkey run -- claude
  ghostkey run -- python agent.py
  ghostkey run --yes -- npm run dev`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out := os.Stderr // the agent owns stdout
			cfg, fresh, err := setUp(cfgFile)
			if err != nil {
				return err
			}
			kv, err := openKeyVault(cfg)
			if err != nil {
				return err
			}
			if fresh {
				_, _ = fmt.Fprintf(out, "  ✓ Set up GhostKey in %s. Real keys go to %s.\n", filepath.Dir(cfg.Vault.FilePath), kv.storeName())
			}

			env, hidden, err := protectEnv(kv, os.Environ())
			if err != nil {
				return err
			}
			if err := kv.save(); err != nil {
				return err
			}

			if !noFiles {
				if err := protectFolder(out, kv, yes); err != nil {
					return err
				}
			}

			ca, err := proxy.NewCAManager(cfg.CA.CertFile, cfg.CA.KeyFile)
			if err != nil {
				return fmt.Errorf("CA: %w", err)
			}
			if ca, err = constrainCA(cfg, ca); err != nil {
				return fmt.Errorf("CA: %w", err)
			}
			if err := ensureProxy(cfg, cfgFile); err != nil {
				return err
			}

			proxyURL := "http://" + cfg.Proxy.ListenAddr
			assignments := []string{
				"HTTPS_PROXY=" + proxyURL, "HTTP_PROXY=" + proxyURL,
				"https_proxy=" + proxyURL, "http_proxy=" + proxyURL,
				"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1",
			}
			trust, err := trustEnv(ca, envSliceToMap(env))
			if err != nil {
				_, _ = fmt.Fprintf(out, "  ! %v\n", err)
			}
			assignments = append(assignments, trust...)
			assignments = append(assignments, inferGhostEnvAssignments(ghostNames(kv), envSliceToMap(env))...)
			explicit, err := parseWrapEnvMappings(envMappings)
			if err != nil {
				return err
			}
			assignments = append(assignments, explicit...)

			summary := fmt.Sprintf("%d key%s protected", len(kv.sf.Mappings), plural(len(kv.sf.Mappings)))
			if len(hidden) > 0 {
				summary += " · swapped " + strings.Join(hidden, ", ")
			}
			_, _ = fmt.Fprintf(out, "  ghostkey  %s\n            dashboard http://%s\n\n", summary, cfg.Dashboard.ListenAddr)

			code := runChild(args, mergeEnvAssignments(env, assignments))
			if code != 0 {
				os.Exit(code)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file (default: ~/.ghostkey/ghostkey.yaml, created on first run)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Replace keys found in this folder without asking")
	cmd.Flags().BoolVar(&noFiles, "no-files", false, "Don't look for keys in this folder")
	cmd.Flags().StringArrayVar(&envMappings, "env", nil, "Extra assignment for the agent, KEY=GHOST::token (repeatable)")
	return cmd
}

// caTrusted is swapped out in tests.
var caTrusted = isCATrusted

// constrainCA limits GhostKey's own CA to the hosts the keys are bound to, so a
// stolen ~/.ghostkey/ca.key can't impersonate any other site. It makes a new CA
// when a key for a new host was added. It leaves the CA alone when the user
// manages it: a CA file of their own, one in the system trust store (a new CA
// would break that trust), or a proxy this command didn't start and so can't
// restart with the new CA.
func constrainCA(cfg *config.Config, ca *proxy.CAManager) (*proxy.CAManager, error) {
	dir, err := defaultGhostKeyDir()
	if err != nil {
		return ca, nil
	}
	certPath := filepath.Join(dir, "ca.crt")
	if cfg.CA.CertFile != "" && cfg.CA.CertFile != certPath {
		return ca, nil
	}
	v, closeFn, err := buildVault(cfg, zap.NewNop())
	if err != nil {
		return nil, err
	}
	hosts := policy.Hosts(v.ListGhosts(), v.Policies())
	closeFn()
	if len(hosts) == 0 {
		return ca, nil
	}
	if constrained, _ := ca.Constrained(); constrained && ca.Covers(hosts) {
		return ca, nil
	}
	if caTrusted(certPath) {
		return ca, nil
	}
	if bg := backgroundProxy(); bg != nil {
		if err := stopBackgroundProxy(cfg, bg); err != nil {
			return nil, err
		}
	} else if reachable(cfg.Proxy.ListenAddr) {
		return ca, nil
	}
	return proxy.RegenerateCA(hosts)
}

// runChild runs the agent in the foreground and returns its exit code. Ctrl-C
// reaches the agent directly (same process group); GhostKey waits for it to exit
// so it can stop the proxy cleanly.
func runChild(args []string, env []string) int {
	proc := exec.Command(args[0], args[1:]...) //nolint:gosec // runs the command the user asked for
	proc.Env = env
	proc.Stdin, proc.Stdout, proc.Stderr = os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt, syscall.SIGQUIT)
	defer signal.Reset(os.Interrupt, syscall.SIGQUIT)
	err := proc.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		if exit.ExitCode() < 0 {
			return 1 // killed by a signal
		}
		return exit.ExitCode()
	default:
		_, _ = fmt.Fprintf(os.Stderr, "  ✗ %v\n", err)
		return 127
	}
}

func ghostNames(kv *keyVault) []string {
	var out []string
	for g := range kv.sf.Mappings {
		out = append(out, g)
	}
	return out
}

// workFolder is the current directory, or "" when it's too broad to scan on every
// run (the home directory or the filesystem root).
func workFolder() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	home, _ := os.UserHomeDir()
	if wd == "/" || wd == home {
		return ""
	}
	return wd
}

// protectFolder looks for keys in the current folder, offers to swap the ones
// GhostKey can stand in for, and saves what it found for the dashboard.
func protectFolder(out io.Writer, kv *keyVault, yes bool) error {
	root := workFolder()
	if root == "" {
		return nil
	}
	r, err := scan.Files(root, scan.Options{MaxFiles: 20000})
	if err != nil {
		return err
	}
	r.Generated = time.Now().UTC()
	fixable := 0
	files := map[string]bool{}
	for _, f := range r.Findings {
		if f.Ghost != "" {
			fixable++
			files[f.File] = true
		}
	}
	if fixable > 0 {
		names := make([]string, 0, len(files))
		for f := range files {
			names = append(names, f)
		}
		where := names[0]
		if len(names) > 1 {
			where = fmt.Sprintf("%s and %d other file%s", names[0], len(names)-1, plural(len(names)-1))
		}
		do := yes
		if !yes && term.IsTerminal(int(syscall.Stdin)) {
			them := "them"
			if fixable == 1 {
				them = "it"
			}
			_, _ = fmt.Fprintf(out, "  %s holds %s the agent could read. Swap %s for a ghost token? [Y/n] ", where, count(fixable, "real key"), them)
			answer, _ := stdin.ReadString('\n')
			answer = strings.TrimSpace(strings.ToLower(answer))
			do = answer == "" || answer == "y" || answer == "yes"
		}
		if do {
			fixed, err := protectFiles(kv, root, r.Findings)
			if err != nil {
				return err
			}
			r.Findings = remaining(r.Findings, fixed)
			_, _ = fmt.Fprintf(out, "  ✓ Swapped %s in %s for ghost tokens\n", count(len(fixed), "key"), where)
		} else {
			_, _ = fmt.Fprintf(out, "  ! %d real key%s in %s stay readable by the agent (ghostkey run --yes swaps them)\n", fixable, plural(fixable), where)
		}
	}
	for _, f := range r.Findings {
		if f.Ghost == "" {
			_, _ = fmt.Fprintf(out, "  ! %s in %s is readable by the agent and can't be swapped (ghostkey scan says why)\n", f.Kind, f.Where())
		}
	}
	if path, err := scanReportPath(); err == nil {
		_ = r.Save(path)
	}
	return nil
}

// setUp loads the config, creating ~/.ghostkey on first use. fresh reports
// whether it just did.
func setUp(cfgFile string) (cfg *config.Config, fresh bool, err error) {
	if cfg, err = config.Load(cfgFile); err != nil {
		return nil, false, err
	}
	if cfgFile != "" || config.UsedFile() != "" {
		return cfg, false, nil
	}
	if _, err := bootstrap(false); err != nil {
		return nil, false, err
	}
	cfg, err = config.Load("")
	return cfg, true, err
}

// bootstrap writes ~/.ghostkey/ghostkey.yaml and secrets.yaml and generates the
// local CA. Without force it leaves existing files alone.
func bootstrap(force bool) (store string, err error) {
	dir, err := defaultGhostKeyDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	store = "file"
	if _, err := keystore.Default(); err == nil {
		store = "keychain"
	}
	files := map[string]string{
		filepath.Join(dir, "ghostkey.yaml"): strings.Replace(defaultConfigTemplate, "store: STORE", "store: "+store, 1),
		filepath.Join(dir, "secrets.yaml"):  defaultVaultMappingsTemplate,
	}
	for path, content := range files {
		if _, err := os.Stat(path); err == nil && !force {
			continue
		}
		if err := writeBootstrapFile(path, content, true); err != nil {
			return "", err
		}
	}
	if _, err := proxy.NewCAManager("", ""); err != nil {
		return "", fmt.Errorf("generate CA: %w", err)
	}
	return store, nil
}

func reachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// Where common systems keep their trusted roots as one PEM file.
var systemRootFiles = []string{
	"/etc/ssl/cert.pem", // macOS, Alpine
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/ca-bundle.pem",
}

// trustEnv makes the agent's HTTP clients trust GhostKey's CA without installing
// it system-wide: a bundle of the roots it already trusts plus GhostKey's, named
// in the variables OpenSSL, Python, curl, git, pip and Node read. Programs that
// only use the OS trust store (Go on macOS, for one) still need
// `ghostkey ca install`.
func trustEnv(ca *proxy.CAManager, env map[string]string) ([]string, error) {
	dir, err := defaultGhostKeyDir()
	if err != nil {
		return nil, err
	}
	dir = filepath.Join(dir, "trust")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	caPEM := ca.CACertPEM()

	node := caPEM
	if extra := env["NODE_EXTRA_CA_CERTS"]; extra != "" {
		if b, err := os.ReadFile(extra); err == nil { //nolint:gosec // a CA file the user configured
			node = append(append(b, '\n'), caPEM...)
		}
	}
	nodePath := filepath.Join(dir, "node-extra.pem")
	if err := os.WriteFile(nodePath, node, 0o600); err != nil { //nolint:gosec // a fixed path under ~/.ghostkey/trust
		return nil, err
	}
	out := []string{"NODE_EXTRA_CA_CERTS=" + nodePath}

	var base []byte
	candidates := []string{env["SSL_CERT_FILE"], env["REQUESTS_CA_BUNDLE"], env["CURL_CA_BUNDLE"]}
	for _, p := range append(candidates, systemRootFiles...) {
		if p == "" {
			continue
		}
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 { //nolint:gosec // a trust store path
			base = b
			break
		}
	}
	if base == nil {
		return out, fmt.Errorf("no system CA bundle found; Python and curl agents need: ghostkey ca install")
	}
	bundlePath := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(bundlePath, append(append(base, '\n'), caPEM...), 0o600); err != nil { //nolint:gosec // a fixed path under ~/.ghostkey/trust
		return out, err
	}
	for _, v := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT"} {
		out = append(out, v+"="+bundlePath)
	}
	return out, nil
}
