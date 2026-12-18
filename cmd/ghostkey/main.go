// GhostKey — credential firewall for AI agents.
// Agents send the ghost. Servers get the key.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"go.uber.org/zap"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"github.com/jhaji2911/ghostkey/internal/audit"
	"github.com/jhaji2911/ghostkey/internal/config"
	"github.com/jhaji2911/ghostkey/internal/dashboard"
	"github.com/jhaji2911/ghostkey/internal/keystore"
	"github.com/jhaji2911/ghostkey/internal/policy"
	"github.com/jhaji2911/ghostkey/internal/proxy"
	"github.com/jhaji2911/ghostkey/internal/vault"
)

// Version is injected by the build system via -ldflags.
var Version = "v0.3.0"

func main() {
	if err := rootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

const (
	groupMain = "main"
	groupMore = "more"
)

func rootCmd() *cobra.Command {
	var cfgFile string
	root := &cobra.Command{
		Use:   "ghostkey",
		Short: "Keep real API keys out of AI agents",
		Long: `GhostKey keeps real API keys out of AI agents. The agent gets ghost tokens;
a local proxy swaps in the real key on the way out, only for that key's own API
host, over post-quantum TLS where the API supports it.

  ghostkey run -- claude     run an agent (sets everything up on first use)
  ghostkey                   status
  ghostkey dashboard         what was used, blocked and exposed`,
		Args:             cobra.NoArgs,
		TraverseChildren: true,
		SilenceUsage:     true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return printStatus(os.Stdout, cfgFile)
		},
	}
	root.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	root.AddGroup(
		&cobra.Group{ID: groupMain, Title: "Everyday:"},
		&cobra.Group{ID: groupMore, Title: "Setup and advanced:"},
	)
	root.AddCommand(
		runCmd(),
		scanCmd(),
		dashboardCmd(),
		initCmd(),
		startCmd(),
		stopCmd(),
		caCmd(),
		vaultCmd(),
		policyCmd(),
		auditCmd(),
		doctorCmd(),
		serviceCmd(),
		checkCmd(),
		versionCmd(),
	)
	for _, c := range root.Commands() {
		if c.GroupID == "" {
			c.GroupID = groupMore
		}
	}
	root.SetHelpCommandGroupID(groupMore)
	root.SetCompletionCommandGroupID(groupMore)
	return root
}

const defaultConfigTemplate = `proxy:
  listen_addr: "127.0.0.1:9876"
  read_timeout: 30
  write_timeout: 30

vault:
  backend: file
  file_path: "./secrets.yaml"
  watch_file: true
  store: STORE   # keychain: real keys live in the OS secret store; file: plain text in secrets.yaml

audit:
  enabled: true
  file_path: "./ghostkey-audit.ndjson"
  format: json

ca:
  cert_file: ""
  key_file: ""
`

const defaultVaultMappingsTemplate = `# secrets.yaml — keep this file out of git
mappings: {}

# Where each ghost token may be redeemed. Tokens named after a known provider
# (GHOST::openai-*, GHOST::anthropic-*, GHOST::github-*, ...) get that provider's
# hosts automatically; anything else must be listed here or it is never injected.
#
# policies:
#   GHOST::billing-api:
#     hosts: [api.billing.example.com]
#     in: [header]          # header, query, body, path (default: header)
policies: {}
`

var providerEnvVars = map[string][]string{
	"openai":      {"OPENAI_API_KEY"},
	"anthropic":   {"ANTHROPIC_API_KEY"},
	"github":      {"GITHUB_TOKEN"},
	"huggingface": {"HF_TOKEN", "HUGGINGFACEHUB_API_TOKEN"},
	"stripe":      {"STRIPE_API_KEY"},
}

type secretsFile struct {
	Mappings map[string]string        `yaml:"mappings"`
	Policies map[string]policy.Policy `yaml:"policies,omitempty"`
}

// ----------------------------------------------------------------------------
// ghostkey init
// ----------------------------------------------------------------------------

func initCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Set up ~/.ghostkey (ghostkey run does this for you on first use)",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := bootstrap(force)
			if err != nil {
				return err
			}
			dir, _ := defaultGhostKeyDir()
			where := "secrets.yaml"
			if store == "keychain" {
				if ks, err := keystore.Default(); err == nil {
					where = "the " + ks.Name()
				}
			}
			fmt.Printf("  ✓ GhostKey is set up in %s. Real keys go to %s.\n\n", dir, where)
			fmt.Printf("  Run an agent:  ghostkey run -- claude\n\n")
			return nil
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing ghostkey.yaml and secrets.yaml")
	return cmd
}

// ----------------------------------------------------------------------------
// ghostkey start
// ----------------------------------------------------------------------------

func startCmd() *cobra.Command {
	var cfgFile string
	var listenAddr string
	var verbose bool

	cmd := &cobra.Command{
		Use:   "start",
		Short: "Start the GhostKey proxy",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return err
			}
			if listenAddr != "" {
				cfg.Proxy.ListenAddr = listenAddr
			}

			logger, err := buildLogger(verbose)
			if err != nil {
				return fmt.Errorf("logger: %w", err)
			}
			defer logger.Sync() //nolint:errcheck

			// Build vault
			v, closeFn, err := buildVault(cfg, logger)
			if err != nil {
				return err
			}
			defer closeFn()

			if len(v.ListGhosts()) == 0 {
				fmt.Println("  No keys yet. Run an agent with `ghostkey run -- <command>` and GhostKey")
				fmt.Println("  picks up the keys in its environment and in .env files.")
				fmt.Println()
			}

			// Build CA manager
			ca, err := proxy.NewCAManager(cfg.CA.CertFile, cfg.CA.KeyFile)
			if err != nil {
				return fmt.Errorf("CA: %w", err)
			}

			// Build auditor
			a, err := audit.New(cfg.Audit.Enabled, cfg.Audit.FilePath)
			if err != nil {
				return err
			}
			defer func() { _ = a.Close() }()

			// Build and start proxy
			p := proxy.New(cfg, v, ca, a, logger)

			fmt.Printf("  Listening on %s...\n", cfg.Proxy.ListenAddr)
			var dash *dashboard.Server
			if cfg.Dashboard.Enabled && cfg.Audit.Enabled && cfg.Audit.FilePath != "" {
				dash = dashboard.New(cfg.Dashboard.ListenAddr, cfg.Audit.FilePath, dashboardInfo(cfg, v, ca))
				if path, err := scanReportPath(); err == nil {
					dash.WithScanReport(path)
				}
				go func() {
					if err := dash.ListenAndServe(); err != nil {
						logger.Warn("dashboard: not started", zap.Error(err))
					}
				}()
				fmt.Printf("  Dashboard: http://%s\n", cfg.Dashboard.ListenAddr)
			}
			fmt.Println()

			// Graceful shutdown on SIGINT / SIGTERM
			quit := make(chan os.Signal, 1)
			signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

			errCh := make(chan error, 1)
			go func() { errCh <- p.Start() }()

			select {
			case err := <-errCh:
				return err
			case <-quit:
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if dash != nil {
					_ = dash.Shutdown(ctx)
				}
				return p.Shutdown(ctx)
			}
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file (default: ./ghostkey.yaml)")
	cmd.Flags().StringVar(&listenAddr, "listen", "", "Override proxy listen address")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Enable debug logging")
	return cmd
}

// ----------------------------------------------------------------------------
// ghostkey ca
// ----------------------------------------------------------------------------

func caCmd() *cobra.Command {
	ca := &cobra.Command{
		Use:   "ca",
		Short: "Manage the GhostKey CA certificate",
	}
	ca.AddCommand(caInstallCmd(), caUninstallCmd(), caShowCmd(), caRegenCmd())
	return ca
}

func caInstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "install",
		Short: "Install the GhostKey CA into the system trust store",
		RunE: func(cmd *cobra.Command, args []string) error {
			certPath, err := proxy.CACertPath()
			if err != nil {
				return err
			}
			if _, err := os.Stat(certPath); os.IsNotExist(err) {
				return fmt.Errorf("CA cert not found at %s — run 'ghostkey start' once to generate it", certPath)
			}

			switch runtime.GOOS {
			case "darwin":
				fmt.Printf("Installing CA into macOS system keychain: %s\n", certPath)
				c := exec.Command("sudo", "security", "add-trusted-cert", //nolint:gosec // intentional: installs CA into system keychain
					"-d", "-r", "trustRoot",
					"-k", "/Library/Keychains/System.keychain",
					certPath)
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				return c.Run()
			case "linux":
				fmt.Printf("Installing CA on Linux: %s\n", certPath)
				if _, err := os.Stat("/etc/debian_version"); err == nil {
					dest := "/usr/local/share/ca-certificates/ghostkey.crt"
					data, err := os.ReadFile(certPath) //nolint:gosec // intentional: certPath is derived from user home directory
					if err != nil {
						return err
					}
					if err := os.WriteFile(dest, data, 0644); err != nil { //nolint:gosec // CA cert is public; world-readable is correct for trust anchors
						return fmt.Errorf("write %s (try sudo): %w", dest, err)
					}
					return exec.Command("sudo", "update-ca-certificates").Run() //nolint:gosec // intentional: runs system CA update tool
				}
				dest := "/etc/pki/ca-trust/source/anchors/ghostkey.crt"
				data, err := os.ReadFile(certPath) //nolint:gosec // intentional: certPath is derived from user home directory
				if err != nil {
					return err
				}
				if err := os.WriteFile(dest, data, 0644); err != nil { //nolint:gosec // CA cert is public; world-readable is correct for trust anchors
					return fmt.Errorf("write %s (try sudo): %w", dest, err)
				}
				return exec.Command("sudo", "update-ca-trust").Run() //nolint:gosec // intentional: runs system CA update tool
			default:
				return fmt.Errorf("automatic install not supported on %s — see 'ghostkey ca show'", runtime.GOOS)
			}
		},
	}
}

func caUninstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the GhostKey CA certificate from system trust store and disk",
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			certPath := filepath.Join(home, ".ghostkey", "ca.crt")
			keyPath := filepath.Join(home, ".ghostkey", "ca.key")

			fmt.Println()
			fmt.Println("  Removing GhostKey CA certificate...")
			fmt.Println()

			// Remove from system trust store
			switch runtime.GOOS {
			case "darwin":
				c := exec.Command("sudo", "security", "delete-certificate",
					"-c", "GhostKey CA", "/Library/Keychains/System.keychain")
				c.Stdout = os.Stdout
				c.Stderr = os.Stderr
				if err := c.Run(); err != nil {
					fmt.Printf("  ⚠ Could not remove from macOS keychain (may not be installed): %v\n", err)
				} else {
					fmt.Println("  ✓ Removed from macOS System Keychain")
				}
			case "linux":
				for _, p := range []string{
					"/usr/local/share/ca-certificates/ghostkey.crt",
					"/etc/pki/ca-trust/source/anchors/ghostkey.crt",
				} {
					if err := os.Remove(p); err == nil {
						_ = exec.Command("sudo", "update-ca-certificates").Run()
						_ = exec.Command("sudo", "update-ca-trust").Run()
						fmt.Println("  ✓ Removed from Linux CA trust store")
						break
					}
				}
			}

			// Delete cert and key files
			for _, p := range []string{certPath, keyPath} {
				if err := os.Remove(p); err == nil {
					fmt.Printf("  ✓ Deleted %s\n", p)
				}
			}

			fmt.Println()
			fmt.Println("  GhostKey's certificate has been fully removed from your system.")
			fmt.Println("  Your HTTPS traffic is no longer inspected by GhostKey.")
			fmt.Println()
			return nil
		},
	}
}

func caShowCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Print the CA certificate PEM to stdout",
		RunE: func(cmd *cobra.Command, args []string) error {
			certPath, err := proxy.CACertPath()
			if err != nil {
				return err
			}
			data, err := os.ReadFile(certPath) //nolint:gosec // intentional: certPath is derived from user home directory
			if err != nil {
				return fmt.Errorf("CA cert not found — run 'ghostkey start' once to generate it: %w", err)
			}
			fmt.Print(string(data))
			return nil
		},
	}
}

func caRegenCmd() *cobra.Command {
	var constrain bool
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "regen",
		Short: "Regenerate the CA certificate (invalidates all cached leaf certs)",
		Long: `Regenerate the local CA.

With --constrain, the new CA can only sign for the hosts your tokens are bound to.
Even if ~/.ghostkey/ca.key is stolen, it can't be used to impersonate any other
site to this machine. Re-run after adding a token for a new provider.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			var permitted []string
			if constrain {
				cfg, err := config.Load(cfgFile)
				if err != nil {
					return err
				}
				v, closeFn, err := buildVault(cfg, zap.NewNop())
				if err != nil {
					return err
				}
				defer closeFn()
				permitted = policy.Hosts(v.ListGhosts(), v.Policies())
				if len(permitted) == 0 {
					return fmt.Errorf("no tokens are bound to any host yet; add one with 'ghostkey vault add' first")
				}
			}
			if _, err := proxy.RegenerateCA(permitted); err != nil {
				return err
			}
			if constrain {
				fmt.Printf("CA regenerated, limited to: %s\n", strings.Join(permitted, ", "))
			} else {
				fmt.Println("CA regenerated.")
			}
			fmt.Println("Run 'ghostkey ca install' to trust it again.")
			return nil
		},
	}
	cmd.Flags().BoolVar(&constrain, "constrain", false, "Limit the CA to the hosts your tokens are bound to")
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

// ----------------------------------------------------------------------------
// ghostkey vault
// ----------------------------------------------------------------------------

func vaultCmd() *cobra.Command {
	var cfgFile string

	v := &cobra.Command{
		Use:   "vault",
		Short: "Manage ghost token mappings",
	}
	v.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	v.AddCommand(
		vaultListCmd(&cfgFile),
		vaultAddCmd(&cfgFile),
		vaultRevokeCmd(&cfgFile),
		vaultMigrateCmd(&cfgFile),
	)
	return v
}

func vaultListCmd(cfgFile *string) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List registered ghost tokens",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgFile)
			if err != nil {
				return err
			}
			logger := zap.NewNop()
			v, closeFn, err := buildVault(cfg, logger)
			if err != nil {
				return err
			}
			defer closeFn()
			ghosts := v.ListGhosts()
			if len(ghosts) == 0 {
				fmt.Println("(no ghost tokens registered)")
				return nil
			}
			for _, g := range ghosts {
				fmt.Println(g)
			}
			return nil
		},
	}
}

func vaultAddCmd(cfgFile *string) *cobra.Command {
	var hosts, parts []string
	var allowHTTP bool
	cmd := &cobra.Command{
		Use:   "add [ghost-token]",
		Short: "Add a ghost→real mapping (interactive secure prompt, token never in shell history)",
		Long: `Add a ghost→real mapping. The real token is read from a hidden prompt.

Every token is bound to the hosts it may be sent to. Tokens named after a known
provider (GHOST::openai-prod, GHOST::anthropic, GHOST::github-ci, ...) use that
provider's hosts. For anything else, pass --host:

  ghostkey vault add GHOST::billing --host api.billing.example.com`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var ghost string
			if len(args) > 0 {
				ghost = args[0]
			} else {
				fmt.Print("\n  Enter ghost token name (e.g. GHOST::openai): ")
				reader := stdin
				input, err := reader.ReadString('\n')
				if err != nil {
					return fmt.Errorf("could not read input: %w", err)
				}
				ghost = strings.TrimSpace(input)
				if ghost == "" {
					return fmt.Errorf("ghost token cannot be empty")
				}
			}

			if !strings.HasPrefix(ghost, "GHOST::") {
				ghost = "GHOST::" + ghost
			}

			if err := vault.ValidateGhostToken(ghost); err != nil {
				return err
			}

			// Decide where the token may go before asking for the secret.
			var explicit *policy.Policy
			if len(hosts) > 0 {
				p := policy.Policy{Hosts: hosts, In: parts, AllowHTTP: allowHTTP}
				if err := p.Validate(); err != nil {
					return err
				}
				explicit = &p
			} else if _, src := policy.Resolve(ghost, nil); src == policy.SourceNone {
				return fmt.Errorf("%s isn't named after a known provider, so GhostKey doesn't know where it may be sent.\n  Re-run with the API host, e.g.: ghostkey vault add %s --host api.example.com", ghost, ghost)
			}
			bound, _ := policy.Resolve(ghost, map[string]policy.Policy{ghost: derefPolicy(explicit)})

			fmt.Printf("\n  Adding credential for %s\n", ghost)
			fmt.Printf("  Only redeemed for: %s (in: %s)\n\n", strings.Join(bound.Hosts, ", "), strings.Join(bound.In, ", "))
			fmt.Printf("  Real token (hidden): ")
			real, err := readPassword()
			if err != nil {
				return fmt.Errorf("could not read token: %w", err)
			}
			fmt.Println()

			fmt.Printf("  Confirm token:       ")
			confirm, err := readPassword()
			if err != nil {
				return fmt.Errorf("could not read token: %w", err)
			}
			fmt.Println()

			if real != confirm {
				return fmt.Errorf("\n  ✗ tokens do not match")
			}
			if real == "" {
				return fmt.Errorf("vault: real token cannot be empty")
			}

			cfg, err := config.Load(*cfgFile)
			if err != nil {
				return err
			}

			// Write to secrets file if using file backend
			if cfg.Vault.Backend == "file" && cfg.Vault.FilePath != "" {
				value := real
				if cfg.Vault.Store == "keychain" {
					ks, err := keystore.Default()
					if err != nil {
						return err
					}
					if err := storeAndCheck(ks, ghost, real); err != nil {
						return err
					}
					value = keystore.Ref
					fmt.Printf("  ✓ Real key saved in the %s\n", ks.Name())
				}
				if err := upsertSecretsFileMapping(cfg.Vault.FilePath, ghost, value, explicit); err != nil {
					return err
				}
			} else {
				fmt.Printf("  Added %s (write to your secrets source to persist)\n", ghost)
				if explicit != nil {
					fmt.Printf("  Add this to ghostkey.yaml:\n\n    tokens:\n      - ghost: %s\n        hosts: [%s]\n\n", ghost, strings.Join(explicit.Hosts, ", "))
				}
			}

			// Derive a friendly name for the export hint (strip "GHOST::" prefix, uppercase)
			name := strings.ToUpper(strings.TrimPrefix(ghost, "GHOST::"))
			fmt.Printf("\n  ✓ Saved. Use it like this:\n\n")
			fmt.Printf("    export %s_API_KEY=%s\n", name, ghost)
			fmt.Printf("    ghostkey run -- python agent.py\n\n")
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&hosts, "host", nil, "Host this token may be sent to (repeatable; *.example.com for subdomains)")
	cmd.Flags().StringSliceVar(&parts, "in", nil, "Where the token may appear: header, query, body, path (default header)")
	cmd.Flags().BoolVar(&allowHTTP, "allow-http", false, "Allow sending this token over plain HTTP (not recommended)")
	return cmd
}

func derefPolicy(p *policy.Policy) policy.Policy {
	if p == nil {
		return policy.Policy{}
	}
	return *p
}

func vaultRevokeCmd(cfgFile *string) *cobra.Command {
	return &cobra.Command{
		Use:     "revoke [ghost-token]",
		Aliases: []string{"remove", "rm"},
		Short:   "Remove a ghost token and its real key from the keychain",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgFile)
			if err != nil {
				return err
			}
			logger := zap.NewNop()
			v, closeFn, err := buildVault(cfg, logger)
			if err != nil {
				return err
			}
			defer closeFn()

			var ghost string
			if len(args) > 0 {
				ghost = args[0]
			} else {
				ghosts := v.ListGhosts()
				if len(ghosts) == 0 {
					fmt.Println("  (no ghost tokens registered)")
					return nil
				}
				fmt.Println("\n  Registered ghost tokens:")
				for i, g := range ghosts {
					fmt.Printf("    [%d] %s\n", i+1, g)
				}
				fmt.Print("\n  Select token to revoke (number) or name: ")
				reader := stdin
				input, err := reader.ReadString('\n')
				if err != nil {
					return fmt.Errorf("could not read input: %w", err)
				}
				input = strings.TrimSpace(input)
				if input == "" {
					return nil // cancel
				}

				// check if numeric selection
				var selectedIndex int
				if n, err := fmt.Sscanf(input, "%d", &selectedIndex); err == nil && n == 1 {
					if selectedIndex >= 1 && selectedIndex <= len(ghosts) {
						ghost = ghosts[selectedIndex-1]
					} else {
						return fmt.Errorf("invalid selection")
					}
				} else {
					ghost = input
					if !strings.HasPrefix(ghost, "GHOST::") {
						ghost = "GHOST::" + ghost
					}
				}
			}

			if cfg.Vault.Backend == "file" && cfg.Vault.FilePath != "" {
				if sf, err := loadSecretsFile(cfg.Vault.FilePath); err == nil && keystore.IsRef(sf.Mappings[ghost]) {
					if ks, err := keystore.Default(); err == nil {
						if err := ks.Delete(ghost); err != nil && err != keystore.ErrNotFound {
							return fmt.Errorf("remove %s from the %s: %w", ghost, ks.Name(), err)
						}
					}
				}
				removed, err := removeSecretsFileMapping(cfg.Vault.FilePath, ghost)
				if err != nil {
					return err
				}
				if !removed {
					fmt.Printf("No mapping found for %s in %s\n", ghost, cfg.Vault.FilePath)
					return nil
				}
				fmt.Printf("Revoked %s\n", ghost)
				return nil
			}

			v.Revoke(ghost)
			fmt.Printf("Revoked %s\n", ghost)
			return nil
		},
	}
}

// ----------------------------------------------------------------------------
// ghostkey audit
// ----------------------------------------------------------------------------

func auditCmd() *cobra.Command {
	a := &cobra.Command{
		Use:   "audit",
		Short: "Inspect the audit log",
	}
	a.AddCommand(auditTailCmd(), auditStatsCmd(), auditVerifyCmd())
	return a
}

func auditTailCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "tail",
		Short: "Stream audit events in real time",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return err
			}
			if cfg.Audit.FilePath == "" {
				return fmt.Errorf("audit.file_path is not configured")
			}
			events, errc := audit.TailFile(cfg.Audit.FilePath)
			for {
				select {
				case e, ok := <-events:
					if !ok {
						return nil
					}
					printAuditEvent(e)
				case err := <-errc:
					if err != nil {
						return err
					}
				}
			}
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

func auditStatsCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "stats",
		Short: "Print summary statistics from the audit log",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return err
			}
			if cfg.Audit.FilePath == "" {
				return fmt.Errorf("audit.file_path is not configured")
			}
			events, errc := audit.TailFile(cfg.Audit.FilePath)
			total, intercepts, rotations := 0, 0, 0
			ghosts := make(map[string]int)
			for {
				select {
				case e, ok := <-events:
					if !ok {
						goto done
					}
					total++
					switch e.EventType {
					case audit.EventIntercept:
						intercepts++
					case audit.EventRotate:
						rotations++
					}
					for _, g := range e.GhostTokens {
						ghosts[g]++
					}
				case err := <-errc:
					if err != nil {
						return err
					}
					goto done
				}
			}
		done:
			fmt.Printf("Total events:     %d\n", total)
			fmt.Printf("Intercepts:       %d\n", intercepts)
			fmt.Printf("Rotations:        %d\n", rotations)
			fmt.Printf("Active ghosts:    %d\n", len(ghosts))
			for g, count := range ghosts {
				fmt.Printf("  %-40s  %d requests\n", g, count)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

// ----------------------------------------------------------------------------
// ghostkey check
// ----------------------------------------------------------------------------

func checkCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Verify config, CA, and vault connectivity",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				fmt.Printf("✗ Config:  %v\n", err)
				return err
			}
			fmt.Printf("✓ Config:  loaded (listen: %s)\n", cfg.Proxy.ListenAddr)

			ca, err := proxy.NewCAManager(cfg.CA.CertFile, cfg.CA.KeyFile)
			if err != nil {
				fmt.Printf("✗ CA:      %v\n", err)
				return err
			}
			_ = ca
			fmt.Println("✓ CA:      ready")

			logger := zap.NewNop()
			v, closeFn, err := buildVault(cfg, logger)
			if err != nil {
				fmt.Printf("✗ Vault:   %v\n", err)
				return err
			}
			defer closeFn()
			fmt.Printf("✓ Vault:   %d ghost token(s) registered\n", len(v.ListGhosts()))
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

// ----------------------------------------------------------------------------
// ghostkey version
// ----------------------------------------------------------------------------

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Printf("ghostkey %s (%s/%s)\n", Version, runtime.GOOS, runtime.GOARCH)
		},
	}
}

// ----------------------------------------------------------------------------
// ghostkey doctor
// ----------------------------------------------------------------------------

func doctorCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Check GhostKey installation and report any issues",
		RunE: func(cmd *cobra.Command, args []string) error {
			issues := 0

			fmt.Println()
			fmt.Println("  Checking GhostKey installation...")
			fmt.Println()

			// Binary / version
			fmt.Printf("  [✓] Binary:       %s %s\n", os.Args[0], Version)

			// Config
			cfg, cfgErr := config.Load(cfgFile)
			if cfgErr != nil {
				fmt.Printf("  [✗] Config:       error — %v\n", cfgErr)
				issues++
			} else {
				cfgPath := cfgFile
				if cfgPath == "" {
					home, _ := os.UserHomeDir()
					cfgPath = filepath.Join(home, ".ghostkey", "ghostkey.yaml")
					if _, err := os.Stat(cfgPath); err != nil {
						cfgPath = "defaults"
					}
				}
				fmt.Printf("  [✓] Config:       %s\n", cfgPath)
			}

			// CA cert
			home, _ := os.UserHomeDir()
			certPath := filepath.Join(home, ".ghostkey", "ca.crt")
			if _, err := os.Stat(certPath); err != nil {
				fmt.Printf("  [✗] CA cert:      not found at %s\n", certPath)
				fmt.Printf("      Fix: ghostkey start  (auto-generates CA)\n")
				issues++
			} else {
				// Check expiry
				data, _ := os.ReadFile(certPath) //nolint:gosec // intentional: certPath is derived from user home directory
				expiry := parseCertExpiry(data)
				if expiry.IsZero() {
					fmt.Printf("  [✓] CA cert:      %s\n", certPath)
				} else if time.Until(expiry) < 30*24*time.Hour {
					fmt.Printf("  [⚠] CA cert:      %s (expires %s — renew soon)\n", certPath, expiry.Format("2006-01-02"))
					issues++
				} else {
					fmt.Printf("  [✓] CA cert:      %s (expires %s)\n", certPath, expiry.Format("2006-01-02"))
				}

				// Check if trusted
				trusted := isCATrusted(certPath)
				if trusted {
					fmt.Printf("  [✓] CA trusted:   System trust store\n")
				} else {
					fmt.Printf("  [✗] CA trusted:   NOT in system trust store\n")
					fmt.Printf("      Fix: ghostkey ca install\n")
					issues++
				}
			}

			// Proxy running
			listenAddr := "127.0.0.1:9876"
			if cfg != nil && cfg.Proxy.ListenAddr != "" {
				listenAddr = cfg.Proxy.ListenAddr
			}
			conn, dialErr := net.DialTimeout("tcp", listenAddr, time.Second)
			if dialErr != nil {
				fmt.Printf("  [✗] Proxy:        Not running on %s\n", listenAddr)
				fmt.Printf("      Fix: ghostkey start\n")
				fmt.Printf("      Or install as a service: ghostkey service install\n")
				issues++
			} else {
				_ = conn.Close()
				fmt.Printf("  [✓] Proxy:        Running on %s\n", listenAddr)
			}

			// Vault
			if cfg != nil {
				logger := zap.NewNop()
				v, closeFn, vaultErr := buildVault(cfg, logger)
				if vaultErr != nil {
					fmt.Printf("  [✗] Vault:        error — %v\n", vaultErr)
					issues++
				} else {
					defer closeFn()
					count := len(v.ListGhosts())
					fmt.Printf("  [✓] Vault:        %d credential(s) registered\n", count)
					if fv, ok := v.(*vault.FileVault); ok {
						inStore, plain := fv.StoredSecurely()
						if plain > 0 {
							fmt.Printf("  [⚠] Storage:      %d key(s) in plain text in %s\n", plain, cfg.Vault.FilePath)
							fmt.Printf("      Fix: ghostkey vault migrate   (moves them into the OS keychain)\n")
							issues++
						} else if inStore > 0 {
							fmt.Printf("  [✓] Storage:      all %d key(s) in the OS keychain\n", inStore)
						}
					}
					var unbound []string
					for _, g := range v.ListGhosts() {
						if _, src := policy.Resolve(g, v.Policies()); src == policy.SourceNone {
							unbound = append(unbound, g)
						}
					}
					sort.Strings(unbound)
					if len(unbound) > 0 {
						fmt.Printf("  [⚠] Policies:     %s not bound to any host, so never injected\n", strings.Join(unbound, ", "))
						fmt.Printf("      Fix: ghostkey vault add <token> --host api.example.com\n")
						issues++
					} else if count > 0 {
						fmt.Printf("  [✓] Policies:     every token is bound to its hosts\n")
					}
				}
				if cfg.Audit.FilePath != "" {
					if _, err := os.Stat(cfg.Audit.FilePath); err == nil {
						if r, err := audit.Verify(cfg.Audit.FilePath); err != nil {
							fmt.Printf("  [✗] Audit log:    hash chain broken — %v\n", err)
							issues++
						} else {
							fmt.Printf("  [✓] Audit log:    %d events, hash chain intact\n", r.Events)
						}
					}
				}
			}

			// Service
			serviceRunning := isServiceInstalled()
			if serviceRunning {
				fmt.Printf("  [✓] Service:      Installed\n")
			} else {
				fmt.Printf("  [✗] Service:      Not registered — run: ghostkey service install\n")
				issues++
			}

			fmt.Println()
			if issues == 0 {
				fmt.Println("  All checks passed.")
			} else {
				fmt.Printf("  %d issue(s) found. Run the commands above to fix.\n", issues)
			}
			fmt.Println()
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

// parseCertExpiry reads a PEM certificate and returns its NotAfter time.
// parseCertExpiry reads a PEM certificate and returns its NotAfter time.
func parseCertExpiry(pemData []byte) time.Time {
	block, _ := pem.Decode(pemData)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}
	}
	return cert.NotAfter
}

// isCATrusted checks whether the ghostkey CA is in the system trust store.
func isCATrusted(certPath string) bool {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("security", "find-certificate", "-c", "GhostKey", "/Library/Keychains/System.keychain").Output()
		return err == nil && len(out) > 0
	case "linux":
		for _, p := range []string{
			"/usr/local/share/ca-certificates/ghostkey.crt",
			"/etc/pki/ca-trust/source/anchors/ghostkey.crt",
		} {
			if _, err := os.Stat(p); err == nil {
				return true
			}
		}
	}
	return false
}

// isServiceInstalled checks if the GhostKey service is registered.
func isServiceInstalled() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	switch runtime.GOOS {
	case "darwin":
		plist := filepath.Join(home, "Library", "LaunchAgents", "sh.ghostkey.plist")
		_, err := os.Stat(plist)
		return err == nil
	case "linux":
		svc := filepath.Join(home, ".config", "systemd", "user", "ghostkey.service")
		_, err := os.Stat(svc)
		return err == nil
	}
	return false
}

// ----------------------------------------------------------------------------
// ghostkey service
// ----------------------------------------------------------------------------

func serviceCmd() *cobra.Command {
	svc := &cobra.Command{
		Use:   "service",
		Short: "Manage GhostKey as a system service (auto-start on login)",
	}
	svc.AddCommand(serviceInstallCmd(), serviceUninstallCmd(), serviceStatusCmd(), serviceLogsCmd())
	return svc
}

func serviceInstallCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "install",
		Short: "Register GhostKey as a system service (auto-starts on login)",
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			binaryPath := os.Args[0]
			// Try to resolve full path if it's just a name
			if !filepath.IsAbs(binaryPath) {
				if abs, err := exec.LookPath(binaryPath); err == nil {
					binaryPath = abs
				}
			}

			configPath := cfgFile
			if configPath == "" {
				configPath = filepath.Join(home, ".ghostkey", "ghostkey.yaml")
			}
			logPath := filepath.Join(home, ".ghostkey", "ghostkey.log")

			switch runtime.GOOS {
			case "darwin":
				plistPath := filepath.Join(home, "Library", "LaunchAgents", "sh.ghostkey.plist")
				plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>sh.ghostkey</string>
  <key>ProgramArguments</key>
  <array>
    <string>` + binaryPath + `</string>
    <string>start</string>
    <string>--config</string>
    <string>` + configPath + `</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>` + logPath + `</string>
  <key>StandardErrorPath</key><string>` + logPath + `</string>
</dict>
</plist>`
				if err := os.WriteFile(plistPath, []byte(plist), 0600); err != nil { //nolint:gosec // intentional: path is derived from user home directory
					return fmt.Errorf("could not write plist: %w", err)
				}
				_ = exec.Command("launchctl", "unload", plistPath).Run()                   //nolint:gosec // intentional: manages launchd service
				if err := exec.Command("launchctl", "load", plistPath).Run(); err != nil { //nolint:gosec // intentional: manages launchd service
					return fmt.Errorf("launchctl load failed: %w", err)
				}
				fmt.Println("  ✓ Service registered (launchd) — starts automatically on login")

			case "linux":
				svcDir := filepath.Join(home, ".config", "systemd", "user")
				if err := os.MkdirAll(svcDir, 0750); err != nil {
					return err
				}
				unit := "[Unit]\nDescription=GhostKey credential proxy\nAfter=network.target\n\n" +
					"[Service]\nExecStart=" + binaryPath + " start --config " + configPath + "\n" +
					"Restart=always\nRestartSec=3\n\n[Install]\nWantedBy=default.target\n"
				svcPath := filepath.Join(svcDir, "ghostkey.service")
				if err := os.WriteFile(svcPath, []byte(unit), 0600); err != nil { //nolint:gosec // intentional: path is derived from user home directory
					return fmt.Errorf("could not write service file: %w", err)
				}
				_ = exec.Command("systemctl", "--user", "enable", "ghostkey").Run()
				_ = exec.Command("systemctl", "--user", "start", "ghostkey").Run()
				fmt.Println("  ✓ Service registered (systemd --user) — starts automatically on login")

			default:
				return fmt.Errorf("automatic service install not supported on %s", runtime.GOOS)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file path")
	return cmd
}

func serviceUninstallCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "uninstall",
		Short: "Remove the GhostKey service registration",
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			switch runtime.GOOS {
			case "darwin":
				plistPath := filepath.Join(home, "Library", "LaunchAgents", "sh.ghostkey.plist")
				_ = exec.Command("launchctl", "unload", plistPath).Run() //nolint:gosec // intentional: manages launchd service
				if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
					return err
				}
				fmt.Println("  ✓ Service unregistered (launchd)")
			case "linux":
				svcPath := filepath.Join(home, ".config", "systemd", "user", "ghostkey.service")
				_ = exec.Command("systemctl", "--user", "stop", "ghostkey").Run()
				_ = exec.Command("systemctl", "--user", "disable", "ghostkey").Run()
				if err := os.Remove(svcPath); err != nil && !os.IsNotExist(err) {
					return err
				}
				fmt.Println("  ✓ Service unregistered (systemd --user)")
			default:
				return fmt.Errorf("service uninstall not supported on %s", runtime.GOOS)
			}
			return nil
		},
	}
}

func serviceStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show whether GhostKey service is running",
		RunE: func(cmd *cobra.Command, args []string) error {
			switch runtime.GOOS {
			case "darwin":
				out, err := exec.Command("launchctl", "list", "sh.ghostkey").Output()
				if err != nil {
					fmt.Println("  Service: not running (not loaded)")
					return nil
				}
				fmt.Printf("  Service: running\n%s\n", string(out))
			case "linux":
				out, err := exec.Command("systemctl", "--user", "status", "ghostkey").Output()
				if err != nil {
					fmt.Printf("  Service: %s\n", string(out))
					return nil
				}
				fmt.Print(string(out))
			default:
				fmt.Printf("  Service status not supported on %s\n", runtime.GOOS)
			}
			return nil
		},
	}
}

func serviceLogsCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "logs",
		Short: "Tail the GhostKey service log",
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			logPath := filepath.Join(home, ".ghostkey", "ghostkey.log")

			var tailCmd *exec.Cmd
			switch runtime.GOOS {
			case "linux":
				// Try journalctl first
				if _, err := exec.LookPath("journalctl"); err == nil {
					tailCmd = exec.Command("journalctl", "--user", "-u", "ghostkey", "-f")
					tailCmd.Stdout = os.Stdout
					tailCmd.Stderr = os.Stderr
					return tailCmd.Run()
				}
				fallthrough
			default:
				tailCmd = exec.Command("tail", "-f", logPath) //nolint:gosec // intentional: logPath is derived from config
				tailCmd.Stdout = os.Stdout
				tailCmd.Stderr = os.Stderr
				return tailCmd.Run()
			}
		},
	}
}

// ----------------------------------------------------------------------------
// ghostkey version
// ----------------------------------------------------------------------------

func buildLogger(verbose bool) (*zap.Logger, error) {
	if verbose {
		return zap.NewDevelopment()
	}
	return zap.NewProduction()
}

// buildVault constructs the appropriate Vault implementation from config.
// The returned closeFn should be deferred by the caller.
func buildVault(cfg *config.Config, logger *zap.Logger) (vault.Vault, func(), error) {
	v, closeFn, err := buildVaultBackend(cfg, logger)
	if err != nil {
		return nil, closeFn, err
	}
	for _, e := range cfg.Tokens {
		if err := e.Validate(); err != nil {
			closeFn()
			return nil, func() {}, fmt.Errorf("config: tokens: %s: %w", e.Ghost, err)
		}
		v.SetPolicy(e.Ghost, e.Policy)
	}
	return v, closeFn, nil
}

func buildVaultBackend(cfg *config.Config, logger *zap.Logger) (vault.Vault, func(), error) {
	noop := func() {}

	switch cfg.Vault.Backend {
	case "file":
		if cfg.Vault.FilePath == "" && len(cfg.Vault.Mappings) == 0 {
			return vault.NewMemoryVault(), noop, nil
		}
		if cfg.Vault.FilePath != "" {
			// The store is only consulted for values written as "keychain:".
			ks, _ := keystore.Default()
			fv, err := vault.NewFileVaultWithStore(cfg.Vault.FilePath, cfg.Vault.WatchFile, logger, ks)
			if err != nil {
				return nil, noop, err
			}
			// Merge any inline mappings
			for g, r := range cfg.Vault.Mappings {
				fv.Register(g, r)
			}
			return fv, fv.Close, nil
		}
		// Inline mappings only
		return vault.NewMemoryVaultFromMap(cfg.Vault.Mappings), noop, nil

	case "env":
		return vault.NewEnvVault(cfg.Vault.Mappings), noop, nil

	default:
		// Fallback: inline mappings in memory
		return vault.NewMemoryVaultFromMap(cfg.Vault.Mappings), noop, nil
	}
}

func writeBootstrapFile(path, content string, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(content), 0600)
}

func defaultGhostKeyDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ghostkey"), nil
}

func parseWrapEnvMappings(mappings []string) ([]string, error) {
	assignments := make([]string, 0, len(mappings))
	for _, mapping := range mappings {
		key, val, ok := strings.Cut(mapping, "=")
		if !ok || strings.TrimSpace(key) == "" || strings.TrimSpace(val) == "" {
			return nil, fmt.Errorf("invalid --env %q: expected KEY=GHOST::token", mapping)
		}
		if err := vault.ValidateGhostToken(strings.TrimSpace(val)); err != nil {
			return nil, err
		}
		assignments = append(assignments, strings.TrimSpace(key)+"="+strings.TrimSpace(val))
	}
	return assignments, nil
}

func inferGhostEnvAssignments(ghosts []string, existing map[string]string) []string {
	if len(ghosts) == 0 {
		return nil
	}

	sortedGhosts := append([]string(nil), ghosts...)
	sort.Strings(sortedGhosts)

	assignments := make([]string, 0, len(sortedGhosts))
	assigned := make(map[string]bool)
	for _, ghost := range sortedGhosts {
		provider := inferProviderFromGhost(ghost)
		envVars := providerEnvVars[provider]
		for _, envVar := range envVars {
			if existing[envVar] != "" || assigned[envVar] {
				continue
			}
			assignments = append(assignments, envVar+"="+ghost)
			assigned[envVar] = true
			break
		}
	}
	return assignments
}

func inferProviderFromGhost(ghost string) string {
	name := strings.ToLower(strings.TrimPrefix(ghost, "GHOST::"))
	for _, sep := range []string{"-", "_"} {
		if idx := strings.Index(name, sep); idx > 0 {
			name = name[:idx]
			break
		}
	}
	return name
}

func envSliceToMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		key, val, ok := strings.Cut(kv, "=")
		if ok {
			out[key] = val
		}
	}
	return out
}

func mergeEnvAssignments(base, assignments []string) []string {
	merged := envSliceToMap(base)
	order := make([]string, 0, len(merged))
	seen := make(map[string]bool, len(merged))
	for _, kv := range base {
		key, _, ok := strings.Cut(kv, "=")
		if ok && !seen[key] {
			order = append(order, key)
			seen[key] = true
		}
	}
	for _, kv := range assignments {
		key, val, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if !seen[key] {
			order = append(order, key)
			seen[key] = true
		}
		merged[key] = val
	}
	out := make([]string, 0, len(order))
	for _, key := range order {
		out = append(out, key+"="+merged[key])
	}
	return out
}

func loadSecretsFile(path string) (*secretsFile, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from config or CLI-controlled workspace files
	if err != nil {
		if os.IsNotExist(err) {
			return &secretsFile{Mappings: map[string]string{}}, nil
		}
		return nil, fmt.Errorf("vault: read secrets file: %w", err)
	}
	var sf secretsFile
	if err := yaml.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("vault: parse secrets file: %w", err)
	}
	if sf.Mappings == nil {
		sf.Mappings = map[string]string{}
	}
	return &sf, nil
}

func writeSecretsFile(path string, sf *secretsFile) error {
	if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
		return err
	}
	data, err := yaml.Marshal(sf)
	if err != nil {
		return fmt.Errorf("vault: marshal secrets file: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil { //nolint:gosec // tmp path is derived from config
		return fmt.Errorf("vault: write secrets file: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("vault: rename secrets file: %w", err)
	}
	return nil
}

func upsertSecretsFileMapping(path, ghost, real string, p *policy.Policy) error {
	sf, err := loadSecretsFile(path)
	if err != nil {
		return err
	}
	sf.Mappings[ghost] = real
	if p != nil {
		if sf.Policies == nil {
			sf.Policies = map[string]policy.Policy{}
		}
		sf.Policies[ghost] = *p
	}
	if err := writeSecretsFile(path, sf); err != nil {
		return err
	}
	fmt.Printf("Added %s to %s\n", ghost, path)
	return nil
}

func removeSecretsFileMapping(path, ghost string) (bool, error) {
	sf, err := loadSecretsFile(path)
	if err != nil {
		return false, err
	}
	if _, ok := sf.Mappings[ghost]; !ok {
		return false, nil
	}
	delete(sf.Mappings, ghost)
	delete(sf.Policies, ghost)
	if err := writeSecretsFile(path, sf); err != nil {
		return false, err
	}
	return true, nil
}

func printAuditEvent(e audit.Event) {
	fmt.Printf("[%s] %-10s  %-30s  %s %s  rewrites=%d  tokens=%v",
		e.Timestamp.Format(time.RFC3339),
		e.EventType,
		e.Upstream,
		e.Method,
		e.Path,
		e.Rewrites,
		e.GhostTokens,
	)
	if e.Reason != "" {
		fmt.Printf("  (%s)", e.Reason)
	}
	fmt.Println()
}

// readPassword reads a password from the terminal without echoing it.
// Falls back to plain stdin read if terminal is not available (e.g. in pipes/tests).
func readPassword() (string, error) {
	if term.IsTerminal(int(syscall.Stdin)) {
		b, err := term.ReadPassword(int(syscall.Stdin))
		return string(b), err
	}
	// Non-terminal fallback (piped input). One shared reader, so a second prompt
	// gets the next line instead of whatever the first prompt's buffer swallowed.
	line, err := stdin.ReadString('\n')
	if err != nil && line == "" {
		return "", nil
	}
	return strings.TrimSpace(line), nil
}

// stdin is the one buffered reader for every interactive prompt.
var stdin = bufio.NewReader(os.Stdin)

// ----------------------------------------------------------------------------
// ghostkey policy
// ----------------------------------------------------------------------------

func policyCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "policy",
		Short: "Show where each ghost token may be redeemed",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return err
			}
			v, closeFn, err := buildVault(cfg, zap.NewNop())
			if err != nil {
				return err
			}
			defer closeFn()
			ghosts := v.ListGhosts()
			sort.Strings(ghosts)
			if len(ghosts) == 0 {
				fmt.Println("  (no ghost tokens registered)")
				return nil
			}
			explicit := v.Policies()
			fmt.Println()
			for _, g := range ghosts {
				p, src := policy.Resolve(g, explicit)
				if src == policy.SourceNone {
					fmt.Printf("  ✗ %-28s never injected: not bound to any host\n", g)
					continue
				}
				extra := ""
				if p.AllowHTTP {
					extra = ", plain HTTP allowed"
				}
				fmt.Printf("  ✓ %-28s %s  (in: %s; %s%s)\n", g, strings.Join(p.Hosts, ", "), strings.Join(p.In, ", "), src, extra)
			}
			fmt.Println()
			fmt.Println("  Only these hosts are decrypted. All other HTTPS traffic is tunneled untouched.")
			if cfg.Proxy.InspectAll {
				fmt.Println("  inspect_all is on: every host is decrypted, and stray tokens are blocked and logged.")
			}
			fmt.Println()
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

func auditVerifyCmd() *cobra.Command {
	var cfgFile string
	cmd := &cobra.Command{
		Use:   "verify [file]",
		Short: "Check the audit log's hash chain for edits, deletions and insertions",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path := ""
			if len(args) > 0 {
				path = args[0]
			} else {
				cfg, err := config.Load(cfgFile)
				if err != nil {
					return err
				}
				path = cfg.Audit.FilePath
			}
			if path == "" {
				return fmt.Errorf("audit.file_path is not configured; pass the file to check")
			}
			r, err := audit.Verify(path)
			if err != nil {
				return fmt.Errorf("audit log %s failed verification: %w", path, err)
			}
			fmt.Printf("  ✓ %d events, hash chain intact\n", r.Events)
			if r.Unchain > 0 {
				fmt.Printf("    (%d older events predate hash chaining and can't be checked)\n", r.Unchain)
			}
			if r.LastHash != "" {
				fmt.Printf("    Last hash: %s\n    Keep a copy elsewhere to detect the file being cut short.\n", r.LastHash)
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	return cmd
}

// storeAndCheck writes a secret to the OS store and reads it back, so a silent
// failure never leaves a ghost token pointing at nothing.
func storeAndCheck(ks keystore.Store, ghost, real string) error {
	if err := ks.Set(ghost, real); err != nil {
		return err
	}
	got, err := ks.Get(ghost)
	if err != nil || got != real {
		return fmt.Errorf("the %s did not return %s after saving it; nothing was changed", ks.Name(), ghost)
	}
	return nil
}

func vaultMigrateCmd(cfgFile *string) *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Move plain-text keys from secrets.yaml into the OS keychain",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(*cfgFile)
			if err != nil {
				return err
			}
			if cfg.Vault.Backend != "file" || cfg.Vault.FilePath == "" {
				return fmt.Errorf("migrate works with the file backend")
			}
			ks, err := keystore.Default()
			if err != nil {
				return err
			}
			sf, err := loadSecretsFile(cfg.Vault.FilePath)
			if err != nil {
				return err
			}
			ghosts := make([]string, 0, len(sf.Mappings))
			for g := range sf.Mappings {
				ghosts = append(ghosts, g)
			}
			sort.Strings(ghosts)
			moved := 0
			for _, g := range ghosts {
				if keystore.IsRef(sf.Mappings[g]) {
					continue
				}
				if err := storeAndCheck(ks, g, sf.Mappings[g]); err != nil {
					return fmt.Errorf("%s: %w (keys moved so far are saved)", g, err)
				}
				sf.Mappings[g] = keystore.Ref
				// Write after each key, so the file never claims a key the store doesn't have.
				if err := writeSecretsFile(cfg.Vault.FilePath, sf); err != nil {
					return err
				}
				fmt.Printf("  ✓ %s → %s\n", g, ks.Name())
				moved++
			}
			if moved == 0 {
				fmt.Println("  Nothing to move: no plain-text keys in", cfg.Vault.FilePath)
				return nil
			}
			if err := setStoreInConfig(cfg); err != nil {
				fmt.Printf("  Note: set vault.store: keychain in your config so new keys go there too (%v)\n", err)
			}
			fmt.Printf("\n  Moved %d key(s). %s now holds only ghost names and policies.\n", moved, cfg.Vault.FilePath)
			fmt.Println("  If the file was ever committed or backed up, rotate those keys at the provider.")
			return nil
		},
	}
}

// setStoreInConfig switches vault.store to keychain in the config file in place,
// keeping the rest of the file as it is.
func setStoreInConfig(cfg *config.Config) error {
	if cfg.Vault.Store == "keychain" {
		return nil
	}
	path := config.UsedFile()
	if path == "" {
		return fmt.Errorf("no config file in use")
	}
	data, err := os.ReadFile(path) //nolint:gosec // the config file GhostKey loaded
	if err != nil {
		return err
	}
	s := string(data)
	switch {
	case regexp.MustCompile(`(?m)^\s+store:`).MatchString(s):
		s = regexp.MustCompile(`(?m)^(\s+store:\s*)\S+`).ReplaceAllString(s, "${1}keychain")
	case regexp.MustCompile(`(?m)^vault:\s*$`).MatchString(s):
		s = regexp.MustCompile(`(?m)^vault:\s*$`).ReplaceAllString(s, "vault:\n  store: keychain")
	default:
		return fmt.Errorf("no vault section found")
	}
	return os.WriteFile(path, []byte(s), 0600) //nolint:gosec // the config file GhostKey itself loaded
}

// dashboardInfo describes tokens and settings for the receipts page. It never
// includes a real credential.
func dashboardInfo(cfg *config.Config, v vault.Vault, ca *proxy.CAManager) func() dashboard.Info {
	return func() dashboard.Info {
		info := dashboard.Info{Version: Version, ProxyAddr: cfg.Proxy.ListenAddr, ProxyUp: reachable(cfg.Proxy.ListenAddr), InspectAll: cfg.Proxy.InspectAll, RequirePQ: cfg.Proxy.RequirePQ}
		if ks, err := keystore.Default(); err == nil {
			info.Store = ks.Name()
		}
		if ca != nil {
			info.CAConstrained, info.CAHosts = ca.Constrained()
		}
		ghosts := v.ListGhosts()
		sort.Strings(ghosts)
		explicit := v.Policies()
		fv, isFile := v.(*vault.FileVault)
		for _, g := range ghosts {
			p, src := policy.Resolve(g, explicit)
			stored := "file"
			switch {
			case cfg.Vault.Backend == "env":
				stored = "env"
			case isFile && fv.InStore(g):
				stored = "keychain"
			}
			info.Tokens = append(info.Tokens, dashboard.Token{Ghost: g, Env: providerEnvVars[inferProviderFromGhost(g)], Hosts: p.Hosts, In: p.In, Source: string(src), Stored: stored})
		}
		return info
	}
}

func dashboardCmd() *cobra.Command {
	var cfgFile string
	var noOpen bool
	cmd := &cobra.Command{
		Use:     "dashboard",
		GroupID: groupMain,
		Short:   "Open the dashboard: your keys, where they were used, what was blocked",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return err
			}
			if cfg.Audit.FilePath == "" {
				return fmt.Errorf("audit.file_path is not configured, so there is nothing to show")
			}
			url := "http://" + cfg.Dashboard.ListenAddr
			// If the proxy is already serving it, just open it.
			if c, err := net.DialTimeout("tcp", cfg.Dashboard.ListenAddr, 300*time.Millisecond); err == nil {
				_ = c.Close()
				fmt.Printf("  Dashboard: %s\n", url)
				if !noOpen {
					openBrowser(url)
				}
				return nil
			}
			v, closeFn, err := buildVault(cfg, zap.NewNop())
			if err != nil {
				return err
			}
			defer closeFn()
			ca, _ := proxy.NewCAManager(cfg.CA.CertFile, cfg.CA.KeyFile)
			dash := dashboard.New(cfg.Dashboard.ListenAddr, cfg.Audit.FilePath, dashboardInfo(cfg, v, ca))
			if path, err := scanReportPath(); err == nil {
				dash.WithScanReport(path)
			}
			ln, err := net.Listen("tcp", cfg.Dashboard.ListenAddr)
			if err != nil {
				return err
			}
			fmt.Printf("  Dashboard: %s  (Ctrl-C to stop)\n", url)
			if !noOpen {
				openBrowser(url)
			}
			return dash.Serve(ln)
		},
	}
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "Don't open a browser")
	return cmd
}

func openBrowser(url string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		c = exec.Command("open", url) //nolint:gosec // our own localhost URL
	case "linux":
		c = exec.Command("xdg-open", url) //nolint:gosec // our own localhost URL
	default:
		return
	}
	_ = c.Start()
}
