package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jhaji2911/ghostkey/internal/scan"
)

// ----------------------------------------------------------------------------
// ghostkey scan
// ----------------------------------------------------------------------------

func scanCmd() *cobra.Command {
	var cfgFile string
	var fix, asJSON, check bool
	cmd := &cobra.Command{
		Use:     "scan [path]",
		GroupID: groupMain,
		Short:   "Find real keys an AI agent could read in a folder",
		Long: `Find real API keys and private keys in files an AI agent working in a folder
could read. Keys are never printed: you see a masked preview and the ghost
token that can stand in for each one.

  ghostkey scan              # this folder
  ghostkey scan --fix        # move the keys into the keychain, ghost tokens in the files
  ghostkey scan --check      # exit 1 if any key is found (for CI and git hooks)

ghostkey run does the same check every time it starts an agent. Add
"ghostkey:ignore" to a line to skip it.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			root := "."
			if len(args) > 0 {
				root = args[0]
			}
			abs, err := filepath.Abs(root)
			if err != nil {
				return err
			}
			if _, err := os.Stat(abs); err != nil {
				return err
			}
			r, err := scan.Files(abs, scan.Options{})
			if err != nil {
				return err
			}
			r.Generated = time.Now().UTC()

			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				if err := enc.Encode(r); err != nil {
					return err
				}
			} else {
				printScan(os.Stdout, r, colorOK(os.Stdout))
			}

			fixable := 0
			for _, f := range r.Findings {
				if f.Ghost != "" {
					fixable++
				}
			}
			if fixable > 0 && !fix && !asJSON && !check && term.IsTerminal(int(syscall.Stdin)) {
				fmt.Printf("  Swap %s for ghost tokens? The real keys move to the keychain. [Y/n] ", count(fixable, "key"))
				answer, _ := stdin.ReadString('\n')
				answer = strings.TrimSpace(strings.ToLower(answer))
				fix = answer == "" || answer == "y" || answer == "yes"
			}
			if fix && fixable > 0 {
				cfg, _, err := setUp(cfgFile)
				if err != nil {
					return err
				}
				kv, err := openKeyVault(cfg)
				if err != nil {
					return err
				}
				fixed, err := protectFiles(kv, abs, r.Findings)
				if err != nil {
					return err
				}
				r.Findings = remaining(r.Findings, fixed)
				if !asJSON {
					fmt.Printf("  ✓ Swapped %s for ghost tokens; the real ones are in %s.\n", count(len(fixed), "key"), kv.storeName())
					fmt.Printf("    Run your agent with: ghostkey run -- <command>\n\n")
				}
			}

			if path, err := scanReportPath(); err == nil {
				_ = r.Save(path)
			}
			if check && len(r.Findings) > 0 {
				cmd.SilenceUsage = true
				return fmt.Errorf("%s an agent could read", count(len(r.Findings), "real key"))
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&fix, "fix", false, "Move found keys into the keychain and put ghost tokens in the files")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	cmd.Flags().BoolVar(&check, "check", false, "Exit 1 if any key is found")
	cmd.Flags().StringVarP(&cfgFile, "config", "c", "", "Config file (for --fix)")
	return cmd
}

// scanReportPath is where the latest report is kept for the dashboard.
func scanReportPath() (string, error) {
	dir, err := defaultGhostKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "scans", "latest.json"), nil
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

func count(n int, noun string) string { return fmt.Sprintf("%d %s%s", n, noun, plural(n)) }

func colorOK(f *os.File) bool {
	return os.Getenv("NO_COLOR") == "" && term.IsTerminal(int(f.Fd()))
}

func painter(color bool) func(code, s string) string {
	return func(code, s string) string {
		if !color {
			return s
		}
		return "\033[" + code + "m" + s + "\033[0m"
	}
}

func printScan(w io.Writer, r *scan.Report, color bool) {
	paint := painter(color)
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	name := filepath.Base(r.Root)
	if len(r.Findings) == 0 {
		p("\n  %s No real keys in %s under %s.\n\n", paint("32", "✓"), count(r.Files, "file"), name)
		return
	}
	p("\n  %s in %s under %s\n\n", paint("1", count(len(r.Findings), "real key")), count(r.Files, "file"), name)
	whereW, kindW := 0, 0
	for _, f := range r.Findings {
		whereW, kindW = max(whereW, len(f.Where())), max(kindW, len(f.Kind))
	}
	advice := map[string]string{}
	var order []string
	for _, f := range r.Findings {
		status := paint("36", "→ "+f.Ghost)
		if f.Ghost == "" {
			status = paint("33", "can't be swapped")
			if _, seen := advice[f.Kind]; !seen {
				order = append(order, f.Kind)
			}
			advice[f.Kind] = f.Advice
		}
		p("  %-*s  %-*s  %s  %s\n", whereW, f.Where(), kindW, f.Kind, paint("2", f.Masked), status)
	}
	p("\n")
	for _, k := range order {
		p("  %s %s: %s\n", paint("33", "!"), k, advice[k])
	}
	if len(order) > 0 {
		p("\n")
	}
	if r.Truncated {
		p("  %s Stopped after %s.\n\n", paint("33", "!"), count(r.Files, "file"))
	}
}
