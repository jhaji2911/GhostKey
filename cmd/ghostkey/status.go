package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/jhaji2911/ghostkey/internal/config"
	"github.com/jhaji2911/ghostkey/internal/keystore"
	"github.com/jhaji2911/ghostkey/internal/scan"
)

// printStatus is what plain `ghostkey` shows: whether it's set up, how many keys
// it protects, whether the proxy is up, and whether this folder exposes any key.
func printStatus(w io.Writer, cfgFile string) error {
	paint := painter(colorOK(os.Stdout))
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) }
	row := func(label, value string) { p("  %s %s\n", paint("2", fmt.Sprintf("%-12s", label)), value) } // pad before coloring

	p("\n  %s %s\n\n", paint("1", "GhostKey"), paint("2", Version))
	cfg, err := config.Load(cfgFile)
	if err != nil {
		return err
	}
	if cfgFile == "" && config.UsedFile() == "" {
		p("  Keeps real API keys out of AI agents. Start one through GhostKey:\n\n")
		p("    %s\n\n", paint("36", "ghostkey run -- claude"))
		p("  %s\n\n", paint("2", "The first run sets everything up: keys in your environment and .env files\n  move to the OS keychain, and the agent gets ghost tokens instead."))
		return nil
	}

	keys := "none yet"
	if cfg.Vault.Backend == "file" && cfg.Vault.FilePath != "" {
		if sf, err := loadSecretsFile(cfg.Vault.FilePath); err == nil && len(sf.Mappings) > 0 {
			plain := 0
			for _, v := range sf.Mappings {
				if !keystore.IsRef(v) {
					plain++
				}
			}
			keys = fmt.Sprintf("%d protected", len(sf.Mappings))
			switch {
			case plain == 0:
				if ks, err := keystore.Default(); err == nil {
					keys += paint("2", " · in the "+ks.Name())
				}
			case plain == len(sf.Mappings):
				keys += paint("33", " · in plain text in "+filepath.Base(cfg.Vault.FilePath)+" (ghostkey vault migrate)")
			default:
				keys += paint("33", fmt.Sprintf(" · %d in plain text (ghostkey vault migrate)", plain))
			}
		}
	}
	row("Keys", keys)
	if reachable(cfg.Proxy.ListenAddr) {
		how := ""
		if backgroundProxy() != nil {
			how = paint("2", " · in the background (ghostkey stop)")
		}
		row("Proxy", paint("32", "● ")+"running on "+cfg.Proxy.ListenAddr+how)
		row("Dashboard", "http://"+cfg.Dashboard.ListenAddr)
	} else {
		row("Proxy", paint("2", "○ not running · ghostkey run starts it with your agent"))
		row("Dashboard", "ghostkey dashboard")
	}
	if root := workFolder(); root != "" {
		r, err := scan.Files(root, scan.Options{MaxFiles: 20000})
		if err == nil {
			if n := len(r.Findings); n > 0 {
				row("This folder", paint("33", count(n, "real key")+" an agent could read")+paint("2", " · ghostkey scan"))
			} else {
				row("This folder", paint("32", "✓ ")+"no real keys in "+count(r.Files, "file"))
			}
		}
	}
	p("\n  Run an agent:  %s\n\n", paint("36", "ghostkey run -- <command>"))
	return nil
}
