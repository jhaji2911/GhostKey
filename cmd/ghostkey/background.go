package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jhaji2911/ghostkey/internal/config"
)

// The proxy `ghostkey run` starts keeps running after the agent exits, so a
// second agent in another terminal shares it and closing one terminal doesn't
// cut the other off. `ghostkey stop` ends it.

func proxyPIDPath() (string, error) {
	dir, err := defaultGhostKeyDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "proxy.pid"), nil
}

// backgroundProxy returns the background proxy's process, or nil if there isn't
// one.
func backgroundProxy() *os.Process {
	path, err := proxyPIDPath()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(path) //nolint:gosec // GhostKey's own pid file
	if err != nil {
		return nil
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return nil
	}
	p, err := os.FindProcess(pid)
	if err != nil || !alive(p) {
		return nil
	}
	return p
}

// ensureProxy makes sure a proxy is listening on cfg's address, starting
// `ghostkey start` in the background if nothing is.
func ensureProxy(cfg *config.Config, cfgFile string) error {
	if reachable(cfg.Proxy.ListenAddr) {
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if cfgFile == "" {
		cfgFile = config.UsedFile()
	}
	dir, err := defaultGhostKeyDir()
	if err != nil {
		return err
	}
	logPath := filepath.Join(dir, "proxy.log")
	logf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600) //nolint:gosec // GhostKey's own log
	if err != nil {
		return err
	}
	defer func() { _ = logf.Close() }()

	args := []string{"start"}
	if cfgFile != "" {
		args = append(args, "-c", cfgFile)
	}
	cmd := exec.Command(exe, args...) //nolint:gosec // this binary, starting its own proxy
	cmd.Stdout, cmd.Stderr = logf, logf
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start the proxy: %w", err)
	}
	if path, err := proxyPIDPath(); err == nil {
		_ = os.WriteFile(path, []byte(strconv.Itoa(cmd.Process.Pid)+"\n"), 0o600)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		select {
		case err := <-exited:
			return fmt.Errorf("the proxy exited at startup (%v); see %s", err, logPath)
		default:
		}
		if reachable(cfg.Proxy.ListenAddr) {
			return nil
		}
	}
	return fmt.Errorf("the proxy didn't start listening on %s; see %s", cfg.Proxy.ListenAddr, logPath)
}

// stopBackgroundProxy ends a proxy that ghostkey run started and waits for its
// port to close.
func stopBackgroundProxy(cfg *config.Config, p *os.Process) error {
	if err := terminate(p); err != nil {
		return err
	}
	for deadline := time.Now().Add(10 * time.Second); reachable(cfg.Proxy.ListenAddr); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			return fmt.Errorf("the proxy (pid %d) is still running", p.Pid)
		}
	}
	if path, err := proxyPIDPath(); err == nil {
		_ = os.Remove(path)
	}
	return nil
}

func stopCmd() *cobra.Command {
	var cfgFile string
	return &cobra.Command{
		Use:   "stop",
		Short: "Stop the background proxy that ghostkey run started",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := config.Load(cfgFile)
			if err != nil {
				return err
			}
			p := backgroundProxy()
			if p == nil {
				if reachable(cfg.Proxy.ListenAddr) {
					return errors.New("the proxy on " + cfg.Proxy.ListenAddr + " wasn't started by ghostkey run; stop it where it runs (ghostkey service uninstall, or Ctrl-C in its terminal)")
				}
				fmt.Println("  The proxy isn't running.")
				return nil
			}
			if err := stopBackgroundProxy(cfg, p); err != nil {
				return err
			}
			fmt.Println("  ✓ Stopped the proxy.")
			return nil
		},
	}
}
