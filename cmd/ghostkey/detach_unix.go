//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

// detach starts cmd in its own session, so it outlives this process and the
// terminal's Ctrl-C doesn't reach it.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }

func terminate(p *os.Process) error { return p.Signal(syscall.SIGTERM) }

func alive(p *os.Process) bool { return p.Signal(syscall.Signal(0)) == nil }
