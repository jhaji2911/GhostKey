//go:build windows

package main

import (
	"os"
	"os/exec"
	"syscall"
)

const createNewProcessGroup = 0x00000200

// detach starts cmd in its own process group, so the console's Ctrl-C doesn't
// reach it.
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: createNewProcessGroup}
}

func terminate(p *os.Process) error { return p.Kill() }

// alive can't probe a process on Windows without opening it; FindProcess does.
func alive(p *os.Process) bool { return p != nil }
