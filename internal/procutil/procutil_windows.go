//go:build windows

// Package procutil holds small helpers for running external tools (cf, nmap).
package procutil

import (
	"os/exec"
	"syscall"
)

const createNoWindow = 0x08000000

// Hide stops a child process from opening a console window when the parent is
// the GUI app (which has no console of its own).
func Hide(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= createNoWindow
}
