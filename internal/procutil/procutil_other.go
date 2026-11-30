//go:build !windows

// Package procutil holds small helpers for running external tools (cf, nmap).
package procutil

import "os/exec"

// Hide is a no-op outside Windows.
func Hide(*exec.Cmd) {}
