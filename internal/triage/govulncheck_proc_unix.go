//go:build unix

package triage

import (
	"errors"
	"os"
	"syscall"
)

// newGovulncheckSysProcAttr puts the scanner in its own process group so a
// cancellation kills the whole tree, not just the shell.
func newGovulncheckSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killGovulncheckGroup SIGKILLs the process group led by pid; a group that is
// already gone reports os.ErrProcessDone.
func killGovulncheckGroup(pid int) error {
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		if errors.Is(err, syscall.ESRCH) {
			return os.ErrProcessDone
		}
		return err
	}
	return nil
}
