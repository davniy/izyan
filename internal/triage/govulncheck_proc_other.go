//go:build !unix

package triage

import (
	"os"
	"syscall"
)

// newGovulncheckSysProcAttr leaves the platform default: there is no process
// group to create. WaitDelay still releases pipes a grandchild inherited.
func newGovulncheckSysProcAttr() *syscall.SysProcAttr { return nil }

// killGovulncheckGroup stops the scanner process itself; a process that is
// already gone reports os.ErrProcessDone.
func killGovulncheckGroup(pid int) error {
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Kill()
}
