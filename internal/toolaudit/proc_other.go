//go:build !unix

package toolaudit

import (
	"context"
	"os/exec"
)

func setProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}

func sampleProcessGroupRSS(_ context.Context, _ int) (int64, bool) {
	return 0, false
}
