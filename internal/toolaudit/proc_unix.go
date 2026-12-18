//go:build unix

package toolaudit

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func setProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return
	}
	pgid := cmd.Process.Pid
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
		_ = syscall.Kill(pgid, syscall.SIGKILL)
	}
}

func sampleProcessGroupRSS(ctx context.Context, pgid int) (int64, bool) {
	sampleCtx, cancel := context.WithTimeout(ctx, rssSampleTimeout)
	defer cancel()
	cmd := exec.CommandContext(sampleCtx, "ps", "-axo", "pid=,pgid=,rss=")
	cmd.WaitDelay = time.Second
	out, err := cmd.Output()
	if err != nil {
		return 0, false
	}
	want := strconv.Itoa(pgid)
	var rss int64
	alive := false
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[1] != want {
			continue
		}
		kiB, pErr := strconv.ParseInt(fields[2], 10, 64)
		if pErr != nil {
			continue
		}
		rss += kiB << 10
		alive = true
	}
	return rss, alive
}
