//go:build unix

package evidencetools

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// openConfinedRegular opens rel beneath the pinned root directory without
// following a symlink in any component. Every intermediate descriptor must be
// a directory and the final descriptor must be a regular file within limit.
// O_NONBLOCK prevents a FIFO from holding the acquisition deadline open; the
// descriptor check then rejects it before any read.
func openConfinedRegular(root, rel string, limit int64) (*os.File, int64, error) {
	parts, err := operationConfinedPathParts(rel)
	if err != nil {
		return nil, 0, err
	}
	if !filepath.IsAbs(root) {
		return nil, 0, fmt.Errorf("confined root %q is not absolute", root)
	}
	current, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, fmt.Errorf("open confined root: %w", err)
	}
	for i, part := range parts {
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_NOFOLLOW
		if !last {
			flags |= unix.O_DIRECTORY
		}
		next, openErr := unix.Openat(current, part, flags, 0)
		_ = unix.Close(current)
		if openErr != nil {
			return nil, 0, fmt.Errorf("confined open %q: %w", part, openErr)
		}
		current = next
		var stat unix.Stat_t
		if statErr := unix.Fstat(current, &stat); statErr != nil {
			_ = unix.Close(current)
			return nil, 0, fmt.Errorf("confined stat %q: %w", part, statErr)
		}
		want := uint32(unix.S_IFDIR)
		if last {
			want = unix.S_IFREG
		}
		if uint32(stat.Mode)&uint32(unix.S_IFMT) != want {
			_ = unix.Close(current)
			if last {
				return nil, 0, fmt.Errorf("confined input %q is not a regular file", part)
			}
			return nil, 0, fmt.Errorf("confined path component %q is not a directory", part)
		}
	}
	file := os.NewFile(uintptr(current), filepath.Join(root, filepath.FromSlash(strings.Join(parts, "/"))))
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, 0, err
	}
	if info.Size() < 0 || info.Size() > limit {
		_ = file.Close()
		return nil, 0, fmt.Errorf("input size %d exceeds the remaining %d-byte archive bound", info.Size(), limit)
	}
	return file, info.Size(), nil
}
