//go:build !unix

package evidencetools

import (
	"errors"
	"os"
)

// Archive capture needs both directory-handle confinement and a
// nonblocking open before the descriptor can be checked for regularity.
// Do not race a path check against an ordinary open on other platforms.
func openConfinedRegular(string, string, int64) (*os.File, int64, error) {
	return nil, 0, errors.New("confined nonblocking module archive capture is unavailable on this platform")
}
