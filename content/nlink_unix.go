//go:build unix

package content

import (
	"errors"
	"io/fs"
	"syscall"
)

func nlink(info fs.FileInfo) (uint64, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("link count is unavailable")
	}
	return uint64(st.Nlink), nil
}
