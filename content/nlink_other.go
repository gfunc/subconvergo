//go:build !unix

package content

import (
	"errors"
	"io/fs"
)

// nlink returns an error because this platform does not expose the link count.
func nlink(fs.FileInfo) (uint64, error) {
	return 0, errors.New("link count is unavailable on this platform")
}
