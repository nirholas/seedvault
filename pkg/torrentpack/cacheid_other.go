//go:build !linux && !darwin

package torrentpack

import "os"

// fileCacheID returns "" (no hash caching) where no inode and ctime are available to tell a
// rewritten file from an unchanged one.
func fileCacheID(string, os.FileInfo) string {
	return ""
}
