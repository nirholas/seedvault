//go:build darwin

package torrentpack

import (
	"fmt"
	"os"
	"syscall"
)

// fileCacheID identifies a file's exact on-disk state for HashCache lookups (see the Linux
// variant for why the device number is not part of it).
func fileCacheID(realPath string, fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || realPath == "" {
		return ""
	}
	return fmt.Sprintf("path=%s ino=%d size=%d mtime=%d.%09d ctime=%d.%09d",
		realPath, st.Ino, st.Size, st.Mtimespec.Sec, st.Mtimespec.Nsec, st.Ctimespec.Sec, st.Ctimespec.Nsec)
}
