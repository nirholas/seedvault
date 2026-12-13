//go:build linux

package torrentpack

import (
	"fmt"
	"os"
	"syscall"
)

// fileCacheID identifies a file's exact on-disk state for HashCache lookups. realPath is the
// fully resolved path; the device number is left out on purpose because anonymous device
// numbers (ZFS, NFS, overlay mounts) can change across reboots, which would empty the cache
// after every restart. Inode, size, mtime and ctime change whenever the content can have.
func fileCacheID(realPath string, fi os.FileInfo) string {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || realPath == "" {
		return ""
	}
	return fmt.Sprintf("path=%s ino=%d size=%d mtime=%d.%09d ctime=%d.%09d",
		realPath, st.Ino, st.Size, st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec)
}
