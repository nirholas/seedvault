//go:build linux || darwin || freebsd

package p2p

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

const sparseProbeOffset = 1 << 20 // 1 MiB

func probeDataDirFS(dir string) FSProbe {
	fallback := FSProbe{
		SupportsSeekData:    true,
		SupportsSparseFiles: true,
	}
	f, err := os.CreateTemp(dir, ".seedvault-fsprobe-*")
	if err != nil {
		return fallback
	}
	name := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(name)
	}()

	// Write 1 byte at offset 1 MiB so sparse-capable filesystems leave a 1 MiB hole
	// while non-sparse filesystems (HFS+, exFAT, FAT32) materialize >= 1 MiB of blocks.
	if _, err := f.WriteAt([]byte{1}, sparseProbeOffset); err != nil {
		return fallback
	}
	_ = f.Sync()

	_, seekErr := unix.Seek(int(f.Fd()), 0, unix.SEEK_DATA)
	supportsSeekData := seekErr == nil || errors.Is(seekErr, unix.ENXIO)

	supportsSparse := true
	var st unix.Stat_t
	if fstatErr := unix.Fstat(int(f.Fd()), &st); fstatErr == nil {
		// POSIX st_blocks counts 512-byte blocks. Only flag non-sparse when the
		// filesystem actually allocated at least the full 1 MiB hole.
		if st.Blocks > 0 && st.Blocks*512 >= sparseProbeOffset {
			supportsSparse = false
		}
	}

	res := FSProbe{
		Probed:              true,
		SupportsSeekData:    supportsSeekData,
		SupportsSparseFiles: supportsSparse,
	}
	if !supportsSeekData {
		res.SeekDataErr = seekErr
	}
	return res
}
