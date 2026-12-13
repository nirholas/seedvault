//go:build !linux && !darwin && !freebsd

package p2p

func probeDataDirFS(dir string) FSProbe {
	// On Windows and Wasm, anacrolix/torrent uses plain io.SeekStart instead of SEEK_DATA.
	return FSProbe{
		Probed:              false,
		SupportsSeekData:    true,
		SupportsSparseFiles: true,
	}
}
