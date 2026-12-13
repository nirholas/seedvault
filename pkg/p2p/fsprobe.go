package p2p

import (
	"context"
	"errors"
	"io"
	"sync"

	g "github.com/anacrolix/generics"
	"github.com/anacrolix/torrent/metainfo"
	"github.com/anacrolix/torrent/storage"
)

// FSProbe describes filesystem capabilities detected for a P2P data directory.
type FSProbe struct {
	// Probed is true when the OS probe executed successfully.
	Probed bool
	// SupportsSeekData is true if lseek(..., SEEK_DATA) succeeds (or is not used on this OS).
	// Older/non-sparse filesystems such as macOS HFS+, exFAT, FAT32, and some SMB/FUSE mounts
	// return ENOTTY/EOPNOTSUPP/EINVAL, which breaks anacrolix/torrent's default WriteTo hashing path.
	SupportsSeekData bool
	// SupportsSparseFiles is true if writing past a leading hole does not allocate the entire
	// leading zero region on disk.
	SupportsSparseFiles bool
	// SeekDataErr records the raw SEEK_DATA error when SupportsSeekData is false.
	SeekDataErr error
}

// ProbeDataDirFS checks whether dir supports SEEK_DATA and sparse file allocation.
// On any probe I/O error it fails open to default assumptions so engine startup is never blocked.
func ProbeDataDirFS(dir string) FSProbe {
	return probeDataDirFS(dir)
}

// newDefaultFileStorage returns anacrolix/torrent's native file storage untouched on standard
// sparse/SEEK_DATA filesystems (APFS, ext4, XFS, Btrfs, ZFS, NTFS). On filesystems that lack
// SEEK_DATA or sparse-file support (e.g. macOS HFS+, exFAT, some SMB/FUSE mounts), it disables
// mmap pre-truncation and wraps piece hashing to read via ReadAt instead of SEEK_DATA.
func newDefaultFileStorage(dataDir string, probe FSProbe) storage.ClientImplCloser {
	if probe.SupportsSeekData && probe.SupportsSparseFiles {
		return storage.NewFile(dataDir)
	}
	pc, err := storage.NewDefaultPieceCompletionForDir(dataDir)
	if err != nil {
		pc = storage.NewMapPieceCompletion()
	}
	base := storage.NewFileOpts(storage.NewFileClientOpts{
		ClientBaseDir:   dataDir,
		PieceCompletion: pc,
		DisableMmap:     true,
	})
	if !probe.SupportsSeekData {
		return wrapNoSeekDataStorage(base)
	}
	return base
}

var pieceHashBufPool = sync.Pool{
	New: func() any {
		// 1 MiB keeps open/pread/close syscalls low on classic file I/O (16 syscalls per
		// 16 MiB piece instead of 256) while bounding per-hasher scratch memory.
		buf := make([]byte, 1024*1024)
		return &buf
	},
}

// wrapNoSeekDataStorage wraps a storage.ClientImplCloser so every returned PieceImpl implements
// io.WriterTo using PieceImpl.ReadAt directly rather than anacrolix/torrent's filePieceImpl.WriteTo
// (which calls unix.Seek(..., SEEK_DATA) and fails with ENOTTY on HFS+/exFAT).
func wrapNoSeekDataStorage(inner storage.ClientImplCloser) storage.ClientImplCloser {
	if inner == nil {
		return nil
	}
	return &noSeekDataClientImpl{inner: inner}
}

type noSeekDataClientImpl struct {
	inner storage.ClientImplCloser
}

func (c *noSeekDataClientImpl) Close() error {
	return c.inner.Close()
}

func (c *noSeekDataClientImpl) OpenTorrent(ctx context.Context, info *metainfo.Info, infoHash metainfo.Hash) (storage.TorrentImpl, error) {
	ti, err := c.inner.OpenTorrent(ctx, info, infoHash)
	if err != nil {
		return ti, err
	}
	if ti.Piece != nil {
		origPiece := ti.Piece
		ti.Piece = func(p metainfo.Piece) storage.PieceImpl {
			return &readAtPieceImpl{
				PieceImpl: origPiece(p),
				length:    p.Length(),
			}
		}
	}
	if ti.PieceWithHash != nil {
		origPieceWithHash := ti.PieceWithHash
		ti.PieceWithHash = func(p metainfo.Piece, pieceHash g.Option[[]byte]) storage.PieceImpl {
			return &readAtPieceImpl{
				PieceImpl: origPieceWithHash(p, pieceHash),
				length:    p.Length(),
			}
		}
	}
	return ti, nil
}

type readAtPieceImpl struct {
	storage.PieceImpl
	length int64
}

var _ interface {
	storage.PieceImpl
	io.WriterTo
} = (*readAtPieceImpl)(nil)

// WriteTo streams up to p.length bytes via PieceImpl.ReadAt, matching filePieceImpl.WriteTo's
// semantics on missing or short files (returning (written, nil) on io.EOF without triggering
// SEEK_DATA or mutating completion state).
func (p *readAtPieceImpl) WriteTo(w io.Writer) (int64, error) {
	if p.length <= 0 {
		return 0, nil
	}
	bufPtr := pieceHashBufPool.Get().(*[]byte)
	defer pieceHashBufPool.Put(bufPtr)
	buf := *bufPtr

	var written int64
	for written < p.length {
		chunk := buf
		if rem := p.length - written; int64(len(chunk)) > rem {
			chunk = chunk[:rem]
		}
		n, err := p.PieceImpl.ReadAt(chunk, written)
		if n > 0 {
			wn, werr := w.Write(chunk[:n])
			written += int64(wn)
			if werr != nil {
				return written, werr
			}
			if wn != n {
				return written, io.ErrShortWrite
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return written, nil
			}
			return written, err
		}
		if n == 0 {
			return written, io.ErrUnexpectedEOF
		}
	}
	return written, nil
}
