package torrentpack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// HashCache persists per-file hashing results across runs, so packing a directory whose
// files have not changed since the last run does not read them again.
//
// Entries are looked up by FileSpec.CacheID (a file identity: resolved path, inode, size,
// mtime and ctime) combined with every packing parameter that changes the per-file output.
// A changed file therefore gets a new identity and is hashed afresh; an entry can only be
// reused for the exact file state it was computed from. Like rsync's quick check or git's
// index, this trusts the filesystem's metadata: a file rewritten in place with identical
// size and with mtime and ctime both restored would not be noticed.
type HashCache interface {
	Get(key string) (FileHashResult, bool)
	Put(key string, res FileHashResult) error
}

const hashCacheVersion = 1

// hashCacheKey binds a cached result to the file identity and to the parameters that change
// StreamHashFile's output: the piece length and whether the final v1 piece is zero-padded
// (true for every file except the last non-empty one in a torrent).
func hashCacheKey(cacheID string, pieceLen int64, padFinalPiece bool) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("seedvault-hashcache-v%d\x00%s\x00%d\x00%t",
		hashCacheVersion, cacheID, pieceLen, padFinalPiece)))
	return hex.EncodeToString(sum[:])
}

// validCachedResult rejects a cached entry whose shape cannot belong to a file of this size
// and piece length (a truncated or hand-edited cache file, or a key collision).
func validCachedResult(res FileHashResult, size, pieceLen int64) bool {
	if res.SizeBytes != size || len(res.SHA256Hex) != 64 {
		return false
	}
	if _, err := hex.DecodeString(res.SHA256Hex); err != nil {
		return false
	}
	if size == 0 {
		return len(res.PiecesRoot) == 0 && len(res.PieceLayer) == 0 && len(res.V1PieceSHA1) == 0
	}
	numPieces := (size + pieceLen - 1) / pieceLen
	if len(res.PiecesRoot) != 32 || int64(len(res.V1PieceSHA1)) != numPieces*20 {
		return false
	}
	if size > pieceLen {
		return int64(len(res.PieceLayer)) == numPieces*32
	}
	return len(res.PieceLayer) == 0
}

// hashFileSpec hashes one file, reusing (and refreshing) the cache when the spec has a
// CacheID. It reports whether the result came from the cache.
func hashFileSpec(s FileSpec, pieceLen int64, padFinalPiece bool, cache HashCache) (FileHashResult, bool, error) {
	var key string
	if cache != nil && s.CacheID != "" {
		key = hashCacheKey(s.CacheID, pieceLen, padFinalPiece)
		if res, ok := cache.Get(key); ok && validCachedResult(res, s.Size, pieceLen) {
			return res, true, nil
		}
	}
	rc, err := s.Open()
	if err != nil {
		return FileHashResult{}, false, fmt.Errorf("torrentpack: open %s: %w", s.RelPath, err)
	}
	res, hashErr := StreamHashFile(rc, pieceLen, padFinalPiece)
	closeErr := rc.Close()
	if hashErr != nil {
		return FileHashResult{}, false, fmt.Errorf("torrentpack: hash %s: %w", s.RelPath, hashErr)
	}
	if closeErr != nil {
		return FileHashResult{}, false, fmt.Errorf("torrentpack: close %s: %w", s.RelPath, closeErr)
	}
	// Only cache what matches the size the identity was taken with: a file that changed
	// while being read must not be recorded under its old identity.
	if key != "" && res.SizeBytes == s.Size {
		// Best effort: a failed write only means this file is hashed again next run.
		_ = cache.Put(key, res)
	}
	return res, false, nil
}

// DirHashCache is a HashCache stored as one small JSON file per entry under a directory.
type DirHashCache struct {
	dir string
}

// NewDirHashCache opens (creating if needed) a directory-backed hash cache.
func NewDirHashCache(dir string) (*DirHashCache, error) {
	if dir == "" {
		return nil, fmt.Errorf("torrentpack: empty hash cache directory")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &DirHashCache{dir: dir}, nil
}

type hashCacheEntry struct {
	Version    int    `json:"v"`
	SizeBytes  int64  `json:"size"`
	SHA256Hex  string `json:"sha256"`
	PiecesRoot []byte `json:"pieces_root,omitempty"`
	PieceLayer []byte `json:"piece_layer,omitempty"`
	V1Pieces   []byte `json:"v1_pieces,omitempty"`
}

// maxHashCacheEntryBytes bounds a single entry read: piece hashes for a 1 TiB file with
// 16 MiB pieces are ~3.4 MB, base64-encoded ~4.6 MB.
const maxHashCacheEntryBytes = 64 << 20

func (c *DirHashCache) entryPath(key string) (string, bool) {
	if len(key) != 64 {
		return "", false
	}
	if _, err := hex.DecodeString(key); err != nil {
		return "", false
	}
	return filepath.Join(c.dir, key[:2], key+".json"), true
}

// Get returns the cached result for key; any read or decode problem is a miss.
func (c *DirHashCache) Get(key string) (FileHashResult, bool) {
	p, ok := c.entryPath(key)
	if !ok {
		return FileHashResult{}, false
	}
	f, err := os.Open(p)
	if err != nil {
		return FileHashResult{}, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxHashCacheEntryBytes+1))
	if err != nil || len(raw) > maxHashCacheEntryBytes {
		return FileHashResult{}, false
	}
	var e hashCacheEntry
	if err := json.Unmarshal(raw, &e); err != nil || e.Version != hashCacheVersion {
		return FileHashResult{}, false
	}
	return FileHashResult{
		SizeBytes:   e.SizeBytes,
		SHA256Hex:   e.SHA256Hex,
		PiecesRoot:  e.PiecesRoot,
		PieceLayer:  e.PieceLayer,
		V1PieceSHA1: e.V1Pieces,
	}, true
}

// Put stores res under key atomically (write to a temp file, then rename).
func (c *DirHashCache) Put(key string, res FileHashResult) error {
	p, ok := c.entryPath(key)
	if !ok {
		return fmt.Errorf("torrentpack: invalid hash cache key")
	}
	raw, err := json.Marshal(hashCacheEntry{
		Version:    hashCacheVersion,
		SizeBytes:  res.SizeBytes,
		SHA256Hex:  res.SHA256Hex,
		PiecesRoot: res.PiecesRoot,
		PieceLayer: res.PieceLayer,
		V1Pieces:   res.V1PieceSHA1,
	})
	if err != nil {
		return err
	}
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}
