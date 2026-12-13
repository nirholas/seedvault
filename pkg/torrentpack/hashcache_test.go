//go:build linux || darwin

package torrentpack

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPieceLen = 16 * 1024

// writeTestTree writes files of awkward sizes: multi-piece and unaligned, exactly one piece,
// sub-piece, and empty, so both v1 padding and v2 piece layers are exercised.
func writeTestTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{
		"model-00001-of-00002.safetensors": bytes.Repeat([]byte("A"), 3*testPieceLen+123),
		"model-00002-of-00002.safetensors": bytes.Repeat([]byte("B"), testPieceLen),
		"config.json":                      []byte(`{"hidden_size": 8}`),
		"sub/tokenizer.json":               bytes.Repeat([]byte("T"), 2*testPieceLen+7),
		"empty.txt":                        nil,
	}
	for rel, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// testCreatedAt pins the torrent "creation date" so byte comparisons between packs made
// in different wall-clock seconds stay deterministic.
var testCreatedAt = time.Unix(1700000000, 0).UTC()

func packDir(t *testing.T, dir string, cache HashCache) *PackResult {
	t.Helper()
	res, err := PackDirectory(dir, PackOptions{Name: "org--repo@rev", PieceLength: testPieceLen, HashCache: cache, CreatedAt: testCreatedAt})
	if err != nil {
		t.Fatalf("PackDirectory: %v", err)
	}
	return res
}

func assertSameTorrent(t *testing.T, got, want *PackResult) {
	t.Helper()
	if got.InfoHashV1 != want.InfoHashV1 || got.InfoHashV2 != want.InfoHashV2 {
		t.Fatalf("infohash mismatch: got v1=%s v2=%s, want v1=%s v2=%s",
			got.InfoHashV1, got.InfoHashV2, want.InfoHashV1, want.InfoHashV2)
	}
	if !bytes.Equal(got.TorrentBytes, want.TorrentBytes) {
		t.Fatal("torrent bytes differ")
	}
	if len(got.Files) != len(want.Files) {
		t.Fatalf("file count %d, want %d", len(got.Files), len(want.Files))
	}
	for i := range got.Files {
		if got.Files[i] != want.Files[i] {
			t.Fatalf("file %d: got %+v, want %+v", i, got.Files[i], want.Files[i])
		}
	}
}

func TestHashCacheReusesUnchangedFilesWithIdenticalOutput(t *testing.T) {
	dir := t.TempDir()
	files := writeTestTree(t, dir)
	cache, err := NewDirHashCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	reference := packDir(t, dir, nil)

	cold := packDir(t, dir, cache)
	assertSameTorrent(t, cold, reference)
	if cold.ReusedFiles != 0 {
		t.Fatalf("cold run reused %d files, want 0", cold.ReusedFiles)
	}

	warm := packDir(t, dir, cache)
	assertSameTorrent(t, warm, reference)
	if warm.ReusedFiles != len(files) {
		t.Fatalf("warm run reused %d files, want %d", warm.ReusedFiles, len(files))
	}

	// A warm run must not read any file data at all.
	specs, err := CollectDirectoryFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := range specs {
		rel := specs[i].RelPath
		specs[i].Open = func() (io.ReadCloser, error) {
			t.Errorf("warm run opened %s", rel)
			return nil, os.ErrPermission
		}
	}
	noRead, err := PackStream(specs, PackOptions{Name: "org--repo@rev", PieceLength: testPieceLen, HashCache: cache, CreatedAt: testCreatedAt})
	if err != nil {
		t.Fatalf("PackStream without reads: %v", err)
	}
	assertSameTorrent(t, noRead, reference)
}

func TestHashCacheRehashesChangedFile(t *testing.T) {
	dir := t.TempDir()
	files := writeTestTree(t, dir)
	cache, err := NewDirHashCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	packDir(t, dir, cache)

	// Same size, different content: an in-place rewrite must not reuse the old hashes.
	p := filepath.Join(dir, "model-00001-of-00002.safetensors")
	if err := os.WriteFile(p, bytes.Repeat([]byte("Z"), len(files["model-00001-of-00002.safetensors"])), 0o644); err != nil {
		t.Fatal(err)
	}

	got := packDir(t, dir, cache)
	assertSameTorrent(t, got, packDir(t, dir, nil))
	if got.ReusedFiles != len(files)-1 {
		t.Fatalf("reused %d files, want %d", got.ReusedFiles, len(files)-1)
	}
}

func TestHashCacheBindsPaddingAndPieceLength(t *testing.T) {
	dir := t.TempDir()
	writeTestTree(t, dir)
	cache, err := NewDirHashCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	packDir(t, dir, cache)

	// sub/tokenizer.json was the last non-empty file, so its final v1 piece was unpadded.
	// A file sorting after it makes it padded; the cached unpadded result must not be reused.
	if err := os.WriteFile(filepath.Join(dir, "zz-last.bin"), []byte("tail"), 0o644); err != nil {
		t.Fatal(err)
	}
	assertSameTorrent(t, packDir(t, dir, cache), packDir(t, dir, nil))

	// A different piece length must not reuse hashes computed for another one.
	opts := PackOptions{Name: "org--repo@rev", PieceLength: 2 * testPieceLen, CreatedAt: testCreatedAt}
	want, err := PackDirectory(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.HashCache = cache
	got, err := PackDirectory(dir, opts)
	if err != nil {
		t.Fatal(err)
	}
	assertSameTorrent(t, got, want)
	if got.ReusedFiles != 0 {
		t.Fatalf("reused %d files across piece lengths, want 0", got.ReusedFiles)
	}
}

func TestHashCacheIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "hash-cache")
	cache, err := NewDirHashCache(dir)
	if err != nil {
		t.Fatal(err)
	}
	key := hashCacheKey("id", testPieceLen, false)
	if err := cache.Put(key, FileHashResult{SizeBytes: 0, SHA256Hex: strings.Repeat("0", 64)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{dir, filepath.Join(dir, key[:2])} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o700 {
			t.Fatalf("%s: mode %o, want 700", p, perm)
		}
	}
	fi, err := os.Stat(filepath.Join(dir, key[:2], key+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("entry mode %o, want 600", perm)
	}
}

func TestHashCacheIgnoresDamagedEntries(t *testing.T) {
	dir := t.TempDir()
	writeTestTree(t, dir)
	cacheDir := t.TempDir()
	cache, err := NewDirHashCache(cacheDir)
	if err != nil {
		t.Fatal(err)
	}
	packDir(t, dir, cache)

	var entries []string
	if err := filepath.WalkDir(cacheDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			entries = append(entries, p)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("no cache entries written")
	}
	for i, p := range entries {
		var data []byte
		switch i % 3 {
		case 0:
			data = []byte("{not json")
		case 1:
			data = []byte(`{"v":1,"size":1,"sha256":"00"}`) // wrong shape for the file
		default:
			data = nil // truncated
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := packDir(t, dir, cache)
	assertSameTorrent(t, got, packDir(t, dir, nil))
	if got.ReusedFiles != 0 {
		t.Fatalf("reused %d damaged entries, want 0", got.ReusedFiles)
	}
}

func TestHashCacheFollowsSymlinkTargets(t *testing.T) {
	// Hugging Face snapshots are symlinks into blobs/; the cache identity is the target.
	blobs := t.TempDir()
	files := writeTestTree(t, blobs)
	snap := t.TempDir()
	for rel := range files {
		link := filepath.Join(snap, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(blobs, filepath.FromSlash(rel)), link); err != nil {
			t.Fatal(err)
		}
	}
	cache, err := NewDirHashCache(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	packDir(t, snap, cache)

	// Rebuilding the symlink tree (new link inodes, same targets) keeps the cache valid.
	snap2 := t.TempDir()
	for rel := range files {
		link := filepath.Join(snap2, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(blobs, filepath.FromSlash(rel)), link); err != nil {
			t.Fatal(err)
		}
	}
	got := packDir(t, snap2, cache)
	assertSameTorrent(t, got, packDir(t, blobs, nil))
	if got.ReusedFiles != len(files) {
		t.Fatalf("reused %d files through a rebuilt symlink tree, want %d", got.ReusedFiles, len(files))
	}
}
