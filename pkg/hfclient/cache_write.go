package hfclient

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// CacheFileSpec describes one downloaded, verified file to commit into the native
// Hugging Face Hub cache layout (blobs/<sha256> + snapshots/<rev>/<relPath>).
type CacheFileSpec struct {
	RelPath             string // Forward-slash relative path inside the repository
	LocalPath           string // Existing downloaded file on disk
	ExpectedSHA256      string // Optional verified SHA-256 hex (computed if empty)
	ExpectedSize        int64  // Optional expected byte size (>0 verified)
	TrustVerifiedSHA256 bool   // Set true only when caller ALREADY cryptographically verified ExpectedSHA256 on LocalPath
}

// WriteCacheOptions configures writing verified files into a standard HF hub cache.
type WriteCacheOptions struct {
	HubDir     string // Defaults to DefaultHFCacheDir()
	RepoType   string // "model" or "dataset"
	RepoID     string // "org/repo"
	Revision   string // Strict 40-char lowercase hex git commit SHA
	Files      []CacheFileSpec
	MoveSource bool // Move staged files into blobs/ via atomic rename (0 extra bytes copied on same FS)
	UpdateRef  bool // Write refs/main -> Revision (defaults true when WriteToHFCache called with UpdateRef=true)
}

// WrittenSnapshot describes the finalized Hugging Face cache snapshot ready for
// offline transformers/vllm/diffusers loading and zero-copy Seedvault seeding.
type WrittenSnapshot struct {
	HubDir       string
	RepoCacheDir string
	BlobsDir     string
	SnapshotPath string
	Revision     string
	FilesWritten int
	TotalBytes   int64
}

// RepoCacheFolder returns the canonical Hugging Face hub folder name (e.g.
// "models--Qwen--Qwen3-32B" or "datasets--HuggingFaceFW--fineweb-2") after
// strictly validating repoID to prevent path traversal.
func RepoCacheFolder(repoType, repoID string) (string, error) {
	cleanID := strings.Trim(strings.TrimSpace(repoID), "/")
	parts := strings.Split(cleanID, "/")
	if len(parts) != 2 {
		return "", fmt.Errorf("hfcache: repo_id must be org/name, got %q", repoID)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `/\:*?"<>|`+"\x00") {
			return "", fmt.Errorf("hfcache: unsafe repo_id segment %q", seg)
		}
	}
	prefix := "models--"
	switch strings.ToLower(strings.TrimSpace(repoType)) {
	case "", "model":
		prefix = "models--"
	case "dataset":
		prefix = "datasets--"
	default:
		return "", fmt.Errorf("hfcache: unsupported repo_type %q", repoType)
	}
	return prefix + parts[0] + "--" + parts[1], nil
}

// StageDirForHFCache returns a temporary same-filesystem staging directory inside
// the target repo's HF cache folder so downloaded files can be atomically renamed
// into blobs/<sha256> with zero duplicate disk I/O.
func StageDirForHFCache(hubDir, repoType, repoID string) (string, error) {
	if strings.TrimSpace(hubDir) == "" {
		hubDir = DefaultHFCacheDir()
	}
	if strings.TrimSpace(hubDir) == "" {
		return "", fmt.Errorf("hfcache: cannot determine Hugging Face hub cache directory")
	}
	folder, err := RepoCacheFolder(repoType, repoID)
	if err != nil {
		return "", err
	}
	repoDir := filepath.Join(hubDir, folder)
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		return "", fmt.Errorf("hfcache: create repo cache dir: %w", err)
	}
	return os.MkdirTemp(repoDir, ".seedvault-stage-*")
}

// WriteToHFCache atomically commits downloaded files into the exact layout expected by
// huggingface_hub, transformers, vllm, and diffusers:
//
//	<hubDir>/<models|datasets>--<org>--<repo>/
//	  blobs/<sha256>
//	  snapshots/<40-hex-rev>/<relPath> -> ../../blobs/<sha256>
//	  refs/main -> <40-hex-rev>
func WriteToHFCache(opts WriteCacheOptions) (*WrittenSnapshot, error) {
	hubDir := strings.TrimSpace(opts.HubDir)
	if hubDir == "" {
		hubDir = DefaultHFCacheDir()
	}
	if hubDir == "" {
		return nil, fmt.Errorf("hfcache: cannot resolve hub cache directory")
	}
	folder, err := RepoCacheFolder(opts.RepoType, opts.RepoID)
	if err != nil {
		return nil, err
	}
	rev := strings.ToLower(strings.TrimSpace(opts.Revision))
	if !isHex40String(rev) {
		return nil, fmt.Errorf("hfcache: revision must be a verified 40-char hex git commit SHA (got %q)", opts.Revision)
	}
	if len(opts.Files) == 0 {
		return nil, fmt.Errorf("hfcache: no files to write")
	}

	absHub, err := filepath.Abs(hubDir)
	if err != nil {
		return nil, err
	}
	repoDir := filepath.Join(absHub, folder)
	blobsDir := filepath.Join(repoDir, "blobs")
	snapDir := filepath.Join(repoDir, "snapshots", rev)
	refsDir := filepath.Join(repoDir, "refs")
	for _, d := range []string{blobsDir, snapDir, refsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("hfcache: mkdir %s: %w", d, err)
		}
	}

	var totalBytes int64
	written := 0
	for _, f := range opts.Files {
		dstLink, err := safeJoinCachePath(snapDir, f.RelPath)
		if err != nil {
			return nil, fmt.Errorf("hfcache: unsafe file path %q: %w", f.RelPath, err)
		}
		fi, err := os.Stat(f.LocalPath)
		if err != nil {
			return nil, fmt.Errorf("hfcache: stat %s: %w", f.RelPath, err)
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("hfcache: %s is not a regular file", f.LocalPath)
		}
		if f.ExpectedSize > 0 && fi.Size() != f.ExpectedSize {
			return nil, fmt.Errorf("hfcache: size mismatch for %s (got=%d want=%d)", f.RelPath, fi.Size(), f.ExpectedSize)
		}

		want := strings.ToLower(strings.TrimSpace(f.ExpectedSHA256))
		if want != "" && !isHex64String(want) {
			return nil, fmt.Errorf("hfcache: invalid expected sha256 for %s", f.RelPath)
		}
		var gotSHA string
		if f.TrustVerifiedSHA256 && want != "" {
			gotSHA = want
		} else {
			var herr error
			gotSHA, herr = sha256RegularFile(f.LocalPath)
			if herr != nil {
				return nil, fmt.Errorf("hfcache: hash %s: %w", f.RelPath, herr)
			}
			if want != "" && gotSHA != want {
				return nil, fmt.Errorf("hfcache: SHA-256 mismatch for %s (got=%s want=%s)", f.RelPath, gotSHA, want)
			}
		}

		blobPath := filepath.Join(blobsDir, gotSHA)
		if err := commitBlob(blobsDir, blobPath, f.LocalPath, fi.Size(), opts.MoveSource); err != nil {
			return nil, fmt.Errorf("hfcache: commit blob %s: %w", f.RelPath, err)
		}

		if err := os.MkdirAll(filepath.Dir(dstLink), 0o755); err != nil {
			return nil, err
		}
		// Refuse to follow or clobber a symlink pointing outside repoDir.
		if linfo, lerr := os.Lstat(dstLink); lerr == nil {
			if linfo.IsDir() {
				return nil, fmt.Errorf("hfcache: destination %s is a directory", dstLink)
			}
			_ = os.Remove(dstLink)
		}
		relBlob, err := filepath.Rel(filepath.Dir(dstLink), blobPath)
		if err != nil {
			return nil, err
		}
		if err := os.Symlink(relBlob, dstLink); err != nil {
			// Fallback on Windows without Developer Mode: zero-copy hardlink into blobs/<sha256>.
			if linkErr := os.Link(blobPath, dstLink); linkErr != nil {
				return nil, fmt.Errorf("hfcache: link %s -> %s: %w", dstLink, relBlob, err)
			}
		}
		written++
		totalBytes += fi.Size()
	}

	if opts.UpdateRef {
		refMain := filepath.Join(refsDir, "main")
		if linfo, lerr := os.Lstat(refMain); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("hfcache: refusing to overwrite symlinked refs/main at %s", refMain)
		}
		if err := writeCacheFileAtomic(refMain, []byte(rev), 0o644); err != nil {
			return nil, fmt.Errorf("hfcache: write refs/main: %w", err)
		}
	}

	return &WrittenSnapshot{
		HubDir:       absHub,
		RepoCacheDir: repoDir,
		BlobsDir:     blobsDir,
		SnapshotPath: snapDir,
		Revision:     rev,
		FilesWritten: written,
		TotalBytes:   totalBytes,
	}, nil
}

func commitBlob(blobsDir, blobPath, srcPath string, size int64, moveSource bool) error {
	if linfo, err := os.Lstat(blobPath); err == nil {
		if linfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlinked blob %s", blobPath)
		}
		if linfo.Mode().IsRegular() && linfo.Size() == size {
			// Already present with exact verified size (and content-addressed by SHA-256).
			if moveSource && srcPath != blobPath {
				_ = os.Remove(srcPath)
			}
			return nil
		}
	}

	if moveSource {
		if err := os.Rename(srcPath, blobPath); err == nil {
			_ = os.Chmod(blobPath, 0o644)
			return nil
		}
	}

	// Cross-filesystem or copy mode: stream to a 0600 temp file in blobsDir, then atomic rename.
	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	tmpFile, err := os.CreateTemp(blobsDir, ".seedvault-blob-*")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := io.Copy(tmpFile, in); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Chmod(0o644); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, blobPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if moveSource && srcPath != blobPath {
		_ = os.Remove(srcPath)
	}
	return nil
}

func writeCacheFileAtomic(path string, data []byte, perm os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".seedvault-ref-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func safeJoinCachePath(baseDir, relPath string) (string, error) {
	if strings.ContainsRune(relPath, 0) {
		return "", fmt.Errorf("nul byte in path")
	}
	raw := strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")
	if raw == "" || strings.HasPrefix(raw, "/") || (len(raw) >= 2 && raw[1] == ':') {
		return "", fmt.Errorf("invalid relative path")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return "", fmt.Errorf("unsafe path segment %q", seg)
		}
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	joined := filepath.Clean(filepath.Join(absBase, filepath.FromSlash(raw)))
	if joined == absBase || !strings.HasPrefix(joined, absBase+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes snapshot directory")
	}
	return joined, nil
}

func sha256RegularFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.CopyBuffer(h, f, make([]byte, 256<<10)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isHex40String(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
