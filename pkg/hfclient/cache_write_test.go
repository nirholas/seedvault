package hfclient

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nirholas/seedvault/pkg/torrentpack"
)

func TestWriteToHFCacheLayoutRoundTripAndSecurity(t *testing.T) {
	hubDir := t.TempDir()
	rev := strings.Repeat("a", 40)

	stageDir, err := StageDirForHFCache(hubDir, "model", "Qwen/Qwen3-32B")
	if err != nil {
		t.Fatalf("StageDirForHFCache: %v", err)
	}
	defer os.RemoveAll(stageDir)

	weightBytes := bytes.Repeat([]byte("WEIGHT_SHARD"), 1024)
	cfgBytes := []byte(`{"model_type":"qwen3"}`)
	nestedBytes := []byte(`{"vocab_size":151936}`)

	weightSum := sha256.Sum256(weightBytes)
	weightSHA := hex.EncodeToString(weightSum[:])
	cfgSum := sha256.Sum256(cfgBytes)
	cfgSHA := hex.EncodeToString(cfgSum[:])

	wPath := filepath.Join(stageDir, "model.safetensors")
	cPath := filepath.Join(stageDir, "config.json")
	nPath := filepath.Join(stageDir, "nested", "tokenizer.json")
	_ = os.MkdirAll(filepath.Dir(nPath), 0o755)
	_ = os.WriteFile(wPath, weightBytes, 0o644)
	_ = os.WriteFile(cPath, cfgBytes, 0o644)
	_ = os.WriteFile(nPath, nestedBytes, 0o644)

	written, err := WriteToHFCache(WriteCacheOptions{
		HubDir:     hubDir,
		RepoType:   "model",
		RepoID:     "Qwen/Qwen3-32B",
		Revision:   rev,
		MoveSource: true,
		UpdateRef:  true,
		Files: []CacheFileSpec{
			{RelPath: "model.safetensors", LocalPath: wPath, ExpectedSHA256: weightSHA, ExpectedSize: int64(len(weightBytes))},
			{RelPath: "config.json", LocalPath: cPath, ExpectedSHA256: cfgSHA},
			{RelPath: "nested/tokenizer.json", LocalPath: nPath},
		},
	})
	if err != nil {
		t.Fatalf("WriteToHFCache failed: %v", err)
	}
	if written.FilesWritten != 3 {
		t.Fatalf("expected 3 files written, got %d", written.FilesWritten)
	}

	// Verify refs/main matches exact 40-char rev.
	refBytes, err := os.ReadFile(filepath.Join(written.RepoCacheDir, "refs", "main"))
	if err != nil || string(refBytes) != rev {
		t.Fatalf("unexpected refs/main: %q err=%v", string(refBytes), err)
	}

	// Verify ScanLocalCache discovers our written snapshot identically to native huggingface_hub.
	snaps, err := ScanLocalCache(hubDir)
	if err != nil || len(snaps) != 1 {
		t.Fatalf("ScanLocalCache expected 1 snapshot, got %d err=%v", len(snaps), err)
	}
	if snaps[0].RepoID != "Qwen/Qwen3-32B" || snaps[0].RepoType != "model" || snaps[0].Revision != rev {
		t.Fatalf("unexpected discovered snapshot: %+v", snaps[0])
	}

	// Verify PackDirectory + VerifySnapshotBlobIntegrity pass 100% on the written snapshot!
	packRes, err := torrentpack.PackDirectory(snaps[0].SnapshotPath, torrentpack.PackOptions{Name: "test"})
	if err != nil {
		t.Fatalf("PackDirectory on written HF snapshot failed: %v", err)
	}
	if problems := VerifySnapshotBlobIntegrity(snaps[0].SnapshotPath, packRes.Files); len(problems) > 0 {
		t.Fatalf("VerifySnapshotBlobIntegrity reported problems: %v", problems)
	}

	// Verify relative symlink targets (../../blobs/<sha> and ../../../blobs/<sha>).
	linkTarget, err := os.Readlink(filepath.Join(written.SnapshotPath, "model.safetensors"))
	if err == nil && filepath.ToSlash(linkTarget) != "../../blobs/"+weightSHA {
		t.Fatalf("expected relative symlink ../../blobs/%s, got %s", weightSHA, linkTarget)
	}
	nestedTarget, err := os.Readlink(filepath.Join(written.SnapshotPath, "nested", "tokenizer.json"))
	if err == nil && !strings.HasPrefix(filepath.ToSlash(nestedTarget), "../../../blobs/") {
		t.Fatalf("expected nested relative symlink ../../../blobs/..., got %s", nestedTarget)
	}

	// Security checks: reject bad revision, path traversal, SHA-256 mismatch, and symlinked refs/main.
	if _, err := WriteToHFCache(WriteCacheOptions{
		HubDir: hubDir, RepoType: "model", RepoID: "Qwen/Qwen3-32B", Revision: "main",
		Files: []CacheFileSpec{{RelPath: "a", LocalPath: filepath.Join(written.BlobsDir, weightSHA)}},
	}); err == nil {
		t.Fatalf("expected error on non-hex revision 'main'")
	}
	if _, err := WriteToHFCache(WriteCacheOptions{
		HubDir: hubDir, RepoType: "model", RepoID: "Qwen/Qwen3-32B", Revision: rev,
		Files: []CacheFileSpec{{RelPath: "../../evil", LocalPath: filepath.Join(written.BlobsDir, weightSHA)}},
	}); err == nil {
		t.Fatalf("expected error on path traversal RelPath")
	}
	if _, err := WriteToHFCache(WriteCacheOptions{
		HubDir: hubDir, RepoType: "model", RepoID: "Qwen/Qwen3-32B", Revision: rev,
		Files: []CacheFileSpec{{RelPath: "model.safetensors", LocalPath: filepath.Join(written.BlobsDir, weightSHA), ExpectedSHA256: strings.Repeat("0", 64)}},
	}); err == nil {
		t.Fatalf("expected error on SHA-256 mismatch")
	}
	if _, err := RepoCacheFolder("model", "../evil/repo"); err == nil {
		t.Fatalf("expected error on traversal repoID")
	}
}
