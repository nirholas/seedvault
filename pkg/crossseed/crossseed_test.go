package crossseed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/p2p"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestScanEcosystemAnchorGuardCacheAndTraversal(t *testing.T) {
	// Build two verified catalog repos:
	// 1. Qwen/Qwen3-Test: has a 200 KiB safetensors weight + small config.json + shared LICENSE.
	// 2. bartowski/GGUF-Test: has two 300 KiB GGUF files + the EXACT same LICENSE.
	weightA := bytes.Repeat([]byte("A1B2C3D4"), 25*1024) // 200 KiB
	configA := []byte(`{"model_type":"qwen3","hidden_size":1024}`)
	sharedTokenizer := bytes.Repeat([]byte(`{"token":"qw"}`), 10*1024) // 140 KiB (> minAnchor, shared across family!)
	sharedLicense := []byte("Apache License 2.0 — shared boilerplate file across many repos")

	gguf1 := bytes.Repeat([]byte("GGUF_Q4_"), 38*1024) // 304 KiB (non-piece-aligned with 256 KiB pieces!)
	gguf2 := bytes.Repeat([]byte("GGUF_Q8_"), 40*1024) // 320 KiB

	packA, err := torrentpack.PackStream([]torrentpack.FileSpec{
		{RelPath: ".gitkeep", Size: 0, Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(nil)), nil }},
		{RelPath: "LICENSE", Size: int64(len(sharedLicense)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sharedLicense)), nil }},
		{RelPath: "config.json", Size: int64(len(configA)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(configA)), nil }},
		{RelPath: "model.safetensors", Size: int64(len(weightA)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(weightA)), nil }},
		{RelPath: "tokenizer.json", Size: int64(len(sharedTokenizer)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sharedTokenizer)), nil }},
	}, torrentpack.PackOptions{Name: "Qwen--Qwen3-Test@1111111111111111111111111111111111111111"})
	if err != nil {
		t.Fatal(err)
	}

	packB, err := torrentpack.PackStream([]torrentpack.FileSpec{
		{RelPath: "LICENSE", Size: int64(len(sharedLicense)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sharedLicense)), nil }},
		{RelPath: "qwen-q4.gguf", Size: int64(len(gguf1)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(gguf1)), nil }},
		{RelPath: "qwen-q8.gguf", Size: int64(len(gguf2)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(gguf2)), nil }},
	}, torrentpack.PackOptions{Name: "bartowski--GGUF-Test@2222222222222222222222222222222222222222"})
	if err != nil {
		t.Fatal(err)
	}

	packC, err := torrentpack.PackStream([]torrentpack.FileSpec{
		{RelPath: "LICENSE", Size: int64(len(sharedLicense)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sharedLicense)), nil }},
		{RelPath: "tokenizer.json", Size: int64(len(sharedTokenizer)), Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(sharedTokenizer)), nil }},
		{RelPath: "unowned.safetensors", Size: 210 * 1024, Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("Z"), 210*1024))), nil
		}},
	}, torrentpack.PackOptions{Name: "other--Unowned@3333333333333333333333333333333333333333"})
	if err != nil {
		t.Fatal(err)
	}

	toManifest := func(repoID, rev string, pr *torrentpack.PackResult) catalog.Entry {
		files := make([]manifest.FileEntry, 0, len(pr.Files))
		for _, f := range pr.Files {
			files = append(files, manifest.FileEntry{
				Path:       f.Path,
				SizeBytes:  f.SizeBytes,
				SHA256:     f.SHA256Hex,
				PiecesRoot: f.PiecesRootHex,
			})
		}
		return catalog.Entry{
			HasTorrentBlob: true,
			Manifest: manifest.Manifest{
				SchemaVersion:  manifest.SchemaVersion,
				RepoID:         repoID,
				RepoType:       "model",
				Revision:       rev,
				TotalSizeBytes: pr.TotalBytes,
				PieceLength:    pr.PieceLength,
				InfoHashV1:     pr.InfoHashV1,
				InfoHashV2:     pr.InfoHashV2,
				Files:          files,
			},
		}
	}

	idx := snapshotcache.BuildFileIndex([]catalog.Entry{
		toManifest("Qwen/Qwen3-Test", strings.Repeat("1", 40), packA),
		toManifest("bartowski/GGUF-Test", strings.Repeat("2", 40), packB),
		toManifest("other/Unowned", strings.Repeat("3", 40), packC),
	})

	// Simulate messy real-world user disks:
	// - piratefaceDir has full Qwen3-Test under an arbitrary folder name!
	// - lmStudioDir has ONLY qwen-q4.gguf (partial single-file match!) + unrelated big junk file.
	// - randomDir has ONLY the shared LICENSE (must NOT trigger other/Unowned!) + a symlink pointing outside!
	root := t.TempDir()
	pfDir := filepath.Join(root, "pirateface", "qwen3-custom-folder")
	lmDir := filepath.Join(root, "lm-studio", "bartowski", "qwen-q4")
	junkDir := filepath.Join(root, "random-project")
	secretDir := t.TempDir() // Outside root!
	for _, d := range []string{pfDir, lmDir, junkDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(pfDir, "model.safetensors"), weightA, 0o644)
	_ = os.WriteFile(filepath.Join(pfDir, "config.json"), configA, 0o644)
	_ = os.WriteFile(filepath.Join(pfDir, "tokenizer.json"), sharedTokenizer, 0o644)
	_ = os.WriteFile(filepath.Join(pfDir, "LICENSE"), sharedLicense, 0o644)

	_ = os.WriteFile(filepath.Join(lmDir, "renamed-local-model.gguf"), gguf1, 0o644)
	_ = os.WriteFile(filepath.Join(lmDir, "unrelated-video.mp4"), bytes.Repeat([]byte("V"), 77777), 0o644)

	_ = os.WriteFile(filepath.Join(junkDir, "LICENSE"), sharedLicense, 0o644)
	_ = os.WriteFile(filepath.Join(junkDir, "tokenizer.json"), sharedTokenizer, 0o644)
	// Plant an external symlink to verify default FollowSymlinks=false ignores it completely.
	secretWeight := filepath.Join(secretDir, "unowned.safetensors")
	_ = os.WriteFile(secretWeight, bytes.Repeat([]byte("Z"), 210*1024), 0o644)
	_ = os.Symlink(secretWeight, filepath.Join(junkDir, "escape-link.safetensors"))

	cachePath := filepath.Join(t.TempDir(), "cross-seed-cache.json")
	res, err := Scan(idx, ScanOptions{
		Dirs:           []string{root},
		HashCachePath:  cachePath,
		MinAnchorBytes: 100 * 1024, // 100 KiB for fast test fixtures
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	// Must match Qwen/Qwen3-Test (FULL) and bartowski/GGUF-Test (PARTIAL single GGUF),
	// and MUST NOT match other/Unowned (neither via shared LICENSE, >minAnchor shared tokenizer.json, nor via ignored symlink)!
	if len(res.Matches) != 2 {
		t.Fatalf("expected exactly 2 matched repos, got %d: %+v", len(res.Matches), res.Matches)
	}
	// Unrelated 77777-byte video must be skipped by byte-size pre-filter without hashing.
	if res.Stats.FilesHashed != 7 { // weightA, configA, pf tokenizer, pf LICENSE, gguf1, junk LICENSE, junk tokenizer
		t.Fatalf("expected 7 hashed size-candidates (skipping unrelated video & symlink), got %+v", res.Stats)
	}

	byRepo := map[string]RepoMatch{}
	for _, rm := range res.Matches {
		byRepo[rm.RepoID] = rm
	}
	qwen, ok := byRepo["Qwen/Qwen3-Test"]
	if !ok || !qwen.FullMatch || len(qwen.MatchedFiles) != 5 {
		t.Fatalf("expected full match on Qwen/Qwen3-Test (4 non-empty incl. tokenizer.json + 1 0-byte file), got %+v", qwen)
	}
	ggufMatch, ok := byRepo["bartowski/GGUF-Test"]
	if !ok || ggufMatch.FullMatch || len(ggufMatch.MatchedFiles) != 1 || ggufMatch.MatchedFiles[0].ManifestPath != "qwen-q4.gguf" {
		t.Fatalf("expected single-file match on bartowski/GGUF-Test (qwen-q4.gguf), got %+v", ggufMatch)
	}
	if _, bad := byRepo["other/Unowned"]; bad {
		t.Fatalf("SECURITY/COLLISION: other/Unowned must NOT match via shared LICENSE or external symlink")
	}

	// Second scan must hit persistent disk hash cache with 0 files re-hashed!
	res2, err := Scan(idx, ScanOptions{
		Dirs:           []string{root},
		HashCachePath:  cachePath,
		MinAnchorBytes: 100 * 1024,
	})
	if err != nil {
		t.Fatalf("Scan #2 failed: %v", err)
	}
	if res2.Stats.FilesHashed != 0 || res2.Stats.CacheHits != 7 {
		t.Fatalf("expected 0 hashed & 7 cache hits on rescan, got %+v", res2.Stats)
	}

	// Path traversal defense in StageMatch.
	if _, err := StageMatch(t.TempDir(), "safe-torrent", []MatchedFile{{ManifestPath: "../../etc/passwd", LocalPath: filepath.Join(pfDir, "config.json")}}); err == nil {
		t.Fatalf("expected StageMatch to reject path traversal")
	}
	if _, err := StageMatch(t.TempDir(), "../evil", []MatchedFile{{ManifestPath: "config.json", LocalPath: filepath.Join(pfDir, "config.json")}}); err == nil {
		t.Fatalf("expected StageMatch to reject unsafe torrent name")
	}

	// End-to-end zero-copy piece verification of BOTH full and partial non-aligned BEP-47 matches
	// through the real p2p.Engine.SeedExistingLocal!
	stageBase := t.TempDir()
	eng, err := p2p.NewEngine(p2p.Config{
		DataDir:    stageBase,
		ListenPort: 0,
		Seed:       true,
		DisableDHT: true,
	})
	if err != nil {
		// Inside strict sandboxes without UDP/TCP listen permission, skip only the live socket engine step.
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Logf("skipping live p2p socket test inside sandbox: %v", err)
			return
		}
		t.Fatalf("p2p.NewEngine: %v", err)
	}
	defer eng.Close()

	// 1. Verify full match (Qwen/Qwen3-Test) -> 100% verified bytes.
	linkRootA, err := StageMatch(stageBase, packA.Name, qwen.MatchedFiles)
	if err != nil {
		t.Fatalf("StageMatch A: %v", err)
	}
	if err := StagePadFiles(linkRootA, qwen.Entry.Manifest, qwen.MatchedFiles); err != nil {
		t.Fatalf("StagePadFiles A: %v", err)
	}
	torA, err := eng.SeedExistingLocal(packA.TorrentBytes)
	if err != nil {
		t.Fatalf("SeedExistingLocal A: %v", err)
	}
	if torA.BytesCompleted() < packA.TotalBytes {
		t.Fatalf("expected full match verified >= %d, got %d", packA.TotalBytes, torA.BytesCompleted())
	}

	// 2. Verify partial non-piece-aligned single GGUF match (304 KiB inside 256 KiB pieces -> spans .pad)!
	linkRootB, err := StageMatch(stageBase, packB.Name, ggufMatch.MatchedFiles)
	if err != nil {
		t.Fatalf("StageMatch B: %v", err)
	}
	if err := StagePadFiles(linkRootB, ggufMatch.Entry.Manifest, ggufMatch.MatchedFiles); err != nil {
		t.Fatalf("StagePadFiles B: %v", err)
	}
	torB, err := eng.SeedExistingLocal(packB.TorrentBytes)
	if err != nil {
		t.Fatalf("SeedExistingLocal B: %v", err)
	}
	if torB.BytesCompleted() < int64(len(gguf1)) {
		t.Fatalf("expected partial GGUF verified >= %d bytes (including boundary .pad piece), got %d", len(gguf1), torB.BytesCompleted())
	}
}
