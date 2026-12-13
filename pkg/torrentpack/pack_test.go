package torrentpack

import (
	"bytes"
	"crypto/sha256"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/nirholas/seedvault/pkg/bencode"
)

// naiveBEP52Reference computes the exact BEP-52 pieces root and piece layer using a full
// in-memory leaf array so we can prove our O(numPieces) streaming MerkleBuilder matches bit-for-bit.
func naiveBEP52Reference(data []byte, pieceLen int64) ([]byte, []byte) {
	if len(data) == 0 {
		return nil, nil
	}
	blocksPerPiece := int(pieceLen / BlockSize)
	numBlocks := (len(data) + BlockSize - 1) / BlockSize
	leaves := make([][32]byte, numBlocks)
	for i := 0; i < numBlocks; i++ {
		start := i * BlockSize
		end := start + BlockSize
		if end > len(data) {
			end = len(data)
		}
		leaves[i] = sha256.Sum256(data[start:end])
	}

	if int64(len(data)) <= pieceLen {
		root := foldBalanced(leaves, zeroHash)
		return root[:], nil
	}

	numPieces := (len(data) + int(pieceLen) - 1) / int(pieceLen)
	totalLeaves := nextPow2(numPieces) * blocksPerPiece
	full := make([][32]byte, totalLeaves)
	copy(full, leaves)

	// Fold up to piece layer first to capture exact piece layer hashes.
	layer := full
	for stride := 1; stride < blocksPerPiece; stride <<= 1 {
		next := make([][32]byte, len(layer)/2)
		for i := 0; i < len(layer); i += 2 {
			next[i/2] = hashPair(layer[i], layer[i+1])
		}
		layer = next
	}
	pieceLayer := make([]byte, numPieces*32)
	for i := 0; i < numPieces; i++ {
		copy(pieceLayer[i*32:(i+1)*32], layer[i][:])
	}

	// Continue folding to root.
	for len(layer) > 1 {
		next := make([][32]byte, len(layer)/2)
		for i := 0; i < len(layer); i += 2 {
			next[i/2] = hashPair(layer[i], layer[i+1])
		}
		layer = next
	}
	root := layer[0]
	return root[:], pieceLayer
}

func TestStreamingMerkleMatchesNaiveBEP52(t *testing.T) {
	pieceLen := int64(64 * 1024) // 4 blocks per piece
	sizes := []int{
		0,
		1,
		16383,
		16384,
		16385,
		65535,
		65536,
		65537,
		65536*2 + 12345,
		65536*3 + 1,
		65536 * 5,
		65536*5 + 9999,
	}

	for _, sz := range sizes {
		data := make([]byte, sz)
		for i := range data {
			data[i] = byte((i*31 + 17) & 0xff)
		}
		wantRoot, wantLayer := naiveBEP52Reference(data, pieceLen)

		mb := NewMerkleBuilder(pieceLen)
		// Feed in irregular chunk sizes to stress-test buffering.
		pos := 0
		chunkSizes := []int{7, 4099, 16384, 50000, 13}
		ci := 0
		for pos < len(data) {
			n := chunkSizes[ci%len(chunkSizes)]
			ci++
			if pos+n > len(data) {
				n = len(data) - pos
			}
			_, _ = mb.Write(data[pos : pos+n])
			pos += n
		}
		gotRoot, gotLayer := mb.Finalize()

		if !bytes.Equal(gotRoot, wantRoot) {
			t.Fatalf("size=%d pieces root mismatch:\n got: %x\nwant: %x", sz, gotRoot, wantRoot)
		}
		if !bytes.Equal(gotLayer, wantLayer) {
			t.Fatalf("size=%d piece layer mismatch:\n got len=%d\nwant len=%d", sz, len(gotLayer), len(wantLayer))
		}
	}
}

func TestCanonicalPackingDeterminismAcrossIndependentNodes(t *testing.T) {
	// Simulate two completely independent machines with the same model files,
	// different timestamps, different trackers, and different WebSeeds.
	// Per Seedvault Spec v1, both MUST derive the exact same infohash_v1 and infohash_v2.
	dirA := t.TempDir()
	dirB := t.TempDir()

	files := map[string][]byte{
		"config.json":                      []byte(`{"model_type":"llama","vocab_size":32000}`),
		"tokenizer/tokenizer.json":         bytes.Repeat([]byte("tok"), 30000),
		"model-00001-of-00001.safetensors": bytes.Repeat([]byte{0x42, 0x13, 0x37, 0x99}, 100000),
		"empty.txt":                        {},
	}

	for rel, content := range files {
		for _, root := range []string{dirA, dirB} {
			full := filepath.Join(root, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Add excluded noise files to dirB only (must be ignored by canonical packer).
	_ = os.WriteFile(filepath.Join(dirB, ".DS_Store"), []byte("mac-junk"), 0o644)
	_ = os.MkdirAll(filepath.Join(dirB, ".git"), 0o755)
	_ = os.WriteFile(filepath.Join(dirB, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o644)

	name := CanonicalRepoName("Qwen/Qwen2.5-7B-Instruct", "a09a35458c702b33eeacc393d103063234e8bc28")

	resA, err := PackDirectory(dirA, PackOptions{
		Name:      name,
		Trackers:  []string{"udp://trackerA.example:1337/announce"},
		WebSeeds:  []string{"https://huggingface.co/Qwen/Qwen2.5-7B-Instruct/resolve/a09a35458c70/"},
		CreatedAt: time.Unix(1700000000, 0),
	})
	if err != nil {
		t.Fatalf("PackDirectory A failed: %v", err)
	}

	resB, err := PackDirectory(dirB, PackOptions{
		Name:      name,
		Trackers:  []string{"udp://trackerB.example:6969/announce"},
		WebSeeds:  []string{"https://mirror.university.edu/seedvault/"},
		CreatedAt: time.Unix(1800000000, 0),
	})
	if err != nil {
		t.Fatalf("PackDirectory B failed: %v", err)
	}

	if resA.InfoHashV2 != resB.InfoHashV2 {
		t.Fatalf("InfoHashV2 not deterministic: A=%s B=%s", resA.InfoHashV2, resB.InfoHashV2)
	}
	if resA.InfoHashV1 != resB.InfoHashV1 {
		t.Fatalf("InfoHashV1 not deterministic: A=%s B=%s", resA.InfoHashV1, resB.InfoHashV1)
	}

	// Verify round-trip extraction from raw .torrent bytes.
	v1, v2, err := VerifyTorrentInfoHashes(resA.TorrentBytes)
	if err != nil {
		t.Fatalf("VerifyTorrentInfoHashes failed: %v", err)
	}
	if v1 != resA.InfoHashV1 || v2 != resA.InfoHashV2 {
		t.Fatalf("extracted infohashes mismatch: got (%s, %s), want (%s, %s)", v1, v2, resA.InfoHashV1, resA.InfoHashV2)
	}
}

func TestCompareCanonicalPaths(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		// Directory name is a prefix of another directory name ('-' 0x2D vs '/' 0x2F).
		{"20231101.be/train-00000-of-00002.parquet", "20231101.be-x-old/train-00000-of-00001.parquet", -1},
		{"20231101.be-x-old/train-00000-of-00001.parquet", "20231101.be/train-00000-of-00002.parquet", 1},
		// Directory "a" precedes sibling file "a.txt" in BEP-52 file tree ('.' 0x2E vs '/' 0x2F).
		{"a/z.bin", "a.txt", -1},
		{"a.txt", "a/z.bin", 1},
		// Nested prefix directories.
		{"dir/sub/f.bin", "dir/sub-2/a.bin", -1},
		{"dir/sub/a.bin", "dir/sub/b.bin", -1},
		// Equal paths.
		{"config.json", "config.json", 0},
		{"dir/sub/f.bin", "dir/sub/f.bin", 0},
	}
	for _, tc := range cases {
		if got := CompareCanonicalPaths(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareCanonicalPaths(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// walkV2FileTree traverses a decoded BEP-52 "file tree" in canonical bencode
// depth-first key order and returns each file's slash-joined path and length.
func walkV2FileTree(t *testing.T, node map[string]any, prefix []string) ([]string, []int64) {
	t.Helper()
	keys := make([]string, 0, len(node))
	for k := range node {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var paths []string
	var lengths []int64
	for _, k := range keys {
		child, ok := node[k].(map[string]any)
		if !ok {
			t.Fatalf("unexpected non-dict child at %v/%q: %T", prefix, k, node[k])
		}
		if k == "" {
			length, ok := child["length"].(int64)
			if !ok {
				t.Fatalf("missing integer length at %v", prefix)
			}
			paths = append(paths, strings.Join(prefix, "/"))
			lengths = append(lengths, length)
			continue
		}
		subPaths, subLengths := walkV2FileTree(t, child, append(append([]string(nil), prefix...), k))
		paths = append(paths, subPaths...)
		lengths = append(lengths, subLengths...)
	}
	return paths, lengths
}

func TestHybridTorrentV1FilesMatchV2FileTreeOrder(t *testing.T) {
	// Reproduces GitHub issue #4 (wikimedia/wikipedia prefix directories like
	// "20231101.be/" vs "20231101.be-x-old/") plus sibling file/directory prefix pairs.
	inputFiles := map[string][]byte{
		"20231101.be-x-old/train-00000-of-00001.parquet": bytes.Repeat([]byte("A"), 20000),
		"20231101.be/train-00000-of-00002.parquet":       bytes.Repeat([]byte("B"), 35000),
		"20231101.be/train-00001-of-00002.parquet":       bytes.Repeat([]byte("C"), 17000),
		"20231101.be.txt":  []byte("sibling file with prefix name"),
		"nested/x-1/a.bin": bytes.Repeat([]byte("D"), 1000),
		"nested/x/z.bin":   bytes.Repeat([]byte("E"), 1000),
		"empty.txt":        {},
	}

	dir := t.TempDir()
	specs := make([]FileSpec, 0, len(inputFiles))
	for rel, content := range inputFiles {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			t.Fatal(err)
		}
		data := content
		specs = append(specs, FileSpec{
			RelPath: rel,
			Size:    int64(len(data)),
			Open: func() (io.ReadCloser, error) {
				return io.NopCloser(bytes.NewReader(data)), nil
			},
		})
	}

	opts := PackOptions{
		Name:        "dataset--wikimedia--wikipedia@b04c8d1ceb2f",
		PieceLength: 16 * 1024,
		CreatedAt:   time.Unix(1700000000, 0),
	}
	resStream, err := PackStream(specs, opts)
	if err != nil {
		t.Fatalf("PackStream failed: %v", err)
	}
	resDir, err := PackDirectory(dir, opts)
	if err != nil {
		t.Fatalf("PackDirectory failed: %v", err)
	}
	if resStream.InfoHashV1 != resDir.InfoHashV1 || resStream.InfoHashV2 != resDir.InfoHashV2 {
		t.Fatalf("PackStream and PackDirectory infohash mismatch: stream=(%s,%s) dir=(%s,%s)",
			resStream.InfoHashV1, resStream.InfoHashV2, resDir.InfoHashV1, resDir.InfoHashV2)
	}

	decoded, err := bencode.Unmarshal(resStream.TorrentBytes)
	if err != nil {
		t.Fatalf("bencode.Unmarshal failed: %v", err)
	}
	root := decoded.(map[string]any)
	info := root["info"].(map[string]any)
	fileTree := info["file tree"].(map[string]any)
	v1Raw := info["files"].([]any)

	v2Paths, v2Lengths := walkV2FileTree(t, fileTree, nil)

	var v1Paths []string
	var v1Lengths []int64
	var offset int64
	pieceLen := info["piece length"].(int64)
	for _, entry := range v1Raw {
		f := entry.(map[string]any)
		length := f["length"].(int64)
		rawPath := f["path"].([]any)
		parts := make([]string, len(rawPath))
		for i, p := range rawPath {
			parts[i] = string(p.([]byte))
		}
		if attr, ok := f["attr"].([]byte); ok && string(attr) == "p" {
			offset += length
			if offset%pieceLen != 0 {
				t.Fatalf("pad file %v did not align offset %d to piece length %d", parts, offset, pieceLen)
			}
			continue
		}
		if length > 0 && offset%pieceLen != 0 {
			t.Fatalf("real file %v starts at unaligned offset %d (pieceLen=%d)", parts, offset, pieceLen)
		}
		v1Paths = append(v1Paths, strings.Join(parts, "/"))
		v1Lengths = append(v1Lengths, length)
		offset += length
	}

	if !reflect.DeepEqual(v1Paths, v2Paths) {
		t.Fatalf("v1 files order does not match v2 file tree order:\n v1: %v\n v2: %v", v1Paths, v2Paths)
	}
	if !reflect.DeepEqual(v1Lengths, v2Lengths) {
		t.Fatalf("v1 lengths do not match v2 lengths:\n v1: %v\n v2: %v", v1Lengths, v2Lengths)
	}

	wantOrder := []string{
		"20231101.be/train-00000-of-00002.parquet",
		"20231101.be/train-00001-of-00002.parquet",
		"20231101.be-x-old/train-00000-of-00001.parquet",
		"20231101.be.txt",
		"empty.txt",
		"nested/x/z.bin",
		"nested/x-1/a.bin",
	}
	if !reflect.DeepEqual(v1Paths, wantOrder) {
		t.Fatalf("unexpected canonical order:\n got:  %v\n want: %v", v1Paths, wantOrder)
	}

	packedPaths := make([]string, len(resStream.Files))
	for i, pf := range resStream.Files {
		packedPaths[i] = pf.Path
	}
	if !reflect.DeepEqual(packedPaths, wantOrder) {
		t.Fatalf("PackResult.Files order mismatch:\n got:  %v\n want: %v", packedPaths, wantOrder)
	}
}
