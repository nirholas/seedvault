package p2p

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"testing"

	g "github.com/anacrolix/generics"
	"github.com/anacrolix/torrent"
	"github.com/anacrolix/torrent/metainfo"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

const localTestPieceLen = 16 * 1024

var localTestFiles = map[string][]byte{
	"a.safetensors": bytes.Repeat([]byte("A"), 3*localTestPieceLen+100),
	"b.safetensors": bytes.Repeat([]byte("B"), 2*localTestPieceLen),
	"config.json":   []byte(`{"x":1}`),
}

// stageLocalTorrent packs localTestFiles and writes them where SeedExistingLocal expects the
// data: <dataDir>/<torrent name>/<path>.
func stageLocalTorrent(t *testing.T, dataDir string) (*torrentpack.PackResult, string) {
	t.Helper()
	return stageTorrentFiles(t, dataDir, "org--model@abc123", localTestFiles)
}

func stageTorrentFiles(t *testing.T, dataDir, name string, files map[string][]byte) (*torrentpack.PackResult, string) {
	t.Helper()
	var specs []torrentpack.FileSpec
	for rel, data := range files {
		data := data
		specs = append(specs, torrentpack.FileSpec{
			RelPath: rel,
			Size:    int64(len(data)),
			Open:    func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil },
		})
	}
	res, err := torrentpack.PackStream(specs, torrentpack.PackOptions{
		Name:        name,
		PieceLength: localTestPieceLen,
	})
	if err != nil {
		t.Fatalf("PackStream: %v", err)
	}
	root := filepath.Join(dataDir, res.Name)
	for rel, data := range files {
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, rel), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return res, root
}

func newLocalTestEngine(t *testing.T, dataDir string) *Engine {
	t.Helper()
	tc := torrent.NewDefaultClientConfig()
	tc.DataDir = dataDir // default storage is created and closed by the client itself
	tc.NoDHT = true
	tc.DisableTCP = true
	tc.DisableUTP = true
	tc.NoDefaultPortForwarding = true
	tc.Seed = true
	cl, err := torrent.NewClient(tc)
	if err != nil {
		t.Fatalf("torrent.NewClient: %v", err)
	}
	return &Engine{client: cl, dataDir: dataDir}
}

// corruptInPlace rewrites a staged file with different bytes of the same size, the one change
// that only re-hashing can detect.
func corruptInPlace(t *testing.T, root, rel string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, rel), bytes.Repeat([]byte("X"), len(localTestFiles[rel])), 0o644); err != nil {
		t.Fatal(err)
	}
}

func seedLocal(t *testing.T, dataDir string, torrentBytes []byte, opts SeedLocalOptions) (completed, length int64) {
	t.Helper()
	eng := newLocalTestEngine(t, dataDir)
	defer eng.Close()
	tor, err := eng.SeedExistingLocalWith(torrentBytes, opts)
	if err != nil {
		t.Fatalf("SeedExistingLocalWith: %v", err)
	}
	return tor.BytesCompleted(), tor.Length()
}

func TestSeedExistingLocalDefaultStillVerifiesEverything(t *testing.T) {
	dataDir := t.TempDir()
	res, root := stageLocalTorrent(t, dataDir)

	if done, total := seedLocal(t, dataDir, res.TorrentBytes, SeedLocalOptions{}); done != total {
		t.Fatalf("intact data: %d/%d bytes complete", done, total)
	}
	corruptInPlace(t, root, "a.safetensors")
	done, total := seedLocal(t, dataDir, res.TorrentBytes, SeedLocalOptions{})
	if want := total - int64(len(localTestFiles["a.safetensors"])); done != want {
		t.Fatalf("after corrupting a.safetensors: %d bytes complete, want %d (default must re-verify)", done, want)
	}
}

func TestSeedExistingLocalTrustRecordedCompletionSkipsRecheck(t *testing.T) {
	dataDir := t.TempDir()
	res, root := stageLocalTorrent(t, dataDir)
	trust := SeedLocalOptions{TrustRecordedCompletion: true}

	// First run: nothing recorded yet, so everything is verified and the result saved.
	if done, total := seedLocal(t, dataDir, res.TorrentBytes, trust); done != total {
		t.Fatalf("first run: %d/%d bytes complete", done, total)
	}

	// Second run reads nothing: an in-place change of identical size goes unnoticed. This is
	// the contract the caller accepts (seed-hf-cache re-establishes file identity by
	// re-packing before seeding), and it is how the test proves no data was read.
	corruptInPlace(t, root, "a.safetensors")
	if done, total := seedLocal(t, dataDir, res.TorrentBytes, trust); done != total {
		t.Fatalf("restart with recorded completion re-checked data: %d/%d bytes complete", done, total)
	}

	// Recorded completion never outlives missing data: a deleted file's pieces are incomplete.
	if err := os.Remove(filepath.Join(root, "b.safetensors")); err != nil {
		t.Fatal(err)
	}
	done, total := seedLocal(t, dataDir, res.TorrentBytes, trust)
	if want := total - int64(len(localTestFiles["b.safetensors"])); done != want {
		t.Fatalf("after deleting b.safetensors: %d bytes complete, want %d", done, want)
	}
}

func TestSeedExistingLocalTrustRecordedCompletionVerifiesUnrecordedPieces(t *testing.T) {
	dataDir := t.TempDir()
	res, root := stageLocalTorrent(t, dataDir)

	// Nothing recorded yet: a file present under its final name must still be hashed, not
	// assumed complete, and a failed piece must not rename the data file.
	corruptInPlace(t, root, "a.safetensors")
	done, total := seedLocal(t, dataDir, res.TorrentBytes, SeedLocalOptions{TrustRecordedCompletion: true})
	if want := total - int64(len(localTestFiles["a.safetensors"])); done != want {
		t.Fatalf("unrecorded corrupt file: %d bytes complete, want %d", done, want)
	}
	if _, err := os.Stat(filepath.Join(root, "a.safetensors")); err != nil {
		t.Fatalf("data file was moved: %v", err)
	}

	// The failure is recorded too: restoring the data is picked up on the next run.
	if err := os.WriteFile(filepath.Join(root, "a.safetensors"), localTestFiles["a.safetensors"], 0o644); err != nil {
		t.Fatal(err)
	}
	if done, total := seedLocal(t, dataDir, res.TorrentBytes, SeedLocalOptions{TrustRecordedCompletion: true}); done != total {
		t.Fatalf("after restoring data: %d/%d bytes complete", done, total)
	}
}

func TestSeedExistingLocalPrehashedReadsNothing(t *testing.T) {
	dataDir := t.TempDir()
	res, root := stageLocalTorrent(t, dataDir)

	// Prehashed trusts the caller's own hashes outright; corrupting first proves the data
	// was never read, and that completion is recorded for the next (TrustRecorded) run.
	corruptInPlace(t, root, "b.safetensors")
	if done, total := seedLocal(t, dataDir, res.TorrentBytes, SeedLocalOptions{Prehashed: true}); done != total {
		t.Fatalf("prehashed: %d/%d bytes complete", done, total)
	}
	if done, total := seedLocal(t, dataDir, res.TorrentBytes, SeedLocalOptions{TrustRecordedCompletion: true}); done != total {
		t.Fatalf("restart after prehashed run: %d/%d bytes complete", done, total)
	}
}

func TestOpenLocalCompletionAlwaysWrapsSharedDatabase(t *testing.T) {
	dataDir := t.TempDir()
	eng := newLocalTestEngine(t, dataDir)
	defer eng.Close()
	for call := 1; call <= 3; call++ {
		pc, err := eng.openLocalCompletion()
		if err != nil {
			t.Fatalf("call %d: %v", call, err)
		}
		w, ok := pc.(readOnlyDataCompletion)
		if !ok {
			t.Fatalf("call %d: torrent storage got %T, want readOnlyDataCompletion", call, pc)
		}
		if w.Persistent() {
			t.Fatalf("call %d: Persistent() = true; every completed piece would be flushed", call)
		}
		// A storage client closing its completion must not close the shared database.
		if err := pc.Close(); err != nil {
			t.Fatalf("call %d: Close: %v", call, err)
		}
		if err := pc.Set(metainfo.PieceKey{Index: call}, g.Some(true)); err != nil {
			t.Fatalf("call %d: shared database closed by an earlier wrapper's Close: %v", call, err)
		}
	}
	fi, err := os.Stat(filepath.Join(dataDir, localCompletionDirName))
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o700 {
		t.Fatalf("completion dir mode %o, want 700", perm)
	}
}

func TestSeedExistingLocalSharesCompletionAcrossTorrents(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dataDir := t.TempDir()
	other := map[string][]byte{}
	for rel, data := range localTestFiles {
		other[rel] = bytes.ToLower(data) // same shape, different content and infohash
	}
	resA, rootA := stageLocalTorrent(t, dataDir)
	resB, rootB := stageTorrentFiles(t, dataDir, "org--other@def456", other)
	readOnly := func(root string, on bool) {
		mode := os.FileMode(0o644)
		if on {
			mode = 0o444
		}
		for rel := range localTestFiles {
			if err := os.Chmod(filepath.Join(root, rel), mode); err != nil {
				t.Fatal(err)
			}
		}
	}
	readOnly(rootA, true)
	readOnly(rootB, true)

	// One engine, two read-only torrents verified through the shared database.
	eng := newLocalTestEngine(t, dataDir)
	for _, res := range []*torrentpack.PackResult{resA, resB} {
		tor, err := eng.SeedExistingLocalWith(res.TorrentBytes, SeedLocalOptions{TrustRecordedCompletion: true})
		if err != nil {
			t.Fatalf("%s: %v", res.Name, err)
		}
		if tor.BytesCompleted() != tor.Length() {
			t.Fatalf("%s: %d/%d bytes complete", res.Name, tor.BytesCompleted(), tor.Length())
		}
	}
	eng.Close()

	// Both results were recorded: after an in-place change to the second torrent's data, a new
	// engine still trusts it (nothing re-read) and the first is unaffected.
	readOnly(rootB, false)
	if err := os.WriteFile(filepath.Join(rootB, "a.safetensors"), bytes.Repeat([]byte("X"), len(localTestFiles["a.safetensors"])), 0o644); err != nil {
		t.Fatal(err)
	}
	readOnly(rootB, true)
	eng = newLocalTestEngine(t, dataDir)
	defer eng.Close()
	for _, res := range []*torrentpack.PackResult{resA, resB} {
		tor, err := eng.SeedExistingLocalWith(res.TorrentBytes, SeedLocalOptions{TrustRecordedCompletion: true})
		if err != nil {
			t.Fatalf("restart %s: %v", res.Name, err)
		}
		if tor.BytesCompleted() != tor.Length() {
			t.Fatalf("restart %s: %d/%d bytes complete; its verification was not recorded", res.Name, tor.BytesCompleted(), tor.Length())
		}
	}
}

func TestSeedExistingLocalReadOnlyDataNeedsNoWrites(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores file permissions")
	}
	dataDir := t.TempDir()
	res, root := stageLocalTorrent(t, dataDir)
	for rel := range localTestFiles {
		if err := os.Chmod(filepath.Join(root, rel), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(root, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o755) })

	for _, opts := range []SeedLocalOptions{{TrustRecordedCompletion: true}, {Prehashed: true}} {
		if done, total := seedLocal(t, dataDir, res.TorrentBytes, opts); done != total {
			t.Fatalf("%+v on read-only data: %d/%d bytes complete", opts, done, total)
		}
	}
}
