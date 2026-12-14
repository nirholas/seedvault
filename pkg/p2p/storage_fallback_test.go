package p2p

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	g "github.com/anacrolix/generics"
	"github.com/anacrolix/torrent"
	"github.com/anacrolix/torrent/metainfo"
	"github.com/anacrolix/torrent/storage"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

// poisonSeekDataStorage simulates macOS HFS+/exFAT where filePieceImpl.WriteTo fails with
// "seeking to start of extent: inappropriate ioctl for device" (SEEK_DATA ENOTTY), while
// ReadAt/WriteAt still work normally.
type poisonSeekDataStorage struct {
	inner storage.ClientImplCloser
}

func (p *poisonSeekDataStorage) Close() error { return p.inner.Close() }

func (p *poisonSeekDataStorage) OpenTorrent(ctx context.Context, info *metainfo.Info, infoHash metainfo.Hash) (storage.TorrentImpl, error) {
	ti, err := p.inner.OpenTorrent(ctx, info, infoHash)
	if err != nil {
		return ti, err
	}
	if ti.Piece != nil {
		orig := ti.Piece
		ti.Piece = func(mp metainfo.Piece) storage.PieceImpl {
			return &poisonSeekDataPiece{PieceImpl: orig(mp)}
		}
	}
	if ti.PieceWithHash != nil {
		orig := ti.PieceWithHash
		ti.PieceWithHash = func(mp metainfo.Piece, h g.Option[[]byte]) storage.PieceImpl {
			return &poisonSeekDataPiece{PieceImpl: orig(mp, h)}
		}
	}
	return ti, nil
}

type poisonSeekDataPiece struct {
	storage.PieceImpl
}

func (p *poisonSeekDataPiece) WriteTo(io.Writer) (int64, error) {
	return 0, fmt.Errorf("seeking to start of extent: %w", syscall.ENOTTY)
}

func TestProbeDataDirFSCleansUpTempFile(t *testing.T) {
	dir := t.TempDir()
	probe := ProbeDataDirFS(dir)

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("ProbeDataDirFS left behind %d temp file(s): %v", len(entries), entries)
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" || runtime.GOOS == "freebsd" {
		if !probe.Probed {
			t.Fatalf("expected Probed=true on %s", runtime.GOOS)
		}
		if !probe.SupportsSeekData {
			t.Fatalf("expected SupportsSeekData=true on temp dir (%v)", probe.SeekDataErr)
		}
	}
}

func TestNoSeekDataStorageDefeatsENOTTYPieceHashing(t *testing.T) {
	files := map[string][]byte{
		"a.safetensors": bytes.Repeat([]byte("A"), 3*localTestPieceLen+777), // unaligned -> BEP-47 .pad
		"b.safetensors": bytes.Repeat([]byte("B"), 2*localTestPieceLen),     // exact piece multiple
		"config.json":   []byte(`{"model_type":"qwen3"}`),                   // small file
		"empty.txt":     {},                                                 // 0-byte file
	}

	// 1. Confirm that poisoned SEEK_DATA storage without our wrapper fails verification (0 bytes verified).
	{
		dir := t.TempDir()
		res, _ := stageTorrentFiles(t, dir, "org--hfs-poison@abc123", files)
		mi, err := metainfo.Load(bytes.NewReader(res.TorrentBytes))
		if err != nil {
			t.Fatal(err)
		}
		raw := storage.NewFileOpts(storage.NewFileClientOpts{
			ClientBaseDir: dir,
			DisableMmap:   true,
			UsePartFiles:  g.Some(false),
		})
		tc := torrent.NewDefaultClientConfig()
		tc.DataDir = dir
		tc.DefaultStorage = &poisonSeekDataStorage{inner: raw}
		tc.NoDHT = true
		tc.DisableTCP = true
		tc.DisableUTP = true
		tc.NoDefaultPortForwarding = true
		cl, err := torrent.NewClient(tc)
		if err != nil {
			t.Fatal(err)
		}
		tor, err := cl.AddTorrent(mi)
		if err != nil {
			cl.Close()
			t.Fatal(err)
		}
		<-tor.GotInfo()
		tor.VerifyData()
		if got := tor.BytesCompleted(); got != 0 {
			cl.Close()
			t.Fatalf("expected poisoned SEEK_DATA storage to fail piece hashing (0 bytes), got %d", got)
		}
		cl.Close()
	}

	// 2. Wrap the EXACT same poisoned storage with wrapNoSeekDataStorage: every piece must verify 100%,
	//    corruption must still be caught, and missing/short files must return clean partial completion.
	{
		dir := t.TempDir()
		res, root := stageTorrentFiles(t, dir, "org--hfs-fixed@abc123", files)
		mi, err := metainfo.Load(bytes.NewReader(res.TorrentBytes))
		if err != nil {
			t.Fatal(err)
		}
		raw := storage.NewFileOpts(storage.NewFileClientOpts{
			ClientBaseDir: dir,
			DisableMmap:   true,
			UsePartFiles:  g.Some(false),
		})
		tc := torrent.NewDefaultClientConfig()
		tc.DataDir = dir
		tc.DefaultStorage = wrapNoSeekDataStorage(&poisonSeekDataStorage{inner: raw})
		tc.NoDHT = true
		tc.DisableTCP = true
		tc.DisableUTP = true
		tc.NoDefaultPortForwarding = true
		cl, err := torrent.NewClient(tc)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()

		tor, err := cl.AddTorrent(mi)
		if err != nil {
			t.Fatal(err)
		}
		<-tor.GotInfo()
		tor.VerifyData()
		if tor.BytesCompleted() != tor.Length() {
			t.Fatalf("wrapped storage verified %d/%d bytes, want full match", tor.BytesCompleted(), tor.Length())
		}

		// Corrupt b.safetensors and verify the hash check catches it cleanly.
		if err := os.WriteFile(filepath.Join(root, "b.safetensors"), bytes.Repeat([]byte("Z"), len(files["b.safetensors"])), 0o644); err != nil {
			t.Fatal(err)
		}
		tor.VerifyData()
		wantAfterCorrupt := tor.Length() - int64(len(files["b.safetensors"]))
		if tor.BytesCompleted() != wantAfterCorrupt {
			t.Fatalf("after corrupting b.safetensors: verified %d bytes, want %d", tor.BytesCompleted(), wantAfterCorrupt)
		}

		// Remove a.safetensors entirely (missing file / io.EOF path) and ensure config.json still verifies.
		if err := os.Remove(filepath.Join(root, "a.safetensors")); err != nil {
			t.Fatal(err)
		}
		tor.VerifyData()
		wantAfterDelete := int64(len(files["config.json"]))
		if tor.BytesCompleted() != wantAfterDelete {
			t.Fatalf("after deleting a.safetensors: verified %d bytes, want %d", tor.BytesCompleted(), wantAfterDelete)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFallbackStorageSliceDownloadAndVerify(t *testing.T) {
	// End-to-end slice download where the downloader uses the exact HFS+/exFAT fallback
	// storage (DisableMmap + ReadAt piece hashing, poisoned with ENOTTY on the inner WriteTo)
	// over an in-memory BEP-19 WebSeed transport (zero sockets, deterministic in sandbox/CI),
	// verifying download -> piece hashing -> .part promotion -> verified seeding.
	shard0 := bytes.Repeat([]byte("S"), 3*localTestPieceLen+513)
	shard1 := bytes.Repeat([]byte("T"), 2*localTestPieceLen+99)
	files := []torrentpack.FileSpec{
		{
			RelPath: "shard-000.safetensors",
			Size:    int64(len(shard0)),
			Open:    func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(shard0)), nil },
		},
		{
			RelPath: "shard-001.safetensors",
			Size:    int64(len(shard1)),
			Open:    func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(shard1)), nil },
		},
	}
	res, err := torrentpack.PackStream(files, torrentpack.PackOptions{
		Name:        "org--slice-fallback@deadbeef",
		PieceLength: localTestPieceLen,
		WebSeeds:    []string{"http://webseed.local/"},
	})
	if err != nil {
		t.Fatalf("PackStream: %v", err)
	}

	contentByPath := map[string][]byte{
		"/" + res.Name + "/shard-000.safetensors": shard0,
		"/" + res.Name + "/shard-001.safetensors": shard1,
	}
	memTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		data, ok := contentByPath[req.URL.Path]
		if !ok {
			return &http.Response{
				StatusCode: http.StatusNotFound,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader("not found")),
				Request:    req,
			}, nil
		}
		rec := httptest.NewRecorder()
		http.ServeContent(rec, req, filepath.Base(req.URL.Path), time.Unix(0, 0), bytes.NewReader(data))
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})

	// Leecher uses non-SEEK_DATA + non-sparse fallback storage (also poisoned with ENOTTY on
	// underlying WriteTo to prove live download + piece hashing + .part promotion never hits SEEK_DATA)
	// and downloads ONLY shard-001.safetensors.
	dlDir := t.TempDir()
	dlBase := newDefaultFileStorage(dlDir, FSProbe{
		Probed:              true,
		SupportsSeekData:    true,  // keep raw non-mmap storage so we can wrap it with poison below
		SupportsSparseFiles: false, // selects DisableMmap: true
	})
	dlTC := torrent.NewDefaultClientConfig()
	dlTC.DataDir = dlDir
	dlTC.DefaultStorage = wrapNoSeekDataStorage(&poisonSeekDataStorage{inner: dlBase})
	dlTC.WebTransport = memTransport
	dlTC.Seed = true
	dlTC.NoDHT = true
	dlTC.DisableTrackers = true
	dlTC.DisablePEX = true
	dlTC.DisableTCP = true
	dlTC.DisableUTP = true
	dlTC.NoDefaultPortForwarding = true
	dlCl, err := torrent.NewClient(dlTC)
	if err != nil {
		t.Fatalf("downloader client: %v", err)
	}
	defer dlCl.Close()

	dlEng := &Engine{client: dlCl, dataDir: dlDir, noSeekData: true}
	dlTor, err := dlEng.SeedArchiveSlice(res.TorrentBytes, "", map[string]bool{"shard-001.safetensors": true})
	if err != nil {
		t.Fatalf("SeedArchiveSlice: %v", err)
	}
	<-dlTor.GotInfo()
	applySlicePriorities(dlTor, map[string]bool{"shard-001.safetensors": true})

	deadline := time.Now().Add(10 * time.Second)
	wantBytes := int64(len(shard1))
	var got int64
	for time.Now().Before(deadline) {
		got = 0
		for _, f := range dlTor.Files() {
			if normalizeTorrentRelPath(dlTor.Name(), f.DisplayPath()) == "shard-001.safetensors" {
				got = f.BytesCompleted()
			}
		}
		if got == wantBytes {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got != wantBytes {
		t.Fatalf("slice download did not finish: got %d/%d bytes (dlStats=%+v)", got, wantBytes, dlTor.Stats())
	}

	// Verify assigned file promoted cleanly and unassigned file was never created on disk.
	// Promotion from .part to the final name happens after the last piece is verified, a moment
	// after BytesCompleted reports the full size, so wait for it instead of racing it.
	promoted := filepath.Join(dlDir, res.Name, "shard-001.safetensors")
	for time.Now().Before(deadline.Add(5 * time.Second)) {
		if _, statErr := os.Stat(promoted); statErr == nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	gotBytes, err := os.ReadFile(promoted)
	if err != nil {
		t.Fatalf("expected promoted shard-001.safetensors on disk: %v", err)
	}
	if !bytes.Equal(gotBytes, shard1) {
		t.Fatalf("downloaded shard-001.safetensors content mismatch (len=%d)", len(gotBytes))
	}
	if _, err := os.Stat(filepath.Join(dlDir, res.Name, "shard-000.safetensors")); !os.IsNotExist(err) {
		t.Fatalf("unassigned slice file shard-000.safetensors should not exist on disk (err=%v)", err)
	}
	if _, err := os.Stat(filepath.Join(dlDir, res.Name, "shard-000.safetensors.part")); !os.IsNotExist(err) {
		t.Fatalf("unassigned slice .part file shard-000.safetensors.part should not exist on disk (err=%v)", err)
	}
}

func TestSeedExistingLocalWithNoSeekDataFlag(t *testing.T) {
	dataDir := t.TempDir()
	res, _ := stageLocalTorrent(t, dataDir)

	eng := newLocalTestEngine(t, dataDir)
	eng.noSeekData = true
	defer eng.Close()

	tor, err := eng.SeedExistingLocalWith(res.TorrentBytes, SeedLocalOptions{TrustRecordedCompletion: true})
	if err != nil {
		t.Fatalf("SeedExistingLocalWith(noSeekData=true): %v", err)
	}
	if tor.BytesCompleted() != tor.Length() {
		t.Fatalf("noSeekData local seed verified %d/%d bytes, want full match", tor.BytesCompleted(), tor.Length())
	}
}
