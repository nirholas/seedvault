package seeder

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

func TestAdversarialSeederRejectsPoisonedTorrentBlob(t *testing.T) {
	// Pack legitimate torrent A and poisoned torrent B.
	packA, err := torrentpack.PackStream([]torrentpack.FileSpec{
		{RelPath: "model.safetensors", Size: 16, Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("A"), 16))), nil
		}},
	}, torrentpack.PackOptions{Name: "Qwen--Legit@rev1"})
	if err != nil {
		t.Fatal(err)
	}
	packB, err := torrentpack.PackStream([]torrentpack.FileSpec{
		{RelPath: "malware.bin", Size: 16, Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(bytes.Repeat([]byte("X"), 16))), nil
		}},
	}, torrentpack.PackOptions{Name: "Evil--Poison@rev1"})
	if err != nil {
		t.Fatal(err)
	}

	// Compromised mirror serves poisoned torrent B when asked for torrent A's infohash!
	dataDir := t.TempDir()
	watchDir := filepath.Join(dataDir, "watch")
	d, err := NewDaemon(Config{
		PeerID: "test-seeder",
		// Loopback catalog, so the unsigned test manifest passes the witness step and the
		// infohash check on the served .torrent is what gets exercised.
		CatalogAPI:        "http://127.0.0.1:1",
		DataDir:           dataDir,
		WatchDir:          watchDir,
		StorageBudget:     100_000_000,
		EnableEmbeddedP2P: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	d.httpClient = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.Write(packB.TorrentBytes) // Serve poisoned blob!
			return rec.Result(), nil
		}),
	}

	entry := catalog.Entry{
		HasTorrentBlob: true,
		Manifest: manifest.Manifest{
			RepoID:         "Qwen/Legit",
			RepoType:       "model",
			Revision:       "rev1",
			InfoHashV1:     packA.InfoHashV1,
			InfoHashV2:     packA.InfoHashV2,
			MagnetURI:      packA.MagnetURI,
			TotalSizeBytes: packA.TotalBytes,
		},
	}

	err = d.adoptEntry(context.Background(), entry, nil)
	if err == nil || !strings.Contains(err.Error(), "rejected poisoned .torrent") {
		t.Fatalf("expected poisoned torrent rejection, got err=%v", err)
	}

	// A remote rogue mirror never gets that far: its unsigned manifest fails the pinned
	// witness check before any .torrent is fetched.
	remote, err := NewDaemon(Config{
		PeerID:        "test-seeder-remote",
		CatalogAPI:    "https://rogue-mirror.test",
		DataDir:       t.TempDir(),
		StorageBudget: 100_000_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.Close()
	fetched := false
	remote.httpClient = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		fetched = true
		rec := httptest.NewRecorder()
		_, _ = rec.Write(packB.TorrentBytes)
		return rec.Result(), nil
	})}
	if err := remote.adoptEntry(context.Background(), entry, nil); err == nil || !strings.Contains(err.Error(), "unverified manifest") {
		t.Fatalf("expected remote unsigned manifest rejection, got err=%v", err)
	}
	if fetched {
		t.Fatal("fetched a .torrent for a manifest that failed the witness check")
	}

	// Neither torrents/ nor watch/ may contain the poisoned file!
	if _, statErr := os.Stat(filepath.Join(dataDir, "torrents", packA.InfoHashV2+".torrent")); statErr == nil {
		t.Fatal("poisoned torrent was written into torrents/")
	}
	if _, statErr := os.Stat(filepath.Join(watchDir, "Qwen--Legit.torrent")); statErr == nil {
		t.Fatal("poisoned torrent was written into watch/")
	}
}
