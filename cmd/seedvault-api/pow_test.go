package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/pow"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

// publishMineableArchive packs real files, publishes the manifest + torrent into store and
// lays the files out the way seedvault-seeder stores them (<dir>/swarm/<torrent name>/).
func publishMineableArchive(t *testing.T, store *catalog.Store, dir string) {
	t.Helper()
	rng := mrand.New(mrand.NewSource(42))
	files := map[string][]byte{"model.safetensors": make([]byte, 700<<10), "config.json": []byte(`{"arch":"test"}`)}
	rng.Read(files["model.safetensors"])
	var specs []torrentpack.FileSpec
	for p, b := range files {
		data := b
		specs = append(specs, torrentpack.FileSpec{RelPath: p, Size: int64(len(data)), Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(data)), nil
		}})
	}
	name := torrentpack.CanonicalRepoName("acme/tiny-model", "0123456789abcdef")
	pack, err := torrentpack.PackStream(specs, torrentpack.PackOptions{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion, RepoID: "acme/tiny-model", RepoType: "model", Revision: "0123456789abcdef",
		TotalSizeBytes: pack.TotalBytes, PieceLength: pack.PieceLength, InfoHashV1: pack.InfoHashV1, InfoHashV2: pack.InfoHashV2, MagnetURI: pack.MagnetURI,
	}
	for _, f := range pack.Files {
		m.Files = append(m.Files, manifest.FileEntry{Path: f.Path, SizeBytes: f.SizeBytes, SHA256: f.SHA256Hex, PiecesRoot: f.PiecesRootHex})
	}
	if _, err := store.UpsertManifest(m, pack.TorrentBytes); err != nil {
		t.Fatal(err)
	}
	for p, b := range files {
		full := filepath.Join(dir, "swarm", name, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func newPoWTestServer(t *testing.T, readOnly bool) (*httptest.Server, *catalog.Store, string) {
	t.Helper()
	store, err := catalog.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	seederDir := t.TempDir()
	publishMineableArchive(t, store, seederDir)
	ledger, err := pow.OpenLedger(filepath.Join(t.TempDir(), "ledger.json"), pow.LedgerConfig{InitialAttempts: 4, EpochDuration: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(buildRouter(store, "", apiConfig{pow: ledger, readOnly: readOnly, upstreamHF: "https://huggingface.co"}))
	t.Cleanup(srv.Close)
	return srv, store, seederDir
}

// TestProofOfWorkEndToEnd runs the real mining client against the real API router: it
// fetches the challenge, the verified catalog snapshot and the .torrent, finds the files
// in a seeder-style data dir, mines, submits, and gets credited in the ledger.
func TestProofOfWorkEndToEnd(t *testing.T) {
	srv, _, seederDir := newPoWTestServer(t, false)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err := pow.RunMiner(ctx, pow.ClientConfig{
		API: srv.URL, Key: key, Payout: "bc1qexamplepayout", Threads: 2,
		DataDirs: []string{seederDir}, CacheDir: t.TempDir(), HTTP: srv.Client(),
		MaxSolutions: 2, Logf: t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, err := http.Get(srv.URL + "/api/v1/pow/ledger")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var view pow.LedgerView
	if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
		t.Fatal(err)
	}
	if len(view.Miners) != 1 || view.Miners[0].Solutions != 2 || view.Miners[0].Payout != "bc1qexamplepayout" || view.Miners[0].Work != "8" {
		t.Fatalf("ledger should credit 2 solutions x 4 attempts to the miner: %+v", view)
	}

	resp2, err := http.Get(srv.URL + "/api/v1/pow/epochs/0")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var ep pow.EpochSummary
	if err := json.NewDecoder(resp2.Body).Decode(&ep); err != nil {
		t.Fatal(err)
	}
	if len(ep.Solutions) != 2 || ep.SolutionsRoot == "" {
		t.Fatalf("epoch 0 should list both solutions with a root: %+v", ep)
	}
}

func TestProofOfWorkSubmissionErrors(t *testing.T) {
	srv, store, seederDir := newPoWTestServer(t, false)
	post := func(body []byte) (int, string) {
		t.Helper()
		resp, err := http.Post(srv.URL+"/api/v1/pow/solutions", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, _ := post([]byte(`{"epoch":0,`)); code != http.StatusBadRequest {
		t.Fatalf("malformed JSON: HTTP %d", code)
	}
	if code, _ := post([]byte(`{"epoch":0,"unexpected":1}`)); code != http.StatusBadRequest {
		t.Fatalf("unknown fields must be rejected: HTTP %d", code)
	}

	ch, err := pow.FetchChallenge(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	e, ok := store.GetByInfoHash(ch.Recall[0].InfoHashV2)
	if !ok {
		t.Fatal("archive missing")
	}
	torrent, err := store.ReadTorrentBytes(e.Manifest.InfoHashV2)
	if err != nil {
		t.Fatal(err)
	}
	la, err := pow.OpenLocalArchive(&e.Manifest, torrent, []string{seederDir})
	if err != nil || la.HeldBlocks() == 0 {
		t.Fatalf("open local archive: %v", err)
	}
	defer la.Close()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	m := &pow.Miner{Key: key, Threads: 1, Archives: map[string]*pow.LocalArchive{strings.ToLower(e.Manifest.InfoHashV2): la}, Logf: t.Logf}
	var sol *pow.Solution
	if _, err := m.Mine(context.Background(), ch, func(s *pow.Solution) bool { sol = s; return false }); err != nil || sol == nil {
		t.Fatalf("mine: %v", err)
	}
	good, _ := json.Marshal(sol)

	if code, body := post(good); code != http.StatusCreated {
		t.Fatalf("valid solution: HTTP %d %s", code, body)
	}
	if code, _ := post(good); code != http.StatusConflict {
		t.Fatalf("duplicate: HTTP %d", code)
	}
	sol.Nonce++
	forged, _ := json.Marshal(sol)
	if code, body := post(forged); code != http.StatusUnprocessableEntity {
		t.Fatalf("forged solution: HTTP %d %s", code, body)
	}

	roSrv, _, _ := newPoWTestServer(t, true)
	resp, err := http.Post(roSrv.URL+"/api/v1/pow/solutions", "application/json", bytes.NewReader(good))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("read-only gateway must refuse submissions: HTTP %d", resp.StatusCode)
	}
	if resp, err := http.Get(roSrv.URL + "/api/v1/pow/challenge"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("read-only gateway should still serve the challenge: %v", err)
	}
}

func TestProofOfWorkDisabledByDefault(t *testing.T) {
	store, err := catalog.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := buildRouter(store, "", apiConfig{upstreamHF: "https://huggingface.co"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/pow/challenge", nil))
	if rec.Code == http.StatusOK {
		t.Fatal("PoW routes must not exist unless --pow is enabled")
	}
}
