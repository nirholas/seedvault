package snapshotcache

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
)

func makeSignedEntry(t *testing.T, priv ed25519.PrivateKey, repoID, filePath, sha string, size int64) catalog.Entry {
	t.Helper()
	ih2 := strings.Repeat("a", 64)
	if repoID != "Qwen/Qwen3-0.6B-FP8" {
		sum := sha256.Sum256([]byte(repoID))
		ih2 = hex.EncodeToString(sum[:])
	}
	m := manifest.Manifest{
		SchemaVersion:  manifest.SchemaVersion,
		RepoID:         repoID,
		RepoType:       "model",
		Revision:       strings.Repeat("b", 40),
		TotalSizeBytes: size,
		PieceLength:    1 << 20,
		InfoHashV1:     ih2[:40],
		InfoHashV2:     ih2,
		Files: []manifest.FileEntry{
			{Path: filePath, SizeBytes: size, SHA256: sha},
		},
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if priv != nil {
		if err := m.Sign("test-witness", priv); err != nil {
			t.Fatalf("sign: %v", err)
		}
	}
	return catalog.Entry{
		Manifest:       m,
		HasTorrentBlob: true,
	}
}

func TestLoadGzipETagAndWitnessVerification(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, evilPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	goodSHA := strings.Repeat("1", 64)
	evilSHA := strings.Repeat("9", 64)
	goodEntry := makeSignedEntry(t, priv, "Qwen/Qwen3-0.6B-FP8", "model.safetensors", goodSHA, 2_500_000)
	evilEntry := makeSignedEntry(t, evilPriv, "evil/Backdoor", "model.safetensors", evilSHA, 2_500_000)

	line1, _ := json.Marshal(goodEntry)
	line2, _ := json.Marshal(evilEntry)
	payload := append(append(line1, '\n'), append(line2, '\n')...)

	var hits atomic.Int32
	var serverDown atomic.Bool
	etag := `"test-etag-v1"`
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/snapshot/catalog.jsonl" {
			http.NotFound(w, r)
			return
		}
		hits.Add(1)
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		_, _ = gz.Write(payload)
		_ = gz.Close()
	})
	client := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if serverDown.Load() {
				return nil, context.DeadlineExceeded
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			return rec.Result(), nil
		}),
	}
	baseURL := "http://snapshot-test.local"

	cacheDir := t.TempDir()
	trustedCSV := hex.EncodeToString(pub)

	// 1. Fresh download (gzipped), rejecting untrusted evilEntry while keeping goodEntry.
	entries, info, err := Load(context.Background(), Options{
		APIURL:              baseURL,
		CacheDir:            cacheDir,
		MaxAge:              time.Hour,
		TrustedWitnessesCSV: trustedCSV,
		Client:              client,
	})
	if err != nil {
		t.Fatalf("Load #1 failed: %v", err)
	}
	if info.FromCache || info.VerifiedEntries != 1 || info.RejectedEntries != 1 || len(entries) != 1 {
		t.Fatalf("unexpected load #1 stats: entries=%d info=%+v", len(entries), info)
	}
	idx := BuildFileIndex(entries)
	if refs := idx.BySHA256[goodSHA]; len(refs) != 1 || refs[0].Entry.Manifest.RepoID != "Qwen/Qwen3-0.6B-FP8" {
		t.Fatalf("expected goodSHA indexed, got %+v", refs)
	}
	if refs := idx.BySHA256[evilSHA]; len(refs) != 0 {
		t.Fatalf("untrusted entry must not be indexed, got %+v", refs)
	}

	// 2. Second load within MaxAge must hit local cache with zero HTTP traffic.
	_, info2, err := Load(context.Background(), Options{
		APIURL:              baseURL,
		CacheDir:            cacheDir,
		MaxAge:              time.Hour,
		TrustedWitnessesCSV: trustedCSV,
		Client:              client,
	})
	if err != nil {
		t.Fatalf("Load #2 failed: %v", err)
	}
	if !info2.FromCache || hits.Load() != 1 {
		t.Fatalf("expected cache hit with 1 total HTTP hit, got info=%+v hits=%d", info2, hits.Load())
	}

	// 3. Expired MaxAge must send If-None-Match and get 304 Not Modified.
	_, info3, err := Load(context.Background(), Options{
		APIURL:              baseURL,
		CacheDir:            cacheDir,
		MaxAge:              time.Nanosecond,
		TrustedWitnessesCSV: trustedCSV,
		Client:              client,
	})
	if err != nil {
		t.Fatalf("Load #3 failed: %v", err)
	}
	if !info3.NotModified || hits.Load() != 2 {
		t.Fatalf("expected 304 Not Modified, got info=%+v hits=%d", info3, hits.Load())
	}

	// 4. Server down -> graceful stale cache fallback.
	serverDown.Store(true)
	entries4, info4, err := Load(context.Background(), Options{
		APIURL:              baseURL,
		CacheDir:            cacheDir,
		ForceRefresh:        true,
		TrustedWitnessesCSV: trustedCSV,
		Client:              client,
	})
	if err != nil {
		t.Fatalf("Load #4 stale fallback failed: %v", err)
	}
	if !info4.StaleFallback || len(entries4) != 1 {
		t.Fatalf("expected stale fallback with 1 entry, got entries=%d info=%+v", len(entries4), info4)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParseAndVerifyRejectsSmallOrderWitness(t *testing.T) {
	// Replay GHSA-fcjf-85w2-g7qf Issue 1 small-order identity key inside a snapshot.
	canon := make([]byte, 32)
	canon[0] = 1
	sig := make([]byte, 64)
	sig[0] = 1

	e := makeSignedEntry(t, nil, "Qwen/Qwen3-0.6B-FP8", "model.safetensors", strings.Repeat("2", 64), 1024)
	e.Manifest.Attestations = []manifest.Attestation{{
		WitnessID:    "fake-witness",
		PublicKeyHex: hex.EncodeToString(canon),
		SignatureHex: hex.EncodeToString(sig),
		SignedAt:     time.Now().UTC(),
	}}
	line, _ := json.Marshal(e)

	entries, stats, err := ParseAndVerify(line, nil, false)
	if err != nil {
		t.Fatalf("ParseAndVerify error: %v", err)
	}
	if len(entries) != 0 || stats.Rejected != 1 {
		t.Fatalf("small-order witness must be rejected even when enforceWitness=false; got entries=%d stats=%+v", len(entries), stats)
	}
}
