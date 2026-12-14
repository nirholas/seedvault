package fastfetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestParallelMultiRangeDownloadWithMirrorFailover(t *testing.T) {
	// Create a 3.5 MiB deterministic payload and test 8-worker parallel range fetching
	// across two mirrors where mirror 1 intermittently fails (HTTP 503).
	payload := make([]byte, 3*1024*1024+512*1024)
	for i := range payload {
		payload[i] = byte((i*73 + 19) & 0xff)
	}
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var rangeCalls atomic.Int32
	var mirror1Fails atomic.Int32

	mockTransport := rtFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		if r.Method == http.MethodHead {
			rec.Header().Set("Accept-Ranges", "bytes")
			rec.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		}

		// Simulate intermittent throttling on mirror1 so failover to mirror2 is exercised.
		if r.URL.Host == "mirror1.example" && mirror1Fails.Add(1)%2 == 0 {
			rec.WriteHeader(http.StatusServiceUnavailable)
			return rec.Result(), nil
		}

		rangeHdr := r.Header.Get("Range")
		if strings.HasPrefix(rangeHdr, "bytes=") {
			rangeCalls.Add(1)
			parts := strings.Split(strings.TrimPrefix(rangeHdr, "bytes="), "-")
			start, _ := strconv.Atoi(parts[0])
			end, _ := strconv.Atoi(parts[1])
			slice := payload[start : end+1]
			rec.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(payload)))
			rec.Header().Set("Content-Length", strconv.Itoa(len(slice)))
			rec.WriteHeader(http.StatusPartialContent)
			_, _ = rec.Write(slice)
			return rec.Result(), nil
		}

		rec.WriteHeader(http.StatusOK)
		_, _ = rec.Write(payload)
		return rec.Result(), nil
	})

	dest := filepath.Join(t.TempDir(), "model.safetensors")
	res, err := Download(context.Background(), Options{
		URLs: []string{
			"https://mirror1.example/model.safetensors",
			"https://mirror2.example/model.safetensors",
		},
		DestPath:       dest,
		ExpectedSHA256: wantSHA,
		Concurrency:    8,
		ChunkSize:      256 * 1024,
		RangeThreshold: 512 * 1024,
		HTTPClient:     &http.Client{Transport: mockTransport},
	})
	if err != nil {
		t.Fatalf("parallel Download failed: %v", err)
	}
	if res.ParallelChunks != 14 {
		t.Fatalf("expected 14 parallel chunks, got %d", res.ParallelChunks)
	}
	if rangeCalls.Load() < 14 {
		t.Fatalf("expected >=14 range requests, got %d", rangeCalls.Load())
	}
	if res.SHA256Hex != wantSHA {
		t.Fatalf("SHA256 mismatch: got %s want %s", res.SHA256Hex, wantSHA)
	}

	gotBytes, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("downloaded file content does not match original payload")
	}
}

func TestDownloadRejectsCorruptedSHA256(t *testing.T) {
	payload := []byte("corrupted model weights")
	mockTransport := rtFunc(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		_, _ = rec.Write(payload)
		return rec.Result(), nil
	})

	dest := filepath.Join(t.TempDir(), "bad.safetensors")
	_, err := Download(context.Background(), Options{
		URLs:           []string{"https://evil.example/bad.safetensors"},
		DestPath:       dest,
		ExpectedSHA256: strings.Repeat("0", 64),
		HTTPClient:     &http.Client{Transport: mockTransport},
	})
	if err == nil {
		t.Fatal("expected SHA-256 verification error, got nil")
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Fatal("corrupted file must never be committed to DestPath")
	}
}

func TestSprint1SafeCheckRedirectAndHTTPSOnlyAuth(t *testing.T) {
	// 1. Cleartext HTTP huggingface.co MUST NOT receive HF_TOKEN.
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://huggingface.co/model/file", nil)
	attachAuthIfHF(reqHTTP, "hf_secret_token")
	if reqHTTP.Header.Get("Authorization") != "" {
		t.Fatal("HF_TOKEN must never be attached over cleartext http://")
	}

	// 2. HTTPS huggingface.co DOES receive HF_TOKEN.
	reqHTTPS, _ := http.NewRequest(http.MethodGet, "https://huggingface.co/model/file", nil)
	attachAuthIfHF(reqHTTPS, "hf_secret_token")
	if reqHTTPS.Header.Get("Authorization") != "Bearer hf_secret_token" {
		t.Fatal("expected HF_TOKEN on https://huggingface.co")
	}

	// 3. HTTPS -> HTTP redirect downgrade MUST be blocked.
	viaOrig, _ := http.NewRequest(http.MethodGet, "https://seedvault.example/ws/test", nil)
	downgradeReq, _ := http.NewRequest(http.MethodGet, "http://cdn.example/file", nil)
	if err := SafeCheckRedirect(downgradeReq, []*http.Request{viaOrig}); err == nil {
		t.Fatal("expected HTTPS->HTTP redirect downgrade to be blocked")
	}

	// 4. Redirect from public origin to loopback/private/metadata IPs MUST be blocked.
	for _, bad := range []string{
		"https://127.0.0.1/admin",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.5/internal",
		"https://localhost/secret",
	} {
		r, _ := http.NewRequest(http.MethodGet, bad, nil)
		if err := SafeCheckRedirect(r, []*http.Request{viaOrig}); err == nil {
			t.Fatalf("expected SSRF redirect to %s to be blocked", bad)
		}
	}

	// 5. Redirect off huggingface.co MUST strip Authorization.
	cdnReq, _ := http.NewRequest(http.MethodGet, "https://cdn-lfs.example.net/blob", nil)
	cdnReq.Header.Set("Authorization", "Bearer hf_secret_token")
	if err := SafeCheckRedirect(cdnReq, []*http.Request{reqHTTPS}); err != nil {
		t.Fatalf("valid HTTPS CDN redirect failed: %v", err)
	}
	if cdnReq.Header.Get("Authorization") != "" {
		t.Fatal("Authorization header leaked across redirect to third-party CDN")
	}
}

// endless is a response body that never ends and counts what was read from it.
type endless struct{ read *atomic.Int64 }

func (e endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	e.read.Add(int64(len(p)))
	return len(p), nil
}
func (endless) Close() error { return nil }

// Regression: a webseed that streamed an endless body (or advertised a huge Content-Length) was
// written to disk in full before the SHA-256 check, so one hostile mirror could fill the disk.
func TestDownloadStopsAtExpectedSize(t *testing.T) {
	var read atomic.Int64
	hostile := rtFunc(func(r *http.Request) (*http.Response, error) {
		h := http.Header{}
		h.Set("Content-Length", strconv.FormatInt(10<<30, 10))
		if r.Method == http.MethodHead {
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: http.NoBody, Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: endless{&read}, Request: r}, nil
	})
	_, err := Download(context.Background(), Options{
		URLs:         []string{"https://evil.example/model.safetensors"},
		DestPath:     filepath.Join(t.TempDir(), "model.safetensors"),
		ExpectedSize: 4096,
		HTTPClient:   &http.Client{Transport: hostile},
	})
	if err == nil || !strings.Contains(err.Error(), "size mismatch") {
		t.Fatalf("expected a size mismatch error, got %v", err)
	}
	if got := read.Load(); got > 4096+1+64<<10 {
		t.Fatalf("read %d bytes from a 4096-byte file's endless body", got)
	}
}

func TestDownloadSkipsMirrorWithWrongLength(t *testing.T) {
	payload := bytes.Repeat([]byte("w"), 9000)
	sum := sha256.Sum256(payload)
	var wrongGets atomic.Int64
	transport := rtFunc(func(r *http.Request) (*http.Response, error) {
		body := payload
		if r.URL.Host == "wrong.example" {
			body = bytes.Repeat([]byte("z"), 50_000)
			if r.Method == http.MethodGet {
				wrongGets.Add(1)
			}
		}
		h := http.Header{}
		h.Set("Content-Length", strconv.Itoa(len(body)))
		if r.Method == http.MethodHead {
			return &http.Response{StatusCode: http.StatusOK, Header: h, Body: http.NoBody, Request: r}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
	})
	res, err := Download(context.Background(), Options{
		URLs:           []string{"https://wrong.example/f", "https://good.example/f"},
		DestPath:       filepath.Join(t.TempDir(), "f"),
		ExpectedSHA256: hex.EncodeToString(sum[:]),
		ExpectedSize:   int64(len(payload)),
		HTTPClient:     &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.BytesWritten != int64(len(payload)) || wrongGets.Load() != 0 {
		t.Fatalf("bytes=%d, GETs to the wrong-length mirror=%d", res.BytesWritten, wrongGets.Load())
	}
}
