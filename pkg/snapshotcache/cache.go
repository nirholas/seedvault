// Package snapshotcache caches and cryptographically verifies Seedvault's
// /api/v1/snapshot/catalog.jsonl locally so offline search, reverse file
// provenance lookup (`seedvault find`), and universal SHA-256 cross-seeding
// (`seedvault cross-seed`) operate fast without hammering clearnet gateways.
package snapshotcache

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/mirror"
	"github.com/nirholas/seedvault/pkg/tornet"
)

const (
	// DefaultMaxAge is how long a verified local catalog snapshot stays fresh before conditional ETag revalidation.
	DefaultMaxAge = 6 * time.Hour
	// MaxSnapshotBytes bounds untrusted HTTP snapshot downloads to prevent memory exhaustion.
	MaxSnapshotBytes = 128 << 20 // 128 MiB
)

// Options controls local catalog snapshot loading, verification, and refresh behavior.
type Options struct {
	APIURL              string
	CacheDir            string
	MaxAge              time.Duration
	ForceRefresh        bool
	OfflineOnly         bool
	TrustedWitnessesCSV string
	AllowUnverified     bool
	Client              *http.Client
}

// Meta records conditional HTTP cache state alongside the local snapshot file.
type Meta struct {
	ETag      string    `json:"etag,omitempty"`
	FetchedAt time.Time `json:"fetched_at"`
	SourceURL string    `json:"source_url,omitempty"`
}

// LoadInfo describes how the snapshot was obtained and verified.
type LoadInfo struct {
	FromCache       bool
	StaleFallback   bool
	NotModified     bool
	SourceURL       string
	CachePath       string
	FetchedAt       time.Time
	TotalEntries    int
	VerifiedEntries int
	RejectedEntries int
}

// FileRef points from a verified file size or SHA-256 back to its parent catalog entry.
type FileRef struct {
	Entry *catalog.Entry
	File  manifest.FileEntry
}

// FileIndex enables O(1) exact byte-size pre-filtering and exact SHA-256 reverse lookup
// across every cryptographically verified archive in the catalog.
type FileIndex struct {
	Entries  []catalog.Entry
	BySize   map[int64][]FileRef
	BySHA256 map[string][]FileRef
}

// DefaultCacheDir returns ~/.seedvault/cache (honoring SEEDVAULT_HOME).
func DefaultCacheDir() string {
	if env := strings.TrimSpace(os.Getenv("SEEDVAULT_HOME")); env != "" {
		return filepath.Join(env, "cache")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".seedvault", "cache")
	}
	return filepath.Join(os.TempDir(), "seedvault-cache")
}

// Load fetches or reads a cached /api/v1/snapshot/catalog.jsonl, verifies every verified
// entry against pinned/configured Ed25519 witness keys, and returns only valid entries.
func Load(ctx context.Context, opts Options) ([]catalog.Entry, LoadInfo, error) {
	apiBase := strings.TrimRight(strings.TrimSpace(opts.APIURL), "/")
	if apiBase == "" {
		apiBase = mirror.PrimaryURL
	}
	cacheDir := strings.TrimSpace(opts.CacheDir)
	if cacheDir == "" {
		cacheDir = DefaultCacheDir()
	}
	maxAge := opts.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}
	if strings.TrimSpace(opts.TrustedWitnessesCSV) != "" {
		if _, err := manifest.ParseTrustedWitnessKeysStrict(opts.TrustedWitnessesCSV); err != nil {
			return nil, LoadInfo{}, fmt.Errorf("invalid trusted witnesses: %w", err)
		}
	}
	trustedKeys, enforceWitness := manifest.ResolveTrustedWitnessKeys(apiBase, opts.TrustedWitnessesCSV)
	if opts.AllowUnverified {
		enforceWitness = false
	}

	snapPath := filepath.Join(cacheDir, "catalog-snapshot.jsonl")
	metaPath := filepath.Join(cacheDir, "catalog-snapshot.meta.json")

	var meta Meta
	hasLocal := false
	if rawMeta, err := os.ReadFile(metaPath); err == nil {
		_ = json.Unmarshal(rawMeta, &meta)
	}
	if fi, err := os.Stat(snapPath); err == nil && fi.Mode().IsRegular() && fi.Size() > 0 {
		hasLocal = true
		if meta.FetchedAt.IsZero() {
			meta.FetchedAt = fi.ModTime().UTC()
		}
	}

	// Fast path: fresh local cache (or explicit offline mode) for the same API origin.
	sameOrigin := meta.SourceURL == "" || strings.EqualFold(strings.TrimRight(meta.SourceURL, "/"), apiBase)
	if hasLocal && sameOrigin && (opts.OfflineOnly || (!opts.ForceRefresh && time.Since(meta.FetchedAt) < maxAge)) {
		raw, err := os.ReadFile(snapPath)
		if err == nil {
			entries, stats, perr := ParseAndVerify(raw, trustedKeys, enforceWitness)
			if perr == nil {
				return entries, LoadInfo{
					FromCache:       true,
					SourceURL:       meta.SourceURL,
					CachePath:       snapPath,
					FetchedAt:       meta.FetchedAt,
					TotalEntries:    stats.Total,
					VerifiedEntries: stats.Verified,
					RejectedEntries: stats.Rejected,
				}, nil
			}
		}
	}

	if opts.OfflineOnly {
		return nil, LoadInfo{CachePath: snapPath}, fmt.Errorf("no cached catalog snapshot found at %s (run online once to populate)", snapPath)
	}

	client := opts.Client
	if client == nil {
		client = tornet.NewHTTPClient(60 * time.Second)
	}
	headers := map[string]string{}
	if hasLocal && sameOrigin && meta.ETag != "" && !opts.ForceRefresh {
		headers["If-None-Match"] = meta.ETag
	}

	candidates := mirror.BuildCandidateList(apiBase, nil)
	resp, winner, err := mirror.GetWithHeadersFailover(ctx, client, candidates, "/api/v1/snapshot/catalog.jsonl", headers)
	if err != nil {
		if hasLocal {
			if raw, rerr := os.ReadFile(snapPath); rerr == nil {
				if entries, stats, perr := ParseAndVerify(raw, trustedKeys, enforceWitness); perr == nil {
					return entries, LoadInfo{
						FromCache:       true,
						StaleFallback:   true,
						SourceURL:       meta.SourceURL,
						CachePath:       snapPath,
						FetchedAt:       meta.FetchedAt,
						TotalEntries:    stats.Total,
						VerifiedEntries: stats.Verified,
						RejectedEntries: stats.Rejected,
					}, nil
				}
			}
		}
		return nil, LoadInfo{CachePath: snapPath}, fmt.Errorf("fetch catalog snapshot from %s: %w", apiBase, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && hasLocal {
		meta.FetchedAt = time.Now().UTC().Truncate(time.Second)
		if et := strings.TrimSpace(resp.Header.Get("ETag")); et != "" {
			meta.ETag = et
		}
		_ = writeMetaAtomic(metaPath, meta)
		raw, rerr := os.ReadFile(snapPath)
		if rerr != nil {
			return nil, LoadInfo{CachePath: snapPath}, fmt.Errorf("read cached snapshot after 304: %w", rerr)
		}
		entries, stats, perr := ParseAndVerify(raw, trustedKeys, enforceWitness)
		if perr != nil {
			return nil, LoadInfo{CachePath: snapPath}, perr
		}
		return entries, LoadInfo{
			FromCache:       true,
			NotModified:     true,
			SourceURL:       winner,
			CachePath:       snapPath,
			FetchedAt:       meta.FetchedAt,
			TotalEntries:    stats.Total,
			VerifiedEntries: stats.Verified,
			RejectedEntries: stats.Rejected,
		}, nil
	}

	if resp.StatusCode != http.StatusOK {
		if hasLocal {
			if raw, rerr := os.ReadFile(snapPath); rerr == nil {
				if entries, stats, perr := ParseAndVerify(raw, trustedKeys, enforceWitness); perr == nil {
					return entries, LoadInfo{
						FromCache:       true,
						StaleFallback:   true,
						SourceURL:       meta.SourceURL,
						CachePath:       snapPath,
						FetchedAt:       meta.FetchedAt,
						TotalEntries:    stats.Total,
						VerifiedEntries: stats.Verified,
						RejectedEntries: stats.Rejected,
					}, nil
				}
			}
		}
		return nil, LoadInfo{CachePath: snapPath}, fmt.Errorf("catalog snapshot HTTP %d from %s", resp.StatusCode, winner)
	}

	raw, err := readMaybeGzipBounded(resp.Body, MaxSnapshotBytes)
	if err != nil {
		return nil, LoadInfo{CachePath: snapPath}, fmt.Errorf("read catalog snapshot: %w", err)
	}

	entries, stats, err := ParseAndVerify(raw, trustedKeys, enforceWitness)
	if err != nil {
		return nil, LoadInfo{CachePath: snapPath}, err
	}
	if enforceWitness && stats.Verified == 0 && stats.Rejected > 0 {
		return nil, LoadInfo{
			CachePath:       snapPath,
			TotalEntries:    stats.Total,
			RejectedEntries: stats.Rejected,
		}, fmt.Errorf("snapshot from %s failed Ed25519 witness verification (%d entries rejected)", winner, stats.Rejected)
	}

	now := time.Now().UTC().Truncate(time.Second)
	if mkErr := os.MkdirAll(cacheDir, 0o700); mkErr == nil {
		_ = writeFileAtomic(snapPath, raw, 0o600)
		_ = writeMetaAtomic(metaPath, Meta{
			ETag:      strings.TrimSpace(resp.Header.Get("ETag")),
			FetchedAt: now,
			SourceURL: apiBase,
		})
	}

	return entries, LoadInfo{
		FromCache:       false,
		SourceURL:       winner,
		CachePath:       snapPath,
		FetchedAt:       now,
		TotalEntries:    stats.Total,
		VerifiedEntries: stats.Verified,
		RejectedEntries: stats.Rejected,
	}, nil
}

// ParseStats reports verification totals during JSONL snapshot decoding.
type ParseStats struct {
	Total    int
	Verified int
	Rejected int
}

// ParseAndVerify decodes an NDJSON catalog snapshot and enforces strict Ed25519 witness
// verification (rejecting invalid, tampered, small-order, or untrusted attestations).
func ParseAndVerify(raw []byte, trustedKeys map[string]bool, enforceWitness bool) ([]catalog.Entry, ParseStats, error) {
	var out []catalog.Entry
	var stats ParseStats

	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 256<<10), 16<<20)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var entry catalog.Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			stats.Rejected++
			continue
		}
		if strings.TrimSpace(entry.Manifest.RepoID) == "" {
			stats.Rejected++
			continue
		}
		stats.Total++
		if entry.Manifest.HasInvalidAttestation() {
			stats.Rejected++
			continue
		}
		if entry.HasTorrentBlob {
			if enforceWitness {
				if _, ok := entry.Manifest.VerifyTrustedWitness(trustedKeys); !ok {
					stats.Rejected++
					continue
				}
			}
			stats.Verified++
		}
		out = append(out, entry)
	}
	if err := scanner.Err(); err != nil {
		return nil, stats, fmt.Errorf("parse snapshot jsonl: %w", err)
	}
	return out, stats, nil
}

// BuildFileIndex indexes all cryptographically verified archive files by exact byte size
// and exact lowercase SHA-256 hex digest.
func BuildFileIndex(entries []catalog.Entry) *FileIndex {
	cp := make([]catalog.Entry, len(entries))
	copy(cp, entries)

	idx := &FileIndex{
		Entries:  cp,
		BySize:   make(map[int64][]FileRef),
		BySHA256: make(map[string][]FileRef),
	}
	for i := range idx.Entries {
		e := &idx.Entries[i]
		if !e.HasTorrentBlob || len(e.Manifest.Files) == 0 || !isHex64(e.Manifest.InfoHashV2) {
			continue
		}
		for _, f := range e.Manifest.Files {
			sha := strings.ToLower(strings.TrimSpace(f.SHA256))
			if f.SizeBytes <= 0 || !isHex64(sha) {
				continue
			}
			f.SHA256 = sha
			ref := FileRef{Entry: e, File: f}
			idx.BySize[f.SizeBytes] = append(idx.BySize[f.SizeBytes], ref)
			idx.BySHA256[sha] = append(idx.BySHA256[sha], ref)
		}
	}
	return idx
}

func readMaybeGzipBounded(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("snapshot exceeds %d byte safety limit", limit)
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("open gzip snapshot: %w", err)
		}
		defer gz.Close()
		unpacked, err := io.ReadAll(io.LimitReader(gz, limit+1))
		if err != nil {
			return nil, fmt.Errorf("decompress gzip snapshot: %w", err)
		}
		if int64(len(unpacked)) > limit {
			return nil, fmt.Errorf("decompressed snapshot exceeds %d byte safety limit", limit)
		}
		return unpacked, nil
	}
	return raw, nil
}

func writeMetaAtomic(path string, meta Meta) error {
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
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

func isHex64(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != 64 {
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
