// Package crossseed scans arbitrary local directories (PirateFace, ModelScope,
// LM Studio, Ollama/llama.cpp, ComfyUI, NAS archives, etc.), pre-filters by exact
// byte size against an Ed25519-verified Seedvault catalog snapshot, verifies SHA-256
// digests with a persistent (path, size, mtime) disk cache, and stages zero-copy
// symlink trees for immediate read-only P2P seeding.
package crossseed

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/anacrolix/torrent/metainfo"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

// DefaultMinAnchorBytes is the minimum byte size for a matched file to anchor a
// repository match on its own. Smaller files (e.g. LICENSE, config.json) only
// attach when co-located with an already-anchored weight/data file of the same repo.
const DefaultMinAnchorBytes int64 = 1 << 20 // 1 MiB

// ScanOptions configures directory scanning and safety guards.
type ScanOptions struct {
	Dirs           []string
	HashCachePath  string
	FollowSymlinks bool  // Default false: skips symlinks to prevent traversal loops/escapes
	MinAnchorBytes int64 // Default DefaultMinAnchorBytes (1 MiB)
	OnProgress     func(hashedFiles int, hashedBytes int64, currentPath string)
}

// MatchedFile pairs a verified manifest relative path with its local absolute path.
type MatchedFile struct {
	ManifestPath string `json:"manifest_path"`
	LocalPath    string `json:"local_path"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256       string `json:"sha256"`
}

// RepoMatch describes one verified catalog repository matched on local disk.
type RepoMatch struct {
	Entry           catalog.Entry `json:"-"`
	RepoID          string        `json:"repo_id"`
	RepoType        string        `json:"repo_type"`
	Subset          string        `json:"subset,omitempty"`
	Revision        string        `json:"revision"`
	InfoHashV1      string        `json:"infohash_v1,omitempty"`
	InfoHashV2      string        `json:"infohash_v2"`
	MatchedFiles    []MatchedFile `json:"matched_files"`
	MatchedBytes    int64         `json:"matched_bytes"`
	TotalFiles      int           `json:"total_files"`
	TotalBytes      int64         `json:"total_bytes"`
	FullMatch       bool          `json:"full_match"`
	CoveredSliceIDs []string      `json:"covered_slice_ids,omitempty"`
}

// ScanStats summarizes a cross-seed directory scan.
type ScanStats struct {
	FilesVisited   int   `json:"files_visited"`
	SizeCandidates int   `json:"size_candidates"`
	FilesHashed    int   `json:"files_hashed"`
	CacheHits      int   `json:"cache_hits"`
	BytesHashed    int64 `json:"bytes_hashed"`
	MatchedRepos   int   `json:"matched_repos"`
	FullRepos      int   `json:"full_repos"`
	MatchedBytes   int64 `json:"matched_bytes"`
}

// ScanResult combines all verified matches and scan telemetry.
type ScanResult struct {
	Matches []RepoMatch `json:"matches"`
	Stats   ScanStats   `json:"stats"`
}

type cachedFileHash struct {
	Size    int64  `json:"size"`
	ModUnix int64  `json:"mod_unix"`
	SHA256  string `json:"sha256"`
}

type localFileRecord struct {
	absPath string
	size    int64
	sha256  string
}

// Scan walks opts.Dirs, pre-filters regular files by exact byte size against idx,
// verifies SHA-256 digests, enforces the anchor guard to prevent tiny-file collisions,
// and returns verified full and partial repository matches.
func Scan(idx *snapshotcache.FileIndex, opts ScanOptions) (*ScanResult, error) {
	if idx == nil {
		return nil, fmt.Errorf("crossseed: file index is required")
	}
	if len(opts.Dirs) == 0 {
		return nil, fmt.Errorf("crossseed: at least one directory is required")
	}
	minAnchor := opts.MinAnchorBytes
	if minAnchor <= 0 {
		minAnchor = DefaultMinAnchorBytes
	}

	hashCache := loadHashCache(opts.HashCachePath)
	cacheDirty := false

	res := &ScanResult{}
	seenPaths := make(map[string]bool)
	visitedDirs := make(map[string]bool)

	var matchedLocal []localFileRecord

	var walkRoot func(root string) error
	walkRoot = func(root string) error {
		absRoot, err := filepath.Abs(expandHome(root))
		if err != nil {
			return err
		}
		fi, err := os.Stat(absRoot)
		if err != nil {
			return fmt.Errorf("stat %s: %w", root, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", root)
		}
		realRoot, err := filepath.EvalSymlinks(absRoot)
		if err != nil {
			realRoot = absRoot
		}
		if visitedDirs[realRoot] {
			return nil
		}
		visitedDirs[realRoot] = true

		return filepath.WalkDir(absRoot, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				// Skip unreadable files/dirs gracefully instead of aborting a multi-TB NAS scan.
				return nil
			}
			if path == absRoot {
				return nil
			}
			// Skip internal Seedvault staging directories to avoid self-matching our own symlink trees.
			baseName := d.Name()
			if d.IsDir() && (baseName == ".seedvault" || baseName == "seed-links" || baseName == ".git") {
				return filepath.SkipDir
			}

			isSymlink := d.Type()&os.ModeSymlink != 0
			if isSymlink && !opts.FollowSymlinks {
				return nil
			}

			var info os.FileInfo
			if isSymlink {
				st, err := os.Stat(path)
				if err != nil {
					return nil
				}
				if st.IsDir() {
					return walkRoot(path)
				}
				info = st
			} else {
				if d.IsDir() {
					return nil
				}
				if !d.Type().IsRegular() {
					return nil
				}
				st, err := d.Info()
				if err != nil {
					return nil
				}
				info = st
			}

			if !info.Mode().IsRegular() || info.Size() <= 0 {
				return nil
			}
			res.Stats.FilesVisited++

			// Exact byte-size pre-filter: skip hashing unless a verified catalog entry has this exact size.
			if len(idx.BySize[info.Size()]) == 0 {
				return nil
			}
			res.Stats.SizeCandidates++

			absPath, err := filepath.Abs(path)
			if err != nil {
				absPath = path
			}
			dedupPath := absPath
			if isSymlink {
				if real, rerr := filepath.EvalSymlinks(absPath); rerr == nil {
					dedupPath = real
				}
			}
			if seenPaths[dedupPath] {
				return nil
			}
			seenPaths[dedupPath] = true

			modUnix := info.ModTime().UnixNano()
			var sha string
			if cached, ok := hashCache[absPath]; ok && cached.Size == info.Size() && cached.ModUnix == modUnix && len(cached.SHA256) == 64 {
				sha = cached.SHA256
				res.Stats.CacheHits++
			} else {
				if opts.OnProgress != nil {
					opts.OnProgress(res.Stats.FilesHashed+1, res.Stats.BytesHashed, absPath)
				}
				h, herr := hashRegularFile(absPath)
				if herr != nil {
					return nil
				}
				sha = h
				res.Stats.FilesHashed++
				res.Stats.BytesHashed += info.Size()
				hashCache[absPath] = cachedFileHash{
					Size:    info.Size(),
					ModUnix: modUnix,
					SHA256:  sha,
				}
				cacheDirty = true
			}

			if len(idx.BySHA256[sha]) > 0 {
				matchedLocal = append(matchedLocal, localFileRecord{
					absPath: absPath,
					size:    info.Size(),
					sha256:  sha,
				})
			}
			return nil
		})
	}

	for _, dir := range opts.Dirs {
		if strings.TrimSpace(dir) == "" {
			continue
		}
		if err := walkRoot(dir); err != nil {
			return nil, err
		}
	}

	if cacheDirty && strings.TrimSpace(opts.HashCachePath) != "" {
		_ = saveHashCache(opts.HashCachePath, hashCache)
	}

	// Pass 1: Anchor repositories using files >= minAnchor (or repos whose total size < minAnchor
	// where the largest file in that repo matches), recording inferred repo root directories.
	type repoAcc struct {
		entry      *catalog.Entry
		anchorDirs map[string]bool
		byRelPath  map[string]MatchedFile
	}
	byRepo := make(map[string]*repoAcc)

	ensureAcc := func(e *catalog.Entry) *repoAcc {
		ih := strings.ToLower(strings.TrimSpace(e.Manifest.InfoHashV2))
		acc, ok := byRepo[ih]
		if !ok {
			acc = &repoAcc{
				entry:      e,
				anchorDirs: make(map[string]bool),
				byRelPath:  make(map[string]MatchedFile),
			}
			byRepo[ih] = acc
		}
		return acc
	}

	// Track which repos have small total size (e.g. unit-test fixtures or tiny adapter repos < minAnchor)
	// so their largest file can still act as an anchor if it uniquely identifies the repo.
	for _, lf := range matchedLocal {
		refs := idx.BySHA256[lf.sha256]
		for _, ref := range refs {
			if ref.File.SizeBytes != lf.size {
				continue
			}
			isAnchor := (lf.size >= minAnchor && !isSharedTokenizerOrMetadata(ref.File.Path, lf.size)) ||
				(ref.Entry.Manifest.TotalSizeBytes < minAnchor && len(refs) == 1)
			if !isAnchor {
				continue
			}
			acc := ensureAcc(ref.Entry)
			rel := normalizeRel(ref.File.Path)
			if _, exists := acc.byRelPath[rel]; !exists {
				acc.byRelPath[rel] = MatchedFile{
					ManifestPath: rel,
					LocalPath:    lf.absPath,
					SizeBytes:    lf.size,
					SHA256:       lf.sha256,
				}
			}
			if rootDir := inferLocalRepoRoot(lf.absPath, rel); rootDir != "" {
				acc.anchorDirs[rootDir] = true
			}
		}
	}

	// Pass 2: Attach co-located small files (< minAnchor, such as config.json / tokenizer.json / README.md)
	// strictly when they reside inside an already-anchored repository root directory.
	for _, lf := range matchedLocal {
		refs := idx.BySHA256[lf.sha256]
		for _, ref := range refs {
			if ref.File.SizeBytes != lf.size {
				continue
			}
			ih := strings.ToLower(strings.TrimSpace(ref.Entry.Manifest.InfoHashV2))
			acc, anchored := byRepo[ih]
			if !anchored {
				continue
			}
			rel := normalizeRel(ref.File.Path)
			if _, exists := acc.byRelPath[rel]; exists {
				continue
			}
			localRoot := inferLocalRepoRoot(lf.absPath, rel)
			if localRoot == "" || !acc.anchorDirs[localRoot] {
				continue
			}
			acc.byRelPath[rel] = MatchedFile{
				ManifestPath: rel,
				LocalPath:    lf.absPath,
				SizeBytes:    lf.size,
				SHA256:       lf.sha256,
			}
		}
	}

	// Finalize verified RepoMatch objects with honest full-match and covered-slice computation.
	matches := make([]RepoMatch, 0, len(byRepo))
	for _, acc := range byRepo {
		if len(acc.byRelPath) == 0 {
			continue
		}
		files := make([]MatchedFile, 0, len(acc.byRelPath))
		matchedPaths := make(map[string]bool, len(acc.byRelPath))
		var matchedBytes int64
		for _, mf := range acc.byRelPath {
			files = append(files, mf)
			matchedPaths[mf.ManifestPath] = true
			matchedBytes += mf.SizeBytes
		}
		sort.Slice(files, func(i, j int) bool {
			return files[i].ManifestPath < files[j].ManifestPath
		})

		m := acc.entry.Manifest
		nonEmptyTotal := 0
		var emptyPaths []string
		for _, mf := range m.Files {
			if mf.SizeBytes > 0 {
				nonEmptyTotal++
			} else if p := normalizeRel(mf.Path); p != "" {
				emptyPaths = append(emptyPaths, p)
			}
		}
		fullMatch := nonEmptyTotal > 0 && len(files) >= nonEmptyTotal
		if fullMatch && len(emptyPaths) > 0 {
			// Include 0-byte manifest files (e.g. empty __init__.py / .gitkeep) as synthetic
			// empty placeholders so StageMatch + SeedExistingLocal verify 100% of manifest files.
			for _, ep := range emptyPaths {
				if !matchedPaths[ep] {
					files = append(files, MatchedFile{
						ManifestPath: ep,
						LocalPath:    "",
						SizeBytes:    0,
					})
					matchedPaths[ep] = true
				}
			}
			sort.Slice(files, func(i, j int) bool {
				return files[i].ManifestPath < files[j].ManifestPath
			})
		}
		var coveredSlices []string
		if !fullMatch && len(m.Files) > 0 {
			slices, _ := catalog.ComputeSlices(m.Files)
			for _, sl := range slices {
				allCovered := true
				for idx := sl.FileStart; idx < sl.FileEnd && idx < len(m.Files); idx++ {
					if m.Files[idx].SizeBytes <= 0 {
						continue
					}
					p := normalizeRel(m.Files[idx].Path)
					if !matchedPaths[p] {
						allCovered = false
						break
					}
				}
				if allCovered {
					coveredSlices = append(coveredSlices, sl.SliceID)
				}
			}
		}

		rm := RepoMatch{
			Entry:           *acc.entry,
			RepoID:          m.RepoID,
			RepoType:        m.RepoType,
			Subset:          m.Subset,
			Revision:        m.Revision,
			InfoHashV1:      strings.ToLower(strings.TrimSpace(m.InfoHashV1)),
			InfoHashV2:      strings.ToLower(strings.TrimSpace(m.InfoHashV2)),
			MatchedFiles:    files,
			MatchedBytes:    matchedBytes,
			TotalFiles:      len(m.Files),
			TotalBytes:      m.TotalSizeBytes,
			FullMatch:       fullMatch,
			CoveredSliceIDs: coveredSlices,
		}
		matches = append(matches, rm)
		res.Stats.MatchedBytes += matchedBytes
		if fullMatch {
			res.Stats.FullRepos++
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		if matches[i].FullMatch != matches[j].FullMatch {
			return matches[i].FullMatch
		}
		if matches[i].MatchedBytes != matches[j].MatchedBytes {
			return matches[i].MatchedBytes > matches[j].MatchedBytes
		}
		return matches[i].RepoID < matches[j].RepoID
	})
	res.Matches = matches
	res.Stats.MatchedRepos = len(matches)
	return res, nil
}

// StageMatch builds a zero-copy symlink tree under <stageBaseDir>/<torrentName>/ for every
// matched file (falling back to hardlinks on platforms restricting symlinks).
// It enforces strict path containment so untrusted manifest paths can never escape stageBaseDir.
func StageMatch(stageBaseDir, torrentName string, files []MatchedFile) (string, error) {
	if torrentName == "" || strings.Contains(torrentName, "..") || strings.ContainsAny(torrentName, `/\`) {
		return "", fmt.Errorf("crossseed: unsafe torrent name %q", torrentName)
	}
	absBase, err := filepath.Abs(stageBaseDir)
	if err != nil {
		return "", err
	}
	linkRoot := filepath.Join(absBase, torrentName)
	if err := os.MkdirAll(linkRoot, 0o755); err != nil {
		return "", err
	}

	for _, mf := range files {
		dst, err := safeJoinUnder(linkRoot, mf.ManifestPath)
		if err != nil {
			return "", fmt.Errorf("crossseed: unsafe manifest path %q: %w", mf.ManifestPath, err)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return "", err
		}
		if mf.SizeBytes == 0 && strings.TrimSpace(mf.LocalPath) == "" {
			_ = os.Remove(dst)
			if err := os.WriteFile(dst, nil, 0o644); err != nil {
				return "", fmt.Errorf("crossseed: create empty file %s: %w", dst, err)
			}
			continue
		}
		src, err := filepath.Abs(mf.LocalPath)
		if err != nil {
			return "", err
		}
		if fi, err := os.Stat(src); err != nil || !fi.Mode().IsRegular() {
			return "", fmt.Errorf("crossseed: missing regular file %s", src)
		}
		_ = os.Remove(dst)
		if err := os.Symlink(src, dst); err != nil {
			if linkErr := os.Link(src, dst); linkErr != nil {
				return "", fmt.Errorf("crossseed: symlink %s -> %s: %w", dst, src, err)
			}
		}
	}
	return linkRoot, nil
}

// StagePadFiles creates zero-block sparse BEP-47 .pad/<len> files under linkRoot for any
// matched file whose trailing boundary piece overlaps padding, ensuring v1 piece verification
// succeeds cleanly for partial cross-seeded torrents without consuming disk blocks.
func StagePadFiles(linkRoot string, m manifest.Manifest, matched []MatchedFile) error {
	if m.PieceLength <= 0 || len(m.Files) == 0 {
		return nil
	}
	matchedSet := make(map[string]bool, len(matched))
	for _, mf := range matched {
		matchedSet[normalizeRel(mf.ManifestPath)] = true
	}
	sorted := make([]manifest.FileEntry, len(m.Files))
	copy(sorted, m.Files)
	sort.Slice(sorted, func(i, j int) bool {
		return torrentpack.CompareCanonicalPaths(normalizeRel(sorted[i].Path), normalizeRel(sorted[j].Path)) < 0
	})
	lastNonEmpty := -1
	for i, f := range sorted {
		if f.SizeBytes > 0 {
			lastNonEmpty = i
		}
	}
	padDir := filepath.Join(linkRoot, ".pad")
	for i, f := range sorted {
		if i >= lastNonEmpty || f.SizeBytes <= 0 {
			continue
		}
		if !matchedSet[normalizeRel(f.Path)] {
			continue
		}
		rem := f.SizeBytes % m.PieceLength
		if rem == 0 {
			continue
		}
		padLen := m.PieceLength - rem
		if err := os.MkdirAll(padDir, 0o755); err != nil {
			return err
		}
		padPath := filepath.Join(padDir, fmt.Sprintf("%d", padLen))
		if fi, err := os.Stat(padPath); err == nil && fi.Size() == padLen {
			continue
		}
		pf, err := os.OpenFile(padPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
		if err != nil {
			return err
		}
		if err := pf.Truncate(padLen); err != nil {
			_ = pf.Close()
			return err
		}
		if err := pf.Close(); err != nil {
			return err
		}
	}
	return nil
}

// StagePadFilesFromTorrent materializes zero-block sparse BEP-47 .pad/<len> files
// referenced in a canonical .torrent blob (for daemon restarts when only the .torrent is cached).
func StagePadFilesFromTorrent(linkRoot string, torrentBytes []byte) error {
	mi, err := metainfo.Load(bytes.NewReader(torrentBytes))
	if err != nil {
		return err
	}
	info, err := mi.UnmarshalInfo()
	if err != nil {
		return err
	}
	padDir := filepath.Join(linkRoot, ".pad")
	for _, f := range info.UpvertedFiles() {
		if len(f.Path) == 2 && f.Path[0] == ".pad" && f.Length > 0 && f.Length <= info.PieceLength {
			if err := os.MkdirAll(padDir, 0o755); err != nil {
				return err
			}
			padPath := filepath.Join(padDir, fmt.Sprintf("%d", f.Length))
			if fi, err := os.Stat(padPath); err == nil && fi.Size() == f.Length {
				continue
			}
			pf, err := os.OpenFile(padPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
			if err != nil {
				return err
			}
			if err := pf.Truncate(f.Length); err != nil {
				_ = pf.Close()
				return err
			}
			if err := pf.Close(); err != nil {
				return err
			}
		}
	}
	return nil
}

func inferLocalRepoRoot(localAbsPath, manifestRelPath string) string {
	dir := filepath.Dir(localAbsPath)
	relDir := filepath.Dir(filepath.FromSlash(normalizeRel(manifestRelPath)))
	if relDir == "." || relDir == "" {
		return dir
	}
	// Walk upward matching trailing directory segments of manifestRelPath (e.g. "data/train/000.parquet").
	parts := strings.Split(filepath.ToSlash(relDir), "/")
	cur := dir
	for i := len(parts) - 1; i >= 0; i-- {
		if filepath.Base(cur) != parts[i] {
			// Still fall back to the immediate parent dir for flat folders (e.g. LM Studio/Ollama blobs).
			return dir
		}
		cur = filepath.Dir(cur)
	}
	return cur
}

func normalizeRel(p string) string {
	return strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(p)), "/")
}

// isSharedTokenizerOrMetadata returns true for files that are commonly byte-identical
// across dozens or hundreds of models in the same architecture family (e.g., Qwen3's
// 11.4 MB tokenizer.json, 2.8 MB vocab.json, 1.7 MB merges.txt, sentencepiece .model,
// configs, and docs). These files are still attached in Pass 2 when co-located with a
// real weight/dataset anchor, so complete repos match 100%, without spuriously matching
// unrelated family siblings.
func isSharedTokenizerOrMetadata(relPath string, sizeBytes int64) bool {
	base := strings.ToLower(path.Base(normalizeRel(relPath)))
	switch base {
	case "tokenizer.json", "vocab.json", "merges.txt", "tokenizer.model",
		"spiece.model", "sentencepiece.bpe.model", "tiktoken.model",
		"vocab.txt", "added_tokens.json", "special_tokens_map.json",
		"tokenizer_config.json", "config.json", "generation_config.json",
		"preprocessor_config.json", "chat_template.jinja",
		"readme.md", "license", "license.txt", "license.md", ".gitattributes":
		return true
	}
	if sizeBytes < 50<<20 {
		switch strings.ToLower(path.Ext(base)) {
		case ".json", ".txt", ".md", ".yaml", ".yml", ".cfg", ".ini", ".toml", ".jinja", ".py", ".tiktoken", ".bpe":
			return true
		}
	}
	return false
}

func safeJoinUnder(baseDir, relPath string) (string, error) {
	if strings.ContainsRune(relPath, 0) {
		return "", fmt.Errorf("nul byte in path")
	}
	raw := strings.ReplaceAll(relPath, "\\", "/")
	if strings.HasPrefix(raw, "/") || (len(raw) >= 2 && raw[1] == ':') {
		return "", fmt.Errorf("absolute path not allowed")
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("parent traversal not allowed")
		}
	}
	absBase, err := filepath.Abs(baseDir)
	if err != nil {
		return "", err
	}
	joined := filepath.Clean(filepath.Join(absBase, filepath.FromSlash(raw)))
	if joined == absBase || !strings.HasPrefix(joined, absBase+string(filepath.Separator)) {
		return "", fmt.Errorf("path escapes base directory")
	}
	return joined, nil
}

func hashRegularFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	buf := make([]byte, 256<<10)
	if _, err := io.CopyBuffer(h, f, buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func loadHashCache(path string) map[string]cachedFileHash {
	out := make(map[string]cachedFileHash)
	if strings.TrimSpace(path) == "" {
		return out
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	return out
}

func saveHashCache(path string, m map[string]cachedFileHash) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".hashcache-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(raw); err != nil {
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

func expandHome(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// DefaultHashCachePath returns ~/.seedvault/cross-seed-cache.json (honoring SEEDVAULT_HOME).
func DefaultHashCachePath() string {
	if env := strings.TrimSpace(os.Getenv("SEEDVAULT_HOME")); env != "" {
		return filepath.Join(env, "cross-seed-cache.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".seedvault", "cross-seed-cache.json")
	}
	return filepath.Join(os.TempDir(), "seedvault-cross-seed-cache.json")
}

// DiscoveredSource describes an existing local AI weight directory found by --auto.
type DiscoveredSource struct {
	Label string
	Path  string
}

// DiscoverDefaultModelDirs returns existing, deduplicated local AI model cache directories
// across standard ML ecosystems (Hugging Face, ModelScope, LM Studio, Ollama, llama.cpp, ComfyUI).
// It intentionally NEVER scans personal folders like ~/Documents or ~/Downloads unless explicitly passed.
func DiscoverDefaultModelDirs() []DiscoveredSource {
	home, _ := os.UserHomeDir()
	type cand struct {
		label string
		path  string
	}
	var candidates []cand
	add := func(label, p string) {
		if strings.TrimSpace(p) != "" {
			candidates = append(candidates, cand{label: label, path: p})
		}
	}

	if env := strings.TrimSpace(os.Getenv("HF_HUB_CACHE")); env != "" {
		add("Hugging Face Hub", env)
	} else if env := strings.TrimSpace(os.Getenv("HF_HOME")); env != "" {
		add("Hugging Face Hub", filepath.Join(env, "hub"))
	} else if home != "" {
		add("Hugging Face Hub", filepath.Join(home, ".cache", "huggingface", "hub"))
	}

	if env := strings.TrimSpace(os.Getenv("MODELSCOPE_CACHE")); env != "" {
		add("ModelScope Hub", env)
	} else if home != "" {
		add("ModelScope Hub", filepath.Join(home, ".cache", "modelscope", "hub"))
	}

	if home != "" {
		add("LM Studio", filepath.Join(home, ".cache", "lm-studio", "models"))
		add("LM Studio", filepath.Join(home, ".lmstudio", "models"))
	}

	if env := strings.TrimSpace(os.Getenv("OLLAMA_MODELS")); env != "" {
		add("Ollama Blobs", filepath.Join(env, "blobs"))
	} else if home != "" {
		add("Ollama Blobs", filepath.Join(home, ".ollama", "models", "blobs"))
	}

	if home != "" {
		add("llama.cpp Cache", filepath.Join(home, "Library", "Caches", "llama.cpp"))
		add("llama.cpp Cache", filepath.Join(home, ".cache", "llama.cpp"))
		add("ComfyUI Models", filepath.Join(home, "ComfyUI", "models"))
		add("ComfyUI Models", filepath.Join(home, "comfyui", "models"))
	}

	seen := make(map[string]bool)
	var out []DiscoveredSource
	for _, c := range candidates {
		abs, err := filepath.Abs(c.path)
		if err != nil {
			continue
		}
		fi, err := os.Stat(abs)
		if err != nil || !fi.IsDir() {
			continue
		}
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			real = abs
		}
		if seen[real] {
			continue
		}
		seen[real] = true
		out = append(out, DiscoveredSource{Label: c.label, Path: abs})
	}
	return out
}

// FormatMatchSummary returns a concise human-readable line summarizing match completeness.
func FormatMatchSummary(rm RepoMatch) string {
	pct := 0.0
	if rm.TotalBytes > 0 {
		pct = float64(rm.MatchedBytes) * 100 / float64(rm.TotalBytes)
	}
	if rm.FullMatch {
		return fmt.Sprintf("FULL MATCH (100%%, %d/%d files)", len(rm.MatchedFiles), rm.TotalFiles)
	}
	if len(rm.CoveredSliceIDs) > 0 {
		return fmt.Sprintf("PARTIAL SLICE MATCH (%.1f%%, %d/%d files, %d complete slice(s))",
			pct, len(rm.MatchedFiles), rm.TotalFiles, len(rm.CoveredSliceIDs))
	}
	return fmt.Sprintf("PARTIAL FILE MATCH (%.1f%%, %d/%d files — seeds verified pieces to BitTorrent peers)",
		pct, len(rm.MatchedFiles), rm.TotalFiles)
}

// WaitUntilReady polls SeedExistingLocal verification up to timeout (useful for tests/CLI).
var _ = time.Second
