package pow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nirholas/seedvault/pkg/manifest"
)

// LocalArchive is an archive the miner holds (fully or partly) on local disk.
type LocalArchive struct {
	Manifest   *manifest.Manifest
	Layout     *ArchiveLayout
	Torrent    *TorrentMeta
	Root       string        // directory containing the archive's files
	files      []*os.File    // aligned with Layout.Files; nil = not held
	bad        []atomic.Bool // file unreadable
	badPieces  sync.Map      // pieceKey -> struct{}: local data failed verification
	heldBlocks int64
}

// pieceKey identifies one piece of one file. A piece that fails verification (for example
// a not-yet-downloaded region of a sparse file a seeder is still filling) is excluded on
// its own, so the rest of the file keeps mining.
func pieceKey(file int, piece int64) uint64 { return uint64(file)<<40 | uint64(piece) }

// HeldBlocks is the number of leaves the miner can read for this archive.
func (a *LocalArchive) HeldBlocks() int64 { return a.heldBlocks }

// Close releases open file handles.
func (a *LocalArchive) Close() {
	for _, f := range a.files {
		if f != nil {
			_ = f.Close()
		}
	}
}

// OpenLocalArchive finds an archive's files under any of dirs and opens every file whose
// size matches the manifest. Each directory is searched for <dir>/<torrent name>/,
// <dir>/swarm/<torrent name>/ (seedvault-seeder layout) and <dir>/ itself. Files of more
// than one piece must also have a piece layer that folds to the signed pieces root.
func OpenLocalArchive(m *manifest.Manifest, torrentRaw []byte, dirs []string) (*LocalArchive, error) {
	lay, err := LayoutFromManifest(m)
	if err != nil {
		return nil, err
	}
	meta, err := ParseTorrent(torrentRaw, m.InfoHashV2)
	if err != nil {
		return nil, err
	}
	best := &LocalArchive{Manifest: m, Layout: lay, Torrent: meta}
	for _, dir := range dirs {
		for _, root := range []string{filepath.Join(dir, meta.Name), filepath.Join(dir, "swarm", meta.Name), dir} {
			cand := &LocalArchive{Manifest: m, Layout: lay, Torrent: meta, Root: root,
				files: make([]*os.File, len(lay.Files)), bad: make([]atomic.Bool, len(lay.Files))}
			for i, f := range lay.Files {
				if f.Size > lay.PieceLength {
					layer, ok := meta.PieceLayers[f.PiecesRoot]
					if !ok || CheckPieceLayer(layer, f.PiecesRoot, f.Size, lay.PieceLength) != nil {
						continue
					}
				}
				p, err := safeJoin(root, f.Path)
				if err != nil {
					continue
				}
				st, err := os.Stat(p)
				if err != nil || !st.Mode().IsRegular() || st.Size() != f.Size {
					continue
				}
				fh, err := os.Open(p)
				if err != nil {
					continue
				}
				cand.files[i] = fh
				cand.heldBlocks += f.Blocks
			}
			if cand.heldBlocks > best.heldBlocks {
				best.Close()
				best = cand
			} else {
				cand.Close()
			}
		}
	}
	return best, nil
}

// safeJoin joins a manifest path under root, refusing anything that escapes root.
func safeJoin(root, rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(rel))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("pow: unsafe path %q", rel)
	}
	return filepath.Join(root, clean), nil
}

// Miner searches for solutions using locally held archive data.
type Miner struct {
	Key      ed25519.PrivateKey
	Payout   string
	Threads  int
	Archives map[string]*LocalArchive // keyed by lowercase infohash_v2
	Logf     func(format string, args ...any)
}

// MineStats summarizes one mining run.
type MineStats struct {
	Attempts  uint64 // attempts whose block was held and hashed
	Skipped   uint64 // attempts abandoned because the block isn't held locally
	Solutions uint64
	Elapsed   time.Duration
}

// Coverage returns how many of the challenge's recall blocks the miner holds. The
// expected solution rate is proportional to held/total.
func (m *Miner) Coverage(ch *Challenge) (held, total int64) {
	for _, r := range ch.Recall {
		if a := m.Archives[strings.ToLower(r.InfoHashV2)]; a != nil && a.Layout.Blocks == r.Blocks {
			held += a.heldBlocks
		}
	}
	return held, ch.TotalBlocks
}

// Mine runs until ctx ends (typically at the epoch boundary). Each verified solution is
// passed to found; returning false stops mining.
func (m *Miner) Mine(ctx context.Context, ch *Challenge, found func(*Solution) bool) (MineStats, error) {
	seed, target, prefix, err := ParseChallengeParams(ch)
	if err != nil {
		return MineStats{}, err
	}
	if len(m.Key) != ed25519.PrivateKeySize {
		return MineStats{}, errors.New("pow: miner key missing")
	}
	if len(m.Payout) > MaxPayoutLen {
		return MineStats{}, errors.New("pow: payout address too long")
	}
	logf := m.Logf
	if logf == nil {
		logf = log.Printf
	}
	byRecall := make([]*LocalArchive, len(ch.Recall))
	for i, r := range ch.Recall {
		if a := m.Archives[strings.ToLower(r.InfoHashV2)]; a != nil && a.Layout.Blocks == r.Blocks && a.heldBlocks > 0 {
			byRecall[i] = a
		}
	}
	if held, _ := m.Coverage(ch); held == 0 {
		return MineStats{}, errors.New("pow: none of this epoch's recall archives are held locally; seed or pull some of them first")
	}
	lookup := func(ih string) (*manifest.Manifest, bool) {
		if a := m.Archives[strings.ToLower(ih)]; a != nil {
			return a.Manifest, true
		}
		return nil, false
	}

	pub := m.Key.Public().(ed25519.PublicKey)
	targetB := TargetBytes(target)
	threads := m.Threads
	if threads <= 0 {
		threads = 1
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var attempts, skipped, solutions atomic.Uint64
	var foundMu sync.Mutex
	stopped := false // guarded by foundMu
	start := time.Now()
	var wg sync.WaitGroup
	for t := 0; t < threads; t++ {
		var startNonce [8]byte
		if _, err := rand.Read(startNonce[:]); err != nil {
			return MineStats{}, err
		}
		wg.Add(1)
		go func(nonce uint64) {
			defer wg.Done()
			buf := make([]byte, BlockSize)
			var localAttempts, localSkipped uint64
			flush := func() {
				attempts.Add(localAttempts)
				skipped.Add(localSkipped)
				localAttempts, localSkipped = 0, 0
			}
			defer flush()
			for i := 0; ; i++ {
				if i&1023 == 0 {
					flush()
					if runCtx.Err() != nil {
						return
					}
				}
				nonce++
				h0 := AttemptHash(seed, pub, nonce)
				ri, local := LocateGlobal(ch.Recall, prefix, RecallIndex(h0, ch.TotalBlocks))
				a := byRecall[ri]
				if a == nil {
					localSkipped++
					continue
				}
				fi, leaf, err := a.Layout.Locate(local)
				if err != nil || a.files[fi] == nil || a.bad[fi].Load() {
					localSkipped++
					continue
				}
				pk := pieceKey(fi, leaf*BlockSize/a.Layout.PieceLength)
				if _, isBad := a.badPieces.Load(pk); isBad {
					localSkipped++
					continue
				}
				f := &a.Layout.Files[fi]
				n := BlockLength(f.Size, leaf)
				if _, err := a.files[fi].ReadAt(buf[:n], leaf*BlockSize); err != nil {
					a.bad[fi].Store(true)
					logf("[seedvault-miner] read error on %s, excluding it: %v", f.Path, err)
					continue
				}
				localAttempts++
				h1 := SolutionHash(h0, buf[:n])
				if bytes.Compare(h1[:], targetB[:]) >= 0 {
					continue
				}
				sol, err := m.buildSolution(ch, seed, a, fi, leaf, nonce, h1)
				if err == nil {
					_, err = Verify(ch, sol, lookup)
				}
				if err != nil {
					// Local data disagrees with the signed manifest: never submit it.
					a.badPieces.Store(pk, struct{}{})
					logf("[seedvault-miner] local copy of %s piece %d failed verification, excluding that piece: %v", f.Path, leaf*BlockSize/a.Layout.PieceLength, err)
					continue
				}
				// Report under one lock, and never after a callback asked to stop or the
				// epoch ended: another thread may have been waiting with its own solution.
				foundMu.Lock()
				if stopped || runCtx.Err() != nil {
					foundMu.Unlock()
					return
				}
				solutions.Add(1)
				if !found(sol) {
					stopped = true
					cancel()
				}
				stop := stopped
				foundMu.Unlock()
				if stop {
					return
				}
			}
		}(binary.BigEndian.Uint64(startNonce[:]))
	}
	wg.Wait()
	return MineStats{Attempts: attempts.Load(), Skipped: skipped.Load(), Solutions: solutions.Load(), Elapsed: time.Since(start)}, nil
}

func (m *Miner) buildSolution(ch *Challenge, seed [32]byte, a *LocalArchive, fi int, leaf int64, nonce uint64, h1 [32]byte) (*Solution, error) {
	f := &a.Layout.Files[fi]
	var layer []byte
	if f.Size > a.Layout.PieceLength {
		layer = a.Torrent.PieceLayers[f.PiecesRoot]
	}
	block, path, err := BuildProof(a.files[fi], f.Size, a.Layout.PieceLength, leaf, layer)
	if err != nil {
		return nil, err
	}
	proof := make([]string, len(path))
	for i, h := range path {
		proof[i] = hex.EncodeToString(h[:])
	}
	sol := &Solution{
		Epoch:      ch.Epoch,
		Miner:      hex.EncodeToString(m.Key.Public().(ed25519.PublicKey)),
		Nonce:      nonce,
		InfoHashV2: a.Layout.InfoHashV2,
		FilePath:   f.Path,
		Leaf:       leaf,
		Block:      block,
		Proof:      proof,
		Payout:     m.Payout,
	}
	Sign(sol, seed, h1, m.Key)
	return sol, nil
}
