package pow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	mrand "math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

type testArchive struct {
	dir      string // contains <torrent name>/<files>
	manifest *manifest.Manifest
	torrent  []byte
	data     map[string][]byte
}

// packArchive writes deterministic pseudo-random files, packs them with the real
// Seedvault packer, and returns the archive with its manifest and .torrent.
func packArchive(t *testing.T, name string, sizes map[string]int64, pieceLength int64) *testArchive {
	t.Helper()
	rng := mrand.New(mrand.NewSource(int64(len(name)) * 7919))
	data := map[string][]byte{}
	var specs []torrentpack.FileSpec
	for p, sz := range sizes {
		b := make([]byte, sz)
		rng.Read(b)
		data[p] = b
		buf := b
		specs = append(specs, torrentpack.FileSpec{RelPath: p, Size: sz, Open: func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(buf)), nil
		}})
	}
	pack, err := torrentpack.PackStream(specs, torrentpack.PackOptions{Name: name, PieceLength: pieceLength, CreatedAt: time.Unix(1700000000, 0)})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for p, b := range data {
		full := filepath.Join(dir, pack.Name, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m := &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion, RepoID: "test/" + name, RepoType: "model", Revision: "abc",
		PieceLength: pack.PieceLength, InfoHashV1: pack.InfoHashV1, InfoHashV2: pack.InfoHashV2, TotalSizeBytes: pack.TotalBytes,
	}
	for _, f := range pack.Files {
		m.Files = append(m.Files, manifest.FileEntry{Path: f.Path, SizeBytes: f.SizeBytes, SHA256: f.SHA256Hex, PiecesRoot: f.PiecesRootHex})
	}
	return &testArchive{dir: dir, manifest: m, torrent: pack.TorrentBytes, data: data}
}

func TestProofsMatchPackerRoots(t *testing.T) {
	sizes := map[string]int64{
		"a/one-byte.bin":   1,
		"a/just-under.bin": BlockSize - 1,
		"a/exact.bin":      BlockSize,
		"a/just-over.bin":  BlockSize + 1,
		"b/one-piece.bin":  256 << 10,
		"b/two-pieces.bin": 256<<10 + 1,
		"c/odd-pieces.bin": 3*1024*1024 + 333*1024 + 17, // 14 pieces, not a power of two
	}
	for _, pl := range []int64{BlockSize, 256 << 10, 1 << 20} {
		arch := packArchive(t, "proofs", sizes, pl)
		meta, err := ParseTorrent(arch.torrent, arch.manifest.InfoHashV2)
		if err != nil {
			t.Fatal(err)
		}
		lay, err := LayoutFromManifest(arch.manifest)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range lay.Files {
			content := arch.data[f.Path]
			var layer []byte
			if f.Size > pl {
				layer = meta.PieceLayers[f.PiecesRoot]
				if err := CheckPieceLayer(layer, f.PiecesRoot, f.Size, pl); err != nil {
					t.Fatalf("piece length %d, %s: %v", pl, f.Path, err)
				}
			}
			for leaf := int64(0); leaf < f.Blocks; leaf++ {
				block, path, err := BuildProof(bytes.NewReader(content), f.Size, pl, leaf, layer)
				if err != nil {
					t.Fatalf("piece length %d, %s leaf %d: %v", pl, f.Path, leaf, err)
				}
				if len(path) != ProofDepth(f.Size, pl) {
					t.Fatalf("piece length %d, %s: depth %d, ProofDepth says %d", pl, f.Path, len(path), ProofDepth(f.Size, pl))
				}
				start := leaf * BlockSize
				if !bytes.Equal(block, content[start:start+BlockLength(f.Size, leaf)]) {
					t.Fatalf("%s leaf %d: wrong block bytes", f.Path, leaf)
				}
				if MerkleRootFromProof(sha256.Sum256(block), leaf, path) != f.PiecesRoot {
					t.Fatalf("piece length %d, %s leaf %d: proof does not reach the packer's pieces root", pl, f.Path, leaf)
				}
			}
		}
	}
}

func TestCorruptLocalDataIsDetectedWhenBuildingProof(t *testing.T) {
	arch := packArchive(t, "corrupt", map[string]int64{"w.bin": 600 << 10}, 256<<10)
	meta, _ := ParseTorrent(arch.torrent, arch.manifest.InfoHashV2)
	lay, _ := LayoutFromManifest(arch.manifest)
	f := lay.Files[0]
	bad := append([]byte(nil), arch.data["w.bin"]...)
	bad[300<<10] ^= 0xff // inside piece 1
	if _, _, err := BuildProof(bytes.NewReader(bad), f.Size, 256<<10, (300<<10)/BlockSize, meta.PieceLayers[f.PiecesRoot]); err == nil {
		t.Fatal("corrupt piece must not yield a proof")
	}
	layer := append([]byte(nil), meta.PieceLayers[f.PiecesRoot]...)
	layer[0] ^= 1
	if err := CheckPieceLayer(layer, f.PiecesRoot, f.Size, 256<<10); err == nil {
		t.Fatal("a tampered piece layer must not fold to the signed root")
	}
}

func newChallenge(t *testing.T, epoch uint64, attempts int64, archives ...*testArchive) *Challenge {
	t.Helper()
	var entries []catalog.Entry
	for _, a := range archives {
		entries = append(entries, catalog.Entry{Manifest: *a.manifest, HasTorrentBlob: true})
	}
	recall := BuildRecall(entries, 0)
	root, err := RecallRoot(recall)
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, r := range recall {
		total += r.Blocks
	}
	seed := DeriveSeed(epoch, GenesisSeed, [32]byte{}, root)
	target := TargetForAttempts(big.NewInt(attempts))
	return &Challenge{
		Version: Version, Epoch: epoch, Seed: hex.EncodeToString(seed[:]), Target: FormatTarget(target),
		RecallRoot: hex.EncodeToString(root[:]), TotalBlocks: total, Recall: recall,
		StartsAt: time.Unix(1700000000, 0), EndsAt: time.Unix(1700003600, 0), ExpectedAttempts: ExpectedAttempts(target).String(),
	}
}

func newKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func lookupFor(archives ...*testArchive) ManifestLookup {
	return func(ih string) (*manifest.Manifest, bool) {
		for _, a := range archives {
			if strings.EqualFold(a.manifest.InfoHashV2, ih) {
				return a.manifest, true
			}
		}
		return nil, false
	}
}

func openMiner(t *testing.T, key ed25519.PrivateKey, archives ...*testArchive) *Miner {
	t.Helper()
	m := &Miner{Key: key, Threads: 2, Archives: map[string]*LocalArchive{}, Logf: t.Logf, Payout: "0xC0FFEE"}
	for _, a := range archives {
		la, err := OpenLocalArchive(a.manifest, a.torrent, []string{a.dir})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(la.Close)
		m.Archives[strings.ToLower(a.manifest.InfoHashV2)] = la
	}
	return m
}

func mineOne(t *testing.T, m *Miner, ch *Challenge) *Solution {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var got *Solution
	stats, err := m.Mine(ctx, ch, func(s *Solution) bool { got = s; return false })
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatalf("no solution found (%+v)", stats)
	}
	return got
}

func TestMineAndVerify(t *testing.T) {
	a := packArchive(t, "alpha", map[string]int64{"model.safetensors": 900 << 10, "config.json": 700}, 256<<10)
	b := packArchive(t, "beta", map[string]int64{"data/shard-0.parquet": 2 << 20}, 0)
	ch := newChallenge(t, 3, 16, a, b)
	key := newKey(t)
	m := openMiner(t, key, a, b)
	if held, total := m.Coverage(ch); held != total {
		t.Fatalf("miner holding everything should cover %d/%d", held, total)
	}
	sol := mineOne(t, m, ch)
	h1, err := Verify(ch, sol, lookupFor(a, b))
	if err != nil {
		t.Fatalf("a mined solution must verify: %v", err)
	}
	target, _ := ParseTarget(ch.Target)
	if !MeetsTarget(h1, target) || sol.Payout != "0xC0FFEE" || sol.Epoch != 3 {
		t.Fatalf("unexpected solution %+v", sol)
	}
}

func clone(s *Solution) *Solution {
	c := *s
	c.Block = append([]byte(nil), s.Block...)
	c.Proof = append([]string(nil), s.Proof...)
	return &c
}

func TestVerifyRejectsForgeries(t *testing.T) {
	a := packArchive(t, "gamma", map[string]int64{"w.bin": 1 << 20, "x.bin": 40 << 10}, 256<<10)
	ch := newChallenge(t, 0, 8, a)
	key := newKey(t)
	sol := mineOne(t, openMiner(t, key, a), ch)
	lookup := lookupFor(a)
	if _, err := Verify(ch, sol, lookup); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	other := newKey(t)
	seed, _, _, _ := ParseChallengeParams(ch)

	cases := map[string]func() (*Challenge, *Solution){
		"flipped block byte": func() (*Challenge, *Solution) { s := clone(sol); s.Block[0] ^= 1; return ch, s },
		"different nonce":    func() (*Challenge, *Solution) { s := clone(sol); s.Nonce++; return ch, s },
		"wrong file":         func() (*Challenge, *Solution) { s := clone(sol); s.FilePath = "other.bin"; return ch, s },
		"wrong leaf":         func() (*Challenge, *Solution) { s := clone(sol); s.Leaf++; return ch, s },
		"truncated proof": func() (*Challenge, *Solution) {
			s := clone(sol)
			if len(s.Proof) > 0 {
				s.Proof = s.Proof[:len(s.Proof)-1]
			} else {
				s.Proof = []string{strings.Repeat("00", 32)}
			}
			return ch, s
		},
		"payout swapped after signing": func() (*Challenge, *Solution) { s := clone(sol); s.Payout = "0xATTACKER"; return ch, s },
		"stolen and re-signed": func() (*Challenge, *Solution) {
			s := clone(sol)
			s.Miner = hex.EncodeToString(other.Public().(ed25519.PublicKey))
			Sign(s, seed, SolutionHash(AttemptHash(seed, other.Public().(ed25519.PublicKey), s.Nonce), s.Block), other)
			return ch, s
		},
		"garbage signature": func() (*Challenge, *Solution) { s := clone(sol); s.Signature = strings.Repeat("ab", 64); return ch, s },
		"wrong epoch":       func() (*Challenge, *Solution) { s := clone(sol); s.Epoch++; return ch, s },
		"target not met": func() (*Challenge, *Solution) {
			c := *ch
			c.Target = FormatTarget(big.NewInt(1))
			return &c, sol
		},
		"tampered recall set": func() (*Challenge, *Solution) {
			c := *ch
			c.Recall = append([]RecallEntry(nil), ch.Recall...)
			c.Recall[0].Blocks++
			c.TotalBlocks++
			return &c, sol
		},
		"archive delisted": func() (*Challenge, *Solution) { return ch, sol },
		"payout with newline": func() (*Challenge, *Solution) {
			s := clone(sol)
			s.Payout = "a\nb"
			return ch, s
		},
		// An interior node is 64 bytes (two child hashes). Exact block length and exact
		// tree depth are both enforced, so it can't be presented as a leaf.
		"interior node posing as leaf": func() (*Challenge, *Solution) {
			s := clone(sol)
			first, _ := hex.DecodeString(s.Proof[0])
			leafHash := sha256.Sum256(s.Block)
			if s.Leaf%2 == 0 {
				s.Block = append(leafHash[:], first...)
			} else {
				s.Block = append(first, leafHash[:]...)
			}
			s.Proof = s.Proof[1:]
			return ch, s
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			c, s := mk()
			lk := lookup
			if name == "archive delisted" {
				lk = func(string) (*manifest.Manifest, bool) { return nil, false }
			}
			if _, err := Verify(c, s, lk); err == nil {
				t.Fatal("forgery accepted")
			} else {
				t.Logf("rejected: %v", err)
			}
		})
	}
}

func TestMinerWithoutDataRefusesToMine(t *testing.T) {
	a := packArchive(t, "delta", map[string]int64{"w.bin": 64 << 10}, 0)
	ch := newChallenge(t, 0, 8, a)
	m := &Miner{Key: newKey(t), Archives: map[string]*LocalArchive{}}
	if _, err := m.Mine(context.Background(), ch, func(*Solution) bool { return false }); err == nil {
		t.Fatal("a miner holding none of the recall set must refuse to run")
	}
}

func TestPartialHoldingsCoverage(t *testing.T) {
	a := packArchive(t, "eps", map[string]int64{"one.bin": 64 << 10, "two.bin": 64 << 10}, 0)
	if err := os.Remove(filepath.Join(a.dir, "eps", "two.bin")); err != nil {
		t.Fatal(err)
	}
	ch := newChallenge(t, 0, 8, a)
	m := openMiner(t, newKey(t), a)
	held, total := m.Coverage(ch)
	if held != 4 || total != 8 {
		t.Fatalf("coverage = %d/%d, want 4/8", held, total)
	}
	sol := mineOne(t, m, ch)
	if sol.FilePath != "one.bin" {
		t.Fatalf("solutions can only come from held files, got %s", sol.FilePath)
	}
}

func TestSafeJoinAndTorrentChecks(t *testing.T) {
	for _, bad := range []string{"../etc/passwd", "/abs", "a/../../b", ".."} {
		if _, err := safeJoin("/data", bad); err == nil {
			t.Errorf("safeJoin accepted %q", bad)
		}
	}
	a := packArchive(t, "zeta", map[string]int64{"w.bin": 10}, 0)
	if _, err := ParseTorrent(a.torrent, strings.Repeat("0", 64)); err == nil {
		t.Fatal("a torrent for a different infohash must be rejected")
	}
}

func TestRetargetAndTargetMath(t *testing.T) {
	old := TargetForAttempts(big.NewInt(1 << 20))
	if got := ExpectedAttempts(old); got.Cmp(big.NewInt(1<<20)) != 0 {
		t.Fatalf("expected attempts round trip: %s", got)
	}
	cases := []struct {
		got, want int
		factor    float64
	}{{60, 60, 1}, {120, 60, 0.5}, {0, 60, 4}, {1000, 60, 0.25}, {1, 60, 4}, {30, 60, 2}}
	for _, c := range cases {
		nt := Retarget(old, c.got, c.want)
		ratio, _ := new(big.Float).Quo(new(big.Float).SetInt(nt), new(big.Float).SetInt(old)).Float64()
		if ratio < c.factor*0.999 || ratio > c.factor*1.001 {
			t.Errorf("Retarget(got=%d,want=%d) scaled by %.3f, want %.3f", c.got, c.want, ratio, c.factor)
		}
	}
	if Retarget(maxTarget, 0, 60).Cmp(maxTarget) != 0 {
		t.Fatal("target must never exceed 2^256-1")
	}
}

func TestBuildRecallPrefersEndangered(t *testing.T) {
	mk := func(name string, seeders int, verified bool) catalog.Entry {
		a := packArchive(t, name, map[string]int64{"f.bin": 20 << 10}, 0)
		return catalog.Entry{Manifest: *a.manifest, HasTorrentBlob: verified, SeederCount: seeders}
	}
	entries := []catalog.Entry{mk("p", 50, true), mk("qq", 0, true), mk("rrr", 2, true), mk("ssss", 1, false)}
	recall := BuildRecall(entries, 2)
	if len(recall) != 2 {
		t.Fatalf("cap not applied: %d", len(recall))
	}
	want := map[string]bool{entries[1].Manifest.InfoHashV2: true, entries[2].Manifest.InfoHashV2: true}
	for _, r := range recall {
		if !want[r.InfoHashV2] {
			t.Fatalf("recall must keep the least-seeded verified archives, got %s", r.InfoHashV2)
		}
	}
	if recall[0].InfoHashV2 > recall[1].InfoHashV2 {
		t.Fatal("recall must be in canonical infohash order")
	}
}

func TestLedgerLifecycle(t *testing.T) {
	a := packArchive(t, "ledger", map[string]int64{"w.bin": 300 << 10}, 0)
	entries := func() []catalog.Entry { return []catalog.Entry{{Manifest: *a.manifest, HasTorrentBlob: true}} }
	path := filepath.Join(t.TempDir(), "pow", "ledger.json")
	clock := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	cfg := LedgerConfig{EpochDuration: time.Hour, SolutionsPerEpoch: 60, InitialAttempts: 8}
	l, err := OpenLedger(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	l.now = func() time.Time { return clock }

	ch0, err := l.Challenge(entries)
	if err != nil {
		t.Fatal(err)
	}
	if ch0.Epoch != 0 || !ch0.StartsAt.Equal(clock) || ch0.TotalBlocks != 19 {
		t.Fatalf("unexpected first challenge %+v", ch0)
	}
	key := newKey(t)
	sol := mineOne(t, openMiner(t, key, a), ch0)
	acc, err := l.Submit(sol, entries, lookupFor(a))
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if acc.Work != "8" {
		t.Fatalf("work credited = %s, want 8", acc.Work)
	}
	if _, err := l.Submit(sol, entries, lookupFor(a)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("resubmission must be a duplicate, got %v", err)
	}

	// Persistence: a restarted coordinator keeps credit and duplicate protection.
	l2, err := OpenLedger(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	l2.now = func() time.Time { return clock.Add(10 * time.Minute) }
	if _, err := l2.Submit(sol, entries, lookupFor(a)); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate protection must survive restart, got %v", err)
	}
	v := l2.View(5)
	if len(v.Miners) != 1 || v.Miners[0].Solutions != 1 || v.Miners[0].Payout != "0xC0FFEE" || v.TotalWork != "8" {
		t.Fatalf("unexpected ledger view %+v", v)
	}

	// Epoch rollover: seed chains from the closed epoch's solutions; difficulty eases
	// (1 solution vs 60 wanted is clamped to 4x easier).
	l2.now = func() time.Time { return clock.Add(61 * time.Minute) }
	ch1, err := l2.Challenge(entries)
	if err != nil {
		t.Fatal(err)
	}
	ep0, ok := l2.Epoch(0)
	if !ok || len(ep0.Solutions) != 1 {
		t.Fatalf("closed epoch 0 summary missing: %+v", ep0)
	}
	var prevSeed, prevRoot, recallRoot [32]byte
	b, _ := hex.DecodeString(ch0.Seed)
	copy(prevSeed[:], b)
	b, _ = hex.DecodeString(ep0.SolutionsRoot)
	copy(prevRoot[:], b)
	b, _ = hex.DecodeString(ch1.RecallRoot)
	copy(recallRoot[:], b)
	if want := DeriveSeed(1, prevSeed, prevRoot, recallRoot); ch1.Seed != hex.EncodeToString(want[:]) || ch1.Epoch != 1 {
		t.Fatalf("epoch 1 seed must be derived from epoch 0's solutions")
	}
	if ch1.ExpectedAttempts != "2" || !ch1.StartsAt.Equal(clock.Add(time.Hour)) {
		t.Fatalf("epoch 1 should start on the grid with 4x easier target, got attempts=%s start=%s", ch1.ExpectedAttempts, ch1.StartsAt)
	}
	if _, err := l2.Submit(sol, entries, lookupFor(a)); err == nil || !strings.Contains(err.Error(), "epoch") {
		t.Fatalf("a solution for a closed epoch must be refused, got %v", err)
	}

	// An empty catalog at rollover leaves the ledger untouched.
	l2.now = func() time.Time { return clock.Add(3 * time.Hour) }
	if _, err := l2.Challenge(func() []catalog.Entry { return nil }); !errors.Is(err, ErrNoRecallData) {
		t.Fatalf("want ErrNoRecallData, got %v", err)
	}
	if n := len(l2.View(10).RecentEpochs); n != 1 {
		t.Fatalf("empty catalog must not close epochs repeatedly; have %d summaries", n)
	}
}

func TestSolutionsRootIsOrderIndependent(t *testing.T) {
	s := []AcceptedSolution{{Miner: strings.Repeat("aa", 32), Nonce: 1, H1: strings.Repeat("01", 32), Work: "8"},
		{Miner: strings.Repeat("bb", 32), Nonce: 2, H1: strings.Repeat("02", 32), Work: "8"},
		{Miner: strings.Repeat("cc", 32), Nonce: 3, H1: strings.Repeat("00", 32), Work: "8", Payout: "x"}}
	r1 := SolutionsRoot(s)
	r2 := SolutionsRoot([]AcceptedSolution{s[2], s[0], s[1]})
	if r1 != r2 {
		t.Fatal("root must not depend on submission order")
	}
	s[2].Payout = "y"
	if SolutionsRoot(s) == r1 {
		t.Fatal("root must commit to payout addresses")
	}
	if SolutionsRoot(nil) == r1 {
		t.Fatal("empty root must be distinct")
	}
}
