// Package pow implements Seedvault's storage-bound proof of work ("proof of access").
//
// Every hash attempt must read a pseudo-random 16 KiB block of archived data:
//
//	h0 = SHA-256("seedvault-pow-attempt-v1" ‖ seed ‖ miner_pubkey ‖ nonce)
//	g  = uint64(h0[0:8]) mod total_blocks     → (archive, file, leaf) in the epoch's recall set
//	h1 = SHA-256(h0 ‖ block_g)
//	solution if h1 < target
//
// A miner that doesn't hold block g can't finish the attempt, so mining power is
// proportional to how much of the archive the miner keeps on fast local storage. Proofs
// carry the block plus its BEP-52 Merkle path to the file's pieces root, which is part of
// every witness-signed Seedvault manifest; verification needs no data and no new
// commitments. The miner's public key is inside h0, so a solution can't be stolen by
// re-signing it. See spec/PROOF_OF_WORK.md for the normative description.
package pow

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	"github.com/nirholas/seedvault/pkg/manifest"
)

// Protocol constants. Changing any of them is a protocol version change.
const (
	Version   = 1
	BlockSize = 16384 // BEP-52 Merkle leaf size

	domainRecall   = "seedvault-pow-recall-v1"
	domainSeed     = "seedvault-pow-seed-v1"
	domainAttempt  = "seedvault-pow-attempt-v1"
	domainSolution = "seedvault-pow-solution-v1"
	domainLeaf     = "seedvault-pow-ledger-leaf-v1"

	// MaxPayoutLen bounds the free-form payout address a miner may attach.
	MaxPayoutLen = 128
	// MaxProofDepth bounds Merkle paths (2^48 leaves of 16 KiB is far beyond any file).
	MaxProofDepth = 48
)

// GenesisSeed is the seed predecessor of epoch 0.
var GenesisSeed = sha256.Sum256([]byte("seedvault-pow-genesis-v1"))

// maxTarget is 2^256 - 1, the easiest possible target.
var maxTarget = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))

// RecallEntry is one archive in an epoch's recall set.
type RecallEntry struct {
	InfoHashV2 string `json:"infohash_v2"`
	Blocks     int64  `json:"blocks"`
}

// Challenge is the public description of one mining epoch.
type Challenge struct {
	Version           int           `json:"version"`
	Epoch             uint64        `json:"epoch"`
	Seed              string        `json:"seed"`   // 32-byte hex
	Target            string        `json:"target"` // 32-byte big-endian hex; h1 must be strictly lower
	RecallRoot        string        `json:"recall_root"`
	TotalBlocks       int64         `json:"total_blocks"`
	Recall            []RecallEntry `json:"recall"` // sorted by infohash_v2
	PrevSolutionsRoot string        `json:"prev_solutions_root"`
	StartsAt          time.Time     `json:"starts_at"`
	EndsAt            time.Time     `json:"ends_at"`
	ExpectedAttempts  string        `json:"expected_attempts"` // decimal, attempts per solution at this target
}

// Solution is a miner's claim for one epoch.
type Solution struct {
	Epoch      uint64   `json:"epoch"`
	Miner      string   `json:"miner"` // Ed25519 public key, hex
	Nonce      uint64   `json:"nonce"`
	InfoHashV2 string   `json:"infohash_v2"`
	FilePath   string   `json:"file_path"`
	Leaf       int64    `json:"leaf"`
	Block      []byte   `json:"block"` // raw leaf bytes (base64 in JSON)
	Proof      []string `json:"proof"` // sibling hashes, leaf level first, hex
	Payout     string   `json:"payout,omitempty"`
	Signature  string   `json:"signature"` // Ed25519 over SolutionDigest, hex
}

// ArchiveLayout is the sequence of Merkle-leaf ranges of one archive, derived from its
// signed manifest: non-empty files in manifest order, ceil(size/16 KiB) leaves each.
type ArchiveLayout struct {
	InfoHashV2  string
	PieceLength int64
	Files       []LayoutFile
	Blocks      int64
}

// LayoutFile is one non-empty file of an archive layout.
type LayoutFile struct {
	Path       string
	Size       int64
	PiecesRoot [32]byte
	FirstBlock int64 // index of the file's first leaf within the archive
	Blocks     int64
}

// LayoutFromManifest derives the archive layout, rejecting manifests that can't be mined
// (missing v2 roots, invalid piece length).
func LayoutFromManifest(m *manifest.Manifest) (*ArchiveLayout, error) {
	if m == nil {
		return nil, errors.New("pow: nil manifest")
	}
	ih := strings.ToLower(strings.TrimSpace(m.InfoHashV2))
	if !isHex(ih, 32) {
		return nil, fmt.Errorf("pow: manifest %s has invalid infohash_v2", m.RepoID)
	}
	pl := m.PieceLength
	if pl < BlockSize || pl&(pl-1) != 0 {
		return nil, fmt.Errorf("pow: manifest %s has invalid piece length %d", m.RepoID, pl)
	}
	lay := &ArchiveLayout{InfoHashV2: ih, PieceLength: pl}
	for _, f := range m.Files {
		if f.SizeBytes <= 0 {
			continue
		}
		raw, err := hex.DecodeString(strings.TrimSpace(f.PiecesRoot))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("pow: manifest %s file %q lacks a BEP-52 pieces root", m.RepoID, f.Path)
		}
		lf := LayoutFile{Path: f.Path, Size: f.SizeBytes, FirstBlock: lay.Blocks, Blocks: ceilDiv(f.SizeBytes, BlockSize)}
		copy(lf.PiecesRoot[:], raw)
		lay.Files = append(lay.Files, lf)
		lay.Blocks += lf.Blocks
	}
	if lay.Blocks == 0 {
		return nil, fmt.Errorf("pow: manifest %s has no data", m.RepoID)
	}
	return lay, nil
}

// Locate maps an archive-relative leaf index to the index of its file in Files and the
// file-relative leaf.
func (a *ArchiveLayout) Locate(block int64) (int, int64, error) {
	if block < 0 || block >= a.Blocks {
		return 0, 0, fmt.Errorf("pow: block %d outside archive (%d blocks)", block, a.Blocks)
	}
	i := sort.Search(len(a.Files), func(i int) bool { return a.Files[i].FirstBlock+a.Files[i].Blocks > block })
	return i, block - a.Files[i].FirstBlock, nil
}

// BlockLength is the exact byte length of leaf in a file of the given size.
func BlockLength(size, leaf int64) int64 {
	rem := size - leaf*BlockSize
	if rem > BlockSize {
		return BlockSize
	}
	return rem
}

// ProofDepth is the number of sibling hashes from a leaf to the BEP-52 pieces root.
// BEP-52 pads single-piece files to a power-of-two leaf count and multi-piece files to
// whole pieces and a power-of-two piece count; both are zero-padded full binary trees.
func ProofDepth(size, pieceLength int64) int {
	leaves := ceilDiv(size, BlockSize)
	var width int64
	if size <= pieceLength {
		width = nextPow2(leaves)
	} else {
		width = nextPow2(ceilDiv(size, pieceLength)) * (pieceLength / BlockSize)
	}
	d := 0
	for w := int64(1); w < width; w <<= 1 {
		d++
	}
	return d
}

// RecallRoot commits to an ordered recall set.
func RecallRoot(recall []RecallEntry) ([32]byte, error) {
	h := sha256.New()
	h.Write([]byte(domainRecall))
	var buf [8]byte
	for _, r := range recall {
		raw, err := hex.DecodeString(r.InfoHashV2)
		if err != nil || len(raw) != 32 {
			return [32]byte{}, fmt.Errorf("pow: invalid recall infohash %q", r.InfoHashV2)
		}
		h.Write(raw)
		binary.BigEndian.PutUint64(buf[:], uint64(r.Blocks))
		h.Write(buf[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// DeriveSeed computes an epoch's seed from the previous seed, the previous epoch's
// accepted-solutions root and this epoch's recall root. Because it depends on solutions
// nobody can predict, the seed can't be known before the previous epoch closes.
func DeriveSeed(epoch uint64, prevSeed, prevSolutionsRoot, recallRoot [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainSeed))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], epoch)
	h.Write(buf[:])
	h.Write(prevSeed[:])
	h.Write(prevSolutionsRoot[:])
	h.Write(recallRoot[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// AttemptHash computes h0 for one nonce.
func AttemptHash(seed [32]byte, miner ed25519.PublicKey, nonce uint64) [32]byte {
	var buf [len(domainAttempt) + 32 + 32 + 8]byte
	n := copy(buf[:], domainAttempt)
	n += copy(buf[n:], seed[:])
	n += copy(buf[n:], miner)
	binary.BigEndian.PutUint64(buf[n:], nonce)
	return sha256.Sum256(buf[:])
}

// SolutionHash computes h1 = SHA-256(h0 ‖ block).
func SolutionHash(h0 [32]byte, block []byte) [32]byte {
	h := sha256.New()
	h.Write(h0[:])
	h.Write(block)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RecallIndex maps h0 to a global leaf index in [0, totalBlocks). The modulo bias is below
// totalBlocks/2^64, negligible for any realistic archive.
func RecallIndex(h0 [32]byte, totalBlocks int64) int64 {
	return int64(binary.BigEndian.Uint64(h0[:8]) % uint64(totalBlocks))
}

// LocateGlobal maps a global leaf index to (recall entry index, archive-relative leaf).
func LocateGlobal(recall []RecallEntry, prefix []int64, g int64) (int, int64) {
	i := sort.Search(len(prefix), func(i int) bool { return prefix[i] > g })
	start := int64(0)
	if i > 0 {
		start = prefix[i-1]
	}
	return i, g - start
}

// PrefixSums returns cumulative block counts of a recall set.
func PrefixSums(recall []RecallEntry) []int64 {
	out := make([]int64, len(recall))
	var sum int64
	for i, r := range recall {
		sum += r.Blocks
		out[i] = sum
	}
	return out
}

// SolutionDigest is the message a miner signs: it binds the payout address to the work.
func SolutionDigest(epoch uint64, seed [32]byte, miner ed25519.PublicKey, nonce uint64, h1 [32]byte, payout string) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainSolution))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], epoch)
	h.Write(buf[:])
	h.Write(seed[:])
	h.Write(miner)
	binary.BigEndian.PutUint64(buf[:], nonce)
	h.Write(buf[:])
	h.Write(h1[:])
	h.Write([]byte(payout))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ParseTarget decodes a challenge target.
func ParseTarget(hexTarget string) (*big.Int, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(hexTarget))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("pow: target must be 32 bytes of hex")
	}
	t := new(big.Int).SetBytes(raw)
	if t.Sign() == 0 {
		return nil, errors.New("pow: zero target")
	}
	return t, nil
}

// FormatTarget encodes a target as 32-byte big-endian hex.
func FormatTarget(t *big.Int) string {
	var b [32]byte
	t.FillBytes(b[:])
	return hex.EncodeToString(b[:])
}

// TargetForAttempts returns the target at which one attempt succeeds with probability
// 1/attempts.
func TargetForAttempts(attempts *big.Int) *big.Int {
	if attempts.Sign() <= 0 {
		return new(big.Int).Set(maxTarget)
	}
	t := new(big.Int).Div(new(big.Int).Add(maxTarget, big.NewInt(1)), attempts)
	if t.Sign() == 0 {
		t.SetInt64(1)
	}
	if t.Cmp(maxTarget) > 0 {
		t.Set(maxTarget)
	}
	return t
}

// ExpectedAttempts is the work one solution represents at target: 2^256 / target.
func ExpectedAttempts(target *big.Int) *big.Int {
	return new(big.Int).Div(new(big.Int).Add(maxTarget, big.NewInt(1)), target)
}

// MeetsTarget reports whether h1, read as a big-endian integer, is below target.
func MeetsTarget(h1 [32]byte, target *big.Int) bool {
	t := TargetBytes(target)
	return bytes.Compare(h1[:], t[:]) < 0
}

// TargetBytes returns target as 32 big-endian bytes; comparing hashes against it with
// bytes.Compare is equivalent to integer comparison and allocation-free.
func TargetBytes(target *big.Int) [32]byte {
	var b [32]byte
	target.FillBytes(b[:])
	return b
}

// ParseChallengeParams decodes the binary parameters of a challenge and checks that
// its recall commitments are self-consistent.
func ParseChallengeParams(ch *Challenge) (seed [32]byte, target *big.Int, prefix []int64, err error) {
	if ch.Version != Version {
		return seed, nil, nil, fmt.Errorf("pow: unsupported challenge version %d", ch.Version)
	}
	raw, err := hex.DecodeString(ch.Seed)
	if err != nil || len(raw) != 32 {
		return seed, nil, nil, errors.New("pow: challenge seed must be 32 bytes of hex")
	}
	copy(seed[:], raw)
	if target, err = ParseTarget(ch.Target); err != nil {
		return seed, nil, nil, err
	}
	root, err := RecallRoot(ch.Recall)
	if err != nil {
		return seed, nil, nil, err
	}
	if hex.EncodeToString(root[:]) != ch.RecallRoot {
		return seed, nil, nil, errors.New("pow: recall root does not match recall set")
	}
	prefix = PrefixSums(ch.Recall)
	total := int64(0)
	if len(prefix) > 0 {
		total = prefix[len(prefix)-1]
	}
	if total != ch.TotalBlocks || total <= 0 {
		return seed, nil, nil, errors.New("pow: challenge has no recall data")
	}
	return seed, target, prefix, nil
}

// ManifestLookup returns the witness-verified manifest for an infohash_v2.
type ManifestLookup func(infoHashV2 string) (*manifest.Manifest, bool)

// Verify checks a solution against its epoch's challenge and returns h1. Verification
// recomputes which block the nonce selects, checks the block's Merkle path against the
// signed pieces root (with exact block length and tree depth, which rules out passing an
// interior node off as a leaf), checks the target, and checks the miner's signature.
func Verify(ch *Challenge, sol *Solution, lookup ManifestLookup) ([32]byte, error) {
	var zero [32]byte
	if sol.Epoch != ch.Epoch {
		return zero, fmt.Errorf("pow: solution is for epoch %d, current epoch is %d", sol.Epoch, ch.Epoch)
	}
	if len(sol.Payout) > MaxPayoutLen || strings.ContainsAny(sol.Payout, "\x00\r\n") {
		return zero, errors.New("pow: invalid payout field")
	}
	pkArr, ok := manifest.ParseCanonicalEd25519PublicKey(sol.Miner)
	if !ok {
		return zero, errors.New("pow: miner key is not a canonical Ed25519 public key")
	}
	miner := ed25519.PublicKey(pkArr[:])
	seed, target, prefix, err := ParseChallengeParams(ch)
	if err != nil {
		return zero, err
	}

	h0 := AttemptHash(seed, miner, sol.Nonce)
	ri, local := LocateGlobal(ch.Recall, prefix, RecallIndex(h0, ch.TotalBlocks))
	entry := ch.Recall[ri]
	if !strings.EqualFold(entry.InfoHashV2, sol.InfoHashV2) {
		return zero, fmt.Errorf("pow: nonce selects archive %s, not %s", entry.InfoHashV2, sol.InfoHashV2)
	}
	m, ok := lookup(entry.InfoHashV2)
	if !ok {
		return zero, fmt.Errorf("pow: archive %s is no longer in the catalog", entry.InfoHashV2)
	}
	lay, err := LayoutFromManifest(m)
	if err != nil {
		return zero, err
	}
	if lay.Blocks != entry.Blocks {
		return zero, fmt.Errorf("pow: archive %s layout has %d blocks, recall set says %d", entry.InfoHashV2, lay.Blocks, entry.Blocks)
	}
	fi, leaf, err := lay.Locate(local)
	if err != nil {
		return zero, err
	}
	f := &lay.Files[fi]
	if f.Path != sol.FilePath || leaf != sol.Leaf {
		return zero, fmt.Errorf("pow: nonce selects %s leaf %d, not %s leaf %d", f.Path, leaf, sol.FilePath, sol.Leaf)
	}
	if int64(len(sol.Block)) != BlockLength(f.Size, leaf) {
		return zero, fmt.Errorf("pow: block is %d bytes, leaf %d of %s must be %d", len(sol.Block), leaf, f.Path, BlockLength(f.Size, leaf))
	}
	depth := ProofDepth(f.Size, lay.PieceLength)
	if len(sol.Proof) != depth {
		return zero, fmt.Errorf("pow: Merkle proof has %d levels, expected %d", len(sol.Proof), depth)
	}
	siblings := make([][32]byte, depth)
	for i, s := range sol.Proof {
		raw, err := hex.DecodeString(s)
		if err != nil || len(raw) != 32 {
			return zero, fmt.Errorf("pow: malformed proof hash at level %d", i)
		}
		copy(siblings[i][:], raw)
	}
	if MerkleRootFromProof(sha256.Sum256(sol.Block), leaf, siblings) != f.PiecesRoot {
		return zero, errors.New("pow: block does not match the archive's signed Merkle root")
	}

	h1 := SolutionHash(h0, sol.Block)
	if !MeetsTarget(h1, target) {
		return zero, errors.New("pow: solution hash does not meet the target")
	}
	sig, err := hex.DecodeString(sol.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return zero, errors.New("pow: malformed signature")
	}
	digest := SolutionDigest(sol.Epoch, seed, miner, sol.Nonce, h1, sol.Payout)
	if !ed25519.Verify(miner, digest[:], sig) {
		return zero, errors.New("pow: bad miner signature")
	}
	return h1, nil
}

// Sign attaches the miner's signature to a solution whose h1 is known.
func Sign(sol *Solution, seed [32]byte, h1 [32]byte, priv ed25519.PrivateKey) {
	pub := priv.Public().(ed25519.PublicKey)
	digest := SolutionDigest(sol.Epoch, seed, pub, sol.Nonce, h1, sol.Payout)
	sol.Signature = hex.EncodeToString(ed25519.Sign(priv, digest[:]))
}

func ceilDiv(a, b int64) int64 { return (a + b - 1) / b }

func nextPow2(n int64) int64 {
	p := int64(1)
	for p < n {
		p <<= 1
	}
	return p
}

func isHex(s string, n int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == n
}
