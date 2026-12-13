package pow

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
)

// LedgerConfig tunes the epoch schedule and difficulty.
type LedgerConfig struct {
	EpochDuration      time.Duration // default 1h
	SolutionsPerEpoch  int           // difficulty targets this many accepted solutions per epoch (default 60)
	InitialAttempts    int64         // expected attempts per solution for the first epoch (default 2^24)
	MaxRecall          int           // cap on archives per recall set (default 5000)
	MaxSolutionsPerKey int           // per-miner accepted solutions per epoch (default 4x SolutionsPerEpoch)
	KeepEpochs         int           // epoch summaries (with solution lists) retained (default 168 = one week)
}

func (c *LedgerConfig) withDefaults() LedgerConfig {
	out := *c
	if out.EpochDuration <= 0 {
		out.EpochDuration = time.Hour
	}
	if out.SolutionsPerEpoch <= 0 {
		out.SolutionsPerEpoch = 60
	}
	if out.InitialAttempts <= 0 {
		out.InitialAttempts = 1 << 24
	}
	if out.MaxRecall <= 0 {
		out.MaxRecall = 5000
	}
	if out.MaxSolutionsPerKey <= 0 {
		out.MaxSolutionsPerKey = 4 * out.SolutionsPerEpoch
	}
	if out.KeepEpochs <= 0 {
		out.KeepEpochs = 168
	}
	return out
}

// AcceptedSolution is the public record of one credited solution. The block and proof
// aren't stored: the archive data is public, so anyone can re-verify by recomputing h0
// and reading the selected block from their own copy or the swarm.
type AcceptedSolution struct {
	Miner      string    `json:"miner"`
	Nonce      uint64    `json:"nonce"`
	InfoHashV2 string    `json:"infohash_v2"`
	FilePath   string    `json:"file_path"`
	Leaf       int64     `json:"leaf"`
	H1         string    `json:"h1"`
	Work       string    `json:"work"` // expected attempts this solution represents (decimal)
	Payout     string    `json:"payout,omitempty"`
	Signature  string    `json:"signature"`
	AcceptedAt time.Time `json:"accepted_at"`
}

// EpochSummary is a closed epoch.
type EpochSummary struct {
	Epoch         uint64             `json:"epoch"`
	Seed          string             `json:"seed"`
	Target        string             `json:"target"`
	RecallRoot    string             `json:"recall_root"`
	TotalBlocks   int64              `json:"total_blocks"`
	StartsAt      time.Time          `json:"starts_at"`
	EndsAt        time.Time          `json:"ends_at"`
	SolutionsRoot string             `json:"solutions_root"`
	Work          string             `json:"work"`
	Solutions     []AcceptedSolution `json:"solutions"`
}

// MinerStats is a miner's cumulative credit.
type MinerStats struct {
	Miner        string    `json:"miner"`
	Payout       string    `json:"payout,omitempty"`
	Solutions    int64     `json:"solutions"`
	Work         string    `json:"work"` // cumulative expected attempts (decimal)
	LastSolution time.Time `json:"last_solution"`
}

type ledgerState struct {
	Current   Challenge              `json:"current"`
	Accepted  []AcceptedSolution     `json:"accepted"`
	Miners    map[string]*MinerStats `json:"miners"`
	Epochs    []EpochSummary         `json:"epochs"`
	TotalWork string                 `json:"total_work"`
}

// Ledger coordinates epochs and credits verified solutions.
type Ledger struct {
	mu     sync.Mutex
	cfg    LedgerConfig
	path   string
	st     ledgerState
	seen   map[string]bool // miner|nonce for the current epoch
	perKey map[string]int
	now    func() time.Time
}

// ErrNoRecallData means the catalog has no verified archives to mine yet.
var ErrNoRecallData = errors.New("pow: catalog has no verified archives to mine yet")

// ErrDuplicate is returned for a solution that was already credited.
var ErrDuplicate = errors.New("pow: solution already accepted")

// OpenLedger loads the ledger from path (creating it on first use).
func OpenLedger(path string, cfg LedgerConfig) (*Ledger, error) {
	l := &Ledger{cfg: cfg.withDefaults(), path: path, now: func() time.Time { return time.Now().UTC() }}
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(raw, &l.st); err != nil {
			return nil, fmt.Errorf("pow: corrupt ledger %s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist):
	default:
		return nil, err
	}
	if l.st.Miners == nil {
		l.st.Miners = map[string]*MinerStats{}
	}
	l.rebuildIndexes()
	return l, nil
}

func (l *Ledger) rebuildIndexes() {
	l.seen = map[string]bool{}
	l.perKey = map[string]int{}
	for _, a := range l.st.Accepted {
		l.seen[a.Miner+"|"+fmt.Sprint(a.Nonce)] = true
		l.perKey[a.Miner]++
	}
}

// Challenge returns the current epoch, rotating first if it has ended. entries supplies the
// catalog when a new recall set is needed.
func (l *Ledger) Challenge(entries func() []catalog.Entry) (*Challenge, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.rotateLocked(entries); err != nil {
		return nil, err
	}
	ch := l.st.Current
	ch.Recall = append([]RecallEntry(nil), ch.Recall...)
	return &ch, nil
}

// rotateLocked closes the current epoch when it has ended (or none exists) and opens the next.
func (l *Ledger) rotateLocked(entries func() []catalog.Entry) error {
	now := l.now()
	cur := &l.st.Current
	if cur.Seed != "" && now.Before(cur.EndsAt) {
		return nil
	}
	// Build the next recall set before closing anything, so an empty catalog leaves the
	// ledger untouched instead of closing the same epoch repeatedly.
	recall := BuildRecall(entries(), l.cfg.MaxRecall)
	if len(recall) == 0 {
		return ErrNoRecallData
	}
	var nextEpoch uint64
	prevSeed := GenesisSeed
	var prevRoot [32]byte
	nextTarget := TargetForAttempts(big.NewInt(l.cfg.InitialAttempts))
	start := now
	if cur.Seed != "" {
		summary := l.closeEpochLocked()
		nextEpoch = cur.Epoch + 1
		raw, _ := hex.DecodeString(cur.Seed)
		copy(prevSeed[:], raw)
		rr, _ := hex.DecodeString(summary.SolutionsRoot)
		copy(prevRoot[:], rr)
		oldTarget, _ := ParseTarget(cur.Target)
		nextTarget = Retarget(oldTarget, len(summary.Solutions), l.cfg.SolutionsPerEpoch)
		// Keep epochs on a fixed grid; skip whole epochs if the coordinator was down.
		start = cur.EndsAt
		for !now.Before(start.Add(l.cfg.EpochDuration)) {
			start = start.Add(l.cfg.EpochDuration)
		}
	}
	root, err := RecallRoot(recall)
	if err != nil {
		return err
	}
	seed := DeriveSeed(nextEpoch, prevSeed, prevRoot, root)
	var total int64
	for _, r := range recall {
		total += r.Blocks
	}
	l.st.Current = Challenge{
		Version:           Version,
		Epoch:             nextEpoch,
		Seed:              hex.EncodeToString(seed[:]),
		Target:            FormatTarget(nextTarget),
		RecallRoot:        hex.EncodeToString(root[:]),
		TotalBlocks:       total,
		Recall:            recall,
		PrevSolutionsRoot: hex.EncodeToString(prevRoot[:]),
		StartsAt:          start,
		EndsAt:            start.Add(l.cfg.EpochDuration),
		ExpectedAttempts:  ExpectedAttempts(nextTarget).String(),
	}
	l.st.Accepted = nil
	l.rebuildIndexes()
	return l.saveLocked()
}

func (l *Ledger) closeEpochLocked() EpochSummary {
	cur := l.st.Current
	work := new(big.Int)
	for _, a := range l.st.Accepted {
		w, _ := new(big.Int).SetString(a.Work, 10)
		if w != nil {
			work.Add(work, w)
		}
	}
	root := SolutionsRoot(l.st.Accepted)
	s := EpochSummary{
		Epoch: cur.Epoch, Seed: cur.Seed, Target: cur.Target, RecallRoot: cur.RecallRoot,
		TotalBlocks: cur.TotalBlocks, StartsAt: cur.StartsAt, EndsAt: cur.EndsAt,
		SolutionsRoot: hex.EncodeToString(root[:]), Work: work.String(),
		Solutions: append([]AcceptedSolution(nil), l.st.Accepted...),
	}
	l.st.Epochs = append(l.st.Epochs, s)
	if over := len(l.st.Epochs) - l.cfg.KeepEpochs; over > 0 {
		l.st.Epochs = append([]EpochSummary(nil), l.st.Epochs[over:]...)
	}
	return s
}

// Submit verifies and credits a solution.
func (l *Ledger) Submit(sol *Solution, entries func() []catalog.Entry, lookup ManifestLookup) (*AcceptedSolution, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.rotateLocked(entries); err != nil {
		return nil, err
	}
	ch := &l.st.Current
	miner := strings.ToLower(sol.Miner)
	key := miner + "|" + fmt.Sprint(sol.Nonce)
	if sol.Epoch == ch.Epoch && l.seen[key] {
		return nil, ErrDuplicate
	}
	if l.perKey[miner] >= l.cfg.MaxSolutionsPerKey {
		return nil, fmt.Errorf("pow: miner reached the %d-solution cap for epoch %d; difficulty rises next epoch", l.cfg.MaxSolutionsPerKey, ch.Epoch)
	}
	h1, err := Verify(ch, sol, lookup)
	if err != nil {
		return nil, err
	}
	target, _ := ParseTarget(ch.Target)
	work := ExpectedAttempts(target)
	acc := AcceptedSolution{
		Miner: miner, Nonce: sol.Nonce, InfoHashV2: strings.ToLower(sol.InfoHashV2), FilePath: sol.FilePath,
		Leaf: sol.Leaf, H1: hex.EncodeToString(h1[:]), Work: work.String(), Payout: sol.Payout,
		Signature: sol.Signature, AcceptedAt: l.now(),
	}
	l.st.Accepted = append(l.st.Accepted, acc)
	l.seen[key] = true
	l.perKey[miner]++
	ms := l.st.Miners[miner]
	if ms == nil {
		ms = &MinerStats{Miner: miner, Work: "0"}
		l.st.Miners[miner] = ms
	}
	ms.Solutions++
	ms.Work = addDecimal(ms.Work, work)
	ms.LastSolution = acc.AcceptedAt
	if sol.Payout != "" {
		ms.Payout = sol.Payout
	}
	if l.st.TotalWork == "" {
		l.st.TotalWork = "0"
	}
	l.st.TotalWork = addDecimal(l.st.TotalWork, work)
	if err := l.saveLocked(); err != nil {
		return nil, err
	}
	return &acc, nil
}

// LedgerView is the public ledger snapshot.
type LedgerView struct {
	Epoch          uint64         `json:"epoch"`
	EpochEndsAt    time.Time      `json:"epoch_ends_at"`
	EpochSolutions int            `json:"epoch_solutions"`
	TotalWork      string         `json:"total_work"`
	Miners         []MinerStats   `json:"miners"`
	RecentEpochs   []EpochSummary `json:"recent_epochs"` // without solution lists
}

// View returns miners ranked by work and recent epoch summaries.
func (l *Ledger) View(recent int) LedgerView {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := LedgerView{Epoch: l.st.Current.Epoch, EpochEndsAt: l.st.Current.EndsAt, EpochSolutions: len(l.st.Accepted), TotalWork: l.st.TotalWork}
	if v.TotalWork == "" {
		v.TotalWork = "0"
	}
	for _, m := range l.st.Miners {
		v.Miners = append(v.Miners, *m)
	}
	sort.Slice(v.Miners, func(i, j int) bool {
		a, _ := new(big.Int).SetString(v.Miners[i].Work, 10)
		b, _ := new(big.Int).SetString(v.Miners[j].Work, 10)
		if c := a.Cmp(b); c != 0 {
			return c > 0
		}
		return v.Miners[i].Miner < v.Miners[j].Miner
	})
	for i := len(l.st.Epochs) - 1; i >= 0 && len(v.RecentEpochs) < recent; i-- {
		e := l.st.Epochs[i]
		e.Solutions = nil
		v.RecentEpochs = append(v.RecentEpochs, e)
	}
	return v
}

// Epoch returns a closed epoch's full summary (with its solution list) or, for the
// current epoch, the solutions accepted so far.
func (l *Ledger) Epoch(n uint64) (*EpochSummary, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n == l.st.Current.Epoch && l.st.Current.Seed != "" {
		cur := l.st.Current
		root := SolutionsRoot(l.st.Accepted)
		return &EpochSummary{Epoch: cur.Epoch, Seed: cur.Seed, Target: cur.Target, RecallRoot: cur.RecallRoot,
			TotalBlocks: cur.TotalBlocks, StartsAt: cur.StartsAt, EndsAt: cur.EndsAt,
			SolutionsRoot: hex.EncodeToString(root[:]), Solutions: append([]AcceptedSolution(nil), l.st.Accepted...)}, true
	}
	for i := range l.st.Epochs {
		if l.st.Epochs[i].Epoch == n {
			e := l.st.Epochs[i]
			e.Solutions = append([]AcceptedSolution(nil), e.Solutions...)
			return &e, true
		}
	}
	return nil, false
}

func (l *Ledger) saveLocked() error {
	raw, err := json.Marshal(&l.st)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o755); err != nil {
		return err
	}
	tmp := l.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, l.path)
}

// Retarget scales the target so the next epoch expects `want` solutions given `got`
// in the last one, limited to a factor of 4 per epoch in either direction.
func Retarget(old *big.Int, got, want int) *big.Int {
	if want <= 0 {
		want = 1
	}
	num, den := int64(want), int64(got)
	if den <= 0 {
		num, den = 4, 1 // nobody found anything: make it 4x easier
	}
	if num > 4*den {
		num = 4 * den
	}
	if den > 4*num {
		den = 4 * num
	}
	t := new(big.Int).Mul(old, big.NewInt(num))
	t.Div(t, big.NewInt(den))
	if t.Sign() <= 0 {
		t.SetInt64(1)
	}
	if t.Cmp(maxTarget) > 0 {
		t.Set(maxTarget)
	}
	return t
}

// BuildRecall selects the archives mined in an epoch: verified, mineable archives,
// least-seeded first (so mining rewards keeping endangered archives alive), capped at
// max, then ordered by infohash for a canonical commitment.
func BuildRecall(entries []catalog.Entry, max int) []RecallEntry {
	type cand struct {
		r       RecallEntry
		seeders int
	}
	seen := map[string]bool{}
	var cands []cand
	for i := range entries {
		e := &entries[i]
		if !e.HasTorrentBlob {
			continue
		}
		lay, err := LayoutFromManifest(&e.Manifest)
		if err != nil || seen[lay.InfoHashV2] {
			continue
		}
		seen[lay.InfoHashV2] = true
		seeders := e.SeederCount
		if e.TrackerSeeders > seeders {
			seeders = e.TrackerSeeders
		}
		cands = append(cands, cand{RecallEntry{InfoHashV2: lay.InfoHashV2, Blocks: lay.Blocks}, seeders})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].seeders != cands[j].seeders {
			return cands[i].seeders < cands[j].seeders
		}
		return cands[i].r.InfoHashV2 < cands[j].r.InfoHashV2
	})
	if max > 0 && len(cands) > max {
		cands = cands[:max]
	}
	out := make([]RecallEntry, len(cands))
	for i, c := range cands {
		out[i] = c.r
	}
	sort.Slice(out, func(i, j int) bool { return out[i].InfoHashV2 < out[j].InfoHashV2 })
	return out
}

// SolutionsRoot is a Merkle root over an epoch's accepted solutions (sorted by h1), the
// commitment a future settlement layer can post on-chain so miners claim rewards with
// inclusion proofs. Leaves and nodes are domain-separated; an odd node is promoted.
func SolutionsRoot(sols []AcceptedSolution) [32]byte {
	if len(sols) == 0 {
		return sha256.Sum256([]byte(domainLeaf + ":empty"))
	}
	sorted := append([]AcceptedSolution(nil), sols...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].H1 < sorted[j].H1 })
	layer := make([][32]byte, len(sorted))
	for i, s := range sorted {
		layer[i] = SolutionLeaf(s)
	}
	for len(layer) > 1 {
		var next [][32]byte
		for i := 0; i < len(layer); i += 2 {
			if i+1 == len(layer) {
				next = append(next, layer[i])
				continue
			}
			var b [65]byte
			b[0] = 0x01
			copy(b[1:33], layer[i][:])
			copy(b[33:], layer[i+1][:])
			next = append(next, sha256.Sum256(b[:]))
		}
		layer = next
	}
	return layer[0]
}

// SolutionLeaf hashes one accepted solution for SolutionsRoot.
func SolutionLeaf(s AcceptedSolution) [32]byte {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write([]byte(domainLeaf))
	miner, _ := hex.DecodeString(s.Miner)
	h.Write(miner)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], s.Nonce)
	h.Write(buf[:])
	h1, _ := hex.DecodeString(s.H1)
	h.Write(h1)
	h.Write([]byte(s.Work))
	h.Write([]byte{0})
	h.Write([]byte(s.Payout))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func addDecimal(a string, b *big.Int) string {
	x, ok := new(big.Int).SetString(a, 10)
	if !ok {
		x = new(big.Int)
	}
	return x.Add(x, b).String()
}

// CatalogLookup adapts a catalog store to ManifestLookup.
func CatalogLookup(get func(infoHash string) (*catalog.Entry, bool)) ManifestLookup {
	return func(ih string) (*manifest.Manifest, bool) {
		e, ok := get(ih)
		if !ok || !e.HasTorrentBlob {
			return nil, false
		}
		return &e.Manifest, true
	}
}
