package pow

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

// ClientConfig configures a mining client.
type ClientConfig struct {
	API                 string // coordinating gateway, e.g. https://seedvault.example
	Key                 ed25519.PrivateKey
	Payout              string
	Threads             int
	DataDirs            []string // where archives live (seeder data dirs, pull output dirs)
	CacheDir            string   // verified catalog snapshot and .torrent cache
	HTTP                *http.Client
	TrustedWitnessesCSV string
	AllowUnverified     bool
	MaxSolutions        int // stop after this many accepted solutions (0 = run until ctx ends)
	Logf                func(format string, args ...any)
}

// SubmitResult is the coordinator's verdict on one solution.
type SubmitResult struct {
	Accepted *AcceptedSolution
	Status   int
	Message  string
}

// FetchChallenge retrieves the current epoch from the coordinator.
func FetchChallenge(ctx context.Context, client *http.Client, api string) (*Challenge, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(api, "/")+"/api/v1/pow/challenge", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusServiceUnavailable {
		return nil, ErrNoRecallData
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pow: challenge HTTP %d: %s", resp.StatusCode, apiErrorText(body))
	}
	var ch Challenge
	if err := json.Unmarshal(body, &ch); err != nil {
		return nil, fmt.Errorf("pow: decode challenge: %w", err)
	}
	if _, _, _, err := ParseChallengeParams(&ch); err != nil {
		return nil, err
	}
	return &ch, nil
}

// Submit posts a solution to the coordinator.
func Submit(ctx context.Context, client *http.Client, api string, sol *Solution) (*SubmitResult, error) {
	payload, err := json.Marshal(sol)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(api, "/")+"/api/v1/pow/solutions", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res := &SubmitResult{Status: resp.StatusCode}
	if resp.StatusCode == http.StatusCreated {
		var acc AcceptedSolution
		if err := json.Unmarshal(body, &acc); err != nil {
			return nil, err
		}
		res.Accepted = &acc
		return res, nil
	}
	res.Message = apiErrorText(body)
	return res, nil
}

func apiErrorText(body []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return e.Error
	}
	s := strings.TrimSpace(string(body))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

// LoadOrCreateKey reads a hex Ed25519 private key (the `seedvault keygen` format), creating
// one with mode 0600 if the file doesn't exist.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, bool, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(b) != ed25519.PrivateKeySize {
			return nil, false, fmt.Errorf("pow: %s is not a hex Ed25519 private key", path)
		}
		priv := ed25519.PrivateKey(b)
		if !manifest.ValidateEd25519PublicKey(priv.Public().(ed25519.PublicKey)) {
			return nil, false, fmt.Errorf("pow: %s holds an invalid key", path)
		}
		return priv, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, err
	}
	if _, err := f.Write([]byte(hex.EncodeToString(priv) + "\n")); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return priv, true, f.Close()
}

// RunMiner mines epoch after epoch until ctx ends or MaxSolutions are accepted.
func RunMiner(ctx context.Context, cfg ClientConfig) error {
	if len(cfg.Key) != ed25519.PrivateKeySize {
		return errors.New("pow: miner key required")
	}
	if cfg.HTTP == nil {
		return errors.New("pow: HTTP client required")
	}
	logf := cfg.Logf
	if logf == nil {
		logf = log.Printf
	}
	api := strings.TrimRight(cfg.API, "/")
	open := map[string]*LocalArchive{}
	defer func() {
		for _, a := range open {
			a.Close()
		}
	}()
	accepted := 0
	pub := hex.EncodeToString(cfg.Key.Public().(ed25519.PublicKey))
	logf("[seedvault-miner] miner %s mining for %s", pub, api)

	for ctx.Err() == nil {
		ch, err := FetchChallenge(ctx, cfg.HTTP, api)
		if err != nil {
			wait := time.Minute
			if errors.Is(err, ErrNoRecallData) {
				wait = 5 * time.Minute
			}
			logf("[seedvault-miner] no challenge (%v); retrying in %s", err, wait)
			if !sleepCtx(ctx, wait) {
				return nil
			}
			continue
		}
		if err := refreshArchives(ctx, cfg, ch, open, logf); err != nil {
			logf("[seedvault-miner] catalog refresh failed: %v", err)
		}
		m := &Miner{Key: cfg.Key, Payout: cfg.Payout, Threads: cfg.Threads, Archives: open, Logf: logf}
		held, total := m.Coverage(ch)
		if held == 0 {
			logf("[seedvault-miner] epoch %d: none of the %d recall archives are on local disk (searched %s); waiting for the next epoch",
				ch.Epoch, len(ch.Recall), strings.Join(cfg.DataDirs, ", "))
			if !sleepUntil(ctx, ch.EndsAt) {
				return nil
			}
			continue
		}
		logf("[seedvault-miner] epoch %d: holding %.2f%% of recall data (%d/%d blocks), ~%s attempts per solution, ends %s",
			ch.Epoch, 100*float64(held)/float64(total), held, total, ch.ExpectedAttempts, ch.EndsAt.Format(time.RFC3339))

		epochCtx, cancel := context.WithDeadline(ctx, ch.EndsAt)
		go watchEpoch(epochCtx, cancel, cfg.HTTP, api, ch.Epoch)
		stats, err := m.Mine(epochCtx, ch, func(sol *Solution) bool {
			sctx, scancel := context.WithTimeout(ctx, 60*time.Second)
			defer scancel()
			res, err := Submit(sctx, cfg.HTTP, api, sol)
			switch {
			case err != nil:
				logf("[seedvault-miner] submit failed: %v", err)
			case res.Accepted != nil:
				accepted++
				logf("[seedvault-miner] solution accepted: epoch %d, %s leaf %d, work %s", sol.Epoch, sol.FilePath, sol.Leaf, res.Accepted.Work)
			default:
				logf("[seedvault-miner] solution rejected (HTTP %d): %s", res.Status, res.Message)
			}
			return cfg.MaxSolutions <= 0 || accepted < cfg.MaxSolutions
		})
		cancel()
		if err != nil {
			logf("[seedvault-miner] epoch %d: %v", ch.Epoch, err)
		}
		if secs := stats.Elapsed.Seconds(); secs > 0 {
			logf("[seedvault-miner] epoch %d: %d attempts (%.0f/s), %d skipped (block not held), %d solutions",
				ch.Epoch, stats.Attempts, float64(stats.Attempts)/secs, stats.Skipped, stats.Solutions)
		}
		if cfg.MaxSolutions > 0 && accepted >= cfg.MaxSolutions {
			return nil
		}
	}
	return nil
}

// watchEpoch cancels mining early if the coordinator moves to a new epoch.
func watchEpoch(ctx context.Context, cancel context.CancelFunc, client *http.Client, api string, epoch uint64) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cctx, ccancel := context.WithTimeout(ctx, 30*time.Second)
			ch, err := FetchChallenge(cctx, client, api)
			ccancel()
			if err == nil && ch.Epoch != epoch {
				cancel()
				return
			}
		}
	}
}

// refreshArchives opens every recall archive found on local disk that isn't open yet. The
// catalog comes from the witness-verified snapshot cache; .torrent files are fetched only
// for archives whose directory exists locally.
func refreshArchives(ctx context.Context, cfg ClientConfig, ch *Challenge, open map[string]*LocalArchive, logf func(string, ...any)) error {
	need := false
	for _, r := range ch.Recall {
		if open[strings.ToLower(r.InfoHashV2)] == nil {
			need = true
			break
		}
	}
	if !need {
		return nil
	}
	entries, _, err := snapshotcache.Load(ctx, snapshotcache.Options{
		APIURL:              cfg.API,
		CacheDir:            cfg.CacheDir,
		MaxAge:              time.Hour,
		TrustedWitnessesCSV: cfg.TrustedWitnessesCSV,
		AllowUnverified:     cfg.AllowUnverified,
		Client:              cfg.HTTP,
	})
	if err != nil {
		return err
	}
	byHash := make(map[string]*catalog.Entry, len(entries))
	for i := range entries {
		byHash[strings.ToLower(entries[i].Manifest.InfoHashV2)] = &entries[i]
	}
	for _, r := range ch.Recall {
		ih := strings.ToLower(r.InfoHashV2)
		if open[ih] != nil {
			continue
		}
		e := byHash[ih]
		if e == nil || !mightHoldLocally(&e.Manifest, cfg.DataDirs) {
			continue
		}
		raw, err := fetchTorrent(ctx, cfg, ih)
		if err != nil {
			logf("[seedvault-miner] %s: cannot fetch .torrent: %v", e.Manifest.RepoID, err)
			continue
		}
		la, err := OpenLocalArchive(&e.Manifest, raw, cfg.DataDirs)
		if err != nil {
			logf("[seedvault-miner] %s: %v", e.Manifest.RepoID, err)
			continue
		}
		if la.HeldBlocks() == 0 {
			la.Close()
			continue
		}
		open[ih] = la
		logf("[seedvault-miner] mining with %s (%d/%d blocks at %s)", e.Manifest.RepoID, la.HeldBlocks(), la.Layout.Blocks, la.Root)
	}
	return nil
}

func mightHoldLocally(m *manifest.Manifest, dirs []string) bool {
	name := torrentpack.CanonicalSubsetName(m.RepoID, m.Subset, m.Revision)
	var first string
	for _, f := range m.Files {
		if f.SizeBytes > 0 {
			first = f.Path
			break
		}
	}
	for _, d := range dirs {
		for _, p := range []string{filepath.Join(d, name), filepath.Join(d, "swarm", name)} {
			if st, err := os.Stat(p); err == nil && st.IsDir() {
				return true
			}
		}
		if first != "" {
			if p, err := safeJoin(d, first); err == nil {
				if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
					return true
				}
			}
		}
	}
	return false
}

func fetchTorrent(ctx context.Context, cfg ClientConfig, ih string) ([]byte, error) {
	cachePath := ""
	if cfg.CacheDir != "" {
		cachePath = filepath.Join(cfg.CacheDir, "torrents", ih+".torrent")
		if raw, err := os.ReadFile(cachePath); err == nil {
			if _, err := ParseTorrent(raw, ih); err == nil {
				return raw, nil
			}
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.API, "/")+"/api/v1/torrents/"+ih+".torrent", nil)
	if err != nil {
		return nil, err
	}
	resp, err := cfg.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if _, err := ParseTorrent(raw, ih); err != nil {
		return nil, err
	}
	if cachePath != "" {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
			_ = os.WriteFile(cachePath, raw, 0o644)
		}
	}
	return raw, nil
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func sleepUntil(ctx context.Context, t time.Time) bool {
	d := time.Until(t)
	if d < time.Second {
		d = time.Second
	}
	return sleepCtx(ctx, d)
}
