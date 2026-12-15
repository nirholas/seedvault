package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/crossseed"
	"github.com/nirholas/seedvault/pkg/mirror"
	"github.com/nirholas/seedvault/pkg/p2p"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
	"github.com/nirholas/seedvault/pkg/tornet"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

func cmdCrossSeed(args []string) error {
	fs := flag.NewFlagSet("cross-seed", flag.ExitOnError)
	var dirs multiStringFlag
	fs.Var(&dirs, "dir", "Directory containing AI weights to scan (repeatable; positional dirs also accepted)")
	autoDiscover := fs.Bool("auto", false, "Auto-discover existing local AI model caches (HF Hub, ModelScope, LM Studio, Ollama, llama.cpp, ComfyUI)")
	apiURL := fs.String("api", mirror.DefaultGatewayURL(), "Seedvault catalog API URL for verified snapshot & canonical torrents")
	seedLive := fs.Bool("seed", false, "Start foreground zero-copy P2P seeder + verified swarm heartbeats (Ctrl+C to stop)")
	useDaemon := fs.Bool("daemon", false, "Register matched repos into the persistent background `seedvault seed` daemon (0 extra disk)")
	refresh := fs.Bool("refresh", false, "Force refresh the locally cached verified catalog snapshot")
	followSymlinks := fs.Bool("follow-symlinks", false, "Follow symlinks while scanning (off by default for traversal safety)")
	asJSON := fs.Bool("json", false, "Output scan matches as JSON (scan mode only)")
	stageDir := fs.String("stage-dir", filepath.Join(defaultSeedvaultHome(), "cross-seed"), "Directory for zero-copy symlinks & .torrent cache")
	listenPort := fs.Int("listen-port", 6882, "BitTorrent TCP/UDP listen port when --seed is enabled (0 = ephemeral)")
	maxUpload := fs.String("max-upload", "", "Optional upload rate limit when --seed is enabled (e.g. 5MB, 25MB)")
	latencyPad := fs.String("latency-pad", os.Getenv("LATENCY_PAD_MS"), "Optional P2P/DHT outbound RTT padding (e.g. 50ms-200ms)")
	peerID := fs.String("peer-id", os.Getenv("SEEDVAULT_PEER_ID"), "Optional seeder node identifier for heartbeats")
	region := fs.String("region", "global", "Geographic region label for heartbeats")
	trustedWitnesses := fs.String("trusted-witnesses", os.Getenv("SEEDVAULT_TRUSTED_WITNESSES"), "Optional comma-separated Ed25519 witness public keys (hex)")
	allowUnverified := fs.Bool("allow-unverified", false, "Allow unverified catalog entries (unsafe)")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"auto": true, "seed": true, "daemon": true, "refresh": true, "follow-symlinks": true,
		"json": true, "allow-unverified": true, "h": true, "help": true,
	})); err != nil {
		return err
	}
	if *seedLive && *useDaemon {
		return fmt.Errorf("choose either --seed (foreground) or --daemon (background), not both")
	}
	explicitDirs := append([]string(nil), dirs...)
	for _, positional := range fs.Args() {
		if s := strings.TrimSpace(positional); s != "" {
			dirs = append(dirs, s)
			explicitDirs = append(explicitDirs, s)
		}
	}
	if *autoDiscover {
		found := crossseed.DiscoverDefaultModelDirs()
		if !*asJSON {
			if len(found) == 0 {
				fmt.Println("[seedvault cross-seed] --auto found no standard AI model cache directories on this host.")
			} else {
				fmt.Printf("[seedvault cross-seed] --auto discovered %d local AI model cache(s):\n", len(found))
				for _, src := range found {
					fmt.Printf("  - %-18s %s\n", src.Label, src.Path)
				}
			}
		}
		for _, src := range found {
			dirs = append(dirs, src.Path)
		}
		if len(dirs) == 0 {
			if !*asJSON {
				fmt.Println("Tip: pass explicit weight directories, e.g. `seedvault cross-seed /mnt/nas/models --seed`")
			}
			return nil
		}
	}
	if len(dirs) == 0 {
		return fmt.Errorf("usage: seedvault cross-seed [--auto | <dir> [dir2 ...]] [--seed | --daemon] [--refresh] [--json]\nExamples:\n  seedvault cross-seed --auto --daemon\n  seedvault cross-seed ~/Downloads/pirateface ~/.cache/lm-studio/models /mnt/nas/models --seed")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	apiBase := strings.TrimRight(strings.TrimSpace(*apiURL), "/")
	if !*asJSON {
		fmt.Printf("[seedvault cross-seed] loading Ed25519-verified catalog snapshot from %s...\n", apiBase)
	}
	entries, info, err := snapshotcache.Load(ctx, snapshotcache.Options{
		APIURL:              apiBase,
		ForceRefresh:        *refresh,
		TrustedWitnessesCSV: *trustedWitnesses,
		AllowUnverified:     *allowUnverified,
	})
	if err != nil {
		return err
	}
	idx := snapshotcache.BuildFileIndex(entries)
	if !*asJSON {
		cacheNote := "fresh"
		if info.FromCache {
			cacheNote = "cached"
		}
		fmt.Printf("[seedvault cross-seed] indexed %d verified archives (%d unique file sizes, %s); scanning %d dir(s)...\n",
			info.VerifiedEntries, len(idx.BySize), cacheNote, len(dirs))
	}

	scanRes, err := crossseed.Scan(idx, crossseed.ScanOptions{
		Dirs:           dirs,
		HashCachePath:  crossseed.DefaultHashCachePath(),
		FollowSymlinks: *followSymlinks,
		OnProgress: func(hashed int, bytesHashed int64, curPath string) {
			if !*asJSON {
				if st, serr := os.Stat(curPath); serr == nil && st.Size() >= 1<<20 {
					fmt.Printf("  [hash #%d] %s (%s)\n", hashed, filepath.Base(curPath), formatSeedBytes(st.Size()))
				}
			}
		},
	})
	if err != nil {
		return err
	}

	if *asJSON && !*seedLive && !*useDaemon {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(scanRes)
	}

	fmt.Printf("[seedvault cross-seed] scanned %d files (%d size-candidates, %d hashed, %d cache hits) -> matched %d verified archive(s) (%s, 0 extra bytes copied)\n",
		scanRes.Stats.FilesVisited, scanRes.Stats.SizeCandidates, scanRes.Stats.FilesHashed, scanRes.Stats.CacheHits,
		scanRes.Stats.MatchedRepos, formatSeedBytes(scanRes.Stats.MatchedBytes))
	if len(scanRes.Matches) == 0 {
		fmt.Println("No files matched verified Seedvault archives. Tip: use --refresh if repos were recently indexed, or --follow-symlinks if your folder uses symlinked weights.")
		return nil
	}

	for i, m := range scanRes.Matches {
		subsetNote := ""
		if m.Subset != "" {
			subsetNote = " [" + m.Subset + "]"
		}
		fmt.Printf("  [%d] %s/%s%s — %s (%s)\n",
			i+1, m.RepoType, m.RepoID, subsetNote, crossseed.FormatMatchSummary(m), formatSeedBytes(m.MatchedBytes))
	}

	if !*seedLive && !*useDaemon {
		var argParts []string
		if *autoDiscover {
			argParts = append(argParts, "--auto")
		}
		for _, d := range explicitDirs {
			if strings.ContainsAny(d, " \t'\"") {
				argParts = append(argParts, fmt.Sprintf("%q", d))
			} else {
				argParts = append(argParts, d)
			}
		}
		argStr := strings.Join(argParts, " ")
		fmt.Printf("\nNext step (0 extra disk space):\n  Foreground seeder: seedvault cross-seed %s --seed\n  Background daemon: seedvault cross-seed %s --daemon\n",
			argStr, argStr)
		return nil
	}

	httpClient := tornet.NewHTTPClient(30 * time.Second)
	apiMirrors := mirror.BuildCandidateList(apiBase, nil)
	fetchVerifiedTorrent := func(ih string) ([]byte, string, error) {
		resp, _, err := mirror.GetWithFailover(ctx, httpClient, apiMirrors, "/api/v1/torrents/"+ih+".torrent")
		if err != nil {
			return nil, "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return nil, "", err
		}
		_, gotV2, err := torrentpack.VerifyTorrentInfoHashes(raw)
		if err != nil || !strings.EqualFold(gotV2, ih) {
			return nil, "", fmt.Errorf("infohash mismatch (got=%s want=%s)", gotV2, ih)
		}
		name, err := p2p.TorrentName(raw)
		if err != nil {
			return nil, "", err
		}
		return raw, name, nil
	}

	// Mode 1: Hand off matched repos to persistent `seedvault seed` background daemon.
	if *useDaemon {
		home := defaultSeedHome()
		if err := os.MkdirAll(seedTorrentsDir(home), 0o755); err != nil {
			return err
		}
		cfg := loadSeedConfig(home)
		cfg.Enabled = true
		cfg.Prompted = true
		cfg.CatalogAPI = apiBase
		if cfg.MaxUploadBytesPerS == 0 {
			cfg.MaxUploadBytesPerS = defaultPullSeedUploadCap
		}
		if err := saveSeedConfig(home, cfg); err != nil {
			return err
		}

		reg := loadSeedRegistry(home)
		registered := 0
		for _, m := range scanRes.Matches {
			tPath := filepath.Join(seedTorrentsDir(home), m.InfoHashV2+".torrent")
			tBytes, rerr := os.ReadFile(tPath)
			var tName string
			if rerr == nil && len(tBytes) > 0 {
				if _, gotV2, verr := torrentpack.VerifyTorrentInfoHashes(tBytes); verr == nil && strings.EqualFold(gotV2, m.InfoHashV2) {
					tName, _ = p2p.TorrentName(tBytes)
				}
			}
			if tName == "" {
				var ferr error
				tBytes, tName, ferr = fetchVerifiedTorrent(m.InfoHashV2)
				if ferr != nil {
					fmt.Fprintf(os.Stderr, "  [daemon] skipped %s: fetch torrent: %v\n", m.RepoID, ferr)
					continue
				}
				if err := os.WriteFile(tPath, tBytes, 0o644); err != nil {
					fmt.Fprintf(os.Stderr, "  [daemon] skipped %s: write torrent: %v\n", m.RepoID, err)
					continue
				}
			}
			linkRoot, err := crossseed.StageMatch(seedDataDir(home), tName, m.MatchedFiles)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  [daemon] skipped %s: stage symlinks: %v\n", m.RepoID, err)
				continue
			}
			_ = crossseed.StagePadFiles(linkRoot, m.Entry.Manifest, m.MatchedFiles)

			fmap := make(map[string]string, len(m.MatchedFiles))
			for _, mf := range m.MatchedFiles {
				fmap[mf.ManifestPath] = mf.LocalPath
			}
			rec := seedRegistryEntry{
				RepoID:        m.RepoID,
				RepoType:      m.RepoType,
				Subset:        m.Subset,
				InfoHashV1:    m.InfoHashV1,
				InfoHashV2:    m.InfoHashV2,
				TorrentName:   tName,
				SizeBytes:     m.MatchedBytes,
				FileMap:       fmap,
				Partial:       !m.FullMatch,
				CoveredSlices: m.CoveredSliceIDs,
				AddedAt:       time.Now().UTC(),
			}
			replaced := false
			for i := range reg {
				if strings.EqualFold(reg[i].InfoHashV2, m.InfoHashV2) {
					reg[i] = rec
					replaced = true
					break
				}
			}
			if !replaced {
				reg = append(reg, rec)
			}
			registered++
		}
		if err := saveSeedRegistry(home, reg); err != nil {
			return err
		}
		if registered == 0 {
			return fmt.Errorf("no matched repositories could be staged for daemon seeding")
		}
		pid, err := ensureSeedDaemonRunning(home, "", false)
		if err != nil {
			return fmt.Errorf("registered %d repo(s), but failed to start background daemon: %w", registered, err)
		}
		fmt.Printf("[OK] registered %d cross-seeded archive(s) into background daemon (pid=%d, 0 extra disk; manage via `seedvault seed status` / `seedvault seed off`)\n", registered, pid)
		return nil
	}

	// Mode 2: Foreground live P2P seeder with verified heartbeats.
	linksDir := filepath.Join(*stageDir, "links")
	torrentsDir := filepath.Join(*stageDir, "torrents")
	if err := os.MkdirAll(linksDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(torrentsDir, 0o755); err != nil {
		return err
	}

	var maxUp int64
	if strings.TrimSpace(*maxUpload) != "" {
		v, err := parseUploadCap(*maxUpload)
		if err != nil {
			return fmt.Errorf("invalid --max-upload %q: %w", *maxUpload, err)
		}
		maxUp = v
	}
	padMin, padMax, padErr := p2p.ParseLatencyPad(*latencyPad)
	if padErr != nil {
		return padErr
	}

	eng, err := p2p.NewEngine(p2p.Config{
		DataDir:              linksDir,
		ListenPort:           *listenPort,
		Seed:                 true,
		MaxUploadBytesPerSec: maxUp,
		LatencyPadMin:        padMin,
		LatencyPadMax:        padMax,
	})
	if err != nil {
		return err
	}
	defer eng.Close()

	fullHashes := make(map[string]bool)
	sliceReports := make(map[string][]string)
	activeCount := 0

	for _, m := range scanRes.Matches {
		tCache := filepath.Join(torrentsDir, m.InfoHashV2+".torrent")
		tBytes, rerr := os.ReadFile(tCache)
		var tName string
		if rerr == nil && len(tBytes) > 0 {
			if _, gotV2, verr := torrentpack.VerifyTorrentInfoHashes(tBytes); verr == nil && strings.EqualFold(gotV2, m.InfoHashV2) {
				tName, _ = p2p.TorrentName(tBytes)
			}
		}
		if tName == "" {
			var ferr error
			tBytes, tName, ferr = fetchVerifiedTorrent(m.InfoHashV2)
			if ferr != nil {
				fmt.Fprintf(os.Stderr, "  [cross-seed] skipped %s: fetch torrent: %v\n", m.RepoID, ferr)
				continue
			}
			_ = os.WriteFile(tCache, tBytes, 0o644)
		}
		linkRoot, err := crossseed.StageMatch(linksDir, tName, m.MatchedFiles)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  [cross-seed] skipped %s: stage symlinks: %v\n", m.RepoID, err)
			continue
		}
		_ = crossseed.StagePadFiles(linkRoot, m.Entry.Manifest, m.MatchedFiles)

		tor, err := eng.SeedExistingLocal(tBytes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  [cross-seed] skipped %s: %v\n", m.RepoID, err)
			continue
		}
		if tor.BytesCompleted() <= 0 {
			fmt.Fprintf(os.Stderr, "  [cross-seed] skipped %s (0 verified bytes on disk)\n", m.RepoID)
			tor.Drop()
			continue
		}
		activeCount++
		if m.FullMatch && tor.BytesCompleted() >= tor.Length() {
			fullHashes[m.InfoHashV2] = true
		} else if len(m.CoveredSliceIDs) > 0 {
			sliceReports[m.InfoHashV2] = m.CoveredSliceIDs
		}
		pct := 0.0
		if tor.Length() > 0 {
			pct = float64(tor.BytesCompleted()) * 100 / float64(tor.Length())
		}
		fmt.Printf("[seedvault cross-seed] seeding %s (%.1f%% verified on disk, %s, 0 extra bytes copied)\n",
			tName, pct, crossseed.FormatMatchSummary(m))
	}

	if activeCount == 0 {
		return fmt.Errorf("no matched archives could be verified for P2P seeding")
	}

	pid := strings.TrimSpace(*peerID)
	if pid == "" {
		host, _ := os.Hostname()
		if host == "" {
			host = "local"
		}
		pid = "crossseed-" + host
	}
	sendHB := func() {
		if len(fullHashes) == 0 && len(sliceReports) == 0 {
			return
		}
		hashes := make([]string, 0, len(fullHashes))
		for h := range fullHashes {
			hashes = append(hashes, h)
		}
		var slices []catalog.SliceReport
		for h, ids := range sliceReports {
			if !fullHashes[h] && len(ids) > 0 {
				slices = append(slices, catalog.SliceReport{InfoHash: h, SliceIDs: ids})
			}
		}
		body, _ := json.Marshal(map[string]any{
			"peer_id":    pid,
			"region":     *region,
			"infohashes": hashes,
			"slices":     slices,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase+"/api/v1/swarm/heartbeat", bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if resp, err := httpClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}

	sendHB()
	fmt.Printf("[seedvault cross-seed] live zero-copy seeding %d archive(s) (full=%d, slice=%d) on port %d — press Ctrl+C to stop\n",
		activeCount, len(fullHashes), len(sliceReports), *listenPort)

	hbTicker := time.NewTicker(3 * time.Minute)
	defer hbTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Println("\n[seedvault cross-seed] shutting down cleanly...")
			return nil
		case <-hbTicker.C:
			sendHB()
			st := eng.Stats()
			fmt.Printf("[seedvault cross-seed] active=%d peers=%d uploaded=%.1f MB\n",
				st.ActiveTorrents, st.ConnectedPeers, float64(st.BytesWritten)/1e6)
		}
	}
}
