// Command seedvault-seeder runs a self-healing community seeder node with embedded
// BitTorrent + Mainline DHT + BEP-19 WebSeed swarming and watch-folder handoff.
package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/nirholas/seedvault/pkg/mirror"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/p2p"
	"github.com/nirholas/seedvault/pkg/pow"
	"github.com/nirholas/seedvault/pkg/seeder"
	"github.com/nirholas/seedvault/pkg/tornet"
	"github.com/nirholas/seedvault/pkg/updater"
)

const version = "0.1.1"

func main() {
	api := flag.String("api", mirror.DefaultGatewayURL(), "Seedvault catalog API URL")
	mirrorsStr := flag.String("mirrors", envOr("SEEDVAULT_MIRRORS", ""), "Optional comma-separated failover mirror URLs (default: automatic global HTTPS mirrors when using seedvault.example)")
	trustedWitnessesCSV := flag.String("trusted-witnesses", envOr("SEEDVAULT_TRUSTED_WITNESSES", ""), "Optional comma-separated Ed25519 witness public keys (hex) overriding Seedvault's pinned witnesses")
	allowUnverified := flag.Bool("allow-unverified", envOr("SEEDVAULT_ALLOW_UNVERIFIED", "false") == "true", "Allow adopting manifests without a trusted Ed25519 witness signature (unsafe)")
	peerID := flag.String("peer-id", envOr("SEEDVAULT_PEER_ID", ""), "Unique seeder node identifier")
	region := flag.String("region", envOr("SEEDVAULT_REGION", "global"), "Geographic region label (e.g. eu-central, us-east)")
	dataDir := flag.String("data-dir", envOr("SEEDVAULT_DATA_DIR", "/data"), "Local storage directory")
	watchDir := flag.String("watch-dir", envOr("TORRENT_WATCH_DIR", ""), "Optional BitTorrent client watch folder (defaults to <data-dir>/watch)")
	budgetStr := flag.String("budget", envOr("STORAGE_BUDGET", "500GB"), "Maximum storage budget (e.g. 100GB, 500GB, 2TB)")
	strategy := flag.String("strategy", envOr("STRATEGY", "endangered-first"), "Replication strategy: endangered-first or tier0-only")
	enableP2P := flag.Bool("p2p", envOr("ENABLE_P2P", "true") == "true", "Run embedded BitTorrent + Mainline DHT + WebSeed engine")
	listenPort := flag.Int("listen-port", envIntOr("TORRENT_PORT", 6881), "BitTorrent TCP/UDP listen port (0 = ephemeral)")
	maxUploadStr := flag.String("max-upload", envOr("MAX_UPLOAD_RATE", ""), "Optional upload rate cap per second (e.g. 10MB, 50MB, 0=unlimited)")
	latencyPadStr := flag.String("latency-pad", envOr("LATENCY_PAD_MS", ""), "Optional P2P/DHT outbound RTT padding to resist timing geolocation (e.g. 50ms-200ms)")
	enableRebalance := flag.Bool("rebalance", envOr("ENABLE_REBALANCE", "true") == "true", "Automatically swap over-replicated repos (>25 seeders) to rescue endangered Tier-0 repos (<3 seeders)")
	overSeeders := flag.Int("rebalance-over-seeders", envIntOr("REBALANCE_OVER_SEEDERS", seeder.DefaultOverReplicatedThreshold), "Over-replicated seeder count threshold for rebalancing eviction")
	endangeredSeeders := flag.Int("rebalance-endangered-seeders", envIntOr("REBALANCE_ENDANGERED_SEEDERS", seeder.DefaultEndangeredThreshold), "Tier-0 seeder count threshold triggering rescue rebalancing")
	minHoldStr := flag.String("rebalance-min-hold", envOr("REBALANCE_MIN_HOLD", "30m"), "Minimum duration to hold an adopted repo before eligible for rebalance swap")
	pollSec := flag.Int("poll-seconds", 300, "Swarm rebalance & heartbeat interval in seconds")
	dryRun := flag.Bool("dry-run", false, "Log planned adoptions without writing files or sending heartbeats")
	once := flag.Bool("once", false, "Run a single sync cycle and exit")
	showVersion := flag.Bool("version", false, "Print version info and exit")
	mine := flag.Bool("mine", envOr("ENABLE_MINING", "false") == "true", "Also mine storage-bound proof of work with the archives this node holds")
	minerKey := flag.String("miner-key", envOr("MINER_KEY_FILE", ""), "Miner Ed25519 key file (default <data-dir>/miner.key, created if missing)")
	minerThreads := flag.Int("miner-threads", envIntOr("MINER_THREADS", 1), "Mining threads (each performs one 16 KiB random disk read per attempt)")
	minerPayout := flag.String("miner-payout", envOr("MINER_PAYOUT", ""), "Optional payout address recorded with every solution")
	flag.Parse()

	if *showVersion {
		fmt.Printf("seedvault-seeder %s (https://seedvault.example)\n", version)
		return
	}

	budgetBytes, err := seeder.ParseByteSize(*budgetStr)
	if err != nil {
		log.Fatalf("invalid STORAGE_BUDGET %q: %v", *budgetStr, err)
	}
	minHold, err := time.ParseDuration(*minHoldStr)
	if err != nil {
		log.Fatalf("invalid REBALANCE_MIN_HOLD %q: %v", *minHoldStr, err)
	}
	var maxUploadBps int64
	if raw := strings.TrimSpace(*maxUploadStr); raw != "" && raw != "0" && !strings.EqualFold(raw, "unlimited") {
		raw = strings.TrimSuffix(strings.TrimSuffix(raw, "/s"), "/S")
		maxUploadBps, err = seeder.ParseByteSize(raw)
		if err != nil {
			log.Fatalf("invalid MAX_UPLOAD_RATE %q: %v", *maxUploadStr, err)
		}
	}
	padMin, padMax, err := p2p.ParseLatencyPad(*latencyPadStr)
	if err != nil {
		log.Fatalf("invalid LATENCY_PAD_MS %q: %v", *latencyPadStr, err)
	}

	resolvedWatchDir := strings.TrimSpace(*watchDir)
	if resolvedWatchDir == "" {
		resolvedWatchDir = filepath.Join(*dataDir, "watch")
	}

	var extraMirrors []string
	if strings.TrimSpace(*mirrorsStr) != "" {
		extraMirrors = strings.Split(*mirrorsStr, ",")
	}

	var trustedSet map[string]bool
	if strings.TrimSpace(*trustedWitnessesCSV) != "" {
		var wErr error
		trustedSet, wErr = manifest.ParseTrustedWitnessKeysStrict(*trustedWitnessesCSV)
		if wErr != nil {
			log.Fatalf("invalid --trusted-witnesses: %v", wErr)
		}
	}

	d, err := seeder.NewDaemon(seeder.Config{
		PeerID:                  *peerID,
		Region:                  *region,
		CatalogAPI:              *api,
		Mirrors:                 extraMirrors,
		TrustedWitnesses:        trustedSet,
		AllowUnverified:         *allowUnverified,
		DataDir:                 *dataDir,
		WatchDir:                resolvedWatchDir,
		StorageBudget:           budgetBytes,
		Strategy:                *strategy,
		PollInterval:            time.Duration(*pollSec) * time.Second,
		EnableEmbeddedP2P:       *enableP2P,
		ListenPort:              *listenPort,
		MaxUploadBytesPerSec:    maxUploadBps,
		LatencyPadMin:           padMin,
		LatencyPadMax:           padMax,
		DisableRebalance:        !*enableRebalance,
		OverReplicatedThreshold: *overSeeders,
		EndangeredThreshold:     *endangeredSeeders,
		MinHoldDuration:         minHold,
		DryRun:                  *dryRun,
	})
	if err != nil {
		log.Fatalf("failed to initialize seedvault-seeder: %v", err)
	}
	defer d.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if padMax > 0 {
		log.Printf("[seedvault-seeder] P2P/DHT RTT latency padding enabled: %s..%s (pair with VPN/proxy for full IP privacy)", padMin, padMax)
	}

	if *once {
		if err := d.SyncOnce(ctx); err != nil {
			log.Fatalf("sync failed: %v", err)
		}
		return
	}

	// Non-blocking 24h update awareness check (opt-out via SEEDVAULT_NO_UPDATE_CHECK=1).
	if !updater.Disabled() && !*dryRun {
		go func() {
			check := func() {
				cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				res, err := updater.CheckLatest(cctx, updater.Options{
					CurrentVersion: version,
					CacheDir:       *dataDir,
				})
				cancel()
				if err == nil && res.UpdateAvailable {
					log.Printf("[seedvault-seeder] update available: v%s -> v%s (Docker: pull ghcr.io/nirholas/seedvault-seeder:latest | Native: run `seedvault update --all`)",
						res.CurrentVersion, res.LatestVersion)
				}
			}
			check()
			t := time.NewTicker(24 * time.Hour)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					check()
				}
			}
		}()
	}

	if *mine && !*dryRun {
		keyPath := strings.TrimSpace(*minerKey)
		if keyPath == "" {
			keyPath = filepath.Join(*dataDir, "miner.key")
		}
		key, created, err := pow.LoadOrCreateKey(keyPath)
		if err != nil {
			log.Fatalf("miner key: %v", err)
		}
		if created {
			log.Printf("[seedvault-seeder] created miner key %s (back it up: credited work belongs to it)", keyPath)
		}
		go func() {
			err := pow.RunMiner(ctx, pow.ClientConfig{
				API:                 *api,
				Key:                 key,
				Payout:              strings.TrimSpace(*minerPayout),
				Threads:             *minerThreads,
				DataDirs:            []string{*dataDir},
				CacheDir:            filepath.Join(*dataDir, "pow-cache"),
				HTTP:                tornet.NewHTTPClient(2 * time.Minute),
				TrustedWitnessesCSV: *trustedWitnessesCSV,
				AllowUnverified:     *allowUnverified,
			})
			if err != nil {
				log.Printf("[seedvault-seeder] miner stopped: %v", err)
			}
		}()
	}

	if err := d.Run(ctx); err != nil {
		log.Fatalf("seeder exited with error: %v", err)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
