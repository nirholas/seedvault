package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/nirholas/seedvault/pkg/mirror"
	"github.com/nirholas/seedvault/pkg/pow"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
	"github.com/nirholas/seedvault/pkg/tornet"
)

func cmdMine(args []string) error {
	if len(args) > 0 && args[0] == "status" {
		return cmdMineStatus(args[1:])
	}
	fs := flag.NewFlagSet("mine", flag.ExitOnError)
	api := fs.String("api", mirror.DefaultGatewayURL(), "Coordinating Seedvault gateway (serves /api/v1/pow/*)")
	keyPath := fs.String("key", filepath.Join(defaultSeedvaultHome(), "miner.key"), "Miner Ed25519 key (hex, `seedvault keygen` format); created if missing")
	payout := fs.String("payout", os.Getenv("SEEDVAULT_POW_PAYOUT"), "Optional payout address recorded with every solution (signed, so it can't be swapped)")
	threads := fs.Int("threads", runtime.NumCPU(), "Mining threads (each does one 16 KiB random read per attempt)")
	maxSolutions := fs.Int("max-solutions", 0, "Stop after this many accepted solutions (0 = run until interrupted)")
	trusted := fs.String("trusted-witnesses", os.Getenv("SEEDVAULT_TRUSTED_WITNESSES"), "Comma-separated Ed25519 witness keys (hex) that catalog manifests must be signed by")
	allowUnverified := fs.Bool("allow-unverified", false, "Use catalog entries without a trusted witness signature (unsafe)")
	var dataDirs multiStringFlag
	fs.Var(&dataDirs, "data-dir", "Directory holding archives (repeatable): a seedvault-seeder data dir, a pull output dir, or a folder of archives")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), `Usage: seedvault mine [flags]
       seedvault mine status [--api URL]

Storage-bound proof of work: every attempt reads a random 16 KiB block of the
current epoch's archives, so your mining rate grows with how much of the archive
you keep on local disk. See docs/proof-of-work.md.

Flags:
`)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(dataDirs) == 0 {
		dataDirs = append(dataDirs, filepath.Join(defaultSeedvaultHome(), "seed"), ".")
	}
	key, created, err := pow.LoadOrCreateKey(*keyPath)
	if err != nil {
		return err
	}
	if created {
		fmt.Fprintf(os.Stderr, "Created miner key %s (back it up: credited work belongs to this key)\n", *keyPath)
	}
	fmt.Fprintf(os.Stderr, "Miner public key: %s\n", hex.EncodeToString(key.Public().(ed25519.PublicKey)))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return pow.RunMiner(ctx, pow.ClientConfig{
		API:                 *api,
		Key:                 key,
		Payout:              strings.TrimSpace(*payout),
		Threads:             *threads,
		DataDirs:            dataDirs,
		CacheDir:            snapshotcache.DefaultCacheDir(),
		HTTP:                tornet.NewHTTPClient(2 * time.Minute),
		TrustedWitnessesCSV: *trusted,
		AllowUnverified:     *allowUnverified,
		MaxSolutions:        *maxSolutions,
	})
}

func cmdMineStatus(args []string) error {
	fs := flag.NewFlagSet("mine status", flag.ExitOnError)
	api := fs.String("api", mirror.DefaultGatewayURL(), "Coordinating Seedvault gateway")
	top := fs.Int("top", 10, "Miners to list")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	client := tornet.NewHTTPClient(2 * time.Minute)
	ch, err := pow.FetchChallenge(ctx, client, *api)
	if err != nil {
		return err
	}
	fmt.Printf("Epoch %d  (%s → %s)\n", ch.Epoch, ch.StartsAt.Format(time.RFC3339), ch.EndsAt.Format(time.RFC3339))
	fmt.Printf("  recall set: %d archives, %d blocks (%.1f GiB)\n", len(ch.Recall), ch.TotalBlocks, float64(ch.TotalBlocks)*pow.BlockSize/(1<<30))
	fmt.Printf("  difficulty: ~%s attempts per solution\n", ch.ExpectedAttempts)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(*api, "/")+"/api/v1/pow/ledger", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("ledger HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var view pow.LedgerView
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&view); err != nil {
		return err
	}
	fmt.Printf("  solutions this epoch: %d   total credited work: %s attempts\n\n", view.EpochSolutions, view.TotalWork)
	fmt.Println("Top miners by credited work:")
	for i, m := range view.Miners {
		if i >= *top {
			break
		}
		payout := ""
		if m.Payout != "" {
			payout = "  payout=" + m.Payout
		}
		fmt.Printf("  %2d. %s…  %d solutions  work=%s%s\n", i+1, m.Miner[:16], m.Solutions, m.Work, payout)
	}
	if len(view.Miners) == 0 {
		fmt.Println("  (none yet)")
	}
	return nil
}
