package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/dhtkeep"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/mirror"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
	"github.com/nirholas/seedvault/pkg/tornet"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

func cmdResolve(args []string) error {
	fs := flag.NewFlagSet("resolve", flag.ExitOnError)
	repoType := fs.String("type", "model", "model or dataset")
	subset := fs.String("subset", "", "Optional v0.2 archive subset label (e.g. eng_Latn)")
	apiURL := fs.String("api", mirror.DefaultGatewayURL(), "Seedvault catalog API URL (skipped when --dht is set)")
	dhtOnly := fs.Bool("dht", false, "Resolve strictly via serverless Mainline BitTorrent DHT (BEP-44 Ed25519 mutable items, zero HTTP/DNS)")
	timeout := fs.Duration("timeout", 20*time.Second, "Timeout for DHT/HTTP resolution")
	asJSON := fs.Bool("json", false, "Output resolved pointer as JSON")
	trustedWitnesses := fs.String("trusted-witnesses", os.Getenv("SEEDVAULT_TRUSTED_WITNESSES"), "Optional comma-separated Ed25519 witness public keys (hex)")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"dht": true, "json": true, "h": true, "help": true})); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: seedvault resolve <org/repo> [--type model|dataset] [--subset ...] [--dht] [--json]")
	}
	repoID := strings.TrimSpace(fs.Arg(0))
	if strings.TrimSpace(*trustedWitnesses) != "" {
		if _, err := manifest.ParseTrustedWitnessKeysStrict(*trustedWitnesses); err != nil {
			return fmt.Errorf("invalid --trusted-witnesses: %w", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	// Try HTTP catalog + mirror failover first unless --dht is explicitly requested.
	if !*dhtOnly {
		apiBase := strings.TrimRight(*apiURL, "/")
		candidates := mirror.BuildCandidateList(apiBase, nil)
		entryPath := fmt.Sprintf("/api/v1/repos/%s/%s", *repoType, repoID)
		if strings.TrimSpace(*subset) != "" {
			entryPath += "?subset=" + url.QueryEscape(strings.TrimSpace(*subset))
		}
		client := tornet.NewHTTPClient(*timeout)
		if resp, winner, err := mirror.GetWithFailover(rctx, client, candidates, entryPath); err == nil {
			defer resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var entry catalog.Entry
				if json.NewDecoder(io.LimitReader(resp.Body, 25<<20)).Decode(&entry) == nil && entry.HasTorrentBlob {
					if err := verifyEntryWitness(&entry, *repoType, repoID, *subset, apiBase, *trustedWitnesses, false, nil); err != nil {
						return err
					}
					if *asJSON {
						enc := json.NewEncoder(os.Stdout)
						enc.SetIndent("", "  ")
						return enc.Encode(map[string]any{
							"source":      "http",
							"gateway":     winner,
							"repo_type":   entry.Manifest.RepoType,
							"repo_id":     entry.Manifest.RepoID,
							"subset":      entry.Manifest.Subset,
							"revision":    entry.Manifest.Revision,
							"infohash_v2": entry.Manifest.InfoHashV2,
							"infohash_v1": entry.Manifest.InfoHashV1,
							"size_bytes":  entry.Manifest.TotalSizeBytes,
							"magnet_uri":  entry.Manifest.MagnetURI,
							"has_dht":     entry.DHTRecord != nil,
						})
					}
					fmt.Printf("[HTTP] %s/%s @ %s (via %s)\n", entry.Manifest.RepoType, entry.Manifest.RepoID, entry.Manifest.Revision, winner)
					fmt.Printf("  InfoHash v2: %s\n", entry.Manifest.InfoHashV2)
					if entry.Manifest.InfoHashV1 != "" {
						fmt.Printf("  InfoHash v1: %s\n", entry.Manifest.InfoHashV1)
					}
					fmt.Printf("  Size:        %s\n", formatSeedBytes(entry.Manifest.TotalSizeBytes))
					fmt.Printf("  DHT Pointer: %v\n", entry.DHTRecord != nil)
					fmt.Printf("  Magnet:      %s\n", entry.Manifest.MagnetURI)
					return nil
				}
			}
		}
		if !*asJSON {
			fmt.Fprintf(os.Stderr, "[seedvault] HTTP gateways unreachable or repo not found; falling back to serverless BEP-44 Mainline DHT...\n")
		}
	}

	trustedKeys, _ := manifest.ResolveTrustedWitnessKeys(*apiURL, *trustedWitnesses)
	if len(trustedKeys) == 0 {
		trustedKeys = manifest.DefaultTrustedWitnessSet()
	}
	resolved, err := resolveViaDHT(rctx, *repoType, repoID, *subset, trustedKeys)
	if err != nil {
		return err
	}
	canonName := torrentpack.CanonicalSubsetName(repoID, *subset, resolved.Payload.Revision)
	magnet := resolved.Payload.MagnetURI(canonName)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"source":           "bep44-dht",
			"witness":          resolved.WitnessLabel,
			"public_key_hex":   resolved.PublicKeyHex,
			"seq":              resolved.Seq,
			"repo_type":        *repoType,
			"repo_id":          repoID,
			"subset":           *subset,
			"revision":         resolved.Payload.Revision,
			"infohash_v2":      resolved.Payload.InfoHashV2,
			"infohash_v1":      resolved.Payload.InfoHashV1,
			"size_bytes":       resolved.Payload.SizeBytes,
			"has_pickle_files": resolved.Payload.HasPickleFiles(),
			"has_python_code":  resolved.Payload.HasPythonCode(),
			"timestamp":        time.Unix(resolved.Payload.Timestamp, 0).UTC().Format(time.RFC3339),
			"magnet_uri":       magnet,
		})
	}
	fmt.Printf("[BEP-44 DHT] %s/%s @ %s (Ed25519 verified: %s, seq=%d)\n",
		*repoType, repoID, resolved.Payload.Revision, resolved.WitnessLabel, resolved.Seq)
	fmt.Printf("  InfoHash v2: %s\n", resolved.Payload.InfoHashV2)
	if resolved.Payload.InfoHashV1 != "" {
		fmt.Printf("  InfoHash v1: %s\n", resolved.Payload.InfoHashV1)
	}
	fmt.Printf("  Size:        %s\n", formatSeedBytes(resolved.Payload.SizeBytes))
	fmt.Printf("  Signed:      %s\n", time.Unix(resolved.Payload.Timestamp, 0).UTC().Format(time.RFC3339))
	if resolved.Payload.HasPickleFiles() || resolved.Payload.HasPythonCode() {
		printSecurityWarnings(repoID, manifest.SecurityAudit{
			HasPickleFiles: resolved.Payload.HasPickleFiles(),
			HasPythonCode:  resolved.Payload.HasPythonCode(),
		}, os.Stderr)
	}
	fmt.Printf("  Magnet:      %s\n", magnet)
	return nil
}

func resolveViaDHT(ctx context.Context, repoType, repoID, subset string, trustedKeys map[string]bool) (*dhtkeep.ResolvedRepo, error) {
	srv, err := dhtkeep.StartServer(ctx, ":0", nil)
	if err != nil {
		return nil, err
	}
	defer srv.Close()
	return dhtkeep.ResolveRepo(ctx, srv, repoType, repoID, subset, trustedKeys)
}

// cmdDHTBackfill signs pre-signed BEP-44 DHT envelopes locally using an offline witness key
// and uploads them via POST /api/v1/dht/records so mirrors and seeders can refresh Mainline DHT
// with zero private keys on any server.
func cmdDHTBackfill(args []string) error {
	fs := flag.NewFlagSet("dht-backfill", flag.ExitOnError)
	apiURL := fs.String("api", mirror.DefaultGatewayURL(), "Seedvault primary catalog API URL")
	publishToken := fs.String("publish-token", os.Getenv("SEEDVAULT_PUBLISH_TOKEN"), "Bearer publish token")
	signKeyPath := fs.String("sign-key", os.Getenv("SEEDVAULT_SIGN_KEY"), "Local Ed25519 witness private key file (hex)")
	forceAll := fs.Bool("force", false, "Re-sign entries that already carry a dht_record")
	dryRun := fs.Bool("dry-run", false, "Show how many entries would be signed without posting")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"force": true, "dry-run": true, "h": true, "help": true})); err != nil {
		return err
	}
	if strings.TrimSpace(*signKeyPath) == "" {
		return fmt.Errorf("--sign-key is required")
	}
	priv, err := loadPrivateKeyHex(*signKeyPath)
	if err != nil {
		return err
	}
	if !*dryRun && strings.TrimSpace(*publishToken) == "" {
		return fmt.Errorf("--publish-token (or SEEDVAULT_PUBLISH_TOKEN) is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	apiBase := strings.TrimRight(strings.TrimSpace(*apiURL), "/")
	entries, _, err := snapshotcache.Load(ctx, snapshotcache.Options{
		APIURL:       apiBase,
		ForceRefresh: true,
	})
	if err != nil {
		return err
	}

	type batchItem struct {
		RepoType  string          `json:"repo_type"`
		RepoID    string          `json:"repo_id"`
		Subset    string          `json:"subset,omitempty"`
		DHTRecord *dhtkeep.Record `json:"dht_record"`
	}
	var batch []batchItem
	skipped, failed := 0, 0
	for _, e := range entries {
		if !e.HasTorrentBlob || !isValidHex64(e.Manifest.InfoHashV2) {
			continue
		}
		if e.DHTRecord != nil && !*forceAll {
			skipped++
			continue
		}
		seq := time.Now().UTC().Unix()
		if e.DHTRecord != nil && e.DHTRecord.Seq >= seq {
			seq = e.DHTRecord.Seq + 1
		}
		rec, serr := dhtkeep.SignManifest(e.Manifest, priv, seq)
		if serr != nil {
			failed++
			fmt.Fprintf(os.Stderr, "  [skip] %s: %v\n", e.Manifest.RepoID, serr)
			continue
		}
		batch = append(batch, batchItem{
			RepoType:  e.Manifest.RepoType,
			RepoID:    e.Manifest.RepoID,
			Subset:    e.Manifest.Subset,
			DHTRecord: rec,
		})
	}
	if *dryRun {
		fmt.Printf("[OK] dht-backfill dry-run (would_sign=%d skipped=%d failed=%d)\n", len(batch), skipped, failed)
		return nil
	}

	client := tornet.NewHTTPClient(30 * time.Second)
	signed := 0
	const chunkSize = 100
	for start := 0; start < len(batch); start += chunkSize {
		end := start + chunkSize
		if end > len(batch) {
			end = len(batch)
		}
		chunk := batch[start:end]
		body, _ := json.Marshal(map[string]any{"records": chunk})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiBase+"/api/v1/dht/records", bytes.NewReader(body))
		if err != nil {
			failed += len(chunk)
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+*publishToken)
		resp, err := client.Do(req)
		if err != nil {
			failed += len(chunk)
			fmt.Fprintf(os.Stderr, "  [err] batch %d..%d: %v\n", start+1, end, err)
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			failed += len(chunk)
			fmt.Fprintf(os.Stderr, "  [HTTP %d] batch %d..%d: %s\n", resp.StatusCode, start+1, end, strings.TrimSpace(string(respBody)))
			continue
		}
		var out struct {
			Applied int      `json:"applied"`
			Errors  []string `json:"errors"`
		}
		if json.Unmarshal(respBody, &out) == nil && out.Applied > 0 {
			signed += out.Applied
			failed += len(out.Errors)
		} else {
			signed += len(chunk)
		}
	}
	fmt.Printf("[OK] dht-backfill complete (signed=%d skipped=%d failed=%d)\n", signed, skipped, failed)
	return nil
}
