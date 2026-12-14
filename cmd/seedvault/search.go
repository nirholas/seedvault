package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/nirholas/seedvault/pkg/mirror"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
)

func cmdSearch(args []string) error {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	apiURL := fs.String("api", mirror.DefaultGatewayURL(), "Seedvault catalog API URL for verified snapshot sync")
	repoType := fs.String("type", "", "Filter by type: model or dataset")
	officialOnly := fs.Bool("official", false, "Only show official allowlisted organizations")
	tier := fs.Int("tier", -1, "Filter by archival tier (0, 1, 2; -1 = all)")
	limit := fs.Int("limit", 25, "Maximum results to display")
	refresh := fs.Bool("refresh", false, "Force refresh local catalog snapshot cache before searching")
	offline := fs.Bool("offline", false, "Search strictly from the locally cached catalog snapshot (zero network)")
	asJSON := fs.Bool("json", false, "Output matches as JSON")
	trustedWitnesses := fs.String("trusted-witnesses", os.Getenv("SEEDVAULT_TRUSTED_WITNESSES"), "Optional comma-separated Ed25519 witness public keys (hex)")
	allowUnverified := fs.Bool("allow-unverified", false, "Allow unverified catalog entries (unsafe)")
	if err := fs.Parse(reorderFlags(args, map[string]bool{
		"official": true, "refresh": true, "offline": true, "json": true,
		"allow-unverified": true, "h": true, "help": true,
	})); err != nil {
		return err
	}

	query := strings.ToLower(strings.TrimSpace(strings.Join(fs.Args(), " ")))
	wantType := strings.ToLower(strings.TrimSpace(*repoType))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	entries, info, err := snapshotcache.Load(ctx, snapshotcache.Options{
		APIURL:              *apiURL,
		ForceRefresh:        *refresh,
		OfflineOnly:         *offline,
		TrustedWitnessesCSV: *trustedWitnesses,
		AllowUnverified:     *allowUnverified,
	})
	if err != nil {
		return err
	}

	var matched []catalog.Entry
	for _, e := range entries {
		if !e.HasTorrentBlob {
			continue
		}
		if wantType != "" && !strings.EqualFold(e.Manifest.RepoType, wantType) {
			continue
		}
		if *officialOnly && !catalog.IsOfficialOrg(e.Manifest.RepoID) {
			continue
		}
		if *tier >= 0 && e.Manifest.Tier != *tier {
			continue
		}
		if query != "" {
			hay := strings.ToLower(strings.Join([]string{
				e.Manifest.RepoID,
				e.Manifest.Subset,
				e.Manifest.Summary,
				strings.Join(e.Manifest.Tags, " "),
			}, " "))
			allTerms := true
			for _, term := range strings.Fields(query) {
				if !strings.Contains(hay, term) {
					allTerms = false
					break
				}
			}
			if !allTerms {
				continue
			}
		}
		matched = append(matched, e)
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Manifest.Tier != matched[j].Manifest.Tier {
			return matched[i].Manifest.Tier < matched[j].Manifest.Tier
		}
		if matched[i].SeederCount != matched[j].SeederCount {
			return matched[i].SeederCount > matched[j].SeederCount
		}
		return matched[i].Manifest.RepoID < matched[j].Manifest.RepoID
	})

	totalMatched := len(matched)
	if *limit > 0 && len(matched) > *limit {
		matched = matched[:*limit]
	}

	type searchRow struct {
		RepoID      string `json:"repo_id"`
		RepoType    string `json:"repo_type"`
		Subset      string `json:"subset,omitempty"`
		Tier        int    `json:"tier"`
		SizeBytes   int64  `json:"size_bytes"`
		Seeders     int    `json:"seeders"`
		OfficialOrg bool   `json:"official_org"`
		HasPickle   bool   `json:"has_pickle_files,omitempty"`
		HasPython   bool   `json:"has_python_code,omitempty"`
		HasDHT      bool   `json:"has_dht_record,omitempty"`
		InfoHashV2  string `json:"infohash_v2"`
	}
	rows := make([]searchRow, 0, len(matched))
	for _, e := range matched {
		sec := manifest.EffectiveSecurity(e.Manifest)
		rows = append(rows, searchRow{
			RepoID:      e.Manifest.RepoID,
			RepoType:    e.Manifest.RepoType,
			Subset:      e.Manifest.Subset,
			Tier:        e.Manifest.Tier,
			SizeBytes:   e.Manifest.TotalSizeBytes,
			Seeders:     e.SeederCount,
			OfficialOrg: catalog.IsOfficialOrg(e.Manifest.RepoID),
			HasPickle:   sec.HasPickleFiles,
			HasPython:   sec.HasPythonCode,
			HasDHT:      e.DHTRecord != nil,
			InfoHashV2:  e.Manifest.InfoHashV2,
		})
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"query":            query,
			"total_matched":    totalMatched,
			"verified_catalog": info.VerifiedEntries,
			"from_cache":       info.FromCache,
			"items":            rows,
		})
	}

	cacheTag := "live"
	if info.FromCache {
		cacheTag = "cached"
		if info.StaleFallback {
			cacheTag = "offline-stale"
		}
	}
	fmt.Printf("Seedvault Verified Catalog: %d match(es) (showing %d of %d verified archives, %s)\n",
		totalMatched, len(rows), info.VerifiedEntries, cacheTag)
	if len(rows) == 0 {
		if hint := emptySearchHint(info.FromCache, info.VerifiedEntries); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		return nil
	}
	for _, r := range rows {
		label := r.RepoID
		if r.Subset != "" {
			label += " [" + r.Subset + "]"
		}
		var flags []string
		if r.RepoType == "dataset" {
			flags = append(flags, "dataset")
		}
		if r.OfficialOrg {
			flags = append(flags, "official")
		}
		if r.HasDHT {
			flags = append(flags, "dht")
		}
		if r.HasPickle {
			flags = append(flags, "PICKLE")
		}
		if r.HasPython {
			flags = append(flags, "CUSTOM-.PY")
		}
		flagStr := ""
		if len(flags) > 0 {
			flagStr = " [" + strings.Join(flags, ", ") + "]"
		}
		fmt.Printf("  T%d  %-44s  %9s  %3d seeders%s\n",
			r.Tier, label, formatSeedBytes(r.SizeBytes), r.Seeders, flagStr)
	}
	return nil
}

// emptySearchHint explains a search with no matches when the reason is likely not the query:
// a cached snapshot that predates recent publishes, or a catalog with no verified archives.
func emptySearchHint(fromCache bool, verifiedEntries int) string {
	switch {
	case fromCache:
		return "hint: these results come from a cached catalog snapshot; run with --refresh to fetch the latest."
	case verifiedEntries == 0:
		return "hint: this catalog has no verified archives yet (placeholders are not searchable). Publish one with `seedvault index-hf --publish`; see the README."
	}
	return ""
}
