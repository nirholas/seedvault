package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/nirholas/seedvault/pkg/mirror"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/nirholas/seedvault/pkg/catalog"
	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/snapshotcache"
)

func cmdFind(args []string) error {
	fs := flag.NewFlagSet("find", flag.ExitOnError)
	apiURL := fs.String("api", mirror.DefaultGatewayURL(), "Seedvault catalog API URL for verified snapshot sync")
	refresh := fs.Bool("refresh", false, "Force refresh local catalog snapshot cache before lookup")
	offline := fs.Bool("offline", false, "Use only the locally cached catalog snapshot without network calls")
	asJSON := fs.Bool("json", false, "Output matches as JSON")
	trustedWitnesses := fs.String("trusted-witnesses", os.Getenv("SEEDVAULT_TRUSTED_WITNESSES"), "Optional comma-separated Ed25519 witness public keys (hex)")
	allowUnverified := fs.Bool("allow-unverified", false, "Allow unverified catalog entries (unsafe)")
	if err := fs.Parse(reorderFlags(args, map[string]bool{"refresh": true, "offline": true, "json": true, "allow-unverified": true, "h": true, "help": true})); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return fmt.Errorf("usage: seedvault find <local-file-or-sha256> [--api ...] [--refresh] [--offline] [--json]")
	}
	target := strings.TrimSpace(fs.Arg(0))
	if target == "" {
		return fmt.Errorf("file path or SHA-256 hex digest is required")
	}

	var wantSHA string
	var fileSize int64
	if isValidHex64(target) {
		wantSHA = strings.ToLower(target)
	} else {
		fi, err := os.Stat(target)
		if err != nil {
			return fmt.Errorf("stat %s: %w", target, err)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", target)
		}
		fileSize = fi.Size()
		if !*asJSON {
			fmt.Printf("[seedvault] hashing %s (%s)...\n", target, formatSeedBytes(fileSize))
		}
		h, err := sha256File(target)
		if err != nil {
			return fmt.Errorf("hash %s: %w", target, err)
		}
		wantSHA = strings.ToLower(h)
	}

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
	idx := snapshotcache.BuildFileIndex(entries)
	matches := idx.BySHA256[wantSHA]

	type matchOut struct {
		RepoID      string   `json:"repo_id"`
		RepoType    string   `json:"repo_type"`
		Subset      string   `json:"subset,omitempty"`
		Revision    string   `json:"revision"`
		FilePath    string   `json:"file_path"`
		SizeBytes   int64    `json:"size_bytes"`
		SHA256      string   `json:"sha256"`
		InfoHashV2  string   `json:"infohash_v2"`
		OfficialOrg bool     `json:"official_org"`
		HasPickle   bool     `json:"has_pickle_files,omitempty"`
		HasPython   bool     `json:"has_python_code,omitempty"`
		Witnesses   []string `json:"witnesses,omitempty"`
	}

	out := make([]matchOut, 0, len(matches))
	for _, ref := range matches {
		sec := manifest.EffectiveSecurity(ref.Entry.Manifest)
		var witnesses []string
		for _, att := range ref.Entry.Manifest.Attestations {
			witnesses = append(witnesses, manifest.DisplayWitnessLabel(att))
		}
		out = append(out, matchOut{
			RepoID:      ref.Entry.Manifest.RepoID,
			RepoType:    ref.Entry.Manifest.RepoType,
			Subset:      ref.Entry.Manifest.Subset,
			Revision:    ref.Entry.Manifest.Revision,
			FilePath:    ref.File.Path,
			SizeBytes:   ref.File.SizeBytes,
			SHA256:      wantSHA,
			InfoHashV2:  ref.Entry.Manifest.InfoHashV2,
			OfficialOrg: catalog.IsOfficialOrg(ref.Entry.Manifest.RepoID),
			HasPickle:   sec.HasPickleFiles,
			HasPython:   sec.HasPythonCode,
			Witnesses:   witnesses,
		})
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"sha256":           wantSHA,
			"verified_catalog": info.VerifiedEntries,
			"from_cache":       info.FromCache,
			"matches":          out,
		})
	}

	cacheTag := "live"
	if info.FromCache {
		cacheTag = "cached"
		if info.StaleFallback {
			cacheTag = "offline-stale-cache"
		}
	}
	fmt.Printf("SHA-256: %s (%d verified catalog archives, %s)\n", wantSHA, info.VerifiedEntries, cacheTag)
	if len(out) == 0 {
		fmt.Println("No match in verified Seedvault catalog.")
		return nil
	}
	for i, m := range out {
		orgTag := "Community Org"
		if m.OfficialOrg {
			orgTag = "Official Org"
		}
		secTag := "SafeTensors / Clean"
		if m.HasPickle && m.HasPython {
			secTag = "WARNING: Pickle + Custom .py"
		} else if m.HasPickle {
			secTag = "WARNING: Pickle weights"
		} else if m.HasPython {
			secTag = "WARNING: Custom .py code"
		}
		subsetNote := ""
		if m.Subset != "" {
			subsetNote = " [subset=" + m.Subset + "]"
		}
		revShort := m.Revision
		if len(revShort) > 12 {
			revShort = revShort[:12]
		}
		fmt.Printf("\n[%d] %s/%s%s @ %s (%s)\n", i+1, m.RepoType, m.RepoID, subsetNote, revShort, orgTag)
		fmt.Printf("    File:      %s (%s)\n", m.FilePath, formatSeedBytes(m.SizeBytes))
		fmt.Printf("    Security:  %s\n", secTag)
		if len(m.Witnesses) > 0 {
			fmt.Printf("    Witnesses: %s\n", strings.Join(m.Witnesses, ", "))
		}
		pullCmd := fmt.Sprintf("seedvault pull --p2p %s", m.RepoID)
		if m.RepoType == "dataset" {
			pullCmd = fmt.Sprintf("seedvault pull --p2p --type dataset %s", m.RepoID)
		}
		if m.Subset != "" {
			pullCmd += " --subset " + m.Subset
		}
		fmt.Printf("    Pull:      %s\n", pullCmd)
	}
	return nil
}
