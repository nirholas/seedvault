package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/nirholas/seedvault/pkg/tornet"
)

func cmdTor(args []string) error {
	if len(args) == 0 {
		printTorUsage(os.Stderr)
		return errors.New("missing tor subcommand")
	}
	switch args[0] {
	case "status":
		return cmdTorStatus(args[1:])
	case "address":
		return cmdTorAddress(args[1:])
	case "help", "-h", "--help":
		printTorUsage(os.Stdout)
		return nil
	}
	printTorUsage(os.Stderr)
	return fmt.Errorf("unknown tor subcommand %q", args[0])
}

func printTorUsage(w io.Writer) {
	fmt.Fprint(w, `Usage:
  seedvault tor status [--probe URL]   Show the Tor routing mode and whether a Tor SOCKS proxy is reachable
  seedvault tor address [--data-dir D] Print the stable .onion address seedvault-api serves from D/tor

Environment:
  SEEDVAULT_TOR=off|onion|all   onion (default): only .onion hosts use Tor; all: every HTTP request uses Tor
  SEEDVAULT_TOR_PROXY           SOCKS5 proxy, e.g. socks5h://127.0.0.1:9050 (default: probe 9050, then 9150)
  SEEDVAULT_TOR_ALLOW_P2P=true  permit direct BitTorrent/DHT traffic while SEEDVAULT_TOR=all (exposes your IP)
`)
}

func cmdTorStatus(args []string) error {
	fs := flag.NewFlagSet("tor status", flag.ExitOnError)
	probe := fs.String("probe", "", "Fetch this URL through the current Tor policy and report the result (makes one network request)")
	timeout := fs.Duration("timeout", 90*time.Second, "Timeout for --probe")
	if err := fs.Parse(args); err != nil {
		return err
	}
	mode := tornet.CurrentMode()
	fmt.Printf("Tor mode:        %s\n", mode)
	switch mode {
	case tornet.ModeOff:
		fmt.Println("                 Tor is disabled; .onion mirrors are refused.")
	case tornet.ModeOnion:
		fmt.Println("                 .onion hosts use Tor; clearnet hosts connect directly.")
	case tornet.ModeAll:
		fmt.Println("                 Every HTTP request uses Tor with remote DNS; no clearnet fallback.")
		if tornet.AllowP2PInAllMode() {
			fmt.Println("BitTorrent/DHT:  ALLOWED over the clearnet (SEEDVAULT_TOR_ALLOW_P2P=true): peers see your real IP")
		} else {
			fmt.Println("BitTorrent/DHT:  blocked (use HTTP webseeds; set SEEDVAULT_TOR_ALLOW_P2P=true to override)")
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	pc, err := tornet.ResolveProxy(ctx)
	cancel()
	if err != nil {
		fmt.Printf("SOCKS proxy:     not reachable\n                 %v\n", err)
		if mode == tornet.ModeAll {
			return errors.New("SEEDVAULT_TOR=all but no Tor proxy is reachable: every network request will fail")
		}
	} else {
		fmt.Printf("SOCKS proxy:     %s (%s)\n", pc.Addr, pc.Source)
	}

	if *probe == "" {
		return nil
	}
	pctx, pcancel := context.WithTimeout(context.Background(), *timeout)
	defer pcancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, *probe, nil)
	if err != nil {
		return err
	}
	viaTor, err := tornet.RouteViaTor(req.URL.Host)
	if err != nil {
		return err
	}
	start := time.Now()
	resp, err := tornet.NewHTTPClient(0).Do(req)
	if err != nil {
		return fmt.Errorf("probe failed: %w", err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	route := "direct"
	if viaTor {
		route = "via Tor"
	}
	fmt.Printf("Probe:           %s -> HTTP %d in %s (%s)\n", *probe, resp.StatusCode, time.Since(start).Round(time.Millisecond), route)
	return nil
}

func cmdTorAddress(args []string) error {
	fs := flag.NewFlagSet("tor address", flag.ExitOnError)
	dataDir := fs.String("data-dir", envOrDefault("SEEDVAULT_DATA_DIR", "./data"), "seedvault-api data directory (the key lives in <data-dir>/tor)")
	create := fs.Bool("create", false, "Generate the onion key if it doesn't exist yet (lets you learn the address before first deploy)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	dir := filepath.Join(*dataDir, "tor")
	if _, err := os.Stat(filepath.Join(dir, "hs_ed25519_seed")); errors.Is(err, os.ErrNotExist) && !*create {
		return fmt.Errorf("no onion key in %s yet; start seedvault-api with --tor-hidden-service, or pass --create", dir)
	}
	id, created, err := tornet.LoadOrCreateOnionIdentity(dir)
	if err != nil {
		return err
	}
	if created {
		fmt.Fprintf(os.Stderr, "generated a new onion key in %s; back it up, it IS the address\n", dir)
	}
	fmt.Println("http://" + id.Hostname())
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}
