package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nirholas/seedvault/pkg/mirror"
	"github.com/nirholas/seedvault/pkg/tornet"
)

// onionState tracks this gateway's own Tor onion service for /healthz and /api/v1/mirrors.
type onionState struct {
	mu     sync.RWMutex
	url    string
	status string // "starting", "published", or an error description
}

func (o *onionState) snapshot() (url, status string) {
	if o == nil {
		return "", ""
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.url, o.status
}

func (o *onionState) set(url, status string) {
	o.mu.Lock()
	o.url, o.status = url, status
	o.mu.Unlock()
}

// onionOptions configures the built-in onion service.
type onionOptions struct {
	Enabled     bool
	DataDir     string
	ControlAddr string
	Launch      bool
	TorBinary   string
	ListenAddr  string // where the onion-only HTTP listener binds (default 127.0.0.1:0)
	TargetAddr  string // where tor should connect; defaults to the listener's address
}

// forwardingHeaders are client-supplied hints that only a trusted reverse proxy may set.
var forwardingHeaders = []string{
	"X-Forwarded-For", "X-Real-IP", "Forwarded", "CF-Connecting-IP", "True-Client-IP",
	"X-Forwarded-Host", "X-Forwarded-Proto", "X-Client-IP",
}

// onionOnlyHandler serves requests arriving through the onion service. Tor connects from
// 127.0.0.1, which --trust-proxy treats as a trusted reverse proxy by default, so a Tor
// client could otherwise forge X-Real-IP / X-Forwarded-For and dodge per-IP rate limits.
// Every forwarding header is stripped: onion clients are anonymous by design and share
// the loopback identity for rate limiting.
func onionOnlyHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, h := range forwardingHeaders {
			r.Header.Del(h)
		}
		next.ServeHTTP(w, r)
	})
}

// startOnionService opens the onion-only listener, serves handler on it, and publishes it
// as a Tor onion service in the background, retrying until it succeeds or ctx ends.
// It returns the listener's server so the caller can shut it down.
func startOnionService(ctx context.Context, opts onionOptions, handler http.Handler, state *onionState, wg *sync.WaitGroup) (*http.Server, error) {
	listen := strings.TrimSpace(opts.ListenAddr)
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	target := strings.TrimSpace(opts.TargetAddr)
	if target == "" {
		target = ln.Addr().String()
	}
	srv := &http.Server{
		Handler:           onionOnlyHandler(handler),
		ReadHeaderTimeout: 20 * time.Second, // Tor circuits add latency
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[seedvault-api] onion listener stopped: %v", err)
		}
	}()
	state.set("", "starting")
	go func() {
		defer wg.Done()
		backoff := 5 * time.Second
		for ctx.Err() == nil {
			hs, err := tornet.StartHiddenService(ctx, tornet.HiddenServiceConfig{
				StateDir:        filepath.Join(opts.DataDir, "tor"),
				ControlAddr:     opts.ControlAddr,
				ControlPassword: os.Getenv("SEEDVAULT_TOR_CONTROL_PASSWORD"),
				Launch:          opts.Launch,
				TorBinary:       opts.TorBinary,
				VirtualPort:     80,
				Target:          target,
			})
			if err != nil {
				state.set("", "error: "+err.Error())
				log.Printf("[seedvault-api] onion service unavailable (retrying in %s): %v", backoff, err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < 5*time.Minute {
					backoff *= 2
				}
				continue
			}
			// A tor launched by us also offers SOCKS, which lets mirror sync reach .onion
			// upstreams; an explicitly configured proxy always wins.
			if socks := hs.SOCKSAddr(); socks != "" && strings.TrimSpace(os.Getenv("SEEDVAULT_TOR_PROXY")) == "" {
				tornet.SetProxy(socks)
			}
			log.Printf("[seedvault-api] Tor onion mirror: %s", hs.URL())
			for {
				published, lastErr := hs.Status()
				switch {
				case published:
					state.set(hs.URL(), "published")
				case lastErr != nil:
					state.set(hs.URL(), "reconnecting: "+lastErr.Error())
				default:
					state.set(hs.URL(), "reconnecting")
				}
				select {
				case <-ctx.Done():
					_ = hs.Close()
					return
				case <-time.After(5 * time.Second):
				}
			}
		}
	}()
	return srv, nil
}

// withOnionMirror appends this gateway's own published onion service to a mirror list.
func withOnionMirror(list []mirror.Mirror, state *onionState) []mirror.Mirror {
	url, status := state.snapshot()
	if url == "" || status != "published" {
		return list
	}
	for _, m := range list {
		if strings.EqualFold(strings.TrimRight(m.URL, "/"), url) {
			return list
		}
	}
	return append(list, mirror.Mirror{
		ID:      "self-onion",
		Name:    "This gateway (Tor onion service)",
		Region:  "tor",
		Network: "tor",
		URL:     url,
	})
}
