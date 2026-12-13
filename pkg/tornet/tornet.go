// Package tornet routes Seedvault network traffic through Tor and runs Seedvault's
// built-in onion service.
//
// Every HTTP client in Seedvault is built from this package so a single policy
// decides which connections travel over Tor:
//
//	SEEDVAULT_TOR=off    never use Tor; .onion URLs fail with an explanatory error
//	SEEDVAULT_TOR=onion  (default) .onion hosts go through Tor, everything else is direct
//	SEEDVAULT_TOR=all    every HTTP connection goes through Tor with remote DNS; there is
//	                     no clearnet fallback, and raw BitTorrent/DHT/UDP networking is
//	                     refused unless SEEDVAULT_TOR_ALLOW_P2P=true
//
// The Tor SOCKS proxy comes from SEEDVAULT_TOR_PROXY (for example socks5h://127.0.0.1:9050).
// When unset, the local tor daemon port 9050 and the Tor Browser port 9150 are probed.
// Host names are always handed to Tor unresolved, so neither .onion addresses nor (in "all"
// mode) clearnet host names are ever looked up through the local resolver.
package tornet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Mode selects which connections are routed through Tor.
type Mode string

const (
	// ModeOff never routes through Tor.
	ModeOff Mode = "off"
	// ModeOnion routes only .onion hosts through Tor (default).
	ModeOnion Mode = "onion"
	// ModeAll routes every HTTP connection through Tor and blocks raw clearnet P2P.
	ModeAll Mode = "all"
)

// DefaultProxyCandidates are probed in order when SEEDVAULT_TOR_PROXY is unset:
// the system tor daemon, then Tor Browser.
var DefaultProxyCandidates = []string{"127.0.0.1:9050", "127.0.0.1:9150"}

// ErrNoTorProxy is returned when a connection must use Tor but no SOCKS proxy is reachable.
var ErrNoTorProxy = errors.New("tornet: no reachable Tor SOCKS proxy")

// ErrClearnetBlocked is returned by CheckClearnet when raw clearnet networking is refused.
var ErrClearnetBlocked = errors.New("tornet: clearnet networking is disabled in SEEDVAULT_TOR=all mode")

var (
	stateMu       sync.RWMutex
	overrideProxy string // set programmatically, e.g. for a tor process seedvault-api launched
	overrideMode  Mode

	probeMu     sync.Mutex
	probedAddr  string
	probedAt    time.Time
	probeMaxAge = 30 * time.Second
	probeDial   = func(ctx context.Context, addr string) error {
		d := net.Dialer{Timeout: 1500 * time.Millisecond}
		c, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return err
		}
		return c.Close()
	}
)

// ParseMode parses a SEEDVAULT_TOR value. The empty string means ModeOnion.
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "onion", "auto", "default":
		return ModeOnion, nil
	case "off", "false", "0", "no", "disabled":
		return ModeOff, nil
	case "all", "true", "1", "yes", "on", "always":
		return ModeAll, nil
	}
	return ModeOnion, fmt.Errorf("tornet: invalid SEEDVAULT_TOR value %q (want off, onion or all)", raw)
}

// CurrentMode returns the active routing mode. An invalid SEEDVAULT_TOR value fails closed
// to ModeAll, so a typo can never silently send traffic over the clearnet.
func CurrentMode() Mode {
	stateMu.RLock()
	m := overrideMode
	stateMu.RUnlock()
	if m != "" {
		return m
	}
	mode, err := ParseMode(os.Getenv("SEEDVAULT_TOR"))
	if err != nil {
		return ModeAll
	}
	return mode
}

// ValidateEnv reports a configuration error in SEEDVAULT_TOR or SEEDVAULT_TOR_PROXY so
// commands can refuse to start with a clear message instead of failing later.
func ValidateEnv() error {
	if _, err := ParseMode(os.Getenv("SEEDVAULT_TOR")); err != nil {
		return err
	}
	if raw := strings.TrimSpace(os.Getenv("SEEDVAULT_TOR_PROXY")); raw != "" {
		if _, err := parseProxy(raw); err != nil {
			return err
		}
	}
	return nil
}

// SetMode overrides the routing mode for this process. Pass "" to fall back to SEEDVAULT_TOR.
func SetMode(m Mode) {
	stateMu.Lock()
	overrideMode = m
	stateMu.Unlock()
}

// SetProxy overrides the SOCKS proxy address for this process, taking precedence over
// SEEDVAULT_TOR_PROXY and auto-detection. Pass "" to clear the override.
func SetProxy(addr string) {
	stateMu.Lock()
	overrideProxy = strings.TrimSpace(addr)
	stateMu.Unlock()
	probeMu.Lock()
	probedAddr, probedAt = "", time.Time{}
	probeMu.Unlock()
}

// IsOnionHost reports whether host (with or without port) is a Tor .onion name.
func IsOnionHost(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	return strings.HasSuffix(h, ".onion")
}

// ProxyConfig is a parsed SOCKS5 proxy endpoint.
type ProxyConfig struct {
	Addr     string // host:port
	Username string // optional; Tor gives distinct credentials distinct circuits
	Password string
	Source   string // "override", "env" or "auto"
}

func parseProxy(raw string) (ProxyConfig, error) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "socks5h://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ProxyConfig{}, fmt.Errorf("tornet: invalid SEEDVAULT_TOR_PROXY: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5h", "socks5", "socks":
	default:
		return ProxyConfig{}, fmt.Errorf("tornet: SEEDVAULT_TOR_PROXY must be a SOCKS5 URL (socks5h://host:port), got scheme %q", u.Scheme)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return ProxyConfig{}, fmt.Errorf("tornet: SEEDVAULT_TOR_PROXY needs host and port, got %q", raw)
	}
	pc := ProxyConfig{Addr: u.Host}
	if u.User != nil {
		pc.Username = u.User.Username()
		pc.Password, _ = u.User.Password()
	}
	return pc, nil
}

// ResolveProxy returns the SOCKS proxy to use: the programmatic override, then
// SEEDVAULT_TOR_PROXY, then the first reachable DefaultProxyCandidates entry.
func ResolveProxy(ctx context.Context) (ProxyConfig, error) {
	stateMu.RLock()
	ov := overrideProxy
	stateMu.RUnlock()
	if ov != "" {
		pc, err := parseProxy(ov)
		pc.Source = "override"
		return pc, err
	}
	if raw := strings.TrimSpace(os.Getenv("SEEDVAULT_TOR_PROXY")); raw != "" {
		pc, err := parseProxy(raw)
		pc.Source = "env"
		return pc, err
	}
	probeMu.Lock()
	defer probeMu.Unlock()
	if probedAddr != "" && time.Since(probedAt) < probeMaxAge {
		return ProxyConfig{Addr: probedAddr, Source: "auto"}, nil
	}
	for _, cand := range DefaultProxyCandidates {
		if err := probeDial(ctx, cand); err == nil {
			probedAddr, probedAt = cand, time.Now()
			return ProxyConfig{Addr: cand, Source: "auto"}, nil
		}
	}
	return ProxyConfig{}, fmt.Errorf("%w (tried %s): start tor or Tor Browser, or set SEEDVAULT_TOR_PROXY=socks5h://host:port",
		ErrNoTorProxy, strings.Join(DefaultProxyCandidates, ", "))
}

// RouteViaTor reports whether a connection to host must use Tor under the current mode.
// It returns an error when the host can't be reached under the policy (.onion with Tor off).
func RouteViaTor(host string) (bool, error) {
	onion := IsOnionHost(host)
	switch CurrentMode() {
	case ModeOff:
		if onion {
			return false, fmt.Errorf("tornet: %s is a Tor .onion address but SEEDVAULT_TOR=off", host)
		}
		return false, nil
	case ModeAll:
		return true, nil
	default:
		return onion, nil
	}
}

// DialFunc matches net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

var directDialer = &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}

// DialContext dials addr ("host:port") directly with base, or through Tor, according to
// the policy. A nil base uses a default dialer.
func DialContext(ctx context.Context, base DialFunc, network, addr string) (net.Conn, error) {
	viaTor, err := RouteViaTor(addr)
	if err != nil {
		return nil, err
	}
	if !viaTor {
		if base == nil {
			base = directDialer.DialContext
		}
		return base(ctx, network, addr)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("tornet: network %q cannot be routed through Tor", network)
	}
	pc, err := ResolveProxy(ctx)
	if err != nil {
		return nil, err
	}
	return DialSOCKS5(ctx, pc, addr)
}

// Apply rewires t so its connections follow the Tor policy while keeping every other
// tuning field (timeouts, pools, TLS settings) intact. A nil t starts from a clone of
// http.DefaultTransport. It returns t for chaining.
func Apply(t *http.Transport) *http.Transport {
	if t == nil {
		t = http.DefaultTransport.(*http.Transport).Clone()
	}
	base := DialFunc(t.DialContext)
	if base == nil {
		base = directDialer.DialContext
	}
	envProxy := t.Proxy
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		// An HTTP(S) proxy from the environment must never carry Tor-routed requests: it
		// would learn the destination. Tor-routed hosts dial straight into the SOCKS proxy.
		if viaTor, err := RouteViaTor(req.URL.Host); err != nil || viaTor {
			return nil, err
		}
		if envProxy == nil {
			return nil, nil
		}
		return envProxy(req)
	}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return DialContext(ctx, base, network, addr)
	}
	// A custom TLS dialer would bypass DialContext; drop it so TLS rides the routed conn.
	t.DialTLSContext = nil
	return t
}

// NewTransport returns a clone of http.DefaultTransport that follows the Tor policy.
func NewTransport() *http.Transport {
	return Apply(nil)
}

// NewHTTPClient returns an *http.Client with the given overall timeout (0 = none)
// whose connections follow the Tor policy.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Transport: NewTransport(), Timeout: timeout}
}

// CheckClearnet must be called before starting networking that can't go through Tor:
// BitTorrent peer connections, Mainline DHT, UDP trackers. In ModeAll it refuses unless
// SEEDVAULT_TOR_ALLOW_P2P=true, because those protocols would reveal the real IP address.
func CheckClearnet(feature string) error {
	if CurrentMode() != ModeAll {
		return nil
	}
	if AllowP2PInAllMode() {
		return nil
	}
	return fmt.Errorf("%w: %s uses direct UDP/TCP peer connections that cannot go through Tor and would expose your IP address; set SEEDVAULT_TOR_ALLOW_P2P=true to allow it anyway",
		ErrClearnetBlocked, feature)
}

// AllowP2PInAllMode reports whether SEEDVAULT_TOR_ALLOW_P2P explicitly permits clearnet
// peer networking while SEEDVAULT_TOR=all.
func AllowP2PInAllMode() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SEEDVAULT_TOR_ALLOW_P2P"))) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}
