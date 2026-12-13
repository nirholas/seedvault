package tornet

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testOnionHost is a syntactically valid v3 onion name used as a routing target.
const testOnionHost = "aoqqpp7tzyil4hlq3umoos6atft6jvrqtosq2xy53sdgiesvgg4bqead.onion"

// fakeSOCKS is a SOCKS5 server that records CONNECT requests and forwards every
// connection to a fixed upstream, so tests can complete real HTTP exchanges over it.
type fakeSOCKS struct {
	ln        net.Listener
	upstream  string
	reply     byte
	wantUser  string
	wantPass  string
	mu        sync.Mutex
	requests  []socksRequest
	authUsed  bool
	closeOnce sync.Once
}

type socksRequest struct {
	atyp byte
	host string
	port int
}

func newFakeSOCKS(t *testing.T, upstream string) *fakeSOCKS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSOCKS{ln: ln, upstream: upstream}
	go f.serve()
	t.Cleanup(f.close)
	return f
}

func (f *fakeSOCKS) addr() string { return f.ln.Addr().String() }
func (f *fakeSOCKS) close()       { f.closeOnce.Do(func() { _ = f.ln.Close() }) }

func (f *fakeSOCKS) got() []socksRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]socksRequest(nil), f.requests...)
}

func (f *fakeSOCKS) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSOCKS) handle(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if f.wantUser != "" {
		_, _ = c.Write([]byte{5, 2})
		var v [2]byte
		_, _ = io.ReadFull(c, v[:])
		u := make([]byte, v[1])
		_, _ = io.ReadFull(c, u)
		var pl [1]byte
		_, _ = io.ReadFull(c, pl[:])
		p := make([]byte, pl[0])
		_, _ = io.ReadFull(c, p)
		ok := string(u) == f.wantUser && string(p) == f.wantPass
		f.mu.Lock()
		f.authUsed = ok
		f.mu.Unlock()
		if !ok {
			_, _ = c.Write([]byte{1, 1})
			return
		}
		_, _ = c.Write([]byte{1, 0})
	} else {
		_, _ = c.Write([]byte{5, 0})
	}
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 3:
		var l [1]byte
		_, _ = io.ReadFull(c, l[:])
		b := make([]byte, l[0])
		_, _ = io.ReadFull(c, b)
		host = string(b)
	case 1:
		b := make([]byte, 4)
		_, _ = io.ReadFull(c, b)
		host = net.IP(b).String()
	default:
		return
	}
	var pb [2]byte
	_, _ = io.ReadFull(c, pb[:])
	f.mu.Lock()
	f.requests = append(f.requests, socksRequest{atyp: req[3], host: host, port: int(binary.BigEndian.Uint16(pb[:]))})
	reply := f.reply
	f.mu.Unlock()
	if reply != 0 {
		_, _ = c.Write([]byte{5, reply, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	up, err := net.Dial("tcp", f.upstream)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	// Bound address as a domain name, to exercise that reply branch.
	_, _ = c.Write(append([]byte{5, 0, 0, 3, 4}, []byte("tor!\x00\x00")...))
	go func() { _, _ = io.Copy(up, c) }()
	_, _ = io.Copy(c, up)
}

// isolate resets process-wide routing state and pins the policy for one test.
func isolate(t *testing.T, mode Mode, proxy string) {
	t.Helper()
	t.Setenv("SEEDVAULT_TOR", "")
	t.Setenv("SEEDVAULT_TOR_PROXY", "")
	t.Setenv("SEEDVAULT_TOR_ALLOW_P2P", "")
	SetMode(mode)
	SetProxy(proxy)
	t.Cleanup(func() { SetMode(""); SetProxy("") })
}

func newUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "host=%s", r.Host)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, c *http.Client, rawURL string) (string, error) {
	t.Helper()
	resp, err := c.Get(rawURL)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestOnionModeRoutesOnlyOnionHostsThroughTor(t *testing.T) {
	up := newUpstream(t)
	socks := newFakeSOCKS(t, up.Listener.Addr().String())
	isolate(t, ModeOnion, socks.addr())
	c := NewHTTPClient(10 * time.Second)

	body, err := get(t, c, "http://"+testOnionHost+"/healthz")
	if err != nil {
		t.Fatalf("onion request: %v", err)
	}
	if body != "host="+testOnionHost {
		t.Fatalf("unexpected body %q", body)
	}
	reqs := socks.got()
	if len(reqs) != 1 || reqs[0].atyp != 3 || reqs[0].host != testOnionHost || reqs[0].port != 80 {
		t.Fatalf("onion must be sent unresolved as a domain name, got %+v", reqs)
	}

	if _, err := get(t, c, up.URL); err != nil {
		t.Fatalf("clearnet request: %v", err)
	}
	if n := len(socks.got()); n != 1 {
		t.Fatalf("clearnet request must not use Tor in onion mode (SOCKS saw %d requests)", n)
	}
}

func TestAllModeSendsEverythingThroughTorWithRemoteDNS(t *testing.T) {
	up := newUpstream(t)
	socks := newFakeSOCKS(t, up.Listener.Addr().String())
	isolate(t, ModeAll, socks.addr())
	c := NewHTTPClient(10 * time.Second)

	// A .invalid name can never resolve locally (RFC 6761); success proves remote DNS.
	body, err := get(t, c, "http://mirror.seedvault.invalid:8443/x")
	if err != nil {
		t.Fatalf("request through Tor: %v", err)
	}
	if body != "host=mirror.seedvault.invalid:8443" {
		t.Fatalf("unexpected body %q", body)
	}
	reqs := socks.got()
	if len(reqs) != 1 || reqs[0].atyp != 3 || reqs[0].host != "mirror.seedvault.invalid" || reqs[0].port != 8443 {
		t.Fatalf("unexpected SOCKS requests %+v", reqs)
	}
}

func TestOffModeRefusesOnion(t *testing.T) {
	isolate(t, ModeOff, "")
	_, err := get(t, NewHTTPClient(5*time.Second), "http://"+testOnionHost+"/")
	if err == nil || !strings.Contains(err.Error(), "SEEDVAULT_TOR=off") {
		t.Fatalf("want SEEDVAULT_TOR=off error, got %v", err)
	}
}

func TestFailsClosedWithoutProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	up := newUpstream(t)
	isolate(t, ModeAll, dead)
	_, err = get(t, NewHTTPClient(5*time.Second), up.URL)
	if err == nil || !errors.Is(err, ErrNoTorProxy) {
		t.Fatalf("want ErrNoTorProxy, got %v", err)
	}
}

func TestAutoDetectionReportsCandidates(t *testing.T) {
	isolate(t, ModeAll, "")
	oldDial, oldCands := probeDial, DefaultProxyCandidates
	probeDial = func(context.Context, string) error { return errors.New("refused") }
	DefaultProxyCandidates = []string{"127.0.0.1:1", "127.0.0.1:2"}
	t.Cleanup(func() { probeDial, DefaultProxyCandidates = oldDial, oldCands })
	_, err := ResolveProxy(context.Background())
	if !errors.Is(err, ErrNoTorProxy) || !strings.Contains(err.Error(), "127.0.0.1:1, 127.0.0.1:2") {
		t.Fatalf("unexpected error %v", err)
	}

	probeDial = func(_ context.Context, addr string) error {
		if addr == "127.0.0.1:2" {
			return nil
		}
		return errors.New("refused")
	}
	SetProxy("") // clear the probe cache
	pc, err := ResolveProxy(context.Background())
	if err != nil || pc.Addr != "127.0.0.1:2" || pc.Source != "auto" {
		t.Fatalf("want auto-detected second candidate, got %+v %v", pc, err)
	}
}

func TestOnionServiceErrorCodesAreExplained(t *testing.T) {
	socks := newFakeSOCKS(t, "127.0.0.1:1")
	socks.reply = 0xF0
	isolate(t, ModeOnion, socks.addr())
	_, err := get(t, NewHTTPClient(5*time.Second), "http://"+testOnionHost+"/")
	var se *SOCKSError
	if !errors.As(err, &se) || se.Code != 0xF0 || !strings.Contains(err.Error(), "descriptor can not be found") {
		t.Fatalf("want explained 0xF0 error, got %v", err)
	}
}

func TestSOCKSUsernamePassword(t *testing.T) {
	up := newUpstream(t)
	socks := newFakeSOCKS(t, up.Listener.Addr().String())
	socks.wantUser, socks.wantPass = "seedvault", "circuit-7"
	isolate(t, ModeAll, "socks5h://seedvault:circuit-7@"+socks.addr())
	if _, err := get(t, NewHTTPClient(5*time.Second), up.URL); err != nil {
		t.Fatalf("authenticated request: %v", err)
	}
	socks.mu.Lock()
	ok := socks.authUsed
	socks.mu.Unlock()
	if !ok {
		t.Fatal("proxy credentials were not presented")
	}
}

func TestEnvironmentHTTPProxyNeverCarriesTorTraffic(t *testing.T) {
	isolate(t, ModeOnion, "127.0.0.1:9")
	proxyURL, _ := url.Parse("http://corporate-proxy.example:3128")
	tr := Apply(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxyURL, nil }})

	onionReq, _ := http.NewRequest(http.MethodGet, "http://"+testOnionHost+"/", nil)
	if got, err := tr.Proxy(onionReq); err != nil || got != nil {
		t.Fatalf("onion request must bypass HTTP proxies, got %v %v", got, err)
	}
	clearReq, _ := http.NewRequest(http.MethodGet, "https://huggingface.co/", nil)
	if got, _ := tr.Proxy(clearReq); got == nil || got.Host != "corporate-proxy.example:3128" {
		t.Fatalf("clearnet request should keep the environment proxy in onion mode, got %v", got)
	}

	SetMode(ModeAll)
	if got, _ := tr.Proxy(clearReq); got != nil {
		t.Fatalf("all mode must bypass HTTP proxies, got %v", got)
	}
}

func TestInvalidModeFailsClosed(t *testing.T) {
	SetMode("")
	t.Setenv("SEEDVAULT_TOR", "onoin")
	if CurrentMode() != ModeAll {
		t.Fatalf("a typo in SEEDVAULT_TOR must fail closed to all, got %s", CurrentMode())
	}
	if err := ValidateEnv(); err == nil {
		t.Fatal("ValidateEnv should reject an invalid mode")
	}
	t.Setenv("SEEDVAULT_TOR", "all")
	t.Setenv("SEEDVAULT_TOR_PROXY", "http://127.0.0.1:8118")
	if err := ValidateEnv(); err == nil || !strings.Contains(err.Error(), "SOCKS5") {
		t.Fatalf("ValidateEnv should reject a non-SOCKS proxy, got %v", err)
	}
}

func TestParseModeAliases(t *testing.T) {
	cases := map[string]Mode{"": ModeOnion, "onion": ModeOnion, "AUTO": ModeOnion, "off": ModeOff, "0": ModeOff, "all": ModeAll, "true": ModeAll}
	for in, want := range cases {
		if got, err := ParseMode(in); err != nil || got != want {
			t.Errorf("ParseMode(%q) = %s, %v; want %s", in, got, err, want)
		}
	}
}

func TestCheckClearnet(t *testing.T) {
	isolate(t, ModeOnion, "")
	if err := CheckClearnet("BitTorrent"); err != nil {
		t.Fatalf("onion mode must allow P2P: %v", err)
	}
	SetMode(ModeAll)
	err := CheckClearnet("BitTorrent")
	if !errors.Is(err, ErrClearnetBlocked) || !strings.Contains(err.Error(), "SEEDVAULT_TOR_ALLOW_P2P") {
		t.Fatalf("all mode must block P2P with guidance, got %v", err)
	}
	t.Setenv("SEEDVAULT_TOR_ALLOW_P2P", "true")
	if err := CheckClearnet("BitTorrent"); err != nil {
		t.Fatalf("explicit opt-in must allow P2P: %v", err)
	}
}

func TestIsOnionHost(t *testing.T) {
	for in, want := range map[string]bool{
		testOnionHost:              true,
		testOnionHost + ":443":     true,
		"WWW." + testOnionHost:     true,
		testOnionHost + ".":        true,
		"onion.example.com":        false,
		"huggingface.co:443":       false,
		"seedvault.example.onion1": false,
	} {
		if got := IsOnionHost(in); got != want {
			t.Errorf("IsOnionHost(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestOnionAddressMatchesTor pins key expansion and address derivation to the output of
// real tor: an hs_ed25519_secret_key built from ExpandedSecretKey() for the seed
// 00 01 02 ... 1f was loaded by Tor 0.4.9.18 (Alpine 3.25 package), which wrote this
// hostname file.
func TestOnionAddressMatchesTor(t *testing.T) {
	var id OnionIdentity
	for i := range id.Seed {
		id.Seed[i] = byte(i)
	}
	if got := id.Hostname(); got != testOnionHost {
		t.Fatalf("Hostname() = %s, tor derived %s", got, testOnionHost)
	}
	if !strings.HasPrefix(id.ControlPortKeyBlob(), "ED25519-V3:") {
		t.Fatal("ADD_ONION key blob must use the ED25519-V3 type")
	}
	pub, err := ParseOnionServiceID(testOnionHost)
	if err != nil || !pub.Equal(id.PublicKey()) {
		t.Fatalf("ParseOnionServiceID round trip failed: %v", err)
	}
	if _, err := ParseOnionServiceID("bad" + testOnionHost[3:]); err == nil {
		t.Fatal("a corrupted address must fail its checksum")
	}
	if _, err := ParseOnionServiceID("abc.onion"); err == nil {
		t.Fatal("a short label must be rejected")
	}
}

func TestOnionIdentityPersists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tor")
	a, created, err := LoadOrCreateOnionIdentity(dir)
	if err != nil || !created {
		t.Fatalf("create: %v created=%v", err, created)
	}
	st, err := os.Stat(filepath.Join(dir, onionSeedFileName))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("seed file must be 0600, got %v %v", st.Mode(), err)
	}
	b, created, err := LoadOrCreateOnionIdentity(dir)
	if err != nil || created || a.Hostname() != b.Hostname() {
		t.Fatalf("reload must return the same identity: %v created=%v", err, created)
	}
	if err := os.WriteFile(filepath.Join(dir, onionSeedFileName), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadOrCreateOnionIdentity(dir); err == nil {
		t.Fatal("a truncated seed file must be rejected, not silently replaced")
	}
}
