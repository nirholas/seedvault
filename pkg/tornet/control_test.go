package tornet

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeTorControl emulates the subset of tor's control port Seedvault uses, including a
// faithful SAFECOOKIE exchange, so authentication and onion publication are tested end
// to end without a tor binary.
type fakeTorControl struct {
	t          *testing.T
	ln         net.Listener
	cookie     []byte
	cookieFile string
	methods    string
	password   string
	lieServer  bool // send a wrong SERVERHASH, as an impostor control port would

	mu       sync.Mutex
	onions   map[string]string // service ID -> port spec
	conns    []net.Conn
	accepted atomic.Int32
	authOK   atomic.Int32
}

func newFakeTorControl(t *testing.T, methods string) *fakeTorControl {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cookie := make([]byte, 32)
	_, _ = rand.Read(cookie)
	cookieFile := filepath.Join(t.TempDir(), "control_auth_cookie")
	if err := os.WriteFile(cookieFile, cookie, 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fakeTorControl{t: t, ln: ln, cookie: cookie, cookieFile: cookieFile, methods: methods, onions: map[string]string{}}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close(); f.dropAll() })
	return f
}

func (f *fakeTorControl) addr() string { return f.ln.Addr().String() }

func (f *fakeTorControl) dropAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.conns {
		_ = c.Close()
	}
	f.conns = nil
}

func (f *fakeTorControl) onionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.onions)
}

func (f *fakeTorControl) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.accepted.Add(1)
		f.mu.Lock()
		f.conns = append(f.conns, c)
		f.mu.Unlock()
		go f.handle(c)
	}
}

func (f *fakeTorControl) handle(c net.Conn) {
	var owned []string
	defer func() {
		// Like tor: services not added with Flags=Detach die with their control connection.
		f.mu.Lock()
		for _, id := range owned {
			delete(f.onions, id)
		}
		f.mu.Unlock()
		_ = c.Close()
	}()
	r := bufio.NewReader(c)
	w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
	authed := false
	var clientNonce, serverNonce []byte
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")
		switch strings.ToUpper(cmd) {
		case "PROTOCOLINFO":
			w("250-PROTOCOLINFO 1")
			w(fmt.Sprintf(`250-AUTH METHODS=%s COOKIEFILE="%s"`, f.methods, strings.ReplaceAll(f.cookieFile, `\`, `\\`)))
			w(`250-VERSION Tor="0.4.9.18"`)
			w("250 OK")
		case "AUTHCHALLENGE":
			parts := strings.Fields(arg)
			if len(parts) != 2 || parts[0] != "SAFECOOKIE" {
				w("512 Bad AUTHCHALLENGE")
				continue
			}
			clientNonce, _ = hex.DecodeString(parts[1])
			serverNonce = make([]byte, 32)
			_, _ = rand.Read(serverNonce)
			msg := append(append(append([]byte{}, f.cookie...), clientNonce...), serverNonce...)
			sh := safeCookieHMAC(safeCookieServerKey, msg)
			if f.lieServer {
				sh[0] ^= 0xff
			}
			w(fmt.Sprintf("250 AUTHCHALLENGE SERVERHASH=%X SERVERNONCE=%X", sh, serverNonce))
		case "AUTHENTICATE":
			ok := false
			switch {
			case serverNonce != nil:
				msg := append(append(append([]byte{}, f.cookie...), clientNonce...), serverNonce...)
				ok = strings.EqualFold(arg, hex.EncodeToString(safeCookieHMAC(safeCookieClientKey, msg)))
			case strings.Contains(f.methods, "HASHEDPASSWORD") && strings.HasPrefix(arg, `"`):
				ok = arg == quoteControlString(f.password)
			case strings.Contains(f.methods, "COOKIE") && !strings.Contains(f.methods, "SAFECOOKIE"):
				ok = strings.EqualFold(arg, hex.EncodeToString(f.cookie))
			case f.methods == "NULL":
				ok = arg == ""
			}
			if !ok {
				w("515 Authentication failed")
				return
			}
			authed = true
			f.authOK.Add(1)
			w("250 OK")
		case "ADD_ONION":
			if !authed {
				w("514 Authentication required.")
				return
			}
			fields := strings.Fields(arg)
			key := strings.TrimPrefix(fields[0], "ED25519-V3:")
			id, err := serviceIDFromBlob(key)
			if err != nil {
				w("513 Invalid key blob")
				continue
			}
			f.mu.Lock()
			f.onions[id] = strings.Join(fields[1:], " ")
			f.mu.Unlock()
			owned = append(owned, id)
			w("250-ServiceID=" + id)
			w("250 OK")
		case "DEL_ONION":
			f.mu.Lock()
			delete(f.onions, arg)
			f.mu.Unlock()
			w("250 OK")
		case "GETINFO":
			switch arg {
			case "version":
				w("250-version=0.4.9.18")
				w("250 OK")
			case "status/bootstrap-phase":
				w(`250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"`)
				w("250 OK")
			case "net/listeners/socks":
				w(`250-net/listeners/socks="127.0.0.1:39050"`)
				w("250 OK")
			default:
				w("552 Unrecognized key")
			}
		default:
			w("510 Unrecognized command")
		}
	}
}

// serviceIDFromBlob does what tor does with an ADD_ONION ED25519-V3 blob: derive the
// public key from the expanded secret key. For tests we recover the seed-based identity
// by matching against the persisted seed instead of reimplementing scalar multiplication.
func serviceIDFromBlob(b64 string) (string, error) {
	knownBlobsMu.Lock()
	defer knownBlobsMu.Unlock()
	id, ok := knownBlobs[b64]
	if !ok {
		return "", fmt.Errorf("unknown key")
	}
	return id, nil
}

var (
	knownBlobsMu sync.Mutex
	knownBlobs   = map[string]string{}
)

func registerIdentity(t *testing.T, dir string) *OnionIdentity {
	t.Helper()
	id, _, err := LoadOrCreateOnionIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	knownBlobsMu.Lock()
	knownBlobs[strings.TrimPrefix(id.ControlPortKeyBlob(), "ED25519-V3:")] = id.ServiceID()
	knownBlobsMu.Unlock()
	return id
}

func TestControlAuthenticationMethods(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, tc := range []struct {
		methods, password string
		wantErr           string
	}{
		{methods: "COOKIE,SAFECOOKIE"},
		{methods: "COOKIE"},
		{methods: "HASHEDPASSWORD", password: `pa"ss\word`},
		{methods: "NULL"},
		{methods: "HASHEDPASSWORD", wantErr: "SEEDVAULT_TOR_CONTROL_PASSWORD"},
	} {
		t.Run(tc.methods, func(t *testing.T) {
			f := newFakeTorControl(t, tc.methods)
			f.password = tc.password
			c, err := DialControl(ctx, f.addr())
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.Authenticate(ctx, tc.password)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("authenticate: %v", err)
			}
			if v, err := c.GetInfo(ctx, "version"); err != nil || v != "0.4.9.18" {
				t.Fatalf("GETINFO after auth: %q %v", v, err)
			}
		})
	}
}

func TestSafeCookieRejectsImpostorControlPort(t *testing.T) {
	f := newFakeTorControl(t, "SAFECOOKIE")
	f.lieServer = true
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := DialControl(ctx, f.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.Authenticate(ctx, "")
	if err == nil || !strings.Contains(err.Error(), "server proof") {
		t.Fatalf("a control port that can't prove cookie knowledge must be rejected, got %v", err)
	}
	if f.authOK.Load() != 0 {
		t.Fatal("client must not send its proof to an impostor")
	}
}

func TestControlErrorReply(t *testing.T) {
	f := newFakeTorControl(t, "NULL")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := DialControl(ctx, f.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Command(ctx, "FROBNICATE")
	ce, ok := err.(*ControlError)
	if !ok || ce.Status != 510 {
		t.Fatalf("want ControlError 510, got %v", err)
	}
	if _, err := c.Command(ctx, "GETINFO version\r\nSIGNAL HALT"); err == nil {
		t.Fatal("command injection via CRLF must be refused")
	}
}

func TestHiddenServicePublishesAndRecovers(t *testing.T) {
	oldInterval := superviseInterval
	superviseInterval = 50 * time.Millisecond
	t.Cleanup(func() { superviseInterval = oldInterval })

	f := newFakeTorControl(t, "COOKIE,SAFECOOKIE")
	stateDir := filepath.Join(t.TempDir(), "tor")
	id := registerIdentity(t, stateDir)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hs, err := StartHiddenService(ctx, HiddenServiceConfig{
		StateDir:    stateDir,
		ControlAddr: f.addr(),
		Target:      "127.0.0.1:18091",
		Logf:        t.Logf,
	})
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if hs.URL() != "http://"+id.Hostname() {
		t.Fatalf("URL = %s, want http://%s", hs.URL(), id.Hostname())
	}
	f.mu.Lock()
	spec := f.onions[id.ServiceID()]
	f.mu.Unlock()
	if spec != "Port=80,127.0.0.1:18091" {
		t.Fatalf("unexpected port mapping %q", spec)
	}

	// Simulate tor restarting / the control connection dropping: the service vanishes
	// and the supervisor must republish it.
	f.dropAll()
	waitFor(t, 5*time.Second, func() bool {
		ok, _ := hs.Status()
		return ok && f.onionCount() == 1 && f.accepted.Load() >= 2
	})

	if err := hs.Close(); err != nil {
		t.Fatal(err)
	}
	_ = hs.Close() // idempotent
	waitFor(t, 5*time.Second, func() bool { return f.onionCount() == 0 })
}

func TestHiddenServiceFailsClearlyWithoutTor(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	_ = ln.Close()
	_, err = StartHiddenService(context.Background(), HiddenServiceConfig{
		StateDir:  t.TempDir(),
		Target:    "127.0.0.1:1",
		Launch:    true,
		TorBinary: "seedvault-no-such-tor-binary",
		Logf:      t.Logf,
		// Not explicit, so a launch is attempted and must explain the missing binary.
		ControlAddr: "",
	})
	if err == nil {
		t.Fatal("expected failure without tor")
	}
	t.Setenv("SEEDVAULT_TOR_CONTROL", dead)
	_, err = StartHiddenService(context.Background(), HiddenServiceConfig{StateDir: t.TempDir(), Target: "127.0.0.1:1", Launch: true, Logf: t.Logf})
	if err == nil || !strings.Contains(err.Error(), dead) {
		t.Fatalf("explicit control port failure must name the address, got %v", err)
	}
}

func TestParseKeyValues(t *testing.T) {
	kv := parseKeyValues(`METHODS=COOKIE,SAFECOOKIE COOKIEFILE="/var/lib/tor/control \"auth\"\\cookie" bare Tor="0.4.9.18"`)
	if kv["METHODS"] != "COOKIE,SAFECOOKIE" || kv["COOKIEFILE"] != `/var/lib/tor/control "auth"\cookie` || kv["Tor"] != "0.4.9.18" {
		t.Fatalf("unexpected parse %#v", kv)
	}
	if got := parseControlPortFile("PORT=127.0.0.1:39151\n"); got != "127.0.0.1:39151" {
		t.Fatalf("control port file: %q", got)
	}
	if got := parseControlPortFile("UNIX_PORT=/run/tor/control\n"); got != "unix:/run/tor/control" {
		t.Fatalf("unix control port file: %q", got)
	}
	if got := firstListener(`"127.0.0.1:9050" "[::1]:9050"`); got != "127.0.0.1:9050" {
		t.Fatalf("firstListener: %q", got)
	}
	if got := firstListener(""); got != "" {
		t.Fatalf("firstListener on empty: %q", got)
	}
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("condition not reached in time")
}
