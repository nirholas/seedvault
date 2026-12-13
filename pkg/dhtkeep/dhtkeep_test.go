package dhtkeep

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anacrolix/dht/v2"
	"github.com/anacrolix/torrent/bencode"
	"github.com/anacrolix/torrent/metainfo"

	"github.com/nirholas/seedvault/pkg/manifest"
)

func TestSignVerifyAndAdversarialRejections(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	m := manifest.Manifest{
		SchemaVersion:  manifest.SchemaVersion,
		RepoID:         "Qwen/Qwen3-32B",
		RepoType:       "model",
		Revision:       strings.Repeat("a", 40),
		TotalSizeBytes: 65_000_000_000,
		InfoHashV1:     strings.Repeat("1", 40),
		InfoHashV2:     strings.Repeat("2", 64),
		Files: []manifest.FileEntry{
			{Path: "modeling_custom.py", SizeBytes: 4096},
			{Path: "weights.pt", SizeBytes: 1024},
		},
	}

	rec, err := SignManifest(m, priv, 1700000001)
	if err != nil {
		t.Fatalf("SignManifest failed: %v", err)
	}
	trusted := map[string]bool{hex.EncodeToString(pub): true}

	// 1. Valid record verifies & preserves Pickle + Custom .py security bitmask!
	payload, label, err := rec.VerifyForRepo("model", "Qwen/Qwen3-32B", "", trusted)
	if err != nil {
		t.Fatalf("VerifyForRepo failed: %v", err)
	}
	if !payload.HasPickleFiles() || !payload.HasPythonCode() {
		t.Fatalf("expected Pickle+Python flags set in DHT payload, got %+v", payload)
	}
	if payload.InfoHashV2 != m.InfoHashV2 || payload.Revision != m.Revision {
		t.Fatalf("payload mismatch: %+v", payload)
	}
	if !strings.HasPrefix(label, "key:") {
		t.Fatalf("unexpected witness label: %q", label)
	}
	// Verify generated Hybrid BT v1+v2 MagnetURI parses cleanly in anacrolix/torrent!
	mag := payload.MagnetURI("Qwen--Qwen3-32B@aaaaaaaaaaaa")
	parsedMag, merr := metainfo.ParseMagnetV2Uri(mag)
	if merr != nil {
		t.Fatalf("ParseMagnetV2Uri failed on %q: %v", mag, merr)
	}
	if !parsedMag.V2InfoHash.Ok || !parsedMag.InfoHash.Ok {
		t.Fatalf("expected both v1 and v2 infohashes parsed from hybrid magnet %q, got %+v", mag, parsedMag)
	}

	// 2. Cross-repo salt replay MUST fail.
	if _, _, err := rec.VerifyForRepo("model", "Qwen/OtherModel", "", trusted); err == nil {
		t.Fatalf("SECURITY: cross-repo BEP-44 replay must fail salt check")
	}

	// 3. Untrusted witness key MUST fail.
	untrustedRec, err := SignManifest(m, otherPriv, 1700000002)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := untrustedRec.VerifyForRepo("model", "Qwen/Qwen3-32B", "", trusted); err == nil {
		t.Fatalf("SECURITY: untrusted key must be rejected")
	}

	// 4. GHSA-fcjf-85w2-g7qf regression: small-order identity key + R=identity, S=0 MUST be rejected!
	canonID := make([]byte, 32)
	canonID[0] = 1
	nonCanonID, _ := hex.DecodeString("ee" + strings.Repeat("ff", 30) + "7f")
	sigZero := make([]byte, 64)
	sigZero[0] = 1
	rawV, _ := bencode.Marshal(Payload{
		Version:    1,
		InfoHashV2: m.InfoHashV2,
		Revision:   m.Revision,
		SizeBytes:  100,
	})
	salt := SaltForRepo("model", "Qwen/Qwen3-32B", "")
	for _, badKey := range [][]byte{canonID, nonCanonID} {
		badRec := &Record{
			PublicKeyHex: hex.EncodeToString(badKey),
			SaltHex:      hex.EncodeToString(salt),
			Seq:          9999999999,
			SigHex:       hex.EncodeToString(sigZero),
			ValueBencHex: hex.EncodeToString(rawV),
		}
		if _, _, err := badRec.VerifyForRepo("model", "Qwen/Qwen3-32B", "", nil); err == nil {
			t.Fatalf("SECURITY: small-order/non-canonical BEP-44 key %x must be rejected", badKey[:4])
		}
	}

	// 5. Long repo ID (>64 chars) still produces valid 24-byte salt within BEP-44 64-byte limit.
	longSalt := SaltForRepo("dataset", "VeryLongOrganizationNameThatExceedsLimits/ExtremelyLongDatasetRepositoryNameWithExtraSuffixes", "eng_Latn_subset_01")
	if len(longSalt) != 24 || string(longSalt[:4]) != "sv1:" {
		t.Fatalf("unexpected salt length/prefix: len=%d salt=%q", len(longSalt), longSalt)
	}
}

type memPacket struct {
	data []byte
	from net.Addr
}

type memPacketConn struct {
	addr   *net.UDPAddr
	inbox  chan memPacket
	bus    map[string]*memPacketConn
	mu     *sync.RWMutex
	closed chan struct{}
	once   sync.Once
}

func newMemPacketBus(ports ...int) []*memPacketConn {
	mu := &sync.RWMutex{}
	bus := make(map[string]*memPacketConn, len(ports))
	conns := make([]*memPacketConn, 0, len(ports))
	for _, p := range ports {
		addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: p}
		c := &memPacketConn{
			addr:   addr,
			inbox:  make(chan memPacket, 256),
			bus:    bus,
			mu:     mu,
			closed: make(chan struct{}),
		}
		bus[addr.String()] = c
		conns = append(conns, c)
	}
	return conns
}

func (c *memPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case pkt := <-c.inbox:
		n := copy(p, pkt.data)
		return n, pkt.from, nil
	}
}

func (c *memPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	default:
	}
	c.mu.RLock()
	dst, ok := c.bus[addr.String()]
	c.mu.RUnlock()
	if !ok {
		return len(p), nil
	}
	cp := append([]byte(nil), p...)
	select {
	case dst.inbox <- memPacket{data: cp, from: c.addr}:
	default:
	}
	return len(p), nil
}

func (c *memPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *memPacketConn) LocalAddr() net.Addr              { return c.addr }
func (c *memPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *memPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memPacketConn) SetWriteDeadline(time.Time) error { return nil }

var _ = errors.New

func TestLocalDHTPutAndResolveRoundTrip(t *testing.T) {
	// Spin up a real 2-node in-memory KRPC/BEP-44 DHT cluster (passes deterministically even
	// inside strict sandboxes without loopback UDP) to verify keyless PutRecord -> ResolveRepo!
	conns := newMemPacketBus(19001, 19002)
	c1, c2 := conns[0], conns[1]

	cfg1 := dht.NewDefaultServerConfig()
	cfg1.Conn = c1
	cfg1.NoSecurity = true
	cfg1.StartingNodes = func() ([]dht.Addr, error) { return nil, nil }
	s1, err := dht.NewServer(cfg1)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()

	cfg2 := dht.NewDefaultServerConfig()
	cfg2.Conn = c2
	cfg2.NoSecurity = true
	cfg2.StartingNodes = func() ([]dht.Addr, error) {
		return []dht.Addr{dht.NewAddr(c1.LocalAddr())}, nil
	}
	s2, err := dht.NewServer(cfg2)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, _ = s2.BootstrapContext(ctx)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{
		SchemaVersion:  manifest.SchemaVersion,
		RepoID:         "Qwen/Qwen3-0.6B-FP8",
		RepoType:       "model",
		Revision:       strings.Repeat("c", 40),
		TotalSizeBytes: 750_000_000,
		InfoHashV1:     strings.Repeat("d", 40),
		InfoHashV2:     strings.Repeat("e", 64),
	}
	rec, err := SignManifest(m, priv, 42)
	if err != nil {
		t.Fatal(err)
	}

	// Publish pre-signed envelope from node 2 (zero private key passed to PutRecord!).
	if _, err := PutRecord(ctx, s2, rec); err != nil {
		t.Fatalf("PutRecord failed: %v", err)
	}

	// Resolve from node 2 (fetching from node 1's BEP-44 store) and verify signature!
	trusted := map[string]bool{hex.EncodeToString(pub): true}
	resolved, err := ResolveRepo(ctx, s2, "model", "Qwen/Qwen3-0.6B-FP8", "", trusted)
	if err != nil {
		t.Fatalf("ResolveRepo failed: %v", err)
	}
	if resolved.Seq != 42 || resolved.Payload.InfoHashV2 != m.InfoHashV2 || resolved.Payload.Revision != m.Revision {
		t.Fatalf("unexpected resolved repo: %+v", resolved)
	}
}

func TestLiveMainlineDHTRoundTrip(t *testing.T) {
	if os.Getenv("SEEDVAULT_LIVE_DHT_TEST") != "1" {
		t.Skip("set SEEDVAULT_LIVE_DHT_TEST=1 to run live public Mainline DHT round-trip gate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// Node A: independent publisher bootstrapping into public Mainline DHT.
	srvA, err := StartServer(ctx, ":0", nil)
	if err != nil {
		t.Fatalf("StartServer A: %v", err)
	}
	defer srvA.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := manifest.Manifest{
		SchemaVersion:  manifest.SchemaVersion,
		RepoID:         "seedvault-selftest/bep44-live-gate",
		RepoType:       "model",
		Revision:       strings.Repeat("f", 40),
		TotalSizeBytes: 123456789,
		InfoHashV1:     strings.Repeat("1", 40),
		InfoHashV2:     strings.Repeat("2", 64),
	}
	rec, err := SignManifest(m, priv, time.Now().UTC().Unix())
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	replies, err := PutRecord(ctx, srvA, rec)
	if err != nil {
		t.Fatalf("live PutRecord failed: %v", err)
	}
	t.Logf("live Mainline DHT PutRecord succeeded (%d DHT replies in %s)", replies, time.Since(t0).Round(time.Millisecond))

	// Node B: completely independent resolver node querying ONLY public Mainline DHT!
	srvB, err := StartServer(ctx, ":0", nil)
	if err != nil {
		t.Fatalf("StartServer B: %v", err)
	}
	defer srvB.Close()

	t1 := time.Now()
	trusted := map[string]bool{hex.EncodeToString(pub): true}
	resolved, err := ResolveRepo(ctx, srvB, "model", "seedvault-selftest/bep44-live-gate", "", trusted)
	if err != nil {
		t.Fatalf("live ResolveRepo failed: %v", err)
	}
	t.Logf("live Mainline DHT ResolveRepo succeeded in %s: seq=%d ih2=%s rev=%s",
		time.Since(t1).Round(time.Millisecond), resolved.Seq, resolved.Payload.InfoHashV2[:16], resolved.Payload.Revision[:12])
	if resolved.Payload.InfoHashV2 != m.InfoHashV2 || resolved.Payload.Revision != m.Revision {
		t.Fatalf("payload mismatch: %+v", resolved)
	}
}
