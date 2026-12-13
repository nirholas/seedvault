// Package dhtkeep implements serverless, censorship-resistant Seedvault repository
// resolution over Mainline BitTorrent DHT using BEP-44 Ed25519 mutable items.
//
// Design highlight (Zero Private Keys on Servers):
// Witnesses sign compact BEP-44 envelopes (`Record`) at index time using Seedvault's
// already-pinned Ed25519 witness keys. Because BEP-44 mutable records expire on
// Mainline DHT after ~2 hours, any unprivileged mirror or community seeder can
// periodically republish these pre-signed envelopes with zero private keys online.
package dhtkeep

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/anacrolix/dht/v2"
	"github.com/anacrolix/dht/v2/bep44"
	"github.com/anacrolix/dht/v2/exts/getput"
	"github.com/anacrolix/torrent/bencode"

	"github.com/nirholas/seedvault/pkg/manifest"
	"github.com/nirholas/seedvault/pkg/tornet"
	"github.com/nirholas/seedvault/pkg/torrentpack"
)

const (
	// PayloadVersion is the schema version stored inside BEP-44 mutable item values.
	PayloadVersion int64 = 1
	// MaxValueBytes matches the BEP-44 specification limit (1000 bytes).
	MaxValueBytes = 1000
	// MaxSaltBytes matches the BEP-44 specification limit (64 bytes).
	MaxSaltBytes = 64

	// Security bitmask flags embedded in Payload.Security so offline DHT fallback
	// preserves Pickle and Custom .py safety warnings even without HTTP gateways.
	SecFlagPickle int64 = 1 << 0
	SecFlagPython int64 = 1 << 1
)

// Payload is the compact bencoded pointer stored inside a BEP-44 mutable DHT item (~140 bytes).
type Payload struct {
	Version    int64  `bencode:"v" json:"v"`
	InfoHashV2 string `bencode:"i2" json:"infohash_v2"`
	InfoHashV1 string `bencode:"i1,omitempty" json:"infohash_v1,omitempty"`
	Revision   string `bencode:"r" json:"revision"`
	SizeBytes  int64  `bencode:"sz" json:"size_bytes"`
	Security   int64  `bencode:"sc" json:"security_flags"`
	Timestamp  int64  `bencode:"ts" json:"timestamp"`
}

// HasPickleFiles reports whether the signed DHT pointer flagged pickle weight files.
func (p Payload) HasPickleFiles() bool { return (p.Security & SecFlagPickle) != 0 }

// HasPythonCode reports whether the signed DHT pointer flagged custom .py files.
func (p Payload) HasPythonCode() bool { return (p.Security & SecFlagPython) != 0 }

// MagnetURI constructs a Hybrid BT v1+v2 magnet URI with Seedvault's default trackers.
func (p Payload) MagnetURI(displayName string) string {
	var parts []string
	if p.InfoHashV2 != "" {
		parts = append(parts, "xt=urn:btmh:1220"+strings.ToLower(p.InfoHashV2))
	}
	if p.InfoHashV1 != "" {
		parts = append(parts, "xt=urn:btih:"+strings.ToLower(p.InfoHashV1))
	}
	if strings.TrimSpace(displayName) != "" {
		parts = append(parts, "dn="+url.QueryEscape(displayName))
	}
	for _, tr := range torrentpack.DefaultTrackers {
		parts = append(parts, "tr="+url.QueryEscape(tr))
	}
	return "magnet:?" + strings.Join(parts, "&")
}

// Record is a pre-signed, self-authenticating BEP-44 mutable item envelope stored
// on catalog.Entry so mirrors and seeders can refresh Mainline DHT without private keys.
type Record struct {
	PublicKeyHex string `json:"k"`
	SaltHex      string `json:"salt"`
	Seq          int64  `json:"seq"`
	SigHex       string `json:"sig"`
	ValueBencHex string `json:"v_hex"`
}

// ResolvedRepo is the cryptographically verified result of a BEP-44 DHT lookup.
type ResolvedRepo struct {
	RepoType     string
	RepoID       string
	Subset       string
	WitnessLabel string
	PublicKeyHex string
	Seq          int64
	Payload      Payload
}

// SaltForRepo derives the deterministic 24-byte BEP-44 salt for a repository target:
//
//	"sv1:" || sha256("seedvault-bep44-v1:" || canonical_repo_key)[:20]
//
// Fixed at 24 bytes so even long Hugging Face repo IDs always satisfy BEP-44's 64-byte salt limit.
func SaltForRepo(repoType, repoID, subset string) []byte {
	rt := "model"
	if strings.EqualFold(strings.TrimSpace(repoType), "dataset") {
		rt = "dataset"
	}
	id := strings.ToLower(strings.Trim(strings.TrimSpace(repoID), "/"))
	sub := strings.ToLower(strings.TrimSpace(subset))
	key := rt + ":" + id
	if sub != "" {
		key += "::" + sub
	}
	sum := sha256.Sum256([]byte("seedvault-bep44-v1:" + key))
	out := make([]byte, 24)
	copy(out[:4], "sv1:")
	copy(out[4:], sum[:20])
	return out
}

// SignManifest creates a pre-signed BEP-44 mutable DHT Record for a verified manifest.
// If seq <= 0, the current UTC Unix timestamp is used as a monotonic sequence number.
func SignManifest(m manifest.Manifest, priv ed25519.PrivateKey, seq int64) (*Record, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("dhtkeep: invalid Ed25519 private key length %d", len(priv))
	}
	pub := priv.Public().(ed25519.PublicKey)
	if !manifest.ValidateEd25519PublicKey(pub) {
		return nil, errors.New("dhtkeep: invalid or small-order Ed25519 public key")
	}
	ih2 := strings.ToLower(strings.TrimSpace(m.InfoHashV2))
	if !isHexLen(ih2, 64) {
		return nil, fmt.Errorf("dhtkeep: invalid infohash_v2 %q", m.InfoHashV2)
	}
	ih1 := strings.ToLower(strings.TrimSpace(m.InfoHashV1))
	if ih1 != "" && !isHexLen(ih1, 40) {
		return nil, fmt.Errorf("dhtkeep: invalid infohash_v1 %q", m.InfoHashV1)
	}
	rev := strings.TrimSpace(m.Revision)
	if rev == "" || len(rev) > 64 {
		return nil, fmt.Errorf("dhtkeep: invalid revision %q", m.Revision)
	}

	nowUnix := time.Now().UTC().Unix()
	if seq <= 0 {
		seq = nowUnix
	}
	sec := manifest.EffectiveSecurity(m)
	var secMask int64
	if sec.HasPickleFiles {
		secMask |= SecFlagPickle
	}
	if sec.HasPythonCode {
		secMask |= SecFlagPython
	}
	payload := Payload{
		Version:    PayloadVersion,
		InfoHashV2: ih2,
		InfoHashV1: ih1,
		Revision:   rev,
		SizeBytes:  m.TotalSizeBytes,
		Security:   secMask,
		Timestamp:  nowUnix,
	}
	rawV, err := bencode.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("dhtkeep: bencode payload: %w", err)
	}
	if len(rawV) > MaxValueBytes {
		return nil, fmt.Errorf("dhtkeep: payload size %d exceeds BEP-44 limit %d", len(rawV), MaxValueBytes)
	}
	salt := SaltForRepo(m.RepoType, m.RepoID, m.Subset)
	sig := bep44.Sign(priv, salt, seq, rawV)
	if len(sig) != ed25519.SignatureSize || !manifest.ValidateEd25519PublicKey(sig[:32]) {
		return nil, errors.New("dhtkeep: generated signature failed canonical R validation")
	}
	return &Record{
		PublicKeyHex: hex.EncodeToString(pub),
		SaltHex:      hex.EncodeToString(salt),
		Seq:          seq,
		SigHex:       hex.EncodeToString(sig),
		ValueBencHex: hex.EncodeToString(rawV),
	}, nil
}

// VerifySelf verifies the cryptographic integrity of r (canonical key, canonical R,
// valid BEP-44 Ed25519 signature, bounded payload) without checking repo salt binding.
func (r *Record) VerifySelf(trustedKeys map[string]bool) (*Payload, string, error) {
	if r == nil {
		return nil, "", errors.New("dhtkeep: nil record")
	}
	salt, err := hex.DecodeString(strings.TrimSpace(r.SaltHex))
	if err != nil || len(salt) == 0 || len(salt) > MaxSaltBytes {
		return nil, "", errors.New("dhtkeep: invalid salt_hex")
	}
	rawV, err := hex.DecodeString(strings.TrimSpace(r.ValueBencHex))
	if err != nil || len(rawV) == 0 || len(rawV) > MaxValueBytes {
		return nil, "", errors.New("dhtkeep: invalid or oversized v_hex")
	}
	sig, err := hex.DecodeString(strings.TrimSpace(r.SigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, "", errors.New("dhtkeep: invalid sig_hex")
	}
	return verifyRawBEP44(r.PublicKeyHex, salt, r.Seq, rawV, sig, trustedKeys)
}

// VerifyForRepo verifies r cryptographically AND asserts its salt matches (repoType, repoID, subset).
func (r *Record) VerifyForRepo(repoType, repoID, subset string, trustedKeys map[string]bool) (*Payload, string, error) {
	if r == nil {
		return nil, "", errors.New("dhtkeep: nil record")
	}
	wantSalt := hex.EncodeToString(SaltForRepo(repoType, repoID, subset))
	if !strings.EqualFold(strings.TrimSpace(r.SaltHex), wantSalt) {
		return nil, "", fmt.Errorf("dhtkeep: salt mismatch for %s/%s", repoType, repoID)
	}
	return r.VerifySelf(trustedKeys)
}

// ToBEP44Put converts a verified pre-signed Record into an anacrolix bep44.Put ready
// for keyless Mainline DHT republishing.
func (r *Record) ToBEP44Put() (bep44.Put, bep44.Target, error) {
	if _, _, err := r.VerifySelf(nil); err != nil {
		return bep44.Put{}, bep44.Target{}, err
	}
	pk, _ := manifest.ParseCanonicalEd25519PublicKey(r.PublicKeyHex)
	salt, _ := hex.DecodeString(strings.TrimSpace(r.SaltHex))
	rawV, _ := hex.DecodeString(strings.TrimSpace(r.ValueBencHex))
	sigSlice, _ := hex.DecodeString(strings.TrimSpace(r.SigHex))
	var sig [64]byte
	copy(sig[:], sigSlice)
	put := bep44.Put{
		V:    bencode.Bytes(rawV),
		K:    &pk,
		Salt: salt,
		Seq:  r.Seq,
		Sig:  sig,
	}
	target := bep44.MakeMutableTarget(pk, salt)
	return put, target, nil
}

func verifyRawBEP44(pubHex string, salt []byte, seq int64, rawV, sig []byte, trustedKeys map[string]bool) (*Payload, string, error) {
	pk, ok := manifest.ParseCanonicalEd25519PublicKey(pubHex)
	if !ok {
		return nil, "", errors.New("dhtkeep: rejected non-canonical or small-order Ed25519 public key")
	}
	if len(trustedKeys) > 0 {
		allowed := false
		for k, yes := range trustedKeys {
			if !yes {
				continue
			}
			if tpk, valid := manifest.ParseCanonicalEd25519PublicKey(k); valid && tpk == pk {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, "", errors.New("dhtkeep: public key is not in trusted witness set")
		}
	}
	if seq <= 0 {
		return nil, "", errors.New("dhtkeep: seq must be > 0")
	}
	if len(salt) == 0 || len(salt) > MaxSaltBytes {
		return nil, "", errors.New("dhtkeep: invalid salt length")
	}
	if len(rawV) == 0 || len(rawV) > MaxValueBytes {
		return nil, "", errors.New("dhtkeep: invalid value length")
	}
	if len(sig) != ed25519.SignatureSize || !manifest.ValidateEd25519PublicKey(sig[:32]) {
		return nil, "", errors.New("dhtkeep: rejected invalid or small-order signature R point")
	}
	if !bep44.Verify(ed25519.PublicKey(pk[:]), salt, seq, rawV, sig) {
		return nil, "", errors.New("dhtkeep: Ed25519 BEP-44 signature verification failed")
	}
	var payload Payload
	if err := bencode.Unmarshal(rawV, &payload); err != nil {
		return nil, "", fmt.Errorf("dhtkeep: decode bencode payload: %w", err)
	}
	if payload.Version != PayloadVersion {
		return nil, "", fmt.Errorf("dhtkeep: unsupported payload version %d", payload.Version)
	}
	payload.InfoHashV2 = strings.ToLower(strings.TrimSpace(payload.InfoHashV2))
	payload.InfoHashV1 = strings.ToLower(strings.TrimSpace(payload.InfoHashV1))
	payload.Revision = strings.TrimSpace(payload.Revision)
	if !isHexLen(payload.InfoHashV2, 64) {
		return nil, "", errors.New("dhtkeep: invalid payload infohash_v2")
	}
	if payload.InfoHashV1 != "" && !isHexLen(payload.InfoHashV1, 40) {
		return nil, "", errors.New("dhtkeep: invalid payload infohash_v1")
	}
	if payload.Revision == "" || len(payload.Revision) > 64 {
		return nil, "", errors.New("dhtkeep: invalid payload revision")
	}
	if payload.SizeBytes < 0 {
		return nil, "", errors.New("dhtkeep: negative payload size_bytes")
	}
	pkHex := hex.EncodeToString(pk[:])
	label := "key:" + pkHex[:12]
	if pinned, exists := manifest.DefaultTrustedWitnessNames[pkHex]; exists {
		label = pinned
	}
	return &payload, label, nil
}

// StartServer starts a standalone UDP Mainline DHT server (ephemeral port when listenAddr == "")
// and bootstraps into the DHT network up to bootstrapTimeout.
func StartServer(ctx context.Context, listenAddr string, bootstrapAddrs []string) (*dht.Server, error) {
	if err := tornet.CheckClearnet("Mainline DHT lookups"); err != nil {
		return nil, err
	}
	if listenAddr == "" {
		listenAddr = ":0"
	}
	conn, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("dhtkeep: listen udp %s: %w", listenAddr, err)
	}
	cfg := dht.NewDefaultServerConfig()
	cfg.Conn = conn
	cfg.NoSecurity = false
	if len(bootstrapAddrs) > 0 {
		addrsCopy := append([]string(nil), bootstrapAddrs...)
		cfg.StartingNodes = func() ([]dht.Addr, error) {
			return dht.ResolveHostPorts(addrsCopy)
		}
	}
	srv, err := dht.NewServer(cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("dhtkeep: start dht server: %w", err)
	}
	bootCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, _ = srv.BootstrapContext(bootCtx)
	return srv, nil
}

// PutRecord publishes or refreshes a pre-signed BEP-44 Record onto the DHT network
// with zero private key access required.
func PutRecord(ctx context.Context, srv *dht.Server, rec *Record) (int, error) {
	if srv == nil {
		return 0, errors.New("dhtkeep: nil dht server")
	}
	put, target, err := rec.ToBEP44Put()
	if err != nil {
		return 0, err
	}
	stats, err := getput.Put(ctx, target, srv, put.Salt, func(_ int64) bep44.Put {
		return put
	})
	if err != nil {
		return 0, err
	}
	replies := 0
	if stats != nil {
		replies = int(stats.NumResponses)
	}
	return replies, nil
}

// ResolveRepo queries the DHT concurrently for every canonical witness key in trustedKeys,
// strictly verifies every returned BEP-44 signature against our hardened v0.3.5 canonical Ed25519
// rules, and returns the highest-sequence verified record.
func ResolveRepo(ctx context.Context, srv *dht.Server, repoType, repoID, subset string, trustedKeys map[string]bool) (*ResolvedRepo, error) {
	if srv == nil {
		return nil, errors.New("dhtkeep: nil dht server")
	}
	if len(trustedKeys) == 0 {
		trustedKeys = manifest.DefaultTrustedWitnessSet()
	}

	var keys [][32]byte
	seen := make(map[[32]byte]bool, len(trustedKeys))
	for k, allowed := range trustedKeys {
		if !allowed {
			continue
		}
		pk, ok := manifest.ParseCanonicalEd25519PublicKey(k)
		if !ok || seen[pk] {
			continue
		}
		seen[pk] = true
		keys = append(keys, pk)
	}
	if len(keys) == 0 {
		return nil, errors.New("dhtkeep: no valid canonical trusted witness keys provided")
	}

	salt := SaltForRepo(repoType, repoID, subset)
	var mu sync.Mutex
	var best *ResolvedRepo
	var wg sync.WaitGroup

	for _, pk := range keys {
		pk := pk
		wg.Add(1)
		go func() {
			defer wg.Done()
			target := bep44.MakeMutableTarget(pk, salt)
			res, _, err := getput.Get(ctx, target, srv, nil, salt)
			if err != nil || !res.Mutable {
				return
			}
			pkHex := hex.EncodeToString(pk[:])
			payload, label, verr := verifyRawBEP44(pkHex, salt, res.Seq, []byte(res.V), res.Sig[:], trustedKeys)
			if verr != nil {
				return
			}
			cand := &ResolvedRepo{
				RepoType:     repoType,
				RepoID:       repoID,
				Subset:       subset,
				WitnessLabel: label,
				PublicKeyHex: pkHex,
				Seq:          res.Seq,
				Payload:      *payload,
			}
			mu.Lock()
			if best == nil || cand.Seq > best.Seq {
				best = cand
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	if best == nil {
		return nil, fmt.Errorf("dhtkeep: no verified BEP-44 record found on DHT for %s/%s", repoType, repoID)
	}
	return best, nil
}

func isHexLen(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
