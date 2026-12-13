package tornet

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// OnionIdentity is the long-term key of a v3 onion service. Keeping the seed on disk keeps
// the .onion address stable across restarts and redeployments.
type OnionIdentity struct {
	Seed [32]byte
}

const onionSeedFileName = "hs_ed25519_seed"

var onionBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// LoadOrCreateOnionIdentity reads dir/hs_ed25519_seed, creating it (mode 0600, directory
// 0700) on first use.
func LoadOrCreateOnionIdentity(dir string) (*OnionIdentity, bool, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false, fmt.Errorf("tornet: create onion key dir: %w", err)
	}
	path := filepath.Join(dir, onionSeedFileName)
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if len(raw) != 32 {
			return nil, false, fmt.Errorf("tornet: %s is %d bytes, expected a 32-byte ed25519 seed", path, len(raw))
		}
		id := &OnionIdentity{}
		copy(id.Seed[:], raw)
		return id, false, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, false, fmt.Errorf("tornet: read onion key: %w", err)
	}
	id := &OnionIdentity{}
	if _, err := rand.Read(id.Seed[:]); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("tornet: create onion key: %w", err)
	}
	if _, err := f.Write(id.Seed[:]); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, false, err
	}
	if err := f.Close(); err != nil {
		return nil, false, err
	}
	return id, true, nil
}

// PublicKey returns the service's ed25519 identity public key.
func (id *OnionIdentity) PublicKey() ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(id.Seed[:]).Public().(ed25519.PublicKey)
}

// ExpandedSecretKey returns tor's 64-byte "expanded" ed25519 secret key: SHA-512(seed)
// with the scalar half clamped. This is the format of hs_ed25519_secret_key (after its
// 32-byte header) and of the ADD_ONION "ED25519-V3:" key blob.
func (id *OnionIdentity) ExpandedSecretKey() [64]byte {
	h := sha512.Sum512(id.Seed[:])
	h[0] &= 248
	h[31] &= 63
	h[31] |= 64
	return h
}

// ControlPortKeyBlob returns the "ED25519-V3:<base64>" key argument for ADD_ONION.
func (id *OnionIdentity) ControlPortKeyBlob() string {
	k := id.ExpandedSecretKey()
	return "ED25519-V3:" + base64.StdEncoding.EncodeToString(k[:])
}

// ServiceID returns the 56-character v3 onion address label (without ".onion").
func (id *OnionIdentity) ServiceID() string {
	return OnionServiceID(id.PublicKey())
}

// Hostname returns the full "<service-id>.onion" host name.
func (id *OnionIdentity) Hostname() string {
	return id.ServiceID() + ".onion"
}

// OnionServiceID derives a v3 onion address label from an ed25519 public key, following
// rend-spec-v3 section 6 ("Encoding onion addresses"):
//
//	onion_address = base32(PUBKEY | CHECKSUM | VERSION)
//	CHECKSUM      = SHA3-256(".onion checksum" | PUBKEY | VERSION)[:2]
//	VERSION       = 0x03
func OnionServiceID(pub ed25519.PublicKey) string {
	const version = 0x03
	h := sha3.New256()
	h.Write([]byte(".onion checksum"))
	h.Write(pub)
	h.Write([]byte{version})
	sum := h.Sum(nil)
	buf := make([]byte, 0, 35)
	buf = append(buf, pub...)
	buf = append(buf, sum[:2]...)
	buf = append(buf, version)
	return strings.ToLower(onionBase32.EncodeToString(buf))
}

// ParseOnionServiceID validates a v3 onion address (with or without ".onion") including its
// checksum and version byte, returning the embedded public key.
func ParseOnionServiceID(addr string) (ed25519.PublicKey, error) {
	label := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(addr)), ".")
	label = strings.TrimSuffix(label, ".onion")
	if i := strings.LastIndexByte(label, '.'); i >= 0 {
		label = label[i+1:] // tolerate subdomains such as www.<id>.onion
	}
	if len(label) != 56 {
		return nil, fmt.Errorf("tornet: %q is not a v3 onion address (need 56 base32 characters)", addr)
	}
	raw, err := onionBase32.DecodeString(strings.ToUpper(label))
	if err != nil || len(raw) != 35 {
		return nil, fmt.Errorf("tornet: %q is not valid base32", addr)
	}
	if raw[34] != 0x03 {
		return nil, fmt.Errorf("tornet: %q has unsupported onion version %d", addr, raw[34])
	}
	pub := ed25519.PublicKey(raw[:32])
	if OnionServiceID(pub) != label {
		return nil, fmt.Errorf("tornet: %q has a bad checksum", addr)
	}
	return pub, nil
}
