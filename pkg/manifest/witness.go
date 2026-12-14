package manifest

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// DefaultTorOnionHost is the official Seedvault Tor v3 mirror onion hostname, pinned
// alongside seedvault.example so Tor users retain strict Ed25519 witness verification.
// Empty until an official .onion service is published.
const DefaultTorOnionHost = ""

// DefaultTrustedWitnessKeys pins Seedvault's official Ed25519 witness public keys (hex).
// Clients connecting to seedvault.example or *.seedvault.example verify manifests against these keys
// by default so a compromised mirror or MITM cannot forge manifests or swap weights.
// Operators can override this set via --trusted-witnesses or SEEDVAULT_TRUSTED_WITNESSES.
var DefaultTrustedWitnessKeys = []string{
	"1b45a94c3d8cc07304f584d8e3d48536e86d89d2b4bdc1cab76d238df5efa7bc", // seedvault-witness-1
}

// DefaultTrustedWitnessNames maps Seedvault's pinned witness public keys to their authoritative
// labels so legacy v1 attestations (where witness_id is outside the signature) cannot have
// their displayed name spoofed by renaming the unsigned field.
var DefaultTrustedWitnessNames = map[string]string{
	"1b45a94c3d8cc07304f584d8e3d48536e86d89d2b4bdc1cab76d238df5efa7bc": "seedvault-witness-1",
}

// DisplayWitnessLabel returns a spoof-resistant human-readable label for a verified attestation:
//   - For v2 attestations (SignatureV2Hex verified), witness_id is cryptographically bound and returned directly.
//   - For legacy v1 attestations without SignatureV2Hex, returns the pinned authoritative name if known,
//     or a key fingerprint marked "(unverified v1 label)" rather than trusting the unsigned witness_id field.
func DisplayWitnessLabel(att Attestation) string {
	pk, ok := ParseCanonicalEd25519PublicKey(att.PublicKeyHex)
	if !ok {
		return "invalid-key"
	}
	pkHex := hex.EncodeToString(pk[:])
	if strings.TrimSpace(att.SignatureV2Hex) != "" {
		if id := strings.TrimSpace(att.WitnessID); id != "" {
			return id
		}
		if pinned, exists := DefaultTrustedWitnessNames[pkHex]; exists {
			return pinned
		}
		return "key:" + pkHex[:12]
	}
	if pinned, exists := DefaultTrustedWitnessNames[pkHex]; exists {
		return pinned
	}
	return "key:" + pkHex[:12] + " (unverified v1 label)"
}

// ParseTrustedWitnessKeys parses a comma-separated list of 64-char hex Ed25519 public keys.
func ParseTrustedWitnessKeys(csv string) map[string]bool {
	out, _ := ParseTrustedWitnessKeysStrict(csv)
	return out
}

// ParseTrustedWitnessKeysStrict parses a comma-separated list of 64-char hex Ed25519 public keys,
// rejecting malformed hex, non-canonical encodings, and small-order torsion keys.
func ParseTrustedWitnessKeysStrict(csv string) (map[string]bool, error) {
	out := make(map[string]bool)
	for _, part := range strings.Split(csv, ",") {
		k := strings.ToLower(strings.TrimSpace(part))
		if k == "" {
			continue
		}
		if len(k) != ed25519.PublicKeySize*2 {
			return out, fmt.Errorf("invalid Ed25519 witness key length (%d chars, expected 64 hex): %q", len(k), part)
		}
		raw, err := hex.DecodeString(k)
		if err != nil {
			return out, fmt.Errorf("invalid hex in Ed25519 witness key %q: %w", part, err)
		}
		if !ValidateEd25519PublicKey(raw) {
			return out, fmt.Errorf("rejected non-canonical or small-order Ed25519 witness key %q", part)
		}
		out[k] = true
	}
	return out, nil
}

// DefaultTrustedWitnessSet returns a fresh map of DefaultTrustedWitnessKeys.
func DefaultTrustedWitnessSet() map[string]bool {
	out := make(map[string]bool, len(DefaultTrustedWitnessKeys))
	for _, k := range DefaultTrustedWitnessKeys {
		out[strings.ToLower(strings.TrimSpace(k))] = true
	}
	return out
}

// IsOfficialGatewayURL returns true when apiURL points to seedvault.example, any *.seedvault.example mirror,
// or the official Seedvault Tor v3 .onion mirror.
func IsOfficialGatewayURL(apiURL string) bool {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "seedvault.example" || strings.HasSuffix(host, ".seedvault.example") || (DefaultTorOnionHost != "" && host == DefaultTorOnionHost)
}

// IsLoopbackGatewayURL reports whether apiURL points at this machine (localhost, 127.0.0.0/8 or ::1):
// a catalog the user runs themselves, typically `make run-api` during development.
func IsLoopbackGatewayURL(apiURL string) bool {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// ResolveTrustedWitnessKeys returns the active trusted witness key set and whether strict
// Ed25519 witness enforcement should apply for catalogAPI.
// Precedence:
//  1. Explicit flagOrEnvCSV (or SEEDVAULT_TRUSTED_WITNESSES env var) -> enforce with those keys.
//  2. A catalog on this machine (loopback) with no explicit keys -> no forced pin, so a local
//     development catalog with unsigned manifests keeps working.
//  3. Every other gateway, official or not -> enforce with DefaultTrustedWitnessKeys. A remote
//     catalog signed by another witness needs SEEDVAULT_TRUSTED_WITNESSES; it is never trusted
//     silently, because SEEDVAULT_API is how every real deployment is reached.
func ResolveTrustedWitnessKeys(catalogAPI, flagOrEnvCSV string) (map[string]bool, bool) {
	raw := strings.TrimSpace(flagOrEnvCSV)
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("SEEDVAULT_TRUSTED_WITNESSES"))
	}
	if raw != "" {
		keys := ParseTrustedWitnessKeys(raw)
		return keys, true
	}
	if IsLoopbackGatewayURL(catalogAPI) && !IsOfficialGatewayURL(catalogAPI) {
		return nil, false
	}
	return DefaultTrustedWitnessSet(), true
}

// VerifyTrustedWitness checks that at least one canonical, non-small-order Ed25519 attestation
// on m is signed by a key present in trusted AND cryptographically verifies against m.CanonicalDigest()
// (computed once), returning a spoof-resistant witness label.
func (m *Manifest) VerifyTrustedWitness(trusted map[string]bool) (witnessID string, ok bool) {
	if len(trusted) == 0 || len(m.Attestations) == 0 {
		return "", false
	}
	trustedBytes := make(map[[32]byte]bool, len(trusted))
	for k, allowed := range trusted {
		if !allowed {
			continue
		}
		if pk, valid := ParseCanonicalEd25519PublicKey(k); valid {
			trustedBytes[pk] = true
		}
	}
	if len(trustedBytes) == 0 {
		return "", false
	}
	digest, err := m.CanonicalDigest()
	if err != nil {
		return "", false
	}
	limit := len(m.Attestations)
	if limit > MaxAttestations {
		limit = MaxAttestations
	}
	seen := make(map[[32]byte]bool, limit)
	for _, att := range m.Attestations[:limit] {
		pk, valid := ParseCanonicalEd25519PublicKey(att.PublicKeyHex)
		if !valid || !trustedBytes[pk] || seen[pk] {
			continue
		}
		seen[pk] = true
		if VerifyAttestationWithDigest(att, digest) {
			return DisplayWitnessLabel(att), true
		}
	}
	return "", false
}

// HasInvalidAttestation returns true if m carries any attestation whose Ed25519 signature
// fails cryptographic verification (indicating tampering even on self-hosted gateways).
func (m *Manifest) HasInvalidAttestation() bool {
	if len(m.Attestations) == 0 {
		return false
	}
	if len(m.Attestations) > MaxAttestations {
		return true
	}
	digest, err := m.CanonicalDigest()
	if err != nil {
		return true
	}
	for _, att := range m.Attestations {
		if !VerifyAttestationWithDigest(att, digest) {
			return true
		}
	}
	return false
}
