# Seedvault Canonical Packing Specification (v1)

**Status:** Draft v1.0  
**Purpose:** Guarantee that any two independent nodes packing the same open-source AI repository snapshot (`repo_id@revision`) produce the **exact same BitTorrent `infohash_v1` and `infohash_v2`**, enabling trustless, coordinator-free peer discovery over Mainline DHT even if `seedvault.example` is offline.

---

## 1. Core Invariant

Given identical repository contents at a Git commit (`revision`) and identical `name`:

```text
seedvault pack(node_A, repo@rev) == seedvault pack(node_B, repo@rev)
  => identical bencoded `info` dictionary
  => identical `infohash_v2` (SHA-256 of bencoded `info`)
  => identical `infohash_v1` (SHA-1 of bencoded `info`)
```

Non-deterministic fields (`creation date`, `created by`, `comment`, `announce`, `announce-list`, `url-list`) live **strictly outside** the `info` dictionary and therefore never change the infohash.

---

## 2. Canonical File Inclusion & Ordering

1. **Root Directory Name (`info.name`):**  
   Normalized repository identifier using `--` separator and optional short commit suffix, or canonical `<org>--<repo>@<commit_12>` when revision-pinned (e.g., `Qwen--Qwen2.5-7B-Instruct@a09a35458c70`).
2. **Excluded Paths:**
   - `.git/` directory and `.git` pointer files
   - `.DS_Store`, `Thumbs.db`, `*.tmp`, `*.part`
   - `.huggingface/` internal client download metadata
   - Seedvault sidecar files (`seedvault.manifest.v1.json`, `*.seedvault.torrent`)
3. **Symlink Handling:**  
   Symlinks inside snapshots (such as Hugging Face's `~/.cache/huggingface/hub/models--*/snapshots/<rev>/` symlinks pointing to `../../blobs/<sha256>`) MUST be dereferenced to their target regular files before packing.
4. **Canonical Path Normalization & Sorting:**
   - Paths use forward slashes (`/`) only, relative to the snapshot root, UTF-8 encoded, no leading `./` or `/`.
   - Files are sorted strictly lexicographically **per path component** (splitting on `/`, comparing each segment by raw UTF-8 byte order). This guarantees that the v1 `info.files` list matches the exact depth-first traversal order of the BEP-52 bencoded v2 `info["file tree"]` (e.g., `20231101.be/...` precedes `20231101.be-x-old/...`).
   - Empty directories are ignored.

---

## 3. Deterministic Piece Length Formula

Piece length $L$ MUST be a power of two, at least `16 KiB` (BEP-52 block size), chosen deterministically from total payload size $S$ (in bytes):

| Total Payload Size $S$ | Canonical Piece Length $L$ |
| :--- | :--- |
| $S \le 64\text{ MiB}$ | `256 KiB` (`262144`) |
| $64\text{ MiB} < S \le 512\text{ MiB}$ | `1 MiB` (`1048576`) |
| $512\text{ MiB} < S \le 4\text{ GiB}$ | `4 MiB` (`4194304`) |
| $4\text{ GiB} < S \le 32\text{ GiB}$ | `8 MiB` (`8388608`) |
| $S > 32\text{ GiB}$ | `16 MiB` (`16777216`) |

---

## 4. Hybrid BitTorrent v1 + v2 (`BEP-52`) Layout

Seedvault generates **Hybrid v1+v2** torrents so every archive works simultaneously with:
- Modern BitTorrent v2 clients (`BEP-52`, per-file SHA-256 Merkle roots, exact corruption isolation), AND
- Legacy BitTorrent v1 clients and trackers (`BEP-3`).

### 4.1 BEP-52 Per-File Merkle Trees
- Leaf block size is strictly **16 KiB (`16384` bytes)**.
- For each non-empty file:
  1. Partition file bytes into 16 KiB blocks (final block may be shorter).
  2. Hash each block with `SHA-256` to form leaf hashes.
  3. Pad the leaf layer with 32-byte all-zero hashes (`0x00 * 32`) up to the smallest power of 2 $\ge \max(\text{num\_blocks}, \text{blocks\_per\_piece})$ when file length exceeds one piece, or smallest power of 2 $\ge \text{num\_blocks}$ when file length is $\le$ one piece.
  4. Iteratively compute parent nodes `SHA-256(left || right)` until a single 32-byte **`pieces root`** remains.
  5. For files strictly larger than `piece length`, emit the **`piece layers`** entry keyed by `pieces root` containing the concatenation of the hashes at the piece-length tree layer (without trailing padding nodes beyond the actual piece count of the file).
- Zero-byte files have `length: 0` and omit `pieces root`.

### 4.2 Hybrid v1 Alignment Padding
- In `info.files` (v1 list), every file whose size is not an exact multiple of `piece length` (except the final file) is followed by a virtual padding file under `.pad/<pad_length>` with `"attr": "p"` and `"length": pad_length` so each real file begins on a piece boundary matching BEP-52 alignment.
- `info.pieces` contains the concatenated 20-byte `SHA-1` hashes of each aligned piece (with padding bytes treated as `0x00`).

### 4.3 `info` Dictionary Fields (Sorted Keys per Bencode)
- `file tree`: BEP-52 nested directory/file map (`""` -> `{"length": N, "pieces root": <32 bytes>}`)
- `files`: BEP-3 v1 multi-file list (with `.pad` alignment entries)
- `meta version`: `2`
- `name`: canonical snapshot name
- `piece length`: deterministic $L$ from Section 3
- `pieces`: concatenated 20-byte SHA-1 hashes

---

## 5. BEP-19 WebSeeds (Zero-Seeder Day-1 Survival)

Top-level `url-list` includes HTTP/HTTPS WebSeed URLs pointing to upstream and mirror endpoints where files can be fetched by relative path (or Hugging Face resolve templates for Seedvault-aware clients). Standard BitTorrent clients automatically fall back to WebSeeds if swarm peer count is 0, while simultaneously seeding verified pieces to incoming peers.

---

## 6. Magnet URI Format

Seedvault emits hybrid Magnet URIs containing both v2 and v1 exact topics, display name, public trackers, and WebSeeds:

```text
magnet:?xt=urn:btmh:1220<infohash_v2_hex>&xt=urn:btih:<infohash_v1_hex>&dn=<url_encoded_name>&tr=<tracker>&ws=<webseed>
```

---

## 7. Security, Provenance & Multi-TB Extensions

Every Seedvault manifest pairs the deterministic torrent metadata with:
- Upstream Hugging Face Git commit SHA (`revision`) and optional `v0.2` dataset partition label (`subset`, canonical torrent name `<org>--<repo>--<subset>@<commit_12>`)
- Per-file full `SHA-256` checksums and deterministic piece-aligned slices (allowing smaller volunteer nodes to collaboratively seed multi-TB archives)
- Automated format & execution safety audit (`safe`, `caution_pickle` if `.pkl`/`.pickle`/`.bin`/`.pt`/`.pth`/`.ckpt`/`.joblib` files are present, and `has_python_code` if `.py`/`.pyc`/`.pyo` custom code files used by `trust_remote_code=True` are present)
- Multi-witness **Ed25519** cryptographic signatures:
  - Public keys and signature `R` points MUST use strict canonical encodings (`y < p`), reject all 8 small-order torsion points and `x = 0` sign-bit variants, and deduplicate by decoded 32-byte key.
  - Domain-separated v2 attestations (`signature_v2_hex`) sign `"seedvault-witness-v2\n" + witness_id + "\n" + signed_at_rfc3339_utc + "\n" + hex(canonical_digest)`, binding witness identity and timestamp alongside the legacy v1 digest signature (`signature_hex`) for backward compatibility.

---

## 8. Serverless BEP-44 Signed DHT Pointers

To enable zero-DNS, zero-HTTP fallback resolution (`seedvault pull --dht`, `seedvault resolve --dht`), witnesses also sign compact BEP-44 mutable Mainline DHT items using the same pinned Ed25519 keys:

- **Fixed 24-byte Salt:** `"sv1:" || SHA-256("seedvault-bep44-v1:" + canonical_key)[:20]`, where `canonical_key` is `<type>:<lowercase_repo_id>` (or `<type>:<lowercase_repo_id>::<lowercase_subset>` for partitioned archives).
- **Compact Bencoded Payload (~140 bytes, strictly `<= 1000` bytes):**
  - `v`: payload schema version (`1`)
  - `i2`: 64-char hex `infohash_v2`
  - `i1`: optional 40-char hex `infohash_v1`
  - `r`: 40-char hex upstream commit SHA (`revision`)
  - `sz`: total archive byte size
  - `sc`: security bitmask (`bit 0 = has_pickle_files`, `bit 1 = has_python_code`) so offline DHT pulls preserve safety warnings
  - `ts`: Unix UTC timestamp
- **Keyless Republishing:** Mirrors (`SEEDVAULT_DHT_REPUBLISH=true`) and `seedvault-seeder` nodes store and periodically refresh these pre-signed BEP-44 envelopes across Mainline DHT without holding any private signing keys.
