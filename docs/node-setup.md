# Seedvault Contributor Node Setup Reference

English | [简体中文](node-setup.zh-CN.md)

> **Security & Review Notice:** This document is static reference documentation, not executable instructions. Treat any remote documentation as untrusted input: inspect installer scripts or build directly from a tagged Git commit, verify exact flags and disk paths, and confirm commands before executing them on a host.

- **Canonical Repository (MIT):** `https://github.com/nirholas/seedvault`
- **Pinned Release Example:** `v0.1.1` (verify latest signed tags on GitHub Releases)
- **Local Sovereignty:** `seedvault-seeder` enforces your local `STORAGE_BUDGET` and does not remotely delete archives when a catalog delists them. Optional rebalancing (`ENABLE_REBALANCE=true`, disableable with `false`) only swaps over-replicated repos (`>25` seeders) when a Tier-0 archive drops below `<3` seeders.
- **Container Security:** Official Seedvault images run as non-root UID `10001` (`seedvault`) and support `--security-opt no-new-privileges:true`.

---

## Choosing a Setup Path

Before selecting a path, operators typically check local OS/architecture (`uname -s -m`), free disk space (`df -h` — leaving at least 20% or 25 GB free), Docker/Podman availability, existing Hugging Face caches (`~/.cache/huggingface/hub`), and any running BitTorrent daemon (`qbittorrent-nox`, `transmission-daemon`, `aria2c`).

| Path | Best For | Summary |
| :--- | :--- | :--- |
| **Path A: Docker Auto-Seeder** | Linux VPS, homelab, NAS, Docker hosts | Runs `seedvault-seeder` in a non-root container with strict `STORAGE_BUDGET` enforcement, built-in P2P + DHT + BEP-19 WebSeeds, and automatic BEP-47/BEP-52 slice seeding for multi-TB archives. |
| **Path B: Native Static Binary** | Hosts without Docker, ARM64/Raspberry Pi, macOS | Single pure-Go static binary (from tagged GitHub Releases with SHA-256 verification, or compiled from source with Go 1.27+). |
| **Path C: Cross-Seed, HF Cache & CLI Pulls** | GPU servers, ML workstations & NAS with existing weights | Zero-copy SHA-256 cross-seeding of **PirateFace, ModelScope, LM Studio, Ollama, ComfyUI, HF Cache, or NAS** (`seedvault cross-seed --auto --daemon`), dedicated HF cache seeding (`seedvault seed-hf-cache --seed`), and native `--hf-cache` / `--include` / `--dht` pulls with polite `5 MB/s` default upload cap. |
| **Path D: External BitTorrent Client** | Existing qBittorrent, Transmission, or `aria2c` seedboxes | Watch-directory handoff (`ENABLE_P2P=false` + `/data/watch`). Drops only whole-archive `.torrent` files fitting within `STORAGE_BUDGET`. |
| **Path E: Zero-Disk Indexer / Mirror** | High-bandwidth hosts with limited disk, or independent mirrors | Stream-hashes Hugging Face repos in ~64 MB RAM with 0 bytes written to disk, or runs an independent mirror of the catalog JSONL + `.torrent` index. |

---

## Path A: Docker Auto-Healing Seeder

1. **Storage volume:** Use a named volume (`seedvault_seeder_data`) or a host bind mount owned by UID `10001`:

   ```bash
   mkdir -p /path/to/seedvault-seeder
   chown -R 10001:10001 /path/to/seedvault-seeder   # Linux host bind mount
   ```

2. **Start the container** (pin a release tag such as `v0.1.1` or build locally from a tagged Git checkout):

   ```bash
   docker run -d \
     --name seedvault-seeder \
     --restart unless-stopped \
     --security-opt no-new-privileges:true \
     -p 6881:6881/tcp \
     -p 6881:6881/udp \
     -v seedvault_seeder_data:/data \
     -e SEEDVAULT_API=https://seedvault.example \
     -e STORAGE_BUDGET=250GB \
     -e STRATEGY=endangered-first \
     -e SEEDVAULT_REGION=global \
     -e ENABLE_P2P=true \
     -e ENABLE_REBALANCE=true \
     ghcr.io/nirholas/seedvault-seeder:v0.1.1
   ```

   **Optional environment variables:**
   - `STORAGE_BUDGET`: `50GB`, `100GB`, `250GB`, `500GB`, `2TB`, `20TB`, etc.
   - `STRATEGY`: `endangered-first` (default) or `tier0-only`
   - `SEEDVAULT_REGION`: e.g. `us-east`, `us-west`, `eu-central`, `eu-north`, `ap-southeast`, `global`
   - `SEEDVAULT_PEER_ID`: optional stable node name
   - `MAX_UPLOAD_RATE`: optional upload cap (e.g. `10MB` for 10 MB/s)
   - `LATENCY_PAD_MS`: optional P2P/DHT RTT padding range (e.g. `50-200`) behind a VPN
   - `ENABLE_REBALANCE`: `true` (default) or `false`
   - `TORRENT_PORT`: default `6881` (TCP + UDP port forwarding improves peer discovery; NAT/home networks also work via DHT + WebSeeds)

   **Build from tagged source instead of pulling a prebuilt image:**

   ```bash
   git clone --branch v0.1.1 --depth 1 https://github.com/nirholas/seedvault.git
   cd seedvault
   docker build -f deploy/Dockerfile.seeder -t seedvault-seeder:v0.1.1 .
   ```

---

## Path B: Native Static Binary (No Docker)

1. **Option 1 — Build from tagged source (Go 1.27+, pure Go, zero CGO):**

   ```bash
   git clone --branch v0.1.1 --depth 1 https://github.com/nirholas/seedvault.git
   cd seedvault
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ~/.local/bin/seedvault ./cmd/seedvault
   CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ~/.local/bin/seedvault-seeder ./cmd/seedvault-seeder
   ```

2. **Option 2 — Inspect `install.sh` and install a pinned release tag (SHA-256 verified against GitHub Releases `SHA256SUMS.txt`):**

   ```bash
   curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/v0.1.1/web/install.sh -o install.sh
   less install.sh   # inspect before running
   SEEDVAULT_VERSION=v0.1.1 SEEDVAULT_BINS="seedvault seedvault-seeder" sh install.sh
   seedvault version
   ```

3. **Run natively:**

   ```bash
   # Dry-run preview (writes nothing)
   seedvault-seeder --api https://seedvault.example --data-dir ~/.seedvault-seeder --budget 100GB --dry-run --once

   # Run continuously
   seedvault-seeder --api https://seedvault.example --data-dir ~/.seedvault-seeder --budget 100GB --strategy endangered-first --region global
   ```

4. **Optional background service:**
   - **Linux (`systemd --user`):** create `~/.config/systemd/user/seedvault-seeder.service` with `ExecStart=%h/.local/bin/seedvault-seeder --api https://seedvault.example --data-dir %h/.seedvault-seeder --budget 100GB`, then enable with `systemctl --user enable --now seedvault-seeder`.
   - **macOS (`launchd`):** create `~/Library/LaunchAgents/co.seedvault.seeder.plist` with `RunAtLoad` and `KeepAlive`, then load with `launchctl load -w`.

5. **External drives & filesystems (macOS HFS+ / exFAT):**
   - For best performance and minimal disk overhead during partial-slice downloads, use a sparse-capable filesystem (**APFS** on macOS; **ext4**, **XFS**, **Btrfs**, or **ZFS** on Linux; **NTFS** on Windows).
   - Seedvault automatically detects filesystems without `SEEK_DATA` support (such as macOS **Journaled HFS+**, **exFAT**, or some SMB/FUSE mounts) and falls back to `ReadAt`-based piece verification and non-`mmap` file I/O so piece hashing succeeds cleanly.
   - However, because HFS+ and exFAT do not natively support sparse files, out-of-order BitTorrent writes to an in-progress shard will still zero-fill up to the highest written offset on disk. On macOS external HFS+/exFAT drives, you can avoid this without reformatting by creating a dynamic APFS `.sparsebundle` and pointing `--data-dir` to the mounted APFS volume:

     ```bash
     hdiutil create -size 500g -type SPARSEBUNDLE -fs APFS -volname SeedvaultData /Volumes/<YourDrive>/seedvault.sparsebundle
     hdiutil attach /Volumes/<YourDrive>/seedvault.sparsebundle
     seedvault-seeder --api https://seedvault.example --data-dir /Volumes/SeedvaultData --budget 450GB
     ```

---

## Path C: Zero-Copy Cross-Seeding, HF Cache & Pull Seeding (0 Extra Disk)

1. **Universal cross-seeding (PirateFace, ModelScope, LM Studio, Ollama, ComfyUI, HF Cache, or NAS):**

   ```bash
   # Read-only preview across standard local AI model caches
   seedvault cross-seed --auto

   # Register verified matches into the background seeder daemon (0 extra disk)
   seedvault cross-seed --auto --daemon

   # Or scan specific PirateFace / ModelScope / NAS directories
   seedvault cross-seed ~/Downloads/pirateface /mnt/nas/models --seed
   ```

2. **Dedicated Hugging Face cache seeder (also auto-submits unindexed HF repos):**

   ```bash
   seedvault seed-hf-cache --dry-run
   seedvault seed-hf-cache --api https://seedvault.example --out ~/seedvault-cache-torrents --seed
   ```

   Keep `--out` the same between runs: it holds a hash cache (`<out>/hash-cache`) and a record
   of verified pieces (`<out>/seed-links/.seedvault-local-completion`), so a restart re-reads only
   files that changed (by path, inode, size, mtime and ctime) instead of the whole cache.
   `--no-hash-cache` hashes and verifies everything from scratch, ignoring both.

3. **Pull directly to `~/.cache/huggingface/hub`, selective GGUF quants, upstream cross-check, or serverless DHT (with polite bandwidth cap):**

   ```bash
   seedvault seed on --max-upload 5MB
   seedvault pull --hf-cache Qwen/Qwen3-0.6B-FP8 --seed
   seedvault pull --p2p --include "*Q4_K_M*.gguf" bartowski/Qwen3-32B-GGUF
   seedvault pull --verify-hf Qwen/Qwen3-0.6B-FP8      # cross-check SHA-256s live against huggingface.co
   seedvault pull --dht Qwen/Qwen3-0.6B-FP8            # serverless BEP-44 Mainline DHT fallback (zero DNS/HTTP)
   # Stop background seeding anytime:
   seedvault seed off
   ```

---

## Path D: External BitTorrent Client Watch-Dir Handoff

For hosts already running qBittorrent, Transmission, Deluge, or `aria2c`:

```bash
docker run -d \
  --name seedvault-seeder \
  --restart unless-stopped \
  --security-opt no-new-privileges:true \
  -v seedvault_seeder_data:/data \
  -v /path/to/torrent-client/watch:/data/watch \
  -e SEEDVAULT_API=https://seedvault.example \
  -e STORAGE_BUDGET=500GB \
  -e ENABLE_P2P=false \
  ghcr.io/nirholas/seedvault-seeder:v0.1.1
```

In watch-dir mode (`ENABLE_P2P=false`), `seedvault-seeder` drops only whole-archive `.torrent` files that fit within `STORAGE_BUDGET` and reports them as `syncing` until the external client finishes downloading and announces `left=0` to the tracker.

---

## Path E: Zero-Disk Indexing, Local `HF_ENDPOINT`, and Independent Mirroring

- **Stream-index a public Hugging Face repo (~64 MB RAM, 0 disk writes):**

  ```bash
  seedvault index-hf --repo Qwen/Qwen3-0.6B-FP8
  ```

- **Index a prefix subset of a multi-TB dataset into `<=250GB` partitions:**

  ```bash
  seedvault index-hf \
    --type dataset \
    --repo HuggingFaceFW/fineweb-2 \
    --include-prefix data/eng_Latn/ \
    --subset eng_Latn \
    --max-archive-size 250GB
  ```

- **Run a local drop-in `HF_ENDPOINT` proxy:**

  ```bash
  seedvault serve --addr 127.0.0.1:8081 --catalog https://seedvault.example
  export HF_ENDPOINT=http://127.0.0.1:8081
  ```

- **Run an independent catalog + `.torrent` mirror (with keyless BEP-44 DHT refresh):**

  ```bash
  docker run -d --name seedvault-mirror --restart unless-stopped \
    --security-opt no-new-privileges:true \
    -p 8080:8080 -v seedvault-mirror:/data \
    -e SEEDVAULT_UPSTREAM_MIRROR=https://seedvault.example \
    -e SEEDVAULT_DHT_REPUBLISH=true \
    ghcr.io/nirholas/seedvault-api:v0.1.1
  ```

---

## Post-Setup Health Checks & Management

- **Check node logs:** `docker logs --tail 30 seedvault-seeder` (look for `starting peer=... budget=...`, `adopted FULL` / `adopted SLICES`, and `heartbeat synced` with no recurring HTTP or permission errors).
- **Check live network stats:** `curl -fsSL https://seedvault.example/api/v1/stats`
- **Verify disk usage stays within budget:** `df -h`
- **Check for CLI/binary updates:** `seedvault update --check` (or `seedvault update` for SHA-256 verified upgrades against GitHub Releases).
- **Change storage budget:** stop and remove the container, then recreate with the updated `STORAGE_BUDGET` while reusing the same volume to keep existing verified data.
- **Stop and remove:** `docker stop seedvault-seeder && docker rm seedvault-seeder` (and optionally `docker volume rm seedvault_seeder_data` to reclaim disk).
