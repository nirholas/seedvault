# Changelog

All notable releases of **Seedvault**.

---

## [Unreleased]

### Added
- **Tor, end to end** ([docs/tor.md](docs/tor.md)). One routing policy for every HTTP client: `SEEDVAULT_TOR=onion` (default: `.onion` hosts via Tor), `all` (everything via Tor, no clearnet fallback; BitTorrent/DHT refused unless `SEEDVAULT_TOR_ALLOW_P2P=true`) or `off`. An unknown value fails closed to `all`. Host names go to Tor unresolved. `seedvault-api --tor-hidden-service` publishes the gateway as a v3 onion service with a persistent key and a stable address. `seedvault tor status`.
- **Storage-bound proof of work.** Each hash attempt must read a pseudo-random 16 KiB block of the epoch's archives, so mining power grows with how much of the archive a miner keeps on disk. Proofs are BEP-52 Merkle proofs checked against the witness-signed pieces roots. `seedvault-api --pow` serves `/api/v1/pow/{challenge,solutions,ledger,epochs/N}`; `seedvault mine [status]`; `seedvault-seeder` mines with what it already seeds when `ENABLE_MINING=true`. Each epoch ends in a Merkle root of accepted solutions, the commitment a future payout would settle against. There is no token or contract yet.

### Fixed
- `pkg/torrentpack` hash-cache tests pinned the torrent creation date, so packs made in different seconds compare equal (the occasional "torrent bytes differ").

 — MCP server, signed releases and security hardening

The first release with prebuilt binaries.

### Added
- `seedvault mcp`: built-in Model Context Protocol server over stdio with `seedvault_search`, `seedvault_resolve` (including serverless DHT), `seedvault_find`, `seedvault_verify`, `seedvault_pack`, `seedvault_seed_status` and `seedvault_version`.
- `@nirholas/seedvault-mcp` on npm: `npx` launcher that downloads the release binary, checks it against the signed `SHA256SUMS.txt`, and runs `seedvault mcp`.
- Agent plugin and `seedvault` skill for Claude Code, Cursor, Codex and Gemini CLI; MCP Registry `server.json` and Smithery config.
- Prebuilt binaries for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64.
- Relicensed under Apache-2.0 (OpenFace-derived portions keep their MIT notice in `NOTICE`).
- Signed releases: `SHA256SUMS.txt.sig` is an Ed25519 signature over `SHA256SUMS.txt` by a pinned release key (`a7b5e7bd…13c7`). `seedvault update` and the npm launcher refuse unsigned or wrongly signed checksums; `install.sh` checks the signature with OpenSSL 3 (set `SEEDVAULT_REQUIRE_SIGNATURE=1` to make a missing OpenSSL an error). `scripts/release.sh` builds, checksums and signs.
- `web/openapi.json` (OpenAPI 3.0.3) served at `/openapi.json`, and `/.well-known/security.txt`.

### Security
- **Behavior change:** witness signatures are now enforced for every catalog except one on this machine (`localhost`, `127.0.0.0/8`, `::1`). Before, any gateway other than `seedvault.example` skipped the check silently, which in practice meant every real deployment. A self-hosted remote catalog signed by its own witness needs `SEEDVAULT_TRUSTED_WITNESSES`.
- `seedvault serve` on a loopback address rejects requests whose `Host` is not loopback, closing a DNS-rebinding path to the proxy and to repos `HF_TOKEN` can read.
- Archive workers refuse private and gated Hugging Face repos, so a public job submission can no longer republish what the worker's token can read.
- Downloads take the file size from the verified manifest: mirrors advertising another length are skipped and no response can write past it, so a hostile webseed cannot fill the disk before the SHA-256 check.
- Mirror sync no longer deletes entries that upstream still lists but this mirror rejected, and refuses to apply a sync that would remove more than 10% of a catalog (above 10 entries) at once.
- Seeders decide eviction and rescue on heartbeat-verified replication (`heartbeat_seeders`), and the endangered list sorts by it, so faked tracker counts can neither get an archive evicted nor keep an endangered one from being rescued.
- API 500 responses no longer include raw OS errors.
- Release workflow: actions pinned to commit SHAs; release binaries get Sigstore build-provenance attestations.

### Fixed
- `@nirholas/seedvault-mcp` had no entry point: `.gitignore`'s `bin/` also matched `npm/bin/`. The launcher is restored and a test guards it.
- Archive jobs: claiming no longer overwrites `submitted_by` (new `claimed_by`), unknown completion statuses are rejected instead of read as success, and only a job being indexed can be completed.
- `infohash_v1` is validated as 40 hex characters, so one malformed entry can no longer break tracker scraping for its whole batch.

### Docs
- README: status note (no public catalog yet), install from source, and a local-catalog quickstart verified end to end.

## [v0.1.0] — Initial release

- Seedvault CLI (`seedvault`), auto-healing seeder (`seedvault-seeder`) and catalog/mirror API (`seedvault-api`).
- Deterministic hybrid BitTorrent v1+v2 (BEP-52) packing, so any node packing the same `repo@revision` derives the same infohash.
- Ed25519 witness attestations pinned to Seedvault's own witness key, serverless BEP-44 DHT pointers (`sv1:` salt namespace), HTTPS + Tor mirror failover via `SEEDVAULT_EXTRA_MIRRORS`.
- Based on OpenFace v0.3.7 (MIT); see `NOTICE`.
- Seedvault itself is licensed under Apache-2.0.
