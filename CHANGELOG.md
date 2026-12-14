# Changelog

All notable releases of **Seedvault**.

---

## [Unreleased]

### Security
- **Behavior change:** witness signatures are now enforced for every catalog except one on this machine (`localhost`, `127.0.0.0/8`, `::1`). Before, any gateway other than `seedvault.example` skipped the check silently, which in practice meant every real deployment. A self-hosted remote catalog signed by its own witness needs `SEEDVAULT_TRUSTED_WITNESSES`.
- `seedvault serve` on a loopback address rejects requests whose `Host` is not loopback, closing a DNS-rebinding path to the proxy and to repos `HF_TOKEN` can read.
- Archive workers refuse private and gated Hugging Face repos, so a public job submission can no longer republish what the worker's token can read.
- Downloads take the file size from the verified manifest: mirrors advertising another length are skipped and no response can write past it, so a hostile webseed cannot fill the disk before the SHA-256 check.
- Mirror sync no longer deletes entries that upstream still lists but this mirror rejected, and refuses to apply a sync that would remove more than 10% of a catalog (above 10 entries) at once.
- API 500 responses no longer include raw OS errors.
- Release workflow: actions pinned to commit SHAs; release binaries get Sigstore build-provenance attestations.

### Fixed
- `@nirholas/seedvault-mcp` had no entry point: `.gitignore`'s `bin/` also matched `npm/bin/`. The launcher is restored and a test guards it.
- Archive jobs: claiming no longer overwrites `submitted_by` (new `claimed_by`), unknown completion statuses are rejected instead of read as success, and only a job being indexed can be completed.
- `infohash_v1` is validated as 40 hex characters, so one malformed entry can no longer break tracker scraping for its whole batch.

### Docs
- README: status note (no public catalog or release yet), install from source, and a two-minute local catalog.

## [v0.1.1] — MCP server and agent plugin

- `seedvault mcp`: built-in Model Context Protocol server over stdio with `seedvault_search`, `seedvault_resolve` (including serverless DHT), `seedvault_find`, `seedvault_verify`, `seedvault_pack`, `seedvault_seed_status` and `seedvault_version`.
- `@nirholas/seedvault-mcp` on npm: `npx` launcher that downloads the release binary, checks it against `SHA256SUMS.txt`, and runs `seedvault mcp`.
- Agent plugin and `seedvault` skill for Claude Code, Cursor, Codex and Gemini CLI; MCP Registry `server.json` and Smithery config.
- First release with prebuilt binaries for linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64.
- Relicensed under Apache-2.0 (OpenFace-derived portions keep their MIT notice in `NOTICE`).

## [v0.1.0] — Initial release

- Seedvault CLI (`seedvault`), auto-healing seeder (`seedvault-seeder`) and catalog/mirror API (`seedvault-api`).
- Deterministic hybrid BitTorrent v1+v2 (BEP-52) packing, so any node packing the same `repo@revision` derives the same infohash.
- Ed25519 witness attestations pinned to Seedvault's own witness key, serverless BEP-44 DHT pointers (`sv1:` salt namespace), HTTPS + Tor mirror failover via `SEEDVAULT_EXTRA_MIRRORS`.
- Based on OpenFace v0.3.7 (MIT); see `NOTICE`.
- Seedvault itself is licensed under Apache-2.0.
