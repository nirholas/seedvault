# Changelog

All notable releases of **Seedvault**.

---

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
