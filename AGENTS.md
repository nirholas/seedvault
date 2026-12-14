# AGENTS.md

Guidance for AI coding agents (Claude Code, Codex, Cursor, Gemini CLI, Copilot and others) working in this repository.

## What this is

Seedvault is a permanent, censorship-resistant archive for open-weight AI models and datasets. Its parts:

- `seedvault`: the CLI. It packs repos into canonical torrents, verifies them, pulls, seeds, searches, resolves and proxies.
- `seedvault-seeder`: a self-healing community seeder that seeds the most endangered archives first.
- `seedvault-api`: the catalog, swarm-health and mirror API.

Weights never sit on a central server. They live in hybrid BitTorrent v1+v2 swarms with HTTP WebSeeds, and the catalog stores only manifests and `.torrent` metadata. Every manifest is signed by an Ed25519 witness key that is pinned in the binary. Pointers are also published as signed BEP-44 items on the Mainline DHT, so `seedvault resolve --dht` works with no servers at all.

Language: Go (module `github.com/nirholas/seedvault`, Go version in `go.mod`). Pure Go, `CGO_ENABLED=0` builds. License: Apache-2.0. Portions derived from OpenFace stay MIT (see `NOTICE`).

## Commands

Set `CGO_ENABLED=0` first. Without it, `go build`/`go test` compile anacrolix's SQLite storage from C, which takes many minutes on a small machine; `make build` already sets it. `-race` needs CGO, so run it only where gcc is available.

```bash
export CGO_ENABLED=0
make build                                 # static binaries in ./bin
go vet ./...
go test -count=1 ./...                     # CI also runs -race
go test -short ./...                       # skips the slow end-to-end tests
go test -run TestMCPStdioEndToEnd ./cmd/seedvault
make run-api                               # local catalog on :8080, seeded from spec/seed_tier0_noahs_ark.json
./bin/seedvault mcp                        # MCP server over stdio
```

`TestFallbackStorageSliceDownloadAndVerify` in `pkg/p2p` used to be flaky (it read the file before anacrolix promoted it from `.part`); it now waits for the promotion. If it fails again, look for a real promotion bug rather than re-running.

## Code map

| Path | What it does |
| --- | --- |
| `cmd/seedvault/` | CLI. `main.go` dispatches subcommands; `mcp.go` is the MCP server; `search.go`, `find.go`, `resolve.go`, `crossseed.go`, `seed_daemon.go`, `update.go` hold the larger commands |
| `cmd/seedvault-api/` | Catalog, swarm health, mirror and archive-job API |
| `cmd/seedvault-seeder/` | Endangered-first seeder node |
| `pkg/torrentpack/` | Canonical hybrid v1+v2 (BEP-52) packing. **Consensus-critical** |
| `pkg/bencode/` | Deterministic bencode. **Consensus-critical** |
| `pkg/manifest/` | Manifest v1, Ed25519 witness attestations, pinned witness key (`witness.go`), security audit |
| `pkg/dhtkeep/` | BEP-44 signed DHT pointers (`sv1:` salt namespace) |
| `pkg/catalog/` | Repository index and swarm-health tracking |
| `pkg/snapshotcache/` | Verified, gzipped catalog snapshot cache used by `search` and `find` offline |
| `pkg/mirror/` | HTTPS + Tor mirror registry and failover; `DefaultGatewayURL()` reads `SEEDVAULT_API` |
| `pkg/p2p/` | anacrolix/torrent wrapper: P2P download, WebSeeds, slices |
| `pkg/fastfetch/` | Parallel multi-range HTTP/WebSeed downloader |
| `pkg/hfclient/`, `pkg/hfproxy/` | Hugging Face streaming indexer and the drop-in `HF_ENDPOINT` proxy |
| `pkg/crossseed/` | Zero-copy cross-seeding from other model caches by SHA-256 |
| `pkg/seeder/`, `pkg/worker/`, `pkg/tracker/`, `pkg/updater/` | Seeder logic, indexer worker, BEP-15 scrape, self-update |
| `spec/` | `CANONICAL_PACKING.md` (the packing spec), `manifest.v1.schema.json`, the Tier-0 seed list |
| `web/` | Static catalog site served by `seedvault-api --web-dir` |
| `plugins/seedvault/` | Agent plugin (Claude Code, Cursor, Codex) and the `seedvault` skill |
| `npm/` | `@nirholas/seedvault-mcp`, an npx launcher that downloads the verified release binary and runs `seedvault mcp` |

## Rules

- **Never change packing output.** `torrentpack`, `bencode` and anything that feeds piece layout or file ordering decide the infohash. A change forks every swarm, and that includes the swarms shared with OpenFace. If the packing spec has to change, it needs a new protocol version and a note in `spec/CANONICAL_PACKING.md`.
- **Never weaken verification.** Witness checks fail closed. `manifest.ResolveTrustedWitnessKeys` enforces the pinned keys for every gateway except one on loopback (a local dev catalog). Don't add fallbacks that accept unsigned or unpinned manifests by default; `--allow-unverified` is the only opt-out and it must stay loud.
- **Never commit keys.** Witness private keys live outside the repo. `.env` is gitignored; use `.env.example` for new settings.
- **Domains:** `seedvault.example` is a deliberate unresolvable placeholder until the project has a domain. Everything reads `SEEDVAULT_API`; don't hard-code a real host.
- **Protocol namespaces** (`sv1:` DHT salt, `seedvault-witness-v2`, `seedvault.manifest.v1`) are wire formats. Don't rename them.
- Keep builds pure Go (`CGO_ENABLED=0`) for the five release targets: linux/amd64, linux/arm64, darwin/amd64, darwin/arm64, windows/amd64.
- New CLI flags go through `flag.FlagSet`; commands that take positional args use `reorderFlags`.
- Commit messages: imperative subject, body says why.

## MCP server

`seedvault mcp` speaks MCP over stdio (protocol versions 2024-11-05 to 2025-11-25). It exposes `seedvault_search`, `seedvault_resolve`, `seedvault_find`, `seedvault_verify`, `seedvault_pack`, `seedvault_seed_status` and `seedvault_version`. Each tool runs this same binary as a subprocess, so tool output always matches the CLI. To add a tool, add an entry to `mcpTools()` in `cmd/seedvault/mcp.go` and a case to `mcp_test.go`. Downloads are deliberately not a tool.
