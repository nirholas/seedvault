# seedvault — agent ledger
Last run: 2026-12-14 · Status: in progress

## Project
Seedvault is a permanent, censorship-resistant archive for open-weight AI models and datasets: a rebrand of OpenFace v0.3.7, written in Go, Apache-2.0 (OpenFace-derived parts stay MIT, see NOTICE). It ships three binaries. `seedvault` is the CLI: pack, verify, pull, seed, search, resolve, `serve` (an HF_ENDPOINT proxy) and `mcp` (an MCP server over stdio). `seedvault-api` is the catalog, swarm-health and mirror API. `seedvault-seeder` is an endangered-first seeder. Weights live in hybrid BitTorrent v1+v2 swarms with WebSeeds; manifests are signed by a pinned Ed25519 witness. Build with `CGO_ENABLED=0 make build`. Test with `CGO_ENABLED=0 go vet ./... && go test -count=1 ./...`. Run locally with `make run-api` and `SEEDVAULT_API=http://127.0.0.1:8080`. The npm launcher lives in `npm/` (`node --test test/`).

State: no tag, no GitHub release and no public catalog yet (`seedvault.example` is a deliberate placeholder). The Tor and proof-of-work work sits on branch `tor-and-pow`, unmerged.

## Done
- d086ebb: started this ledger (claims the repo for this run).
- 63c9ae6: restored the npm MCP launcher. The root `bin/` rule in `.gitignore` also matched `npm/bin/`, so `npm/bin/seedvault-mcp.mjs` was never committed and `@nirholas/seedvault-mcp` had no entry point. I rewrote it against the contract its tests already defined, anchored the ignore rule to `/bin/`, and added a test that fails when a `bin` entry is missing or ignored.
- f977b77: security and correctness fixes from the audit, each with a regression test:
  - Witness checks are enforced for every non-loopback gateway (`pkg/manifest/witness.go`). Before, any gateway except `seedvault.example` skipped them silently, and that meant every real deployment. Mirror sync follows the same rule.
  - `seedvault serve` on loopback rejects non-loopback `Host` headers, which closes a DNS-rebinding path to the proxy and to `HF_TOKEN`.
  - The worker refuses private and gated HF repos (`IndexOptions.PublicOnly`, `RepoMeta.Restricted`).
  - fastfetch has `Options.ExpectedSize`. Wrong-length mirrors are skipped and the single-stream download is capped, so a hostile webseed can't fill the disk. Pull and hfproxy pass the manifest size.
  - Mirror reconcile marks rejected-but-listed lines as seen and refuses a sync that would remove more than 10 entries and more than 10% of the catalog at once (`Store.LastRefusedRemovals`, logged).
  - Seeders evict only on heartbeat-verified replication (`Entry.HeartbeatSeeders`), not on tracker scrapes, which anyone can inflate.
  - hfproxy applies the archived manifest only to the archived commit, or to a branch name; a different pinned commit is treated as uncatalogued.
  - Archive jobs: claiming no longer overwrites `submitted_by` (new `claimed_by`), unknown statuses are rejected, only an indexing job can complete, and a repeated identical report is a no-op. The API maps these errors to 400, 409 or 404.
  - `infohash_v1` must be 40 hex characters, and the scrape list skips malformed ones.
  - API 500 responses no longer echo raw OS errors.
- 039213a: workflows. Every action is pinned to a commit SHA, and release binaries get Sigstore build-provenance attestations.
- c2ea459: docs. README (en + zh-CN), llms.txt and skill: status note, install from source, a two-minute local catalog, and corrected dev commands (`CGO_ENABLED=0`). AGENTS.md has the CGO note and the witness rule. CHANGELOG has an [Unreleased] section.

## Verified
- `node --test test/` in npm/: 6 pass, 1 skipped (the end-to-end test needs `SEEDVAULT_TEST_BIN`). The new regression test fails with the old `.gitignore` and passes with the fix.
- `CGO_ENABLED=0 go build ./...`: OK.
- Workflow YAML parses (`yaml.safe_load`).
- `CGO_ENABLED=0 go vet ./...`: clean.
- `CGO_ENABLED=0 go test -count=1 ./...`: every package passes except `pkg/p2p`. `TestFallbackStorageSliceDownloadAndVerify` failed 2 of 2 runs on this branch and 2 of 3 on untouched `origin/main` in a separate worktree, so it predates this work (see Backlog). On the first full run, the existing witness behavior broke 5 tests in seeder and cmd/seedvault because they modelled a remote catalog with unsigned manifests. Those now use a loopback catalog, and all pass.
- `pkg/torrentpack` `TestHashCacheIgnoresDamagedEntries` failed once ("torrent bytes differ") in the full run under load 65, then passed 3 of 3 on this branch and 3 of 3 on main.

## Failed
- Plain `go build` with no environment changes compiles anacrolix's SQLite storage from C. On this 4-core Cloud Shell under load 50+, it hadn't finished after 10 minutes. Use `CGO_ENABLED=0`; this is now in the README and AGENTS.md.

## Skipped
- Smart contracts: none in this repo.
- `-race` locally: it needs CGO and gcc, and this machine is too loaded. CI's release workflow runs it, but GitHub Actions is billing-locked on this account.
- Merging `tor-and-pow` into main: it's a product decision and another session's branch. Left for the owner.
- hfproxy echoing upstream errors: it's a local proxy, and the detail helps the local user. Kept.
- The 400 validation messages in the API: kept, because they're useful to publishers.

## Awaiting owner
- **First release** (unblocks `install.sh`, the README release links, the npm launcher and the MCP Registry). Steps: `git tag v0.1.1 <commit> && git push origin v0.1.1`. The release workflow builds the binaries, SHA256SUMS.txt and provenance, but Actions is billing-locked. Until that's fixed, build locally: `for p in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64; do ...; done` per release.yml, then `gh release create v0.1.1 dist/*`.
- **npm**: `cd npm && npm publish --access public` (only after the release exists; the launcher downloads the v0.1.1 assets). Needs the npm login.
- **MCP Registry**: `mcp-publisher login github && mcp-publisher publish` (server.json is ready). Needs a GitHub device login.
- **A public catalog**: a domain and a host for `seedvault-api`, then replace `seedvault.example` (see AGENTS.md "Domains").
- **Signed SHA256SUMS.txt**: generate an Ed25519 release key offline, sign SHA256SUMS.txt in the release, and pin the public key in `pkg/updater`, `web/install.sh` and `npm/bin`. This needs a key the owner holds.
- **Tor + PoW branch**: review and merge `tor-and-pow`.
- **Behavior change to announce**: remote self-hosted catalogs now need `SEEDVAULT_TRUSTED_WITNESSES` unless their manifests carry the pinned witness signature.

## Backlog
0. `pkg/p2p` `TestFallbackStorageSliceDownloadAndVerify` fails most runs on this loaded machine, on main too (documented upstream as 1 in 5). Investigate the promotion race at storage_fallback_test.go:297. Also watch `TestHashCacheIgnoresDamagedEntries`: one unexplained "torrent bytes differ" in a consensus-critical package.
1. Rescue selection still uses `SeederCount` (max of heartbeats and tracker), so faked tracker counts can keep an endangered archive from being rescued. Use `HeartbeatSeeders` for rescue too, or the minimum of the two. Medium impact, small effort.
2. Heartbeat processing does O(entries) work under the global write lock (audit #8): cache slice IDs per infohash and keep a persistent infohash-to-entry index. Medium impact, medium effort.
3. The archive queue can be filled from about 40 IPv6 /48s, and `SourceKey` isn't persisted (audit #9): persist the salted source key, and consider PoW or reserved capacity. Low-medium.
4. fastfetch parallel mode: retry from a single mirror after a SHA mismatch (audit #10, partly fixed by the length filter). Low.
5. The MCP server doesn't cap parallel `tools/call` subprocesses. Low.
6. A CI workflow for PRs that runs `CGO_ENABLED=0 go test -short` quickly, once Actions works again.

## Ideas for other repos
- A test that every `package.json` `bin` entry exists and isn't git-ignored. A root `bin/` rule in `.gitignore` silently drops nested `npm/bin/` launchers; check other repos that have an `npm/` launcher plus a Go `bin/` ignore.
- The rule "enforce signatures for every non-loopback endpoint; only localhost is trusted by default" applies to any client with a pinned-key, official-host-only check.
