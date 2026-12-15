# seedvault — agent ledger
Last run: 2026-12-15 · Status: done for now (release publish awaits owner)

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

- 39ab185: the README local quickstart now works end to end. The old one ended in an empty search, because `make run-api` is read-only and the seed list is unverified placeholders. An empty `search` now explains why on stderr (cached snapshot: use `--refresh`; or no verified archives yet).
- 514079d: fixed the flaky `TestFallbackStorageSliceDownloadAndVerify`. It read the shard before anacrolix promoted it from `.part`. It went from 2 of 3 runs failing on main to 5 of 5 passing.
- d7dadfa: `web/openapi.json` (OpenAPI 3.0.3, all 16 routes, validated with openapi-spec-validator), served at `/openapi.json`, with a test that fails if a route goes missing. Also `/.well-known/security.txt` (RFC 9116, served by a route because the static handler refuses dotfiles).

- 594de27: signed releases. `SHA256SUMS.txt.sig` is a raw Ed25519 signature over `SHA256SUMS.txt` by a release key kept outside the repo and release assets (public key `a7b5e7bd974222d6cc22e6f179fcb593bdca56c4873c474d284eaa7f6bc513c7`; private key at `~/.config/seedvault/release-signing.pem` on the Cloud Shell). `pkg/updater` and the npm launcher refuse unsigned or wrongly signed checksums. `install.sh` verifies with OpenSSL 3 (warns without it; `SEEDVAULT_REQUIRE_SIGNATURE=1` makes that fatal). `scripts/release.sh` builds, checksums, signs and checks against the pinned key; the release workflow calls it with secret `SEEDVAULT_RELEASE_SIGNING_KEY`.
- 1d62ca7: rescue and the endangered sort use `heartbeat_seeders` too (eviction already did), so faked tracker counts can't keep an archive from being rescued.
- 03d1a18: docs for v0.1.1 (release install first, signature explained, changelog folded into v0.1.1).
- (merge commit) `tor-and-pow` merged into main: built-in Tor (`pkg/tornet`, `--tor-hidden-service`, `seedvault tor`) and storage-bound proof of work (`pkg/pow`, `--pow`, `seedvault mine`, seeder `ENABLE_MINING`). On top of it: the PoW challenge route no longer returns raw errors in a 500, the four `/api/v1/pow/*` routes are in `web/openapi.json` (20 paths, validated), and CHANGELOG has an [Unreleased] section for them.

## Verified
- `node --test test/` in npm/: 6 pass, 1 skipped (the end-to-end test needs `SEEDVAULT_TEST_BIN`). The new regression test fails with the old `.gitignore` and passes with the fix.
- `CGO_ENABLED=0 go build ./...`: OK.
- Workflow YAML parses (`yaml.safe_load`).
- `CGO_ENABLED=0 go vet ./...`: clean.
- `CGO_ENABLED=0 go test -count=1 ./...`: every package passes except `pkg/p2p`. `TestFallbackStorageSliceDownloadAndVerify` failed 2 of 2 runs on this branch and 2 of 3 on untouched `origin/main` in a separate worktree, so it predates this work (see Backlog). On the first full run, the existing witness behavior broke 5 tests in seeder and cmd/seedvault because they modelled a remote catalog with unsigned manifests. Those now use a loopback catalog, and all pass.
- `pkg/torrentpack` `TestHashCacheIgnoresDamagedEntries` failed once ("torrent bytes differ") in the full run under load 65, then passed 3 of 3 on this branch and 3 of 3 on main.

- Ran it as a new user with release binaries from `make build`: I ran the README local quickstart verbatim on a clean HOME and data dir. The catalog came up on :8080 and the web UI returned 200. `keygen` worked. `index-hf` of hf-internal-testing/tiny-random-gpt2 signed and published in 5 s. `search tiny` showed 1 verified archive, live, and `pull` verified and downloaded 12.5 MB.
- `seedvault serve` on 127.0.0.1: `/healthz` returned 200 with a loopback Host and 421 with `Host: attacker.example`. A `resolve/main/config.json` through the proxy was byte-identical to the pulled file.
- npm launcher with the real binary (`SEEDVAULT_TEST_BIN`): 7 of 7 pass, including MCP initialize and tools/list end to end.
- Live `/.well-known/security.txt` and `/openapi.json` both return 200.

## Failed
- Plain `go build` with no environment changes compiles anacrolix's SQLite storage from C. On this 4-core Cloud Shell under load 50+, it hadn't finished after 10 minutes. Use `CGO_ENABLED=0`; this is now in the README and AGENTS.md.

## Skipped
- Smart contracts: none in this repo.
- `-race` locally: it needs CGO and gcc, and this machine is too loaded. CI's release workflow runs it, but GitHub Actions is billing-locked on this account.
- Merging `tor-and-pow` into main: it's a product decision and another session's branch. Left for the owner.
- hfproxy echoing upstream errors: it's a local proxy, and the detail helps the local user. Kept.
- The 400 validation messages in the API: kept, because they're useful to publishers.

## Awaiting owner
- **Publish v0.1.1** (the permission check blocked me from creating the GitHub release). Run `~/.cache/seedvault-release/run.sh`, which is resumable across Cloud Shell reboots. It creates a draft release at 03d1a18, builds the 15 binaries one at a time and uploads each as soon as it's built, then signs `SHA256SUMS.txt` with `~/.config/seedvault/release-signing.pem`, checks the signature against the pinned key, uploads the sums and signature, and publishes. Log: `~/.cache/seedvault-release/run.log`. It needs `gh` logged in as nirholas, which it already is.
- **Then npm**: `cd npm && npm publish --access public` (the launcher downloads the v0.1.1 assets and checks their signature; the npm token in ~/.npmrc works for `npm whoami`).
- **Then MCP Registry**: `~/.local/bin/mcp-publisher login github` (device login in a browser) and `mcp-publisher publish` from the repo root (server.json is ready).
- **Back up the release key offline**: copy `~/.config/seedvault/release-signing.pem` off the Cloud Shell. If it is lost, every client needs a new pinned key in a new release. Add it as the Actions secret `SEEDVAULT_RELEASE_SIGNING_KEY` only if you want CI to sign once Actions is unlocked.
- **Container images**: the gh token here lacks `write:packages`. Run `gh auth refresh -s write:packages`, then `docker build -f deploy/Dockerfile.api -t ghcr.io/nirholas/seedvault-api:v0.1.1 . && docker push ...`, or let the release workflow do it once Actions works.
- **A public catalog**: a domain and a host for `seedvault-api` (an onion address now works without a domain: `seedvault-api --tor-hidden-service`), then replace `seedvault.example`.
- **v0.2.0**: Tor and PoW are on main but unreleased. Tag them after v0.1.1 is out and they've had some use.
- **Behavior change to announce**: remote self-hosted catalogs now need `SEEDVAULT_TRUSTED_WITNESSES` unless their manifests carry the pinned witness signature.
- PoW payouts: no chain or contract yet (deliberately). Pick the chain before anything settles against the per-epoch Merkle roots.

## Backlog
0. Fixed in 514079d. Still watch `TestHashCacheIgnoresDamagedEntries`: one unexplained "torrent bytes differ" in a consensus-critical package.
1. Rescue selection still uses `SeederCount` (max of heartbeats and tracker), so faked tracker counts can keep an endangered archive from being rescued. Use `HeartbeatSeeders` for rescue too, or the minimum of the two. Medium impact, small effort.
2. Heartbeat processing does O(entries) work under the global write lock (audit #8): cache slice IDs per infohash and keep a persistent infohash-to-entry index. Medium impact, medium effort.
3. The archive queue can be filled from about 40 IPv6 /48s, and `SourceKey` isn't persisted (audit #9): persist the salted source key, and consider PoW or reserved capacity. Low-medium.
4. fastfetch parallel mode: retry from a single mirror after a SHA mismatch (audit #10, partly fixed by the length filter). Low.
5. The MCP server doesn't cap parallel `tools/call` subprocesses. Low.
6. Screenshots of the web UI for the README: no browser on this machine. Capture them with Playwright once a public catalog exists.
7. A CI workflow for PRs that runs `CGO_ENABLED=0 go test -short` quickly, once Actions works again.

## Ideas for other repos
- A test that every `package.json` `bin` entry exists and isn't git-ignored. A root `bin/` rule in `.gitignore` silently drops nested `npm/bin/` launchers; check other repos that have an `npm/` launcher plus a Go `bin/` ignore.
- The rule "enforce signatures for every non-loopback endpoint; only localhost is trusted by default" applies to any client with a pinned-key, official-host-only check.
