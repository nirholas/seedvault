---
name: seedvault
description: Find, verify and download open-weight AI models and datasets that stay available even if Hugging Face or another hub removes them. Use when the user wants a model or dataset that was delisted, taken down or is unreachable; wants to check that weights are the genuine published files (infohash, SHA-256, signed manifest); wants to identify an unknown .safetensors or .gguf file; wants a magnet link or torrent for a model; or wants to archive, seed or mirror models with Seedvault.
---

# Seedvault

Seedvault keeps open-weight models and datasets downloadable and verifiable forever. Each upstream `repo@revision` is packed into one canonical hybrid BitTorrent v1+v2 torrent. Anyone who packs the same commit gets the same infohash. Each manifest is signed by a pinned Ed25519 witness key and pointed to from the Mainline DHT, so resolving works with no Seedvault servers at all.

## Tools (MCP server `seedvault`)

| Tool | Use it to |
| --- | --- |
| `seedvault_search` | Find archived models or datasets by name, org, license or tag. Use `offline: true` to search the cached, verified snapshot. |
| `seedvault_resolve` | Get the verified infohash, magnet and manifest pointer for one repo. Use `dht: true` when catalog servers are down or blocked. |
| `seedvault_find` | Identify a local weight file, or a SHA-256, as a file from a specific repo and revision. |
| `seedvault_verify` | Check a `.torrent`, its signed manifest and a local directory's SHA-256s. |
| `seedvault_pack` | Derive the canonical torrent and manifest for a local directory (writes files, publishes nothing). |
| `seedvault_seed_status` | See what the local background seeder is sharing. |
| `seedvault_version` | Check the installed CLI version. |

If the MCP server is not connected, run the same commands with the `seedvault` CLI (`seedvault search --json ...`). To install it: `CGO_ENABLED=0 go install github.com/nirholas/seedvault/cmd/seedvault@main` (until the first release is tagged; after that, `curl -fsSL https://raw.githubusercontent.com/nirholas/seedvault/main/web/install.sh | sh` also works). There is no public catalog yet: catalog-backed commands need `SEEDVAULT_API` set to a catalog the user runs or trusts.

## How to help

1. **"Get me model X" or "X was taken down":** run `seedvault_search` for X, then `seedvault_resolve`. If resolve fails over HTTP, retry with `dht: true`. Give the user the pull command instead of downloading anything yourself, because archives can be hundreds of gigabytes:
   - Everything, written into the Hugging Face cache so `transformers` and `vllm` load it offline: `seedvault pull --hf-cache <org/repo>`
   - One quantization only: `seedvault pull --p2p --include "*Q4_K_M*.gguf" <org/repo>`
   - One subset of a huge dataset: `seedvault pull --type dataset --subset <name> <org/repo>`
   - No servers at all: `seedvault pull --dht <org/repo>`
2. **"Is this file genuine?" or "what is this file?":** `seedvault_find` with the file's absolute path or its SHA-256. A match names the exact repo and revision. No match means the file isn't in the verified catalog, which doesn't prove it is malicious.
3. **"Verify my download":** `seedvault_verify` with the `.torrent`, the manifest and the directory. Only report success when every line is `[OK]`.
4. **"Archive or seed my models":** `seedvault_pack` shows the canonical infohash for a directory. Seeding is the user's choice: `seedvault seed on --max-upload 10MB` and `seedvault cross-seed --auto` (zero extra disk). Never turn seeding on for them.

## Ground rules

- Trust only witness-verified results. Never pass `allow_unverified` unless the user asks for it, and say plainly when a result is unverified.
- Report security flags from manifests (pickle weights, `trust_remote_code` Python files) to the user.
- The upstream model's license still applies to an archived copy. Mention it when it is restrictive.
- The catalog tools need a reachable catalog API (`SEEDVAULT_API`). If they fail with a network error, say so and fall back to `dht: true` resolution.
