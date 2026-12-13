# @nirholas/seedvault-mcp

MCP server for [Seedvault](https://github.com/nirholas/seedvault), the permanent, censorship-resistant archive for open-weight AI models and datasets.

It lets an AI agent search the archive, resolve a repo to its witness-verified infohash and magnet (including over the serverless Mainline DHT), identify a local weight file by SHA-256, verify torrents, manifests and downloads, and pack a directory into its canonical torrent.

```bash
npx -y @nirholas/seedvault-mcp
```

On first run the launcher downloads the `seedvault` release binary for your platform from [GitHub Releases](https://github.com/nirholas/seedvault/releases), checks it against the release's `SHA256SUMS.txt`, caches it, and then runs `seedvault mcp`. A binary that fails the check is never run. Prebuilt binaries cover linux/amd64, linux/arm64, darwin/amd64, darwin/arm64 and windows/amd64.

## Add it to a client

Claude Code:

```bash
claude mcp add seedvault -- npx -y @nirholas/seedvault-mcp
```

Claude Desktop, Cursor, Windsurf and other JSON-configured clients:

```json
{
  "mcpServers": {
    "seedvault": { "command": "npx", "args": ["-y", "@nirholas/seedvault-mcp"] }
  }
}
```

If `seedvault` is already installed, you can skip npm entirely: `claude mcp add seedvault -- seedvault mcp`.

## Tools

| Tool | What it does |
| --- | --- |
| `seedvault_search` | Search archived models and datasets (online or from the verified offline snapshot) |
| `seedvault_resolve` | Repo to verified infohash, magnet and manifest pointer; `dht: true` needs no servers |
| `seedvault_find` | Identify a local weight file or SHA-256 |
| `seedvault_verify` | Verify a `.torrent`, its signed manifest and a directory's SHA-256s |
| `seedvault_pack` | Deterministically pack a directory into the canonical torrent and manifest |
| `seedvault_seed_status` | Local background seeder status |
| `seedvault_version` | Installed CLI version |

## Environment

| Variable | Purpose |
| --- | --- |
| `SEEDVAULT_API` | Catalog API base URL used by search, find and resolve |
| `SEEDVAULT_TRUSTED_WITNESSES` | Extra Ed25519 witness public keys (hex, comma-separated) to trust |
| `SEEDVAULT_BIN` | Use this seedvault binary instead of downloading one |
| `SEEDVAULT_MCP_CACHE` | Where downloaded binaries are cached (default `~/.cache/seedvault-mcp`) |

## License

Apache-2.0
