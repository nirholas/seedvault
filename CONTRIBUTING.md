# Contributing to Seedvault

Thanks for helping keep open AI models available. Issues and pull requests are welcome.

## Setup

You need Go (version in `go.mod`). No C toolchain is required: every binary builds with `CGO_ENABLED=0`.

```bash
git clone https://github.com/nirholas/seedvault.git
cd seedvault
export CGO_ENABLED=0  # pure-Go build; otherwise SQLite is compiled from C (slow, needs gcc)
make build          # ./bin/seedvault, ./bin/seedvault-api, ./bin/seedvault-seeder
go vet ./...
go test -count=1 ./...
```

`make run-api` starts a local catalog on `:8080` seeded with the Tier-0 list, and `make run-proxy` starts the `HF_ENDPOINT` proxy against it.

## Before you open a pull request

- `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test ./...` pass.
- New behavior comes with a test.
- Packing output does not change. `pkg/torrentpack` and `pkg/bencode` decide every infohash, and changing them splits every swarm. If you think the spec needs to change, open an issue first.
- Verification does not get weaker. Witness checks fail closed.
- No keys, tokens or `.env` files in commits.

[AGENTS.md](AGENTS.md) has a code map and the same rules in more detail.

## Ways to help without writing Go

- Run a seeder: see [docs/node-setup.md](docs/node-setup.md).
- Cross-seed models you already have: `seedvault cross-seed --auto` uses no extra disk.
- Run a mirror: `seedvault mirror-sync`.
- Translate docs. A Chinese README already exists; more languages are welcome.

## License

By contributing you agree that your contributions are licensed under the Apache License 2.0.
