# Security Policy

Seedvault's whole job is to make sure people get the exact, genuine model and dataset files. Bugs that break that promise are security bugs.

## Reporting a vulnerability

Report privately through [GitHub Security Advisories](https://github.com/nirholas/seedvault/security/advisories/new). Don't open a public issue for anything below.

Include the affected version (`seedvault version`), steps to reproduce, and the impact you expect. You should get a first response within 7 days.

## In scope

- Anything that makes a client accept files, a manifest or a DHT record that the pinned witness key did not sign. This covers witness signature bypasses, key-pinning bypasses and downgrade to unverified mode without `--allow-unverified`.
- Infohash or packing collisions, or any way to make `seedvault pack` disagree with `spec/CANONICAL_PACKING.md`.
- Path traversal or arbitrary file writes from a torrent, manifest, HF cache commit or cross-seed scan.
- Remote code execution or SSRF in `seedvault-api`, `seedvault-seeder`, the `HF_ENDPOINT` proxy or `seedvault mcp`.
- Gaps in the security audit (pickle weights, `trust_remote_code` files, typosquatting) that let a malicious repo look clean.
- Supply-chain problems in the release binaries, `install.sh`, `seedvault update` or the `@nirholas/seedvault-mcp` launcher.

## Out of scope

- The content or license of third-party models and datasets. Use the [takedown policy](web/takedown.html) for those.
- Denial of service against the public BitTorrent DHT or trackers in general.

## Supported versions

Only the latest release gets fixes. `seedvault update` upgrades in place and checks SHA-256 against the release's `SHA256SUMS.txt`.
