# Changelog

All notable releases of **Seedvault**.

---

## [v0.1.0] — Initial release

- Seedvault CLI (`seedvault`), auto-healing seeder (`seedvault-seeder`) and catalog/mirror API (`seedvault-api`).
- Deterministic hybrid BitTorrent v1+v2 (BEP-52) packing, so any node packing the same `repo@revision` derives the same infohash.
- Ed25519 witness attestations pinned to Seedvault's own witness key, serverless BEP-44 DHT pointers (`sv1:` salt namespace), HTTPS + Tor mirror failover via `SEEDVAULT_EXTRA_MIRRORS`.
- Based on OpenFace v0.3.7 (MIT); see `NOTICE`.
- Seedvault itself is licensed under Apache-2.0.
