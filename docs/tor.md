# Tor

Seedvault works over Tor end to end. Clients reach `.onion` mirrors (or route everything through Tor), and `seedvault-api` can publish itself as an onion service with a stable address and no domain, certificate or public IP.

## Clients

Every Seedvault HTTP request (catalog, manifests, `.torrent` files, webseeds, Hugging Face, updates) follows one policy:

| `SEEDVAULT_TOR` | behaviour |
|---|---|
| `onion` (default) | `.onion` hosts go through Tor; everything else connects directly |
| `all` | every HTTP request goes through Tor; there is no clearnet fallback |
| `off` | Tor is never used; `.onion` URLs are refused |

An unrecognised value is treated as `all`, so a typo never leaks traffic.

The SOCKS proxy comes from `SEEDVAULT_TOR_PROXY` (for example `socks5h://127.0.0.1:9050`). When it isn't set, Seedvault tries the tor daemon port `9050`, then Tor Browser's `9150`. Credentials in the URL (`socks5h://user:pass@host:port`) are passed through; Tor gives distinct credentials distinct circuits.

```bash
# use an onion mirror
SEEDVAULT_API=http://<mirror>.onion seedvault search qwen

# everything over Tor
export SEEDVAULT_TOR=all
seedvault pull Qwen/Qwen3-0.6B-FP8         # HTTP webseeds over Tor
seedvault tor status --probe https://huggingface.co/api/models?limit=1
```

**DNS.** Host names are handed to Tor unresolved (SOCKS5 domain addressing). `.onion` names, and in `all` mode every host name, never touch the local resolver.

**BitTorrent and DHT in `all` mode.** BitTorrent peer connections, Mainline DHT and UDP trackers can't run over Tor, and using them would reveal your IP address. In `all` mode they are refused with an explanatory error: `pull --p2p`, `--dht`, background seeding and seeders with `ENABLE_P2P=true` all stop with a message. Downloads use HTTP webseeds instead. Set `SEEDVAULT_TOR_ALLOW_P2P=true` only if you accept that peers see your real IP.

Tor reports onion-specific failures (descriptor not found, introduction failed, client authorization required) as readable errors.

## Running an onion mirror

```bash
seedvault-api --tor-hidden-service ...
# or SEEDVAULT_TOR_HIDDEN_SERVICE=true
```

What happens:

1. A 32-byte onion key is created once at `<data-dir>/tor/hs_ed25519_seed` (mode 0600). **The key is the address.** Back it up, and keep it secret.
2. Seedvault connects to a running tor's control port (`SEEDVAULT_TOR_CONTROL`, default `127.0.0.1:9051`, or `unix:/path`). It authenticates with SAFECOOKIE (verifying that tor really knows the cookie), COOKIE, a password from `SEEDVAULT_TOR_CONTROL_PASSWORD`, or none.
3. If no control port answers and `tor` is on `PATH`, Seedvault launches a private tor under `<data-dir>/tor/tor-process/`, supervises it, and stops it on exit. Disable this with `--tor-launch=false`; pick the binary with `--tor-binary`.
4. The service is published as `http://<56 chars>.onion` and reported in the log, in `/healthz` (`onion_url`, `onion_status`) and in `/api/v1/mirrors`. If the control connection drops or tor restarts, it's republished automatically.

Print the address before the first start (for DNS-free announcements):

```bash
seedvault tor address --data-dir /data --create
```

### Docker

The `seedvault-api` image ships tor, so this is all you need:

```bash
docker run -d -v seedvault-catalog:/data -e SEEDVAULT_TOR_HIDDEN_SERVICE=true ghcr.io/nirholas/seedvault-api:latest
docker logs <container> | grep onion
```

With docker compose, set `SEEDVAULT_TOR_HIDDEN_SERVICE=true` in `.env`. If tor runs in another container, point `SEEDVAULT_TOR_CONTROL` at its control port and set `SEEDVAULT_TOR_ONION_LISTEN=0.0.0.0:8091` plus `SEEDVAULT_TOR_ONION_TARGET=seedvault-api:8091`, so that tor can reach the onion listener.

### Why there's a separate onion listener

Onion traffic is served on its own loopback listener, not the public port. Tor connects from `127.0.0.1`, which `--trust-proxy` treats as a trusted reverse proxy. On the shared port, an onion visitor could set `X-Real-IP` or `X-Forwarded-For` and dodge per-IP rate limits. The onion listener strips every forwarding header; onion visitors share one anonymous rate-limit identity.

## Threat model in one paragraph

Tor hides *who* fetches the catalog and *which* models they look up from network observers and from the mirror itself. It does not make BitTorrent anonymous, which is why `all` mode blocks it. Integrity never depends on the transport: manifests are verified against pinned Ed25519 witness keys and content against BEP-52 hashes, whether they arrive over clearnet, Tor or a USB stick.

## Troubleshooting

| symptom | fix |
|---|---|
| `no reachable Tor SOCKS proxy` | start tor (`tor`, or Tor Browser), or set `SEEDVAULT_TOR_PROXY` |
| `onion service descriptor can not be found` | the mirror is offline or the address is mistyped; new services can take a minute to become reachable |
| `tor control port requires a password` | set `SEEDVAULT_TOR_CONTROL_PASSWORD` |
| `read tor auth cookie ... permission denied` | run seedvault-api as a user that can read tor's cookie file, or let Seedvault launch its own tor |
| `clearnet networking is disabled` | expected in `SEEDVAULT_TOR=all`; use webseeds, or set `SEEDVAULT_TOR_ALLOW_P2P=true` and accept the exposure |
