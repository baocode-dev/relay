# Relay Evolution Design (v3 / M3)

This document captures the architecture decisions for evolving `baocode-relay` from a single-node `iroh-relay 1.4.1` WebSocket wrapper into a multi-region, low-latency, high-throughput relay layer supporting Protocol v3 (`baocode/v3`) and direct desktop-to-desktop pairing ([#1130](https://github.com/baocode-dev/baocode/issues/1130)).

## Goals and Non-Goals

**Goals:**

- Eliminate TCP-over-TCP collapse under lossy mobile and cross-border links by introducing an unreliable UDP-over-QUIC Datagram relay plane while keeping WSS/TCP 443 as a fallback for restricted networks.
- Replace hardcoded client relay lists with an Ed25519-signed multi-region dynamic directory supporting `active`, `draining`, and `retired` lifecycles.
- Support stateless, short-lived Bearer tokens for horizontal multi-region scaling and per-tier bandwidth enforcement.
- Provide an ephemeral, RAM-only, end-to-end encrypted `/v1/rendezvous` short-code mailbox for cross-network pairing without exposing plaintext keys or IP metadata to the relay.
- Preserve strict zero-identity observability: Prometheus counters and gauges never contain device keys, IP addresses, pairing codes, or payload data.

**Non-Goals:**

- The relay never becomes an open Internet UDP/TCP proxy; forwarding is strictly scoped to admitted `EndpointId` peers.
- The relay never decrypts application traffic or rendezvous mailbox payloads.

---

## 1. Multi-Region Dynamic Directory

Hardcoding relay URLs inside client builds makes regional failover, capacity expansion, and node retirement slow and error-prone. Clients should consume a signed JSON manifest (for example `GET https://api.example.com/v1/relays`) and fall back to the bundled list only during first offline bootstrap.

### Manifest Format

```json
{
  "schema_version": 1,
  "sequence": 42,
  "issued_at": 1766900000,
  "expires_at": 1767504800,
  "key_id": "relay-dir-2026-01",
  "relays": [
    {
      "id": "ap1",
      "region": "ap-east",
      "url": "https://relay-ap1.example.com",
      "quic_port": 7842,
      "masque_port": 443,
      "status": "active",
      "weight": 100,
      "capabilities": ["wss", "qad", "masque_udp", "rendezvous"]
    },
    {
      "id": "ap2",
      "region": "ap-southeast",
      "url": "https://relay-ap2.example.com",
      "quic_port": 7842,
      "masque_port": 443,
      "status": "draining",
      "weight": 0,
      "capabilities": ["wss", "qad", "masque_udp"]
    },
    {
      "id": "old1",
      "region": "us-west",
      "url": "https://relay-old1.example.com",
      "status": "retired",
      "weight": 0,
      "capabilities": []
    }
  ],
  "signature": "<base64url Ed25519 signature over canonical JSON payload>"
}
```

### Verification and Signature Rules

- The signature covers the canonical JSON serialization (RFC 8785 / JCS, or exact raw `payload` bytes in a `{payload, key_id, signature}` envelope) with the `signature` field excluded.
- Clients pin a small set of Ed25519 public keys keyed by `key_id` to allow seamless key rotation.
- **Anti-rollback:** Clients persist the highest verified `sequence` and reject any manifest with a lower `sequence` (unless the previous manifest is well past `expires_at` and an explicit recovery epoch is set).
- **Graceful expiration:** If refresh fails or the device is offline past `expires_at`, the last verified manifest remains usable (logging a metric) rather than stranding the user.

### Lifecycle Semantics

| Status | New Connections | Existing Connections | Pinned / Cached Lists |
|---|---|---|---|
| `active` | Eligible (weighted by region/RTT) | Kept alive | Kept and eligible |
| `draining` | Avoided unless no `active` node is reachable | Kept until client migrates or server sends `Restarting` | Excluded from default home selection |
| `retired` | Never dialed | Migrated away immediately | Automatically pruned from client caches and pinned lists |

### Client Selection Behavior

- Clients persist `last_good_home_relay`. On cold start with multiple configured relays, clients connect directly to the cached node immediately while running background `net_report` probing against other `active` nodes to avoid multi-second startup stalls.
- DNS records for relay hostnames must point directly at the relay host (no HTTP-only CDN proxy) so UDP QAD (7842) and UDP/QUIC Datagram relay work with real client source addresses.

---

## 2. Stateless Short-Lived Bearer Tokens

The current `entitlements_url` polling + local JSON cache model works well for a few nodes, but scaling horizontally across multiple regions and enforcing per-tier quotas benefits from offline-verifiable credentials.

### Token Format

A compact URL-safe token of the form `bcr1.<base64url(payload)>.<base64url(ed25519_sig)>`:

```json
{
  "v": 1,
  "iss": "https://example.com",
  "kid": "relay-auth-2026-01",
  "sub": "<64-hex EndpointId>",
  "tier": "pro",
  "bps": 16777216,
  "burst": 33554432,
  "quota_mb": 102400,
  "regions": ["*"],
  "iat": 1766900000,
  "exp": 1766903600
}
```

### Verification Order (Deny-First)

1. **Local/remote ban list (`banned.txt` / URL bans):** Always checked first. A banned `EndpointId` is denied even if it holds an unexpired token.
2. **Bearer token (if presented):** Verify Ed25519 signature using pinned/reloaded `kid` public keys, check `iat <= now + skew` and `now <= exp + skew` (e.g., 60 s clock skew tolerance), verify `sub` matches the `EndpointId` proven by the relay handshake, and verify `regions` permits this node.
3. **Entitlements file / cached URL fallback:** Preserved for backward compatibility with older clients and nodes running in open `default_tier = "standard"` mode.

### High-Traffic Enforcement and Abuse Controls

Multi-peer desktop-to-desktop workloads (file transfer, port forwarding, remote screen) invalidate the assumption that every device talks to exactly one peer. In M3:

- Apply per-tier rate limits (`[tiers.<name>]` or token `bps`/`burst` claims) on both ingress and per-destination egress pressure.
- Prefer **step-down throttling** (degrading sustained throughput to a low keepalive tier, e.g., 64–128 KiB/s) over hard disconnects when a soft quota is exceeded, keeping control frames, heartbeats, and interactive PTY sessions responsive.
- Clients surface direct-connection hints (IPv6, UPnP/port mapping, or self-hosted private relay) when sustained relayed bulk traffic is detected.

---

## 3. Ephemeral AEAD `/v1/rendezvous` Short-Code Mailbox

To support cross-network desktop-to-desktop pairing ([#1130](https://github.com/baocode-dev/baocode/issues/1130)) without running a database or trusting the relay with peer identities, the relay exposes a small RAM-only rendezvous mailbox.

### Cryptographic Model

- The initiating device generates a short human-enterable pairing code (e.g., 8 characters from Crockford Base32, ~40 bits of entropy) with a strict TTL of **180 s**.
- **Do not use a bare fast hash of a 40-bit code** as the lookup token or encryption key: a relay (or passive observer capturing the slot ID) could brute-force 40 bits offline. Instead, clients use a PAKE handshake (preferred: CPace / SPAKE2 over the mailbox) or Argon2id with an explicit salt/domain separator to derive the opaque 128-bit slot identifier (`slot`, 32 lowercase hex characters) and ephemeral AEAD key.
- Clients seal their pairing envelope (public `EndpointId`, ephemeral nonce, candidate relay list, optional display label) with **XChaCha20-Poly1305** using a fresh random nonce and AAD bound to `"baocode/rendezvous/v1" || slot`.
- The relay sees only the opaque `slot`, ciphertext, and payload length. It cannot passively read payloads in normal operation, **but anti-MITM security MUST NOT rely on the 40-bit short code alone** — see mandatory dual-end SAS verification below.

### HTTP API

This contract aligns with the Protocol v3 specification in `baocode`:

| Method | Path | Behavior |
|---|---|---|
| `PUT` | `/v1/rendezvous?slot=<hex>` | Stores sealed payload (`Content-Type: application/octet-stream`, max 4096 bytes, TTL **180 s**). Returns `201 Created` with `Expires` header. Rejects overwrite (`409 Conflict`). |
| `GET` | `/v1/rendezvous?slot=<hex>&wait=30` | Fetches sealed payload (optional long-poll up to 30 s). Returns `200 OK` with raw ciphertext, `404 Not Found` if absent/expired. Single-use **burn-on-read** removes the slot once retrieved. |
| `DELETE` | `/v1/rendezvous?slot=<hex>` | Explicitly wipes an active slot (used on cancel, timeout, or 3-error burn). Returns `204 No Content`. |

### Limits, Eviction, and Abuse Protection

- **RAM only:** Never persisted to disk; never logged (suppress query parameters and client IPs at `info`/`debug` level).
- **Bounded memory:** Hard cap on total live slots (e.g., 10,000 entries ≈ ≤ 50 MiB worst-case with 4 KiB per slot plus overhead); evict oldest expiring entries when full.
- **Strict rate limits and 3-error burn:** Per-IP token bucket for `PUT`/`GET` (especially `404` misses) and client-side abort after 3 failed decryption/handshake attempts.
- **Mandatory dual-end 6-digit SAS verification:** Because a short pairing code has limited entropy against an active or malicious relay, the mailbox is strictly a **bootstrap channel**. Both peers MUST compute a symmetric 6-digit Short Authentication String (SAS) from lexicographically sorted `(EndpointId_A, EndpointId_B, nonce_A, nonce_B)` and require explicit human approval on both devices before trusting the peer.

---

## 4. UDP-over-QUIC Datagram Relay (RFC 9298 MASQUE Model)

### Why WebSocket-over-TCP Collapses on Lossy Links

In `iroh-relay 1.4.1`, relayed packets traverse a single TCP/TLS WebSocket connection:

1. **TCP-over-TCP head-of-line blocking:** A single lost outer TCP segment stalls all inner QUIC streams (control, chat delta, bulk, media) even when QUIC itself multiplexed them independently.
2. **Double retransmission and PTO storms:** Outer TCP retransmission masks packet loss as latency spikes, triggering inner QUIC PTO retransmissions that flood the outer queue.
3. **Silent tail drop and 2 s kill switch:** In `iroh-relay 1.4.1`, `PER_CLIENT_SEND_QUEUE_DEPTH = 512` silently drops packets when full, and the coupled read/write actor task kills the entire WebSocket connection after `SERVER_WRITE_TIMEOUT = 2 s` when a slow receiver fills its TCP send buffer.
4. **Coarse 100 ms rate-limit pacing:** The ingress token bucket refreshes every 100 ms and stalls `poll_read` for the whole TCP socket, adding sawtooth latency across every peer sharing that connection.

This explains why switching the inner QUIC congestion controller to BBRv3 yields little improvement over a WSS relay.

### Dual-Plane Architecture

```text
Restricted network (UDP blocked)
  Client A  ---[WSS / TCP 443]--->  baocode-relay  ---[WSS / TCP 443]--->  Client B
                                   (existing path)

UDP reachable, hole-punching failed (symmetric NAT / cellular)
  Client A  ---[H3 Extended CONNECT + Datagram / UDP 443]--->  baocode-relay
            <--[unreliable QUIC DATAGRAM relay]------------->  Client B
```

- **Protocol:** HTTP/3 Extended CONNECT (`:protocol = connect-udp`, RFC 9298) carrying HTTP Datagrams (RFC 9297, RFC 9298 §5 context ID = 0).
- **WSS remains enabled:** Clients race or fall back to WSS/TCP 443 automatically whenever UDP 443 is blocked by corporate firewalls or captive portals.
- **Identity-scoped forwarding (not an open proxy):** The relay maps each authenticated session to its proven `EndpointId` (from TLS/relay handshake or Bearer token) and forwards datagrams only to another currently connected, admitted `EndpointId` addressed by the capsule/header — never to arbitrary Internet IP:port destinations.

### Datagram Wire Envelope and MTU Budget

To avoid IP fragmentation while preserving inner QUIC PMTUD:

- Outer overhead per relayed packet: IPv4/v6 (20–40 B) + UDP (8 B) + QUIC short header + CID + AEAD tag (~25–35 B) + HTTP/3 Datagram frame & context ID + destination tag (~35–38 B, or compact 4-byte session-assigned peer alias registered on control stream) ≈ **60–90 B** with alias registration (vs. ~90–120 B with raw 32-byte `EndpointId`).
- Clients running over the MASQUE path cap inner QUIC `max_udp_payload_size` to `outer_mtu - overhead` (e.g., 1200 B baseline guaranteed safe under 1280 B IPv6 minimum when using 4-byte peer aliases).
- Peer aliases are registered over the reliable HTTP/3 control stream (`ALIAS_BIND(alias_u32, target_endpoint_id)`), keeping per-datagram overhead minimal and allowing immediate admission/ban checks on alias registration rather than per packet.

### Forwarding Pipeline Properties

- **Unreliable, non-blocking:** Datagrams are forwarded with `send_datagram()` semantics. Outer QUIC never retransmits dropped datagrams and never blocks other packets behind a lost one.
- **Congestion transparency:** Inner end-to-end QUIC (CUBIC / BBR3 adaptive controller) sees real packet loss and RTT, restoring full congestion-control effectiveness over relayed paths.
- **Anti-amplification and fair queuing:** Relay enforces the existing admission gate, per-peer fine-grained pacing (10 ms refill interval), bounded per-destination drop-oldest queues (CoDel / head-drop rather than tail-drop or connection kill), and QUIC's built-in 3x anti-amplification limit before address validation.

---

## 5. Required `iroh-relay` Patches in M3

While M0 completes host kernel tuning (`fq` + `bbr`, `tcp_slow_start_after_idle = 0`, `tcp_notsent_lowat = 131072`), lock-free gate counters, `[tiers]` config validation, and graceful draining hooks in `baocode-relay`, the following items require patching `iroh-relay` (maintained fork or upstream PR) during M3:

| Item | Current `iroh-relay 1.4.1` Limitation | M3 Patch |
|---|---|---|
| Per-tier rate limits | `RelayService::set_client_rate_limit` sets one global `watch::Sender` for all clients | Select a per-tier `watch::Receiver` after `AccessControl::on_connect` returns the tier (in `http_server.rs` `accept`); swap the watcher inside `RateLimited` post-auth |
| 10 ms pacing granularity | Token bucket refills every 100 ms and stalls entire socket `poll_read` | Reduce refill interval to 10 ms; prioritize control/ping frames over bulk packets |
| Split read/write actor + backpressure | Coupled `tokio::select!` read/write loop; redundant flush; 2 s write timeout kills the WSS connection | Split reader/writer tasks; batch-drain send queue before flush; apply head-drop / CoDel on slow receivers instead of tearing down the session |
| Hot-path `sent_to` lock | `Clients::send_packet` takes write lock on `sent_to` DashMap per forwarded packet | Read-fast-path lookup before taking write lock |
| Duplicate connection cleanup & conn limit | `inactive` connections linger; `accept_conn_limit` unimplemented | Apply short TTL (e.g., 3 s) to superseded `inactive` connections; enforce `accept_conn_limit` at accept time |
| Graceful `Restarting` notification | `Server::shutdown` drops connections without notifying clients | Broadcast `RelayToClientMsg::Restarting { reconnect_in, try_for }` during drain before closing sockets |
| Client TLS session resumption | `client/tls.rs` resets `Resumption::default()` on every connect | Share a `rustls::ClientSessionStore` across reconnects to enable TLS 1.3 session tickets |

---

## 6. Observability and Rollout

All new metrics follow the existing zero-identity rule (counters and gauges only; no device IDs, IPs, or pairing codes):

- `baocode_relay_draining` (gauge: `0` normal, `1` draining)
- `baocode_relay_denied_draining_total` (counter)
- `baocode_relay_active_connections` (gauge: live WebSocket connections, distinct from unique device count `connected`)
- `baocode_relay_disconnected_total` (counter)
- M3 planned: `baocode_relay_masque_sessions`, `baocode_relay_datagram_dropped_total`, `baocode_relay_rendezvous_active`, `baocode_relay_rendezvous_rate_limited_total`, `baocode_relay_token_verified_total`, `baocode_relay_token_denied_total`.

### Verification Gate

Before enabling M3 changes in production, run both `tests/nat/run.sh` and `tests/netbench/run.sh` (4-hop A↔B 500 ms RTT ± 80 ms jitter, 2% packet loss, 1 Mbps egress `tbf` rate cap on both uplink and downlink) and verify:

1. `tests/nat/run.sh` stays green across `easy`, `hard`, and `no-udp` NAT profiles.
2. In `tests/netbench/run.sh` (`no-udp` relay-forced profile), UDP/QUIC Datagram relay eliminates head-of-line stalls and improves bulk throughput and tail echo latency significantly over WSS under the same bidirectional `tc netem` profile.
3. Rolling restart with drain (enabled via `shutdown_drain_secs > 0` once `Restarting` broadcast lands) causes zero unhandled errors on dual-relay clients as traffic shifts away from the draining node.
