//! UDP/QUIC Datagram relay plane (no TCP-over-TCP collapse).
//!
//! Peers connect over QUIC (TLS 1.3, reusing the relay's certificate) with ALPN
//! `baocode-masque-v1`, prove possession of their Ed25519 `EndpointId` via a
//! server-issued challenge on a reliable bidirectional control stream (with an
//! optional stateless Bearer token), and receive a CSPRNG-random 4-byte peer
//! alias.
//!
//! The Ed25519 challenge signature binds:
//! - domain prefix `baocode/masque-auth/v1`
//! - 32-byte server nonce
//! - 32-byte TLS 1.3 exporter keying material (`EXPORTER-baocode-masque-v1`)
//! - 32-byte SHA-256 digest of the presented Bearer token (or empty bytes)
//!
//! Forwarding strictly isolates authenticated, admitted peers:
//! - Pre-authentication handshakes are bounded by a dedicated semaphore.
//! - Datagrams arriving before control-stream authentication are dropped.
//! - Unknown or disconnected target aliases are dropped.
//! - Banned peers are rejected at handshake (zero-copy check on the hot path)
//!   and removed immediately on reload; unentitled non-token sessions are also
//!   evicted on reload while unexpired Bearer-token sessions are preserved.
//! - Per-session non-blocking token buckets enforce `[limits]` without stalling
//!   other peers.
//! - Frames exceeding the configured MTU payload budget are rejected safely.
//! - Sessions are released via an RAII `SessionGuard` so failed `MSG_AUTH_OK`
//!   writes or cancelled tasks never leak registry entries or gauges.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::{BufMut, Bytes, BytesMut};
use iroh_base::{EndpointId, PublicKey, SecretKey, Signature};
use iroh_metrics::{Counter, Gauge, MetricsGroup};
use noq::{
    ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig, TransportConfig,
    VarInt,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use tokio::{
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
};

use crate::{access::Gate, config::Limits};

/// ALPN identifier negotiated by the QUIC Datagram relay.
pub const MASQUE_ALPN: &[u8] = b"baocode-masque-v1";
/// Domain separation prefix for the Ed25519 authentication challenge.
pub const AUTH_CHALLENGE_DOMAIN: &[u8] = b"baocode/masque-auth/v1";
/// RFC 5705 / TLS 1.3 exporter label for channel binding.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-baocode-masque-v1";
/// Size of the 4-byte peer alias prefix on every relayed datagram.
pub const ALIAS_LEN: usize = 4;
/// Default inner payload budget safe under IPv6's 1280 B minimum MTU.
pub const DEFAULT_MAX_DATAGRAM_PAYLOAD: usize = 1200;
/// Bounded per-connection QUIC datagram buffer size (256 KiB).
const DATAGRAM_BUFFER_BYTES: usize = 256 << 10;
/// Maximum control-stream token length in bytes.
const MAX_TOKEN_BYTES: usize = 4096;
/// Upper bound on simultaneous unauthenticated handshakes.
const MAX_PENDING_HANDSHAKES: usize = 1024;

const MSG_CHALLENGE: u8 = 0x01;
const MSG_AUTH: u8 = 0x02;
const MSG_AUTH_OK: u8 = 0x03;
const MSG_AUTH_ERR: u8 = 0x04;
const MSG_LOOKUP: u8 = 0x05;
const MSG_PEER_ALIAS: u8 = 0x06;
const MSG_PEER_UNKNOWN: u8 = 0x07;

const CLOSE_UNAUTH: u32 = 401;
const CLOSE_DENIED: u32 = 403;
const CLOSE_FULL: u32 = 503;

/// Runtime configuration for [`MasqueRelay`].
#[derive(Debug, Clone)]
pub struct MasqueSettings {
    pub bind: SocketAddr,
    pub max_datagram_payload: usize,
    pub max_sessions: usize,
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub limits: Limits,
}

impl Default for MasqueSettings {
    fn default() -> Self {
        Self {
            bind: "[::]:4433".parse().unwrap(),
            max_datagram_payload: DEFAULT_MAX_DATAGRAM_PAYLOAD,
            max_sessions: 10_000,
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(10),
            limits: Limits::default(),
        }
    }
}

/// Zero-identity Prometheus metrics for the QUIC Datagram relay plane.
#[derive(Debug, Default, MetricsGroup)]
#[metrics(name = "baocode_relay")]
pub struct MasqueMetrics {
    /// Currently authenticated QUIC Datagram relay sessions.
    pub masque_sessions: Gauge,
    /// Datagrams dropped (unauthenticated, unknown target, over-MTU, rate limited, or full buffer).
    pub datagram_dropped: Counter,
    /// Datagrams successfully forwarded to an admitted peer.
    pub datagram_forwarded: Counter,
    /// Payload bytes successfully forwarded (excluding the 4-byte alias header).
    pub datagram_bytes_forwarded: Counter,
    /// Authentication attempts rejected by challenge verification or `Gate`.
    pub masque_auth_denied: Counter,
}

/// Non-blocking byte-oriented token bucket enforcing per-session ingress limits.
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    cached_limits: Limits,
}

impl TokenBucket {
    fn new(limits: Limits) -> Self {
        let initial = effective_burst(limits) as f64;
        Self {
            tokens: initial,
            last_refill: Instant::now(),
            cached_limits: limits,
        }
    }

    fn allow(&mut self, bytes: usize, limits: Limits) -> bool {
        if limits.bytes_per_second == 0 {
            self.cached_limits = limits;
            return true;
        }
        let now = Instant::now();
        let burst = effective_burst(limits) as f64;
        if limits != self.cached_limits {
            self.cached_limits = limits;
            self.tokens = self.tokens.min(burst);
            self.last_refill = now;
        } else {
            let elapsed = now
                .saturating_duration_since(self.last_refill)
                .as_secs_f64();
            self.tokens = (self.tokens + elapsed * limits.bytes_per_second as f64).min(burst);
            self.last_refill = now;
        }
        let need = bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            true
        } else {
            false
        }
    }
}

fn effective_burst(limits: Limits) -> u32 {
    if limits.burst_bytes > 0 {
        limits.burst_bytes
    } else {
        limits
            .bytes_per_second
            .max(DEFAULT_MAX_DATAGRAM_PAYLOAD as u32)
    }
}

#[derive(Clone)]
struct PeerSession {
    endpoint_id: EndpointId,
    token_exp: Option<u64>,
    conn: Connection,
}

#[derive(Default)]
struct PeerRegistry {
    by_alias: HashMap<u32, PeerSession>,
    by_id: HashMap<EndpointId, u32>,
}

struct RelayShared {
    gate: Gate,
    settings: MasqueSettings,
    limits: RwLock<Limits>,
    registry: RwLock<PeerRegistry>,
    rng: SystemRandom,
    metrics: Arc<MasqueMetrics>,
}

/// RAII guard guaranteeing a registered MASQUE session is always removed from
/// the registry and gauge on every exit path (including failed `MSG_AUTH_OK`
/// writes and task cancellation).
struct SessionGuard {
    shared: Arc<RelayShared>,
    endpoint_id: EndpointId,
    alias: u32,
}

impl SessionGuard {
    fn alias(&self) -> u32 {
        self.alias
    }

    fn endpoint_id(&self) -> EndpointId {
        self.endpoint_id
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.shared.unregister(&self.endpoint_id, self.alias);
    }
}

impl RelayShared {
    fn current_limits(&self) -> Limits {
        *self.limits.read().unwrap_or_else(|e| e.into_inner())
    }

    fn set_limits(&self, limits: Limits) {
        *self.limits.write().unwrap_or_else(|e| e.into_inner()) = limits;
    }

    fn allocate_alias(&self, reg: &PeerRegistry) -> Result<u32> {
        let mut buf = [0u8; 4];
        for _ in 0..64 {
            self.rng
                .fill(&mut buf)
                .map_err(|_| anyhow!("csprng failure"))?;
            let candidate = u32::from_be_bytes(buf);
            if candidate != 0 && !reg.by_alias.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        bail!("failed to allocate unique random peer alias")
    }

    fn register(
        self: &Arc<Self>,
        endpoint_id: EndpointId,
        token_exp: Option<u64>,
        conn: Connection,
    ) -> Result<SessionGuard> {
        let mut reg = self.registry.write().unwrap_or_else(|e| e.into_inner());
        if !reg.by_id.contains_key(&endpoint_id) && reg.by_id.len() >= self.settings.max_sessions {
            bail!("relay session table full");
        }
        if let Some(old_alias) = reg.by_id.remove(&endpoint_id)
            && let Some(old) = reg.by_alias.remove(&old_alias)
        {
            old.conn
                .close(VarInt::from_u32(CLOSE_DENIED), b"superseded");
            self.metrics.masque_sessions.dec();
        }
        let alias = self.allocate_alias(&reg)?;
        reg.by_id.insert(endpoint_id, alias);
        reg.by_alias.insert(
            alias,
            PeerSession {
                endpoint_id,
                token_exp,
                conn,
            },
        );
        self.metrics.masque_sessions.inc();
        Ok(SessionGuard {
            shared: self.clone(),
            endpoint_id,
            alias,
        })
    }

    fn unregister(&self, endpoint_id: &EndpointId, alias: u32) {
        let mut reg = self.registry.write().unwrap_or_else(|e| e.into_inner());
        if reg.by_id.get(endpoint_id) == Some(&alias) {
            reg.by_id.remove(endpoint_id);
        }
        if reg.by_alias.remove(&alias).is_some() {
            self.metrics.masque_sessions.dec();
        }
    }

    fn disconnect_peer(&self, endpoint_id: &EndpointId) -> bool {
        let removed = {
            let mut reg = self.registry.write().unwrap_or_else(|e| e.into_inner());
            if let Some(alias) = reg.by_id.remove(endpoint_id) {
                reg.by_alias.remove(&alias)
            } else {
                None
            }
        };
        if let Some(session) = removed {
            self.metrics.masque_sessions.dec();
            session
                .conn
                .close(VarInt::from_u32(CLOSE_DENIED), b"revoked");
            true
        } else {
            false
        }
    }

    /// Disconnects any active session that is banned, expired, or no longer
    /// admitted under the current access rules (while preserving unexpired
    /// Bearer-token sessions that are not banned).
    fn disconnect_revoked(&self, gate: &Gate) -> usize {
        let to_drop: Vec<(EndpointId, u32, Connection)> = {
            let mut reg = self.registry.write().unwrap_or_else(|e| e.into_inner());
            let revoked: Vec<(EndpointId, u32)> = reg
                .by_alias
                .iter()
                .filter(|(_, s)| !gate.is_peer_admitted(&s.endpoint_id, s.token_exp))
                .map(|(alias, s)| (s.endpoint_id, *alias))
                .collect();
            let mut out = Vec::with_capacity(revoked.len());
            for (id, alias) in revoked {
                if reg.by_id.get(&id) == Some(&alias) {
                    reg.by_id.remove(&id);
                }
                if let Some(session) = reg.by_alias.remove(&alias) {
                    out.push((id, alias, session.conn));
                }
            }
            out
        };
        let count = to_drop.len();
        for (_, _, conn) in to_drop {
            self.metrics.masque_sessions.dec();
            conn.close(VarInt::from_u32(CLOSE_DENIED), b"revoked");
        }
        count
    }

    fn lookup_alias(&self, target: &EndpointId) -> Option<u32> {
        let reg = self.registry.read().unwrap_or_else(|e| e.into_inner());
        let alias = *reg.by_id.get(target)?;
        // Zero-copy ban check: never advertise a banned peer.
        if self.gate.is_banned(target) {
            return None;
        }
        Some(alias)
    }

    fn forward_datagram(&self, sender_alias: u32, frame: Bytes, bucket: &mut TokenBucket) {
        let max_frame = ALIAS_LEN + self.settings.max_datagram_payload;
        if frame.len() < ALIAS_LEN || frame.len() > max_frame {
            self.metrics.datagram_dropped.inc();
            return;
        }
        let target_alias = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        let payload = &frame[ALIAS_LEN..];

        if !bucket.allow(payload.len(), self.current_limits()) {
            self.metrics.datagram_dropped.inc();
            return;
        }

        let target = {
            let reg = self.registry.read().unwrap_or_else(|e| e.into_inner());
            reg.by_alias.get(&target_alias).cloned()
        };
        let Some(target) = target else {
            self.metrics.datagram_dropped.inc();
            return;
        };
        // Zero-copy ban check (no Rules HashMap cloning on hot path).
        if self.gate.is_banned(&target.endpoint_id) {
            self.metrics.datagram_dropped.inc();
            return;
        }

        let mut out = BytesMut::with_capacity(ALIAS_LEN + payload.len());
        out.put_u32(sender_alias);
        out.put_slice(payload);
        let out = out.freeze();

        if let Some(max_size) = target.conn.max_datagram_size()
            && out.len() > max_size
        {
            self.metrics.datagram_dropped.inc();
            return;
        }

        match target.conn.send_datagram(out) {
            Ok(()) => {
                self.metrics.datagram_forwarded.inc();
                self.metrics
                    .datagram_bytes_forwarded
                    .inc_by(payload.len() as u64);
            }
            Err(_) => {
                self.metrics.datagram_dropped.inc();
            }
        }
    }
}

/// Running UDP/QUIC Datagram relay server.
pub struct MasqueRelay {
    endpoint: Endpoint,
    local_addr: SocketAddr,
    shared: Arc<RelayShared>,
    accept_task: JoinHandle<()>,
}

impl MasqueRelay {
    /// Spawns the QUIC Datagram relay using the provided `rustls::ServerConfig`
    /// (typically reusing the relay's certificate) and admission [`Gate`].
    pub fn spawn(
        mut tls_config: rustls::ServerConfig,
        gate: Gate,
        settings: MasqueSettings,
    ) -> Result<Self> {
        tls_config.alpn_protocols = vec![MASQUE_ALPN.to_vec()];
        let quic_crypto =
            QuicServerConfig::try_from(tls_config).context("building QUIC server TLS config")?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = TransportConfig::default();
        transport.max_idle_timeout(Some(
            settings
                .idle_timeout
                .try_into()
                .context("invalid MASQUE idle_timeout")?,
        ));
        transport.keep_alive_interval(Some(settings.keep_alive));
        transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER_BYTES));
        transport.datagram_send_buffer_size(DATAGRAM_BUFFER_BYTES);
        server_config.transport = Arc::new(transport);

        let endpoint = Endpoint::server(server_config, settings.bind)
            .with_context(|| format!("binding MASQUE QUIC endpoint on {}", settings.bind))?;
        let local_addr = endpoint
            .local_addr()
            .context("reading MASQUE local address")?;

        let limits = settings.limits;
        let max_handshakes = settings.max_sessions.clamp(1, MAX_PENDING_HANDSHAKES);
        let shared = Arc::new(RelayShared {
            gate,
            settings,
            limits: RwLock::new(limits),
            registry: RwLock::new(PeerRegistry::default()),
            rng: SystemRandom::new(),
            metrics: Arc::new(MasqueMetrics::default()),
        });
        let accept_task = tokio::spawn(accept_loop(
            endpoint.clone(),
            shared.clone(),
            Arc::new(Semaphore::new(max_handshakes)),
        ));
        tracing::info!(addr = %local_addr, "masque quic datagram relay up");
        Ok(Self {
            endpoint,
            local_addr,
            shared,
            accept_task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn metrics(&self) -> Arc<MasqueMetrics> {
        self.shared.metrics.clone()
    }

    pub fn active_sessions(&self) -> usize {
        self.shared
            .registry
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .by_alias
            .len()
    }

    /// Disconnects an authenticated peer immediately.
    pub fn disconnect_peer(&self, id: &EndpointId) -> bool {
        self.shared.disconnect_peer(id)
    }

    /// Returns a lightweight cloneable handle to manage revoked peers and rate
    /// limits from background reload tasks.
    pub fn handle(&self) -> MasqueHandle {
        MasqueHandle(self.shared.clone())
    }

    /// Closes the QUIC endpoint and aborts the accept loop.
    pub async fn shutdown(mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
        self.accept_task.abort();
        let _ = (&mut self.accept_task).await;
    }
}

/// Cloneable control handle for revoking MASQUE peers and updating limits.
#[derive(Clone)]
pub struct MasqueHandle(Arc<RelayShared>);

impl MasqueHandle {
    pub fn disconnect_peer(&self, id: &EndpointId) -> bool {
        self.0.disconnect_peer(id)
    }

    pub fn disconnect_revoked(&self, gate: &Gate) -> usize {
        self.0.disconnect_revoked(gate)
    }

    pub fn set_rate_limit(&self, limits: Limits) {
        self.0.set_limits(limits);
    }
}

impl Drop for MasqueRelay {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
        self.accept_task.abort();
    }
}

async fn accept_loop(
    endpoint: Endpoint,
    shared: Arc<RelayShared>,
    handshake_permits: Arc<Semaphore>,
) {
    let mut sessions = JoinSet::new();
    while let Some(incoming) = endpoint.accept().await {
        let Ok(permit) = handshake_permits.clone().try_acquire_owned() else {
            shared.metrics.masque_auth_denied.inc();
            incoming.refuse();
            continue;
        };
        let shared = shared.clone();
        sessions.spawn(async move {
            let conn = match incoming.await {
                Ok(conn) => conn,
                Err(_) => return,
            };
            handle_connection(conn, shared, permit).await;
        });
        while sessions.try_join_next().is_some() {}
    }
    sessions.shutdown().await;
}

async fn handle_connection(
    conn: Connection,
    shared: Arc<RelayShared>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
) {
    // Reject any datagrams received before the control stream authenticates.
    let auth_result = tokio::select! {
        biased;
        res = tokio::time::timeout(Duration::from_secs(10), authenticate_peer(&conn, &shared)) => res,
        _ = drop_preauth_datagrams(&conn, &shared) => return,
    };

    // Release the unauthenticated-handshake permit as soon as auth completes or fails.
    drop(handshake_permit);

    let Ok(Ok((guard, mut send, mut recv))) = auth_result else {
        conn.close(VarInt::from_u32(CLOSE_UNAUTH), b"auth failed");
        return;
    };
    let alias = guard.alias();
    let _guard = guard;

    let datagram_conn = conn.clone();
    let datagram_shared = shared.clone();
    let mut bucket = TokenBucket::new(shared.current_limits());
    let mut datagram_task = tokio::spawn(async move {
        while let Ok(frame) = datagram_conn.read_datagram().await {
            datagram_shared.forward_datagram(alias, frame, &mut bucket);
        }
    });

    let control_shared = shared.clone();
    let mut control_task = tokio::spawn(async move {
        loop {
            let Ok(msg_type) = read_u8(&mut recv).await else {
                break;
            };
            match msg_type {
                MSG_LOOKUP => {
                    let mut id_bytes = [0u8; 32];
                    if recv.read_exact(&mut id_bytes).await.is_err() {
                        break;
                    }
                    let Ok(target) = EndpointId::from_bytes(&id_bytes) else {
                        break;
                    };
                    if let Some(target_alias) = control_shared.lookup_alias(&target) {
                        let mut buf = [0u8; 5];
                        buf[0] = MSG_PEER_ALIAS;
                        buf[1..5].copy_from_slice(&target_alias.to_be_bytes());
                        if send.write_all(&buf).await.is_err() {
                            break;
                        }
                    } else if send.write_all(&[MSG_PEER_UNKNOWN]).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = send.finish();
    });

    tokio::select! {
        _ = &mut datagram_task => {
            control_task.abort();
        }
        _ = &mut control_task => {
            datagram_task.abort();
        }
    }
    // `_guard` drops here (or on task cancellation) and unregisters the session.
    conn.close(VarInt::from_u32(0), b"closed");
}

async fn drop_preauth_datagrams(conn: &Connection, shared: &RelayShared) {
    while conn.read_datagram().await.is_ok() {
        shared.metrics.datagram_dropped.inc();
    }
}

async fn authenticate_peer(
    conn: &Connection,
    shared: &Arc<RelayShared>,
) -> Result<(SessionGuard, SendStream, RecvStream)> {
    // Server opens the bidirectional control stream and writes the challenge
    // immediately so the stream frame is transmitted without waiting for the
    // client to send a dummy byte first.
    let (mut send, mut recv) = conn.open_bi().await.context("opening control stream")?;

    let mut nonce = [0u8; 32];
    shared
        .rng
        .fill(&mut nonce)
        .map_err(|_| anyhow!("csprng failure"))?;
    let mut ekm = [0u8; 32];
    conn.export_keying_material(&mut ekm, TLS_EXPORTER_LABEL, &nonce)
        .map_err(|_| anyhow!("tls exporter failed"))?;

    let mut challenge = [0u8; 33];
    challenge[0] = MSG_CHALLENGE;
    challenge[1..33].copy_from_slice(&nonce);
    send.write_all(&challenge).await?;

    let msg_type = read_u8(&mut recv).await?;
    if msg_type != MSG_AUTH {
        shared.metrics.masque_auth_denied.inc();
        send_auth_err(&mut send, "expected auth").await;
        bail!("unexpected control message");
    }
    let mut id_bytes = [0u8; 32];
    recv.read_exact(&mut id_bytes).await?;
    let mut sig_bytes = [0u8; 64];
    recv.read_exact(&mut sig_bytes).await?;
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf).await?;
    let token_len = u16::from_be_bytes(len_buf) as usize;
    if token_len > MAX_TOKEN_BYTES {
        shared.metrics.masque_auth_denied.inc();
        send_auth_err(&mut send, "token too large").await;
        bail!("token too large");
    }
    let token_bytes = if token_len > 0 {
        let mut buf = vec![0u8; token_len];
        recv.read_exact(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };
    let token = if token_bytes.is_empty() {
        None
    } else {
        match String::from_utf8(token_bytes.clone()) {
            Ok(s) => Some(s),
            Err(_) => {
                shared.metrics.masque_auth_denied.inc();
                send_auth_err(&mut send, "invalid token encoding").await;
                bail!("invalid token encoding");
            }
        }
    };

    let endpoint_id = match PublicKey::from_bytes(&id_bytes) {
        Ok(pk) => pk,
        Err(_) => {
            shared.metrics.masque_auth_denied.inc();
            send_auth_err(&mut send, "invalid endpoint id").await;
            bail!("invalid endpoint id");
        }
    };
    let sig = Signature::from_bytes(&sig_bytes);
    let signed_msg = auth_signing_bytes(&nonce, &ekm, &token_bytes);
    if endpoint_id.verify(&signed_msg, &sig).is_err() {
        shared.metrics.masque_auth_denied.inc();
        send_auth_err(&mut send, "bad signature").await;
        bail!("bad signature");
    }

    let token_exp = match shared.gate.decide_peer(&endpoint_id, token.as_deref()) {
        Ok((_tier, exp)) => exp,
        Err(reason) => {
            shared.metrics.masque_auth_denied.inc();
            send_auth_err(&mut send, reason).await;
            conn.close(VarInt::from_u32(CLOSE_DENIED), reason.as_bytes());
            bail!("access denied: {reason}");
        }
    };

    let guard = match shared.register(endpoint_id, token_exp, conn.clone()) {
        Ok(guard) => guard,
        Err(e) => {
            shared.metrics.masque_auth_denied.inc();
            send_auth_err(&mut send, "relay full").await;
            conn.close(VarInt::from_u32(CLOSE_FULL), b"relay full");
            return Err(e);
        }
    };

    let mut ok = [0u8; 7];
    ok[0] = MSG_AUTH_OK;
    ok[1..5].copy_from_slice(&guard.alias().to_be_bytes());
    let max_payload = (shared.settings.max_datagram_payload).min(u16::MAX as usize) as u16;
    ok[5..7].copy_from_slice(&max_payload.to_be_bytes());
    // If writing MSG_AUTH_OK fails, `guard` is dropped automatically and cleans up.
    send.write_all(&ok).await?;

    let _ = guard.endpoint_id();
    Ok((guard, send, recv))
}

async fn send_auth_err(send: &mut SendStream, reason: &str) {
    let bytes = reason.as_bytes();
    let len = bytes.len().min(u16::MAX as usize) as u16;
    let mut buf = Vec::with_capacity(3 + len as usize);
    buf.push(MSG_AUTH_ERR);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&bytes[..len as usize]);
    let _ = send.write_all(&buf).await;
    let _ = send.finish();
}

fn auth_signing_bytes(nonce: &[u8; 32], tls_ekm: &[u8; 32], token_bytes: &[u8]) -> Vec<u8> {
    let token_hash = digest::digest(&digest::SHA256, token_bytes);
    let mut msg = Vec::with_capacity(AUTH_CHALLENGE_DOMAIN.len() + 32 + 32 + 32);
    msg.extend_from_slice(AUTH_CHALLENGE_DOMAIN);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(tls_ekm);
    msg.extend_from_slice(token_hash.as_ref());
    msg
}

async fn read_u8(recv: &mut RecvStream) -> Result<u8> {
    let mut buf = [0u8; 1];
    recv.read_exact(&mut buf).await?;
    Ok(buf[0])
}

/// Client helper for connecting to [`MasqueRelay`] and exchanging datagrams
/// (used by integration tests and protocol verification tooling).
pub struct MasqueClient {
    conn: Connection,
    alias: u32,
    max_payload: usize,
    send: SendStream,
    recv: RecvStream,
}

impl MasqueClient {
    /// Connects to the QUIC Datagram relay, authenticates with `secret_key`
    /// (binding the TLS session and optional Bearer token), and returns an
    /// active session.
    pub async fn connect(
        server_addr: SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
        secret_key: &SecretKey,
        token: Option<&str>,
    ) -> Result<Self> {
        let conn = Self::dial_unauthenticated(server_addr, server_name, roots).await?;
        let (mut send, mut recv) = conn.accept_bi().await.context("accepting control stream")?;

        let msg_type = read_u8(&mut recv).await?;
        if msg_type != MSG_CHALLENGE {
            bail!("expected challenge, got {msg_type}");
        }
        let mut nonce = [0u8; 32];
        recv.read_exact(&mut nonce).await?;

        let mut ekm = [0u8; 32];
        conn.export_keying_material(&mut ekm, TLS_EXPORTER_LABEL, &nonce)
            .map_err(|_| anyhow!("tls exporter failed"))?;

        let token_bytes = token.map(str::as_bytes).unwrap_or(&[]);
        let token_len = u16::try_from(token_bytes.len()).context("token too long")?;
        let sig = secret_key.sign(&auth_signing_bytes(&nonce, &ekm, token_bytes));

        let mut auth = Vec::with_capacity(1 + 32 + 64 + 2 + token_bytes.len());
        auth.push(MSG_AUTH);
        auth.extend_from_slice(secret_key.public().as_bytes());
        auth.extend_from_slice(&sig.to_bytes());
        auth.extend_from_slice(&token_len.to_be_bytes());
        auth.extend_from_slice(token_bytes);
        send.write_all(&auth).await?;

        let reply = read_u8(&mut recv).await?;
        match reply {
            MSG_AUTH_OK => {
                let mut alias_buf = [0u8; 4];
                recv.read_exact(&mut alias_buf).await?;
                let mut max_buf = [0u8; 2];
                recv.read_exact(&mut max_buf).await?;
                Ok(Self {
                    conn,
                    alias: u32::from_be_bytes(alias_buf),
                    max_payload: u16::from_be_bytes(max_buf) as usize,
                    send,
                    recv,
                })
            }
            MSG_AUTH_ERR => {
                let mut len_buf = [0u8; 2];
                recv.read_exact(&mut len_buf).await?;
                let mut reason = vec![0u8; u16::from_be_bytes(len_buf) as usize];
                recv.read_exact(&mut reason).await?;
                bail!("masque auth rejected: {}", String::from_utf8_lossy(&reason));
            }
            other => bail!("unexpected auth reply {other}"),
        }
    }

    /// Opens a raw QUIC connection without completing control-stream auth
    /// (useful for verifying unauthenticated datagrams are dropped).
    pub async fn dial_unauthenticated(
        server_addr: SocketAddr,
        server_name: &str,
        roots: rustls::RootCertStore,
    ) -> Result<Connection> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![MASQUE_ALPN.to_vec()];
        let quic_crypto =
            QuicClientConfig::try_from(tls).context("building QUIC client TLS config")?;
        let client_config = ClientConfig::new(Arc::new(quic_crypto));
        let endpoint = Endpoint::client("127.0.0.1:0".parse().unwrap())?;
        endpoint.set_default_client_config(client_config);
        let conn = endpoint.connect(server_addr, server_name)?.await?;
        Ok(conn)
    }

    pub fn alias(&self) -> u32 {
        self.alias
    }

    pub fn max_payload(&self) -> usize {
        self.max_payload
    }

    /// Queries the relay for the 4-byte alias of another authenticated peer.
    pub async fn lookup_peer_alias(&mut self, target: &EndpointId) -> Result<Option<u32>> {
        let mut req = [0u8; 33];
        req[0] = MSG_LOOKUP;
        req[1..33].copy_from_slice(target.as_bytes());
        self.send.write_all(&req).await?;
        match read_u8(&mut self.recv).await? {
            MSG_PEER_ALIAS => {
                let mut buf = [0u8; 4];
                self.recv.read_exact(&mut buf).await?;
                Ok(Some(u32::from_be_bytes(buf)))
            }
            MSG_PEER_UNKNOWN => Ok(None),
            other => bail!("unexpected lookup reply {other}"),
        }
    }

    /// Sends an unreliable datagram payload addressed to `target_alias`.
    pub fn send_to(&self, target_alias: u32, payload: &[u8]) -> Result<()> {
        let mut frame = BytesMut::with_capacity(ALIAS_LEN + payload.len());
        frame.put_u32(target_alias);
        frame.put_slice(payload);
        self.conn.send_datagram(frame.freeze())?;
        Ok(())
    }

    /// Sends a raw datagram frame directly (for MTU/negative tests).
    pub fn send_raw_datagram(&self, frame: Bytes) -> Result<()> {
        self.conn.send_datagram(frame)?;
        Ok(())
    }

    /// Receives a relayed datagram, returning `(sender_alias, payload)`.
    pub async fn recv_from(&self) -> Result<(u32, Bytes)> {
        let frame = self.conn.read_datagram().await?;
        if frame.len() < ALIAS_LEN {
            bail!("short datagram frame");
        }
        let sender_alias = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
        Ok((sender_alias, frame.slice(ALIAS_LEN..)))
    }

    pub fn close(self) {
        self.conn.close(VarInt::from_u32(0), b"bye");
    }
}
