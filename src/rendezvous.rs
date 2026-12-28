//! RAM-only, opaque-slot `/v1/rendezvous` mailbox for ephemeral encrypted
//! pairing envelopes (see `docs/relay-evolution-v3.md`).
//!
//! Security & privacy invariants:
//! - Slots are strictly 32 lowercase ASCII hex characters parsed into `[u8; 16]`.
//! - Payloads are never persisted to disk and never logged.
//! - Neither `slot` values nor client IP addresses are ever logged or exported
//!   in Prometheus metrics.
//! - `GET` performs atomic burn-on-read removal so each envelope is delivered
//!   at most once.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use iroh_metrics::{Counter, Gauge, MetricsGroup};
use tokio::sync::Notify;

/// Default hard cap on concurrent live slots (10_000 * 4 KiB <= ~40-50 MiB).
pub const DEFAULT_MAX_SLOTS: usize = 10_000;
/// Default maximum ciphertext payload length per slot.
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 4096;
/// Default slot TTL in seconds.
pub const DEFAULT_TTL_SECS: u64 = 180;
/// Default maximum long-poll wait in seconds.
pub const DEFAULT_MAX_WAIT_SECS: u64 = 30;
/// Default per-source-IP sliding window limit (requests per 60 s).
pub const DEFAULT_RATE_LIMIT_PER_IP_PER_MIN: usize = 60;
/// Default consecutive per-slot errors before temporary cooldown/burn.
pub const DEFAULT_SLOT_ABUSE_THRESHOLD: u32 = 3;
/// Default cooldown duration after hitting the slot abuse threshold.
pub const DEFAULT_SLOT_COOLDOWN_SECS: u64 = 60;

/// Maximum tracked IP buckets to keep limiter memory strictly bounded.
const MAX_RATE_LIMIT_IPS: usize = 100_000;
/// Maximum tracked per-slot abuse entries to keep memory strictly bounded.
const MAX_ABUSE_ENTRIES: usize = 50_000;
/// Sliding window duration for per-IP rate limiting.
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// Parsed 128-bit slot identifier. Custom `Debug` redacts contents.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SlotId([u8; 16]);

impl fmt::Debug for SlotId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SlotId(<redacted>)")
    }
}

impl SlotId {
    /// Parses a strict 32-character lowercase hexadecimal string.
    pub fn parse(raw: &str) -> Option<Self> {
        let bytes = raw.as_bytes();
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            let hi = lower_hex_nibble(bytes[i * 2])?;
            let lo = lower_hex_nibble(bytes[i * 2 + 1])?;
            out[i] = (hi << 4) | lo;
        }
        Some(Self(out))
    }
}

fn lower_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Runtime parameters for [`RendezvousStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RendezvousPolicy {
    pub max_slots: usize,
    pub max_payload_bytes: usize,
    pub ttl: Duration,
    pub max_wait: Duration,
    pub rate_limit_per_ip_per_min: usize,
    pub slot_abuse_threshold: u32,
    pub slot_cooldown: Duration,
}

impl Default for RendezvousPolicy {
    fn default() -> Self {
        Self {
            max_slots: DEFAULT_MAX_SLOTS,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            ttl: Duration::from_secs(DEFAULT_TTL_SECS),
            max_wait: Duration::from_secs(DEFAULT_MAX_WAIT_SECS),
            rate_limit_per_ip_per_min: DEFAULT_RATE_LIMIT_PER_IP_PER_MIN,
            slot_abuse_threshold: DEFAULT_SLOT_ABUSE_THRESHOLD,
            slot_cooldown: Duration::from_secs(DEFAULT_SLOT_COOLDOWN_SECS),
        }
    }
}

/// Zero-identity Prometheus metrics for `/v1/rendezvous`.
///
/// Exact exported names:
/// - `rendezvous_slots_active`
/// - `rendezvous_put_total`
/// - `rendezvous_get_hit_total`
/// - `rendezvous_get_miss_total`
/// - `rendezvous_expired_total`
/// - `rendezvous_rate_limited_total`
#[derive(Debug, Default, MetricsGroup)]
#[metrics(name = "rendezvous")]
pub struct RendezvousMetrics {
    /// Active non-expired slots currently stored in RAM.
    pub slots_active: Gauge,
    /// Successful PUT operations.
    pub put: Counter,
    /// Successful burn-on-read GET hits.
    pub get_hit: Counter,
    /// GET misses (absent, expired, or long-poll timeout).
    pub get_miss: Counter,
    /// Slots evicted due to TTL expiration.
    pub expired: Counter,
    /// Requests rejected by per-IP rate limiting or slot abuse cooldown.
    pub rate_limited: Counter,
}

/// Result of attempting to store a ciphertext envelope.
#[derive(Debug, PartialEq, Eq)]
pub enum PutOutcome {
    Created { expires_at: SystemTime },
    Conflict,
    PayloadTooLarge,
    Full,
    RateLimited,
}

/// Result of attempting to read (and burn) a ciphertext envelope.
#[derive(Debug, PartialEq, Eq)]
pub enum GetOutcome {
    Hit(Bytes),
    Miss,
    RateLimited,
}

/// Result of attempting to delete a ciphertext envelope.
#[derive(Debug, PartialEq, Eq)]
pub enum DeleteOutcome {
    Deleted,
    NotFound,
    RateLimited,
}

struct SlotEntry {
    payload: Bytes,
    expires_at: Instant,
}

impl fmt::Debug for SlotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlotEntry")
            .field("len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct AbuseState {
    consecutive_errors: u32,
    cooldown_until: Option<Instant>,
    last_seen: InstantWrapper,
}

#[derive(Debug)]
struct InstantWrapper(Instant);

impl Default for InstantWrapper {
    fn default() -> Self {
        Self(Instant::now())
    }
}

#[derive(Default)]
struct State {
    slots: HashMap<SlotId, SlotEntry>,
    waiters: HashMap<SlotId, Arc<Notify>>,
    ip_windows: HashMap<IpAddr, VecDeque<Instant>>,
    slot_abuse: HashMap<SlotId, AbuseState>,
}

/// Thread-safe, RAM-only rendezvous mailbox store.
#[derive(Clone)]
pub struct RendezvousStore {
    policy: Arc<RendezvousPolicy>,
    state: Arc<Mutex<State>>,
    metrics: Arc<RendezvousMetrics>,
}

impl fmt::Debug for RendezvousStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousStore")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl RendezvousStore {
    pub fn new(policy: RendezvousPolicy) -> Self {
        Self {
            policy: Arc::new(policy),
            state: Arc::new(Mutex::new(State::default())),
            metrics: Arc::new(RendezvousMetrics::default()),
        }
    }

    pub fn policy(&self) -> &RendezvousPolicy {
        &self.policy
    }

    pub fn metrics(&self) -> Arc<RendezvousMetrics> {
        self.metrics.clone()
    }

    /// Number of active slots currently tracked.
    pub fn active_slots(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .slots
            .len()
    }

    /// Removes expired slots, stale rate-limit windows, and expired cooldowns.
    /// Returns the number of expired slots removed.
    pub fn sweep_expired(&self) -> usize {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let expired = self.sweep_locked(&mut state, now);
        self.metrics.slots_active.set(state.slots.len() as i64);
        expired
    }

    fn sweep_locked(&self, state: &mut State, now: Instant) -> usize {
        let before = state.slots.len();
        state.slots.retain(|_, entry| entry.expires_at > now);
        let expired = before.saturating_sub(state.slots.len());
        if expired > 0 {
            self.metrics.expired.inc_by(expired as u64);
        }

        // Drop idle waiter notifies that no task references anymore.
        state
            .waiters
            .retain(|_, notify| Arc::strong_count(notify) > 1);

        // Prune expired IP sliding-window timestamps.
        let cutoff = now.checked_sub(RATE_WINDOW);
        state.ip_windows.retain(|_, q| {
            if let Some(cutoff) = cutoff {
                while let Some(&front) = q.front() {
                    if front <= cutoff {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
            }
            !q.is_empty()
        });

        // Prune expired slot abuse entries.
        let stale_cutoff = now.checked_sub(self.policy.ttl.max(self.policy.slot_cooldown));
        state.slot_abuse.retain(|_, abuse| {
            if let Some(until) = abuse.cooldown_until {
                until > now
            } else if let Some(cutoff) = stale_cutoff {
                abuse.last_seen.0 > cutoff
            } else {
                true
            }
        });

        expired
    }

    fn check_ip_rate_locked(&self, state: &mut State, ip: IpAddr, now: Instant) -> bool {
        let limit = self.policy.rate_limit_per_ip_per_min;
        if limit == 0 {
            return false;
        }
        if !state.ip_windows.contains_key(&ip) && state.ip_windows.len() >= MAX_RATE_LIMIT_IPS {
            // Best-effort sweep before failing closed on table exhaustion.
            let cutoff = now.checked_sub(RATE_WINDOW);
            state.ip_windows.retain(|_, q| {
                if let Some(cutoff) = cutoff {
                    while let Some(&front) = q.front() {
                        if front <= cutoff {
                            q.pop_front();
                        } else {
                            break;
                        }
                    }
                }
                !q.is_empty()
            });
            if state.ip_windows.len() >= MAX_RATE_LIMIT_IPS {
                return false;
            }
        }
        let window = state.ip_windows.entry(ip).or_default();
        if let Some(cutoff) = now.checked_sub(RATE_WINDOW) {
            while let Some(&front) = window.front() {
                if front <= cutoff {
                    window.pop_front();
                } else {
                    break;
                }
            }
        }
        if window.len() >= limit {
            return false;
        }
        window.push_back(now);
        true
    }

    fn is_slot_cooled_down_locked(state: &State, slot: SlotId, now: Instant) -> bool {
        state
            .slot_abuse
            .get(&slot)
            .and_then(|a| a.cooldown_until)
            .is_some_and(|until| until > now)
    }

    /// Records a slot error/abuse event. Returns `true` if the threshold was
    /// reached and the slot was placed in cooldown (and burned if present).
    fn record_slot_error_locked(&self, state: &mut State, slot: SlotId, now: Instant) -> bool {
        if self.policy.slot_abuse_threshold == 0 {
            return false;
        }
        if !state.slot_abuse.contains_key(&slot) && state.slot_abuse.len() >= MAX_ABUSE_ENTRIES {
            let stale_cutoff = now.checked_sub(self.policy.ttl.max(self.policy.slot_cooldown));
            state.slot_abuse.retain(|_, abuse| {
                if let Some(until) = abuse.cooldown_until {
                    until > now
                } else if let Some(cutoff) = stale_cutoff {
                    abuse.last_seen.0 > cutoff
                } else {
                    true
                }
            });
            if state.slot_abuse.len() >= MAX_ABUSE_ENTRIES {
                return false;
            }
        }
        let entry = state.slot_abuse.entry(slot).or_default();
        entry.last_seen = InstantWrapper(now);
        entry.consecutive_errors = entry.consecutive_errors.saturating_add(1);
        if entry.consecutive_errors >= self.policy.slot_abuse_threshold {
            entry.consecutive_errors = 0;
            entry.cooldown_until = Some(now + self.policy.slot_cooldown);
            // Burn active slot on repeated abuse/overwrite attempts.
            state.slots.remove(&slot);
            self.metrics.slots_active.set(state.slots.len() as i64);
            return true;
        }
        false
    }

    /// Stores a ciphertext payload in `slot`. Rejects overwrites, oversized
    /// payloads, full table, per-IP rate-limit hits, and cooled-down slots.
    pub fn put(&self, ip: IpAddr, slot: SlotId, payload: Bytes) -> PutOutcome {
        if payload.len() > self.policy.max_payload_bytes {
            return PutOutcome::PayloadTooLarge;
        }

        let now = Instant::now();
        let notify = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !self.check_ip_rate_locked(&mut state, ip, now) {
                self.metrics.rate_limited.inc();
                return PutOutcome::RateLimited;
            }
            if Self::is_slot_cooled_down_locked(&state, slot, now) {
                self.metrics.rate_limited.inc();
                return PutOutcome::RateLimited;
            }

            // Expire this slot lazily if needed.
            if let Some(existing) = state.slots.get(&slot) {
                if existing.expires_at > now {
                    let tripped = self.record_slot_error_locked(&mut state, slot, now);
                    if tripped {
                        self.metrics.rate_limited.inc();
                    }
                    return PutOutcome::Conflict;
                }
                state.slots.remove(&slot);
                self.metrics.expired.inc();
                self.metrics.slots_active.set(state.slots.len() as i64);
            }

            if state.slots.len() >= self.policy.max_slots {
                // Reclaim any expired slots before returning 503.
                self.sweep_locked(&mut state, now);
                if state.slots.len() >= self.policy.max_slots {
                    self.metrics.slots_active.set(state.slots.len() as i64);
                    return PutOutcome::Full;
                }
            }

            let expires_at = now + self.policy.ttl;
            state.slots.insert(
                slot,
                SlotEntry {
                    payload,
                    expires_at,
                },
            );
            state.slot_abuse.remove(&slot);
            self.metrics.put.inc();
            self.metrics.slots_active.set(state.slots.len() as i64);
            state.waiters.get(&slot).cloned()
        };

        if let Some(notify) = notify {
            notify.notify_waiters();
        }
        PutOutcome::Created {
            expires_at: SystemTime::now() + self.policy.ttl,
        }
    }

    /// Atomically reads and burns `slot`, optionally long-polling up to `wait`.
    pub async fn get(&self, ip: IpAddr, slot: SlotId, wait: Duration) -> GetOutcome {
        let clamped_wait = wait.min(self.policy.max_wait);
        let now = Instant::now();
        let notify = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !self.check_ip_rate_locked(&mut state, ip, now) {
                self.metrics.rate_limited.inc();
                return GetOutcome::RateLimited;
            }
            if Self::is_slot_cooled_down_locked(&state, slot, now) {
                self.metrics.rate_limited.inc();
                return GetOutcome::RateLimited;
            }
            if let Some(bytes) = self.take_live_locked(&mut state, slot, now) {
                return GetOutcome::Hit(bytes);
            }
            if clamped_wait.is_zero() {
                let tripped = self.record_slot_error_locked(&mut state, slot, now);
                self.metrics.get_miss.inc();
                if tripped {
                    self.metrics.rate_limited.inc();
                }
                return GetOutcome::Miss;
            }
            state
                .waiters
                .entry(slot)
                .or_insert_with(|| Arc::new(Notify::new()))
                .clone()
        };

        let deadline = tokio::time::Instant::now() + clamped_wait;
        loop {
            let notified = notify.notified();
            // Re-check after creating the Notified future to avoid lost wakeups.
            {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let check_now = Instant::now();
                if Self::is_slot_cooled_down_locked(&state, slot, check_now) {
                    self.metrics.rate_limited.inc();
                    return GetOutcome::RateLimited;
                }
                if let Some(bytes) = self.take_live_locked(&mut state, slot, check_now) {
                    return GetOutcome::Hit(bytes);
                }
            }

            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            if tokio::time::timeout(remaining, notified).await.is_err() {
                break;
            }
        }

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let final_now = Instant::now();
        if let Some(bytes) = self.take_live_locked(&mut state, slot, final_now) {
            return GetOutcome::Hit(bytes);
        }
        let tripped = self.record_slot_error_locked(&mut state, slot, final_now);
        self.metrics.get_miss.inc();
        if tripped {
            self.metrics.rate_limited.inc();
        }
        // Clean up waiter entry when nobody else holds it.
        if let Some(entry) = state.waiters.get(&slot)
            && Arc::strong_count(entry) <= 2
        {
            state.waiters.remove(&slot);
        }
        GetOutcome::Miss
    }

    fn take_live_locked(&self, state: &mut State, slot: SlotId, now: Instant) -> Option<Bytes> {
        let entry = state.slots.remove(&slot)?;
        if entry.expires_at > now {
            state.slot_abuse.remove(&slot);
            self.metrics.get_hit.inc();
            self.metrics.slots_active.set(state.slots.len() as i64);
            Some(entry.payload)
        } else {
            self.metrics.expired.inc();
            self.metrics.slots_active.set(state.slots.len() as i64);
            None
        }
    }

    /// Explicitly removes a slot (idempotent).
    pub fn delete(&self, ip: IpAddr, slot: SlotId) -> DeleteOutcome {
        let now = Instant::now();
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !self.check_ip_rate_locked(&mut state, ip, now) {
            self.metrics.rate_limited.inc();
            return DeleteOutcome::RateLimited;
        }
        let removed = state.slots.remove(&slot);
        self.metrics.slots_active.set(state.slots.len() as i64);
        match removed {
            Some(entry) if entry.expires_at > now => DeleteOutcome::Deleted,
            Some(_) => {
                self.metrics.expired.inc();
                DeleteOutcome::NotFound
            }
            None => DeleteOutcome::NotFound,
        }
    }

    /// Handles an HTTP request targeting `/v1/rendezvous`.
    /// Never logs query parameters, slot identifiers, client IPs, or payloads.
    pub async fn handle_http(&self, req: Request<Incoming>, peer_ip: IpAddr) -> Response<Bytes> {
        let query = req.uri().query().unwrap_or("");
        let Some(slot) = parse_query_param(query, "slot").and_then(SlotId::parse) else {
            return plain_response(StatusCode::BAD_REQUEST, "invalid slot");
        };

        match *req.method() {
            Method::PUT => {
                if let Some(cl) = req
                    .headers()
                    .get(header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse::<usize>().ok())
                    && cl > self.policy.max_payload_bytes
                {
                    return plain_response(StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
                }
                let limited = Limited::new(req.into_body(), self.policy.max_payload_bytes);
                let payload = match limited.collect().await {
                    Ok(collected) => collected.to_bytes(),
                    Err(_) => {
                        return plain_response(StatusCode::PAYLOAD_TOO_LARGE, "payload too large");
                    }
                };
                match self.put(peer_ip, slot, payload) {
                    PutOutcome::Created { expires_at } => {
                        let mut res = Response::new(Bytes::new());
                        *res.status_mut() = StatusCode::CREATED;
                        if let Ok(val) = HeaderValue::from_str(&httpdate::fmt_http_date(expires_at))
                        {
                            res.headers_mut().insert(header::EXPIRES, val);
                        }
                        res.headers_mut()
                            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        res
                    }
                    PutOutcome::Conflict => plain_response(StatusCode::CONFLICT, "slot occupied"),
                    PutOutcome::PayloadTooLarge => {
                        plain_response(StatusCode::PAYLOAD_TOO_LARGE, "payload too large")
                    }
                    PutOutcome::Full => {
                        plain_response(StatusCode::SERVICE_UNAVAILABLE, "mailbox full")
                    }
                    PutOutcome::RateLimited => too_many_requests(),
                }
            }
            Method::GET => {
                let wait_secs = match parse_query_param(query, "wait") {
                    None => 0u64,
                    Some(raw) => match raw.parse::<u64>() {
                        Ok(secs) if secs <= self.policy.max_wait.as_secs() => secs,
                        _ => return plain_response(StatusCode::BAD_REQUEST, "invalid wait"),
                    },
                };
                match self
                    .get(peer_ip, slot, Duration::from_secs(wait_secs))
                    .await
                {
                    GetOutcome::Hit(payload) => {
                        let mut res = Response::new(payload);
                        *res.status_mut() = StatusCode::OK;
                        res.headers_mut().insert(
                            header::CONTENT_TYPE,
                            HeaderValue::from_static("application/octet-stream"),
                        );
                        res.headers_mut()
                            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                        res
                    }
                    GetOutcome::Miss => plain_response(StatusCode::NOT_FOUND, "not found"),
                    GetOutcome::RateLimited => too_many_requests(),
                }
            }
            Method::DELETE => match self.delete(peer_ip, slot) {
                DeleteOutcome::Deleted | DeleteOutcome::NotFound => {
                    let mut res = Response::new(Bytes::new());
                    *res.status_mut() = StatusCode::NO_CONTENT;
                    res.headers_mut()
                        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                    res
                }
                DeleteOutcome::RateLimited => too_many_requests(),
            },
            _ => {
                let mut res = plain_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
                res.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("PUT, GET, DELETE"));
                res
            }
        }
    }
}

/// Converts a `Response<Bytes>` into a `hyper` `Full<Bytes>` response.
pub fn into_full_response(res: Response<Bytes>) -> Response<Full<Bytes>> {
    let (parts, body) = res.into_parts();
    Response::from_parts(parts, Full::new(body))
}

fn plain_response(status: StatusCode, msg: &'static str) -> Response<Bytes> {
    let mut res = Response::new(Bytes::from_static(msg.as_bytes()));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn too_many_requests() -> Response<Bytes> {
    let mut res = plain_response(StatusCode::TOO_MANY_REQUESTS, "rate limited");
    res.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    res
}

fn parse_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([127, 0, 0, n])
    }

    fn slot(n: u8) -> SlotId {
        let hex = format!("{n:02x}").repeat(16);
        SlotId::parse(&hex).unwrap()
    }

    #[test]
    fn slot_validation_rejects_bad_hex() {
        assert!(SlotId::parse("0123456789abcdef0123456789abcdef").is_some());
        assert!(SlotId::parse("0123456789ABCDEF0123456789abcdef").is_none());
        assert!(SlotId::parse("short").is_none());
        assert!(SlotId::parse("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz").is_none());
        // Debug never exposes the slot hex.
        let s = slot(0xab);
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("abab"));
        assert!(dbg.contains("redacted"));
    }

    #[tokio::test]
    async fn put_burn_on_read_conflict_and_delete() {
        let store = RendezvousStore::new(RendezvousPolicy::default());
        let s = slot(1);
        let payload = Bytes::from_static(b"ciphertext-123");

        assert!(matches!(
            store.put(ip(1), s, payload.clone()),
            PutOutcome::Created { .. }
        ));
        assert_eq!(store.active_slots(), 1);
        // Overwrite rejected with Conflict.
        assert_eq!(store.put(ip(1), s, payload.clone()), PutOutcome::Conflict);

        // First GET burns the slot.
        assert_eq!(
            store.get(ip(2), s, Duration::ZERO).await,
            GetOutcome::Hit(payload)
        );
        assert_eq!(store.active_slots(), 0);
        // Second GET misses.
        assert_eq!(store.get(ip(2), s, Duration::ZERO).await, GetOutcome::Miss);

        // Explicit delete wipes an active slot.
        assert!(matches!(
            store.put(ip(1), s, Bytes::from_static(b"to-wipe")),
            PutOutcome::Created { .. }
        ));
        assert_eq!(store.delete(ip(1), s), DeleteOutcome::Deleted);
        assert_eq!(store.delete(ip(1), s), DeleteOutcome::NotFound);
        assert_eq!(store.active_slots(), 0);
    }

    #[tokio::test]
    async fn long_poll_wakes_on_put_and_only_one_reader_wins() {
        let store = RendezvousStore::new(RendezvousPolicy::default());
        let s = slot(2);
        let store_a = store.clone();
        let store_b = store.clone();
        let reader_a =
            tokio::spawn(async move { store_a.get(ip(1), s, Duration::from_secs(5)).await });
        let reader_b =
            tokio::spawn(async move { store_b.get(ip(2), s, Duration::from_secs(5)).await });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let payload = Bytes::from_static(b"wake-payload");
        assert!(matches!(
            store.put(ip(3), s, payload.clone()),
            PutOutcome::Created { .. }
        ));

        let (ra, rb) = tokio::join!(reader_a, reader_b);
        let results = [ra.unwrap(), rb.unwrap()];
        let hits = results
            .iter()
            .filter(|r| matches!(r, GetOutcome::Hit(b) if b == &payload))
            .count();
        assert_eq!(hits, 1, "burn-on-read must deliver to exactly one waiter");
        assert_eq!(store.metrics().get_hit.get(), 1);
    }

    #[tokio::test]
    async fn ttl_expiry_and_capacity_full() {
        let store = RendezvousStore::new(RendezvousPolicy {
            max_slots: 2,
            max_payload_bytes: 16,
            ttl: Duration::from_millis(60),
            ..RendezvousPolicy::default()
        });
        assert_eq!(
            store.put(ip(1), slot(1), Bytes::from(vec![0u8; 17])),
            PutOutcome::PayloadTooLarge
        );
        assert!(matches!(
            store.put(ip(1), slot(1), Bytes::from_static(b"a")),
            PutOutcome::Created { .. }
        ));
        assert!(matches!(
            store.put(ip(1), slot(2), Bytes::from_static(b"b")),
            PutOutcome::Created { .. }
        ));
        assert_eq!(
            store.put(ip(1), slot(3), Bytes::from_static(b"c")),
            PutOutcome::Full
        );

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(store.sweep_expired(), 2);
        assert_eq!(store.active_slots(), 0);
        assert_eq!(store.metrics().expired.get(), 2);
        assert_eq!(store.metrics().slots_active.get(), 0);
        assert!(matches!(
            store.put(ip(1), slot(3), Bytes::from_static(b"c")),
            PutOutcome::Created { .. }
        ));
    }

    #[tokio::test]
    async fn rate_limit_and_three_error_abuse_protection() {
        let store = RendezvousStore::new(RendezvousPolicy {
            rate_limit_per_ip_per_min: 3,
            slot_abuse_threshold: 3,
            slot_cooldown: Duration::from_secs(30),
            ..RendezvousPolicy::default()
        });
        let s = slot(9);
        assert_eq!(store.get(ip(1), s, Duration::ZERO).await, GetOutcome::Miss);
        assert_eq!(store.get(ip(1), s, Duration::ZERO).await, GetOutcome::Miss);
        assert_eq!(store.get(ip(1), s, Duration::ZERO).await, GetOutcome::Miss);
        // 4th request from same IP hits sliding window limit.
        assert_eq!(
            store.get(ip(1), slot(10), Duration::ZERO).await,
            GetOutcome::RateLimited
        );
        // Different IP querying the abused slot hits cooldown.
        assert_eq!(
            store.get(ip(2), s, Duration::ZERO).await,
            GetOutcome::RateLimited
        );
        assert!(store.metrics().rate_limited.get() >= 2);
    }

    #[test]
    fn repeated_put_conflicts_burn_slot_and_cool_down() {
        let store = RendezvousStore::new(RendezvousPolicy {
            rate_limit_per_ip_per_min: 20,
            slot_abuse_threshold: 3,
            slot_cooldown: Duration::from_secs(30),
            ..RendezvousPolicy::default()
        });
        let s = slot(7);
        assert!(matches!(
            store.put(ip(1), s, Bytes::from_static(b"orig")),
            PutOutcome::Created { .. }
        ));
        assert_eq!(
            store.put(ip(2), s, Bytes::from_static(b"x")),
            PutOutcome::Conflict
        );
        assert_eq!(
            store.put(ip(2), s, Bytes::from_static(b"x")),
            PutOutcome::Conflict
        );
        assert_eq!(
            store.put(ip(2), s, Bytes::from_static(b"x")),
            PutOutcome::Conflict
        );
        // Slot was burned and cooled down on the 3rd conflict.
        assert_eq!(store.active_slots(), 0);
        assert_eq!(
            store.put(ip(3), s, Bytes::from_static(b"y")),
            PutOutcome::RateLimited
        );
    }
}
