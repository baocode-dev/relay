//! Who may use the relay: the device key, proven by the relay handshake,
//! looked up in the bans, then the entitlements.

use std::{
    collections::{BTreeMap, HashMap, hash_map::Entry},
    path::Path,
    str::FromStr,
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use anyhow::{Context, Result};
use iroh_base::EndpointId;
use iroh_metrics::{Counter, Gauge, MetricsGroup};
use iroh_relay::server::{Access, AccessControl, ClientRequest, ConnectionId};
use serde::{Deserialize, Serialize};

use crate::{
    directory::unix_now,
    token::{TokenError, TokenVerifier},
};

/// The built-in tier name tracked separately in Prometheus gauges.
pub const STANDARD_TIER: &str = "standard";

/// What decides admission, swapped whole on every reload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rules {
    /// Tier of a device not in [entitled]; `None` denies it.
    pub default_tier: Option<String>,
    pub entitled: HashMap<EndpointId, String>,
    /// Device → why.
    pub banned: HashMap<EndpointId, String>,
}

pub enum Decision {
    Allow(String),
    Banned,
    NotEntitled,
    TokenDenied(TokenError),
}

impl Rules {
    pub fn decide(&self, id: &EndpointId) -> Decision {
        self.decide_with_token(id, None, None, 0)
    }

    /// Evaluates admission with strict deny-first ordering:
    /// 1. Ban list (`banned.txt` / remote bans) always wins even over a valid token.
    /// 2. If a Bearer token is presented and a verifier is configured, it must pass.
    /// 3. Otherwise falls back to local/remote entitlements and `default_tier`.
    pub fn decide_with_token(
        &self,
        id: &EndpointId,
        token: Option<&str>,
        verifier: Option<&TokenVerifier>,
        now: u64,
    ) -> Decision {
        if self.banned.contains_key(id) {
            return Decision::Banned;
        }
        if let (Some(token), Some(verifier)) = (token, verifier) {
            return match verifier.verify(token, id, now) {
                Ok(claims) => Decision::Allow(claims.tier),
                Err(err) => Decision::TokenDenied(err),
            };
        }
        match self.entitled.get(id).or(self.default_tier.as_ref()) {
            Some(tier) => Decision::Allow(tier.clone()),
            None => Decision::NotEntitled,
        }
    }
}

/// The entitlements file, and what the entitlements URL answers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entitlements {
    /// Device id (hex) → tier.
    pub endpoints: BTreeMap<String, String>,
    /// Device id (hex) → why. Only the URL's answer has these; the local
    /// list is banned.txt.
    pub banned: BTreeMap<String, String>,
}

impl Entitlements {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        serde_json::from_str(&text).with_context(|| format!("in {}", path.display()))
    }
}

/// Parses banned.txt: `<device id> [why]` a line, `#` comments.
pub fn parse_banned(text: &str) -> HashMap<EndpointId, String> {
    let mut banned = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        let mut words = line.splitn(2, char::is_whitespace);
        let Some(id) = words.next().filter(|id| !id.is_empty()) else {
            continue;
        };
        match EndpointId::from_str(id) {
            Ok(id) => {
                let why = words.next().unwrap_or("").trim();
                banned.insert(id, why.to_string());
            }
            Err(_) => tracing::warn!("banned list: not a device id: {id}"),
        }
    }
    banned
}

/// Device ids from [map]'s keys, the ones that parse.
pub fn ids<V: Clone>(map: &BTreeMap<String, V>) -> impl Iterator<Item = (EndpointId, V)> + '_ {
    map.iter()
        .filter_map(|(id, value)| match EndpointId::from_str(id) {
            Ok(id) => Some((id, value.clone())),
            Err(_) => {
                tracing::warn!("entitlements: not a device id: {id}");
                None
            }
        })
}

/// Counts with no identities in them.
#[derive(Debug, Default, MetricsGroup)]
#[metrics(name = "baocode_relay")]
pub struct GateMetrics {
    /// Connections admitted.
    pub admitted: Counter,
    /// Connections refused: device banned.
    pub denied_banned: Counter,
    /// Connections refused: no entitlement.
    pub denied_unentitled: Counter,
    /// Connections refused: relay is draining for shutdown.
    pub denied_draining: Counter,
    /// Tracked connections closed.
    pub disconnected: Counter,
    /// Connections dropped by a reload (a ban, an entitlement gone).
    pub kicked: Counter,
    /// Devices connected now.
    pub connected: Gauge,
    /// Live connections now (a device may briefly hold more than one).
    pub active_connections: Gauge,
    /// Devices connected now in the standard tier.
    pub connected_standard: Gauge,
    /// Devices connected now in another tier.
    pub connected_other: Gauge,
    /// 1 while the relay is draining for shutdown, 0 otherwise.
    pub draining: Gauge,
    /// Rules reloaded.
    pub reloads: Counter,
    /// Reloads that failed (the rules before them stand).
    pub reload_errors: Counter,
    /// Asks of the entitlements URL that failed (the cache stands).
    pub fetch_errors: Counter,
    /// Connections admitted via a verified stateless Bearer token.
    pub token_verified: Counter,
    /// Connections denied due to an invalid or expired Bearer token.
    pub token_denied: Counter,
}

/// The relay's [AccessControl].
#[derive(Debug, Clone)]
pub struct Gate(Arc<GateInner>);

#[derive(Debug)]
struct GateInner {
    rules: RwLock<Rules>,
    /// Who is connected now, and in which tier.
    connected: RwLock<HashMap<EndpointId, Connected>>,
    /// Lock-free O(1) counters maintained alongside `connected` to avoid
    /// scanning the entire map under the write lock on every connect/disconnect.
    connected_total: AtomicUsize,
    connected_standard: AtomicUsize,
    connected_other: AtomicUsize,
    active_connections: AtomicUsize,
    /// Set during graceful shutdown so new connections fail fast and shift to
    /// another relay.
    draining: AtomicBool,
    /// Optional offline verifier for stateless `bcr1` Bearer tokens.
    token_verifier: RwLock<Option<Arc<TokenVerifier>>>,
    metrics: Arc<GateMetrics>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnId {
    Real(ConnectionId),
    #[cfg(test)]
    Test(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnAuth {
    Entitlement,
    Token { exp: u64 },
}

#[derive(Debug)]
struct Connected {
    tier: String,
    connections: Vec<(ConnId, ConnAuth)>,
}

impl Gate {
    pub fn new(rules: Rules) -> Self {
        Self(Arc::new(GateInner {
            rules: RwLock::new(rules),
            connected: RwLock::new(HashMap::new()),
            connected_total: AtomicUsize::new(0),
            connected_standard: AtomicUsize::new(0),
            connected_other: AtomicUsize::new(0),
            active_connections: AtomicUsize::new(0),
            draining: AtomicBool::new(false),
            token_verifier: RwLock::new(None),
            metrics: Arc::default(),
        }))
    }

    /// Configures or clears the stateless Bearer token verifier.
    pub fn set_token_verifier(&self, verifier: Option<Arc<TokenVerifier>>) {
        *self
            .0
            .token_verifier
            .write()
            .unwrap_or_else(|e| e.into_inner()) = verifier;
    }

    /// Zero-copy check for whether [id] is currently on the ban list.
    pub fn is_banned(&self, id: &EndpointId) -> bool {
        self.0
            .rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .banned
            .contains_key(id)
    }

    /// Configured Bearer token clock skew tolerance (0 when no verifier is set).
    pub fn token_clock_skew_secs(&self) -> u64 {
        self.0
            .token_verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|v| v.clock_skew_secs())
            .unwrap_or(0)
    }

    /// Returns whether an already-connected peer (authenticated either via
    /// entitlements or via a Bearer token expiring at `token_exp`) remains
    /// admitted under the current rules and clock.
    pub fn is_peer_admitted(&self, id: &EndpointId, token_exp: Option<u64>) -> bool {
        let now = unix_now();
        let skew = self.token_clock_skew_secs();
        let rules = self.0.rules.read().unwrap_or_else(|e| e.into_inner());
        if rules.banned.contains_key(id) {
            return false;
        }
        if let Some(exp) = token_exp
            && now <= exp.saturating_add(skew)
        {
            return true;
        }
        matches!(rules.decide(id), Decision::Allow(_))
    }

    /// Evaluates admission for a non-HTTP peer (e.g. MASQUE QUIC Datagram
    /// relay) using the exact same deny-first rules and token verifier.
    /// Returns `(tier, token_exp)` when admitted.
    pub fn decide_peer(
        &self,
        id: &EndpointId,
        token: Option<&str>,
    ) -> Result<(String, Option<u64>), &'static str> {
        if self.is_draining() {
            self.0.metrics.denied_draining.inc();
            return Err("draining");
        }
        let verifier = self
            .0
            .token_verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let now = unix_now();
        let rules = self.0.rules.read().unwrap_or_else(|e| e.into_inner());
        if rules.banned.contains_key(id) {
            self.0.metrics.denied_banned.inc();
            return Err("banned");
        }
        if let (Some(token), Some(verifier)) = (token, verifier.as_deref()) {
            return match verifier.verify(token, id, now) {
                Ok(claims) => {
                    self.0.metrics.token_verified.inc();
                    self.0.metrics.admitted.inc();
                    Ok((claims.tier, Some(claims.exp)))
                }
                Err(_) => {
                    self.0.metrics.token_denied.inc();
                    Err("invalid token")
                }
            };
        }
        match rules.decide(id) {
            Decision::Allow(tier) => {
                self.0.metrics.admitted.inc();
                Ok((tier, None))
            }
            Decision::Banned => {
                self.0.metrics.denied_banned.inc();
                Err("banned")
            }
            Decision::NotEntitled => {
                self.0.metrics.denied_unentitled.inc();
                Err("not entitled")
            }
            Decision::TokenDenied(_) => {
                self.0.metrics.token_denied.inc();
                Err("invalid token")
            }
        }
    }

    pub fn metrics(&self) -> Arc<GateMetrics> {
        self.0.metrics.clone()
    }

    pub fn rules(&self) -> Rules {
        self.0
            .rules
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Marks the relay as draining (or normal again). While draining, new
    /// connections are refused with `"draining"` and the `baocode_relay_draining`
    /// gauge reads `1`.
    pub fn set_draining(&self, draining: bool) {
        self.0.draining.store(draining, Ordering::Release);
        self.0.metrics.draining.set(i64::from(draining));
    }

    /// Whether the relay is currently draining for shutdown.
    pub fn is_draining(&self) -> bool {
        self.0.draining.load(Ordering::Acquire)
    }

    /// Puts [rules] in force; answers the connected devices they no longer
    /// admit, for the caller to disconnect. Connections holding an unexpired
    /// Bearer token are kept unless banned.
    pub fn set_rules(&self, rules: Rules) -> Vec<EndpointId> {
        let now = unix_now();
        let skew = self.token_clock_skew_secs();
        // Rules, then connected, as in on_connect: no one admitted by the
        // old rules goes unseen by the new.
        let mut current = self.0.rules.write().unwrap_or_else(|e| e.into_inner());
        let out: Vec<EndpointId> = {
            let connected = self.0.connected.read().unwrap_or_else(|e| e.into_inner());
            connected
                .iter()
                .filter(|(id, entry)| {
                    if rules.banned.contains_key(*id) {
                        return true;
                    }
                    let has_live_token = entry.connections.iter().any(|(_, auth)| {
                        matches!(auth, ConnAuth::Token { exp } if now <= exp.saturating_add(skew))
                    });
                    if has_live_token {
                        return false;
                    }
                    !matches!(rules.decide(id), Decision::Allow(_))
                })
                .map(|(id, _)| *id)
                .collect()
        };
        *current = rules;
        drop(current);
        self.0.metrics.reloads.inc();
        self.0.metrics.kicked.inc_by(out.len() as u64);
        out
    }

    /// Number of unique connected devices (lock-free).
    pub fn connected(&self) -> usize {
        self.0.connected_total.load(Ordering::Relaxed)
    }

    /// Number of unique connected devices in the standard tier (lock-free).
    pub fn connected_standard(&self) -> usize {
        self.0.connected_standard.load(Ordering::Relaxed)
    }

    /// Number of unique connected devices in non-standard tiers (lock-free).
    pub fn connected_other(&self) -> usize {
        self.0.connected_other.load(Ordering::Relaxed)
    }

    /// Total live connections across all devices (lock-free).
    pub fn active_connections(&self) -> usize {
        self.0.active_connections.load(Ordering::Relaxed)
    }

    fn inc_tier(&self, tier: &str) {
        if tier == STANDARD_TIER {
            self.0.connected_standard.fetch_add(1, Ordering::Relaxed);
            self.0.metrics.connected_standard.inc();
        } else {
            self.0.connected_other.fetch_add(1, Ordering::Relaxed);
            self.0.metrics.connected_other.inc();
        }
    }

    fn dec_tier(&self, tier: &str) {
        if tier == STANDARD_TIER {
            self.0.connected_standard.fetch_sub(1, Ordering::Relaxed);
            self.0.metrics.connected_standard.dec();
        } else {
            self.0.connected_other.fetch_sub(1, Ordering::Relaxed);
            self.0.metrics.connected_other.dec();
        }
    }

    fn record_connect(&self, id: EndpointId, connection_id: ConnId, tier: String, auth: ConnAuth) {
        let mut connected = self.0.connected.write().unwrap_or_else(|e| e.into_inner());
        match connected.entry(id) {
            Entry::Vacant(slot) => {
                self.inc_tier(&tier);
                self.0.connected_total.fetch_add(1, Ordering::Relaxed);
                self.0.metrics.connected.inc();
                self.0.active_connections.fetch_add(1, Ordering::Relaxed);
                self.0.metrics.active_connections.inc();
                slot.insert(Connected {
                    tier,
                    connections: vec![(connection_id, auth)],
                });
            }
            Entry::Occupied(mut slot) => {
                let entry = slot.get_mut();
                if (entry.tier == STANDARD_TIER) != (tier == STANDARD_TIER) {
                    self.dec_tier(&entry.tier);
                    self.inc_tier(&tier);
                }
                entry.tier = tier;
                if let Some((_, existing_auth)) = entry
                    .connections
                    .iter_mut()
                    .find(|(cid, _)| *cid == connection_id)
                {
                    *existing_auth = auth;
                } else {
                    entry.connections.push((connection_id, auth));
                    self.0.active_connections.fetch_add(1, Ordering::Relaxed);
                    self.0.metrics.active_connections.inc();
                }
            }
        }
    }

    fn record_disconnect(&self, id: EndpointId, connection: ConnId) {
        let mut connected = self.0.connected.write().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = connected.get_mut(&id) {
            let before = entry.connections.len();
            entry.connections.retain(|(c, _)| *c != connection);
            if entry.connections.len() < before {
                self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
                self.0.metrics.active_connections.dec();
                self.0.metrics.disconnected.inc();
            }
            if entry.connections.is_empty()
                && let Some(removed) = connected.remove(&id)
            {
                self.dec_tier(&removed.tier);
                self.0.connected_total.fetch_sub(1, Ordering::Relaxed);
                self.0.metrics.connected.dec();
            }
        }
    }
}

impl AccessControl for Gate {
    async fn on_connect(&self, request: &ClientRequest) -> Access {
        if self.is_draining() {
            self.0.metrics.denied_draining.inc();
            return Access::Deny {
                reason: Some("draining".into()),
            };
        }
        let id = request.endpoint_id();
        let token = request.auth_token();
        let verifier = self
            .0
            .token_verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let now = unix_now();
        let rules = self.0.rules.read().unwrap_or_else(|e| e.into_inner());
        if rules.banned.contains_key(&id) {
            self.0.metrics.denied_banned.inc();
            return Access::Deny {
                reason: Some("banned".into()),
            };
        }
        let (tier, auth) =
            if let (Some(token), Some(verifier)) = (token.as_deref(), verifier.as_deref()) {
                match verifier.verify(token, &id, now) {
                    Ok(claims) => {
                        self.0.metrics.token_verified.inc();
                        (claims.tier, ConnAuth::Token { exp: claims.exp })
                    }
                    Err(_) => {
                        self.0.metrics.token_denied.inc();
                        return Access::Deny {
                            reason: Some("invalid token".into()),
                        };
                    }
                }
            } else {
                match rules.decide(&id) {
                    Decision::Allow(tier) => (tier, ConnAuth::Entitlement),
                    Decision::Banned => {
                        self.0.metrics.denied_banned.inc();
                        return Access::Deny {
                            reason: Some("banned".into()),
                        };
                    }
                    Decision::NotEntitled => {
                        self.0.metrics.denied_unentitled.inc();
                        return Access::Deny {
                            reason: Some("not entitled".into()),
                        };
                    }
                    Decision::TokenDenied(_) => {
                        self.0.metrics.token_denied.inc();
                        return Access::Deny {
                            reason: Some("invalid token".into()),
                        };
                    }
                }
            };
        self.0.metrics.admitted.inc();
        self.record_connect(id, ConnId::Real(request.connection_id()), tier, auth);
        Access::Allow
    }

    fn on_disconnect(&self, id: EndpointId, connection: ConnectionId) {
        self.record_disconnect(id, ConnId::Real(connection));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> EndpointId {
        iroh_base::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn bans_come_before_entitlements() {
        let mut rules = Rules {
            default_tier: Some("standard".into()),
            ..Rules::default()
        };
        rules.entitled.insert(id(1), "pro".into());
        rules.banned.insert(id(1), "spam".into());
        assert!(matches!(rules.decide(&id(1)), Decision::Banned));
        assert!(matches!(rules.decide(&id(2)), Decision::Allow(t) if t == "standard"));
        rules.default_tier = None;
        assert!(matches!(rules.decide(&id(2)), Decision::NotEntitled));
    }

    #[test]
    fn banned_always_beats_valid_bearer_token() {
        use crate::token::{TokenClaims, issue_token};

        let issuer = iroh_base::SecretKey::from_bytes(&[42u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("k1".into(), issuer.public());
        let verifier = TokenVerifier::new(keys, 60, Some("ap-east".into()));
        let now = 1_766_900_000;
        let banned_id = id(1);
        let ok_id = id(2);

        let token_for = |ep: EndpointId, iat: u64, exp: u64| {
            issue_token(
                &TokenClaims {
                    v: 1,
                    kid: "k1".into(),
                    endpoint_id: ep.to_string(),
                    tier: "pro".into(),
                    iat,
                    exp,
                    jti: "j1".into(),
                    regions: vec!["ap-east".into()],
                    bps: None,
                    burst: None,
                },
                &issuer,
            )
            .unwrap()
        };

        let mut rules = Rules {
            default_tier: None,
            ..Rules::default()
        };
        rules.banned.insert(banned_id, "abuse".into());

        // Even with a fresh, validly signed token, a banned device is denied.
        let valid_banned = token_for(banned_id, now - 10, now + 300);
        assert!(matches!(
            rules.decide_with_token(&banned_id, Some(&valid_banned), Some(&verifier), now),
            Decision::Banned
        ));

        // An unbanned device with a valid token is allowed with the token tier.
        let valid_ok = token_for(ok_id, now - 10, now + 300);
        assert!(matches!(
            rules.decide_with_token(&ok_id, Some(&valid_ok), Some(&verifier), now),
            Decision::Allow(tier) if tier == "pro"
        ));

        // An expired token is rejected even if default_tier would otherwise allow.
        rules.default_tier = Some("standard".into());
        let expired_ok = token_for(ok_id, now - 180, now - 120);
        assert!(matches!(
            rules.decide_with_token(&ok_id, Some(&expired_ok), Some(&verifier), now),
            Decision::TokenDenied(TokenError::Expired)
        ));
    }

    #[test]
    fn set_rules_preserves_unexpired_token_sessions_unless_banned() {
        let now = unix_now();
        let token_peer = id(1);
        let ent_peer = id(2);
        let gate = Gate::new(Rules {
            default_tier: Some("standard".into()),
            ..Rules::default()
        });
        gate.record_connect(
            token_peer,
            ConnId::Test(1),
            "pro".into(),
            ConnAuth::Token { exp: now + 300 },
        );
        gate.record_connect(
            ent_peer,
            ConnId::Test(2),
            "standard".into(),
            ConnAuth::Entitlement,
        );

        // Tightening default_tier to None kicks ent_peer but preserves token_peer.
        let kicked = gate.set_rules(Rules::default());
        assert_eq!(kicked, vec![ent_peer]);
        assert!(gate.is_peer_admitted(&token_peer, Some(now + 300)));
        assert!(!gate.is_peer_admitted(&ent_peer, None));
        gate.record_disconnect(ent_peer, ConnId::Test(2));

        // Banning token_peer kicks it immediately despite its unexpired token.
        let mut ban_rules = Rules::default();
        ban_rules.banned.insert(token_peer, "abuse".into());
        let kicked = gate.set_rules(ban_rules);
        assert_eq!(kicked, vec![token_peer]);
        assert!(!gate.is_peer_admitted(&token_peer, Some(now + 300)));
    }

    #[test]
    fn the_banned_list_reads() {
        let text = format!(
            "# who\n{} spam and more\n\n  {}  \nnot-an-id\n",
            id(1),
            id(2)
        );
        let banned = parse_banned(&text);
        assert_eq!(banned.len(), 2);
        assert_eq!(banned[&id(1)], "spam and more");
        assert_eq!(banned[&id(2)], "");
    }

    #[test]
    fn new_rules_name_whom_they_shut_out() {
        let gate = Gate::new(Rules {
            default_tier: Some("standard".into()),
            ..Rules::default()
        });
        gate.0.connected.write().unwrap().insert(
            id(1),
            Connected {
                tier: "standard".into(),
                connections: vec![],
            },
        );
        gate.inc_tier(STANDARD_TIER);
        gate.0.connected_total.fetch_add(1, Ordering::Relaxed);
        gate.0.metrics.connected.inc();
        assert_eq!(gate.connected(), 1);
        assert_eq!(gate.connected_standard(), 1);

        let mut rules = gate.rules();
        rules.banned.insert(id(1), String::new());
        assert_eq!(gate.set_rules(rules), vec![id(1)]);
        assert_eq!(gate.metrics().kicked.get(), 1);
    }

    #[test]
    fn atomic_tier_counters_track_transitions() {
        let gate = Gate::new(Rules::default());
        assert_eq!(gate.connected(), 0);
        assert_eq!(gate.connected_standard(), 0);
        assert_eq!(gate.connected_other(), 0);
        assert_eq!(gate.active_connections(), 0);

        gate.inc_tier("standard");
        gate.inc_tier("pro");
        gate.inc_tier("enterprise");
        assert_eq!(gate.connected_standard(), 1);
        assert_eq!(gate.connected_other(), 2);
        assert_eq!(gate.metrics().connected_standard.get(), 1);
        assert_eq!(gate.metrics().connected_other.get(), 2);

        gate.dec_tier("standard");
        gate.dec_tier("pro");
        assert_eq!(gate.connected_standard(), 0);
        assert_eq!(gate.connected_other(), 1);
        assert_eq!(gate.metrics().connected_standard.get(), 0);
        assert_eq!(gate.metrics().connected_other.get(), 1);
    }

    #[test]
    fn draining_flag_updates_state_and_gauge() {
        let gate = Gate::new(Rules {
            default_tier: Some("standard".into()),
            ..Rules::default()
        });
        assert!(!gate.is_draining());
        assert_eq!(gate.metrics().draining.get(), 0);

        gate.set_draining(true);
        assert!(gate.is_draining());
        assert_eq!(gate.metrics().draining.get(), 1);

        gate.set_draining(false);
        assert!(!gate.is_draining());
        assert_eq!(gate.metrics().draining.get(), 0);
    }

    #[test]
    fn record_connect_and_disconnect_handle_multi_conn_and_duplicates() {
        let gate = Gate::new(Rules::default());
        let a = id(1);
        let b = id(2);

        // Two distinct connections for the same device count as 1 device, 2 live conns.
        gate.record_connect(a, ConnId::Test(1), "standard".into(), ConnAuth::Entitlement);
        gate.record_connect(a, ConnId::Test(1), "standard".into(), ConnAuth::Entitlement); // duplicate conn id
        gate.record_connect(a, ConnId::Test(2), "pro".into(), ConnAuth::Entitlement); // tier switch to other
        assert_eq!(gate.connected(), 1);
        assert_eq!(gate.active_connections(), 2);
        assert_eq!(gate.connected_standard(), 0);
        assert_eq!(gate.connected_other(), 1);

        // Second device in standard tier.
        gate.record_connect(b, ConnId::Test(3), "standard".into(), ConnAuth::Entitlement);
        assert_eq!(gate.connected(), 2);
        assert_eq!(gate.active_connections(), 3);
        assert_eq!(gate.connected_standard(), 1);
        assert_eq!(gate.connected_other(), 1);

        // Unknown / duplicate disconnects are no-ops without underflow.
        gate.record_disconnect(a, ConnId::Test(99));
        assert_eq!(gate.connected(), 2);
        assert_eq!(gate.active_connections(), 3);
        assert_eq!(gate.metrics().disconnected.get(), 0);

        // Removing one of A's two connections keeps A connected.
        gate.record_disconnect(a, ConnId::Test(1));
        gate.record_disconnect(a, ConnId::Test(1)); // duplicate disconnect
        assert_eq!(gate.connected(), 2);
        assert_eq!(gate.active_connections(), 2);
        assert_eq!(gate.connected_other(), 1);
        assert_eq!(gate.metrics().disconnected.get(), 1);

        // Removing A's last connection decrements connected_other and connected_total.
        gate.record_disconnect(a, ConnId::Test(2));
        assert_eq!(gate.connected(), 1);
        assert_eq!(gate.active_connections(), 1);
        assert_eq!(gate.connected_standard(), 1);
        assert_eq!(gate.connected_other(), 0);
        assert_eq!(gate.metrics().disconnected.get(), 2);

        // Removing B leaves everything cleanly at zero.
        gate.record_disconnect(b, ConnId::Test(3));
        assert_eq!(gate.connected(), 0);
        assert_eq!(gate.active_connections(), 0);
        assert_eq!(gate.connected_standard(), 0);
        assert_eq!(gate.connected_other(), 0);
        assert_eq!(gate.metrics().disconnected.get(), 3);
    }
}
