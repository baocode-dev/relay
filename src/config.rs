//! The configuration file (TOML). Every field has a default, so `--dev`
//! runs with none.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use iroh_relay::server::ClientRateLimit;
use serde::Deserialize;

use crate::{
    directory::DirectoryVerifier,
    masque_relay::DEFAULT_MAX_DATAGRAM_PAYLOAD,
    rendezvous::{
        DEFAULT_MAX_PAYLOAD_BYTES, DEFAULT_MAX_SLOTS, DEFAULT_MAX_WAIT_SECS,
        DEFAULT_RATE_LIMIT_PER_IP_PER_MIN, DEFAULT_SLOT_ABUSE_THRESHOLD,
        DEFAULT_SLOT_COOLDOWN_SECS, DEFAULT_TTL_SECS, RendezvousPolicy,
    },
    token::{DEFAULT_CLOCK_SKEW_SECS, TokenVerifier},
};

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// The relay's domain, e.g. `relay.example.com`: what the
    /// certificate is for.
    pub hostname: String,
    pub bind: Bind,
    /// No TLS when absent: only for `--dev` and tests.
    pub tls: Option<Tls>,
    pub limits: Limits,
    /// Limits by entitlement tier. Not enforced one by one yet (iroh-relay
    /// limits every connection the same; see docs/operations.md): until
    /// then `limits` applies to all.
    pub tiers: BTreeMap<String, Limits>,
    pub access: AccessFiles,
    /// QUIC address discovery (UDP), which hole punching needs. Needs TLS.
    pub quic: bool,
    pub metrics: bool,
    /// A reverse proxy (Caddy, say) ends TLS for the relay and passes it on
    /// to `bind.http`: the relay answers there in plain HTTP and `https` is
    /// not bound. `tls` (files, the proxy's certificate) is then for QUIC
    /// alone.
    pub behind_proxy: bool,
    /// Grace period in seconds to stay in draining mode after SIGTERM
    /// (refusing new connections while existing devices disconnect or shift
    /// away). `0` shuts down immediately after marking draining.
    pub shutdown_drain_secs: u64,
    /// Optional RAM-only `/v1/rendezvous` short-code mailbox.
    pub rendezvous: RendezvousConfig,
    /// Optional Ed25519-signed relay directory (`GET /v1/relays`).
    pub directory: DirectoryConfig,
    /// Optional stateless short-lived Bearer token verification.
    pub tokens: TokensConfig,
    /// Optional UDP/QUIC Datagram relay plane.
    pub masque: MasqueConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hostname: String::new(),
            bind: Bind::default(),
            tls: None,
            limits: Limits::default(),
            tiers: BTreeMap::new(),
            access: AccessFiles::default(),
            quic: true,
            metrics: true,
            behind_proxy: false,
            shutdown_drain_secs: 0,
            rendezvous: RendezvousConfig::default(),
            directory: DirectoryConfig::default(),
            tokens: TokensConfig::default(),
            masque: MasqueConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Bind {
    /// Plain HTTP: ACME challenges and captive portal probes, or the relay
    /// itself without TLS.
    pub http: SocketAddr,
    pub https: SocketAddr,
    pub quic: SocketAddr,
    /// Prometheus; keep it on loopback.
    pub metrics: SocketAddr,
}

impl Default for Bind {
    fn default() -> Self {
        Self {
            http: "[::]:80".parse().unwrap(),
            https: "[::]:443".parse().unwrap(),
            quic: "[::]:7842".parse().unwrap(),
            metrics: "127.0.0.1:9090".parse().unwrap(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum Tls {
    /// Let's Encrypt, certificates kept in `dir`.
    Letsencrypt {
        contact: String,
        #[serde(default = "default_cert_dir")]
        dir: PathBuf,
        /// Let's Encrypt's staging directory, for trying a setup out.
        #[serde(default)]
        staging: bool,
    },
    /// PEM files, read again when they change (certbot, a load balancer's
    /// renewals...).
    Files { cert: PathBuf, key: PathBuf },
}

fn default_cert_dir() -> PathBuf {
    PathBuf::from("/var/lib/baocode-relay/certs")
}

/// A token bucket on what each connection sends the relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Sustained bytes a second; 0 is no limit.
    pub bytes_per_second: u32,
    /// Bytes at once over that.
    pub burst_bytes: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            bytes_per_second: 4 << 20,
            burst_bytes: 16 << 20,
        }
    }
}

impl Limits {
    pub fn check(self) -> Result<()> {
        if self.bytes_per_second == 0 && self.burst_bytes != 0 {
            bail!("burst_bytes needs bytes_per_second");
        }
        Ok(())
    }

    pub fn rate_limit(self) -> Option<ClientRateLimit> {
        let mut limit = ClientRateLimit::new(NonZeroU32::new(self.bytes_per_second)?);
        limit.max_burst_bytes = NonZeroU32::new(self.burst_bytes);
        Some(limit)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessFiles {
    /// The tier of a device not in the entitlements; empty denies it.
    pub default_tier: String,
    /// `{"endpoints": {"<id>": "<tier>"}}`, read again when it changes.
    pub entitlements: Option<PathBuf>,
    /// Where newer entitlements come from (an account service, later): the
    /// same shape, plus `banned`. Never needed to admit anyone: when it
    /// cannot be reached the last copy fetched, kept in `cache`, stands.
    pub entitlements_url: Option<String>,
    pub entitlements_token: Option<String>,
    pub cache: Option<PathBuf>,
    /// One device id a line, then optionally why; `#` starts a comment.
    pub banned: Option<PathBuf>,
    /// How often files are looked at again, in seconds.
    pub reload_secs: u64,
    /// How often the URL is asked again, in seconds.
    pub refresh_secs: u64,
}

impl Default for AccessFiles {
    fn default() -> Self {
        Self {
            default_tier: "standard".into(),
            entitlements: None,
            entitlements_url: None,
            entitlements_token: None,
            cache: None,
            banned: None,
            reload_secs: 5,
            refresh_secs: 300,
        }
    }
}

/// Optional configuration for the RAM-only `/v1/rendezvous` mailbox.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RendezvousConfig {
    pub enabled: bool,
    /// HTTP bind address serving `/v1/rendezvous`. Sharing the same address
    /// as `[directory].bind` automatically merges both routes on one listener.
    pub bind: SocketAddr,
    pub max_slots: usize,
    pub max_payload_bytes: usize,
    pub ttl_secs: u64,
    pub max_wait_secs: u64,
    pub rate_limit_per_ip_per_min: usize,
    pub slot_abuse_threshold: u32,
    pub slot_cooldown_secs: u64,
}

impl Default for RendezvousConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "127.0.0.1:3341".parse().unwrap(),
            max_slots: DEFAULT_MAX_SLOTS,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            ttl_secs: DEFAULT_TTL_SECS,
            max_wait_secs: DEFAULT_MAX_WAIT_SECS,
            rate_limit_per_ip_per_min: DEFAULT_RATE_LIMIT_PER_IP_PER_MIN,
            slot_abuse_threshold: DEFAULT_SLOT_ABUSE_THRESHOLD,
            slot_cooldown_secs: DEFAULT_SLOT_COOLDOWN_SECS,
        }
    }
}

impl RendezvousConfig {
    pub fn policy(&self) -> RendezvousPolicy {
        RendezvousPolicy {
            max_slots: self.max_slots,
            max_payload_bytes: self.max_payload_bytes,
            ttl: Duration::from_secs(self.ttl_secs),
            max_wait: Duration::from_secs(self.max_wait_secs),
            rate_limit_per_ip_per_min: self.rate_limit_per_ip_per_min,
            slot_abuse_threshold: self.slot_abuse_threshold,
            slot_cooldown: Duration::from_secs(self.slot_cooldown_secs),
            ..RendezvousPolicy::default()
        }
    }

    fn check(&self) -> Result<()> {
        if self.max_slots == 0 {
            bail!("max_slots must be > 0");
        }
        if self.max_payload_bytes == 0 || self.max_payload_bytes > 65_536 {
            bail!("max_payload_bytes must be within 1..=65536");
        }
        if self.ttl_secs == 0 {
            bail!("ttl_secs must be > 0");
        }
        if self.max_wait_secs > 60 {
            bail!("max_wait_secs must be <= 60");
        }
        if self.rate_limit_per_ip_per_min == 0 {
            bail!("rate_limit_per_ip_per_min must be > 0");
        }
        if self.slot_abuse_threshold == 0 {
            bail!("slot_abuse_threshold must be > 0");
        }
        Ok(())
    }
}

/// Optional configuration for the signed relay directory (`GET /v1/relays`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DirectoryConfig {
    pub enabled: bool,
    /// HTTP bind address serving `GET /v1/relays`. Sharing the same address
    /// as `[rendezvous].bind` automatically merges both routes on one listener.
    pub bind: SocketAddr,
    /// Path to the signed JSON manifest file (hot-reloaded periodically).
    pub file: Option<PathBuf>,
    /// Pinned Ed25519 public keys (`key_id` -> 64-hex public key).
    pub public_keys: BTreeMap<String, String>,
    /// Initial monotonic anti-rollback floor.
    pub min_version: u64,
    /// Seconds between directory file reloads.
    pub reload_secs: u64,
    /// Allow serving a previously valid manifest after `expires_at`.
    pub allow_expired: bool,
}

impl Default for DirectoryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "127.0.0.1:3341".parse().unwrap(),
            file: None,
            public_keys: BTreeMap::new(),
            min_version: 0,
            reload_secs: 30,
            allow_expired: false,
        }
    }
}

impl DirectoryConfig {
    fn check(&self) -> Result<()> {
        if self.enabled {
            if self.public_keys.is_empty() {
                bail!("public_keys cannot be empty when [directory] is enabled");
            }
            DirectoryVerifier::parse_keys(&self.public_keys)?;
        }
        Ok(())
    }
}

/// Optional configuration for stateless short-lived `bcr1` Bearer tokens.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokensConfig {
    pub enabled: bool,
    /// Pinned Ed25519 public keys (`kid` -> 64-hex public key).
    pub public_keys: BTreeMap<String, String>,
    /// Clock skew tolerance in seconds.
    pub clock_skew_secs: u64,
    /// Optional relay region checked against each token's `regions` claim.
    pub region: Option<String>,
}

impl Default for TokensConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            public_keys: BTreeMap::new(),
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            region: None,
        }
    }
}

impl TokensConfig {
    fn check(&self) -> Result<()> {
        if self.enabled {
            if self.public_keys.is_empty() {
                bail!("public_keys cannot be empty when [tokens] is enabled");
            }
            TokenVerifier::parse_keys(&self.public_keys)?;
        }
        Ok(())
    }
}

/// Optional configuration for the UDP/QUIC Datagram relay plane.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MasqueConfig {
    pub enabled: bool,
    /// UDP socket address for the QUIC Datagram relay.
    pub bind: SocketAddr,
    /// Maximum relayed inner payload length (excluding 4-byte alias header).
    pub max_datagram_payload: usize,
    pub max_sessions: usize,
    pub idle_timeout_secs: u64,
    pub keep_alive_secs: u64,
}

impl Default for MasqueConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bind: "[::]:4433".parse().unwrap(),
            max_datagram_payload: DEFAULT_MAX_DATAGRAM_PAYLOAD,
            max_sessions: 10_000,
            idle_timeout_secs: 30,
            keep_alive_secs: 10,
        }
    }
}

impl MasqueConfig {
    fn check(&self, tls: Option<&Tls>) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        match tls {
            Some(Tls::Files { .. }) => {}
            Some(Tls::Letsencrypt { .. }) | None => {
                bail!("masque needs tls (mode = \"files\")");
            }
        }
        if !(64..=1400).contains(&self.max_datagram_payload) {
            bail!("max_datagram_payload must be within 64..=1400");
        }
        if self.max_sessions == 0 {
            bail!("max_sessions must be > 0");
        }
        if self.idle_timeout_secs == 0 {
            bail!("idle_timeout_secs must be > 0");
        }
        if self.keep_alive_secs == 0 || self.keep_alive_secs >= self.idle_timeout_secs {
            bail!("keep_alive_secs must be > 0 and < idle_timeout_secs");
        }
        Ok(())
    }
}

impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("in {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text)?;
        config.check()?;
        Ok(config)
    }

    /// The setup for `--dev`: plain HTTP on [port], everyone admitted.
    pub fn dev(port: u16) -> Self {
        Self {
            bind: Bind {
                http: SocketAddr::from(([127, 0, 0, 1], port)),
                ..Bind::default()
            },
            quic: false,
            metrics: false,
            ..Self::default()
        }
    }

    /// Effective [Limits] for [tier], falling back to the global `[limits]`
    /// when no tier-specific override is configured.
    ///
    /// Note: per-tier enforcement requires the planned M3 `iroh-relay` patch
    /// (see `docs/relay-evolution-v3.md`). Until then, callers enforcing limits
    /// against `iroh-relay 1.4.1` apply `self.limits` globally.
    pub fn limits_for_tier(&self, tier: &str) -> Limits {
        self.tiers.get(tier).copied().unwrap_or(self.limits)
    }

    /// Converted [ClientRateLimit] for [tier], falling back to `[limits]`.
    pub fn rate_limit_for_tier(&self, tier: &str) -> Option<ClientRateLimit> {
        self.limits_for_tier(tier).rate_limit()
    }

    /// Returns tier names whose configured limits differ from global `[limits]`.
    pub fn unenforced_tiers(&self) -> Vec<&str> {
        self.tiers
            .iter()
            .filter(|(_, limits)| **limits != self.limits)
            .map(|(tier, _)| tier.as_str())
            .collect()
    }

    fn check(&self) -> Result<()> {
        if self.quic && self.tls.is_none() {
            bail!("quic needs tls");
        }
        if let Some(Tls::Letsencrypt { .. }) = self.tls
            && self.hostname.is_empty()
        {
            bail!("letsencrypt needs a hostname");
        }
        if self.behind_proxy && matches!(self.tls, Some(Tls::Letsencrypt { .. })) {
            bail!("behind_proxy: the proxy gets the certificate; give it to the relay as files");
        }
        self.limits.check().context("in [limits]")?;
        for (tier, limits) in &self.tiers {
            if tier.trim().is_empty() {
                bail!("tier name cannot be empty");
            }
            limits
                .check()
                .with_context(|| format!("in [tiers.{tier}]"))?;
        }
        self.rendezvous.check().context("in [rendezvous]")?;
        self.directory.check().context("in [directory]")?;
        self.tokens.check().context("in [tokens]")?;
        self.masque
            .check(self.tls.as_ref())
            .context("in [masque]")?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_file_reads() {
        let config = Config::parse(
            r#"
            hostname = "relay.example.com"
            [bind]
            metrics = "127.0.0.1:9100"
            [tls]
            mode = "letsencrypt"
            contact = "ops@example.com"
            [limits]
            bytes_per_second = 1000
            burst_bytes = 2000
            [tiers.pro]
            bytes_per_second = 9000
            [access]
            banned = "/etc/baocode-relay/banned.txt"
            "#,
        )
        .unwrap();
        assert_eq!(config.bind.metrics.port(), 9100);
        assert_eq!(config.bind.https.port(), 443);
        assert_eq!(
            config.limits.rate_limit().unwrap().bytes_per_second.get(),
            1000
        );
        assert_eq!(config.tiers["pro"].bytes_per_second, 9000);
        assert_eq!(config.access.default_tier, "standard");
        assert!(matches!(
            config.tls,
            Some(Tls::Letsencrypt { staging: false, .. })
        ));
    }

    #[test]
    fn no_limit_is_none() {
        let limits = Limits {
            bytes_per_second: 0,
            burst_bytes: 0,
        };
        assert!(limits.rate_limit().is_none());
    }

    #[test]
    fn mistakes_are_told() {
        assert!(Config::parse("quic = true").is_err());
        assert!(Config::parse("[tls]\nmode = \"letsencrypt\"\ncontact = \"a\"").is_err());
        assert!(Config::parse("typo = 1").is_err());
        assert!(
            Config::parse(
                "hostname = \"a\"\nbehind_proxy = true\n[tls]\nmode = \"letsencrypt\"\ncontact = \"a\""
            )
            .is_err()
        );
        assert!(
            Config::parse("quic = false\n[limits]\nbytes_per_second = 0\nburst_bytes = 100")
                .unwrap_err()
                .to_string()
                .contains("[limits]")
        );
        assert!(
            Config::parse("quic = false\n[tiers.pro]\nbytes_per_second = 0\nburst_bytes = 100")
                .unwrap_err()
                .to_string()
                .contains("[tiers.pro]")
        );
        assert!(
            Config::parse("quic = false\n[tiers.\"\"]\nbytes_per_second = 1000")
                .unwrap_err()
                .to_string()
                .contains("tier name")
        );
    }

    #[test]
    fn tiers_lookup_and_fallback() {
        let config = Config::parse(
            r#"
            quic = false
            shutdown_drain_secs = 5
            [limits]
            bytes_per_second = 1000
            burst_bytes = 2000
            [tiers.standard]
            bytes_per_second = 1000
            burst_bytes = 2000
            [tiers.pro]
            bytes_per_second = 8000
            burst_bytes = 16000
            [tiers.unlimited]
            bytes_per_second = 0
            burst_bytes = 0
            "#,
        )
        .unwrap();
        assert_eq!(config.shutdown_drain_secs, 5);
        assert_eq!(config.limits_for_tier("pro").bytes_per_second, 8000);
        assert_eq!(
            config
                .rate_limit_for_tier("pro")
                .unwrap()
                .bytes_per_second
                .get(),
            8000
        );
        assert_eq!(
            config
                .rate_limit_for_tier("pro")
                .unwrap()
                .max_burst_bytes
                .unwrap()
                .get(),
            16000
        );
        assert!(config.rate_limit_for_tier("unlimited").is_none());
        // Unknown tier falls back to global [limits].
        assert_eq!(config.limits_for_tier("unknown"), config.limits);
        assert_eq!(config.unenforced_tiers(), vec!["pro", "unlimited"]);
    }

    #[test]
    fn v3_sections_parse_and_validate() {
        let sk = iroh_base::SecretKey::from_bytes(&[3u8; 32]).public();
        let config = Config::parse(&format!(
            r#"
            hostname = "127.0.0.1"
            [tls]
            mode = "files"
            cert = "/tmp/cert.pem"
            key = "/tmp/key.pem"
            [rendezvous]
            enabled = true
            bind = "127.0.0.1:0"
            max_slots = 500
            max_payload_bytes = 2048
            ttl_secs = 120
            max_wait_secs = 15
            rate_limit_per_ip_per_min = 30
            slot_abuse_threshold = 3
            slot_cooldown_secs = 45
            [directory]
            enabled = true
            bind = "127.0.0.1:0"
            file = "/tmp/relays.json"
            min_version = 5
            reload_secs = 10
            [directory.public_keys]
            dir-1 = "{sk}"
            [tokens]
            enabled = true
            clock_skew_secs = 30
            region = "ap-east"
            [tokens.public_keys]
            tok-1 = "{sk}"
            [masque]
            enabled = true
            bind = "127.0.0.1:0"
            max_datagram_payload = 1200
            max_sessions = 1024
            idle_timeout_secs = 30
            keep_alive_secs = 10
            "#
        ))
        .unwrap();
        assert!(config.rendezvous.enabled);
        assert_eq!(config.rendezvous.max_slots, 500);
        assert!(config.directory.enabled);
        assert_eq!(config.directory.min_version, 5);
        assert!(config.tokens.enabled);
        assert_eq!(config.tokens.region.as_deref(), Some("ap-east"));
        assert!(config.masque.enabled);
        assert_eq!(config.masque.max_datagram_payload, 1200);

        // MASQUE requires TLS mode = "files" and valid keepalive < idle timeout.
        assert!(Config::parse("quic = false\n[masque]\nenabled = true").is_err());
        assert!(
            Config::parse(
                "hostname = \"relay.example.com\"\n[tls]\nmode = \"letsencrypt\"\ncontact = \"a@b\"\n[masque]\nenabled = true"
            )
            .is_err()
        );
        assert!(
            Config::parse(
                "hostname = \"127.0.0.1\"\n[tls]\nmode = \"files\"\ncert = \"/tmp/c\"\nkey = \"/tmp/k\"\n[masque]\nenabled = true\nkeep_alive_secs = 0"
            )
            .is_err()
        );
        assert!(
            Config::parse(
                "hostname = \"127.0.0.1\"\n[tls]\nmode = \"files\"\ncert = \"/tmp/c\"\nkey = \"/tmp/k\"\n[masque]\nenabled = true\nidle_timeout_secs = 10\nkeep_alive_secs = 10"
            )
            .is_err()
        );
        // Directory requires at least one public key when enabled.
        assert!(Config::parse("quic = false\n[directory]\nenabled = true").is_err());
        // Tokens require at least one public key when enabled.
        assert!(Config::parse("quic = false\n[tokens]\nenabled = true").is_err());
        // Rendezvous rejects oversized wait/payload limits.
        assert!(
            Config::parse("quic = false\n[rendezvous]\nenabled = true\nmax_wait_secs = 90")
                .is_err()
        );
    }
}
