//! The configuration file (TOML). Every field has a default, so `--dev`
//! runs with none.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use iroh_relay::server::ClientRateLimit;
use serde::Deserialize;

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
}
