//! Stateless short-lived Ed25519 Bearer tokens (`bcr1.<payload>.<sig>`).
//!
//! Verification strictly binds the token to the `EndpointId` proven by the
//! relay handshake, supports key rotation via `kid`, and tolerates bounded
//! clock skew. Ban-list checks (`banned.txt` / remote bans) always execute
//! BEFORE token verification (deny-first) inside [`crate::access::Gate`].

use std::{collections::BTreeMap, str::FromStr};

use anyhow::{Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use iroh_base::{EndpointId, PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};

/// Compact token prefix identifying format v1.
pub const TOKEN_PREFIX: &str = "bcr1";
/// Hard upper bound on encoded Bearer token length in bytes.
pub const MAX_TOKEN_BYTES: usize = 4096;
/// Default clock skew tolerance in seconds.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 60;

fn default_version() -> u8 {
    1
}

/// Claims embedded in a `bcr1` Bearer token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenClaims {
    #[serde(default = "default_version")]
    pub v: u8,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kid: String,
    /// 64-character lowercase hex `EndpointId`.
    pub endpoint_id: String,
    /// Access tier granted by the token (e.g., `"standard"`, `"pro"`).
    pub tier: String,
    /// Issued-at Unix timestamp in seconds (0 omits the `iat` future check).
    #[serde(default)]
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
    /// Unique token identifier for audit correlation without storing payloads.
    pub jti: String,
    /// Permitted relay regions; empty or containing `"*"` permits all regions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub regions: Vec<String>,
    /// Optional per-token sustained rate hint in bytes/sec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bps: Option<u32>,
    /// Optional per-token burst hint in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub burst: Option<u32>,
}

/// Errors produced when minting or verifying a Bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    UnsupportedVersion(u8),
    UnknownKey(String),
    BadSignature,
    EndpointMismatch,
    NotYetValid,
    Expired,
    RegionNotPermitted,
    MissingClaim(&'static str),
}

impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Malformed => write!(f, "malformed token"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported token version {v}"),
            Self::UnknownKey(k) => write!(f, "unknown token kid: {k}"),
            Self::BadSignature => write!(f, "invalid token signature"),
            Self::EndpointMismatch => write!(f, "token endpoint_id mismatch"),
            Self::NotYetValid => write!(f, "token not yet valid"),
            Self::Expired => write!(f, "token expired"),
            Self::RegionNotPermitted => write!(f, "token does not permit this region"),
            Self::MissingClaim(name) => write!(f, "missing required claim: {name}"),
        }
    }
}

impl std::error::Error for TokenError {}

/// Signs [claims] into a compact `bcr1.<payload_b64>.<sig_b64>` Bearer token.
pub fn issue_token(claims: &TokenClaims, key: &SecretKey) -> Result<String, TokenError> {
    let payload_json = serde_json::to_vec(claims).map_err(|_| TokenError::Malformed)?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
    let signing_input = format!("{TOKEN_PREFIX}.{payload_b64}");
    let sig = key.sign(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Offline Ed25519 verifier for stateless short-lived Bearer tokens.
#[derive(Debug, Clone)]
pub struct TokenVerifier {
    keys: BTreeMap<String, PublicKey>,
    clock_skew_secs: u64,
    region: Option<String>,
}

impl TokenVerifier {
    pub fn new(
        keys: BTreeMap<String, PublicKey>,
        clock_skew_secs: u64,
        region: Option<String>,
    ) -> Self {
        Self {
            keys,
            clock_skew_secs,
            region,
        }
    }

    /// Configured clock skew tolerance in seconds.
    pub fn clock_skew_secs(&self) -> u64 {
        self.clock_skew_secs
    }

    /// Parses hex-encoded Ed25519 public keys keyed by `kid`.
    pub fn parse_keys(raw: &BTreeMap<String, String>) -> Result<BTreeMap<String, PublicKey>> {
        let mut out = BTreeMap::new();
        for (kid, hex) in raw {
            if kid.trim().is_empty() {
                bail!("token public key id cannot be empty");
            }
            let pk = PublicKey::from_str(hex.trim())
                .map_err(|_| anyhow!("invalid Ed25519 public key for kid {kid}"))?;
            out.insert(kid.clone(), pk);
        }
        Ok(out)
    }

    /// Verifies signature, expiration (with clock skew), endpoint binding, and
    /// region constraint. Empty `regions` is never treated as a wildcard; pass
    /// `["*"]` explicitly to authorize all regions.
    pub fn verify(
        &self,
        token: &str,
        expected_endpoint: &EndpointId,
        now: u64,
    ) -> Result<TokenClaims, TokenError> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(TokenError::Malformed);
        }
        let mut parts = token.split('.');
        let prefix = parts.next().ok_or(TokenError::Malformed)?;
        let payload_b64 = parts.next().ok_or(TokenError::Malformed)?;
        let sig_b64 = parts.next().ok_or(TokenError::Malformed)?;
        if parts.next().is_some() || prefix != TOKEN_PREFIX {
            return Err(TokenError::Malformed);
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64.as_bytes())
            .map_err(|_| TokenError::Malformed)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64.as_bytes())
            .map_err(|_| TokenError::Malformed)?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| TokenError::BadSignature)?;
        let sig = Signature::from_bytes(&sig_arr);

        let claims: TokenClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| TokenError::Malformed)?;
        if claims.v != 1 {
            return Err(TokenError::UnsupportedVersion(claims.v));
        }
        if claims.tier.trim().is_empty() {
            return Err(TokenError::MissingClaim("tier"));
        }
        if claims.jti.trim().is_empty() {
            return Err(TokenError::MissingClaim("jti"));
        }
        if claims.exp < claims.iat {
            return Err(TokenError::Malformed);
        }

        let key = self.lookup_key(&claims.kid)?;
        let signing_input = format!("{TOKEN_PREFIX}.{payload_b64}");
        key.verify(signing_input.as_bytes(), &sig)
            .map_err(|_| TokenError::BadSignature)?;

        let claimed_id =
            EndpointId::from_str(&claims.endpoint_id).map_err(|_| TokenError::EndpointMismatch)?;
        if claimed_id != *expected_endpoint {
            return Err(TokenError::EndpointMismatch);
        }
        if claims.iat > 0 && claims.iat > now.saturating_add(self.clock_skew_secs) {
            return Err(TokenError::NotYetValid);
        }
        if now > claims.exp.saturating_add(self.clock_skew_secs) {
            return Err(TokenError::Expired);
        }
        if let Some(region) = &self.region
            && !claims.regions.iter().any(|r| r == "*" || r == region)
        {
            return Err(TokenError::RegionNotPermitted);
        }

        Ok(claims)
    }

    fn lookup_key(&self, kid: &str) -> Result<&PublicKey, TokenError> {
        if let Some(pk) = self.keys.get(kid) {
            return Ok(pk);
        }
        if kid.is_empty() && self.keys.len() == 1 {
            return Ok(self.keys.values().next().expect("single key"));
        }
        Err(TokenError::UnknownKey(kid.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SecretKey {
        SecretKey::from_bytes(&[n; 32])
    }

    fn claims_for(endpoint: EndpointId, iat: u64, exp: u64) -> TokenClaims {
        TokenClaims {
            v: 1,
            kid: "auth-2026-01".into(),
            endpoint_id: endpoint.to_string(),
            tier: "pro".into(),
            iat,
            exp,
            jti: "jti-001".into(),
            regions: vec!["ap-east".into()],
            bps: Some(16 << 20),
            burst: Some(32 << 20),
        }
    }

    #[test]
    fn valid_token_and_clock_skew_tolerance() {
        let issuer = key(10);
        let device = key(1).public();
        let mut keys = BTreeMap::new();
        keys.insert("auth-2026-01".into(), issuer.public());
        let verifier = TokenVerifier::new(keys, 60, Some("ap-east".into()));

        let now = 1_766_900_000;
        let token = issue_token(&claims_for(device, now + 30, now + 300), &issuer).unwrap();
        let verified = verifier.verify(&token, &device, now).unwrap();
        assert_eq!(verified.tier, "pro");
        assert_eq!(verified.jti, "jti-001");

        // Just inside skew tolerance after expiration still passes.
        assert!(verifier.verify(&token, &device, now + 360).is_ok());
        // Beyond skew tolerance is rejected.
        assert_eq!(
            verifier.verify(&token, &device, now + 361),
            Err(TokenError::Expired)
        );
    }

    #[test]
    fn rejects_wrong_endpoint_bad_sig_region_and_future_iat() {
        let issuer = key(10);
        let other = key(11);
        let device = key(1).public();
        let stranger = key(2).public();
        let mut keys = BTreeMap::new();
        keys.insert("auth-2026-01".into(), issuer.public());
        let verifier = TokenVerifier::new(keys, 60, Some("eu-central".into()));
        let now = 1_766_900_000;

        let mut ok_claims = claims_for(device, now, now + 300);
        ok_claims.regions = vec!["*".into()];
        let token = issue_token(&ok_claims, &issuer).unwrap();
        assert_eq!(
            verifier.verify(&token, &stranger, now),
            Err(TokenError::EndpointMismatch)
        );

        let forged = issue_token(&ok_claims, &other).unwrap();
        assert_eq!(
            verifier.verify(&forged, &device, now),
            Err(TokenError::BadSignature)
        );

        let wrong_region = issue_token(&claims_for(device, now, now + 300), &issuer).unwrap();
        assert_eq!(
            verifier.verify(&wrong_region, &device, now),
            Err(TokenError::RegionNotPermitted)
        );

        let mut future_claims = ok_claims.clone();
        future_claims.iat = now + 120;
        let future = issue_token(&future_claims, &issuer).unwrap();
        assert_eq!(
            verifier.verify(&future, &device, now),
            Err(TokenError::NotYetValid)
        );

        // Empty regions list is denied (no implicit wildcard).
        let mut empty_regions = ok_claims.clone();
        empty_regions.regions.clear();
        let empty_tok = issue_token(&empty_regions, &issuer).unwrap();
        assert_eq!(
            verifier.verify(&empty_tok, &device, now),
            Err(TokenError::RegionNotPermitted)
        );

        // exp < iat is rejected as malformed.
        let mut reversed = ok_claims;
        reversed.iat = now + 100;
        reversed.exp = now + 50;
        let reversed_tok = issue_token(&reversed, &issuer).unwrap();
        assert_eq!(
            verifier.verify(&reversed_tok, &device, now),
            Err(TokenError::Malformed)
        );

        // Oversized token string is rejected before decoding.
        let huge = format!("bcr1.{}.{}", "a".repeat(MAX_TOKEN_BYTES), "b");
        assert_eq!(
            verifier.verify(&huge, &device, now),
            Err(TokenError::Malformed)
        );
    }
}
