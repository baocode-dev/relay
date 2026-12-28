//! Ed25519-signed multi-region relay directory (`GET /v1/relays`) with
//! monotonic anti-rollback version verification.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Arc, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use iroh_base::{PublicKey, SecretKey, Signature};
use serde::{Deserialize, Serialize};

/// Domain separation prefix included before the canonical JSON payload when
/// signing and verifying directory manifests.
pub const DIRECTORY_SIGNING_DOMAIN: &[u8] = b"baocode/relay-directory/v1\n";

/// Lifecycle status of a relay node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayStatus {
    Active,
    Draining,
    Retired,
}

/// A single relay node entry in the signed directory manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayEntry {
    pub id: String,
    pub url: String,
    pub region: String,
    pub status: RelayStatus,
    pub weight: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masque_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

/// Unsigned directory payload covered by the Ed25519 signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryPayload {
    pub version: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_id: String,
    pub relays: Vec<RelayEntry>,
}

/// Signed multi-region relay directory document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDirectory {
    #[serde(flatten)]
    pub payload: DirectoryPayload,
    /// Base64url (no padding) Ed25519 signature over
    /// `DIRECTORY_SIGNING_DOMAIN || canonical_payload_json`.
    pub signature: String,
}

/// Errors produced when verifying a [`SignedDirectory`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryError {
    UnknownKey(String),
    BadSignature,
    InvalidTimestamps,
    NotYetValid,
    Expired,
    Rollback { version: u64, minimum: u64 },
    InvalidEntry(String),
    Serialize(String),
}

impl std::fmt::Display for DirectoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownKey(k) => write!(f, "unknown directory signing key_id: {k}"),
            Self::BadSignature => write!(f, "invalid directory signature"),
            Self::InvalidTimestamps => write!(f, "directory expires_at precedes issued_at"),
            Self::NotYetValid => write!(f, "directory issued_at is in the future"),
            Self::Expired => write!(f, "directory has expired"),
            Self::Rollback { version, minimum } => {
                write!(f, "directory version {version} < accepted {minimum}")
            }
            Self::InvalidEntry(msg) => write!(f, "invalid relay entry: {msg}"),
            Self::Serialize(msg) => write!(f, "canonical serialization failed: {msg}"),
        }
    }
}

impl std::error::Error for DirectoryError {}

/// Produces deterministic canonical JSON bytes for signing/verification by
/// sorting object keys recursively (using `BTreeMap` via `serde_json::Value`
/// with default `BTreeMap` ordering isn't guaranteed unless `preserve_order` is
/// disabled — here we explicitly emit a canonical sorted `serde_json::Value`).
pub fn canonical_payload_bytes(payload: &DirectoryPayload) -> Result<Vec<u8>, DirectoryError> {
    let value =
        serde_json::to_value(payload).map_err(|e| DirectoryError::Serialize(e.to_string()))?;
    let mut out = Vec::with_capacity(256);
    write_canonical_json(&value, &mut out);
    Ok(out)
}

fn write_canonical_json(value: &serde_json::Value, out: &mut Vec<u8>) {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        serde_json::Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        serde_json::Value::String(s) => {
            let encoded = serde_json::to_string(s).expect("string JSON encoding cannot fail");
            out.extend_from_slice(encoded.as_bytes());
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json(item, out);
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                let encoded_key =
                    serde_json::to_string(k).expect("object key JSON encoding cannot fail");
                out.extend_from_slice(encoded_key.as_bytes());
                out.push(b':');
                write_canonical_json(v, out);
            }
            out.push(b'}');
        }
    }
}

fn signing_message(payload: &DirectoryPayload) -> Result<Vec<u8>, DirectoryError> {
    let canonical = canonical_payload_bytes(payload)?;
    let mut msg = Vec::with_capacity(DIRECTORY_SIGNING_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(DIRECTORY_SIGNING_DOMAIN);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

impl SignedDirectory {
    /// Signs [payload] using an Ed25519 [SecretKey].
    pub fn sign(payload: DirectoryPayload, key: &SecretKey) -> Result<Self, DirectoryError> {
        let msg = signing_message(&payload)?;
        let sig = key.sign(&msg);
        Ok(Self {
            payload,
            signature: URL_SAFE_NO_PAD.encode(sig.to_bytes()),
        })
    }

    /// Reads and parses a signed directory JSON file strictly rejecting unknown
    /// fields at both top-level and nested payload/entry objects.
    pub fn parse_strict(bytes: &[u8]) -> Result<Self> {
        let value: serde_json::Value = serde_json::from_slice(bytes)?;
        let obj = value
            .as_object()
            .ok_or_else(|| anyhow!("directory manifest must be a JSON object"))?;
        for key in obj.keys() {
            if !matches!(
                key.as_str(),
                "version" | "issued_at" | "expires_at" | "key_id" | "relays" | "signature"
            ) {
                bail!("unknown directory manifest field: {key}");
            }
        }
        Ok(serde_json::from_value(value)?)
    }

    /// Reads and parses a signed directory JSON file.
    pub fn read(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse_strict(&bytes).with_context(|| format!("parsing {}", path.display()))
    }
}

/// Stateful verifier enforcing pinned Ed25519 keys and monotonic version
/// anti-rollback.
#[derive(Debug, Clone)]
pub struct DirectoryVerifier {
    keys: BTreeMap<String, PublicKey>,
    highest_version: u64,
    clock_skew_secs: u64,
    allow_expired: bool,
}

impl DirectoryVerifier {
    pub fn new(
        keys: BTreeMap<String, PublicKey>,
        min_version: u64,
        clock_skew_secs: u64,
        allow_expired: bool,
    ) -> Self {
        Self {
            keys,
            highest_version: min_version,
            clock_skew_secs,
            allow_expired,
        }
    }

    /// Parses hex-encoded Ed25519 public keys from configuration.
    pub fn parse_keys(raw: &BTreeMap<String, String>) -> Result<BTreeMap<String, PublicKey>> {
        let mut out = BTreeMap::new();
        for (kid, hex) in raw {
            if kid.trim().is_empty() {
                bail!("directory public key id cannot be empty");
            }
            let pk = PublicKey::from_str(hex.trim())
                .map_err(|_| anyhow!("invalid Ed25519 public key for key_id {kid}"))?;
            out.insert(kid.clone(), pk);
        }
        Ok(out)
    }

    pub fn highest_version(&self) -> u64 {
        self.highest_version
    }

    /// Verifies [dir] without mutating `highest_version`.
    pub fn verify(&self, dir: &SignedDirectory, now: u64) -> Result<(), DirectoryError> {
        let payload = &dir.payload;
        if payload.expires_at < payload.issued_at {
            return Err(DirectoryError::InvalidTimestamps);
        }
        if payload.issued_at > now.saturating_add(self.clock_skew_secs) {
            return Err(DirectoryError::NotYetValid);
        }
        if !self.allow_expired && now > payload.expires_at.saturating_add(self.clock_skew_secs) {
            return Err(DirectoryError::Expired);
        }
        if payload.version < self.highest_version {
            return Err(DirectoryError::Rollback {
                version: payload.version,
                minimum: self.highest_version,
            });
        }
        for entry in &payload.relays {
            if entry.id.trim().is_empty() {
                return Err(DirectoryError::InvalidEntry("empty relay id".into()));
            }
            if entry.url.trim().is_empty() {
                return Err(DirectoryError::InvalidEntry(format!(
                    "empty url for relay {}",
                    entry.id
                )));
            }
        }

        let key = self.lookup_key(&payload.key_id)?;
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(dir.signature.as_bytes())
            .map_err(|_| DirectoryError::BadSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| DirectoryError::BadSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = signing_message(payload)?;
        key.verify(&msg, &sig)
            .map_err(|_| DirectoryError::BadSignature)?;
        Ok(())
    }

    /// Verifies [dir] and advances the anti-rollback floor on success.
    pub fn verify_and_accept(
        &mut self,
        dir: &SignedDirectory,
        now: u64,
    ) -> Result<(), DirectoryError> {
        self.verify(dir, now)?;
        if dir.payload.version > self.highest_version {
            self.highest_version = dir.payload.version;
        }
        Ok(())
    }

    fn lookup_key(&self, key_id: &str) -> Result<&PublicKey, DirectoryError> {
        if let Some(pk) = self.keys.get(key_id) {
            return Ok(pk);
        }
        if key_id.is_empty() && self.keys.len() == 1 {
            return Ok(self.keys.values().next().expect("single key"));
        }
        Err(DirectoryError::UnknownKey(key_id.to_string()))
    }
}

struct StoreInner {
    path: Option<PathBuf>,
    verifier: DirectoryVerifier,
    cached_json: Option<Bytes>,
    cached: Option<SignedDirectory>,
}

/// Thread-safe static or hot-reloading signed directory served on `GET /v1/relays`.
#[derive(Clone)]
pub struct DirectoryStore(Arc<RwLock<StoreInner>>);

impl std::fmt::Debug for DirectoryStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectoryStore").finish_non_exhaustive()
    }
}

impl DirectoryStore {
    /// Creates a store backed by an optional file path and verifier.
    pub fn new(path: Option<PathBuf>, verifier: DirectoryVerifier) -> Self {
        Self(Arc::new(RwLock::new(StoreInner {
            path,
            verifier,
            cached_json: None,
            cached: None,
        })))
    }

    /// Creates a store preloaded with an already-signed directory document.
    pub fn from_signed(dir: SignedDirectory, verifier: Option<DirectoryVerifier>) -> Result<Self> {
        let json = Bytes::from(serde_json::to_vec(&dir)?);
        let store_verifier =
            verifier.unwrap_or_else(|| DirectoryVerifier::new(BTreeMap::new(), 0, 60, true));
        Ok(Self(Arc::new(RwLock::new(StoreInner {
            path: None,
            verifier: store_verifier,
            cached_json: Some(json),
            cached: Some(dir),
        }))))
    }

    /// Reads and verifies the configured directory file, keeping the previous
    /// valid snapshot if loading or verification fails. Re-checks the monotonic
    /// anti-rollback floor under the write lock to prevent concurrent races.
    pub fn reload(&self) -> Result<()> {
        let (path, verifier_snapshot, verify_signatures) = {
            let inner = self.0.read().unwrap_or_else(|e| e.into_inner());
            (
                inner.path.clone(),
                inner.verifier.clone(),
                !inner.verifier.keys.is_empty(),
            )
        };
        let Some(path) = path else {
            return Ok(());
        };
        let raw = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let dir = SignedDirectory::parse_strict(&raw)
            .with_context(|| format!("parsing {}", path.display()))?;
        if verify_signatures {
            verifier_snapshot
                .verify(&dir, unix_now())
                .map_err(|e| anyhow!("directory verification failed: {e}"))?;
        } else if dir.payload.version < verifier_snapshot.highest_version {
            bail!(
                "directory version {} < accepted {}",
                dir.payload.version,
                verifier_snapshot.highest_version
            );
        }
        // Serve sanitized re-serialized JSON rather than arbitrary raw file bytes.
        let clean_json = Bytes::from(
            serde_json::to_vec(&dir).context("re-serializing verified directory manifest")?,
        );
        let mut inner = self.0.write().unwrap_or_else(|e| e.into_inner());
        if dir.payload.version < inner.verifier.highest_version {
            bail!(
                "directory version {} < accepted {}",
                dir.payload.version,
                inner.verifier.highest_version
            );
        }
        if dir.payload.version > inner.verifier.highest_version {
            inner.verifier.highest_version = dir.payload.version;
        }
        inner.cached_json = Some(clean_json);
        inner.cached = Some(dir);
        Ok(())
    }

    /// Returns the currently served raw JSON manifest, if loaded.
    pub fn current_json(&self) -> Option<Bytes> {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cached_json
            .clone()
    }

    /// Returns the currently served parsed manifest, if loaded.
    pub fn current(&self) -> Option<SignedDirectory> {
        self.0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .cached
            .clone()
    }

    /// Handles `GET /v1/relays`.
    pub fn handle_http<B>(&self, req: &Request<B>) -> Response<Bytes> {
        if *req.method() != Method::GET {
            let mut res = Response::new(Bytes::from_static(b"method not allowed"));
            *res.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            res.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            return res;
        }
        match self.current_json() {
            Some(json) => {
                let mut res = Response::new(json);
                *res.status_mut() = StatusCode::OK;
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                res.headers_mut().insert(
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("public, max-age=60"),
                );
                res
            }
            None => {
                let mut res = Response::new(Bytes::from_static(b"directory not configured"));
                *res.status_mut() = StatusCode::NOT_FOUND;
                res.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                res
            }
        }
    }
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(version: u64, issued_at: u64, expires_at: u64) -> DirectoryPayload {
        DirectoryPayload {
            version,
            issued_at,
            expires_at,
            key_id: "dir-2026-01".into(),
            relays: vec![
                RelayEntry {
                    id: "ap1".into(),
                    url: "https://relay-ap1.example.com".into(),
                    region: "ap-east".into(),
                    status: RelayStatus::Active,
                    weight: 100,
                    quic_port: Some(7842),
                    masque_port: Some(443),
                    capabilities: vec!["wss".into(), "qad".into(), "masque_udp".into()],
                },
                RelayEntry {
                    id: "ap2".into(),
                    url: "https://relay-ap2.example.com".into(),
                    region: "ap-southeast".into(),
                    status: RelayStatus::Draining,
                    weight: 0,
                    quic_port: Some(7842),
                    masque_port: Some(443),
                    capabilities: vec!["wss".into()],
                },
                RelayEntry {
                    id: "old1".into(),
                    url: "https://relay-old1.example.com".into(),
                    region: "us-west".into(),
                    status: RelayStatus::Retired,
                    weight: 0,
                    quic_port: None,
                    masque_port: None,
                    capabilities: vec![],
                },
            ],
        }
    }

    #[test]
    fn sign_verify_and_anti_rollback() {
        let sk = SecretKey::from_bytes(&[7u8; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("dir-2026-01".into(), sk.public());
        let mut verifier = DirectoryVerifier::new(keys, 0, 60, false);

        let now = 1_766_900_100;
        let v10 = SignedDirectory::sign(sample_payload(10, now - 100, now + 3600), &sk).unwrap();
        assert!(verifier.verify_and_accept(&v10, now).is_ok());
        assert_eq!(verifier.highest_version(), 10);

        // Same version is idempotently accepted; lower version is rejected.
        assert!(verifier.verify_and_accept(&v10, now).is_ok());
        let v9 = SignedDirectory::sign(sample_payload(9, now - 50, now + 3600), &sk).unwrap();
        assert_eq!(
            verifier.verify_and_accept(&v9, now),
            Err(DirectoryError::Rollback {
                version: 9,
                minimum: 10
            })
        );

        // Tampered payload fails signature verification.
        let mut tampered = v10.clone();
        tampered.payload.relays[0].weight = 999;
        assert_eq!(
            verifier.verify_and_accept(&tampered, now),
            Err(DirectoryError::BadSignature)
        );

        // Wrong key is rejected.
        let other = SecretKey::from_bytes(&[8u8; 32]);
        let forged =
            SignedDirectory::sign(sample_payload(11, now - 10, now + 3600), &other).unwrap();
        assert_eq!(
            verifier.verify_and_accept(&forged, now),
            Err(DirectoryError::BadSignature)
        );

        // Expired manifest is rejected unless allow_expired is enabled.
        let expired = SignedDirectory::sign(sample_payload(12, now - 500, now - 120), &sk).unwrap();
        assert_eq!(
            verifier.verify_and_accept(&expired, now),
            Err(DirectoryError::Expired)
        );
    }

    #[test]
    fn canonical_json_round_trips_and_hot_reload_keeps_valid_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relays.json");
        let sk = SecretKey::from_bytes(&[9u8; 32]);
        let now = unix_now();
        let mut keys = BTreeMap::new();
        keys.insert("dir-2026-01".into(), sk.public());

        let v1 = SignedDirectory::sign(sample_payload(1, now - 10, now + 3600), &sk).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&v1).unwrap()).unwrap();

        let store = DirectoryStore::new(
            Some(path.clone()),
            DirectoryVerifier::new(keys, 0, 60, false),
        );
        store.reload().unwrap();
        assert_eq!(store.current().unwrap().payload.version, 1);

        // Writing a corrupted or rolled-back manifest leaves v1 intact.
        let v0 = SignedDirectory::sign(sample_payload(0, now - 10, now + 3600), &sk).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&v0).unwrap()).unwrap();
        assert!(store.reload().is_err());
        assert_eq!(store.current().unwrap().payload.version, 1);

        // A newer valid manifest replaces it.
        let v2 = SignedDirectory::sign(sample_payload(2, now - 10, now + 3600), &sk).unwrap();
        std::fs::write(&path, serde_json::to_vec_pretty(&v2).unwrap()).unwrap();
        store.reload().unwrap();
        assert_eq!(store.current().unwrap().payload.version, 2);
        // Served JSON is cleanly re-serialized (no pretty-print newlines).
        assert!(!store.current_json().unwrap().contains(&b'\n'));

        // Unknown fields are rejected by deny_unknown_fields.
        let mut raw_val = serde_json::to_value(&v2).unwrap();
        raw_val["extra_field"] = serde_json::json!(true);
        std::fs::write(&path, serde_json::to_vec(&raw_val).unwrap()).unwrap();
        assert!(store.reload().is_err());
    }
}
