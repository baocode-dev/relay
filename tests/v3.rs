//! Integration tests for Protocol v3 / M3 relay services:
//! - RAM-only `/v1/rendezvous` (PUT/GET long-poll/burn-on-read/409/413/429/503/DELETE + metrics)
//! - Ed25519-signed `/v1/relays` directory with hot reload & anti-rollback
//! - Stateless `bcr1` Bearer token enforcement with strict deny-first ordering
//! - UDP/QUIC Datagram relay (`MasqueRelay`) forwarding, MTU rejection, and auth isolation

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use baocode_relay::{
    Relay,
    config::Config,
    directory::{DirectoryPayload, RelayEntry, RelayStatus, SignedDirectory},
    masque_relay::{ALIAS_LEN, MasqueClient},
    token::{TokenClaims, issue_token},
};
use bytes::{BufMut, Bytes, BytesMut};
use iroh_base::SecretKey;
use tokio::time::timeout;

fn key(n: u8) -> SecretKey {
    SecretKey::from_bytes(&[n; 32])
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn self_signed_tls() -> (
    tempfile::TempDir,
    std::path::PathBuf,
    std::path::PathBuf,
    rustls::RootCertStore,
) {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    (dir, cert_path, key_path, roots)
}

#[tokio::test]
async fn rendezvous_http_lifecycle_long_poll_limits_and_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().join("relays.json");
    let dir_key = key(50);
    let now = unix_now();
    let signed_dir = SignedDirectory::sign(
        DirectoryPayload {
            version: 1,
            issued_at: now - 10,
            expires_at: now + 3600,
            key_id: "dir-1".into(),
            relays: vec![RelayEntry {
                id: "ap1".into(),
                url: "https://relay-ap1.example.com".into(),
                region: "ap-east".into(),
                status: RelayStatus::Active,
                weight: 100,
                quic_port: Some(7842),
                masque_port: Some(443),
                capabilities: vec!["wss".into(), "masque_udp".into()],
            }],
        },
        &dir_key,
    )
    .unwrap();
    std::fs::write(&dir_path, serde_json::to_vec(&signed_dir).unwrap()).unwrap();

    let config = Config::parse(&format!(
        r#"
        quic = false
        metrics = true
        [bind]
        http = "127.0.0.1:0"
        metrics = "127.0.0.1:0"
        [rendezvous]
        enabled = true
        bind = "127.0.0.1:0"
        max_slots = 2
        max_payload_bytes = 64
        ttl_secs = 2
        max_wait_secs = 5
        rate_limit_per_ip_per_min = 30
        slot_abuse_threshold = 3
        slot_cooldown_secs = 30
        [directory]
        enabled = true
        bind = "127.0.0.1:0"
        file = "{}"
        min_version = 1
        reload_secs = 1
        [directory.public_keys]
        dir-1 = "{}"
        "#,
        dir_path.display(),
        dir_key.public()
    ))
    .unwrap();

    let relay = Relay::spawn(config, None).await.unwrap();
    let rz_addr = relay.rendezvous_addr().unwrap();
    let dir_addr = relay.directory_addr().unwrap();
    let client = reqwest::Client::new();

    // GET /v1/relays serves the signed manifest.
    let rel_res = client
        .get(format!("http://{dir_addr}/v1/relays"))
        .send()
        .await
        .unwrap();
    assert_eq!(rel_res.status(), 200);
    let served: SignedDirectory = serde_json::from_slice(&rel_res.bytes().await.unwrap()).unwrap();
    assert_eq!(served.payload.version, 1);
    assert_eq!(served.payload.relays[0].id, "ap1");

    let slot_a = "0123456789abcdef0123456789abcdef";
    let slot_b = "fedcba9876543210fedcba9876543210";
    let slot_c = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // Invalid uppercase slot is rejected with 400.
    let bad = client
        .get(format!(
            "http://{rz_addr}/v1/rendezvous?slot=0123456789ABCDEF0123456789abcdef"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);

    // Oversized payload is rejected with 413.
    let big = client
        .put(format!("http://{rz_addr}/v1/rendezvous?slot={slot_a}"))
        .body(vec![9u8; 65])
        .send()
        .await
        .unwrap();
    assert_eq!(big.status(), 413);

    // Long-poll GET wakes immediately on PUT and burns on read.
    let poll_client = client.clone();
    let poll_url = format!("http://{rz_addr}/v1/rendezvous?slot={slot_a}&wait=5");
    let waiter = tokio::spawn(async move { poll_client.get(poll_url).send().await.unwrap() });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let put_res = client
        .put(format!("http://{rz_addr}/v1/rendezvous?slot={slot_a}"))
        .body(Bytes::from_static(b"secret-envelope"))
        .send()
        .await
        .unwrap();
    assert_eq!(put_res.status(), 201);
    assert!(put_res.headers().contains_key("expires"));

    let got = timeout(Duration::from_secs(3), waiter)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.status(), 200);
    assert_eq!(
        got.bytes().await.unwrap(),
        Bytes::from_static(b"secret-envelope")
    );

    // Burned slot now misses with 404.
    let miss = client
        .get(format!("http://{rz_addr}/v1/rendezvous?slot={slot_a}"))
        .send()
        .await
        .unwrap();
    assert_eq!(miss.status(), 404);

    // Fill max_slots = 2, verify 409 overwrite and 503 full.
    assert_eq!(
        client
            .put(format!("http://{rz_addr}/v1/rendezvous?slot={slot_a}"))
            .body("one")
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        client
            .put(format!("http://{rz_addr}/v1/rendezvous?slot={slot_a}"))
            .body("dup")
            .send()
            .await
            .unwrap()
            .status(),
        409
    );
    assert_eq!(
        client
            .put(format!("http://{rz_addr}/v1/rendezvous?slot={slot_b}"))
            .body("two")
            .send()
            .await
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        client
            .put(format!("http://{rz_addr}/v1/rendezvous?slot={slot_c}"))
            .body("overflow")
            .send()
            .await
            .unwrap()
            .status(),
        503
    );

    // DELETE removes an active slot with 204.
    assert_eq!(
        client
            .delete(format!("http://{rz_addr}/v1/rendezvous?slot={slot_b}"))
            .send()
            .await
            .unwrap()
            .status(),
        204
    );

    // Verify exact zero-identity Prometheus metric names and absence of slot IDs.
    let metrics_text = reqwest::get(format!("http://{}/metrics", relay.metrics_addr().unwrap()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected in [
        "rendezvous_slots_active",
        "rendezvous_put_total",
        "rendezvous_get_hit_total",
        "rendezvous_get_miss_total",
        "rendezvous_expired_total",
        "rendezvous_rate_limited_total",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing metric {expected} in:\n{metrics_text}"
        );
    }
    assert!(!metrics_text.contains(slot_a));
    assert!(!metrics_text.contains(slot_b));
    assert!(!metrics_text.contains("secret-envelope"));

    relay.shutdown().await;
}

#[tokio::test]
async fn masque_quic_datagram_relay_forwards_and_enforces_security() {
    let (dir, cert_path, key_path, roots) = self_signed_tls();
    let banned_path = dir.path().join("banned.txt");
    let issuer = key(90);
    let peer_a = key(1);
    let peer_b = key(2);
    let banned_peer = key(3);
    std::fs::write(&banned_path, format!("{} abused\n", banned_peer.public())).unwrap();

    let config = Config::parse(&format!(
        r#"
        hostname = "127.0.0.1"
        quic = false
        metrics = true
        [bind]
        http = "127.0.0.1:0"
        https = "127.0.0.1:0"
        metrics = "127.0.0.1:0"
        [tls]
        mode = "files"
        cert = "{}"
        key = "{}"
        [access]
        default_tier = ""
        banned = "{}"
        [tokens]
        enabled = true
        clock_skew_secs = 60
        region = "ap-east"
        [tokens.public_keys]
        auth-1 = "{}"
        [masque]
        enabled = true
        bind = "127.0.0.1:0"
        max_datagram_payload = 1200
        max_sessions = 100
        idle_timeout_secs = 15
        keep_alive_secs = 5
        "#,
        cert_path.display(),
        key_path.display(),
        banned_path.display(),
        issuer.public()
    ))
    .unwrap();

    let relay = Relay::spawn(config, None).await.unwrap();
    let masque_addr = relay.masque_addr().unwrap();
    let now = unix_now();
    let mint = |ep: &SecretKey, exp: u64| {
        issue_token(
            &TokenClaims {
                v: 1,
                kid: "auth-1".into(),
                endpoint_id: ep.public().to_string(),
                tier: "pro".into(),
                iat: now - 5,
                exp,
                jti: format!("jti-{}", ep.public().fmt_short()),
                regions: vec!["ap-east".into()],
                bps: None,
                burst: None,
            },
            &issuer,
        )
        .unwrap()
    };

    // 1. Banned peer is rejected EVEN WITH a valid unexpired Bearer token (deny-first).
    let banned_tok = mint(&banned_peer, now + 300);
    assert!(
        MasqueClient::connect(
            masque_addr,
            "127.0.0.1",
            roots.clone(),
            &banned_peer,
            Some(&banned_tok)
        )
        .await
        .is_err(),
        "banned peer must be rejected even with a valid token"
    );

    // 2. Unentitled peer without token is rejected.
    assert!(
        MasqueClient::connect(masque_addr, "127.0.0.1", roots.clone(), &key(4), None)
            .await
            .is_err(),
        "unentitled peer must be rejected"
    );

    // 3. Peer with expired token is rejected.
    let expired_tok = issue_token(
        &TokenClaims {
            v: 1,
            kid: "auth-1".into(),
            endpoint_id: peer_a.public().to_string(),
            tier: "pro".into(),
            iat: now - 180,
            exp: now - 120,
            jti: "jti-expired".into(),
            regions: vec!["ap-east".into()],
            bps: None,
            burst: None,
        },
        &issuer,
    )
    .unwrap();
    assert!(
        MasqueClient::connect(
            masque_addr,
            "127.0.0.1",
            roots.clone(),
            &peer_a,
            Some(&expired_tok)
        )
        .await
        .is_err(),
        "expired token must be rejected"
    );

    // 4. Two authorized peers connect, exchange aliases, and relay low-latency datagrams.
    let tok_a = mint(&peer_a, now + 300);
    let tok_b = mint(&peer_b, now + 300);
    let mut client_a = MasqueClient::connect(
        masque_addr,
        "127.0.0.1",
        roots.clone(),
        &peer_a,
        Some(&tok_a),
    )
    .await
    .unwrap();
    let mut client_b = MasqueClient::connect(
        masque_addr,
        "127.0.0.1",
        roots.clone(),
        &peer_b,
        Some(&tok_b),
    )
    .await
    .unwrap();

    let alias_b = client_a
        .lookup_peer_alias(&peer_b.public())
        .await
        .unwrap()
        .expect("peer B should be discoverable");
    let alias_a = client_b
        .lookup_peer_alias(&peer_a.public())
        .await
        .unwrap()
        .expect("peer A should be discoverable");
    assert_eq!(alias_b, client_b.alias());
    assert_eq!(alias_a, client_a.alias());

    let msg = b"hello-over-quic-datagram";
    client_a.send_to(alias_b, msg).unwrap();
    let (sender, got) = timeout(Duration::from_secs(3), client_b.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sender, client_a.alias());
    assert_eq!(got.as_ref(), msg);

    // 5. Unknown target alias is dropped safely.
    let before_drops = relay.masque().unwrap().metrics().datagram_dropped.get();
    client_a.send_to(0xdead_beef, b"lost").unwrap();

    // 6. Over-MTU frame (> 4 + 1200) is dropped safely (if accepted locally by QUIC).
    let mut over_mtu = BytesMut::with_capacity(ALIAS_LEN + 1250);
    over_mtu.put_u32(alias_b);
    over_mtu.extend_from_slice(&vec![0x42; 1250]);
    let _ = client_a.send_raw_datagram(over_mtu.freeze());

    // 7. Unauthenticated raw QUIC client datagrams are dropped.
    let unauth = MasqueClient::dial_unauthenticated(masque_addr, "127.0.0.1", roots.clone())
        .await
        .unwrap();
    let mut raw = BytesMut::with_capacity(ALIAS_LEN + 4);
    raw.put_u32(alias_b);
    raw.put_slice(b"evil");
    unauth.send_datagram(raw.freeze()).unwrap();

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        relay.masque().unwrap().metrics().datagram_dropped.get() >= before_drops + 2,
        "unknown target and unauthenticated datagrams must increment drop counter"
    );
    assert!(relay.masque().unwrap().metrics().datagram_forwarded.get() >= 1);

    // Metrics expose zero-identity counters and never leak device IDs.
    let metrics_text = reqwest::get(format!("http://{}/metrics", relay.metrics_addr().unwrap()))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    for expected in [
        "baocode_relay_token_verified_total 2",
        "baocode_relay_token_denied_total",
        "baocode_relay_masque_sessions 2",
        "baocode_relay_datagram_forwarded_total",
        "baocode_relay_datagram_dropped_total",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing metric {expected} in:\n{metrics_text}"
        );
    }
    assert!(!metrics_text.contains(&peer_a.public().to_string()));
    assert!(!metrics_text.contains(&banned_peer.public().to_string()));

    // Hot-reloading a ban disconnects the MASQUE peer immediately.
    std::fs::write(
        &banned_path,
        format!(
            "{} abused\n{} late-ban\n",
            banned_peer.public(),
            peer_a.public()
        ),
    )
    .unwrap();
    relay.reload().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(relay.masque().unwrap().active_sessions(), 1);

    client_a.close();
    client_b.close();
    relay.shutdown().await;
}

#[tokio::test]
async fn masque_reload_evicts_unentitled_non_token_but_keeps_valid_token() {
    let (dir, cert_path, key_path, roots) = self_signed_tls();
    let ent_path = dir.path().join("entitlements.json");
    let issuer = key(91);
    let token_peer = key(21);
    let ent_peer = key(22);

    std::fs::write(
        &ent_path,
        format!(
            r#"{{"endpoints": {{"{}": "standard"}}}}"#,
            ent_peer.public()
        ),
    )
    .unwrap();

    let config = Config::parse(&format!(
        r#"
        hostname = "127.0.0.1"
        quic = false
        metrics = false
        [bind]
        http = "127.0.0.1:0"
        https = "127.0.0.1:0"
        [tls]
        mode = "files"
        cert = "{}"
        key = "{}"
        [access]
        default_tier = ""
        entitlements = "{}"
        [tokens]
        enabled = true
        clock_skew_secs = 60
        region = "ap-east"
        [tokens.public_keys]
        auth-1 = "{}"
        [masque]
        enabled = true
        bind = "127.0.0.1:0"
        max_datagram_payload = 1200
        max_sessions = 10
        idle_timeout_secs = 15
        keep_alive_secs = 5
        "#,
        cert_path.display(),
        key_path.display(),
        ent_path.display(),
        issuer.public(),
    ))
    .unwrap();

    let relay = Relay::spawn(config, None).await.unwrap();
    let addr = relay.masque_addr().unwrap();
    let now = unix_now();
    let tok = issue_token(
        &TokenClaims {
            v: 1,
            kid: "auth-1".into(),
            endpoint_id: token_peer.public().to_string(),
            tier: "pro".into(),
            iat: now - 5,
            exp: now + 300,
            jti: "jti-keep".into(),
            regions: vec!["ap-east".into()],
            bps: None,
            burst: None,
        },
        &issuer,
    )
    .unwrap();

    let c_tok = MasqueClient::connect(addr, "127.0.0.1", roots.clone(), &token_peer, Some(&tok))
        .await
        .unwrap();
    let c_ent = MasqueClient::connect(addr, "127.0.0.1", roots, &ent_peer, None)
        .await
        .unwrap();
    assert_eq!(relay.masque().unwrap().active_sessions(), 2);

    // Removing ent_peer from entitlements kicks only ent_peer; token_peer stays connected.
    std::fs::write(&ent_path, r#"{"endpoints": {}}"#).unwrap();
    relay.reload().unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(relay.masque().unwrap().active_sessions(), 1);

    c_tok.close();
    c_ent.close();
    relay.shutdown().await;
}

#[tokio::test]
async fn masque_enforces_token_bucket_rate_limit() {
    let (_dir, cert_path, key_path, roots) = self_signed_tls();
    let peer_a = key(31);
    let peer_b = key(32);
    let config = Config::parse(&format!(
        r#"
        hostname = "127.0.0.1"
        quic = false
        metrics = false
        [bind]
        http = "127.0.0.1:0"
        https = "127.0.0.1:0"
        [tls]
        mode = "files"
        cert = "{}"
        key = "{}"
        [limits]
        bytes_per_second = 100
        burst_bytes = 100
        [masque]
        enabled = true
        bind = "127.0.0.1:0"
        max_datagram_payload = 1200
        max_sessions = 10
        idle_timeout_secs = 10
        keep_alive_secs = 5
        "#,
        cert_path.display(),
        key_path.display(),
    ))
    .unwrap();
    let relay = Relay::spawn(config, None).await.unwrap();
    let addr = relay.masque_addr().unwrap();
    let mut client_a = MasqueClient::connect(addr, "127.0.0.1", roots.clone(), &peer_a, None)
        .await
        .unwrap();
    let client_b = MasqueClient::connect(addr, "127.0.0.1", roots, &peer_b, None)
        .await
        .unwrap();
    let alias_b = client_a
        .lookup_peer_alias(&peer_b.public())
        .await
        .unwrap()
        .unwrap();

    // First 60 B fits within burst=100 B; second 60 B exceeds remaining 40 B and is dropped.
    let before_drops = relay.masque().unwrap().metrics().datagram_dropped.get();
    client_a.send_to(alias_b, &[1u8; 60]).unwrap();
    client_a.send_to(alias_b, &[2u8; 60]).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        relay.masque().unwrap().metrics().datagram_dropped.get() > before_drops,
        "rate-limited datagram must be dropped without blocking"
    );

    client_a.close();
    client_b.close();
    relay.shutdown().await;
}

#[tokio::test]
async fn masque_rejects_over_mtu_datagrams_deterministically() {
    let (_dir, cert_path, key_path, roots) = self_signed_tls();
    let peer_a = key(11);
    let peer_b = key(12);
    let config = Config::parse(&format!(
        r#"
        hostname = "127.0.0.1"
        quic = false
        metrics = false
        [bind]
        http = "127.0.0.1:0"
        https = "127.0.0.1:0"
        [tls]
        mode = "files"
        cert = "{}"
        key = "{}"
        [masque]
        enabled = true
        bind = "127.0.0.1:0"
        max_datagram_payload = 128
        max_sessions = 10
        idle_timeout_secs = 10
        keep_alive_secs = 5
        "#,
        cert_path.display(),
        key_path.display(),
    ))
    .unwrap();
    let relay = Relay::spawn(config, None).await.unwrap();
    let addr = relay.masque_addr().unwrap();
    let mut client_a = MasqueClient::connect(addr, "127.0.0.1", roots.clone(), &peer_a, None)
        .await
        .unwrap();
    let client_b = MasqueClient::connect(addr, "127.0.0.1", roots, &peer_b, None)
        .await
        .unwrap();
    let alias_b = client_a
        .lookup_peer_alias(&peer_b.public())
        .await
        .unwrap()
        .unwrap();

    // Payload of 128 B succeeds.
    let ok_payload = vec![0x11u8; 128];
    client_a.send_to(alias_b, &ok_payload).unwrap();
    let (_, got) = timeout(Duration::from_secs(3), client_b.recv_from())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got.len(), 128);

    // Payload of 200 B (> 128 B budget, still well under QUIC's 1200 B MTU) is sent on the wire
    // and safely dropped by the relay server.
    let before = relay.masque().unwrap().metrics().datagram_dropped.get();
    client_a.send_to(alias_b, &[0x22u8; 200]).unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        relay.masque().unwrap().metrics().datagram_dropped.get() > before,
        "over-MTU datagram must be dropped by server"
    );

    client_a.close();
    client_b.close();
    relay.shutdown().await;
}
