//! BaoCode's relay: iroh-relay, admitting devices by key (bans first, optional
//! stateless Bearer tokens, then entitlements), one rate limit for all, metrics
//! with no identities in them, plus optional Protocol v3 / M3 services:
//! - RAM-only `/v1/rendezvous` encrypted short-code mailbox
//! - Ed25519-signed multi-region relay directory (`GET /v1/relays`)
//! - UDP/QUIC Datagram relay plane (`masque_relay`)

pub mod access;
pub mod config;
pub mod directory;
pub mod masque_relay;
pub mod rendezvous;
pub mod token;

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use iroh_metrics::Registry;
use iroh_relay::server::{
    self as relay, AcmeConfig, CertConfig, QuicConfig, RelayConfig, RelayService, Server,
    ServerConfig, TlsConfig,
};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinHandle};

const MAX_API_CONNS: usize = 1024;
const API_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

use crate::{
    access::{Entitlements, Gate, Rules, ids, parse_banned},
    config::{AccessFiles, Config, Limits, Tls},
    directory::{DirectoryStore, DirectoryVerifier},
    masque_relay::{MasqueHandle, MasqueRelay, MasqueSettings},
    rendezvous::{RendezvousStore, into_full_response},
    token::TokenVerifier,
};

/// A running relay. Stops when dropped.
pub struct Relay {
    server: Server,
    gate: Gate,
    loader: Arc<Loader>,
    drain_grace: Duration,
    rendezvous: Option<RendezvousStore>,
    rendezvous_addr: Option<SocketAddr>,
    directory: Option<DirectoryStore>,
    directory_addr: Option<SocketAddr>,
    masque: Option<MasqueRelay>,
    _tasks: Vec<Task>,
    _metrics: Option<iroh_metrics::service::MetricsServer>,
}

impl Relay {
    /// Starts the relay. [config_path] is read again now and then for new
    /// limits.
    pub async fn spawn(config: Config, config_path: Option<PathBuf>) -> Result<Self> {
        // For the entitlements URL's client; the relay names its own.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let loader = Arc::new(Loader::new(config.access.clone()));
        let rules = loader.load().context("access rules")?;
        let gate = Gate::new(rules);

        if config.tokens.enabled {
            let keys = TokenVerifier::parse_keys(&config.tokens.public_keys)
                .context("parsing [tokens].public_keys")?;
            let verifier = Arc::new(TokenVerifier::new(
                keys,
                config.tokens.clock_skew_secs,
                config.tokens.region.clone(),
            ));
            gate.set_token_verifier(Some(verifier));
        }

        let mut relay_config = RelayConfig::new(config.bind.http);
        relay_config.limits.client_rx = config.limits.rate_limit();
        relay_config.access = Arc::new(gate.clone());
        let mut quic = None;
        let mut masque_tls_config: Option<rustls::ServerConfig> = None;
        if let Some(tls) = &config.tls {
            let certs = certs(&config, tls).await?;
            if config.masque.enabled {
                let CertConfig::Manual { server_config } = &certs else {
                    bail!("masque needs tls mode files");
                };
                masque_tls_config = Some(server_config.clone());
            }
            if config.behind_proxy {
                // The proxy ends TLS for the relay, which answers it on
                // bind.http: the certificate is QUIC's alone.
                if config.quic {
                    let CertConfig::Manual { server_config } = certs else {
                        bail!("behind_proxy needs tls mode files");
                    };
                    let mut quic_config = QuicConfig::new(config.bind.quic);
                    quic_config.server_config = Some(server_config);
                    quic = Some(quic_config);
                }
            } else {
                relay_config.tls = Some(TlsConfig::new(config.bind.https, certs));
                if config.quic {
                    quic = Some(QuicConfig::new(config.bind.quic));
                }
            }
        }
        let mut server_config = ServerConfig::default();
        server_config.relay = Some(relay_config);
        server_config.quic = quic;
        let server = Server::spawn(server_config)
            .await
            .context("starting the relay")?;
        let service = server
            .relay_service()
            .cloned()
            .context("no relay service")?;

        let mut tasks = Vec::new();

        // Optional /v1/rendezvous mailbox and /v1/relays signed directory.
        let rendezvous = if config.rendezvous.enabled {
            let store = RendezvousStore::new(config.rendezvous.policy());
            let sweep_store = store.clone();
            tasks.push(Task(tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    sweep_store.sweep_expired();
                }
            })));
            Some(store)
        } else {
            None
        };

        let directory = if config.directory.enabled {
            let keys = DirectoryVerifier::parse_keys(&config.directory.public_keys)
                .context("parsing [directory].public_keys")?;
            let verifier = DirectoryVerifier::new(
                keys,
                config.directory.min_version,
                60,
                config.directory.allow_expired,
            );
            let store = DirectoryStore::new(config.directory.file.clone(), verifier);
            if config.directory.file.is_some() {
                store.reload().context("loading initial relay directory")?;
                let reload_store = store.clone();
                let every = Duration::from_secs(config.directory.reload_secs.max(1));
                tasks.push(Task(tokio::spawn(async move {
                    let mut last_error = String::new();
                    loop {
                        tokio::time::sleep(every).await;
                        match reload_store.reload() {
                            Ok(()) => last_error.clear(),
                            Err(e) => {
                                let msg = format!("{e:#}");
                                if msg != last_error {
                                    tracing::error!(
                                        "directory reload failed, keeping previous snapshot: {msg}"
                                    );
                                    last_error = msg;
                                }
                            }
                        }
                    }
                })));
            }
            Some(store)
        } else {
            None
        };

        let (rendezvous_addr, directory_addr) =
            spawn_v3_http_api(&config, rendezvous.clone(), directory.clone(), &mut tasks).await?;

        // Optional UDP/QUIC Datagram relay plane.
        let masque = if config.masque.enabled {
            let tls_cfg =
                masque_tls_config.context("masque requires tls mode = \"files\" certificate")?;
            let settings = MasqueSettings {
                bind: config.masque.bind,
                max_datagram_payload: config.masque.max_datagram_payload,
                max_sessions: config.masque.max_sessions,
                idle_timeout: Duration::from_secs(config.masque.idle_timeout_secs),
                keep_alive: Duration::from_secs(config.masque.keep_alive_secs),
                limits: config.limits,
            };
            Some(MasqueRelay::spawn(tls_cfg, gate.clone(), settings)?)
        } else {
            None
        };

        let metrics = if config.metrics {
            let mut registry = Registry::default();
            registry.register_all(server.metrics());
            registry.register(gate.metrics());
            if let Some(rz) = &rendezvous {
                registry.register(rz.metrics());
            }
            if let Some(mq) = &masque {
                registry.register(mq.metrics());
            }
            let server = iroh_metrics::service::MetricsServer::spawn(
                config.bind.metrics,
                Arc::new(registry),
            )
            .await
            .context("starting metrics")?;
            Some(server)
        } else {
            None
        };

        warn_unenforced_tiers(&config);

        let masque_handle = masque.as_ref().map(MasqueRelay::handle);
        tasks.push(Task(tokio::spawn(reload_loop(
            loader.clone(),
            gate.clone(),
            service.clone(),
            masque_handle,
            config_path,
            config.limits,
        ))));
        if loader.files.entitlements_url.is_some() {
            tasks.push(Task(tokio::spawn(fetch_loop(loader.clone(), gate.clone()))));
        }
        let drain_grace = Duration::from_secs(config.shutdown_drain_secs);
        tracing::info!(
            http = ?server.http_addr(),
            https = ?server.https_addr(),
            quic = ?server.quic_addr(),
            rendezvous = ?rendezvous_addr,
            directory = ?directory_addr,
            masque = ?masque.as_ref().map(MasqueRelay::local_addr),
            drain_secs = config.shutdown_drain_secs,
            "relay up"
        );
        Ok(Self {
            server,
            gate,
            loader,
            drain_grace,
            rendezvous,
            rendezvous_addr,
            directory,
            directory_addr,
            masque,
            _tasks: tasks,
            _metrics: metrics,
        })
    }

    /// Where the relay answers plain HTTP (the relay itself without TLS).
    pub fn http_addr(&self) -> Option<SocketAddr> {
        self.server.http_addr()
    }

    pub fn https_addr(&self) -> Option<SocketAddr> {
        self.server.https_addr()
    }

    pub fn quic_addr(&self) -> Option<SocketAddr> {
        self.server.quic_addr()
    }

    /// Where `/v1/rendezvous` is listening, if enabled.
    pub fn rendezvous_addr(&self) -> Option<SocketAddr> {
        self.rendezvous_addr
    }

    /// Where `GET /v1/relays` is listening, if enabled.
    pub fn directory_addr(&self) -> Option<SocketAddr> {
        self.directory_addr
    }

    /// Where the UDP/QUIC Datagram relay is listening, if enabled.
    pub fn masque_addr(&self) -> Option<SocketAddr> {
        self.masque.as_ref().map(MasqueRelay::local_addr)
    }

    /// Where Prometheus asks, if metrics are on.
    pub fn metrics_addr(&self) -> Option<SocketAddr> {
        self._metrics.as_ref().map(|m| m.local_addr())
    }

    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    pub fn rendezvous(&self) -> Option<&RendezvousStore> {
        self.rendezvous.as_ref()
    }

    pub fn directory(&self) -> Option<&DirectoryStore> {
        self.directory.as_ref()
    }

    pub fn masque(&self) -> Option<&MasqueRelay> {
        self.masque.as_ref()
    }

    pub fn service(&self) -> &RelayService {
        self.server.relay_service().expect("relay service")
    }

    /// Reads the access files now, rather than at the next tick; answers
    /// how many connected devices it shut out.
    pub fn reload(&self) -> Result<usize> {
        let masque_handle = self.masque.as_ref().map(MasqueRelay::handle);
        apply(
            &self.loader,
            &self.gate,
            self.service(),
            masque_handle.as_ref(),
        )
    }

    /// Asks the entitlements URL now.
    pub async fn fetch(&self) -> Result<()> {
        self.loader.fetch().await
    }

    /// Configured drain grace period before closing sockets on shutdown.
    pub fn drain_grace(&self) -> Duration {
        self.drain_grace
    }

    /// Marks the relay as draining so new connections are refused with
    /// `"draining"` and `baocode_relay_draining` flips to `1`.
    pub fn begin_drain(&self) {
        if !self.gate.is_draining() {
            self.gate.set_draining(true);
            tracing::info!(
                connected = self.gate.connected(),
                active_connections = self.gate.active_connections(),
                "relay draining: refusing new connections"
            );
        }
    }

    /// Runs until the server stops on its own.
    pub async fn join(&mut self) {
        let _ = self.server.join().await;
    }

    /// Marks draining and stops the server immediately.
    ///
    /// Note: `iroh-relay 1.4.1` does not expose an API to broadcast
    /// `RelayToClientMsg::Restarting` or customize `/healthz`; those are
    /// tracked for the M3 patch (see `docs/relay-evolution-v3.md`).
    pub async fn shutdown(self) {
        self.begin_drain();
        drop(self._tasks);
        if let Some(masque) = self.masque {
            masque.shutdown().await;
        }
        let _ = self.server.shutdown().await;
    }

    /// Enters draining mode and waits up to [grace] for connected devices to
    /// leave (stopping early when none remain or [abort] resolves) before
    /// shutting down the server.
    pub async fn drain_and_shutdown<F>(self, grace: Duration, abort: F)
    where
        F: std::future::Future<Output = ()>,
    {
        self.begin_drain();
        if !grace.is_zero() && self.gate.connected() > 0 {
            let deadline = tokio::time::Instant::now() + grace;
            tokio::pin!(abort);
            loop {
                if self.gate.connected() == 0 {
                    tracing::info!("drain complete: all devices disconnected");
                    break;
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    tracing::info!(
                        connected = self.gate.connected(),
                        active_connections = self.gate.active_connections(),
                        "drain grace elapsed; closing remaining connections"
                    );
                    break;
                }
                tokio::select! {
                    biased;
                    _ = &mut abort => {
                        tracing::info!("second signal received; aborting drain grace");
                        break;
                    }
                    _ = tokio::time::sleep(Duration::from_millis(100).min(deadline - now)) => {}
                }
            }
        }
        drop(self._tasks);
        if let Some(masque) = self.masque {
            masque.shutdown().await;
        }
        let _ = self.server.shutdown().await;
    }
}

async fn spawn_v3_http_api(
    config: &Config,
    rendezvous: Option<RendezvousStore>,
    directory: Option<DirectoryStore>,
    tasks: &mut Vec<Task>,
) -> Result<(Option<SocketAddr>, Option<SocketAddr>)> {
    match (rendezvous, directory) {
        (None, None) => Ok((None, None)),
        (Some(rz), Some(dir)) if config.rendezvous.bind == config.directory.bind => {
            let addr =
                spawn_api_listener(config.rendezvous.bind, Some(rz), Some(dir), tasks).await?;
            Ok((Some(addr), Some(addr)))
        }
        (rz, dir) => {
            let rz_addr = if let Some(rz) = rz {
                Some(spawn_api_listener(config.rendezvous.bind, Some(rz), None, tasks).await?)
            } else {
                None
            };
            let dir_addr = if let Some(dir) = dir {
                Some(spawn_api_listener(config.directory.bind, None, Some(dir), tasks).await?)
            } else {
                None
            };
            Ok((rz_addr, dir_addr))
        }
    }
}

async fn spawn_api_listener(
    bind: SocketAddr,
    rendezvous: Option<RendezvousStore>,
    directory: Option<DirectoryStore>,
    tasks: &mut Vec<Task>,
) -> Result<SocketAddr> {
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("binding v3 HTTP API on {bind}"))?;
    let local_addr = listener.local_addr().context("reading API local address")?;
    let permits = Arc::new(Semaphore::new(MAX_API_CONNS));
    tasks.push(Task(tokio::spawn(async move {
        loop {
            let Ok((stream, peer_addr)) = listener.accept().await else {
                break;
            };
            let Ok(permit) = permits.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let rz = rendezvous.clone();
            let dir = directory.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let peer_ip = peer_addr.ip();
                let service = service_fn(move |req: Request<Incoming>| {
                    let rz = rz.clone();
                    let dir = dir.clone();
                    async move {
                        let response = match req.uri().path() {
                            "/v1/rendezvous" => match rz {
                                Some(store) => store.handle_http(req, peer_ip).await,
                                None => not_found(),
                            },
                            "/v1/relays" => match dir {
                                Some(store) => store.handle_http(&req),
                                None => not_found(),
                            },
                            _ => not_found(),
                        };
                        Ok::<Response<Full<Bytes>>, std::convert::Infallible>(into_full_response(
                            response,
                        ))
                    }
                });
                let _ = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(API_HEADER_READ_TIMEOUT)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    })));
    Ok(local_addr)
}

fn not_found() -> Response<Bytes> {
    let mut res = Response::new(Bytes::from_static(b"not found"));
    *res.status_mut() = StatusCode::NOT_FOUND;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

fn warn_unenforced_tiers(config: &Config) {
    for tier in config.unenforced_tiers() {
        tracing::warn!("tier {tier}: own limits not enforced yet, [limits] applies");
    }
}

/// A task stopped with the relay.
struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn certs(config: &Config, tls: &Tls) -> Result<CertConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth();
    Ok(match tls {
        Tls::Letsencrypt {
            contact,
            dir,
            staging,
        } => {
            let contact = if contact.starts_with("mailto:") {
                contact.clone()
            } else {
                format!("mailto:{contact}")
            };
            CertConfig::LetsEncrypt {
                acme_config: AcmeConfig::letsencrypt(!staging)
                    .domains(vec![config.hostname.clone()])
                    .contact(vec![contact])
                    .cache_path(dir.clone()),
                server_config_builder: builder,
            }
        }
        Tls::Files { cert, key } => {
            let resolver = relay::reloading_resolver(
                &provider,
                cert.clone(),
                key.clone(),
                Duration::from_secs(3600),
            )
            .await
            .map_err(|e| anyhow!("certificate {}: {e}", cert.display()))?;
            CertConfig::Manual {
                server_config: builder.with_cert_resolver(resolver),
            }
        }
    })
}

/// Builds [Rules] from the access files and what the URL last answered.
pub struct Loader {
    files: AccessFiles,
    /// The URL's last answer, once there is one this run.
    fetched: Mutex<Option<Entitlements>>,
}

impl Loader {
    pub fn new(files: AccessFiles) -> Self {
        Self {
            files,
            fetched: Mutex::new(None),
        }
    }

    pub fn load(&self) -> Result<Rules> {
        let files = &self.files;
        let mut rules = Rules {
            default_tier: Some(files.default_tier.clone()).filter(|t| !t.is_empty()),
            ..Rules::default()
        };
        if let Some(path) = &files.entitlements {
            rules
                .entitled
                .extend(ids(&Entitlements::read(path)?.endpoints));
        }
        let fetched = self
            .fetched
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let remote = match (fetched, &files.cache) {
            (Some(fetched), _) => Some(fetched),
            (None, Some(cache)) if cache.exists() => match Entitlements::read(cache) {
                Ok(cached) => Some(cached),
                Err(e) => {
                    tracing::warn!("entitlements cache unreadable, ignored: {e:#}");
                    None
                }
            },
            _ => None,
        };
        if let Some(remote) = remote {
            rules.entitled.extend(ids(&remote.endpoints));
            rules.banned.extend(ids(&remote.banned));
        }
        if let Some(path) = &files.banned
            && path.exists()
        {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            rules.banned.extend(parse_banned(&text));
        }
        Ok(rules)
    }

    async fn fetch(&self) -> Result<()> {
        let Some(url) = &self.files.entitlements_url else {
            return Ok(());
        };
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .build()?;
        let mut request = client.get(url);
        if let Some(token) = &self.files.entitlements_token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await?.error_for_status()?;
        let entitlements: Entitlements = serde_json::from_slice(&response.bytes().await?)?;
        if let Some(cache) = &self.files.cache {
            write_atomically(cache, &serde_json::to_vec_pretty(&entitlements)?)?;
        }
        *self.fetched.lock().unwrap_or_else(|e| e.into_inner()) = Some(entitlements);
        Ok(())
    }
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<()> {
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, bytes).with_context(|| format!("writing {}", temp.display()))?;
    std::fs::rename(&temp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Puts the rules the files make now in force, disconnecting whom they
/// shut out.
fn apply(
    loader: &Loader,
    gate: &Gate,
    service: &RelayService,
    masque: Option<&MasqueHandle>,
) -> Result<usize> {
    let rules = loader.load()?;
    if rules == gate.rules() {
        return Ok(0);
    }
    let out = gate.set_rules(rules);
    for id in &out {
        service.clients().disconnect(*id, None);
    }
    if let Some(masque) = masque {
        masque.disconnect_revoked(gate);
    }
    if !out.is_empty() {
        tracing::info!(
            "access rules changed: {} connected device(s) shut out",
            out.len()
        );
    }
    Ok(out.len())
}

async fn reload_loop(
    loader: Arc<Loader>,
    gate: Gate,
    service: RelayService,
    masque: Option<MasqueHandle>,
    config_path: Option<PathBuf>,
    mut limits: Limits,
) {
    let every = Duration::from_secs(loader.files.reload_secs.max(1));
    let mut last_error = String::new();
    loop {
        tokio::time::sleep(every).await;
        let mut error = String::new();
        if let Err(e) = apply(&loader, &gate, &service, masque.as_ref()) {
            gate.metrics().reload_errors.inc();
            error = format!("{e:#}");
        }
        if let Some(path) = &config_path {
            match Config::read(path) {
                Ok(config) if config.limits != limits => {
                    limits = config.limits;
                    service.set_client_rate_limit(limits.rate_limit());
                    if let Some(masque) = &masque {
                        masque.set_rate_limit(limits);
                    }
                    tracing::info!(
                        "rate limit now {} B/s, burst {} B",
                        limits.bytes_per_second,
                        limits.burst_bytes
                    );
                    warn_unenforced_tiers(&config);
                }
                Ok(_) => {}
                Err(e) => error = format!("{e:#}"),
            }
        }
        // Said once, not every tick; the rules before stand meanwhile.
        if error != last_error && !error.is_empty() {
            tracing::error!("reload failed, keeping the rules in force: {error}");
        }
        last_error = error;
    }
}

async fn fetch_loop(loader: Arc<Loader>, gate: Gate) {
    let every = Duration::from_secs(loader.files.refresh_secs.max(10));
    loop {
        if let Err(e) = loader.fetch().await {
            gate.metrics().fetch_errors.inc();
            tracing::warn!("entitlements URL failed, the cache stands: {e:#}");
        }
        tokio::time::sleep(every).await;
    }
}
