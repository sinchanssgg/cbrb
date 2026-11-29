//! Node runtime: TLS transport, peer connections, dispatch, metrics.

use crate::experiment_clock::{EventStamp, ExperimentClock};

use crate::message::{Message, Mid};
use crate::protocol::{In, Node, Out};
use anyhow::{bail, Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::VecDeque;
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

const MAX_FRAME: usize = 32 * 1024 * 1024;

// ================= Wire format =================

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Envelope {
    pub from: u32,
    pub msg: Message,
}

async fn write_frame<W: AsyncWriteExt + Unpin, T: Serialize>(w: &mut W, v: &T) -> Result<()> {
    let b = Zeroizing::new(bincode::serialize(v)?);
    if b.len() > MAX_FRAME {
        bail!("frame too large: {}", b.len());
    }
    w.write_u32(b.len() as u32).await?;
    w.write_all(&b).await?;
    w.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncReadExt + Unpin, T: DeserializeOwned>(r: &mut R) -> Result<T> {
    let n = r.read_u32().await? as usize;
    if n > MAX_FRAME {
        bail!("frame too large: {}", n);
    }
    let mut b = Zeroizing::new(vec![0u8; n]);
    r.read_exact(&mut b).await?;
    use bincode::Options;
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(n as u64)
        .reject_trailing_bytes()
        .deserialize(&b)?)
}

// ================= Config =================

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct PeerInfo {
    pub id: u32,
    pub addr: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Config {
    pub node_id: u32,
    pub n: u32,
    pub t: u32,
    pub c: u32,
    pub message_len: usize,
    pub sender_id: u32,
    pub mid: Mid,
    pub payload: Vec<u8>,
    pub peers: Vec<PeerInfo>,
    pub controller_addr: String,
    pub tls_cert_pem: Vec<u8>,
    pub tls_key_pem: Vec<u8>,
    pub ca_cert_pem: Vec<u8>,
    #[serde(default)]
    pub variant: String,
    #[serde(default)]
    pub byzantine: crate::byzantine::ByzantineConfig,
    pub controller_pubkey: [u8; 32],
    pub controller_receipt_key: [u8; 32],
    #[serde(default)]
    pub report_payload_hash: bool,
    #[serde(default)]
    pub checkpoint_path: Option<PathBuf>,
    #[serde(default)]
    pub experiment_clock: ExperimentClock,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
}

// ================= Pre-authorization checkpoints =================

#[derive(Serialize, Deserialize)]
struct Checkpoint {
    node_id: u32,
    mid: Mid,
    n: u32,
    t: u32,
    c: u32,
    message_len: usize,
    variant: crate::variant::Variant,
    authority: [u8; 32],
    vk: crate::crypto::CommitVec,
    own: crate::crypto::SharePair,
}

impl Checkpoint {
    fn load(path: &Path, cfg: &Config, node: &mut Node) -> Result<bool> {
        if Self::sealed_path(path).try_exists()? {
            bail!("checkpoint cannot resume after authorization");
        }
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        use std::io::Read;
        let mut bytes = Zeroizing::new(Vec::new());
        file.take((MAX_FRAME as u64) * 2 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_FRAME * 2 {
            bail!("checkpoint exceeds the size limit");
        }
        use bincode::Options;
        let state: Self = bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .with_limit(bytes.len() as u64)
            .reject_trailing_bytes()
            .deserialize(&bytes)?;
        if (
            state.node_id,
            state.mid,
            state.n,
            state.t,
            state.c,
            state.message_len,
            state.variant,
            state.authority,
        ) != (
            cfg.node_id,
            cfg.mid,
            cfg.n,
            cfg.t,
            cfg.c,
            cfg.message_len,
            node.variant,
            cfg.controller_pubkey,
        ) || !node.restore(cfg.mid, state.vk, state.own)
        {
            bail!("checkpoint does not match the node or contains an invalid share");
        }
        Ok(true)
    }

    fn write(path: &Path, cfg: &Config, node: &Node) -> Result<bool> {
        let instance = &node.instances[&cfg.mid];
        let (Some(vk), Some(own)) = (&instance.vk, &instance.own_share) else {
            return Ok(false);
        };
        let state = Self {
            node_id: cfg.node_id,
            mid: cfg.mid,
            n: cfg.n,
            t: cfg.t,
            c: cfg.c,
            message_len: cfg.message_len,
            variant: node.variant,
            authority: cfg.controller_pubkey,
            vk: vk.clone(),
            own: own.clone(),
        };
        let parent = path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        use std::io::Write;
        let bytes = Zeroizing::new(bincode::serialize(&state)?);
        temp.as_file_mut().write_all(&bytes)?;
        temp.as_file().sync_all()?;
        temp.persist_noclobber(path)?;
        sync_directory(parent)?;
        Ok(true)
    }

    fn sealed_path(path: &Path) -> PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(".authorized");
        PathBuf::from(name)
    }

    fn seal(path: &Path) -> Result<()> {
        let file = Self::sealed_path(path);
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)?
            .sync_all()?;
        let parent = file
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        sync_directory(parent)
    }
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::File::open(path)?.sync_all()?;
    let _ = path;
    Ok(())
}

// ================= Certificate =================

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ReaderCertificate {
    pub mid: Mid,
    pub readers: Vec<u32>,
    pub signature: Vec<u8>,
}

impl ReaderCertificate {
    /// Serialize the (mid, readers) tuple in the exact format the controller signs.
    pub fn signing_bytes(mid: Mid, readers: &[u32]) -> Vec<u8> {
        let mut m = Vec::with_capacity(12 + readers.len() * 4);
        m.extend_from_slice(&mid.0.to_le_bytes());
        m.extend_from_slice(&mid.1.to_le_bytes());
        m.extend_from_slice(&(readers.len() as u32).to_le_bytes());
        for r in readers {
            m.extend_from_slice(&r.to_le_bytes());
        }
        m
    }

    pub fn verify(&self, controller_pubkey: &[u8; 32]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(controller_pubkey) else {
            return false;
        };
        let Ok(sig_bytes): Result<[u8; 64], _> = self.signature.as_slice().try_into() else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = Self::signing_bytes(self.mid, &self.readers);
        vk.verify_strict(&msg, &sig).is_ok()
    }
}

// ================= Metrics =================

#[derive(Clone, Serialize, Deserialize, Default, Debug)]
pub struct Metrics {
    pub node_id: u32,
    pub variant: String,
    pub is_reader: bool,
    pub byzantine: bool,
    pub timed_out: bool,
    pub peak_pending: usize,
    pub messages_sent_by_type: HashMap<String, u64>,
    pub messages_received_by_type: HashMap<String, u64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub vk_adopted_at_ns: Option<u64>,
    pub cert_adopted_at_ns: Option<u64>,
    pub recon_done_at_ns: Option<u64>,
    #[serde(default)]
    pub delivery: Option<EventStamp>,
    pub done_at_ns: Option<u64>,
    pub delivered: bool,
    pub valid_encoding: Option<bool>,
    pub delivered_hash: Option<String>,
    pub distinct_shares_verified: u64,
    pub own_share_retained_after_cleanup: bool,
    pub foreign_shares_after_cleanup: u64,
    pub pending_after_cleanup: u64,
    pub peak_pending_payload_bytes: u64,
}

/// Authenticate controller inputs independently of the HTTP transport.
#[derive(Serialize, Deserialize)]
pub struct ControlReceipt {
    pub id: u32,
    pub metrics: Option<Metrics>,
    signature: Vec<u8>,
}

impl ControlReceipt {
    fn message(&self, mid: Mid, event: &str) -> Result<Vec<u8>> {
        // Value canonicalizes map keys before the metrics are serialized.
        let metrics = serde_json::to_value(&self.metrics)?;
        Ok(serde_json::to_vec(&(
            "cbrb/controller/v1",
            mid,
            event,
            self.id,
            metrics,
        ))?)
    }

    fn sign(
        id: u32,
        mid: Mid,
        event: &str,
        metrics: Option<Metrics>,
        key: &SigningKey,
    ) -> Result<Self> {
        let mut receipt = Self {
            id,
            metrics,
            signature: Vec::new(),
        };
        receipt.signature = key.sign(&receipt.message(mid, event)?).to_bytes().to_vec();
        Ok(receipt)
    }

    pub fn verify(&self, mid: Mid, event: &str, key: &VerifyingKey) -> bool {
        let Ok(signature) = Signature::from_slice(&self.signature) else {
            return false;
        };
        let Ok(message) = self.message(mid, event) else {
            return false;
        };
        key.verify_strict(&message, &signature).is_ok()
    }
}

fn default_timeout() -> u64 {
    180_000
}

enum Event {
    Peer(Envelope),
    Cert(ReaderCertificate),
}

fn msg_kind(m: &Message) -> &'static str {
    match m {
        Message::Carry { .. } => "CARRY",
        Message::Echo { .. } => "ECHO",
        Message::Ready { .. } => "READY",
        Message::Share { .. } => "SHARE",
        Message::Supply { .. } => "SUPPLY",
        Message::Request { .. } => "REQ",
        Message::Reply { .. } => "REPLY",
    }
}

fn peer_name(id: u32) -> ServerName<'static> {
    ServerName::try_from(format!("node-{id}.cbrb.invalid")).expect("valid peer name")
}

fn tls_material(cfg: &Config) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = rustls_pemfile::certs(&mut &cfg.tls_cert_pem[..])
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut &cfg.tls_key_pem[..])?.context("no TLS key")?;
    Ok((certs, key))
}

fn tls_configs(cfg: &Config) -> Result<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut &cfg.ca_cert_pem[..]) {
        roots.add(cert?)?;
    }
    let roots = Arc::new(roots);
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots.clone(),
        provider.clone(),
    )
    .build()?;
    let (certs, key) = tls_material(cfg)?;
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs.clone(), key.clone_key())?;
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(certs, key)?;
    Ok((Arc::new(server), Arc::new(client)))
}

impl Config {
    fn validate(&self) -> Result<()> {
        if !crate::protocol::valid_population(self.n, self.t, self.c)
            || self.node_id >= self.n
            || self.sender_id >= self.n
            || self.mid.0 != self.sender_id
            || (self.node_id == self.sender_id && self.payload.len() != self.message_len)
            || (self.node_id != self.sender_id && !self.payload.is_empty())
            || (self.node_id == self.sender_id && self.checkpoint_path.is_some())
            || self.timeout_ms == 0
        {
            bail!("invalid population, instance, timeout or payload");
        }
        if self.peers.len() != self.n as usize
            || self
                .peers
                .iter()
                .map(|peer| peer.id)
                .collect::<BTreeSet<_>>()
                != (0..self.n).collect()
        {
            bail!("peer list must contain each process ID exactly once");
        }
        let rows = u64::from(self.t) + u64::from(self.c) + 1;
        let coords = crate::crypto::num_coords(self.message_len) as u64;
        if rows
            .saturating_mul(coords.saturating_mul(32).saturating_add(8))
            .saturating_add(64)
            >= MAX_FRAME as u64
            || coords.saturating_mul(64).saturating_add(64) >= MAX_FRAME as u64
        {
            bail!("message or commitment exceeds the transport frame limit");
        }
        Ok(())
    }
}

pub async fn run(mut cfg: Config) -> Result<()> {
    cfg.validate()?;
    cfg.experiment_clock.check()?;
    let variant = crate::variant::Variant::try_parse(&cfg.variant)?;
    let (server, client) = tls_configs(&cfg)?;
    cfg.tls_key_pem.zeroize();
    let receipt_key = SigningKey::from_bytes(&cfg.controller_receipt_key);
    cfg.controller_receipt_key.zeroize();
    let start_instant = Instant::now();
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Event>(8192);
    let mut node = Node::new(cfg.node_id, cfg.n, cfg.t, cfg.c, cfg.message_len)
        .with_variant(variant)
        .with_byzantine(cfg.byzantine.clone());
    let checkpoint = cfg.checkpoint_path.as_deref();
    let mut checkpoint_saved = match checkpoint {
        Some(path) => Checkpoint::load(path, &cfg, &mut node)?,
        None => false,
    };
    let addr = &cfg
        .peers
        .iter()
        .find(|peer| peer.id == cfg.node_id)
        .unwrap()
        .addr;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("bind {addr}"))?;
    let mut tasks = JoinSet::new();
    let connections = inbound_tx.clone();
    let acceptor = tokio_rustls::TlsAcceptor::from(server);
    let (my_id, n, mid) = (cfg.node_id, cfg.n, cfg.mid);
    tasks.spawn(async move {
        let mut handlers = JoinSet::new();
        loop {
            tokio::select! {
                connection = listener.accept() => {
                    let Ok((stream, _)) = connection else { break };
                    let acceptor = acceptor.clone();
                    let events = connections.clone();
                    handlers.spawn(async move {
                        if let Err(err) = serve_inbound(stream, acceptor, events, my_id, n, mid).await {
                            tracing::debug!(%err, "connection closed");
                        }
                    });
                }
                _ = handlers.join_next(), if !handlers.is_empty() => {}
            }
        }
    });

    let mut peers = HashMap::new();
    for peer in cfg.peers.iter().filter(|peer| peer.id != cfg.node_id) {
        let (tx, rx) = mpsc::unbounded_channel();
        peers.insert(peer.id, tx);
        tasks.spawn(outbound_loop(peer.clone(), my_id, client.clone(), rx));
    }

    let deadline = tokio::time::Instant::now() + Duration::from_millis(cfg.timeout_ms);
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let addr = cfg.controller_addr.trim_end_matches('/');
    for path in ["register", "ready"] {
        let url = format!("{addr}/{path}");
        let receipt = ControlReceipt::sign(my_id, mid, path, None, &receipt_key)?;
        tokio::time::timeout_at(deadline, async {
            loop {
                if let Ok(response) = http.post(&url).json(&receipt).send().await {
                    response.error_for_status()?;
                    return Ok::<_, anyhow::Error>(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .context("controller registration timed out")??;
    }
    wait_flag(&http, &format!("{addr}/start"), "go", deadline).await?;

    {
        let url = format!("{addr}/cert");
        let http = http.clone();
        let pk = cfg.controller_pubkey;
        tasks.spawn(async move {
            loop {
                if let Ok(response) = http.get(&url).send().await {
                    if let Ok(Some(cert)) = response.json::<Option<ReaderCertificate>>().await {
                        if cert.mid == mid
                            && cert.verify(&pk)
                            && !cert.readers.is_empty()
                            && cert.readers.iter().all(|&id| id < n && id != mid.0)
                            && cert.readers.windows(2).all(|pair| pair[0] < pair[1])
                        {
                            let _ = inbound_tx.send(Event::Cert(cert)).await;
                            break;
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
    }

    let mut metrics = Metrics {
        node_id: my_id,
        variant: variant.name().to_owned(),
        byzantine: cfg.byzantine.is_byzantine(),
        ..Default::default()
    };
    if checkpoint_saved {
        metrics.vk_adopted_at_ns = Some(elapsed_ns(start_instant));
        let receipt = ControlReceipt::sign(my_id, mid, "adopted", None, &receipt_key)?;
        http.post(format!("{addr}/adopted"))
            .json(&receipt)
            .send()
            .await?
            .error_for_status()?;
    }
    let mut local_events = VecDeque::new();
    let mut rng = rand::rngs::OsRng;
    if my_id == mid.0 {
        let outs = node.initiate(&mut rng, mid, &cfg.payload);
        cfg.payload.zeroize();
        dispatch(
            &peers,
            &mut local_events,
            &mut metrics,
            my_id,
            outs,
            start_instant,
            cfg.report_payload_hash,
            cfg.experiment_clock,
        )?;
    }
    let mut reported = false;
    let finished_url = format!("{addr}/finished");
    let mut poll = tokio::time::interval(Duration::from_millis(50));
    while tokio::time::Instant::now() < deadline {
        let event = if let Some(env) = local_events.pop_front() {
            Event::Peer(env)
        } else {
            tokio::select! {
                event = inbound_rx.recv() => match event { Some(event) => event, None => break },
                _ = tokio::time::sleep_until(deadline) => break,
                _ = poll.tick(), if reported => {
                    if flag(&http, &finished_url, "finished").await {
                        return Ok(());
                    }
                    continue;
                }
            }
        };
        let input = match event {
            Event::Peer(env) => {
                if env.msg.mid() != mid {
                    continue;
                }
                if env.from != my_id {
                    increment(&mut metrics.messages_received_by_type, &env.msg);
                    metrics.bytes_received += bincode::serialized_size(&env)?;
                }
                In::Recv {
                    from: env.from,
                    msg: env.msg,
                }
            }
            Event::Cert(cert) => {
                if my_id != mid.0 {
                    if let Some(path) = checkpoint {
                        Checkpoint::seal(path)?;
                    }
                    metrics.cert_adopted_at_ns = Some(elapsed_ns(start_instant));
                }
                In::Certificate {
                    mid,
                    readers: cert.readers.into_iter().collect(),
                }
            }
        };
        let outs = node.handle(&mut rng, input);
        dispatch(
            &peers,
            &mut local_events,
            &mut metrics,
            my_id,
            outs,
            start_instant,
            cfg.report_payload_hash,
            cfg.experiment_clock,
        )?;
        let Some(inst) = node.instances.get(&mid) else {
            continue;
        };
        if let Some(path) = checkpoint {
            if !checkpoint_saved && inst.reader_set.is_none() {
                checkpoint_saved = Checkpoint::write(path, &cfg, &node)?;
            }
        }
        if inst.vk.is_some()
            && metrics.vk_adopted_at_ns.is_none()
            && (checkpoint.is_none() || checkpoint_saved || inst.reader_set.is_some())
        {
            metrics.vk_adopted_at_ns = Some(elapsed_ns(start_instant));
            let receipt = ControlReceipt::sign(my_id, mid, "adopted", None, &receipt_key)?;
            http.post(format!("{addr}/adopted"))
                .json(&receipt)
                .send()
                .await?
                .error_for_status()?;
        }
        if inst.reader_set.is_some() && metrics.cert_adopted_at_ns.is_none() {
            metrics.cert_adopted_at_ns = Some(elapsed_ns(start_instant));
        }
        metrics.is_reader = inst
            .reader_set
            .as_ref()
            .is_some_and(|readers| readers.contains(&my_id));
        metrics.peak_pending = inst.peak_pending;
        metrics.peak_pending_payload_bytes = metrics
            .peak_pending_payload_bytes
            .max((inst.peak_pending * crate::crypto::num_coords(cfg.message_len) * 64) as u64);
        let complete = if my_id == mid.0 {
            inst.vk.is_some()
        } else {
            inst.reader_set.as_ref().is_some_and(|readers| {
                (inst.own_dispatched || cfg.byzantine.is_byzantine())
                    && (!readers.contains(&my_id) || inst.recon_done)
            })
        };
        if complete && !reported && local_events.is_empty() {
            update_metrics(&mut metrics, inst);
            report(&http, addr, &mut metrics, start_instant, mid, &receipt_key).await?;
            reported = true;
        }
    }
    if !reported {
        metrics.timed_out = true;
        if let Some(inst) = node.instances.get(&mid) {
            update_metrics(&mut metrics, inst);
        }
        report(&http, addr, &mut metrics, start_instant, mid, &receipt_key).await?;
        warn!(node = my_id, "instance deadline reached");
    }
    Ok(())
}

fn update_metrics(metrics: &mut Metrics, inst: &crate::protocol::Instance) {
    metrics.distinct_shares_verified = inst.distinct_shares_verified as u64;
    metrics.own_share_retained_after_cleanup = inst.own_share.is_some();
    metrics.foreign_shares_after_cleanup = inst.shares.len() as u64;
    metrics.pending_after_cleanup = inst.pending.len() as u64;
}

async fn report(
    http: &reqwest::Client,
    addr: &str,
    metrics: &mut Metrics,
    start: Instant,
    mid: Mid,
    key: &SigningKey,
) -> Result<()> {
    metrics.done_at_ns = Some(elapsed_ns(start));
    let receipt = ControlReceipt::sign(metrics.node_id, mid, "done", Some(metrics.clone()), key)?;
    http.post(format!("{addr}/done"))
        .json(&receipt)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn wait_flag(
    http: &reqwest::Client,
    url: &str,
    key: &str,
    deadline: tokio::time::Instant,
) -> Result<()> {
    tokio::time::timeout_at(deadline, async {
        while !flag(http, url, key).await {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {key}"))?;
    Ok(())
}

async fn flag(http: &reqwest::Client, url: &str, key: &str) -> bool {
    if let Ok(response) = http.get(url).send().await {
        if let Ok(value) = response.json::<serde_json::Value>().await {
            return value[key].as_bool().unwrap_or(false);
        }
    }
    false
}

fn elapsed_ns(start: Instant) -> u64 {
    start.elapsed().as_nanos() as u64
}

fn increment(counts: &mut HashMap<String, u64>, msg: &Message) {
    *counts.entry(msg_kind(msg).to_owned()).or_default() += 1;
}

fn dispatch(
    peers: &HashMap<u32, mpsc::UnboundedSender<Envelope>>,
    local: &mut VecDeque<Envelope>,
    metrics: &mut Metrics,
    id: u32,
    outs: Vec<Out>,
    start: Instant,
    report_payload_hash: bool,
    clock: ExperimentClock,
) -> Result<()> {
    if outs.iter().any(|out| matches!(out, Out::Deliver(..))) {
        metrics.delivery = Some(clock.stamp()?);
        metrics.recon_done_at_ns = Some(elapsed_ns(start));
    }
    for out in outs {
        match out {
            Out::ToAll(msg) => {
                let env = Envelope { from: id, msg };
                for peer in peers.values() {
                    send(peer, env.clone(), metrics)?;
                }
                local.push_back(env);
            }
            Out::To(dst, msg) => {
                let env = Envelope { from: id, msg };
                if dst == id {
                    local.push_back(env);
                } else {
                    send(&peers[&dst], env, metrics)?;
                }
            }
            Out::Deliver(_, payload) => {
                use sha2::{Digest, Sha256};
                metrics.delivered = true;
                metrics.valid_encoding = Some(payload.is_some());
                // Application-side experiment output. The protocol state retains neither value.
                if report_payload_hash {
                    metrics.delivered_hash = payload
                        .as_ref()
                        .map(|bytes| hex::encode(Sha256::digest(&**bytes)));
                }
                info!(node = id, "delivered");
            }
        }
    }
    Ok(())
}

fn send(
    peer: &mpsc::UnboundedSender<Envelope>,
    env: Envelope,
    metrics: &mut Metrics,
) -> Result<()> {
    increment(&mut metrics.messages_sent_by_type, &env.msg);
    metrics.bytes_sent += bincode::serialized_size(&env)?;
    peer.send(env)
        .map_err(|_| anyhow::anyhow!("peer writer stopped"))?;
    Ok(())
}

async fn serve_inbound(
    stream: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    events: mpsc::Sender<Event>,
    my_id: u32,
    n: u32,
    mid: Mid,
) -> Result<()> {
    let mut tls = acceptor.accept(stream).await?;
    let id = tls.read_u32().await?;
    if id >= n || id == my_id {
        bail!("unexpected peer ID {id}");
    }
    let chain = tls
        .get_ref()
        .1
        .peer_certificates()
        .context("missing client certificate")?;
    let leaf = chain.first().context("missing client certificate")?;
    let leaf = rustls::server::ParsedCertificate::try_from(leaf)?;
    rustls::client::verify_server_name(&leaf, &peer_name(id))?;
    loop {
        let mut env: Envelope = read_frame(&mut tls).await?;
        env.from = id;
        if env.msg.mid() == mid {
            events.send(Event::Peer(env)).await?;
        }
        tls.write_u8(1).await?;
        tls.flush().await?;
    }
}

async fn outbound_loop(
    peer: PeerInfo,
    my_id: u32,
    client: Arc<rustls::ClientConfig>,
    mut rx: mpsc::UnboundedReceiver<Envelope>,
) {
    let connector = tokio_rustls::TlsConnector::from(client);
    let mut tls = None;
    while let Some(env) = rx.recv().await {
        loop {
            let result = tokio::time::timeout(Duration::from_secs(5), async {
                if tls.is_none() {
                    let tcp = TcpStream::connect(&peer.addr).await?;
                    tcp.set_nodelay(true)?;
                    let mut connection = connector.connect(peer_name(peer.id), tcp).await?;
                    connection.write_u32(my_id).await?;
                    tls = Some(connection);
                }
                let connection = tls.as_mut().unwrap();
                write_frame(connection, &env).await?;
                if connection.read_u8().await? != 1 {
                    bail!("invalid acknowledgement");
                }
                Ok::<_, anyhow::Error>(())
            })
            .await;
            if matches!(result, Ok(Ok(()))) {
                break;
            }
            tls = None;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}
