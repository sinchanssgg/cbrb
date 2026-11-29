//! Trusted experiment coordinator for one CBRB instance.

use anyhow::{ensure, Context, Result};
use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use clap::{Parser, Subcommand};
use crbb::experiment_clock::{EventStamp, ExperimentClock};
use crbb::node::{ControlReceipt, Metrics, ReaderCertificate};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::info;

#[derive(Parser)]
#[command(about = "CBRB experiment controller")]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080")]
        bind: SocketAddr,
        #[arg(long)]
        n: u32,
        #[arg(long)]
        t: u32,
        #[arg(long)]
        c: u32,
        #[arg(long)]
        message_len: usize,
        #[arg(long, default_value_t = 0)]
        sender_id: u32,
        #[arg(long, default_value_t = 1)]
        sequence: u64,
        /// Reader IDs selected by the experiment. Defaults to the first non-sender.
        #[arg(long, value_delimiter = ',')]
        readers: Vec<u32>,
        /// Delay after the sender and designated peers adopt the commitment.
        #[arg(long, default_value_t = 1000)]
        auth_delay_ms: u64,
        /// Wait for these participants to adopt before authorization. Defaults to all.
        #[arg(long, value_delimiter = ',')]
        wait_for: Vec<u32>,
        #[arg(long, default_value = "tls/controller.key")]
        signing_key: PathBuf,
        /// Node receipt public keys. Defaults to receipts.json next to the signing key.
        #[arg(long)]
        receipt_keys: Option<PathBuf>,
        /// Fault set supplied by the experiment harness.
        #[arg(long, value_delimiter = ',')]
        byzantine: Vec<u32>,
        #[arg(long, default_value = "monotonic")]
        clock: ExperimentClock,
        /// Count deliveries up to this many milliseconds after release.
        #[arg(long, default_value_t = 15000)]
        observation_ms: u64,
        /// Allow this many extra milliseconds for delivery reports to arrive.
        #[arg(long, default_value_t = 5000)]
        report_grace_ms: u64,
        /// Finalize a partial report if setup and authorization stall.
        #[arg(long, default_value_t = 200000)]
        run_timeout_ms: u64,
        #[arg(long, default_value = "run.json")]
        out: PathBuf,
    },
    GenerateTls {
        #[arg(long)]
        n: u32,
        #[arg(long, default_value = "tls")]
        out_dir: PathBuf,
    },
}

struct Controller {
    n: u32,
    t: u32,
    c: u32,
    state: Mutex<Experiment>,
    wait_for: BTreeSet<u32>,
    auth_delay: Duration,
    certificate: ReaderCertificate,
    receipt_keys: Vec<VerifyingKey>,
    message_len: usize,
    out: PathBuf,
    byzantine: BTreeSet<u32>,
    clock: ExperimentClock,
    observation_ms: u64,
    report_grace: Duration,
}

#[derive(Default)]
struct Experiment {
    ready: BTreeSet<u32>,
    adopted: BTreeSet<u32>,
    release_scheduled: bool,
    release: Option<EventStamp>,
    finalized: bool,
    metrics: BTreeMap<u32, Metrics>,
}

#[derive(Serialize)]
struct Report<'a> {
    n: u32,
    t: u32,
    c: u32,
    message_len: usize,
    mid: (u32, u64),
    readers: &'a [u32],
    nodes: &'a BTreeMap<u32, Metrics>,
    byzantine: &'a BTreeSet<u32>,
    release: Option<EventStamp>,
    observation_ms: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    match Args::parse().command {
        Command::GenerateTls { n, out_dir } => generate_tls(n, &out_dir),
        Command::Serve {
            bind,
            n,
            t,
            c,
            message_len,
            sender_id,
            sequence,
            mut readers,
            wait_for,
            auth_delay_ms,
            signing_key,
            receipt_keys,
            byzantine,
            clock,
            observation_ms,
            report_grace_ms,
            run_timeout_ms,
            out,
        } => {
            ensure!(
                crbb::protocol::valid_population(n, t, c) && sender_id < n,
                "invalid population"
            );
            ensure!(
                byzantine.iter().all(|&id| id < n)
                    && byzantine.iter().copied().collect::<BTreeSet<_>>().len() == byzantine.len()
                    && byzantine.len() <= t as usize,
                "invalid experiment fault set"
            );
            ensure!(
                observation_ms > 0 && run_timeout_ms > 0,
                "invalid experiment time limit"
            );
            clock.check()?;
            if readers.is_empty() {
                readers.push((0..n).find(|&id| id != sender_id).unwrap());
            }
            readers.sort_unstable();
            ensure!(
                readers.iter().all(|&id| id < n && id != sender_id)
                    && readers.windows(2).all(|pair| pair[0] != pair[1]),
                "invalid reader set"
            );
            ensure!(
                wait_for.iter().all(|&id| id < n),
                "invalid adoption participant"
            );
            let wait_for = if wait_for.is_empty() {
                (0..n).collect()
            } else {
                wait_for.into_iter().chain([sender_id]).collect()
            };
            let receipt_keys =
                receipt_keys.unwrap_or_else(|| signing_key.with_file_name("receipts.json"));
            let public_bytes: Vec<[u8; 32]> =
                serde_json::from_slice(&std::fs::read(receipt_keys)?)?;
            ensure!(
                public_bytes.len() == n as usize,
                "expected one receipt key per node"
            );
            let receipt_keys = public_bytes
                .iter()
                .map(VerifyingKey::from_bytes)
                .collect::<Result<Vec<_>, _>>()?;
            let bytes = zeroize::Zeroizing::new(std::fs::read(signing_key)?);
            let key =
                SigningKey::from_bytes(bytes.as_slice().try_into().context("invalid signing key")?);
            let mid = (sender_id, sequence);
            let signature = key
                .sign(&ReaderCertificate::signing_bytes(mid, &readers))
                .to_bytes()
                .to_vec();
            let controller = Arc::new(Controller {
                n,
                t,
                c,
                state: Mutex::default(),
                wait_for,
                auth_delay: Duration::from_millis(auth_delay_ms),
                receipt_keys,
                certificate: ReaderCertificate {
                    mid,
                    readers,
                    signature,
                },
                message_len,
                out,
                byzantine: byzantine.into_iter().collect(),
                clock,
                observation_ms,
                report_grace: Duration::from_millis(report_grace_ms),
            });
            let app = Router::new()
                .route("/register", post(register))
                .route("/ready", post(ready))
                .route("/adopted", post(adopted))
                .route("/start", get(start))
                .route("/progress", get(progress))
                .route("/cert", get(certificate))
                .route("/done", post(done))
                .route("/finished", get(finished))
                .with_state(controller.clone());
            let listener = tokio::net::TcpListener::bind(bind).await?;
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(run_timeout_ms)).await;
                let mut state = controller.state.lock().await;
                if state.release.is_none() {
                    controller.write_report(&mut state).await;
                }
            });
            info!(addr = %bind, "controller listening");
            axum::serve(listener, app).await?;
            Ok(())
        }
    }
}

impl Controller {
    fn authenticated(&self, receipt: &ControlReceipt, event: &str) -> bool {
        self.receipt_keys
            .get(receipt.id as usize)
            .is_some_and(|key| receipt.verify(self.certificate.mid, event, key))
    }
}

async fn register(
    State(controller): State<Arc<Controller>>,
    Json(req): Json<ControlReceipt>,
) -> StatusCode {
    if controller.authenticated(&req, "register") {
        StatusCode::OK
    } else {
        StatusCode::UNAUTHORIZED
    }
}

async fn ready(
    State(controller): State<Arc<Controller>>,
    Json(req): Json<ControlReceipt>,
) -> StatusCode {
    if !controller.authenticated(&req, "ready") {
        return StatusCode::UNAUTHORIZED;
    }
    controller.state.lock().await.ready.insert(req.id);
    StatusCode::OK
}

async fn adopted(
    State(controller): State<Arc<Controller>>,
    Json(req): Json<ControlReceipt>,
) -> StatusCode {
    if !controller.authenticated(&req, "adopted") {
        return StatusCode::UNAUTHORIZED;
    }
    let mut state = controller.state.lock().await;
    if !state.ready.contains(&req.id) {
        return StatusCode::BAD_REQUEST;
    }
    state.adopted.insert(req.id);
    if !state.release_scheduled && !state.finalized && controller.wait_for.is_subset(&state.adopted)
    {
        state.release_scheduled = true;
        let release_time = tokio::time::Instant::now() + controller.auth_delay;
        let controller = controller.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(release_time).await;
            let observation_end = {
                let mut state = controller.state.lock().await;
                if state.finalized {
                    return;
                }
                match controller.clock.stamp() {
                    Ok(stamp) => state.release = Some(stamp),
                    Err(error) => {
                        tracing::error!(%error, "could not timestamp certificate release");
                        controller.write_report(&mut state).await;
                        return;
                    }
                }
                tokio::time::Instant::now()
                    + Duration::from_millis(controller.observation_ms)
                    + controller.report_grace
            };
            tokio::time::sleep_until(observation_end).await;
            let mut state = controller.state.lock().await;
            controller.write_report(&mut state).await;
        });
    }
    StatusCode::OK
}

async fn start(State(controller): State<Arc<Controller>>) -> Json<serde_json::Value> {
    let go = controller.state.lock().await.ready.len() == controller.n as usize;
    Json(serde_json::json!({"go": go}))
}

async fn progress(State(controller): State<Arc<Controller>>) -> Json<serde_json::Value> {
    let state = controller.state.lock().await;
    Json(serde_json::json!({
        "adopted": state.adopted,
        "reported": state.metrics.keys().collect::<Vec<_>>(),
        "authorized": state.release.is_some(),
    }))
}

async fn certificate(State(controller): State<Arc<Controller>>) -> Json<Option<ReaderCertificate>> {
    let state = controller.state.lock().await;
    Json(state.release.map(|_| controller.certificate.clone()))
}

async fn done(
    State(controller): State<Arc<Controller>>,
    Json(req): Json<ControlReceipt>,
) -> StatusCode {
    if !controller.authenticated(&req, "done") {
        return StatusCode::UNAUTHORIZED;
    }
    let Some(metrics) = req.metrics.filter(|metrics| metrics.node_id == req.id) else {
        return StatusCode::BAD_REQUEST;
    };
    let mut state = controller.state.lock().await;
    if state.finalized {
        return StatusCode::OK;
    }
    state.metrics.entry(req.id).or_insert(metrics);
    if state.metrics.len() == controller.n as usize && !controller.write_report(&mut state).await {
        return StatusCode::INTERNAL_SERVER_ERROR;
    }
    StatusCode::OK
}

impl Controller {
    async fn write_report(&self, state: &mut Experiment) -> bool {
        if state.finalized {
            return true;
        }
        let report = Report {
            n: self.n,
            t: self.t,
            c: self.c,
            message_len: self.message_len,
            mid: self.certificate.mid,
            readers: &self.certificate.readers,
            nodes: &state.metrics,
            byzantine: &self.byzantine,
            release: state.release,
            observation_ms: self.observation_ms,
        };
        let result = async {
            let temp = self.out.with_extension("json.tmp");
            tokio::fs::write(&temp, serde_json::to_vec_pretty(&report)?).await?;
            tokio::fs::rename(&temp, &self.out).await?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if let Err(error) = result {
            tracing::error!(%error, "could not write metrics");
            return false;
        }
        state.finalized = true;
        true
    }
}

async fn finished(State(controller): State<Arc<Controller>>) -> Json<serde_json::Value> {
    let finished = controller.state.lock().await.finalized;
    Json(serde_json::json!({"finished": finished}))
}

fn generate_tls(n: u32, dir: &Path) -> Result<()> {
    ensure!(n > 0, "at least one TLS identity is required");
    std::fs::create_dir_all(dir.join("nodes"))?;
    let tls = crbb::test_support::generate_tls(n)?;
    std::fs::write(dir.join("ca-cert.pem"), &tls.ca)?;
    let mut receipt_keys = Vec::with_capacity(n as usize);
    for (i, (cert, key)) in tls.certs.iter().zip(&tls.keys).enumerate() {
        let receipt_key = SigningKey::generate(&mut OsRng);
        write_secret(
            &dir.join(format!("nodes/{i}-receipt.key")),
            &receipt_key.to_bytes(),
        )?;
        receipt_keys.push(receipt_key.verifying_key().to_bytes());
        std::fs::write(dir.join(format!("nodes/{i}-cert.pem")), cert)?;
        write_secret(&dir.join(format!("nodes/{i}-key.pem")), key)?;
    }
    std::fs::write(
        dir.join("receipts.json"),
        serde_json::to_vec(&receipt_keys)?,
    )?;
    let key = SigningKey::generate(&mut OsRng);
    write_secret(&dir.join("controller.key"), &key.to_bytes())?;
    std::fs::write(dir.join("controller.pub"), key.verifying_key().as_bytes())?;
    Ok(())
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)?;
    Ok(())
}
