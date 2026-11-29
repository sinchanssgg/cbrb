use crbb::node::{Config, PeerInfo};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Children(Vec<Child>);

impl Drop for Children {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn request(addr: &str, request: &str) -> Option<String> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn launch_node(path: &Path) -> Child {
    Command::new(env!("CARGO_BIN_EXE_node"))
        .arg("--config")
        .arg(path)
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn localhost_signed_authorization_and_mutual_tls_for_both_variants() {
    for (variant, restart, missing_reader) in [
        ("cbrb", false, false),
        ("cbrb-h", false, false),
        ("cbrb-h", true, false),
        ("cbrb-h", true, true),
    ] {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let tls = root.join("tls");
        let controller = env!("CARGO_BIN_EXE_controller");
        let status = Command::new(controller)
            .args(["generate-tls", "--n", "4", "--out-dir"])
            .arg(&tls)
            .status()
            .unwrap();
        assert!(status.success());
        let listen: Vec<_> = (0..5)
            .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
            .collect();
        let addrs: Vec<_> = listen
            .iter()
            .map(|listener| listener.local_addr().unwrap())
            .collect();
        drop(listen);
        let output = root.join("run.json");
        let bind = addrs[4].to_string();
        let mut children = Children(vec![Command::new(controller)
            .args([
                "serve",
                "--n",
                "4",
                "--t",
                "1",
                "--c",
                "0",
                "--message-len",
                "32",
                "--readers",
                "2,3",
                "--auth-delay-ms",
                if restart { "4000" } else { "0" },
                "--observation-ms",
                if missing_reader { "1500" } else { "15000" },
                "--report-grace-ms",
                if missing_reader { "100" } else { "5000" },
                "--bind",
                &bind,
                "--signing-key",
            ])
            .arg(tls.join("controller.key"))
            .arg("--out")
            .arg(&output)
            .stdout(Stdio::null())
            .spawn()
            .unwrap()]);
        let forged = r#"{"id":0,"metrics":null,"signature":[]}"#;
        let http_request = format!("POST /ready HTTP/1.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", forged.len(), forged);
        let start_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(response) = request(&bind, &http_request) {
                assert!(response.starts_with("HTTP/1.0 401"), "{response}");
                break;
            }
            assert!(Instant::now() < start_deadline, "controller did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        let pubkey = std::fs::read(tls.join("controller.pub"))
            .unwrap()
            .try_into()
            .unwrap();
        for id in 0..4 {
            let payload = if id == 0 { vec![0x42; 32] } else { vec![] };
            let cfg = Config {
                node_id: id,
                n: 4,
                t: 1,
                c: 0,
                message_len: 32,
                sender_id: 0,
                mid: (0, 1),
                payload,
                peers: (0..4)
                    .map(|id| PeerInfo {
                        id,
                        addr: addrs[id as usize].to_string(),
                    })
                    .collect(),
                controller_addr: format!("http://{bind}"),
                tls_cert_pem: std::fs::read(tls.join(format!("nodes/{id}-cert.pem"))).unwrap(),
                tls_key_pem: std::fs::read(tls.join(format!("nodes/{id}-key.pem"))).unwrap(),
                ca_cert_pem: std::fs::read(tls.join("ca-cert.pem")).unwrap(),
                controller_pubkey: pubkey,
                controller_receipt_key: std::fs::read(tls.join(format!("nodes/{id}-receipt.key")))
                    .unwrap()
                    .try_into()
                    .unwrap(),
                report_payload_hash: true,
                experiment_clock: Default::default(),
                checkpoint_path: (restart && id != 0)
                    .then(|| root.join(format!("{id}.checkpoint"))),
                variant: variant.to_owned(),
                byzantine: Default::default(),
                timeout_ms: 15_000,
            };
            let path = root.join(format!("{id}.json"));
            std::fs::write(&path, serde_json::to_vec(&cfg).unwrap()).unwrap();
            children.0.push(launch_node(&path));
        }
        if restart {
            let initial_deadline = Instant::now() + Duration::from_secs(8);
            loop {
                let progress =
                    request(&bind, "GET /progress HTTP/1.0\r\n\r\n").and_then(|response| {
                        response.split_once("\r\n\r\n").and_then(|(_, body)| {
                            serde_json::from_str::<serde_json::Value>(body).ok()
                        })
                    });
                if let Some(progress) = progress {
                    if progress["adopted"] == serde_json::json!([0, 1, 2, 3])
                        && progress["reported"]
                            .as_array()
                            .unwrap()
                            .contains(&serde_json::json!(0))
                    {
                        assert_eq!(progress["authorized"], false);
                        break;
                    }
                }
                assert!(
                    Instant::now() < initial_deadline,
                    "checkpoint phase did not complete"
                );
                std::thread::sleep(Duration::from_millis(20));
            }
            for mut process in children.0.drain(1..) {
                process.kill().unwrap();
                process.wait().unwrap();
            }
            for id in 1..4 {
                assert!(root.join(format!("{id}.checkpoint")).is_file());
                if missing_reader && id == 3 {
                    continue;
                }
                children
                    .0
                    .push(launch_node(&root.join(format!("{id}.json"))));
            }
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while !output.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(25));
        }
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output).unwrap()).unwrap();
        assert_eq!(report["readers"], serde_json::json!([2, 3]));
        assert_eq!(report["release"]["clock"], "monotonic");
        assert_eq!(report["release"]["uncertainty_ns"], 0);
        let release = report["release"]["ns"].as_u64().unwrap();
        assert_eq!(report["byzantine"], serde_json::json!([]));
        let mut first_hash = None;
        for id in 0..4 {
            let row = &report["nodes"][id.to_string()];
            if missing_reader && id == 3 {
                assert!(
                    row.is_null(),
                    "the watchdog should finalize with a missing reader"
                );
                continue;
            }
            assert!(
                row["vk_adopted_at_ns"].is_number(),
                "{variant} node {id}: {row}"
            );
            assert_eq!(
                row["delivered"],
                [2, 3].contains(&id),
                "{variant} node {id}: {row}"
            );
            assert_eq!(row["foreign_shares_after_cleanup"], 0);
            assert_eq!(row["pending_after_cleanup"], 0);
            if [2, 3].contains(&id) {
                assert_eq!(row["delivery"]["clock"], "monotonic");
                assert_eq!(row["delivery"]["uncertainty_ns"], 0);
                assert!(row["delivery"]["ns"].as_u64().unwrap() >= release);
                let hash = row["delivered_hash"].as_str().unwrap();
                assert_eq!(row["distinct_shares_verified"], 2);
                assert_eq!(hash, *first_hash.get_or_insert(hash));
                assert!(
                    row["cert_adopted_at_ns"].as_u64().unwrap()
                        >= row["vk_adopted_at_ns"].as_u64().unwrap()
                );
            }
        }
    }
}
