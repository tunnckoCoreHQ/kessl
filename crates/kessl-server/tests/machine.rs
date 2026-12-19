//! `init` then `run` of the real binary on this machine.

use std::fs;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

const BINARY: &str = env!("CARGO_BIN_EXE_kessl-server");

/// A running server that stops when the test ends.
struct Running {
    process: Child,
    address: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn run(dir: &Path, store: &str) -> Running {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let address = format!("127.0.0.1:{port}");
    let process = Command::new(BINARY)
        .args(["run", "--dir"])
        .arg(dir)
        .args(["--store", store, "--listen", &address])
        .spawn()
        .unwrap();
    let running = Running { process, address };

    let deadline = Instant::now() + Duration::from_secs(20);
    while TcpStream::connect(&running.address).is_err() {
        assert!(Instant::now() < deadline, "the server does not listen");
        sleep(Duration::from_millis(50));
    }

    running
}

#[test]
#[ignore = "needs systemd-creds for the user, with a TPM"]
fn init_then_run_serve_a_vault_in_a_temp_folder() {
    let folder = tempfile::tempdir().unwrap();
    let dir = folder.path().join("config");
    let store = format!("file://{}", folder.path().join("data").display());

    let init = Command::new(BINARY)
        .args(["init", "--dir"])
        .arg(&dir)
        .args(["--store", &store])
        .output()
        .unwrap();
    let recovery_key = String::from_utf8(init.stdout).unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    assert!(
        recovery_key.starts_with("AGE-SECRET-KEY-"),
        "{recovery_key}"
    );
    assert!(folder.path().join("data/vault/meta.age").is_file());
    assert!(dir.join("server.key").is_file());
    let token = fs::read_to_string(dir.join("client.token")).unwrap();
    let authorization = format!("Bearer {token}");

    let again = Command::new(BINARY)
        .args(["init", "--dir"])
        .arg(&dir)
        .args(["--store", &store])
        .output()
        .unwrap();
    assert!(
        !again.status.success(),
        "a second init keeps the first vault"
    );

    let server = run(&dir, &store);
    let status = ureq::get(format!("http://{}/v1/status", server.address))
        .header("Authorization", &authorization)
        .call()
        .unwrap()
        .body_mut()
        .read_to_string()
        .unwrap();
    assert_eq!(status, r#"{"locked":false}"#);
    let refused = ureq::get(format!("http://{}/v1/status", server.address)).call();
    assert!(matches!(refused, Err(ureq::Error::StatusCode(401))));

    let entry = r#"{"site":"example.com","name":"alice","secret":{"kind":"note","text":"a note"}}"#;
    let created = ureq::post(format!("http://{}/v1/entries", server.address))
        .header("Authorization", &authorization)
        .header("Content-Type", "application/json")
        .send(entry)
        .unwrap();
    assert_eq!(created.status(), 201);
    drop(server);

    let restarted = run(&dir, &store);
    let entries = ureq::get(format!(
        "http://{}/v1/entries?site=example.com",
        restarted.address
    ))
    .header("Authorization", &authorization)
    .call()
    .unwrap()
    .body_mut()
    .read_to_string()
    .unwrap();
    assert!(entries.contains(r#""name":"alice""#), "{entries}");
}
