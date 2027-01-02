//! Tests of the whole server. They start it as a process of its own.

// The tests stop it with a signal and sign in without a certificate.
#![cfg(all(unix, debug_assertions))]

use std::fs::File;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::time::{Duration, Instant};

struct Server {
    process: Child,
    port: u16,
    metrics_port: u16,
}

impl Server {
    /// Start a server that keeps its keys in memory, and its audit log in `dir`.
    fn start(dir: &Path) -> Self {
        let path = dir.join("output.txt");
        let output = || std::fs::read_to_string(&path).unwrap();
        for _ in 0..10 {
            // Another program can take a free port before the server does. Then it exits.
            let free = [(); 2].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
            let [port, metrics_port] = free.map(|socket| socket.local_addr().unwrap().port());
            let file = File::create(&path).unwrap();
            let process = Command::new(env!("CARGO_BIN_EXE_hsm-server"))
                .env_clear()
                .env("HSM_ALLOW_INSECURE_TRANSPORT", "true")
                .env("HSM_AUDIT_DIR", dir.join("audit"))
                .env("HSM_REST_PORT", port.to_string())
                .env("HSM_METRICS_PORT", metrics_port.to_string())
                .stdout(file.try_clone().unwrap())
                .stderr(file)
                .spawn()
                .unwrap();
            let mut server = Self {
                process,
                port,
                metrics_port,
            };
            let started = || output().contains("HSM Server started successfully");
            wait_until(|| started() || server.exited().is_some());
            if started() {
                return server;
            }
        }
        panic!("the server does not start: {}", output());
    }

    fn exited(&mut self) -> Option<ExitStatus> {
        self.process.try_wait().unwrap()
    }

    /// Tell the server to stop, as Kubernetes does it, and wait for its end.
    fn stop(&mut self) -> ExitStatus {
        let id = self.process.id().to_string();
        let sent = Command::new("kill").args(["-TERM", &id]).status().unwrap();
        assert!(sent.success());
        wait_until(|| self.exited().is_some());
        self.exited().unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(60), "waited too long");
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Send a JSON request. The answer is empty if the server stops before it is sent.
fn post(port: u16, path: &str, token: &str, body: serde_json::Value) -> String {
    send(port, "POST", path, token, body)
}

fn send(port: u16, method: &str, path: &str, token: &str, body: serde_json::Value) -> String {
    let body = body.to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\
         Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all((head + &body).as_bytes()).unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    let (_, body) = answer.split_once("\r\n\r\n").unwrap_or_default();
    body.to_string()
}

/// The entries in the audit log of a server that was started in `dir`
fn audit_log(dir: &Path) -> Vec<serde_json::Value> {
    let log = std::fs::read_to_string(dir.join("audit/audit.log")).unwrap_or_default();
    let entries = log
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok());
    entries.collect()
}

/// A normal stop does not interrupt a change, and the audit log gets its result.
#[test]
fn test_stop_completes_a_running_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server::start(dir.path());
    let port = server.port;
    let user = serde_json::json!({ "username": "admin", "password": "dev" });
    let session = post(port, "/auth/dev-login", "", user);
    let session: serde_json::Value = serde_json::from_str(&session).unwrap();
    let token = session["token"].as_str().unwrap().to_string();

    // The server needs some time to make such a key.
    let spec = serde_json::json!({ "algorithm": "RSA4096", "purpose": "SIGN" });
    let client = std::thread::spawn(move || post(port, "/keys", &token, spec));
    wait_until(|| audit_log(dir.path()).len() > 1);
    assert!(server.stop().success());
    client.join().unwrap();

    let log = audit_log(dir.path());
    let entries: Vec<_> = log
        .iter()
        .map(|e| (&e["operation"], &e["result"]))
        .collect();
    let success = &serde_json::json!("success");
    let operations =
        ["login", "authorize_generate_key", "generate_key"].map(serde_json::Value::from);
    let expected = operations.each_ref().map(|operation| (operation, success));
    assert_eq!(entries, expected);
}

/// Not every request without a session has an entry, but a stop loses none of them.
#[test]
fn test_stop_logs_the_number_of_failed_sign_ins() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = Server::start(dir.path());
    for _ in 0..12 {
        post(server.port, "/keys", "no-session", serde_json::json!({}));
    }
    assert!(server.stop().success());

    let log = audit_log(dir.path());
    assert_eq!(log.len(), 11);
    let address = log[0]["metadata"]["address"].as_str().unwrap();
    assert!(address.starts_with("127.0.0.1:"), "{address}");
    let reason = &log[10]["result"]["failure"]["reason"];
    assert_eq!(reason, "2 more in the same hour");
}

/// The metrics say what the server has done, and which keys and sessions it has.
#[test]
fn test_metrics_count_operations_errors_keys_and_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let admin = serde_json::json!({ "username": "admin", "password": "dev" });
    let session = post(server.port, "/auth/dev-login", "", admin);
    let session: serde_json::Value = serde_json::from_str(&session).unwrap();
    let call = |path: &str, body: &serde_json::Value| {
        let token = session["token"].as_str().unwrap();
        post(server.port, path, token, body.clone())
    };
    let spec = serde_json::json!({ "algorithm": "ED25519", "purpose": "SIGN" });
    let key: serde_json::Value = serde_json::from_str(&call("/keys", &spec)).unwrap();
    let key = format!("/keys/{}", key["key_id"].as_str().unwrap());
    let data = serde_json::json!({ "data": "aGVsbG8=" });
    for _ in 0..3 {
        call(&format!("{key}/sign"), &data);
    }
    call(&format!("{key}/rotate"), &serde_json::json!({}));
    // The old key can't sign any more, and a client without a session can't do anything.
    call(&format!("{key}/sign"), &data);
    post(server.port, "/keys", "no-session", spec);

    let nothing = serde_json::Value::Null;
    let metrics = send(server.metrics_port, "GET", "/metrics", "", nothing);
    for line in [
        r#"hsm_operations_total{algorithm="ED25519",namespace="default",operation="sign",status="success"} 3"#,
        r#"hsm_operations_total{algorithm="",namespace="default",operation="sign",status="failure"} 1"#,
        r#"hsm_operations_total{algorithm="",namespace="",operation="generate_key",status="failure"} 1"#,
        r#"hsm_operation_errors_total{error_type="not_found",operation="sign"} 1"#,
        r#"hsm_operation_errors_total{error_type="unauthorized",operation="generate_key"} 1"#,
        r#"hsm_operation_duration_seconds_count{algorithm="ED25519",operation="sign"} 3"#,
        r#"hsm_keys_total{namespace="default",state="active",type="ED25519"} 1"#,
        r#"hsm_keys_total{namespace="default",state="deactivated",type="ED25519"} 1"#,
        "hsm_active_sessions 1",
    ] {
        let found = metrics.lines().any(|found| found == line);
        assert!(found, "no {line} in\n{metrics}");
    }
}
