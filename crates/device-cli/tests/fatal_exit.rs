//! A permanent failure must stop `airport-device run`, not loop forever
//! reprinting the same error. Before this, every failed session was retried
//! with backoff, so a rejected credential or a wrong `--server` never surfaced
//! to whoever started the process.
#![cfg(unix)]

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// 32 zero bytes, base64 encoded. The stub never completes a handshake, so the
/// key only has to parse.
// A real 32-byte key: an all-zero key is rejected at load (W16).
const SECRET_KEY: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";

struct DeviceProcess {
    child: Child,
}

impl Drop for DeviceProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn temp_config(server: &str) -> (PathBuf, PathBuf) {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let unique = format!(
        "airport-fatal-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    );
    let dir = std::env::temp_dir().join(unique);
    fs::create_dir_all(&dir).expect("temp dir");
    let config = dir.join("device.json");
    let body = format!(
        r#"{{"server":"{server}","device_id":"dev_test","device_name":"Fatal Test","credential":"airport_dev_test","private_key":"{SECRET_KEY}","public_key":"cHVibGljLWtleQ=="}}"#
    );
    fs::write(&config, body).expect("config");
    (dir, config)
}

fn spawn_device(config: &Path) -> DeviceProcess {
    let child = Command::new(env!("CARGO_BIN_EXE_airport-device"))
        .arg("run")
        .env("AIRPORT_DEVICE_CONFIG", config)
        .env_remove("AIRPORT_SERVER")
        .env_remove("AIRPORT_CA_CERT")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn airport-device");
    DeviceProcess { child }
}

fn wait_for_exit(
    process: &mut DeviceProcess,
    timeout: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = process.child.try_wait().expect("try_wait") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn drain(mut pipe: impl Read) -> String {
    let mut text = String::new();
    let _ = pipe.read_to_string(&mut text);
    text
}

/// Answer every request with the same fixed HTTP response.
fn stub_http(response: &'static str) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let mut request = [0u8; 2048];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });
    addr
}

fn assert_fatal_exit(config: &Path, expected: &str) {
    let mut process = spawn_device(config);
    let status = wait_for_exit(&mut process, Duration::from_secs(10))
        .unwrap_or_else(|| panic!("the device kept retrying instead of exiting on a fatal error"));
    assert!(
        !status.success(),
        "a fatal error must exit non-zero, got {status:?}"
    );

    let stderr = drain(process.child.stderr.take().expect("stderr"));
    assert!(
        stderr.contains(expected),
        "stderr should explain the failure ({expected:?}), got: {stderr}"
    );
}

#[test]
fn a_rejected_credential_stops_the_tunnel() {
    let addr =
        stub_http("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    let (dir, config) = temp_config(&format!("http://{addr}"));

    assert_fatal_exit(&config, "ticket request failed (403");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_server_that_is_not_airport_stops_the_tunnel() {
    // A 200 that is not a ticket means `--server` points at something else;
    // retrying would never change that.
    let addr = stub_http(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello world",
    );
    let (dir, config) = temp_config(&format!("http://{addr}"));

    assert_fatal_exit(&config, "did not answer with an Airport ticket");

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn a_server_url_without_a_scheme_stops_the_tunnel() {
    // Rejected before any traffic, so this needs no stub server. The scheme is
    // now checked when the config is loaded (W16), so the message comes from the
    // config loader rather than from `session()`; both say what to use.
    let (dir, config) = temp_config("airport.example.com:8787");

    assert_fatal_exit(&config, "has no scheme; use https://host[:port]");

    let _ = fs::remove_dir_all(dir);
}
