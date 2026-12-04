//! Ctrl-C must stop `airport-device run`, including while it is inside a
//! request or sleeping between reconnect attempts.
#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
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
        "airport-ctrl-c-{}-{}-{}",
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
        r#"{{"server":"{server}","device_id":"dev_test","device_name":"Ctrl-C Test","credential":"airport_dev_test","private_key":"{SECRET_KEY}","public_key":"cHVibGljLWtleQ=="}}"#
    );
    fs::write(&config, body).expect("config");
    (dir, config)
}

fn spawn_device(config: &Path) -> DeviceProcess {
    let child = Command::new(env!("CARGO_BIN_EXE_airport-device"))
        .arg("run")
        .env("AIRPORT_DEVICE_CONFIG", config)
        .env_remove("AIRPORT_SERVER")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn airport-device");
    DeviceProcess { child }
}

fn interrupt(child: &Child) {
    let status = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send SIGINT");
    assert!(status.success(), "kill -INT failed");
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

#[test]
fn ctrl_c_stops_the_device_while_it_waits_for_the_server() {
    // A listener that accepts the ticket request but never answers keeps the
    // process inside `session()`, so SIGINT has to cancel the request.
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let addr = listener.local_addr().expect("addr");
    let (accepted_tx, accepted_rx) = mpsc::channel();
    std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = accepted_tx.send(());
            // Hold the connection open without responding.
            std::thread::sleep(Duration::from_secs(10));
            drop(stream);
        }
    });

    let (dir, config) = temp_config(&format!("http://{addr}"));
    let mut process = spawn_device(&config);
    accepted_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("device contacted the stub server");

    interrupt(&process.child);
    let status = wait_for_exit(&mut process, Duration::from_secs(2))
        .expect("Ctrl-C must stop the device within 2 s");
    assert!(
        status.success(),
        "Ctrl-C must exit successfully, got {status:?}"
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn ctrl_c_stops_the_device_during_the_reconnect_backoff() {
    // Answer every ticket request with a non-retryable 500, so the first
    // attempt fails promptly and the process enters its reconnect sleep.
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = listener.accept() {
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.flush();
        }
    });

    let (dir, config) = temp_config(&format!("http://{addr}"));
    let mut process = spawn_device(&config);

    let stdout = process.child.stdout.take().expect("stdout");
    let (line_tx, line_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let reader = BufReader::new(stdout);
        let mut notified = false;
        for line in reader.lines().map_while(Result::ok) {
            if !notified && line.contains("Reconnecting in") {
                let _ = line_tx.send(());
                notified = true;
            }
        }
    });
    if line_rx.recv_timeout(Duration::from_secs(5)).is_err() {
        let status = process.child.try_wait();
        panic!("device did not enter the reconnect backoff; child status: {status:?}");
    }

    interrupt(&process.child);
    let status = wait_for_exit(&mut process, Duration::from_secs(2))
        .expect("Ctrl-C must interrupt the backoff within 2 s");
    assert!(
        status.success(),
        "Ctrl-C must exit successfully, got {status:?}"
    );
    let _ = fs::remove_dir_all(dir);
}
