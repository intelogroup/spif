//! Black-box tests for the sidecar's resource limits and strict-header mode.
//! Spawns the real `spif-sidecar` binary against an in-process mock upstream.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Mock upstream: /plain -> 200, /badb64 -> 200 with a non-base64 x-spif, /hang -> sleeps.
fn spawn_upstream() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for conn in l.incoming().flatten() {
            thread::spawn(move || {
                let mut conn = conn;
                let mut buf = [0u8; 4096];
                let n = conn.read(&mut buf).unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                if head.contains("GET /hang") {
                    thread::sleep(Duration::from_secs(20));
                    return;
                }
                let extra = if head.contains("GET /badb64") { "x-spif: !!!not-base64!!!\r\n" } else { "" };
                let _ = write!(
                    conn,
                    "HTTP/1.1 200 OK\r\n{extra}Content-Length: 2\r\nConnection: close\r\n\r\nok"
                );
            });
        }
    });
    port
}

struct Sidecar(Child, u16);
impl Drop for Sidecar {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn_sidecar(upstream: u16, strict: bool) -> Sidecar {
    let port = free_port();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_spif-sidecar"));
    cmd.args(["-p", &port.to_string(), "-u", &format!("http://127.0.0.1:{upstream}")])
        .env("SPIF_SIDECAR_UPSTREAM_TIMEOUT_SECS", "2")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if strict {
        cmd.arg("--strict-header");
    }
    let child = cmd.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "sidecar did not start");
        thread::sleep(Duration::from_millis(50));
    }
    Sidecar(child, port)
}

/// Send raw request bytes, return the HTTP status code (0 if no response).
fn status_of(port: u16, raw: &str) -> u16 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while let Ok(n) = s.read(&mut buf) {
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        if out.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&out);
    text.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0)
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
}

#[test]
fn proxies_plain_response() {
    let sc = spawn_sidecar(spawn_upstream(), false);
    assert_eq!(status_of(sc.1, &get("/plain")), 200);
}

#[test]
fn oversized_declared_body_is_rejected_413() {
    let sc = spawn_sidecar(spawn_upstream(), false);
    let req = "POST /plain HTTP/1.1\r\nHost: x\r\nContent-Length: 70000000\r\nConnection: close\r\n\r\n";
    assert_eq!(status_of(sc.1, req), 413);
}

#[test]
fn hung_upstream_times_out_and_sidecar_recovers() {
    let sc = spawn_sidecar(spawn_upstream(), false);
    let t = Instant::now();
    assert_eq!(status_of(sc.1, &get("/hang")), 502);
    assert!(t.elapsed() < Duration::from_secs(10), "timeout not honored");
    assert_eq!(status_of(sc.1, &get("/plain")), 200);
}

#[test]
fn invalid_base64_header_passes_by_default_and_blocks_when_strict() {
    let up = spawn_upstream();
    let lax = spawn_sidecar(up, false);
    assert_eq!(status_of(lax.1, &get("/badb64")), 200);
    let strict = spawn_sidecar(up, true);
    assert_eq!(status_of(strict.1, &get("/badb64")), 403);
    assert_eq!(status_of(strict.1, &get("/plain")), 200);
}
