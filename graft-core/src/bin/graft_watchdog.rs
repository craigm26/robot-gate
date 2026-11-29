//! `graft-watchdog`: Zero-GIL, sub-millisecond Rust stop-lane & supervisor heartbeat daemon.
//!
//! Eliminates Python GIL contention on software stop-lanes and heartbeat timeouts.
//! Uses monotonic `std::time::Instant` (immune to NTP wall-clock steps) and caps
//! concurrent TCP handler threads (HTTP 503 if exceeded) to prevent thread-exhaustion DoS.
//!
//! Safety boundary: deterministic software watchdog & stop-lane — NEVER replaces
//! certified hardwired ISO 13850 hardware emergency stops or ISO 13849-1 safety relays.
//!
//! Endpoints:
//!   GET  /health     -> JSON state (armed/tripped, last heartbeat age, stop count) [unauthenticated]
//!   POST /stop       -> Immediate sub-millisecond software stop latch (fail-safe) [unauthenticated]
//!   POST /heartbeat  -> Refresh supervisor liveness timestamp [Authorization: Bearer <token>]
//!   POST /clear      -> Clear stop latch only when heartbeat is fresh [Authorization: Bearer <token>]

use std::collections::hash_map::RandomState;
use std::fs::File;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NO_HEARTBEAT: u64 = u64::MAX;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const DEFAULT_TOKEN_ENV: &str = "GRAFT_WATCHDOG_TOKEN";

/// Constant-time byte slice comparison (no short-circuit exit on first mismatch).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff: usize = a.len() ^ b.len();
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        diff |= (a[i] ^ b[i]) as usize;
    }
    if a.len() > min_len {
        for &byte in &a[min_len..] {
            diff |= (byte as usize) | 1;
        }
    } else if b.len() > min_len {
        for &byte in &b[min_len..] {
            diff |= (byte as usize) | 1;
        }
    }
    diff == 0
}

/// Generate a 32-byte (64-hex-char) random token using `/dev/urandom`, falling back to
/// stdlib `RandomState` + high-resolution clock + PID without adding external crates.
fn generate_ephemeral_token() -> String {
    let mut bytes = [0u8; 32];
    let urandom_ok = File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .is_ok();
    if !urandom_ok {
        let pid = std::process::id() as u64;
        let t0 = Instant::now();
        for chunk in 0..4usize {
            let rs = RandomState::new();
            let mut hasher = rs.build_hasher();
            let wall_nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            hasher.write_u64(pid);
            hasher.write_usize(chunk);
            hasher.write_u128(wall_nanos);
            hasher.write_u128(t0.elapsed().as_nanos());
            let word = hasher.finish().to_le_bytes();
            bytes[chunk * 8..(chunk + 1) * 8].copy_from_slice(&word);
        }
    }
    let mut hex = String::with_capacity(64);
    for b in &bytes {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

/// Resolve Bearer token from `--token-file`, `--token-env`, or ephemeral startup secret.
fn resolve_auth_token(token_env: &str, token_file: Option<&str>) -> (String, &'static str) {
    if let Some(path) = token_file {
        match std::fs::read_to_string(path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    return (trimmed.to_string(), "token_file");
                }
                eprintln!(
                    "[graft-watchdog] WARNING: --token-file '{}' was empty; falling back to env/ephemeral token",
                    path
                );
            }
            Err(err) => {
                eprintln!(
                    "[graft-watchdog] WARNING: unable to read --token-file '{}': {}; falling back to env/ephemeral token",
                    path, err
                );
            }
        }
    }

    if let Ok(raw) = std::env::var(token_env) {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return (trimmed.to_string(), "env");
        }
    }

    let ephemeral = generate_ephemeral_token();
    eprintln!(
        "[graft-watchdog] NOTICE: no bearer token found in env '{}' or --token-file; generated ephemeral 32-byte session token for POST /heartbeat & POST /clear (set {} or --token-file to share a secret with the supervisor)",
        token_env, token_env
    );
    (ephemeral, "ephemeral")
}

/// Extract `<token>` from an HTTP `Authorization: Bearer <token>` header (case-insensitive header & scheme).
fn extract_bearer_token(req: &str) -> Option<&str> {
    for line in req.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            if name.trim().eq_ignore_ascii_case("authorization") {
                let val = value.trim();
                let mut parts = val.splitn(2, char::is_whitespace);
                let scheme = parts.next().unwrap_or("");
                let token = parts.next().unwrap_or("").trim();
                if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
                    return Some(token);
                }
            }
        }
    }
    None
}

struct WatchdogState {
    start: Instant,
    tripped: AtomicBool,
    heartbeat_ms: AtomicU64,
    stop_count: AtomicU64,
    active_connections: AtomicUsize,
    timeout_ms: u64,
    auth_token: String,
}

struct ConnectionGuard {
    state: Arc<WatchdogState>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.state.active_connections.fetch_sub(1, Ordering::SeqCst);
    }
}

impl WatchdogState {
    fn new(timeout_ms: u64) -> Self {
        Self::with_token(timeout_ms, generate_ephemeral_token())
    }

    fn with_token(timeout_ms: u64, auth_token: String) -> Self {
        let effective_token = if auth_token.trim().is_empty() {
            generate_ephemeral_token()
        } else {
            auth_token.trim().to_string()
        };
        Self {
            start: Instant::now(),
            tripped: AtomicBool::new(true), // Fail-closed on boot until supervisor clears
            heartbeat_ms: AtomicU64::new(NO_HEARTBEAT),
            stop_count: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            timeout_ms,
            auth_token: effective_token,
        }
    }

    fn is_authorized(&self, req: &str) -> bool {
        if self.auth_token.is_empty() {
            return false;
        }
        match extract_bearer_token(req) {
            Some(provided) => constant_time_eq(provided.as_bytes(), self.auth_token.as_bytes()),
            None => false,
        }
    }

    /// Monotonic milliseconds elapsed since daemon start (immune to NTP/wall-clock jumps).
    #[inline]
    fn monotonic_ms(&self) -> u64 {
        self.start
            .elapsed()
            .as_millis()
            .min((NO_HEARTBEAT - 1) as u128) as u64
    }

    fn record_heartbeat(&self) -> u64 {
        let t = self.monotonic_ms();
        self.heartbeat_ms.store(t, Ordering::SeqCst);
        t
    }

    fn age_ms(&self) -> u64 {
        let last = self.heartbeat_ms.load(Ordering::SeqCst);
        if last == NO_HEARTBEAT {
            return u64::MAX;
        }
        self.monotonic_ms().saturating_sub(last)
    }

    fn check_timeout(&self) -> bool {
        if !self.tripped.load(Ordering::SeqCst) && self.age_ms() > self.timeout_ms {
            self.tripped.store(true, Ordering::SeqCst);
            self.stop_count.fetch_add(1, Ordering::SeqCst);
            eprintln!(
                "[graft-watchdog] HEARTBEAT LOSS (>{} ms) -> TRIPPED fail-closed",
                self.timeout_ms
            );
            return true;
        }
        false
    }

    fn trip_manual(&self) -> u64 {
        self.tripped.store(true, Ordering::SeqCst);
        self.stop_count.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn try_clear(&self) -> Result<u64, u64> {
        let age = self.age_ms();
        if age > self.timeout_ms {
            Err(age)
        } else {
            self.tripped.store(false, Ordering::SeqCst);
            Ok(age)
        }
    }

    fn try_acquire_connection(self: &Arc<Self>, max_conns: usize) -> Option<ConnectionGuard> {
        let mut current = self.active_connections.load(Ordering::SeqCst);
        loop {
            if current >= max_conns {
                return None;
            }
            match self.active_connections.compare_exchange_weak(
                current,
                current + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(ConnectionGuard {
                        state: Arc::clone(self),
                    })
                }
                Err(actual) => current = actual,
            }
        }
    }
}

fn send_json(mut stream: TcpStream, code: u16, reason: &str, body: &str) {
    let extra = if code == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\n{}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        code,
        reason,
        extra,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

fn send_unauthorized_401(stream: TcpStream) {
    send_json(
        stream,
        401,
        "Unauthorized",
        r#"{"ok":false,"error":"UNAUTHORIZED","detail":"valid Authorization: Bearer <token> header required"}"#,
    );
}

fn send_overload_503(stream: TcpStream, max_conns: usize) {
    let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
    send_json(
        stream,
        503,
        "Service Unavailable",
        &format!(
            r#"{{"ok":false,"error":"TOO_MANY_CONNECTIONS","max_connections":{}}}"#,
            max_conns
        ),
    );
}

fn handle_client(mut stream: TcpStream, state: Arc<WatchdogState>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if total == 0 {
        return;
    }
    let req = String::from_utf8_lossy(&buf[..total]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    match (method, path) {
        // Fail-safe emergency software trip: intentionally unauthenticated so any local monitor/process can stop motion.
        ("POST", "/stop") => {
            let cnt = state.trip_manual();
            send_json(
                stream,
                200,
                "OK",
                &format!(
                    r#"{{"ok":true,"state":"TRIPPED","stop_count":{},"gil_free":true,"note":"Software stop latched; pair with ISO 13850 hardware E-stop."}}"#,
                    cnt
                ),
            );
        }
        ("POST", "/heartbeat") => {
            if !state.is_authorized(&req) {
                send_unauthorized_401(stream);
                return;
            }
            let t = state.record_heartbeat();
            let tripped = state.tripped.load(Ordering::SeqCst);
            send_json(
                stream,
                200,
                "OK",
                &format!(r#"{{"ok":true,"monotonic_ms":{},"ts_ms":{},"tripped":{}}}"#, t, t, tripped),
            );
        }
        ("POST", "/clear") => {
            if !state.is_authorized(&req) {
                send_unauthorized_401(stream);
                return;
            }
            match state.try_clear() {
                Err(_) => {
                    send_json(
                        stream,
                        412,
                        "Precondition Failed",
                        &format!(
                            r#"{{"ok":false,"error":"NO_FRESH_HEARTBEAT","timeout_ms":{}}}"#,
                            state.timeout_ms
                        ),
                    );
                }
                Ok(age) => {
                    send_json(
                        stream,
                        200,
                        "OK",
                        &format!(r#"{{"ok":true,"state":"ARMED","heartbeat_age_ms":{}}}"#, age),
                    );
                }
            }
        }
        // Read-only health check: intentionally unauthenticated for local supervisors & status pills.
        ("GET", "/health") => {
            state.check_timeout();
            let tripped = state.tripped.load(Ordering::SeqCst);
            let age = state.age_ms();
            let cnt = state.stop_count.load(Ordering::SeqCst);
            let age_json = if age == u64::MAX {
                "null".to_string()
            } else {
                age.to_string()
            };
            send_json(
                stream,
                200,
                "OK",
                &format!(
                    r#"{{"ok":true,"engine":"graft-watchdog-rs","version":"{}","state":"{}","heartbeat_age_ms":{},"timeout_ms":{},"stop_count":{},"auth_required":true}}"#,
                    env!("CARGO_PKG_VERSION"),
                    if tripped { "TRIPPED" } else { "ARMED" },
                    age_json,
                    state.timeout_ms,
                    cnt
                ),
            );
        }
        _ => {
            send_json(stream, 404, "Not Found", r#"{"ok":false,"error":"not_found"}"#);
        }
    }
}

fn dispatch_connection(stream: TcpStream, state: &Arc<WatchdogState>, max_conns: usize) {
    match state.try_acquire_connection(max_conns) {
        Some(guard) => {
            let st = Arc::clone(state);
            thread::spawn(move || {
                let _guard = guard;
                handle_client(stream, st);
            });
        }
        None => {
            send_overload_503(stream, max_conns);
        }
    }
}

fn main() {
    let mut bind = "127.0.0.1:8786".to_string();
    let mut timeout_ms: u64 = 3000;
    let mut token_env = DEFAULT_TOKEN_ENV.to_string();
    let mut token_file: Option<String> = None;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" if i + 1 < args.len() => {
                bind = args[i + 1].clone();
                i += 2;
            }
            "--timeout-ms" if i + 1 < args.len() => {
                timeout_ms = args[i + 1].parse().unwrap_or(3000);
                i += 2;
            }
            "--token-env" if i + 1 < args.len() => {
                token_env = args[i + 1].clone();
                i += 2;
            }
            "--token-file" if i + 1 < args.len() => {
                token_file = Some(args[i + 1].clone());
                i += 2;
            }
            "--version" => {
                println!("graft-watchdog {} (Rust GIL-free stop-lane)", env!("CARGO_PKG_VERSION"));
                return;
            }
            _ => i += 1,
        }
    }

    let (auth_token, token_source) = resolve_auth_token(&token_env, token_file.as_deref());
    let state = Arc::new(WatchdogState::with_token(timeout_ms, auth_token));
    let bg = Arc::clone(&state);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_millis(25));
        bg.check_timeout();
    });

    let listener = TcpListener::bind(&bind).expect("failed to bind graft-watchdog");
    println!(
        "graft-watchdog {} listening on http://{} (timeout={}ms, max_conns={}, monotonic=Instant, auth=bearer:{}, initial=TRIPPED fail-closed)",
        env!("CARGO_PKG_VERSION"),
        bind,
        timeout_ms,
        MAX_CONCURRENT_CONNECTIONS,
        token_source
    );
    for stream in listener.incoming().flatten() {
        dispatch_connection(stream, &state, MAX_CONCURRENT_CONNECTIONS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http_roundtrip(state: &Arc<WatchdogState>, req: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let addr = listener.local_addr().unwrap();
        let st = Arc::clone(state);
        let server = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_client(stream, st);
            }
        });
        let mut client = TcpStream::connect(addr).expect("connect ephemeral");
        client.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).unwrap();
        server.join().unwrap();
        resp
    }

    #[test]
    fn test_heartbeat_timeout_trips_fail_closed() {
        let st = WatchdogState::new(35);
        // Boot state is fail-closed TRIPPED with no heartbeat
        assert!(st.tripped.load(Ordering::SeqCst));
        assert_eq!(st.age_ms(), u64::MAX);
        assert!(st.try_clear().is_err());

        // Heartbeat + clear arms the watchdog
        st.record_heartbeat();
        assert!(st.try_clear().is_ok());
        assert!(!st.tripped.load(Ordering::SeqCst));
        assert_eq!(st.stop_count.load(Ordering::SeqCst), 0);

        // Exceed timeout -> check_timeout trips back to TRIPPED fail-closed
        thread::sleep(Duration::from_millis(60));
        assert!(st.check_timeout());
        assert!(st.tripped.load(Ordering::SeqCst));
        assert_eq!(st.stop_count.load(Ordering::SeqCst), 1);

        // Subsequent check_timeout while already tripped does not double-count
        assert!(!st.check_timeout());
        assert_eq!(st.stop_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn test_monotonic_aging_advances_and_resets_cleanly() {
        let st = WatchdogState::new(500);
        // Before any heartbeat, age is u64::MAX (never looks fresh)
        assert_eq!(st.age_ms(), u64::MAX);

        // Immediately recording a heartbeat at monotonic_ms == 0 must STILL be recognized as fresh!
        let t0 = st.record_heartbeat();
        let age0 = st.age_ms();
        assert!(age0 <= 20, "fresh heartbeat age should be near 0ms, got {}", age0);

        thread::sleep(Duration::from_millis(30));
        let age1 = st.age_ms();
        assert!(age1 >= 20, "monotonic age must advance after 30ms sleep, got {}", age1);
        assert!(age1 >= age0);

        // Refreshing heartbeat updates monotonic timestamp and resets age near 0
        let t1 = st.record_heartbeat();
        assert!(t1 >= t0);
        let age2 = st.age_ms();
        assert!(age2 < age1, "heartbeat refresh must reset age ({} < {})", age2, age1);
    }

    #[test]
    fn test_manual_stop_and_clear_http_endpoints() {
        let tok = "test-watchdog-secret-token-2026";
        let st = Arc::new(WatchdogState::with_token(500, tok.to_string()));
        let auth_hdr = format!("Authorization: Bearer {}\r\n", tok);

        // 1. Authenticated /clear fails with 412 before heartbeat
        let r_pre = http_roundtrip(
            &st,
            &format!("POST /clear HTTP/1.1\r\nHost: localhost\r\n{}\r\n", auth_hdr),
        );
        assert!(r_pre.starts_with("HTTP/1.1 412"), "expected 412, got: {}", r_pre);
        assert!(r_pre.contains("NO_FRESH_HEARTBEAT"));

        // 2. Authenticated /heartbeat + /clear -> 200 ARMED
        let r_hb = http_roundtrip(
            &st,
            &format!("POST /heartbeat HTTP/1.1\r\nHost: localhost\r\n{}\r\n", auth_hdr),
        );
        assert!(r_hb.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_hb);
        assert!(r_hb.contains("monotonic_ms"));

        let r_clr = http_roundtrip(
            &st,
            &format!("POST /clear HTTP/1.1\r\nHost: localhost\r\n{}\r\n", auth_hdr),
        );
        assert!(r_clr.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_clr);
        assert!(r_clr.contains(r#""state":"ARMED""#));

        // 3. Unauthenticated manual /stop -> 200 TRIPPED & stop_count incremented (fail-safe!)
        let r_stop = http_roundtrip(&st, "POST /stop HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_stop.starts_with("HTTP/1.1 200"));
        assert!(r_stop.contains(r#""state":"TRIPPED""#));
        assert!(r_stop.contains(r#""stop_count":1"#));

        // 4. Unauthenticated /health reflects TRIPPED
        let r_hlth = http_roundtrip(&st, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_hlth.starts_with("HTTP/1.1 200"));
        assert!(r_hlth.contains(r#""state":"TRIPPED""#));

        // 5. Authenticated /clear re-arms while heartbeat is still fresh
        let r_clr2 = http_roundtrip(
            &st,
            &format!("POST /clear HTTP/1.1\r\nHost: localhost\r\n{}\r\n", auth_hdr),
        );
        assert!(r_clr2.starts_with("HTTP/1.1 200"));
        assert!(r_clr2.contains(r#""state":"ARMED""#));
    }

    #[test]
    fn test_bearer_auth_enforced_on_heartbeat_and_clear_while_stop_and_health_stay_open() {
        let tok = "graft-wd-secret-99887766";
        let st = Arc::new(WatchdogState::with_token(500, tok.to_string()));

        // 1. Unauthenticated POST /heartbeat -> 401 Unauthorized (and does NOT record heartbeat!)
        let r_hb_no_auth = http_roundtrip(&st, "POST /heartbeat HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_hb_no_auth.starts_with("HTTP/1.1 401"), "expected 401, got: {}", r_hb_no_auth);
        assert!(r_hb_no_auth.contains("UNAUTHORIZED"));
        assert!(r_hb_no_auth.contains("WWW-Authenticate: Bearer"));
        assert_eq!(st.age_ms(), u64::MAX, "unauth heartbeat must not update timestamp");

        // 2. Wrong Bearer token on POST /heartbeat -> 401
        let r_hb_bad = http_roundtrip(
            &st,
            "POST /heartbeat HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\n\r\n",
        );
        assert!(r_hb_bad.starts_with("HTTP/1.1 401"), "expected 401, got: {}", r_hb_bad);
        assert_eq!(st.age_ms(), u64::MAX);

        // 3. Valid Bearer token on POST /heartbeat -> 200
        let r_hb_ok = http_roundtrip(
            &st,
            &format!(
                "POST /heartbeat HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\n\r\n",
                tok
            ),
        );
        assert!(r_hb_ok.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_hb_ok);
        assert!(st.age_ms() < 500);

        // 4. Unauthenticated POST /clear -> 401 even when heartbeat is fresh (stays TRIPPED!)
        let r_clr_no_auth = http_roundtrip(&st, "POST /clear HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_clr_no_auth.starts_with("HTTP/1.1 401"), "expected 401, got: {}", r_clr_no_auth);
        assert!(r_clr_no_auth.contains("UNAUTHORIZED"));
        assert!(st.tripped.load(Ordering::SeqCst), "unauth clear must keep watchdog TRIPPED");

        // 5. Wrong Bearer token on POST /clear -> 401
        let r_clr_bad = http_roundtrip(
            &st,
            "POST /clear HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer graft-wd-secret-00000000\r\n\r\n",
        );
        assert!(r_clr_bad.starts_with("HTTP/1.1 401"), "expected 401, got: {}", r_clr_bad);
        assert!(st.tripped.load(Ordering::SeqCst));

        // 6. Valid Bearer token on POST /clear (case-insensitive header/scheme) -> 200 ARMED
        let r_clr_ok = http_roundtrip(
            &st,
            &format!(
                "POST /clear HTTP/1.1\r\nHost: localhost\r\nauthorization: bearer {}\r\n\r\n",
                tok
            ),
        );
        assert!(r_clr_ok.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_clr_ok);
        assert!(r_clr_ok.contains(r#""state":"ARMED""#));
        assert!(!st.tripped.load(Ordering::SeqCst));

        // 7. Unauthenticated POST /stop -> 200 TRIPPED (fail-safe!)
        let r_stop = http_roundtrip(&st, "POST /stop HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_stop.starts_with("HTTP/1.1 200"), "expected 200, got: {}", r_stop);
        assert!(r_stop.contains(r#""state":"TRIPPED""#));
        assert!(st.tripped.load(Ordering::SeqCst));

        // 8. Unauthenticated GET /health -> 200 and NEVER exposes token
        let r_hlth = http_roundtrip(&st, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(r_hlth.starts_with("HTTP/1.1 200"));
        assert!(!r_hlth.contains(tok), "health endpoint must never leak auth token");
    }

    #[test]
    fn test_constant_time_eq_and_ephemeral_token_generation() {
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret123", b"secret12"));
        assert!(!constant_time_eq(b"", b"a"));
        assert!(constant_time_eq(b"", b""));

        let t1 = generate_ephemeral_token();
        let t2 = generate_ephemeral_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t1, t2);

        // Verify --token-file resolution
        let tmp_path = std::env::temp_dir().join(format!("graft-wd-tok-{}.txt", std::process::id()));
        std::fs::write(&tmp_path, "  file-loaded-watchdog-token\n").unwrap();
        let (tok, src) = resolve_auth_token("GRAFT_WD_UNSET_TEST_VAR", tmp_path.to_str());
        let _ = std::fs::remove_file(&tmp_path);
        assert_eq!(tok, "file-loaded-watchdog-token");
        assert_eq!(src, "token_file");
    }

    #[test]
    fn test_concurrent_connection_cap_returns_503() {
        let st = Arc::new(WatchdogState::new(3000));
        let mut guards = Vec::new();
        for _ in 0..MAX_CONCURRENT_CONNECTIONS {
            guards.push(
                st.try_acquire_connection(MAX_CONCURRENT_CONNECTIONS)
                    .expect("slot below cap must succeed"),
            );
        }
        assert_eq!(st.active_connections.load(Ordering::SeqCst), MAX_CONCURRENT_CONNECTIONS);
        // 33rd concurrent connection MUST be rejected
        assert!(st.try_acquire_connection(MAX_CONCURRENT_CONNECTIONS).is_none());

        // Verify dispatch_connection responds with HTTP 503 when saturated
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let st_srv = Arc::clone(&st);
        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            dispatch_connection(stream, &st_srv, MAX_CONCURRENT_CONNECTIONS);
        });
        let mut cli = TcpStream::connect(addr).unwrap();
        cli.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut resp = String::new();
        cli.read_to_string(&mut resp).unwrap();
        srv.join().unwrap();
        assert!(resp.starts_with("HTTP/1.1 503"), "expected 503, got: {}", resp);
        assert!(resp.contains("TOO_MANY_CONNECTIONS"));

        // Dropping guards frees slots cleanly
        drop(guards);
        assert_eq!(st.active_connections.load(Ordering::SeqCst), 0);
        assert!(st.try_acquire_connection(MAX_CONCURRENT_CONNECTIONS).is_some());
    }
}
