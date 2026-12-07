use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use basis_core::{host_pattern_matches, CapabilitySet};

use crate::HostError;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_LINES: usize = 256;
const MAX_ACTIVE_WORKERS: usize = 64;
const MAX_BLOCKED_HOSTS: usize = 64;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// Host-enforced policy evaluated by [`HostNetworkProxy`] on every outbound connection.
#[derive(Debug, Clone)]
pub(crate) struct ProxyPolicy {
    /// Host patterns allowed for this command (e.g. `[network].auto_hosts`, explicit `hosts`, or `["*"]`).
    pub allowed_hosts: Vec<String>,
    /// Hard deny patterns (always rejected with 403 even if allowed or wildcarded).
    pub deny_hosts: Vec<String>,
    /// Active timeline capability boundary (always enforced as an upper bound).
    pub capabilities: CapabilitySet,
    /// When `false` (default), private/loopback/link-local IPs are blocked (SSRF protection).
    pub allow_loopback: bool,
}

impl ProxyPolicy {
    fn check_host(&self, host: &str, port: u16) -> Result<(), String> {
        if host.is_empty() || port == 0 {
            return Err("invalid target host or port".to_owned());
        }
        if self
            .deny_hosts
            .iter()
            .any(|pat| host_pattern_matches(pat, host, port).unwrap_or(false))
        {
            return Err(format!(
                "Basis network policy denied host '{host}:{port}' (in deny_hosts)"
            ));
        }
        if !self.capabilities.allows_network_host(host, port) {
            return Err(format!(
                "Basis network capability denied for host '{host}:{port}'"
            ));
        }
        let permitted = self
            .allowed_hosts
            .iter()
            .any(|pat| host_pattern_matches(pat, host, port).unwrap_or(false));
        if !permitted {
            return Err(format!(
                "Basis network capability denied for host '{host}:{port}'"
            ));
        }
        Ok(())
    }
}

/// Zero-dependency, host-owned localhost HTTP/CONNECT capability proxy.
///
/// Spawns per `ProxyOnly` shell command on `127.0.0.1:0`, enforces `deny_hosts`,
/// `allowed_hosts`, `CapabilitySet::allows_network_host`, and SSRF IP filtering,
/// records blocked hosts for structured feedback, and shuts down deterministically on
/// [`HostNetworkProxy::stop`] or [`Drop`].
pub(crate) struct HostNetworkProxy {
    port: u16,
    shutdown: Arc<AtomicBool>,
    blocked_hosts: Arc<Mutex<Vec<String>>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HostNetworkProxy {
    /// Starts a new proxy bound to `127.0.0.1:0`.
    pub(crate) fn start(policy: ProxyPolicy) -> Result<Self, HostError> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let port = listener.local_addr()?.port();
        let shutdown = Arc::new(AtomicBool::new(false));
        let blocked_hosts = Arc::new(Mutex::new(Vec::new()));
        let active_workers = Arc::new(AtomicUsize::new(0));
        let policy = Arc::new(policy);

        let shutdown_bg = Arc::clone(&shutdown);
        let blocked_bg = Arc::clone(&blocked_hosts);

        let accept_thread = thread::Builder::new()
            .name(format!("basis-net-proxy-{port}"))
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        if shutdown_bg.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    };
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let prev = active_workers.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_ACTIVE_WORKERS {
                        active_workers.fetch_sub(1, Ordering::AcqRel);
                        let mut s = stream;
                        let _ = write_http_error(
                            &mut s,
                            503,
                            "Service Unavailable",
                            "Basis proxy connection limit reached",
                        );
                        continue;
                    }

                    let policy_w = Arc::clone(&policy);
                    let blocked_w = Arc::clone(&blocked_bg);
                    let workers_w = Arc::clone(&active_workers);
                    let spawn_res = thread::Builder::new()
                        .name(format!("basis-net-worker-{port}"))
                        .spawn(move || {
                            handle_client(stream, &policy_w, &blocked_w);
                            workers_w.fetch_sub(1, Ordering::AcqRel);
                        });
                    if spawn_res.is_err() {
                        active_workers.fetch_sub(1, Ordering::AcqRel);
                    }
                }
            })?;

        Ok(Self {
            port,
            shutdown,
            blocked_hosts,
            accept_thread: Some(accept_thread),
        })
    }

    /// Returns the localhost TCP port bound by this proxy.
    #[must_use]
    pub(crate) const fn port(&self) -> u16 {
        self.port
    }

    /// Deterministically shuts down the listener and returns all hosts blocked during execution.
    pub(crate) fn stop(mut self) -> Vec<String> {
        self.shutdown_inner();
        self.blocked_hosts
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn shutdown_inner(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            // Wake blocking `listener.incoming()` deterministically.
            let _ = TcpStream::connect_timeout(
                &SocketAddr::from(([127, 0, 0, 1], self.port)),
                Duration::from_millis(200),
            );
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for HostNetworkProxy {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn record_blocked_host(blocked: &Arc<Mutex<Vec<String>>>, host: &str) {
    let normalized = host.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return;
    }
    if let Ok(mut list) = blocked.lock() {
        if list.len() < MAX_BLOCKED_HOSTS && !list.iter().any(|h| h == &normalized) {
            list.push(normalized);
        }
    }
}

fn handle_client(
    mut client: TcpStream,
    policy: &ProxyPolicy,
    blocked: &Arc<Mutex<Vec<String>>>,
) {
    let _ = client.set_read_timeout(Some(IO_TIMEOUT));
    let _ = client.set_write_timeout(Some(IO_TIMEOUT));

    let Ok(client_read_clone) = client.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(client_read_clone);

    let Some(request_line) = read_bounded_line(&mut reader, MAX_HEADER_BYTES) else {
        return;
    };
    let request_line = request_line.trim_end_matches(&['\r', '\n'][..]);
    if request_line.is_empty() {
        return;
    }

    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = write_http_error(&mut client, 400, "Bad Request", "Malformed HTTP request line");
        return;
    };

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut total_bytes = request_line.len();
    loop {
        if headers.len() >= MAX_HEADER_LINES {
            let _ = write_http_error(&mut client, 431, "Request Header Fields Too Large", "Too many headers");
            return;
        }
        let Some(line) = read_bounded_line(&mut reader, MAX_HEADER_BYTES.saturating_sub(total_bytes)) else {
            return;
        };
        total_bytes = total_bytes.saturating_add(line.len());
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            headers.push((name.trim().to_owned(), val.trim().to_owned()));
        }
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(client, reader, target, policy, blocked);
    } else {
        handle_http_forward(client, reader, method, target, &headers, policy, blocked);
    }
}

fn handle_connect(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    target: &str,
    policy: &ProxyPolicy,
    blocked: &Arc<Mutex<Vec<String>>>,
) {
    let Some((host, port)) = parse_host_port(target, None) else {
        let _ = write_http_error(&mut client, 400, "Bad Request", "Invalid CONNECT authority");
        return;
    };

    if let Err(reason) = policy.check_host(&host, port) {
        record_blocked_host(blocked, &host);
        let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
        return;
    }

    let mut upstream = match connect_upstream_checked(&host, port, policy.allow_loopback) {
        Ok(stream) => stream,
        Err(UpstreamConnectError::SsrfBlocked(reason)) => {
            record_blocked_host(blocked, &host);
            let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
            return;
        }
        Err(UpstreamConnectError::ConnectFailed(reason)) => {
            let _ = write_http_error(&mut client, 502, "Bad Gateway", &reason);
            return;
        }
    };

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let _ = client.flush();

    // Flush any bytes already buffered in `BufReader` into upstream before raw relay.
    let buffered = reader.buffer().to_vec();
    if !buffered.is_empty() {
        reader.consume(buffered.len());
        if upstream.write_all(&buffered).is_err() {
            return;
        }
    }

    let Ok(mut upstream_read) = upstream.try_clone() else {
        return;
    };
    let Ok(mut client_write) = client.try_clone() else {
        return;
    };
    let mut client_read = reader.into_inner();

    let c_to_u = thread::spawn(move || {
        let _ = io::copy(&mut client_read, &mut upstream);
        let _ = upstream.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream_read, &mut client_write);
    let _ = client_write.shutdown(Shutdown::Write);
    let _ = c_to_u.join();
}

fn handle_http_forward(
    mut client: TcpStream,
    mut reader: BufReader<TcpStream>,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    policy: &ProxyPolicy,
    blocked: &Arc<Mutex<Vec<String>>>,
) {
    let parsed = parse_http_forward_target(target, headers);
    let Some((host, port, origin_path)) = parsed else {
        let _ = write_http_error(&mut client, 400, "Bad Request", "Invalid HTTP proxy target");
        return;
    };

    if let Err(reason) = policy.check_host(&host, port) {
        record_blocked_host(blocked, &host);
        let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
        return;
    }

    let mut upstream = match connect_upstream_checked(&host, port, policy.allow_loopback) {
        Ok(stream) => stream,
        Err(UpstreamConnectError::SsrfBlocked(reason)) => {
            record_blocked_host(blocked, &host);
            let _ = write_http_error(&mut client, 403, "Forbidden", &reason);
            return;
        }
        Err(UpstreamConnectError::ConnectFailed(reason)) => {
            let _ = write_http_error(&mut client, 502, "Bad Gateway", &reason);
            return;
        }
    };

    // Build origin-form HTTP/1.1 request, stripping proxy headers and forcing Connection: close.
    let mut req_buf = Vec::with_capacity(512);
    let _ = write!(req_buf, "{method} {origin_path} HTTP/1.1\r\n");

    let mut has_host_header = false;
    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;

    for (name, val) in headers {
        if name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            has_host_header = true;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = val.trim().parse::<u64>() {
                content_length = Some(n);
            }
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
        let _ = write!(req_buf, "{name}: {val}\r\n");
    }
    if !has_host_header {
        if port == 80 {
            let _ = write!(req_buf, "Host: {host}\r\n");
        } else {
            let _ = write!(req_buf, "Host: {host}:{port}\r\n");
        }
    }
    req_buf.extend_from_slice(b"Connection: close\r\n\r\n");

    if upstream.write_all(&req_buf).is_err() {
        let _ = write_http_error(&mut client, 502, "Bad Gateway", "Failed to write upstream request");
        return;
    }

    if let Some(len) = content_length {
        if len > 0 && io::copy(&mut reader.by_ref().take(len), &mut upstream).is_err() {
            return;
        }
    } else if is_chunked && copy_chunked_body(&mut reader, &mut upstream).is_err() {
        return;
    }

    let _ = upstream.flush();
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.flush();
}

fn copy_chunked_body<R: BufRead, W: Write>(reader: &mut R, writer: &mut W) -> io::Result<()> {
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line)?;
        if n == 0 {
            return Ok(());
        }
        writer.write_all(size_line.as_bytes())?;
        let hex_part = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = u64::from_str_radix(hex_part, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_size == 0 {
            // Forward optional trailer headers until empty line.
            loop {
                let mut trailer = String::new();
                let tn = reader.read_line(&mut trailer)?;
                if tn == 0 {
                    return Ok(());
                }
                writer.write_all(trailer.as_bytes())?;
                if trailer == "\r\n" || trailer == "\n" {
                    return Ok(());
                }
            }
        }
        io::copy(&mut reader.by_ref().take(chunk_size), writer)?;
        // Copy trailing CRLF after chunk payload.
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf)?;
        writer.write_all(crlf.as_bytes())?;
    }
}

enum UpstreamConnectError {
    SsrfBlocked(String),
    ConnectFailed(String),
}

fn connect_upstream_checked(
    host: &str,
    port: u16,
    allow_loopback: bool,
) -> Result<TcpStream, UpstreamConnectError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| UpstreamConnectError::ConnectFailed(format!("DNS resolution failed for '{host}': {e}")))?
        .collect();

    if addrs.is_empty() {
        return Err(UpstreamConnectError::ConnectFailed(format!(
            "DNS returned no addresses for '{host}'"
        )));
    }

    let mut allowed_addrs = Vec::new();
    for addr in &addrs {
        if !is_disallowed_ip(addr.ip(), allow_loopback) {
            allowed_addrs.push(*addr);
        }
    }

    if allowed_addrs.is_empty() {
        return Err(UpstreamConnectError::SsrfBlocked(format!(
            "Basis SSRF guard blocked private/loopback address for '{host}:{port}'"
        )));
    }

    let mut last_err = None;
    for addr in allowed_addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                return Ok(stream);
            }
            Err(e) => last_err = Some(e),
        }
    }

    let detail = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "connection failed".to_owned());
    Err(UpstreamConnectError::ConnectFailed(format!(
        "Failed to connect to '{host}:{port}': {detail}"
    )))
}

fn is_disallowed_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() {
                return !allow_loopback;
            }
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0xc0) == 64;
            v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_ip(IpAddr::V4(mapped), allow_loopback);
            }
            if v6.is_loopback() {
                return !allow_loopback;
            }
            let segs = v6.segments();
            let is_ula = (segs[0] & 0xfe00) == 0xfc00;
            let is_link_local = (segs[0] & 0xffc0) == 0xfe80;
            v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

fn parse_host_port(authority: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return None;
    }

    // Bracketed IPv6 literal: `[::1]:8080` or `[::1]`
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_part, after_bracket) = rest.split_once(']')?;
        if ip_part.is_empty() {
            return None;
        }
        let port = if after_bracket.is_empty() {
            default_port?
        } else {
            let p_str = after_bracket.strip_prefix(':')?;
            p_str.parse::<u16>().ok().filter(|&p| p > 0)?
        };
        return Some((ip_part.to_ascii_lowercase(), port));
    }

    if let Some((host, p_str)) = trimmed.rsplit_once(':') {
        if host.contains(':') {
            // Bare IPv6 without port.
            let port = default_port?;
            return Some((trimmed.to_ascii_lowercase(), port));
        }
        if host.is_empty() {
            return None;
        }
        let port = p_str.parse::<u16>().ok().filter(|&p| p > 0)?;
        Some((host.to_ascii_lowercase(), port))
    } else {
        let port = default_port?;
        Some((trimmed.to_ascii_lowercase(), port))
    }
}

fn parse_http_forward_target(
    target: &str,
    headers: &[(String, String)],
) -> Option<(String, u16, String)> {
    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, "/"),
        };
        let (host, port) = parse_host_port(authority, Some(80))?;
        return Some((host, port, path.to_owned()));
    }

    if target.contains("://") {
        // Non-HTTP schemes are not supported in plain HTTP forward requests.
        return None;
    }

    let host_hdr = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.as_str())?;
    let (host, port) = parse_host_port(host_hdr, Some(80))?;
    let origin = if target.starts_with('/') {
        target.to_owned()
    } else {
        format!("/{target}")
    };
    Some((host, port, origin))
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> Option<String> {
    if max_bytes == 0 {
        return None;
    }
    let mut buf = Vec::new();
    let mut limited = reader.take(max_bytes as u64);
    let n = limited.read_until(b'\n', &mut buf).ok()?;
    if n == 0 {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn write_http_error(
    stream: &mut TcpStream,
    code: u16,
    reason_phrase: &str,
    body: &str,
) -> io::Result<()> {
    let body_line = format!("{body}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason_phrase}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body_line.len(),
        body_line
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}
