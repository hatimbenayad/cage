use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result};

use crate::audit_log::AuditLogger;
use crate::cli::NetPolicy;
use crate::policy::Policy;
use crate::ui;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Aggregated runtime counters for the in-process egress allowlist proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyStats {
    pub allowed: u64,
    pub blocked: u64,
}

#[derive(Debug, Clone)]
enum HostPattern {
    Exact(String),
    WildcardSuffix(String),
    Localhost,
}

#[derive(Debug, Clone)]
struct ProxyRule {
    pattern: HostPattern,
    /// When `Some(p)`, only that exact port is allowed. When `None`:
    /// - for `Localhost`, any port on loopback is allowed;
    /// - for remote domains/hosts, only standard web ports (80 and 443) are allowed
    ///   to prevent HTTP CONNECT pivoting to SSH/database ports.
    port: Option<u16>,
    /// True only if the allowlist rule itself explicitly targets localhost or a literal
    /// private/loopback IP. False for public domain names to prevent DNS rebinding to
    /// loopback or cloud metadata services (169.254.169.254).
    allow_private_ip: bool,
}

#[derive(Clone)]
pub struct EgressFilter {
    policy_label: String,
    rules: Vec<ProxyRule>,
    allow_localhost_bypass: bool,
    audit: bool,
    audit_log: Option<Arc<AuditLogger>>,
}

impl EgressFilter {
    pub fn from_net_policy(
        net: &NetPolicy,
        audit: bool,
        audit_log: Option<Arc<AuditLogger>>,
    ) -> Self {
        match net {
            NetPolicy::None => Self {
                policy_label: "none".to_string(),
                rules: Vec::new(),
                allow_localhost_bypass: false,
                audit,
                audit_log,
            },
            NetPolicy::Localhost => Self {
                policy_label: "localhost".to_string(),
                rules: vec![ProxyRule {
                    pattern: HostPattern::Localhost,
                    port: None,
                    allow_private_ip: true,
                }],
                allow_localhost_bypass: true,
                audit,
                audit_log,
            },
            NetPolicy::All => Self {
                policy_label: "all".to_string(),
                rules: Vec::new(),
                allow_localhost_bypass: true,
                audit,
                audit_log,
            },
            NetPolicy::Hosts(hosts) => {
                let mut rules = Vec::with_capacity(hosts.len());
                let mut allow_localhost_bypass = false;
                for spec in hosts {
                    if let Some(rule) = parse_host_rule(spec) {
                        if matches!(rule.pattern, HostPattern::Localhost) {
                            allow_localhost_bypass = true;
                        }
                        rules.push(rule);
                    }
                }
                Self {
                    policy_label: net.to_string(),
                    rules,
                    allow_localhost_bypass,
                    audit,
                    audit_log,
                }
            }
        }
    }

    /// Checks whether `host:port` matches the allowlist.
    /// Returns `Some(allow_private_ip)` if permitted, or `None` if denied.
    pub fn check(&self, raw_host: &str, port: u16) -> Option<bool> {
        let host = normalize_host(raw_host);
        if host.is_empty() || port == 0 {
            return None;
        }

        for rule in &self.rules {
            let host_matches = match &rule.pattern {
                HostPattern::Localhost => is_localhost_name(&host),
                HostPattern::Exact(expected) => host == *expected,
                HostPattern::WildcardSuffix(suffix) => {
                    // `*.example.com` matches `api.example.com` and `a.b.example.com`,
                    // NOT `example.com` itself and NOT `evil-example.com`.
                    host.ends_with(suffix.as_str()) && host.len() > suffix.len()
                }
            };
            if !host_matches {
                continue;
            }

            let port_matches = match rule.port {
                Some(p) => p == port,
                None => match rule.pattern {
                    HostPattern::Localhost => true,
                    _ => port == 443 || port == 80,
                },
            };
            if port_matches {
                return Some(rule.allow_private_ip);
            }
        }

        None
    }
}

fn parse_host_rule(spec: &str) -> Option<ProxyRule> {
    let trimmed = spec.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }

    let (host_part, port) = match trimmed.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().ok()),
        _ => (trimmed.as_str(), None),
    };

    let host = normalize_host(host_part);
    if host.is_empty() {
        return None;
    }

    if is_localhost_name(&host) && port.is_none() {
        return Some(ProxyRule {
            pattern: HostPattern::Localhost,
            port: None,
            allow_private_ip: true,
        });
    }

    if let Some(rest) = host.strip_prefix("*.") {
        return Some(ProxyRule {
            pattern: HostPattern::WildcardSuffix(format!(".{rest}")),
            port,
            allow_private_ip: false,
        });
    }

    let allow_private_ip = is_localhost_name(&host)
        || host
            .parse::<IpAddr>()
            .map(is_private_or_loopback_ip)
            .unwrap_or(false);

    Some(ProxyRule {
        pattern: HostPattern::Exact(host),
        port,
        allow_private_ip,
    })
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_localhost_name(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn is_ipv6_unique_local(v6: std::net::Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xfe00) == 0xfc00
}

fn is_ipv6_link_local(v6: std::net::Ipv6Addr) -> bool {
    (v6.segments()[0] & 0xffc0) == 0xfe80
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || is_ipv6_unique_local(v6) || is_ipv6_link_local(v6)
        }
    }
}

/// Returns `true` if a resolved destination IP must be rejected to block DNS rebinding
/// and cloud metadata service (169.254.169.254 / fe80::) exfiltration.
pub fn is_blocked_resolved_ip(ip: IpAddr, allow_private_ip: bool) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() {
                return true;
            }
            if v4.is_link_local() {
                // Always block 169.254.0.0/16 (AWS/GCP/Azure IMDS) unless literally requested.
                return !allow_private_ip;
            }
            if v4.is_loopback() && !allow_private_ip {
                return true;
            }
            false
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_resolved_ip(IpAddr::V4(v4), allow_private_ip);
            }
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            if (v6.is_loopback() || is_ipv6_link_local(v6)) && !allow_private_ip {
                return true;
            }
            false
        }
    }
}

/// Ephemeral localhost-only HTTP/HTTPS `CONNECT` egress allowlist proxy.
///
/// Runs inside the unsandboxed `cage` supervisor process on `127.0.0.1:<ephemeral>`,
/// evaluates every outbound request against `NetPolicy`, blocks disallowed hosts with
/// HTTP `403 Forbidden` + real-time `[cage: BLOCKED]` `stderr` alerts, and pairs with
/// kernel proxy-pinning on Linux (Landlock ABI v4+) and macOS (Seatbelt).
pub struct EgressProxy {
    addr: SocketAddr,
    allow_localhost_bypass: bool,
    shutdown: Arc<AtomicBool>,
    allowed_count: Arc<AtomicU64>,
    blocked_count: Arc<AtomicU64>,
    accept_thread: Option<JoinHandle<()>>,
}

impl EgressProxy {
    /// Returns true if the current platform should launch the in-process egress proxy
    /// for `net`.
    pub fn should_start_for(net: &NetPolicy) -> bool {
        match net {
            NetPolicy::All => false,
            NetPolicy::Hosts(_) => true,
            // On Linux/macOS, `--net none` and `--net localhost` are handled directly
            // by kernel rules without needing a proxy. On Windows, the in-process proxy
            // gives real-time HTTP/HTTPS blocking and alerts without admin elevation.
            NetPolicy::None | NetPolicy::Localhost => cfg!(target_os = "windows"),
        }
    }

    /// Starts the egress proxy if required by `policy` on the current OS.
    pub fn start_if_needed(
        policy: &Policy,
        audit_log: Option<Arc<AuditLogger>>,
    ) -> Result<Option<Self>> {
        if !Self::should_start_for(&policy.net) {
            return Ok(None);
        }
        Ok(Some(Self::start_for_net(
            &policy.net,
            policy.audit,
            audit_log,
        )?))
    }

    /// Unconditionally binds a localhost egress proxy for `net`.
    pub fn start_for_net(
        net: &NetPolicy,
        audit: bool,
        audit_log: Option<Arc<AuditLogger>>,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .context("failed to bind local egress allowlist proxy on 127.0.0.1:0")?;
        let addr = listener
            .local_addr()
            .context("failed to read local egress proxy address")?;

        let filter = Arc::new(EgressFilter::from_net_policy(net, audit, audit_log));
        let allow_localhost_bypass = filter.allow_localhost_bypass;
        let shutdown = Arc::new(AtomicBool::new(false));
        let allowed_count = Arc::new(AtomicU64::new(0));
        let blocked_count = Arc::new(AtomicU64::new(0));

        let shutdown_bg = Arc::clone(&shutdown);
        let allowed_bg = Arc::clone(&allowed_count);
        let blocked_bg = Arc::clone(&blocked_count);
        let filter_bg = Arc::clone(&filter);

        let handle = thread::Builder::new()
            .name("cage-egress-proxy".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        continue;
                    };
                    let f = Arc::clone(&filter_bg);
                    let a = Arc::clone(&allowed_bg);
                    let b = Arc::clone(&blocked_bg);
                    let _ = thread::Builder::new()
                        .name("cage-proxy-conn".to_string())
                        .spawn(move || {
                            handle_client(stream, &f, &a, &b);
                        });
                }
            })
            .context("failed to spawn egress proxy thread")?;

        Ok(Self {
            addr,
            allow_localhost_bypass,
            shutdown,
            allowed_count,
            blocked_count,
            accept_thread: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn proxy_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    /// Injects proxy environment variables into the child's scrubbed environment,
    /// overriding any parent proxy variables so they cannot hijack routing.
    pub fn inject_env(&self, env: &mut Vec<(String, String)>) {
        env.retain(|(k, _)| {
            !matches!(
                k.to_ascii_uppercase().as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
            )
        });

        let url = self.proxy_url();
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env.push((key.to_string(), url.clone()));
        }

        if self.allow_localhost_bypass {
            env.push((
                "NO_PROXY".to_string(),
                "localhost,127.0.0.1,::1".to_string(),
            ));
            env.push((
                "no_proxy".to_string(),
                "localhost,127.0.0.1,::1".to_string(),
            ));
        }

        env.sort_by_key(|(k, _)| k.to_ascii_uppercase());
    }

    pub fn stats(&self) -> ProxyStats {
        ProxyStats {
            allowed: self.allowed_count.load(Ordering::Relaxed),
            blocked: self.blocked_count.load(Ordering::Relaxed),
        }
    }

    pub fn shutdown(&mut self) {
        if !self.shutdown.swap(true, Ordering::AcqRel) {
            // Wake the blocking `accept()` immediately without polling sleeps.
            let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        }
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_client(
    mut client: TcpStream,
    filter: &EgressFilter,
    allowed_count: &AtomicU64,
    blocked_count: &AtomicU64,
) {
    let _ = client.set_read_timeout(Some(HEADER_READ_TIMEOUT));
    let _ = client.set_write_timeout(Some(HEADER_READ_TIMEOUT));

    let Some((header_bytes, leftover)) = read_http_head(&mut client) else {
        return;
    };

    let Ok(header_str) = std::str::from_utf8(&header_bytes) else {
        let _ = send_simple_response(&mut client, "400 Bad Request", "malformed HTTP headers");
        return;
    };

    let mut lines = header_str.split("\r\n");
    let Some(request_line) = lines.next() else {
        return;
    };
    let mut parts = request_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        let _ = send_simple_response(&mut client, "400 Bad Request", "malformed request line");
        return;
    };

    let headers: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();

    if method.eq_ignore_ascii_case("CONNECT") {
        handle_connect(
            client,
            target,
            &leftover,
            filter,
            allowed_count,
            blocked_count,
        );
    } else {
        handle_plain_http(
            client,
            method,
            target,
            &headers,
            &leftover,
            filter,
            allowed_count,
            blocked_count,
        );
    }
}

fn handle_connect(
    mut client: TcpStream,
    authority: &str,
    leftover: &[u8],
    filter: &EgressFilter,
    allowed_count: &AtomicU64,
    blocked_count: &AtomicU64,
) {
    let Some((host, port)) = parse_authority(authority, 443) else {
        let _ = send_simple_response(&mut client, "400 Bad Request", "invalid CONNECT target");
        return;
    };

    let Some(allow_private_ip) = filter.check(&host, port) else {
        blocked_count.fetch_add(1, Ordering::Relaxed);
        ui::emit_blocked(&format!(
            "network egress denied: {host}:{port} (policy: {})",
            filter.policy_label
        ));
        if let Some(log) = &filter.audit_log {
            log.log_egress_blocked(&host, port, "egress_denied", &filter.policy_label);
        }
        let _ = send_forbidden(&mut client, &host, port);
        return;
    };

    let upstream = match connect_checked(
        &host,
        port,
        allow_private_ip,
        blocked_count,
        filter.audit_log.as_deref(),
        &filter.policy_label,
    ) {
        Ok(s) => s,
        Err(ConnectFailure::BlockedIp) => {
            let _ = send_forbidden(&mut client, &host, port);
            return;
        }
        Err(ConnectFailure::Upstream(msg)) => {
            let _ = send_simple_response(&mut client, "502 Bad Gateway", &msg);
            return;
        }
    };

    allowed_count.fetch_add(1, Ordering::Relaxed);
    if filter.audit {
        ui::emit_audit(&format!("network egress allowed: {host}:{port} (CONNECT)"));
    }
    if let Some(log) = &filter.audit_log {
        log.log_egress_allowed(&host, port, "CONNECT");
    }

    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .is_err()
    {
        return;
    }

    // Clear short header timeouts so streaming TLS / SSE connections stay alive.
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    tunnel_bidirectional(client, upstream, leftover);
}

#[allow(clippy::too_many_arguments)]
fn handle_plain_http(
    mut client: TcpStream,
    method: &str,
    target: &str,
    headers: &[&str],
    leftover: &[u8],
    filter: &EgressFilter,
    allowed_count: &AtomicU64,
    blocked_count: &AtomicU64,
) {
    let Some((host, port, origin_path)) = parse_http_target(target, headers) else {
        let _ = send_simple_response(&mut client, "400 Bad Request", "invalid HTTP proxy URL");
        return;
    };

    let Some(allow_private_ip) = filter.check(&host, port) else {
        blocked_count.fetch_add(1, Ordering::Relaxed);
        ui::emit_blocked(&format!(
            "network egress denied: {host}:{port} (policy: {})",
            filter.policy_label
        ));
        if let Some(log) = &filter.audit_log {
            log.log_egress_blocked(&host, port, "egress_denied", &filter.policy_label);
        }
        let _ = send_forbidden(&mut client, &host, port);
        return;
    };

    let mut upstream = match connect_checked(
        &host,
        port,
        allow_private_ip,
        blocked_count,
        filter.audit_log.as_deref(),
        &filter.policy_label,
    ) {
        Ok(s) => s,
        Err(ConnectFailure::BlockedIp) => {
            let _ = send_forbidden(&mut client, &host, port);
            return;
        }
        Err(ConnectFailure::Upstream(msg)) => {
            let _ = send_simple_response(&mut client, "502 Bad Gateway", &msg);
            return;
        }
    };

    allowed_count.fetch_add(1, Ordering::Relaxed);
    if filter.audit {
        ui::emit_audit(&format!("network egress allowed: {host}:{port} ({method})"));
    }
    if let Some(log) = &filter.audit_log {
        log.log_egress_allowed(&host, port, method);
    }

    let mut content_length: Option<u64> = None;
    let mut is_chunked = false;
    let mut has_host_header = false;

    let mut outbound_head = format!("{method} {origin_path} HTTP/1.1\r\n");
    for line in headers {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "proxy-connection" | "proxy-authorization" | "connection" => continue,
            "host" => {
                has_host_header = true;
                outbound_head.push_str(line);
                outbound_head.push_str("\r\n");
            }
            "content-length" => {
                content_length = val.trim().parse::<u64>().ok();
                outbound_head.push_str(line);
                outbound_head.push_str("\r\n");
            }
            "transfer-encoding" => {
                if val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                }
                outbound_head.push_str(line);
                outbound_head.push_str("\r\n");
            }
            _ => {
                outbound_head.push_str(line);
                outbound_head.push_str("\r\n");
            }
        }
    }
    if !has_host_header {
        if port == 80 {
            outbound_head.push_str(&format!("Host: {host}\r\n"));
        } else {
            outbound_head.push_str(&format!("Host: {host}:{port}\r\n"));
        }
    }
    outbound_head.push_str("Connection: close\r\n\r\n");

    if upstream.write_all(outbound_head.as_bytes()).is_err() {
        return;
    }

    if !leftover.is_empty() && upstream.write_all(leftover).is_err() {
        return;
    }

    if let Some(total_len) = content_length {
        let remaining = total_len.saturating_sub(leftover.len() as u64);
        if remaining > 0 {
            let mut limited = (&mut client).take(remaining);
            if io::copy(&mut limited, &mut upstream).is_err() {
                return;
            }
        }
    } else if is_chunked {
        let _ = client.set_read_timeout(None);
        let _ = upstream.set_write_timeout(None);
        tunnel_bidirectional(client, upstream, &[]);
        return;
    }

    let _ = upstream.flush();
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Both);
}

enum ConnectFailure {
    BlockedIp,
    Upstream(String),
}

fn connect_checked(
    host: &str,
    port: u16,
    allow_private_ip: bool,
    blocked_count: &AtomicU64,
    audit_log: Option<&AuditLogger>,
    policy_label: &str,
) -> std::result::Result<TcpStream, ConnectFailure> {
    let resolved: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| ConnectFailure::Upstream(format!("DNS resolution failed for {host}: {e}")))?
        .collect();

    if resolved.is_empty() {
        return Err(ConnectFailure::Upstream(format!(
            "no addresses resolved for {host}"
        )));
    }

    let mut safe_addrs = Vec::new();
    for addr in &resolved {
        if is_blocked_resolved_ip(addr.ip(), allow_private_ip) {
            blocked_count.fetch_add(1, Ordering::Relaxed);
            ui::emit_blocked(&format!(
                "DNS rebinding / restricted IP blocked: {host}:{port} -> {}",
                addr.ip()
            ));
            if let Some(log) = audit_log {
                log.log_egress_blocked(host, port, "dns_rebinding", policy_label);
            }
            return Err(ConnectFailure::BlockedIp);
        }
        safe_addrs.push(*addr);
    }

    let mut last_err = None;
    for addr in safe_addrs {
        match TcpStream::connect_timeout(&addr, UPSTREAM_CONNECT_TIMEOUT) {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }

    Err(ConnectFailure::Upstream(format!(
        "failed to connect to {host}:{port}: {}",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown error".to_string())
    )))
}

fn tunnel_bidirectional(client: TcpStream, mut upstream: TcpStream, initial_to_upstream: &[u8]) {
    if !initial_to_upstream.is_empty() && upstream.write_all(initial_to_upstream).is_err() {
        return;
    }

    let (Ok(mut c_read), Ok(mut u_write)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    let mut c_write = client;
    let mut u_read = upstream;

    thread::scope(|s| {
        s.spawn(move || {
            let _ = io::copy(&mut c_read, &mut u_write);
            let _ = u_write.shutdown(Shutdown::Write);
        });
        let _ = io::copy(&mut u_read, &mut c_write);
        let _ = c_write.shutdown(Shutdown::Write);
    });
}

fn read_http_head(stream: &mut TcpStream) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        match stream.read(&mut chunk) {
            Ok(0) => return None,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = find_header_end(&buf) {
                    let head = buf[..pos].to_vec();
                    let leftover = buf[pos + 4..].to_vec();
                    return Some((head, leftover));
                }
                if buf.len() > MAX_HEADER_BYTES {
                    let _ = send_simple_response(
                        stream,
                        "431 Request Header Fields Too Large",
                        "header exceeds 16 KiB limit",
                    );
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if after.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((normalize_host(ip), port));
    }

    match trimmed.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => {
            let port = p.parse::<u16>().ok()?;
            Some((normalize_host(h), port))
        }
        _ => Some((normalize_host(trimmed), default_port)),
    }
}

fn parse_http_target(target: &str, headers: &[&str]) -> Option<(String, u16, String)> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"))
    {
        let (authority, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let (host, port) = parse_authority(authority, 80)?;
        return Some((host, port, path.to_string()));
    }

    // Fallback: origin-form target with `Host:` header.
    if target.starts_with('/') {
        for line in headers {
            if let Some((name, val)) = line.split_once(':') {
                if name.trim().eq_ignore_ascii_case("host") {
                    let (host, port) = parse_authority(val.trim(), 80)?;
                    return Some((host, port, target.to_string()));
                }
            }
        }
    }

    None
}

fn send_forbidden(stream: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
    let body = format!("cage: network egress denied for {host}:{port}\n");
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nX-Cage-Blocked: egress-denied\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

fn send_simple_response(stream: &mut TcpStream, status: &str, body: &str) -> io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_filter_handles_exact_wildcard_and_port_pinning() {
        let policy = NetPolicy::Hosts(vec![
            "api.anthropic.com".to_string(),
            "*.openai.com".to_string(),
            "127.0.0.1:18443".to_string(),
        ]);
        let filter = EgressFilter::from_net_policy(&policy, false, None);

        // Exact match allows 443 and 80, blocks SSH/DB ports.
        assert_eq!(filter.check("api.anthropic.com", 443), Some(false));
        assert_eq!(filter.check("API.ANTHROPIC.COM.", 80), Some(false));
        assert_eq!(filter.check("api.anthropic.com", 22), None);
        assert_eq!(filter.check("evil.anthropic.com", 443), None);

        // Wildcard matches subdomains, not apex or suffix spoof.
        assert_eq!(filter.check("api.openai.com", 443), Some(false));
        assert_eq!(filter.check("chat.api.openai.com", 443), Some(false));
        assert_eq!(filter.check("openai.com", 443), None);
        assert_eq!(filter.check("evil-openai.com", 443), None);

        // Port-pinned localhost IP allows ONLY that exact port and allows private IP.
        assert_eq!(filter.check("127.0.0.1", 18443), Some(true));
        assert_eq!(filter.check("127.0.0.1", 443), None);
    }

    #[test]
    fn dns_rebinding_blocks_loopback_and_cloud_metadata_for_public_domains() {
        let imds: IpAddr = "169.254.169.254".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        let public_ip: IpAddr = "93.184.216.34".parse().unwrap();

        assert!(is_blocked_resolved_ip(imds, false));
        assert!(is_blocked_resolved_ip(loopback, false));
        assert!(!is_blocked_resolved_ip(public_ip, false));

        // Explicit localhost rule permits loopback.
        assert!(!is_blocked_resolved_ip(loopback, true));
    }

    #[test]
    fn live_proxy_allows_permitted_host_and_blocks_disallowed_host() {
        // Spin up a tiny local upstream echo HTTP server.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = upstream_listener.local_addr().unwrap().port();
        let upstream_thread = thread::spawn(move || {
            if let Ok((mut s, _)) = upstream_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nALLOWED!!",
                );
            }
        });

        let net = NetPolicy::Hosts(vec![format!("127.0.0.1:{upstream_port}")]);
        let mut proxy = EgressProxy::start_for_net(&net, false, None).unwrap();
        let proxy_addr = format!("127.0.0.1:{}", proxy.port());

        // 1. Disallowed host via CONNECT returns 403 Forbidden.
        {
            let mut client = TcpStream::connect(&proxy_addr).unwrap();
            client
                .write_all(
                    b"CONNECT evil.example.com:443 HTTP/1.1\r\nHost: evil.example.com:443\r\n\r\n",
                )
                .unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "resp: {resp}");
            assert!(resp.contains("X-Cage-Blocked: egress-denied"));
        }

        // 2. Allowed host via plain HTTP forwards cleanly and returns 200 OK.
        {
            let mut client = TcpStream::connect(&proxy_addr).unwrap();
            let req = format!(
                "GET http://127.0.0.1:{upstream_port}/ping HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\n\r\n"
            );
            client.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            client.read_to_string(&mut resp).unwrap();
            assert!(resp.starts_with("HTTP/1.1 200 OK"), "resp: {resp}");
            assert!(resp.ends_with("ALLOWED!!"), "resp: {resp}");
        }

        let stats = proxy.stats();
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.allowed, 1);

        proxy.shutdown();
        let _ = upstream_thread.join();
    }
}
