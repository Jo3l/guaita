// SPDX-License-Identifier: GPL-3.0-only
//! guaita-bench — a closed-loop HTTP/1.1 load generator for the Guaita reverse proxy.
//!
//! Two modes:
//!
//! - **load** (default): `--connections` worker threads, one blocking socket each, each one with a
//!   single request in flight at any moment. That is what "closed loop" means here: the offered
//!   load is whatever the proxy can swallow with `N` outstanding requests, not a fixed rate.
//! - **`--serve`**: a trivial in-memory upstream (`200 ok`, 2 bytes), so a benchmark measures the
//!   proxy and not the application behind it.
//!
//! Output is a stable JSON object (`--json`) or a short human table.

use std::io::{self, BufRead, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Buffer kept per connection for response parsing.
const WIRE_BUF: usize = 128 * 1024;
/// A response header larger than this is treated as a broken peer.
const MAX_HEAD: usize = 256 * 1024;

fn main() {
    match run() {
        Ok(()) => {}
        Err(err) => {
            eprintln!("guaita-bench: {err}");
            std::process::exit(2);
        }
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse()?;

    if let Some(port) = args.serve {
        return serve(port).map_err(|err| format!("upstream: {err}"));
    }

    if args.connections == 0 {
        return Err("--connections must be at least 1".into());
    }
    if !(args.duration.is_finite() && args.duration > 0.0) {
        return Err("--duration must be a positive number of seconds".into());
    }

    let target = Arc::new(parse_url(&args.url)?);
    let host_header = args
        .host
        .clone()
        .unwrap_or_else(|| target.authority.clone());
    let request = build_request(&target.path, &host_header, args.keepalive, args.body_size);

    let cfg = Arc::new(Cfg {
        tls: if target.tls {
            let server_name = args
                .sni
                .clone()
                .or_else(|| args.host.clone())
                .unwrap_or_else(|| target.host.clone());
            let name =
                rustls::pki_types::ServerName::try_from(server_name.clone()).map_err(|_| {
                    format!("--sni/--host is not a valid TLS server name: {server_name}")
                })?;
            Some((tls_config(), name))
        } else {
            None
        },
        request,
        keepalive: args.keepalive,
    });

    let warm_until = Instant::now() + Duration::from_secs_f64(args.warmup);
    let stop_at = warm_until + Duration::from_secs_f64(args.duration);

    let gate = Arc::new(Barrier::new(args.connections + 1));
    let mut handles = Vec::with_capacity(args.connections);
    for _ in 0..args.connections {
        let target = Arc::clone(&target);
        let cfg = Arc::clone(&cfg);
        let gate = Arc::clone(&gate);
        handles.push(thread::spawn(move || {
            worker(target, cfg, gate, warm_until, stop_at)
        }));
    }
    gate.wait();

    let mut requests = 0u64;
    let mut errors = 0u64;
    let mut reconnects = 0u64;
    let mut latencies: Vec<u64> = Vec::new();
    for handle in handles {
        match handle.join() {
            Ok(outcome) => {
                requests += outcome.requests;
                errors += outcome.errors;
                reconnects += outcome.reconnects;
                latencies.extend_from_slice(&outcome.latencies);
            }
            Err(_) => errors += 1,
        }
    }
    let elapsed = Instant::now()
        .saturating_duration_since(warm_until)
        .as_secs_f64();
    let elapsed = elapsed.max(1e-9);

    latencies.sort_unstable();
    let summary = Summary {
        requests,
        errors,
        reconnects,
        rps: requests as f64 / elapsed,
        elapsed,
        p50: percentile(&latencies, 50),
        p95: percentile(&latencies, 95),
        p99: percentile(&latencies, 99),
        max: latencies.last().copied().unwrap_or(0),
        min: latencies.first().copied().unwrap_or(0),
        mean: if latencies.is_empty() {
            0.0
        } else {
            latencies.iter().sum::<u64>() as f64 / latencies.len() as f64
        },
    };

    if args.json {
        print_json(&args, &target, &host_header, &summary);
    } else {
        print_table(&args, &target, &host_header, &summary);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------------------------

struct Args {
    url: String,
    host: Option<String>,
    connections: usize,
    duration: f64,
    warmup: f64,
    keepalive: bool,
    body_size: usize,
    sni: Option<String>,
    json: bool,
    serve: Option<u16>,
}

impl Args {
    fn parse() -> Result<Args, String> {
        let mut args = Args {
            url: String::new(),
            host: None,
            connections: 50,
            duration: 10.0,
            warmup: 1.0,
            keepalive: true,
            body_size: 0,
            sni: None,
            json: false,
            serve: None,
        };
        let mut argv = std::env::args().skip(1);
        while let Some(flag) = argv.next() {
            let mut value = |name: &str| -> Result<String, String> {
                argv.next().ok_or_else(|| format!("{name} needs a value"))
            };
            match flag.as_str() {
                "--url" => args.url = value("--url")?,
                "--host" => args.host = Some(value("--host")?),
                "--connections" | "-c" => {
                    args.connections = value("--connections")?
                        .parse()
                        .map_err(|_| "--connections must be an integer".to_string())?
                }
                "--duration" | "-d" => {
                    args.duration = value("--duration")?
                        .parse()
                        .map_err(|_| "--duration must be a number of seconds".to_string())?
                }
                "--warmup" => {
                    args.warmup = value("--warmup")?
                        .parse()
                        .map_err(|_| "--warmup must be a number of seconds".to_string())?
                }
                "--body-size" => {
                    args.body_size = value("--body-size")?
                        .parse()
                        .map_err(|_| "--body-size must be a number of bytes".to_string())?
                }
                "--keepalive" => {
                    let v = value("--keepalive")?;
                    args.keepalive = match v.as_str() {
                        "on" | "true" | "1" | "yes" => true,
                        "off" | "false" | "0" | "no" => false,
                        other => return Err(format!("--keepalive expects on|off, got {other}")),
                    };
                }
                "--sni" => args.sni = Some(value("--sni")?),
                "--json" => args.json = true,
                "--serve" => args.serve = Some(18099),
                "--port" => {
                    let port: u16 = value("--port")?
                        .parse()
                        .map_err(|_| "--port must be 1-65535".to_string())?;
                    args.serve = Some(port);
                }
                "--version" | "-V" => {
                    println!("guaita-bench {VERSION}");
                    std::process::exit(0);
                }
                "--help" | "-h" => {
                    print_help();
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument {other} (try --help)")),
            }
        }
        if args.serve.is_none() && args.url.trim().is_empty() {
            return Err("--url is required (try --help)".into());
        }
        Ok(args)
    }
}

fn print_help() {
    println!(
        "guaita-bench {VERSION} — closed-loop HTTP/1.1 load generator

  --url <URL>            target, e.g. http://127.0.0.1:8091/
  --host <NAME>          Host header sent with every request
  --connections, -c <N>  concurrent connections (one request in flight each) [50]
  --duration, -d <S>     measured seconds [10]
  --warmup <S>           seconds of traffic thrown away before measuring [1]
  --keepalive <on|off>   reuse the connection [on]
  --body-size <B>        send a POST with a body of B bytes [0 = GET]
  --sni <NAME>           TLS server name [--host, else the URL host]
  --json                 print one JSON object instead of a table
  --serve                run the trivial upstream (200 ok) instead of the client
  --port <P>             port for --serve [18099]"
    );
}

// ---------------------------------------------------------------------------------------------
// Target
// ---------------------------------------------------------------------------------------------

struct Target {
    tls: bool,
    host: String,
    port: u16,
    path: String,
    /// `host:port` as written in the URL; the default Host header when `--host` is absent.
    authority: String,
}

fn parse_url(url: &str) -> Result<Target, String> {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
        None => ("http".to_string(), url),
    };
    let tls = match scheme.as_str() {
        "http" => false,
        "https" => true,
        other => return Err(format!("unsupported scheme {other} (http or https)")),
    };
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| "bad port in --url".to_string())?,
        ),
        _ => (authority.to_string(), if tls { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err("--url has no host".into());
    }
    Ok(Target {
        tls,
        host,
        port,
        path: path.to_string(),
        authority: authority.to_string(),
    })
}

fn build_request(path: &str, host: &str, keepalive: bool, body_size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + body_size);
    let method = if body_size > 0 { "POST" } else { "GET" };
    let _ = write!(out, "{method} {path} HTTP/1.1\r\n");
    let _ = write!(out, "Host: {host}\r\n");
    let _ = write!(out, "User-Agent: guaita-bench/{VERSION}\r\n");
    let _ = write!(out, "Accept: */*\r\n");
    if body_size > 0 {
        let _ = write!(
            out,
            "Content-Type: application/octet-stream\r\nContent-Length: {body_size}\r\n"
        );
    }
    let _ = write!(
        out,
        "Connection: {}\r\n\r\n",
        if keepalive { "keep-alive" } else { "close" }
    );
    out.resize(out.len() + body_size, b'x');
    out
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

struct Cfg {
    tls: Option<(
        Arc<rustls::ClientConfig>,
        rustls::pki_types::ServerName<'static>,
    )>,
    request: Vec<u8>,
    keepalive: bool,
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Guaita's self-signed certificates are the point of the `tls` scenario, so the chain is not
/// verified. This is a load generator, not a browser: see README.
#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// ---------------------------------------------------------------------------------------------
// Connection: one buffered HTTP/1.1 request/response at a time
// ---------------------------------------------------------------------------------------------

trait WireIo: Read + Write {}
impl<T: Read + Write> WireIo for T {}

struct Wire {
    io: Box<dyn WireIo>,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
    /// Whether any byte of the current response has arrived. nginx closes a keep-alive
    /// connection every `keepalive_requests` requests (1000 by default), and a close that
    /// happens before the first byte is a rotation, not a failure.
    saw_bytes: bool,
}

impl Wire {
    fn new(io: Box<dyn WireIo>) -> Wire {
        Wire {
            io,
            buf: vec![0; WIRE_BUF],
            pos: 0,
            end: 0,
            saw_bytes: false,
        }
    }

    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..self.end]
    }

    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.end);
    }

    /// Moves the unread bytes back to the front and reads more into the tail. Returns how many
    /// bytes arrived (0 = EOF).
    fn fill(&mut self) -> io::Result<usize> {
        if self.pos > 0 {
            self.buf.copy_within(self.pos..self.end, 0);
            self.end -= self.pos;
            self.pos = 0;
        }
        if self.end == self.buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "response header exceeds the buffer",
            ));
        }
        let n = self.io.read(&mut self.buf[self.end..])?;
        self.end += n;
        if n > 0 {
            self.saw_bytes = true;
        }
        Ok(n)
    }

    /// Reads and discards exactly one response. Returns its status code.
    fn read_response(&mut self) -> io::Result<u16> {
        self.saw_bytes = false;
        let head = loop {
            if let Some(index) = find(self.avail(), b"\r\n\r\n") {
                if index > MAX_HEAD {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "response header too large",
                    ));
                }
                let head = parse_head(&self.avail()[..index])?;
                self.consume(index + 4);
                break head;
            }
            if self.fill()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside the headers",
                ));
            }
        };

        if head.chunked {
            self.drain_chunked()?;
        } else if let Some(length) = head.content_length {
            self.drain(length)?;
        } else {
            // No framing: the body ends when the server closes.
            self.drain_to_eof()?;
        }
        Ok(head.status)
    }

    fn drain(&mut self, mut count: u64) -> io::Result<()> {
        while count > 0 {
            if self.avail().is_empty() && self.fill()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside the body",
                ));
            }
            let take = (self.avail().len() as u64).min(count) as usize;
            self.consume(take);
            count -= take as u64;
        }
        Ok(())
    }

    fn drain_to_eof(&mut self) -> io::Result<()> {
        loop {
            if !self.avail().is_empty() {
                let len = self.avail().len();
                self.consume(len);
            }
            if self.fill()? == 0 {
                return Ok(());
            }
        }
    }

    fn drain_chunked(&mut self) -> io::Result<()> {
        loop {
            let line = self.read_line()?;
            let size_text = line.split(|byte| *byte == b';').next().unwrap_or(&[]);
            let size_text = std::str::from_utf8(size_text)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?
                .trim();
            let size = u64::from_str_radix(size_text, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if size == 0 {
                // Trailers, then the final empty line.
                while !self.read_line()?.is_empty() {}
                return Ok(());
            }
            self.drain(size)?;
            self.drain(2)?;
        }
    }

    fn read_line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(index) = find(self.avail(), b"\r\n") {
                let line = self.avail()[..index].to_vec();
                self.consume(index + 2);
                return Ok(line);
            }
            if self.fill()? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed inside a chunk",
                ));
            }
        }
    }
}

struct Head {
    status: u16,
    content_length: Option<u64>,
    chunked: bool,
}

fn parse_head(bytes: &[u8]) -> io::Result<Head> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split(' ');
    let protocol = parts.next().unwrap_or_default();
    if !protocol.starts_with("HTTP/") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("not an HTTP response: {status_line:?}"),
        ));
    }
    let status: u16 = parts
        .next()
        .and_then(|code| code.trim().parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad status line"))?;

    let mut head = Head {
        status,
        content_length: None,
        chunked: false,
    };
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "content-length" => head.content_length = value.parse().ok(),
            "transfer-encoding" => head.chunked = value.to_ascii_lowercase().contains("chunked"),
            _ => {}
        }
    }
    Ok(head)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn connect(target: &Target, cfg: &Cfg) -> io::Result<Wire> {
    let addr = (target.host.as_str(), target.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to"))?;
    let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
    tcp.set_nodelay(true)?;
    // Generous, only so a stuck peer cannot keep a worker past the run.
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(10)))?;
    match &cfg.tls {
        Some((config, name)) => {
            let session = rustls::ClientConnection::new(Arc::clone(config), name.clone())
                .map_err(|err| io::Error::other(err.to_string()))?;
            Ok(Wire::new(Box::new(rustls::StreamOwned::new(session, tcp))))
        }
        None => Ok(Wire::new(Box::new(tcp))),
    }
}

// ---------------------------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------------------------

struct Outcome {
    requests: u64,
    errors: u64,
    /// Keep-alive connections the server closed between requests (nginx's
    /// `keepalive_requests`, 1000 by default). Traffic, not failure.
    reconnects: u64,
    latencies: Vec<u64>,
}

fn worker(
    target: Arc<Target>,
    cfg: Arc<Cfg>,
    gate: Arc<Barrier>,
    warm_until: Instant,
    stop_at: Instant,
) -> Outcome {
    let mut outcome = Outcome {
        requests: 0,
        errors: 0,
        reconnects: 0,
        latencies: Vec::with_capacity(4096),
    };
    let mut wire: Option<Wire> = None;
    let mut back_to_back_rotations = 0u32;
    gate.wait();

    while Instant::now() < stop_at {
        if wire.is_none() {
            match connect(&target, &cfg) {
                Ok(conn) => wire = Some(conn),
                Err(_) => {
                    if Instant::now() >= warm_until {
                        outcome.errors += 1;
                    }
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
            }
        }

        let started = Instant::now();
        let (result, saw_bytes) = {
            let conn = wire.as_mut().expect("checked above");
            let result = conn
                .io
                .write_all(&cfg.request)
                .and_then(|()| conn.read_response().map(|_| ()));
            (result, conn.saw_bytes)
        };
        // A sample belongs to the measured window only if the request started inside it.
        let measured = started >= warm_until;

        match result {
            Ok(()) => {
                back_to_back_rotations = 0;
                if measured {
                    outcome.requests += 1;
                    outcome.latencies.push(started.elapsed().as_micros() as u64);
                }
                if !cfg.keepalive {
                    wire = None;
                }
            }
            // A close before the first response byte is the server rotating an idle keep-alive
            // connection: reconnect and send the request again, and do not count it as an error.
            Err(_) if !saw_bytes && back_to_back_rotations < 3 => {
                back_to_back_rotations += 1;
                if measured {
                    outcome.reconnects += 1;
                }
                wire = None;
            }
            Err(_) => {
                back_to_back_rotations = 0;
                if measured {
                    outcome.errors += 1;
                }
                wire = None;
                thread::sleep(Duration::from_millis(1));
            }
        }
    }
    outcome
}

// ---------------------------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------------------------

struct Summary {
    requests: u64,
    errors: u64,
    reconnects: u64,
    rps: f64,
    elapsed: f64,
    p50: u64,
    p95: u64,
    p99: u64,
    max: u64,
    min: u64,
    mean: f64,
}

/// Nearest-rank percentile over an ascending slice.
fn percentile(sorted: &[u64], percent: u64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let n = sorted.len() as u64;
    let rank = (n * percent).div_ceil(100).max(1);
    sorted[(rank - 1).min(n - 1) as usize]
}

fn print_json(args: &Args, target: &Target, host: &str, summary: &Summary) {
    println!(
        concat!(
            "{{",
            "\"tool\":\"guaita-bench\",\"version\":\"{}\",",
            "\"url\":\"{}\",\"scheme\":\"{}\",\"host\":\"{}\",",
            "\"connections\":{},\"keepalive\":{},\"body_size\":{},",
            "\"duration_s\":{},\"warmup_s\":{},\"elapsed_s\":{:.3},",
            "\"requests\":{},\"errors\":{},\"reconnects\":{},\"rps\":{:.1},",
            "\"latency_us\":{{\"min\":{},\"mean\":{:.1},\"p50\":{},\"p95\":{},\"p99\":{},\"max\":{}}}",
            "}}"
        ),
        VERSION,
        escape(&args.url),
        if target.tls { "https" } else { "http" },
        escape(host),
        args.connections,
        args.keepalive,
        args.body_size,
        args.duration,
        args.warmup,
        summary.elapsed,
        summary.requests,
        summary.errors,
        summary.reconnects,
        summary.rps,
        summary.min,
        summary.mean,
        summary.p50,
        summary.p95,
        summary.p99,
        summary.max,
    );
}

fn print_table(args: &Args, target: &Target, host: &str, summary: &Summary) {
    println!(
        "guaita-bench {VERSION}  {}  host={host}  connections={}  keepalive={}  body={}B",
        args.url,
        args.connections,
        if args.keepalive { "on" } else { "off" },
        args.body_size
    );
    if target.tls {
        println!("tls: handshake per connection, certificate not verified");
    }
    println!(
        "requests {:<12} errors {:<8} reconnects {:<8} rps {:<12.1} elapsed {:.2}s",
        summary.requests, summary.errors, summary.reconnects, summary.rps, summary.elapsed
    );
    println!(
        "latency us   p50 {:<8} p95 {:<8} p99 {:<8} max {:<8} mean {:.1}",
        summary.p50, summary.p95, summary.p99, summary.max, summary.mean
    );
}

fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", ch as u32)),
            ch => out.push(ch),
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// --serve: the trivial upstream
// ---------------------------------------------------------------------------------------------

const OK_RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\n\
Server: guaita-bench\r\n\
Content-Type: text/plain\r\n\
Content-Length: 2\r\n\
\r\n\
ok";

fn serve(port: u16) -> io::Result<()> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    println!("guaita-bench upstream on http://127.0.0.1:{port}/ (200 ok, 2 bytes, in memory)");
    io::stdout().flush()?;
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                thread::spawn(move || {
                    let _ = serve_conn(stream);
                });
            }
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
    Ok(())
}

fn serve_conn(stream: TcpStream) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let mut reader = io::BufReader::new(stream.try_clone()?);
    let mut writer = stream;
    loop {
        let mut head_bytes = 0usize;
        let mut content_length = 0usize;
        let mut close = false;
        let mut line = String::new();
        loop {
            line.clear();
            let read = reader.read_line(&mut line)?;
            if read == 0 {
                return Ok(());
            }
            head_bytes += read;
            if head_bytes > MAX_HEAD {
                return Ok(());
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(value) = lower.strip_prefix("content-length:") {
                content_length = value.trim().parse().unwrap_or(0);
            } else if let Some(value) = lower.strip_prefix("connection:") {
                close = value.contains("close");
            }
        }
        if content_length > 0 {
            let mut body = vec![0u8; content_length];
            reader.read_exact(&mut body)?;
        }
        writer.write_all(OK_RESPONSE)?;
        if close {
            return Ok(());
        }
    }
}
