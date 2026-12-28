// SPDX-License-Identifier: MIT OR Apache-2.0
//! A deliberately small HTTP/1.1 front end on `std::net`: one request per connection, a
//! `Content-Length` body only, read and write deadlines on the socket and a deadline for the
//! whole request, so a slow client holds one worker for a bounded time and never the relay.
//! It also derives the client's address, trusting `X-Forwarded-For` only from configured proxies.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The largest request head (request line and headers) the relay reads.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;

/// Socket deadlines.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// The longest wait for any one read or write.
    pub io: Duration,
    /// The longest a whole request (head and body) may take to arrive.
    pub total: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            io: Duration::from_secs(5),
            total: Duration::from_secs(15),
        }
    }
}

/// A parsed request.
#[derive(Debug)]
pub struct Request {
    /// `GET`, `POST`, …
    pub method: String,
    /// The path, query included.
    pub path: String,
    /// Every `X-Forwarded-For` value, joined with commas in arrival order.
    pub forwarded_for: Option<String>,
    /// The body.
    pub body: Vec<u8>,
}

/// Why a request couldn't be read. Each maps to an answer, or to closing the connection.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The client was too slow (408).
    Timeout,
    /// Malformed (400).
    Bad,
    /// The head is too large (431).
    HeadTooLarge,
    /// The body is larger than `max_body` (413).
    TooLarge,
    /// A body without `Content-Length`, or a transfer encoding (411).
    LengthRequired,
    /// The client already holds its share of connections (503).
    Busy,
    /// The client went away; nothing to answer.
    Closed,
}

impl ReadError {
    /// The status and error code to answer with, if any.
    pub fn answer(&self) -> Option<(u16, &'static str)> {
        match self {
            Self::Timeout => Some((408, "RELAY_TIMEOUT")),
            Self::Bad => Some((400, "RELAY_SHAPE")),
            Self::HeadTooLarge => Some((431, "RELAY_SHAPE")),
            Self::TooLarge => Some((413, "RELAY_TOO_LARGE")),
            Self::LengthRequired => Some((411, "RELAY_SHAPE")),
            Self::Busy => Some((503, "RELAY_BUSY")),
            Self::Closed => None,
        }
    }
}

/// Reads into `buf` with the per-read deadline capped by what is left of the total.
fn read_some(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
    t: Timeouts,
) -> Result<usize, ReadError> {
    let left = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ReadError::Timeout)?;
    stream
        .set_read_timeout(Some(left.min(t.io)))
        .map_err(|_| ReadError::Closed)?;
    match stream.read(buf) {
        Ok(0) => Err(ReadError::Closed),
        Ok(n) => Ok(n),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Err(ReadError::Timeout)
        }
        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Ok(0),
        Err(_) => Err(ReadError::Closed),
    }
}

/// Reads one request within the deadlines. A body over `max_body` bytes is refused from its
/// `Content-Length`, before any of it is read. `admit` sees the `X-Forwarded-For` value once the
/// head is read and before the body is: returning `false` refuses the request as `Busy`.
pub fn read_request(
    stream: &mut TcpStream,
    max_body: usize,
    t: Timeouts,
    admit: &mut dyn FnMut(Option<&str>) -> bool,
) -> Result<Request, ReadError> {
    let deadline = Instant::now() + t.total;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > MAX_HEAD_BYTES {
            return Err(ReadError::HeadTooLarge);
        }
        let n = read_some(stream, &mut chunk, deadline, t)?;
        buf.extend_from_slice(&chunk[..n]);
    };
    if head_end > MAX_HEAD_BYTES {
        return Err(ReadError::HeadTooLarge);
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ReadError::Bad)?;
    let mut lines = head.split("\r\n");
    let mut parts = lines.next().ok_or(ReadError::Bad)?.split(' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReadError::Bad);
    };
    if !version.starts_with("HTTP/1.") || method.is_empty() || !path.starts_with('/') {
        return Err(ReadError::Bad);
    }
    let (method, path) = (method.to_owned(), path.to_owned());
    let mut length: Option<usize> = None;
    let mut forwarded: Vec<&str> = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(ReadError::Bad)?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-length" => {
                let n: usize = value
                    .bytes()
                    .all(|c| c.is_ascii_digit())
                    .then(|| value.parse().ok())
                    .flatten()
                    .ok_or(ReadError::Bad)?;
                if length.is_some_and(|l| l != n) {
                    return Err(ReadError::Bad);
                }
                length = Some(n);
            }
            "transfer-encoding" => return Err(ReadError::LengthRequired),
            "x-forwarded-for" => forwarded.push(value),
            _ => {}
        }
    }
    let forwarded_for = (!forwarded.is_empty()).then(|| forwarded.join(","));
    let length = match (method.as_str(), length) {
        (_, Some(n)) => n,
        ("POST" | "PUT" | "PATCH", None) => return Err(ReadError::LengthRequired),
        (_, None) => 0,
    };
    if length > max_body {
        return Err(ReadError::TooLarge);
    }
    if !admit(forwarded_for.as_deref()) {
        return Err(ReadError::Busy);
    }
    let mut body = buf.split_off(head_end + 4);
    if body.len() > length {
        return Err(ReadError::Bad);
    }
    body.reserve_exact(length - body.len());
    while body.len() < length {
        let want = (length - body.len()).min(chunk.len());
        let n = read_some(stream, &mut chunk[..want], deadline, t)?;
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(Request {
        method,
        path,
        forwarded_for,
        body,
    })
}

/// Writes a JSON answer and closes the connection.
pub fn respond(stream: &mut TcpStream, status: u16, body: &str, t: Timeouts) {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Content Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let _ = stream.set_write_timeout(Some(t.io));
    let msg = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(msg.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// An address range: `192.0.2.1`, `10.0.0.0/8`, `2001:db8::/32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    net: IpAddr,
    bits: u8,
}

impl Cidr {
    /// Parses an address or a range.
    pub fn parse(s: &str) -> Option<Self> {
        let (addr, bits) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let net: IpAddr = addr.parse().ok()?;
        let max = if net.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        (bits <= max).then(|| Self {
            net: mask(net, bits),
            bits,
        })
    }

    /// Whether `ip` is in the range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        ip.is_ipv4() == self.net.is_ipv4() && mask(ip, self.bits) == self.net
    }
}

/// An IPv4-mapped IPv6 address as IPv4; anything else unchanged.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

fn mask(ip: IpAddr, bits: u8) -> IpAddr {
    match canonical(ip) {
        IpAddr::V4(v4) => {
            let m = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
            IpAddr::V4((u32::from(v4) & m).into())
        }
        IpAddr::V6(v6) => {
            let m = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
            IpAddr::V6((u128::from(v6) & m).into())
        }
    }
}

/// The client's address. From a peer that isn't a trusted proxy: the peer, and the header is
/// ignored. From a trusted proxy: the `hops`-th `X-Forwarded-For` entry from the right, where
/// `hops` is how many proxies stand in front (1 for a reverse proxy, 2 for a CDN and a proxy).
/// Hops are only ever taken from the right, the end the proxies wrote; entries further left
/// came from the client. A short or garbled header falls back to the peer, never to anything
/// the client wrote.
pub fn client_ip(
    peer: IpAddr,
    forwarded_for: Option<&str>,
    trusted: &[Cidr],
    hops: usize,
) -> IpAddr {
    let peer = canonical(peer);
    if hops == 0 || !trusted.iter().any(|c| c.contains(peer)) {
        return peer;
    }
    forwarded_for
        .and_then(|f| f.rsplit(',').nth(hops - 1))
        .and_then(|hop| hop.trim().parse::<IpAddr>().ok())
        .map_or(peer, canonical)
}

/// A cap on concurrent connections per client bucket, so a few addresses trickling bytes can't
/// hold every worker and the queue.
#[derive(Debug, Clone)]
pub struct ConnCap {
    max: usize,
    open: Arc<Mutex<HashMap<String, usize>>>,
}

/// One admitted connection; its slot is released on drop.
#[derive(Debug)]
pub struct Slot {
    key: String,
    open: Arc<Mutex<HashMap<String, usize>>>,
}

impl ConnCap {
    /// A cap of `max` connections per bucket.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            open: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// A slot for `bucket`, or `None` when it already holds `max`.
    pub fn acquire(&self, bucket: &str) -> Option<Slot> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let n = open.entry(bucket.to_owned()).or_default();
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(Slot {
            key: bucket.to_owned(),
            open: Arc::clone(&self.open),
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = open.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.key);
            }
        }
    }
}

/// The rate-limit bucket for an address: the address itself for IPv4, its /64 for IPv6 (one
/// subscriber usually holds a whole /64).
pub fn bucket(ip: IpAddr) -> String {
    match canonical(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        v6 => format!("{}/64", mask(v6, 64)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn forwarded_for_only_from_trusted_proxies() {
        let trusted = [
            Cidr::parse("203.0.113.0/24").unwrap(),
            Cidr::parse("::1").unwrap(),
        ];
        // From the proxy: the rightmost hop, the one the proxy appended.
        assert_eq!(
            client_ip(
                ip("203.0.113.10"),
                Some("192.0.2.9, 198.51.100.7"),
                &trusted,
                1
            ),
            ip("198.51.100.7")
        );
        assert_eq!(
            client_ip(ip("::1"), Some("2001:db8::5"), &trusted, 1),
            ip("2001:db8::5")
        );
        // From anyone else, the header is ignored, so a client can't pick its own bucket.
        assert_eq!(
            client_ip(ip("192.0.2.50"), Some("198.51.100.7"), &trusted, 1),
            ip("192.0.2.50")
        );
        // A trusted proxy with no or a garbled header: its own address.
        assert_eq!(
            client_ip(ip("203.0.113.10"), None, &trusted, 1),
            ip("203.0.113.10")
        );
        assert_eq!(
            client_ip(ip("203.0.113.10"), Some("198.51.100.7, bogus"), &trusted, 1),
            ip("203.0.113.10")
        );
        // IPv4-mapped peers match IPv4 ranges.
        assert_eq!(
            client_ip(ip("::ffff:203.0.113.10"), Some("198.51.100.7"), &trusted, 1),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn proxy_hops_count_from_the_right_only() {
        let trusted = [Cidr::parse("203.0.113.0/24").unwrap()];
        // CDN then proxy: the CDN appended the client, the proxy appended the CDN.
        let xff = Some("192.0.2.66, 198.51.100.7, 192.0.2.200");
        assert_eq!(
            client_ip(ip("203.0.113.10"), xff, &trusted, 1),
            ip("192.0.2.200")
        );
        assert_eq!(
            client_ip(ip("203.0.113.10"), xff, &trusted, 2),
            ip("198.51.100.7")
        );
        // Fewer entries than hops: the peer, not the client-written leftmost entry.
        assert_eq!(
            client_ip(ip("203.0.113.10"), Some("192.0.2.66"), &trusted, 2),
            ip("203.0.113.10")
        );
    }

    #[test]
    fn connections_are_capped_per_bucket() {
        let cap = ConnCap::new(2);
        let a = cap.acquire("192.0.2.1").unwrap();
        let _b = cap.acquire("192.0.2.1").unwrap();
        assert!(cap.acquire("192.0.2.1").is_none());
        assert!(cap.acquire("192.0.2.2").is_some());
        drop(a);
        assert!(cap.acquire("192.0.2.1").is_some());
    }

    #[test]
    fn admit_runs_before_the_body_is_read() {
        let (mut server, mut client) = pair();
        // The head arrives; the body never does. A refusal comes back at once, not at a timeout.
        client
            .write_all(b"POST /v1/report HTTP/1.1\r\nX-Forwarded-For: 198.51.100.7\r\nContent-Length: 100\r\n\r\n")
            .unwrap();
        let mut seen = None;
        let started = Instant::now();
        let err = read_request(&mut server, 1000, Timeouts::default(), &mut |xff| {
            seen = xff.map(str::to_owned);
            false
        })
        .unwrap_err();
        assert_eq!(err, ReadError::Busy);
        assert_eq!(seen.as_deref(), Some("198.51.100.7"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn ipv6_is_keyed_by_its_64() {
        assert_eq!(bucket(ip("2001:db8:1:2:aaaa::1")), "2001:db8:1:2::/64");
        assert_eq!(
            bucket(ip("2001:db8:1:2:aaaa::1")),
            bucket(ip("2001:db8:1:2:ffff:1:2:3"))
        );
        assert_ne!(bucket(ip("2001:db8:1:2::1")), bucket(ip("2001:db8:1:3::1")));
        assert_eq!(bucket(ip("198.51.100.7")), "198.51.100.7");
        assert_eq!(bucket(ip("::ffff:198.51.100.7")), "198.51.100.7");
        assert!(Cidr::parse("203.0.113.0/33").is_none());
    }

    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (l.accept().unwrap().0, c)
    }

    #[test]
    fn a_slow_body_times_out_within_the_total_deadline() {
        let (mut server, mut client) = pair();
        let t = Timeouts {
            io: Duration::from_millis(200),
            total: Duration::from_millis(600),
        };
        let feeder = std::thread::spawn(move || {
            client
                .write_all(b"POST /v1/report HTTP/1.1\r\ncontent-length: 1000\r\n\r\n{")
                .unwrap();
            // One byte at a time, each just inside the per-read deadline.
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(150));
                if client.write_all(b" ").is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        assert_eq!(
            read_request(&mut server, 200_000, t, &mut |_| true).unwrap_err(),
            ReadError::Timeout
        );
        assert!(started.elapsed() < Duration::from_millis(1000));
        drop(server);
        feeder.join().unwrap();
    }

    #[test]
    fn a_silent_client_times_out() {
        let (mut server, _client) = pair();
        let t = Timeouts {
            io: Duration::from_millis(100),
            total: Duration::from_millis(300),
        };
        let started = Instant::now();
        assert_eq!(
            read_request(&mut server, 200_000, t, &mut |_| true).unwrap_err(),
            ReadError::Timeout
        );
        assert!(started.elapsed() < Duration::from_millis(600));
    }

    #[test]
    fn requests_parse_and_limits_hold() {
        let (mut server, mut client) = pair();
        client
            .write_all(b"POST /v1/report HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 192.0.2.1\r\nx-forwarded-for: 198.51.100.7\r\nContent-Length: 2\r\n\r\n{}")
            .unwrap();
        let r = read_request(&mut server, 10, Timeouts::default(), &mut |_| true).unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str()), ("POST", "/v1/report"));
        assert_eq!(r.forwarded_for.as_deref(), Some("192.0.2.1,198.51.100.7"));
        assert_eq!(r.body, b"{}");

        let (mut server, mut client) = pair();
        client
            .write_all(b"POST /v1/report HTTP/1.1\r\nContent-Length: 11\r\n\r\n")
            .unwrap();
        assert_eq!(
            read_request(&mut server, 10, Timeouts::default(), &mut |_| true).unwrap_err(),
            ReadError::TooLarge
        );

        let (mut server, mut client) = pair();
        client
            .write_all(b"POST /v1/report HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        assert_eq!(
            read_request(&mut server, 10, Timeouts::default(), &mut |_| true).unwrap_err(),
            ReadError::LengthRequired
        );
    }
}
