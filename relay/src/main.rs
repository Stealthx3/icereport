// SPDX-License-Identifier: MIT OR Apache-2.0
//! The icereport relay server (relay/README.md, spec/relay.md). A thin, blocking shell around the
//! sans-I/O `icereport-relay` logic: a small pool of workers reads requests under deadlines,
//! mints GitHub App installation tokens and runs the steps the logic describes. It logs status
//! codes and error codes only, never a report or an address.

mod net;

use icereport_connectors::{HttpRequest, Method};
use icereport_core::json::{self, Value};
use icereport_relay::{
    Answer, Limits, MAX_REQUEST_BYTES, Relay, RepoConfig, Settings, Step, WithdrawKey,
};
use net::{Cidr, ConnCap, Slot, Timeouts};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

const UA: &str = "icereport-relay";

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn fail(msg: &str) -> ! {
    eprintln!("icereport-relay: {msg}");
    std::process::exit(2)
}

fn error_answer(status: u16, code: &str) -> Answer {
    Answer {
        status,
        body: format!(r#"{{"code":"{code}","schema":"icereport.relay-error/1"}}"#),
    }
}

fn b64url(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..=c.len() {
            s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    s
}

/// Decodes the base64 body of a PEM file into DER. Every intermediate copy is wiped.
fn pem_to_der(pem: &str) -> Option<(bool, Zeroizing<Vec<u8>>)> {
    let pkcs8 = pem.contains("BEGIN PRIVATE KEY");
    let mut b64 = Zeroizing::new(Vec::with_capacity(pem.len()));
    for line in pem.lines().filter(|l| !l.starts_with("-----")) {
        b64.extend(line.bytes().filter(|c| !c.is_ascii_whitespace()));
    }
    // Sized up front so the buffer never reallocates and leaves a copy behind.
    let mut out = Zeroizing::new(Vec::with_capacity(b64.len() / 4 * 3 + 3));
    let (mut bits, mut n) = (0u32, 0u32);
    for &c in b64.iter() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => {
                bits.zeroize();
                return None;
            }
        };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from((bits >> n) & 0xff).ok()?);
        }
    }
    bits.zeroize();
    Some((pkcs8, out))
}

/// Cached installation tokens: (installation, repository, advisories) → (token, expiry).
type TokenCache = HashMap<(u64, String, bool), (Zeroizing<String>, i64)>;

/// Mints, scopes and caches installation tokens for the GitHub App. Shared by the workers.
struct App {
    id: u64,
    key: RsaKeyPair,
    rng: SystemRandom,
    agent: ureq::Agent,
    tokens: Mutex<TokenCache>,
}

impl App {
    fn jwt(&self) -> Result<String, ()> {
        let now = now_secs();
        let header = b64url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = b64url(
            format!(
                r#"{{"exp":{},"iat":{},"iss":"{}"}}"#,
                now + 540,
                now - 60,
                self.id
            )
            .as_bytes(),
        );
        let msg = format!("{header}.{claims}");
        let mut sig = vec![0; self.key.public().modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &self.rng, msg.as_bytes(), &mut sig)
            .map_err(|_| ())?;
        Ok(format!("{msg}.{}", b64url(&sig)))
    }

    /// The App's slug, from `GET /app` with the App's JWT.
    fn slug(&self) -> Option<String> {
        let jwt = Zeroizing::new(self.jwt().ok()?);
        let mut res = self
            .agent
            .get("https://api.github.com/app")
            .header("accept", "application/vnd.github+json")
            .header("authorization", format!("Bearer {}", jwt.as_str()))
            .header("user-agent", UA)
            .header("x-github-api-version", "2022-11-28")
            .call()
            .ok()?;
        if res.status().as_u16() != 200 {
            return None;
        }
        let text = res
            .body_mut()
            .with_config()
            .limit(256 * 1024)
            .read_to_string()
            .ok()?;
        json::parse(&text)
            .ok()?
            .get("slug")
            .and_then(Value::as_str)
            .map(str::to_owned)
    }

    /// An installation token scoped to one repository and to the permissions the request
    /// needs: `issues: write`, plus `repository_advisories: write` for a private report.
    fn token(
        &self,
        installation: u64,
        repo: &str,
        advisories: bool,
    ) -> Result<Zeroizing<String>, ()> {
        let cache_key = (installation, repo.to_owned(), advisories);
        if let Some((t, exp)) = self
            .tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&cache_key)
            && *exp > now_secs() + 300
        {
            return Ok(t.clone());
        }
        let name = repo.split_once('/').map_or(repo, |(_, n)| n);
        let mut permissions = vec![("issues".to_owned(), Value::string("write"))];
        if advisories {
            permissions.push(("repository_advisories".to_owned(), Value::string("write")));
        }
        let scope = json::to_canonical(&Value::Object(vec![
            ("permissions".to_owned(), Value::Object(permissions)),
            (
                "repositories".to_owned(),
                Value::Array(vec![Value::string(name)]),
            ),
        ]))
        .map_err(|_| ())?;
        let jwt = Zeroizing::new(self.jwt()?);
        let mut res = self
            .agent
            .post(format!(
                "https://api.github.com/app/installations/{installation}/access_tokens"
            ))
            .header("accept", "application/vnd.github+json")
            .header("authorization", format!("Bearer {}", jwt.as_str()))
            .header("content-type", "application/json")
            .header("user-agent", UA)
            .header("x-github-api-version", "2022-11-28")
            .send(scope.as_bytes())
            .map_err(|_| ())?;
        if res.status().as_u16() != 201 {
            eprintln!(
                "icereport-relay: installation token: HTTP {}",
                res.status().as_u16()
            );
            return Err(());
        }
        let text = Zeroizing::new(
            res.body_mut()
                .with_config()
                .limit(64 * 1024)
                .read_to_string()
                .map_err(|_| ())?,
        );
        let v = json::parse(&text).map_err(|_| ())?;
        let token = Zeroizing::new(v.get("token").and_then(Value::as_str).ok_or(())?.to_owned());
        // Installation tokens last an hour; refresh well before.
        self.tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(cache_key, (token.clone(), now_secs() + 3000));
        Ok(token)
    }

    /// Runs a request description with a scoped installation token: (status, body). A 401
    /// drops the cached token and retries once with a fresh one.
    fn run(
        &self,
        installation: u64,
        repo: &str,
        advisories: bool,
        req: &HttpRequest,
    ) -> Result<(u16, String), ()> {
        for attempt in 0..2 {
            let token = self.token(installation, repo, advisories)?;
            let (status, text) = self.send(req, &token)?;
            if status == 401 && attempt == 0 {
                self.tokens
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(&(installation, repo.to_owned(), advisories));
                continue;
            }
            return Ok((status, text));
        }
        Err(())
    }

    fn send(&self, req: &HttpRequest, token: &str) -> Result<(u16, String), ()> {
        let url = req.url.as_str();
        let auth = Zeroizing::new(format!("Bearer {token}"));
        let mut res = match (req.method, &req.body) {
            (Method::Get, _) => {
                let mut r = self.agent.get(url);
                for (k, v) in &req.headers {
                    r = r.header(k.as_str(), v.as_str());
                }
                r.header("authorization", auth.as_str()).call()
            }
            (Method::Post | Method::Patch, Some(body)) => {
                let mut r = if req.method == Method::Post {
                    self.agent.post(url)
                } else {
                    self.agent.patch(url)
                };
                for (k, v) in &req.headers {
                    r = r.header(k.as_str(), v.as_str());
                }
                r.header("authorization", auth.as_str())
                    .send(body.as_bytes())
            }
            _ => return Err(()),
        }
        .map_err(|_| ())?;
        let status = res.status().as_u16();
        let text = res
            .body_mut()
            .with_config()
            .limit(1024 * 1024)
            .read_to_string()
            .map_err(|_| ())?;
        Ok((status, text))
    }
}

/// What the workers share.
struct Shared {
    relay: Relay,
    app: App,
    trusted: Vec<Cidr>,
    /// How many proxies stand in front (`X-Forwarded-For` hops taken from the right).
    proxy_hops: usize,
    /// Concurrent connections per client bucket.
    cap: ConnCap,
    timeouts: Timeouts,
    rng: SystemRandom,
    /// (day, salt) for client keys.
    salt: Mutex<(i64, [u8; 32])>,
}

struct Config {
    listen: String,
    workers: usize,
    shared: Shared,
}

fn load_config() -> Config {
    let path = std::env::var("ICEREPORT_RELAY_CONFIG")
        .unwrap_or_else(|_| fail("set ICEREPORT_RELAY_CONFIG to the config file"));
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|_| fail("can't read the config file"));
    let v = json::parse(&text).unwrap_or_else(|_| fail("the config file isn't JSON"));
    let listen = v
        .get("listen")
        .and_then(Value::as_str)
        .unwrap_or("127.0.0.1:8080")
        .to_owned();
    let app_id = v
        .get("app_id")
        .and_then(Value::as_safe_integer)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or_else(|| fail("config: app_id"));
    let valid_slug = |s: &str| {
        (1..=100).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    };
    let app_slug = v.get("app_slug").map(|s| {
        s.as_str()
            .filter(|s| valid_slug(s))
            .unwrap_or_else(|| fail("config: app_slug (the GitHub App's slug)"))
            .to_owned()
    });
    let workers = v
        .get("workers")
        .and_then(Value::as_safe_integer)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=64).contains(n))
        .unwrap_or(8);
    let trusted: Vec<Cidr> = match v.get("trusted_proxies") {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|c| {
                c.as_str()
                    .and_then(Cidr::parse)
                    .unwrap_or_else(|| fail("config: trusted_proxies[] (an address or a range)"))
            })
            .collect(),
        Some(_) => fail("config: trusted_proxies"),
    };
    let proxy_hops = match v.get("proxy_hops") {
        None => 1,
        Some(n) => n
            .as_safe_integer()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=5).contains(n))
            .unwrap_or_else(|| fail("config: proxy_hops (1 to 5)")),
    };
    let max_connections = match v.get("max_connections_per_client") {
        None => 4,
        Some(n) => n
            .as_safe_integer()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| (1..=1000).contains(n))
            .unwrap_or_else(|| fail("config: max_connections_per_client (1 to 1000)")),
    };
    let categories = match v.get("categories") {
        None => None,
        Some(Value::Array(a)) => Some(
            a.iter()
                .map(|c| {
                    c.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| fail("config: categories[]"))
                })
                .collect(),
        ),
        Some(_) => fail("config: categories"),
    };
    let mut repos = Vec::new();
    for r in v
        .get("repos")
        .and_then(Value::as_array)
        .unwrap_or_else(|| fail("config: repos"))
    {
        let b = |k: &str| matches!(r.get(k), Some(Value::Bool(true)));
        repos.push(RepoConfig {
            full_name: r
                .get("full_name")
                .and_then(Value::as_str)
                .unwrap_or_else(|| fail("config: repos[].full_name"))
                .to_owned(),
            installation_id: r
                .get("installation_id")
                .and_then(Value::as_safe_integer)
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or_else(|| fail("config: repos[].installation_id")),
            private: b("private"),
            private_vulnerability_reporting: b("private_vulnerability_reporting"),
            app: r
                .get("app")
                .and_then(Value::as_str)
                .unwrap_or("App")
                .to_owned(),
            labels: match r.get("labels") {
                None => Vec::new(),
                Some(Value::Array(a)) => a
                    .iter()
                    .map(|l| {
                        l.as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| fail("config: repos[].labels"))
                    })
                    .collect(),
                Some(_) => fail("config: repos[].labels"),
            },
        });
    }
    let n = |k: &str, d: u32| {
        v.get("limits")
            .and_then(|l| l.get(k))
            .and_then(Value::as_safe_integer)
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(d)
    };
    let limits = Limits {
        per_client: n("per_client", Limits::default().per_client),
        global: n("global", Limits::default().global),
    };

    // Secrets come from the environment or files the operator controls, never from the config.
    let pem_path = std::env::var("ICEREPORT_RELAY_APP_KEY_FILE")
        .unwrap_or_else(|_| fail("set ICEREPORT_RELAY_APP_KEY_FILE to the App's private key"));
    let pem = Zeroizing::new(
        std::fs::read_to_string(pem_path).unwrap_or_else(|_| fail("can't read the App key")),
    );
    let (pkcs8, der) = pem_to_der(&pem).unwrap_or_else(|| fail("the App key isn't PEM"));
    drop(pem);
    let key = if pkcs8 {
        RsaKeyPair::from_pkcs8(&der)
    } else {
        RsaKeyPair::from_der(&der)
    };
    // ring keeps its own copy of the key; ours is wiped as soon as it's parsed.
    drop(der);
    let key = key.unwrap_or_else(|_| fail("the App key isn't an RSA private key"));
    let wk = Zeroizing::new(
        std::env::var("ICEREPORT_RELAY_WITHDRAW_KEY")
            .ok()
            .filter(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
            .unwrap_or_else(|| fail("set ICEREPORT_RELAY_WITHDRAW_KEY to 64 hex digits")),
    );
    let mut wbytes = Zeroizing::new([0u8; 32]);
    for (i, b) in wbytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&wk[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    drop(wk);
    // One crypto stack: rustls on ring, the same library that signs the App's JWT. rustls marks
    // its ring provider deprecated because it lacks post-quantum key exchange; one stack in the
    // image was the coordinator's call (docs/DECISIONS.md), and moving both TLS and the JWT to
    // aws-lc-rs is the way to get it later.
    #[allow(deprecated)]
    let ring_provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(ring_provider))
        .build();
    let config: ureq::config::Config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        // A redirect would send a report to a repository nobody agreed to (spec/render.md#http).
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(20)))
        .tls_config(tls)
        .build();
    let app = App {
        id: app_id,
        key,
        rng: SystemRandom::new(),
        agent: config.into(),
        tokens: Mutex::new(HashMap::new()),
    };
    // Without `app_slug` in the config, ask GitHub which App the key belongs to.
    let app_slug = app_slug.unwrap_or_else(|| {
        app.slug()
            .filter(|s| valid_slug(s))
            .unwrap_or_else(|| fail("can't read the App's slug from GitHub; set app_slug"))
    });
    Config {
        listen,
        workers,
        shared: Shared {
            relay: Relay::new(
                Settings {
                    repos,
                    limits,
                    app_slug,
                    categories,
                },
                WithdrawKey::new(*wbytes),
            )
            .unwrap_or_else(|errs| fail(&format!("config: {}", errs.join(", ")))),
            app,
            trusted,
            proxy_hops,
            cap: ConnCap::new(max_connections),
            timeouts: Timeouts::default(),
            rng: SystemRandom::new(),
            salt: Mutex::new((-1, [0; 32])),
        },
    }
    // `wbytes` is wiped on drop; the WithdrawKey wipes its own copy on drop.
}

/// A per-client key: a salted SHA-256 of the client's rate-limit bucket, the salt random per
/// process and replaced daily, so the relay never stores or logs an address.
fn client_key(shared: &Shared, bucket: &str) -> String {
    let mut salt = shared.salt.lock().unwrap_or_else(PoisonError::into_inner);
    let day = now_secs().div_euclid(86_400);
    if salt.0 != day {
        shared
            .rng
            .fill(&mut salt.1)
            .unwrap_or_else(|_| fail("no randomness"));
        salt.0 = day;
    }
    let d = ring::digest::digest(
        &ring::digest::SHA256,
        &[salt.1.as_slice(), bucket.as_bytes()].concat(),
    );
    d.as_ref()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn busy(stream: &mut TcpStream) {
    let a = error_answer(503, "RELAY_BUSY");
    net::respond(
        stream,
        a.status,
        &a.body,
        Timeouts {
            io: Duration::from_secs(1),
            total: Duration::from_secs(1),
        },
    );
    eprintln!("icereport-relay: 503 RELAY_BUSY");
}

fn main() {
    let Config {
        listen,
        workers,
        shared,
    } = load_config();
    let listener = TcpListener::bind(&listen).unwrap_or_else(|_| fail("can't listen"));
    eprintln!("icereport-relay: listening on {listen} with {workers} workers");
    let shared = Arc::new(shared);
    // A bounded queue in front of a fixed pool: when every worker is busy and the queue is
    // full, new connections get a quick 503 instead of piling up.
    let (tx, rx) = sync_channel::<(TcpStream, Option<Slot>)>(workers * 2);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..workers {
        let (rx, shared) = (Arc::clone(&rx), Arc::clone(&shared));
        std::thread::spawn(move || worker(&rx, &shared));
    }
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let Ok(peer) = stream.peer_addr() else {
            continue;
        };
        // A direct client is capped by its own address here, before it takes a queue place. A
        // trusted proxy's connections are capped per forwarded client once the head is read.
        let slot = if shared.trusted.iter().any(|c| c.contains(peer.ip())) {
            None
        } else {
            match shared.cap.acquire(&net::bucket(peer.ip())) {
                Some(s) => Some(s),
                None => {
                    busy(&mut stream);
                    continue;
                }
            }
        };
        match tx.try_send((stream, slot)) {
            Ok(()) => {}
            Err(TrySendError::Full((mut s, _))) => busy(&mut s),
            Err(TrySendError::Disconnected(_)) => fail("workers stopped"),
        }
    }
}

fn worker(rx: &Mutex<Receiver<(TcpStream, Option<Slot>)>>, shared: &Shared) {
    loop {
        let next = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
        let Ok((mut stream, slot)) = next else { return };
        serve(&mut stream, slot, shared);
    }
}

fn serve(stream: &mut TcpStream, slot: Option<Slot>, shared: &Shared) {
    let t = shared.timeouts;
    let Ok(peer) = stream.peer_addr() else { return };
    let mut client_slot = slot;
    let mut admit = |xff: Option<&str>| {
        if client_slot.is_some() {
            return true;
        }
        let ip = net::client_ip(peer.ip(), xff, &shared.trusted, shared.proxy_hops);
        client_slot = shared.cap.acquire(&net::bucket(ip));
        client_slot.is_some()
    };
    let answer = match net::read_request(stream, MAX_REQUEST_BYTES, t, &mut admit) {
        Err(e) => match e.answer() {
            Some((status, code)) => error_answer(status, code),
            None => return,
        },
        Ok(req) => match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/healthz") => Answer {
                status: 200,
                body: r#"{"ok":true}"#.to_owned(),
            },
            ("POST", "/v1/report") => {
                let ip = net::client_ip(
                    peer.ip(),
                    req.forwarded_for.as_deref(),
                    &shared.trusted,
                    shared.proxy_hops,
                );
                let client = client_key(shared, &net::bucket(ip));
                handle(shared, &req.body, &client)
            }
            _ => error_answer(404, "RELAY_NOT_FOUND"),
        },
    };
    eprintln!("icereport-relay: {} {}", answer.status, error_code(&answer));
    net::respond(stream, answer.status, &answer.body, t);
}

fn handle(shared: &Shared, body: &[u8], client: &str) -> Answer {
    let relay = &shared.relay;
    let mut job = match relay.accept(body, client, now_secs() * 1000) {
        Ok(j) => j,
        Err(a) => return a,
    };
    let mut step = job.start();
    for _ in 0..4 {
        match step {
            Step::Done(a) => return a,
            Step::Call {
                installation_id,
                repo,
                advisories,
                request,
            } => match shared.app.run(installation_id, &repo, advisories, &request) {
                Ok((status, text)) => step = job.next(relay, status, &text),
                Err(()) => return error_answer(502, "RELAY_UPSTREAM"),
            },
        }
    }
    error_answer(502, "RELAY_UPSTREAM")
}

/// The error code in an answer, for the log (never the body of a success).
fn error_code(a: &Answer) -> String {
    json::parse(&a.body)
        .ok()
        .and_then(|v| v.get("code").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}
