// SPDX-License-Identifier: MIT OR Apache-2.0
//! The icereport relay server (relay/README.md, spec/relay.md). A thin, blocking shell around the
//! sans-I/O `icereport-relay` logic: it reads requests, mints GitHub App installation tokens and
//! runs the steps the logic describes. It logs status codes and error codes only, never a report.

use icereport_connectors::{HttpRequest, Method};
use icereport_core::json::{self, Value};
use icereport_relay::{Answer, Limits, MAX_REQUEST_BYTES, Relay, RepoConfig, Step, WithdrawKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use std::collections::HashMap;
use std::io::Read;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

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

/// Decodes the base64 body of a PEM file into DER.
fn pem_to_der(pem: &str) -> Option<(bool, Vec<u8>)> {
    let pkcs8 = pem.contains("BEGIN PRIVATE KEY");
    let b64: String = pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<String>()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let mut out = Vec::new();
    let (mut bits, mut n) = (0u32, 0u32);
    for c in b64.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        };
        bits = (bits << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push(u8::try_from((bits >> n) & 0xff).ok()?);
        }
    }
    let mut b64 = b64;
    b64.zeroize();
    bits.zeroize();
    Some((pkcs8, out))
}

/// Mints and caches installation tokens for the GitHub App.
struct App {
    id: u64,
    key: RsaKeyPair,
    rng: SystemRandom,
    agent: ureq::Agent,
    tokens: HashMap<u64, (String, i64)>,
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

    fn token(&mut self, installation: u64) -> Result<String, ()> {
        if let Some((t, exp)) = self.tokens.get(&installation)
            && *exp > now_secs() + 300
        {
            return Ok(t.clone());
        }
        let jwt = self.jwt()?;
        let mut res = self
            .agent
            .post(format!(
                "https://api.github.com/app/installations/{installation}/access_tokens"
            ))
            .header("accept", "application/vnd.github+json")
            .header("authorization", format!("Bearer {jwt}"))
            .header("user-agent", UA)
            .header("x-github-api-version", "2022-11-28")
            .send_empty()
            .map_err(|_| ())?;
        if res.status().as_u16() != 201 {
            eprintln!(
                "icereport-relay: installation token: HTTP {}",
                res.status().as_u16()
            );
            return Err(());
        }
        let text = res
            .body_mut()
            .with_config()
            .limit(64 * 1024)
            .read_to_string()
            .map_err(|_| ())?;
        let v = json::parse(&text).map_err(|_| ())?;
        let token = v.get("token").and_then(Value::as_str).ok_or(())?.to_owned();
        // Installation tokens last an hour; refresh well before.
        self.tokens
            .insert(installation, (token.clone(), now_secs() + 3000));
        Ok(token)
    }

    /// Runs a request description with an installation token: (status, body).
    fn run(&mut self, installation: u64, req: &HttpRequest) -> Result<(u16, String), ()> {
        let token = self.token(installation)?;
        let url = req.url.as_str();
        let mut res = match (req.method, &req.body) {
            (Method::Get, _) => {
                let mut r = self.agent.get(url);
                for (k, v) in &req.headers {
                    r = r.header(k.as_str(), v.as_str());
                }
                r.header("authorization", format!("Bearer {token}")).call()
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
                r.header("authorization", format!("Bearer {token}"))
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

fn load_config() -> (String, App, Relay) {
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
    let mut pem =
        std::fs::read_to_string(pem_path).unwrap_or_else(|_| fail("can't read the App key"));
    let parsed = pem_to_der(&pem);
    pem.zeroize();
    let (pkcs8, mut der) = parsed.unwrap_or_else(|| fail("the App key isn't PEM"));
    let key = if pkcs8 {
        RsaKeyPair::from_pkcs8(&der)
    } else {
        RsaKeyPair::from_der(&der)
    };
    // ring keeps its own copy of the key; ours is wiped as soon as it's parsed.
    der.zeroize();
    let key = key.unwrap_or_else(|_| fail("the App key isn't an RSA private key"));
    let mut wk = std::env::var("ICEREPORT_RELAY_WITHDRAW_KEY")
        .ok()
        .filter(|h| h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_else(|| fail("set ICEREPORT_RELAY_WITHDRAW_KEY to 64 hex digits"));
    let mut wbytes = [0u8; 32];
    for (i, b) in wbytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&wk[i * 2..i * 2 + 2], 16).unwrap_or(0);
    }
    wk.zeroize();
    let config: ureq::config::Config = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(20)))
        .build();
    let app = App {
        id: app_id,
        key,
        rng: SystemRandom::new(),
        agent: config.into(),
        tokens: HashMap::new(),
    };
    (
        listen,
        app,
        Relay::new(repos, WithdrawKey::new(wbytes), limits),
    )
    // `wbytes` was copied into the WithdrawKey, which wipes itself on drop.
}

/// A per-client key: a salted SHA-256 of the address, the salt random per process and replaced
/// daily, so the relay never stores or logs an address.
fn client_key(salt: &[u8; 32], addr: &str) -> String {
    let d = ring::digest::digest(
        &ring::digest::SHA256,
        &[salt.as_slice(), addr.as_bytes()].concat(),
    );
    d.as_ref()
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn main() {
    let (listen, mut app, mut relay) = load_config();
    let server = tiny_http::Server::http(&listen).unwrap_or_else(|_| fail("can't listen"));
    eprintln!("icereport-relay: listening on {listen}");
    let rng = SystemRandom::new();
    let mut salt = [0u8; 32];
    let mut salt_day = -1;
    for mut req in server.incoming_requests() {
        let day = now_secs().div_euclid(86_400);
        if day != salt_day {
            rng.fill(&mut salt)
                .unwrap_or_else(|_| fail("no randomness"));
            salt_day = day;
        }
        let answer = match (req.method(), req.url()) {
            (tiny_http::Method::Get, "/healthz") => Answer {
                status: 200,
                body: r#"{"ok":true}"#.to_owned(),
            },
            (tiny_http::Method::Post, "/v1/report") => {
                let mut body = Vec::new();
                let read = req
                    .as_reader()
                    .take(MAX_REQUEST_BYTES as u64 + 1)
                    .read_to_end(&mut body);
                let client = client_key(
                    &salt,
                    &req.remote_addr()
                        .map(|a| a.ip().to_string())
                        .unwrap_or_default(),
                );
                if read.is_err() {
                    Answer {
                        status: 400,
                        body: r#"{"code":"RELAY_SHAPE","schema":"icereport.relay-error/1"}"#
                            .to_owned(),
                    }
                } else {
                    handle(&mut relay, &mut app, &body, &client)
                }
            }
            _ => Answer {
                status: 404,
                body: r#"{"code":"RELAY_NOT_FOUND","schema":"icereport.relay-error/1"}"#.to_owned(),
            },
        };
        eprintln!("icereport-relay: {} {}", answer.status, error_code(&answer));
        let header = tiny_http::Header::from_bytes(&b"content-type"[..], &b"application/json"[..])
            .unwrap_or_else(|()| fail("header"));
        let _ = req.respond(
            tiny_http::Response::from_string(answer.body)
                .with_status_code(answer.status)
                .with_header(header),
        );
    }
}

fn handle(relay: &mut Relay, app: &mut App, body: &[u8], client: &str) -> Answer {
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
                request,
            } => match app.run(installation_id, &request) {
                Ok((status, text)) => step = job.next(relay, status, &text),
                Err(()) => {
                    return Answer {
                        status: 502,
                        body: r#"{"code":"RELAY_UPSTREAM","schema":"icereport.relay-error/1"}"#
                            .to_owned(),
                    };
                }
            },
        }
    }
    Answer {
        status: 502,
        body: r#"{"code":"RELAY_UPSTREAM","schema":"icereport.relay-error/1"}"#.to_owned(),
    }
}

/// The error code in an answer, for the log (never the body of a success).
fn error_code(a: &Answer) -> String {
    json::parse(&a.body)
        .ok()
        .and_then(|v| v.get("code").and_then(Value::as_str).map(str::to_owned))
        .unwrap_or_default()
}
