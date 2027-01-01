// SPDX-License-Identifier: MIT OR Apache-2.0
//! The Phase 3 end-to-end run (docs/LAB.md, .github/workflows/e2e.yml): a real `prepare()` draft
//! goes through consent and `submit()` to a test repository in each transport mode. Credentials
//! come only from the environment (repository secrets in CI); nothing is printed but issue
//! addresses and status codes.
//!
//! cargo run --example e2e -- token relay url
//!
//! Environment: `ICEREPORT_E2E_REPO` (owner/name), `ICEREPORT_E2E_PRIVATE` (`true` for a private
//! repository), `ICEREPORT_E2E_TOKEN` (token mode), `ICEREPORT_E2E_RELAY_URL` (relay mode, default
//! `http://127.0.0.1:8080/v1/report`), `GITHUB_STEP_SUMMARY` (optional, for the job summary).

use icereport_connectors::{GitHub, HttpRequest, Method, Plan, Route};
use icereport_consent::{
    Claims, Connector as _, Context, Keys, Ledger, PackSet, Scope, TokenKey, draft_digest, mint,
    submit,
};
use icereport_core::json::{self, Value};
use icereport_core::prepare::FieldStatus;
use icereport_core::{Catalog, ReportKey, prepare_input};
use ring::rand::{SecureRandom, SystemRandom};
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

fn summary(line: &str) {
    println!("{line}");
    if let Some(path) = env("GITHUB_STEP_SUMMARY")
        && let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(path)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn random(rng: &SystemRandom, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    rng.fill(&mut b).expect("randomness");
    b
}

fn run(agent: &ureq::Agent, req: &HttpRequest, token: Option<&str>) -> (u16, String) {
    let auth = token.map(|t| format!("Bearer {t}"));
    let mut res = match req.method {
        Method::Get => {
            let mut r = agent.get(req.url.as_str());
            for (k, v) in &req.headers {
                r = r.header(k.as_str(), v.as_str());
            }
            if let Some(a) = &auth {
                r = r.header("authorization", a.as_str());
            }
            r.call()
        }
        Method::Post => {
            let mut r = agent.post(req.url.as_str());
            for (k, v) in &req.headers {
                r = r.header(k.as_str(), v.as_str());
            }
            if let Some(a) = &auth {
                r = r.header("authorization", a.as_str());
            }
            r.send(req.body.as_deref().unwrap_or("").as_bytes())
        }
        Method::Patch => {
            let mut r = agent.patch(req.url.as_str());
            for (k, v) in &req.headers {
                r = r.header(k.as_str(), v.as_str());
            }
            if let Some(a) = &auth {
                r = r.header("authorization", a.as_str());
            }
            r.send(req.body.as_deref().unwrap_or("").as_bytes())
        }
        _ => panic!("unexpected method"),
    }
    .expect("request");
    let status = res.status().as_u16();
    let body = res.body_mut().read_to_string().unwrap_or_default();
    (status, body)
}

fn main() {
    let modes: Vec<String> = std::env::args().skip(1).collect();
    let repo = env("ICEREPORT_E2E_REPO").expect("ICEREPORT_E2E_REPO");
    let (owner, name) = repo.split_once('/').expect("owner/name");
    let private = env("ICEREPORT_E2E_PRIVATE").as_deref() == Some("true");
    let catalog = Catalog::standard().expect("catalog");
    let rng = SystemRandom::new();
    // rustls on ring, as in the relay (its ring provider lacks post-quantum key exchange).
    #[allow(deprecated)]
    let ring_provider = rustls::crypto::ring::default_provider();
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(ring_provider))
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(Duration::from_secs(30)))
        .tls_config(tls)
        .build()
        .into();

    // A synthetic report: a prepare vector's input (synthetic values only, PII standard).
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../spec/vectors/prepare/prep-email-pseudonym.json"
    );
    let v = json::parse(&std::fs::read_to_string(path).expect("vector")).expect("JSON");
    let Value::Object(members) = v else { panic!() };
    let input = members
        .into_iter()
        .find(|(k, _)| k == "input")
        .expect("input")
        .1;
    let key: [u8; 32] = random(&rng, 32).try_into().expect("32");
    let draft = prepare_input(input, &ReportKey::new(key), &catalog).expect("draft");
    let mut classes: Vec<_> = draft
        .fields
        .iter()
        .filter(|f| matches!(f.status, FieldStatus::Kept(_)))
        .map(|f| f.class)
        .collect();
    classes.sort();
    classes.dedup();

    let packs = PackSet::select(&["strategy-a@0.1.0"]).expect("packs");
    let signing: Vec<u8> = random(&rng, 32);
    let mut keys = Keys::new();
    keys.insert("e2e", TokenKey::new(signing.clone()).expect("key"));
    let mut ledger = Ledger::new();
    summary(&format!("## icereport end-to-end ({repo})\n"));

    for mode in &modes {
        let mut config = vec![
            ("owner".to_owned(), Value::string(owner)),
            ("repo".to_owned(), Value::string(name)),
            ("mode".to_owned(), Value::string(mode.as_str())),
            ("private".to_owned(), Value::Bool(private)),
            ("app".to_owned(), Value::string("icereport e2e")),
        ];
        if mode == "relay" {
            config.push((
                "relay_url".to_owned(),
                Value::string(
                    env("ICEREPORT_E2E_RELAY_URL")
                        .unwrap_or_else(|| "http://127.0.0.1:8080/v1/report".to_owned()),
                ),
            ));
        }
        let github = GitHub::from_config(&Value::Object(config)).expect("connector config");
        let now = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_millis(),
        )
        .expect("time");
        let nonce: String = random(&rng, 16)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let receipt_id: String = random(&rng, 26)
            .iter()
            .map(|b| char::from(b"0123456789abcdefghijklmnopqrstuvwxyz"[usize::from(*b % 36)]))
            .collect();
        let claims = Claims {
            kid: "e2e".into(),
            nonce,
            issued_at: now,
            expires_at: now + 600_000,
            scope: Scope::Report,
            draft: Some(draft_digest(&draft)),
            category: draft.request.category.as_str().to_owned(),
            classes: classes.clone(),
            destination: github.destination(),
            basis: "consent".into(),
            capture_method: "user_action".into(),
            preview: true,
            notice: format!("sha256:{}", "0".repeat(64)),
            packs: vec!["strategy-a@0.1.0".into()],
            region: "DE".into(),
            separate: vec!["cross_border".into(), "public_destination".into()],
            child: false,
            parental_consent: false,
        };
        let token = mint(&claims, &TokenKey::new(signing.clone()).expect("key")).expect("mint");
        ledger.grant(&claims, now).expect("grant");
        let ctx = Context {
            keys: &keys,
            packs: &packs,
            region: "DE",
            signals: &[],
            notice: None,
            now,
            receipt_id: &receipt_id,
            catalog: &catalog,
        };
        let (req, _) = submit(&draft, Some(&token), &mut ledger, &ctx, &github)
            .unwrap_or_else(|e| panic!("{mode}: gate refused: {e:?}"));
        let plan = req.unwrap_or_else(|e| panic!("{mode}: render refused: {e:?}"));
        match mode.as_str() {
            "url" => {
                let Plan::Send { request: req, .. } = plan else {
                    panic!("url: a prefilled URL is one step")
                };
                assert_eq!(req.method, Method::Open);
                summary(&format!(
                    "- **url**: open this link signed in as a test account and submit it: {}",
                    req.url
                ));
            }
            "token" => {
                let tok = env("ICEREPORT_E2E_TOKEN").expect("ICEREPORT_E2E_TOKEN");
                // With a fingerprint, the plan searches the token's own open issues first.
                let (req, route) = match plan {
                    Plan::Send { request, route } => (request, route),
                    Plan::Dedupe(d) => {
                        let (status, body) = run(&agent, d.search(), Some(&tok));
                        d.resolve(status, &body)
                    }
                };
                let (status, body) = run(&agent, &req, Some(&tok));
                let r = github
                    .receipt(&receipt_id, route, status, &body)
                    .unwrap_or_else(|e| panic!("token: {e}"));
                summary(&format!(
                    "- **token**: HTTP {status}, {:?} {}",
                    r.route,
                    r.url.unwrap_or_default()
                ));
            }
            "relay" => {
                let Plan::Send { request: req, .. } = plan else {
                    panic!("relay: the relay dedupes, the app sends once")
                };
                let (status, body) = run(&agent, &req, None);
                let r = github
                    .receipt(&receipt_id, Route::Issue, status, &body)
                    .unwrap_or_else(|e| panic!("relay: {e}"));
                summary(&format!(
                    "- **relay**: HTTP {status}, {:?} #{}",
                    r.route,
                    r.number.unwrap_or_default()
                ));
            }
            other => panic!("unknown mode {other}"),
        }
    }
}
