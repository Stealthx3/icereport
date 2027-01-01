// SPDX-License-Identifier: MIT OR Apache-2.0
//! The HTTP client, shared by the relay server and the end-to-end harness (examples/e2e.rs).

use std::sync::Arc;
use std::time::Duration;

/// A client that hands back every status as a response and never follows a redirect, which would
/// take a report to an address nobody agreed to (spec/render.md#http).
pub fn agent(timeout: Duration) -> ureq::Agent {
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
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .max_redirects(0)
        .timeout_global(Some(timeout))
        .tls_config(tls)
        .build()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{ErrorKind, Read, Write};
    use std::net::TcpListener;

    /// A relay that answers with a redirect: the client gets that answer, and the address it
    /// points to is never contacted.
    #[test]
    fn a_redirected_report_goes_nowhere_else() {
        for status in [301, 302, 303, 307, 308] {
            let relay = TcpListener::bind("127.0.0.1:0").unwrap();
            let elsewhere = TcpListener::bind("127.0.0.1:0").unwrap();
            elsewhere.set_nonblocking(true).unwrap();
            let url = format!("http://{}/v1/report", relay.local_addr().unwrap());
            let target = elsewhere.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut s, _) = relay.accept().unwrap();
                let mut seen = Vec::new();
                while !seen.ends_with(b"REPORT") {
                    let mut buf = [0; 1024];
                    let n = s.read(&mut buf).unwrap();
                    assert_ne!(n, 0, "the whole report arrives");
                    seen.extend_from_slice(&buf[..n]);
                }
                write!(
                    s,
                    "HTTP/1.1 {status} Moved\r\nlocation: http://{target}/v1/report\r\n\
                     content-length: 0\r\nconnection: close\r\n\r\n"
                )
                .unwrap();
            });
            let answer = agent(Duration::from_secs(2)).post(&url).send("REPORT");
            server.join().unwrap();
            let contacted = elsewhere.accept().map(|_| ()).map_err(|e| e.kind());
            assert_eq!(contacted, Err(ErrorKind::WouldBlock), "{status}");
            assert_eq!(answer.unwrap().status().as_u16(), status);
        }
    }
}
