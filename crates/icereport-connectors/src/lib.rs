// SPDX-License-Identifier: MIT OR Apache-2.0
//! Connectors (spec/render.md): sans-I/O renderers that turn a consented draft into a request
//! description the host executes. No network, UI, filesystem or async runtime; credentials stay
//! in the host's secret store and a description only names the secret to use. The only way to a
//! sendable request is `submit()`, through [`icereport_consent::Connector::render`].

#![forbid(unsafe_code)]

pub mod github;
pub mod github_flow;
pub mod http;
pub mod markdown;
#[cfg(feature = "relay-server-internal")]
#[doc(hidden)]
pub mod relay_server_internal;

pub use github::{GitHub, draft_text};
pub use github_flow::{Dedupe, Plan, Receipt, ResponseError, Route, WITHDRAWN_NOTICE};
pub use http::{HttpRequest, Method};

/// A render error: a code and a JSON Pointer into the render input, never a value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RenderError {
    /// JSON Pointer.
    pub path: String,
    /// `RENDER_…`.
    pub code: &'static str,
}

impl RenderError {
    pub(crate) fn new(code: &'static str, path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            code,
        }
    }
}

impl core::fmt::Display for RenderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} at {}", self.code, self.path)
    }
}

impl core::error::Error for RenderError {}

/// The conformance-vector runner (spec/vectors.md): renders a `render` vector's input without
/// the consent gate. Built only with the non-default `conformance` feature, for test harnesses;
/// a host never enables it, because it turns any draft into a sendable request.
#[cfg(feature = "conformance")]
pub mod conformance {
    use crate::{GitHub, HttpRequest, RenderError};
    use icereport_core::json::Value;

    /// Renders a `render` vector's input: `{ draft, connector: { id, config } }`.
    ///
    /// # Errors
    /// `RENDER_CONNECTOR` for an unknown connector id, else the connector's errors.
    pub fn render_input(input: &Value) -> Result<HttpRequest, Vec<RenderError>> {
        let connector = input.get("connector");
        match connector.and_then(|c| c.get("id")).and_then(Value::as_str) {
            Some("github") => {
                let config = connector
                    .and_then(|c| c.get("config"))
                    .unwrap_or(&Value::Null);
                GitHub::from_config(config)?.render_json(input.get("draft").unwrap_or(&Value::Null))
            }
            _ => Err(vec![RenderError::new("RENDER_CONNECTOR", "/connector/id")]),
        }
    }
}
