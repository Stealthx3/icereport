// SPDX-License-Identifier: MIT OR Apache-2.0
//! Connectors (spec/render.md): sans-I/O renderers that turn a consented draft into a request
//! description the host executes. No network, UI, filesystem or async runtime; credentials stay
//! in the host's secret store and a description only names the secret to use.

#![forbid(unsafe_code)]

pub mod github;
pub mod github_flow;
pub mod http;
pub mod markdown;

pub use github::GitHub;
pub use github_flow::{Receipt, ResponseError, Route};
pub use http::{HttpRequest, Method};

use icereport_core::json::Value;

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
