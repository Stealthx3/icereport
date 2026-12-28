// SPDX-License-Identifier: MIT OR Apache-2.0
//! **Internal to the self-host relay server. A host must never enable this.**
//!
//! Built only with the non-default `relay-server-internal` feature, which only
//! `icereport-relay` turns on. The relay receives drafts from apps that already ran the consent
//! gate, and must render them itself (spec/relay.md, threat T49), so it needs the renderer
//! without a `Consented`. That is exactly the path around the gate a host must not have: in a
//! host, the only way to a sendable report is `submit()`. This module is kept to that one
//! function and returns rendered parts, not requests; everything else the relay sends it builds
//! in its own crate.

use crate::{GitHub, RenderError};
use icereport_core::json::Value;

/// A draft rendered with a connector configuration.
#[derive(Debug)]
pub struct Parts {
    /// The draft's category.
    pub category: String,
    /// It goes to private vulnerability reporting.
    pub advisory: bool,
    /// The dedupe fingerprint, if the draft has one.
    pub fingerprint: Option<String>,
    /// The issue title.
    pub title: String,
    /// The issue body.
    pub body: String,
    /// The issue labels.
    pub labels: Vec<String>,
}

/// Renders a received draft (`icereport.draft/1`) with `github`'s configuration.
///
/// # Errors
/// The connector's render errors.
pub fn render_parts(github: &GitHub, draft: &Value) -> Result<Parts, Vec<RenderError>> {
    let issue = github.issue(draft)?;
    Ok(Parts {
        category: issue.category,
        advisory: issue.advisory,
        fingerprint: issue.fingerprint,
        title: issue.title,
        body: issue.full,
        labels: issue.labels,
    })
}
