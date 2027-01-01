// SPDX-License-Identifier: MIT OR Apache-2.0
//! The browser build: classes and functions through wasm-bindgen. A failed call throws an `Error`
//! whose message is `{"errors":[{"code","path"}]}`, with `offset` in an `API_JSON` error.

use icereport_api as api;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

type Result<T> = core::result::Result<T, JsError>;

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn thrown(e: api::ApiError) -> JsError {
    JsError::new(&e.to_json())
}

/// The library's version.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_owned()
}

/// Validates an `icereport.request/1` document and returns its normalized form.
#[wasm_bindgen]
pub fn validate(request: &str) -> Result<String> {
    api::validate(request).map_err(thrown)
}

/// Maps the privacy switches the host read to signal names, for the context's `signals`.
#[wasm_bindgen]
pub fn signals(switches: &str) -> Result<String> {
    api::signals(switches).map_err(thrown)
}

/// A prepared, scrubbed draft.
#[wasm_bindgen]
pub struct Draft(api::Draft);

#[wasm_bindgen]
impl Draft {
    /// Collects the requested fields from `{request, values, known_values?, allowlist?}` and
    /// scrubs them. `reportKey` is 32 random bytes, fresh for every report.
    pub fn prepare(
        input: String,
        #[wasm_bindgen(js_name = reportKey)] report_key: Vec<u8>,
    ) -> Result<Self> {
        let (input, key) = (Zeroizing::new(input), Zeroizing::new(report_key));
        api::Draft::prepare(&input, crate::report_key(&key).map_err(thrown)?)
            .map(Self)
            .map_err(thrown)
    }

    /// The draft as `icereport.draft/1` JSON: exactly what the preview must show.
    #[must_use]
    pub fn json(&self) -> String {
        self.0.json()
    }

    /// The draft's digest, for the `draft` member of a report-scope token.
    #[must_use]
    pub fn digest(&self) -> String {
        self.0.digest()
    }

    /// What the preview says beside each attachment, by field id. `strings` is an
    /// `icereport.strings/1` table; left out, English.
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen has no `Option<&str>`
    pub fn notes(&self, strings: Option<String>) -> Result<String> {
        self.0.notes(strings.as_deref()).map_err(thrown)
    }
}

/// A configured destination.
#[wasm_bindgen]
pub struct Connector(api::Connector);

#[wasm_bindgen]
impl Connector {
    /// A destination: `id` is `"github"`, `config` its configuration.
    pub fn create(id: &str, config: &str) -> Result<Self> {
        api::Connector::new(id, config).map(Self).map_err(thrown)
    }

    /// What the destination is for a category: `{"private","self_hosted","country"}`.
    #[must_use]
    pub fn caps(&self, category: &str) -> String {
        self.0.caps(category)
    }

    /// The request that withdraws a sent report, from its stored receipt: `{"request": …}`.
    pub fn withdraw(&self, receipt: &str) -> Result<String> {
        self.0.withdraw(receipt).map_err(thrown)
    }
}

/// The notice to show before consent, and its digest for the token.
#[wasm_bindgen]
pub fn notice(connector: &Connector, input: &str) -> Result<String> {
    api::notice(&connector.0, input).map_err(thrown)
}

/// The host's token signing keys, wiped when freed.
#[wasm_bindgen]
pub struct Keys(api::Keys);

#[wasm_bindgen]
impl Keys {
    /// An empty set of keys.
    #[wasm_bindgen(constructor)]
    #[allow(clippy::new_without_default)] // a JavaScript class has no `Default`
    #[must_use]
    pub fn new() -> Self {
        Self(api::Keys::new())
    }

    /// Adds or replaces the key `kid`: at least 32 bytes.
    pub fn add(&mut self, kid: &str, key: Vec<u8>) -> Result<()> {
        self.0.add(kid, &Zeroizing::new(key)).map_err(thrown)
    }
}

/// The consent ledger.
#[wasm_bindgen]
pub struct Ledger(api::Ledger);

#[wasm_bindgen]
impl Ledger {
    /// The ledger from its stored `icereport.ledger/1` document; left out, an empty one. Keep one
    /// live object per ledger.
    #[allow(clippy::needless_pass_by_value)] // wasm-bindgen has no `Option<&str>`
    pub fn load(stored: Option<String>) -> Result<Self> {
        match stored {
            None => Ok(Self(api::Ledger::new())),
            Some(doc) => api::Ledger::from_json(&doc).map(Self).map_err(thrown),
        }
    }

    /// The ledger as JSON. Store it after `grant`, `submit` (also when that failed) and
    /// `withdraw`.
    #[must_use]
    pub fn json(&self) -> String {
        self.0.json()
    }

    /// Withdraws the consent with this nonce, or every consent so far with `"*"`.
    pub fn withdraw(&mut self, nonce: &str, now: &str) -> Result<()> {
        self.0.withdraw(nonce, now).map_err(thrown)
    }
}

/// Records the user's consent: signs `claims`, appends the grant to the ledger and returns the
/// token. Call it only after the user consented.
#[wasm_bindgen]
pub fn grant(ledger: &mut Ledger, keys: &Keys, claims: &str) -> Result<String> {
    api::grant(&mut ledger.0, &keys.0, claims).map_err(thrown)
}

/// The consent gate: the only way from a draft to a request. Store the ledger after every call,
/// and before you execute the plan's request.
#[wasm_bindgen]
#[allow(clippy::needless_pass_by_value)] // wasm-bindgen has no `Option<&str>`
pub fn submit(
    draft: &Draft,
    token: Option<String>,
    ledger: &mut Ledger,
    keys: &Keys,
    context: &str,
    connector: &Connector,
) -> Result<Plan> {
    api::submit(
        &draft.0,
        token.as_deref(),
        &mut ledger.0,
        &keys.0,
        context,
        &connector.0,
    )
    .map(Plan)
    .map_err(thrown)
}

/// A consented report on its way.
#[wasm_bindgen]
pub struct Plan(api::Plan);

#[wasm_bindgen]
impl Plan {
    /// The gate's decision (`icereport.consent/1`).
    #[must_use]
    pub fn decision(&self) -> String {
        self.0.decision()
    }

    /// What to do now: `{"request": …}` to execute, or `{"receipt": …}` to keep.
    pub fn step(&self) -> Result<String> {
        self.0.step().map_err(thrown)
    }

    /// Hands over the response to the current request and returns the next step.
    pub fn respond(&mut self, status: u16, body: &str) -> Result<String> {
        self.0.respond(status, body).map_err(thrown)
    }
}
