// SPDX-License-Identifier: MIT OR Apache-2.0
//! The component build: the interface of `wit/icereport.wit`.

#[allow(missing_docs, unsafe_code, clippy::all)]
mod bindings {
    wit_bindgen::generate!({ world: "icereport", path: "wit" });
    export!(Component with_types_in self);
    use super::Component;
}

use bindings::exports::icereport::host::api as wit;
use icereport_api as api;
use std::cell::RefCell;
use zeroize::Zeroizing;

type Result<T> = core::result::Result<T, Vec<wit::Problem>>;

#[allow(clippy::needless_pass_by_value)] // for `map_err`
fn problems(e: api::ApiError) -> Vec<wit::Problem> {
    e.errors()
        .iter()
        .map(|(code, path)| wit::Problem {
            code: (*code).to_owned(),
            path: path.clone(),
            offset: e.offset().and_then(|n| u32::try_from(n).ok()),
        })
        .collect()
}

struct Component;
struct Draft(api::Draft);
struct Connector(api::Connector);
// A component's resources are shared; one call runs at a time, so a `RefCell` is never contended.
struct Keys(RefCell<api::Keys>);
struct Ledger(RefCell<api::Ledger>);
struct Plan(RefCell<api::Plan>);

impl wit::Guest for Component {
    type Draft = Draft;
    type Connector = Connector;
    type Keys = Keys;
    type Ledger = Ledger;
    type Plan = Plan;

    fn version() -> String {
        env!("CARGO_PKG_VERSION").to_owned()
    }

    fn validate(request: String) -> Result<String> {
        api::validate(&request).map_err(problems)
    }

    fn signals(switches: String) -> Result<String> {
        api::signals(&switches).map_err(problems)
    }

    fn notice(connector: wit::ConnectorBorrow<'_>, input: String) -> Result<String> {
        api::notice(&connector.get::<Connector>().0, &input).map_err(problems)
    }

    fn grant(
        ledger: wit::LedgerBorrow<'_>,
        keys: wit::KeysBorrow<'_>,
        claims: String,
    ) -> Result<String> {
        api::grant(
            &mut ledger.get::<Ledger>().0.borrow_mut(),
            &keys.get::<Keys>().0.borrow(),
            &claims,
        )
        .map_err(problems)
    }

    fn submit(
        draft: wit::DraftBorrow<'_>,
        token: Option<String>,
        ledger: wit::LedgerBorrow<'_>,
        keys: wit::KeysBorrow<'_>,
        context: String,
        connector: wit::ConnectorBorrow<'_>,
    ) -> Result<wit::Plan> {
        api::submit(
            &draft.get::<Draft>().0,
            token.as_deref(),
            &mut ledger.get::<Ledger>().0.borrow_mut(),
            &keys.get::<Keys>().0.borrow(),
            &context,
            &connector.get::<Connector>().0,
        )
        .map(|p| wit::Plan::new(Plan(RefCell::new(p))))
        .map_err(problems)
    }
}

impl wit::GuestDraft for Draft {
    fn prepare(input: String, report_key: Vec<u8>) -> Result<wit::Draft> {
        let (input, key) = (Zeroizing::new(input), Zeroizing::new(report_key));
        api::Draft::prepare(&input, crate::report_key(&key).map_err(problems)?)
            .map(|d| wit::Draft::new(Self(d)))
            .map_err(problems)
    }

    fn json(&self) -> String {
        self.0.json()
    }

    fn digest(&self) -> String {
        self.0.digest()
    }

    fn notes(&self, strings: Option<String>) -> Result<String> {
        self.0.notes(strings.as_deref()).map_err(problems)
    }
}

impl wit::GuestConnector for Connector {
    fn create(id: String, config: String) -> Result<wit::Connector> {
        api::Connector::new(&id, &config)
            .map(|c| wit::Connector::new(Self(c)))
            .map_err(problems)
    }

    fn caps(&self, category: String) -> String {
        self.0.caps(&category)
    }

    fn withdraw(&self, receipt: String) -> Result<String> {
        self.0.withdraw(&receipt).map_err(problems)
    }
}

impl wit::GuestKeys for Keys {
    fn new() -> Self {
        Self(RefCell::new(api::Keys::new()))
    }

    fn add(&self, kid: String, key: Vec<u8>) -> Result<()> {
        self.0
            .borrow_mut()
            .add(&kid, &Zeroizing::new(key))
            .map_err(problems)
    }
}

impl wit::GuestLedger for Ledger {
    fn load(stored: Option<String>) -> Result<wit::Ledger> {
        let ledger = match stored {
            None => api::Ledger::new(),
            Some(doc) => api::Ledger::from_json(&doc).map_err(problems)?,
        };
        Ok(wit::Ledger::new(Self(RefCell::new(ledger))))
    }

    fn json(&self) -> String {
        self.0.borrow().json()
    }

    fn withdraw(&self, nonce: String, now: String) -> Result<()> {
        self.0.borrow_mut().withdraw(&nonce, &now).map_err(problems)
    }
}

impl wit::GuestPlan for Plan {
    fn decision(&self) -> String {
        self.0.borrow().decision()
    }

    fn step(&self) -> Result<String> {
        self.0.borrow().step().map_err(problems)
    }

    fn respond(&self, status: u16, body: String) -> Result<String> {
        self.0.borrow_mut().respond(status, &body).map_err(problems)
    }
}
