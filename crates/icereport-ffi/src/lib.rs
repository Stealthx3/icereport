// SPDX-License-Identifier: MIT OR Apache-2.0
//! The C ABI over the icereport core (docs/C-ABI.md; header `include/icereport.h`, by cbindgen).
//! The only crate allowed `unsafe`. It holds no logic: every call marshals its arguments and runs
//! the same function of `icereport-api` the WebAssembly build runs.
//!
//! Every pointer is read in one of four helpers ([`text`], [`bytes`], [`handle`], [`free`]), so
//! each `unsafe` block has one place to check; the fuzz target `c_abi` calls them all. A panic
//! never crosses the boundary: it becomes `API_INTERNAL`.

#![allow(unsafe_code)]

use icereport_api::{self as api, ApiError};
use std::cell::{Cell, RefCell};
use std::ffi::{CStr, CString, c_char};
use std::io::Write as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, Once, PoisonError};

/// ABI version of this library: bumped on any incompatible change to the exported functions.
pub const ICEREPORT_ABI_VERSION: u32 = 1;

/// A prepared, scrubbed draft. Immutable; free with `icereport_draft_free`.
pub struct IcereportDraft(api::Draft);

/// A configured destination. Immutable; free with `icereport_connector_free`.
pub struct IcereportConnector(api::Connector);

/// The host's token signing keys, wiped when freed with `icereport_keys_free`.
pub struct IcereportKeys(Mutex<api::Keys>);

/// The consent ledger. Free with `icereport_ledger_free`.
pub struct IcereportLedger(Mutex<api::Ledger>);

/// A consented report on its way. Free with `icereport_plan_free`.
pub struct IcereportPlan(Mutex<api::Plan>);

// Any thread may use any handle: the compiler checks that what is inside allows it.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<IcereportDraft>();
    shared::<IcereportConnector>();
    shared::<IcereportKeys>();
    shared::<IcereportLedger>();
    shared::<IcereportPlan>();
};

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::default());
    /// Whether this thread is inside [`guarded`].
    static GUARDED: Cell<bool> = const { Cell::new(false) };
}

/// Runs `f` and catches its panic. Rust prints a panic's message, which can quote the text it was
/// working on (threat T16), so one from in here prints only where it happened.
fn guarded<T>(f: impl FnOnce() -> T) -> std::thread::Result<T> {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let before = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !GUARDED.try_with(Cell::get).unwrap_or(true) {
                before(info);
            } else if let Some(at) = info.location() {
                // Not `eprintln!`: it panics when stderr is closed, and a panic in here aborts the
                // host.
                let _ = writeln!(
                    std::io::stderr(),
                    "icereport: internal error at {}:{}",
                    at.file(),
                    at.line()
                );
            }
        }));
    });
    GUARDED.set(true);
    let out = catch_unwind(AssertUnwindSafe(f));
    GUARDED.set(false);
    out
}

fn set_error(json: String) {
    // JSON escapes control characters, so there is no NUL to fail on.
    let json = CString::new(json).unwrap_or_default();
    let _ = LAST_ERROR.try_with(|e| *e.borrow_mut() = json);
}

/// Runs one call: its error or panic goes to the thread's last error and `failed` is returned.
fn call<T>(failed: T, f: impl FnOnce() -> api::Result<T>) -> T {
    let (out, error) = match guarded(f) {
        Ok(Ok(v)) => (v, String::new()),
        Ok(Err(e)) => (failed, e.to_json()),
        Err(_) => (failed, ApiError::new("API_INTERNAL", "").to_json()),
    };
    set_error(error);
    out
}

/// A call that returns an owned string.
fn string(f: impl FnOnce() -> api::Result<String>) -> *mut c_char {
    call(std::ptr::null_mut(), || {
        CString::new(f()?)
            .map(CString::into_raw)
            .map_err(|_| ApiError::new("API_INTERNAL", ""))
    })
}

/// A call that returns a new handle.
fn object<T>(f: impl FnOnce() -> api::Result<T>) -> *mut T {
    call(std::ptr::null_mut(), || Ok(Box::into_raw(Box::new(f()?))))
}

/// Keys or a ledger. A poisoned lock only means an earlier call panicked; the value behind it is
/// still whole, because each change is one step at the call's end.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A plan. After a panic nobody knows how far it came, and going on could send the report twice,
/// so it refuses every call.
fn unbroken(m: &Mutex<api::Plan>) -> api::Result<MutexGuard<'_, api::Plan>> {
    m.lock().map_err(|_| ApiError::new("API_INTERNAL", ""))
}

/// An optional string argument: `None` for NULL.
///
/// # Safety
/// `p` must be NULL or a NUL-terminated string that stays valid and unchanged for `'a`.
unsafe fn text<'a>(p: *const c_char, name: &str) -> api::Result<Option<&'a str>> {
    if p.is_null() {
        return Ok(None);
    }
    // SAFETY: not NULL, and the caller guarantees a NUL-terminated string valid for `'a`.
    let s = unsafe { CStr::from_ptr(p) };
    s.to_str()
        .map(Some)
        .map_err(|_| ApiError::new("API_UTF8", format!("/{name}")))
}

/// A required string argument.
///
/// # Safety
/// As [`text`].
unsafe fn need<'a>(p: *const c_char, name: &str) -> api::Result<&'a str> {
    // SAFETY: the caller's guarantee is the same.
    unsafe { text(p, name) }?.ok_or_else(|| ApiError::new("API_NULL", format!("/{name}")))
}

/// A required byte argument.
///
/// # Safety
/// `p` must be NULL or point to `len` readable bytes that stay unchanged for `'a`.
unsafe fn bytes<'a>(p: *const u8, len: usize, name: &str) -> api::Result<&'a [u8]> {
    if p.is_null() {
        return Err(ApiError::new("API_NULL", format!("/{name}")));
    }
    if isize::try_from(len).is_err() {
        return Err(ApiError::new("API_INPUT", format!("/{name}")));
    }
    // SAFETY: not NULL, the length fits an isize, and the caller guarantees `len` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(p, len) })
}

/// A handle argument.
///
/// # Safety
/// `p` must be NULL or a handle this library returned and that isn't freed during `'a`.
unsafe fn handle<'a, T>(p: *const T, name: &str) -> api::Result<&'a T> {
    // SAFETY: NULL gives `None`; otherwise the caller guarantees a live handle from `object`, a
    // leaked `Box<T>`. Handles that change are behind a `Mutex`, so a shared reference is enough.
    unsafe { p.as_ref() }.ok_or_else(|| ApiError::new("API_NULL", format!("/{name}")))
}

/// Frees a handle.
///
/// # Safety
/// `p` must be NULL or a handle this library returned, not used again.
unsafe fn free<T>(p: *mut T) {
    if !p.is_null() {
        // SAFETY: the caller guarantees `p` came from `object` (`Box::into_raw`) and is freed once.
        let b = unsafe { Box::from_raw(p) };
        let _ = guarded(|| drop(b));
    }
}

/// The ABI version this library was built with. Compare it with `ICEREPORT_ABI_VERSION` at
/// startup: another number means another header.
// SAFETY: (this and every `no_mangle` below) the exported symbol is named after the function, and
// no other symbol in this library has an `icereport_` name.
#[unsafe(no_mangle)]
pub extern "C" fn icereport_abi_version() -> u32 {
    ICEREPORT_ABI_VERSION
}

/// The library's version. Borrowed, valid forever.
#[unsafe(no_mangle)]
pub extern "C" fn icereport_version() -> *const c_char {
    const VERSION: &CStr =
        match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes()) {
            Ok(v) => v,
            Err(_) => c"",
        };
    VERSION.as_ptr()
}

/// Why the last call on this thread failed: `{"errors":[{"code","path"}]}`, codes and paths only,
/// never a value; an `API_JSON` error also has the byte `offset`. Empty after a call that
/// succeeded. Borrowed until this thread's next call.
#[unsafe(no_mangle)]
pub extern "C" fn icereport_last_error() -> *const c_char {
    LAST_ERROR
        .try_with(|e| e.borrow().as_ptr())
        .unwrap_or(c"".as_ptr())
}

/// Frees a string this library returned. NULL is ignored.
///
/// # Safety
/// `s` must be NULL or a `char *` this library returned, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: the caller guarantees `s` came from `string` (`CString::into_raw`) and is freed
        // once, with its length unchanged.
        drop(unsafe { CString::from_raw(s) });
    }
}

/// Validates an `icereport.request/1` document and returns its normalized form.
///
/// # Safety
/// `request_json` must be NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_validate(request_json: *const c_char) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| api::validate(unsafe { need(request_json, "request") }?))
}

/// Maps the privacy switches the host read to signal names, for the context's `signals`.
///
/// # Safety
/// `switches_json` must be NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_signals(switches_json: *const c_char) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| api::signals(unsafe { need(switches_json, "switches") }?))
}

/// Collects the requested fields from `{request, values, known_values?, allowlist?}` and scrubs
/// them. `report_key` is 32 random bytes, fresh for every report. The input is raw text: wipe the
/// caller's copy afterwards.
///
/// # Safety
/// `input_json` must be NULL or a NUL-terminated string, `report_key` NULL or `report_key_len`
/// readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_prepare(
    input_json: *const c_char,
    report_key: *const u8,
    report_key_len: usize,
) -> *mut IcereportDraft {
    object(|| {
        // SAFETY: the caller's guarantee.
        let key = unsafe { bytes(report_key, report_key_len, "report_key") }?;
        let key =
            <[u8; 32]>::try_from(key).map_err(|_| ApiError::new("API_INPUT", "/report_key_len"))?;
        // SAFETY: the caller's guarantee.
        let input = unsafe { need(input_json, "input") }?;
        api::Draft::prepare(input, key).map(IcereportDraft)
    })
}

/// Frees a draft. NULL is ignored.
///
/// # Safety
/// `draft` must be NULL or a live draft, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_draft_free(draft: *mut IcereportDraft) {
    // SAFETY: the caller's guarantee.
    unsafe { free(draft) }
}

/// The draft as `icereport.draft/1` JSON: exactly what the preview must show.
///
/// # Safety
/// `draft` must be NULL or a live draft.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_draft_json(draft: *const IcereportDraft) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| Ok(unsafe { handle(draft, "draft") }?.0.json()))
}

/// The draft's digest, for the `draft` member of a report-scope token.
///
/// # Safety
/// `draft` must be NULL or a live draft.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_draft_digest(draft: *const IcereportDraft) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| Ok(unsafe { handle(draft, "draft") }?.0.digest()))
}

/// The report as readable markdown, for a file the user saves: the body an issue would have, never
/// cut. It sends nothing and needs no consent token.
///
/// # Safety
/// `draft` must be NULL or a live draft.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_draft_text(draft: *const IcereportDraft) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| unsafe { handle(draft, "draft") }?.0.text())
}

/// What the preview says beside each attachment, by field id: that details were left out, or that
/// only the summary is included. `strings_json` is an `icereport.strings/1` table; NULL is English.
///
/// # Safety
/// `draft` must be NULL or a live draft, `strings_json` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_draft_notes(
    draft: *const IcereportDraft,
    strings_json: *const c_char,
) -> *mut c_char {
    string(|| {
        // SAFETY: the caller's guarantee.
        let draft = unsafe { handle(draft, "draft") }?;
        // SAFETY: the caller's guarantee.
        draft.0.notes(unsafe { text(strings_json, "strings") }?)
    })
}

/// A destination: `id` is `"github"`, `config_json` its configuration (spec/render.md).
///
/// # Safety
/// `id` and `config_json` must be NULL or NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_connector_new(
    id: *const c_char,
    config_json: *const c_char,
) -> *mut IcereportConnector {
    object(|| {
        // SAFETY: the caller's guarantee, for both.
        let (id, config) = unsafe { (need(id, "id")?, need(config_json, "config")?) };
        api::Connector::new(id, config).map(IcereportConnector)
    })
}

/// Frees a connector. NULL is ignored.
///
/// # Safety
/// `connector` must be NULL or a live connector, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_connector_free(connector: *mut IcereportConnector) {
    // SAFETY: the caller's guarantee.
    unsafe { free(connector) }
}

/// What the destination is for a category: `{"private","self_hosted","country"}`.
///
/// # Safety
/// `connector` must be NULL or a live connector, `category` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_connector_caps(
    connector: *const IcereportConnector,
    category: *const c_char,
) -> *mut c_char {
    string(|| {
        // SAFETY: the caller's guarantee.
        let connector = unsafe { handle(connector, "connector") }?;
        // SAFETY: the caller's guarantee.
        Ok(connector.0.caps(unsafe { need(category, "category") }?))
    })
}

/// The notice to show before consent, and its digest for the token: `{"notice": …, "digest": …}`.
/// The notice's `destination_id` says where the report goes and through whom; `icereport_grant`
/// needs it in the claims as `destination`.
///
/// # Safety
/// `connector` must be NULL or a live connector, `input_json` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_notice(
    connector: *const IcereportConnector,
    input_json: *const c_char,
) -> *mut c_char {
    string(|| {
        // SAFETY: the caller's guarantee.
        let connector = unsafe { handle(connector, "connector") }?;
        // SAFETY: the caller's guarantee.
        api::notice(&connector.0, unsafe { need(input_json, "input") }?)
    })
}

/// The request that withdraws a sent report, from its stored receipt: `{"request": …}`, with
/// `null` where the destination allows no withdrawal.
///
/// # Safety
/// `connector` must be NULL or a live connector, `receipt_json` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_withdraw(
    connector: *const IcereportConnector,
    receipt_json: *const c_char,
) -> *mut c_char {
    string(|| {
        // SAFETY: the caller's guarantee.
        let connector = unsafe { handle(connector, "connector") }?;
        // SAFETY: the caller's guarantee.
        let receipt = unsafe { need(receipt_json, "receipt") }?;
        connector.0.withdraw(receipt)
    })
}

/// An empty set of token signing keys.
#[unsafe(no_mangle)]
pub extern "C" fn icereport_keys_new() -> *mut IcereportKeys {
    object(|| Ok(IcereportKeys(Mutex::new(api::Keys::new()))))
}

/// Adds or replaces the key `kid`: at least 32 bytes from the host's secret store, copied. Wipe the
/// caller's copy afterwards.
///
/// # Safety
/// `keys` must be NULL or live keys, `kid` NULL or a NUL-terminated string, `key` NULL or `key_len`
/// readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_keys_add(
    keys: *mut IcereportKeys,
    kid: *const c_char,
    key: *const u8,
    key_len: usize,
) -> bool {
    call(false, || {
        // SAFETY: the caller's guarantee.
        let keys = unsafe { handle(keys, "keys") }?;
        // SAFETY: the caller's guarantee, for both.
        let (kid, key) = unsafe { (need(kid, "kid")?, bytes(key, key_len, "key")?) };
        lock(&keys.0).add(kid, key)?;
        Ok(true)
    })
}

/// Wipes and frees the keys. NULL is ignored.
///
/// # Safety
/// `keys` must be NULL or live keys, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_keys_free(keys: *mut IcereportKeys) {
    // SAFETY: the caller's guarantee.
    unsafe { free(keys) }
}

/// The consent ledger from the host's stored `icereport.ledger/1` document; NULL starts an empty
/// one. Keep one live handle per ledger: two loaded from the same document would each accept the
/// same token once.
///
/// # Safety
/// `ledger_json` must be NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_ledger_new(ledger_json: *const c_char) -> *mut IcereportLedger {
    object(|| {
        // SAFETY: the caller's guarantee.
        let ledger = match unsafe { text(ledger_json, "ledger") }? {
            None => api::Ledger::new(),
            Some(doc) => api::Ledger::from_json(doc)?,
        };
        Ok(IcereportLedger(Mutex::new(ledger)))
    })
}

/// Frees a ledger. NULL is ignored.
///
/// # Safety
/// `ledger` must be NULL or a live ledger, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_ledger_free(ledger: *mut IcereportLedger) {
    // SAFETY: the caller's guarantee.
    unsafe { free(ledger) }
}

/// The ledger as JSON. Store it after `icereport_grant`, `icereport_ledger_withdraw` and
/// `icereport_submit` (also when that failed), there before the plan's request is executed.
///
/// # Safety
/// `ledger` must be NULL or a live ledger.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_ledger_json(ledger: *const IcereportLedger) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| Ok(lock(&unsafe { handle(ledger, "ledger") }?.0).json()))
}

/// Withdraws the consent with this nonce, or every consent so far with `"*"`. `now` is
/// `YYYY-MM-DDTHH:MM:SS.sssZ`.
///
/// # Safety
/// `ledger` must be NULL or a live ledger, `nonce` and `now` NULL or NUL-terminated strings.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_ledger_withdraw(
    ledger: *mut IcereportLedger,
    nonce: *const c_char,
    now: *const c_char,
) -> bool {
    call(false, || {
        // SAFETY: the caller's guarantee.
        let ledger = unsafe { handle(ledger, "ledger") }?;
        // SAFETY: the caller's guarantee, for both.
        let (nonce, now) = unsafe { (need(nonce, "nonce")?, need(now, "now")?) };
        lock(&ledger.0).withdraw(nonce, now)?;
        Ok(true)
    })
}

/// Records the user's consent: signs `claims_json` (an `icereport.token/1` without `sig`), appends
/// the grant to the ledger and returns the token. Call it only after the user consented.
///
/// The claims must have `destination`: copy it from `destination_id` in the notice the user saw,
/// not from your configuration. `icereport_submit` refuses a connector for any other destination
/// (`CONSENT_DESTINATION`).
///
/// # Safety
/// `ledger` and `keys` must be NULL or live handles, `claims_json` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_grant(
    ledger: *mut IcereportLedger,
    keys: *const IcereportKeys,
    claims_json: *const c_char,
) -> *mut c_char {
    string(|| {
        // SAFETY: the caller's guarantee, for both.
        let (ledger, keys) = unsafe { (handle(ledger, "ledger")?, handle(keys, "keys")?) };
        // SAFETY: the caller's guarantee.
        let claims = unsafe { need(claims_json, "claims") }?;
        api::grant(&mut lock(&ledger.0), &lock(&keys.0), claims)
    })
}

/// The consent gate: the only way from a draft to a request. It refuses a missing, narrow, expired,
/// withdrawn or already used token (`token_json` NULL is a missing one). On success the use is in
/// the ledger before the report is rendered. Store the ledger after every call, and before you
/// execute the plan's request: otherwise a crash in between leaves the token unused on disk.
///
/// `context_json` must have `signals` (`[]` for none) and `notice`, the digest of the notice
/// shown; an explicit `null` there goes without that check.
///
/// # Safety
/// The handles must be NULL or live, the strings NULL or NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_submit(
    draft: *const IcereportDraft,
    token_json: *const c_char,
    ledger: *mut IcereportLedger,
    keys: *const IcereportKeys,
    context_json: *const c_char,
    connector: *const IcereportConnector,
) -> *mut IcereportPlan {
    object(|| {
        // SAFETY: the caller's guarantee, for all four.
        let (draft, ledger, keys, connector) = unsafe {
            (
                handle(draft, "draft")?,
                handle(ledger, "ledger")?,
                handle(keys, "keys")?,
                handle(connector, "connector")?,
            )
        };
        // SAFETY: the caller's guarantee, for both.
        let (token, context) =
            unsafe { (text(token_json, "token")?, need(context_json, "context")?) };
        api::submit(
            &draft.0,
            token,
            &mut lock(&ledger.0),
            &lock(&keys.0),
            context,
            &connector.0,
        )
        .map(|p| IcereportPlan(Mutex::new(p)))
    })
}

/// Frees a plan. NULL is ignored.
///
/// # Safety
/// `plan` must be NULL or a live plan, not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_plan_free(plan: *mut IcereportPlan) {
    // SAFETY: the caller's guarantee.
    unsafe { free(plan) }
}

/// The gate's decision (`icereport.consent/1`).
///
/// # Safety
/// `plan` must be NULL or a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_plan_decision(plan: *const IcereportPlan) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| Ok(unbroken(&unsafe { handle(plan, "plan") }?.0)?.decision()))
}

/// What to do now: `{"request": …}` to execute (`icereport.http/1`), or `{"receipt": …}` to keep
/// once the report is sent.
///
/// Don't follow redirects when you execute it, which most HTTP clients do by default: the report
/// would go to an address the user never agreed to. Pass the redirect's status to
/// `icereport_plan_respond`, which refuses it.
///
/// # Safety
/// `plan` must be NULL or a live plan.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_plan_step(plan: *const IcereportPlan) -> *mut c_char {
    // SAFETY: the caller's guarantee.
    string(|| unbroken(&unsafe { handle(plan, "plan") }?.0)?.step())
}

/// Hands over the response to the current request and returns the next step. `body` may be NULL
/// (empty). For an `OPEN` request call it once the browser was opened. On a `RESPONSE_…` error the
/// step stays, so the request can be executed again.
///
/// # Safety
/// `plan` must be NULL or a live plan, `body` NULL or a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn icereport_plan_respond(
    plan: *mut IcereportPlan,
    status: u16,
    body: *const c_char,
) -> *mut c_char {
    string(|| {
        // SAFETY: the caller's guarantee.
        let plan = unsafe { handle(plan, "plan") }?;
        // SAFETY: the caller's guarantee.
        let body = unsafe { text(body, "body") }?.unwrap_or_default();
        unbroken(&plan.0)?.respond(status, body)
    })
}

#[cfg(test)]
extern crate self as icereport;
#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;

    /// After a panic the ledger and the keys go on, and the plan refuses every call: nobody knows
    /// how far it came, and going on could send the report twice.
    #[test]
    fn a_panic_ends_the_plan_but_not_the_ledger() {
        let host = support::Host::new();
        let token = host.grant(r#""S2""#).expect("token");
        let plan = host.submit(Some(&token)).expect("plan");
        let stored = host.ledger_json();
        let internal = c"{\"errors\":[{\"code\":\"API_INTERNAL\",\"path\":\"\"}]}";
        // SAFETY: live handles and valid strings; the plan is freed once.
        unsafe {
            let (p, ledger, keys) = (&*plan, &*host.ledger, &*host.keys);
            assert!(!call(false, || {
                let _held = (lock(&p.0), lock(&ledger.0), lock(&keys.0));
                panic!("a bug")
            }));
            for answer in [
                icereport_plan_step(plan),
                icereport_plan_respond(plan, 201, c"{}".as_ptr()),
                icereport_plan_decision(plan),
            ] {
                assert!(answer.is_null());
                assert_eq!(CStr::from_ptr(icereport_last_error()), internal);
            }
            icereport_plan_free(plan);
        }
        assert_eq!(host.ledger_json(), stored);
        let again = host.submit(Some(&token)).map(|_| ());
        assert!(again.expect_err("used").contains("CONSENT_REPLAYED"));
    }

    /// In a child process, whose standard error the test can read.
    #[test]
    fn a_panic_is_an_error_and_its_text_is_not_printed() {
        if std::env::var_os("ICEREPORT_TEST_PANIC").is_some() {
            assert!(!call(false, || panic!("CANARY")));
            let error = LAST_ERROR.with(|e| e.borrow().clone());
            let want = c"{\"errors\":[{\"code\":\"API_INTERNAL\",\"path\":\"\"}]}";
            assert_eq!(error.as_c_str(), want);
            // Outside the library, panics print as they did.
            let _ = catch_unwind(|| panic!("ELSEWHERE"));
            return;
        }
        let name = "tests::a_panic_is_an_error_and_its_text_is_not_printed";
        let out = std::process::Command::new(std::env::current_exe().expect("path"))
            .args([name, "--exact", "--nocapture"])
            .env("ICEREPORT_TEST_PANIC", "1")
            .output()
            .expect("runs");
        let printed = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{printed}");
        assert!(!printed.contains("CANARY"), "{printed}");
        assert!(
            printed.contains("icereport: internal error at "),
            "{printed}"
        );
        assert!(printed.contains("ELSEWHERE"), "{printed}");
    }

    /// A panic hook that panics aborts the host, and `eprintln!` does when stderr can't be written.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_panic_is_an_error_when_stderr_is_closed() {
        let full = std::fs::File::options()
            .write(true)
            .open("/dev/full")
            .expect("opens");
        let name = "tests::a_panic_is_an_error_and_its_text_is_not_printed";
        let status = std::process::Command::new(std::env::current_exe().expect("path"))
            .args([name, "--exact", "--nocapture"])
            .env("ICEREPORT_TEST_PANIC", "1")
            .stdout(std::process::Stdio::null())
            .stderr(full)
            .status()
            .expect("runs");
        assert!(status.success(), "{status}");
    }
}
