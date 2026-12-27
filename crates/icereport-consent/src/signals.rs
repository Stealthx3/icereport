// SPDX-License-Identifier: MIT OR Apache-2.0
//! Signal readers (spec/signals.md): map what the host read from the platform to the privacy
//! signals rule packs act on. The core reads nothing itself: the bindings (Phase 4) collect the
//! raw values and pass them here, so every platform maps them the same way.

use crate::pack::Signal;

/// Windows' diagnostic data level (the `AllowTelemetry` policy or the Settings choice).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsDiagnostics {
    /// 0: Security / Diagnostic data off (Enterprise, Education, Server).
    Off,
    /// 1: Required (formerly Basic).
    Required,
    /// 3: Optional (formerly Full).
    Optional,
}

impl WindowsDiagnostics {
    /// From the `AllowTelemetry` value (0, 1, 3; 2 "Enhanced" is treated as optional).
    #[must_use]
    pub fn from_allow_telemetry(n: u32) -> Option<Self> {
        match n {
            0 => Some(Self::Off),
            1 => Some(Self::Required),
            2 | 3 => Some(Self::Optional),
            _ => None,
        }
    }
}

/// What the host read. `None` means "not read" or "not on this platform", never "off".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SignalInputs {
    /// Global Privacy Control: `navigator.globalPrivacyControl`, or the `Sec-GPC: 1` header.
    pub gpc: Option<bool>,
    /// Android: "Usage & diagnostics" (Google) is on.
    pub android_usage_and_diagnostics: Option<bool>,
    /// Apple: "Share iPhone/Mac Analytics" is on.
    pub apple_share_analytics: Option<bool>,
    /// Windows diagnostic data level.
    pub windows_diagnostics: Option<WindowsDiagnostics>,
    /// Linux desktops: the distribution's or desktop's problem-reporting switch is on.
    pub linux_problem_reporting: Option<bool>,
    /// A managed-device policy the app honours says reporting is allowed.
    pub managed_reporting_allowed: Option<bool>,
    /// The host decoded an IAB GPP string and found an opt-out that covers this processing.
    pub gpp_opt_out: Option<bool>,
}

/// Parses a `Sec-GPC` header value: exactly `1` means GPC is on (GPC spec, section 3).
#[must_use]
pub fn gpc_header(value: &str) -> bool {
    value.trim() == "1"
}

/// The signals the inputs raise, sorted, without duplicates.
///
/// - GPC on → `gpc`.
/// - Any OS diagnostics switch off (Android, Apple, Linux), or Windows at `Off` or `Required`
///   (the user declined optional diagnostic data) → `os_diagnostics_off`.
/// - A managed policy that disallows reporting, or Windows at `Off` (only policy can set it) →
///   `managed_policy_off`.
/// - A GPP opt-out → `gpp_opt_out`.
#[must_use]
pub fn read(i: &SignalInputs) -> Vec<Signal> {
    let mut out = Vec::new();
    if i.gpc == Some(true) {
        out.push(Signal::Gpc);
    }
    let os_off = i.android_usage_and_diagnostics == Some(false)
        || i.apple_share_analytics == Some(false)
        || i.linux_problem_reporting == Some(false)
        || matches!(
            i.windows_diagnostics,
            Some(WindowsDiagnostics::Off | WindowsDiagnostics::Required)
        );
    if os_off {
        out.push(Signal::OsDiagnosticsOff);
    }
    if i.managed_reporting_allowed == Some(false)
        || i.windows_diagnostics == Some(WindowsDiagnostics::Off)
    {
        out.push(Signal::ManagedPolicyOff);
    }
    if i.gpp_opt_out == Some(true) {
        out.push(Signal::GppOptOut);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_read_means_no_signal() {
        assert!(read(&SignalInputs::default()).is_empty());
    }

    #[test]
    fn mappings() {
        let one = |i: SignalInputs| read(&i);
        assert_eq!(
            one(SignalInputs {
                gpc: Some(true),
                ..Default::default()
            }),
            [Signal::Gpc]
        );
        assert!(
            one(SignalInputs {
                gpc: Some(false),
                ..Default::default()
            })
            .is_empty()
        );
        for off in [
            SignalInputs {
                android_usage_and_diagnostics: Some(false),
                ..Default::default()
            },
            SignalInputs {
                apple_share_analytics: Some(false),
                ..Default::default()
            },
            SignalInputs {
                linux_problem_reporting: Some(false),
                ..Default::default()
            },
            SignalInputs {
                windows_diagnostics: Some(WindowsDiagnostics::Required),
                ..Default::default()
            },
        ] {
            assert_eq!(one(off), [Signal::OsDiagnosticsOff]);
        }
        assert!(
            one(SignalInputs {
                apple_share_analytics: Some(true),
                ..Default::default()
            })
            .is_empty()
        );
        assert!(
            one(SignalInputs {
                windows_diagnostics: Some(WindowsDiagnostics::Optional),
                ..Default::default()
            })
            .is_empty()
        );
        assert_eq!(
            one(SignalInputs {
                windows_diagnostics: Some(WindowsDiagnostics::Off),
                ..Default::default()
            }),
            [Signal::OsDiagnosticsOff, Signal::ManagedPolicyOff]
        );
        assert_eq!(
            one(SignalInputs {
                managed_reporting_allowed: Some(false),
                gpp_opt_out: Some(true),
                ..Default::default()
            }),
            [Signal::ManagedPolicyOff, Signal::GppOptOut]
        );
    }

    #[test]
    fn gpc_header_and_telemetry_levels() {
        assert!(gpc_header("1"));
        assert!(gpc_header(" 1 "));
        assert!(!gpc_header("0"));
        assert!(!gpc_header("true"));
        assert_eq!(
            WindowsDiagnostics::from_allow_telemetry(0),
            Some(WindowsDiagnostics::Off)
        );
        assert_eq!(
            WindowsDiagnostics::from_allow_telemetry(2),
            Some(WindowsDiagnostics::Optional)
        );
        assert_eq!(WindowsDiagnostics::from_allow_telemetry(7), None);
    }
}
