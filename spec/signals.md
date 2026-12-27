# Privacy signals

A privacy signal is a choice the user or their organization has already made somewhere else: Global Privacy Control in the browser, the operating system's diagnostics switch, a managed-device policy, an IAB GPP opt-out. Rule packs say what each signal does (`signals`, [rule-packs.md](rule-packs.md)), and the gate enforces it (`CONSENT_SIGNAL`, [consent.md](consent.md#gate)).

The core reads nothing from the platform. The bindings (Phase 4) read the raw values and pass them to `icereport_consent::signals::read`, which maps them the same way on every platform. A value the binding couldn't read is "not read", never "off".

| Signal | Raised when | Where the binding reads it |
| --- | --- | --- |
| `gpc` | Global Privacy Control is on | `navigator.globalPrivacyControl`, or a `Sec-GPC` header of exactly `1` |
| `os_diagnostics_off` | Any OS diagnostics switch is off: Android "Usage & diagnostics", Apple "Share Analytics", the Linux desktop's problem-reporting switch, or Windows diagnostic data at Required or Off (the user declined optional diagnostic data) | The platform's settings API |
| `managed_policy_off` | A managed-device policy the app honours disallows reporting, or Windows diagnostic data is Off (which only policy can set) | MDM or group policy |
| `gpp_opt_out` | The host decoded an IAB GPP string with an opt-out that covers this processing | The host's GPP decoder (icereport doesn't parse GPP strings yet) |

Effects, per rule pack: `block_all` refuses every report; `require_per_report` and `block_standing` refuse a standing token (a per-report token is still accepted). Each signal has golden vectors (`signal-*` and `pack-*` consent vectors).
