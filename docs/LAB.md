# Lab — icereport
_Standard: VM-LAB-STANDARD v1.4 · Created 2026-12-25_

## Host (from lab.sh doctor)
- `lab.sh doctor`: OK. Pool: VMDisks (never libvirt's default pool, VM-LAB-STANDARD §4).
- Machine values come from the machine file; `lab.env` keeps only project values plus `LAB_POOL=VMDisks`.
- At most 3 IceSuite guests run at once across all sessions, on `qemu:///system` and `qemu:///session` together. Other projects' guests (`lab-ti-*`, `lab-jobs-*`, `lab-tick-tock-*`) don't count; pass `LAB_MAX_GUESTS_IGNORE='lab-ti-* lab-jobs-* lab-tick-tock-*'` on the command and check `free -g` shows at least 16 GB available before `up`.
- If the SSH agent refuses to sign, run lab commands with `SSH_AUTH_SOCK=` (the key file is used directly).
- Real host details, if ever needed, go in git-ignored `docs/LAB.local.md` (PII-REDACTION-STANDARD §6).
- Shut the guest down at the end of each work unit: `scripts/lab.sh down`.

## Guest decision (§2)
| Role | Kind | Rule | "Yes" answers | Note |
|---|---|---|---|---|
| main | vm | 3 | Q8 (Q9 also yes) | Plain userspace Rust (build, tests, cargo-deny, cargo-audit, fuzzing, wasm), so LXC was close; a VM keeps the live console, matches the other IceSuite libraries' guests and leaves room for the Phase 4 platform matrix |

## Guests (watch in virt-manager → QEMU/KVM)
| Guest | Kind | Base | vCPU/RAM | Disk | Purpose | Snapshots |
|---|---|---|---|---|---|---|
| lab-icereport-main | vm | lab-base-debian13 | 4 / 6 GB | 30 GB thin overlay in VMDisks, discard=unmap, fstrim.timer | build, tests, gate, fuzzing | none yet |

Phase 4 adds the platform matrix (Windows, Fedora, Alpine/musl, FreeBSD; Android and iOS in emulators), through icesuite-lab's images where they exist.

## Provisioning
- `scripts/provision.sh` (idempotent): build deps; Rust by `rust-toolchain.toml` (1.99.1, rustfmt, clippy, the wasm32-unknown-unknown and wasm32-wasip2 targets); a nightly for cargo-fuzz; cargo-deny, cargo-audit, cargo-fuzz, cbindgen, wasm-bindgen-cli; check-jsonschema and jsonschema in `~/.venv-spec`.
- Run: `scripts/lab.sh up`, then `scripts/lab.sh run 'bash scripts/provision.sh'`.

## Gate
`scripts/lab.sh run 'bash scripts/gate.sh'`: deletes earlier build output, then spec checks and generator freshness, fmt, clippy `-D warnings`, tests, the wasm build of the core crates, core purity, cargo-deny, cargo-audit.
