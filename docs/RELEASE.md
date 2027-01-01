# Release 0.1.0 (Linux, pre-release)

Status: **prepared, not published.** Nothing is tagged. It needs the owner's yes ([question 1](BINDINGS-DESIGN.md#questions-for-the-owner)).

Text of the release page: [release-notes/v0.1.0.md](release-notes/v0.1.0.md) · All changes: [CHANGELOG.md](CHANGELOG.md)

## What ships

`icereport-0.1.0-linux-x86_64.tar.gz` and its `.sha256`. `scripts/package-release.sh` builds the archive, unpacks it in a clean folder and tests it there: the C example, the whole test suite of the C++ binding, the version and the checksums.

| | |
| --- | --- |
| SHA-256 | `a087b68e1296d9f124b74d0eae16b06d28f33dc64f8535a66148dd0b46f14b91` |
| Size | 750,474 bytes |
| Needs | glibc 2.34 or later, x86_64. Nothing else |

| File | SHA-256 |
| --- | --- |
| `include/icereport.h` | `dbd7250fa1109caa1f7e8371c64d24f3429e3be557da79f96c46e29a6760e562` |
| `include/icereport.hpp` | `212f39fc010e3e5f5586bc24741dfa298d50408c800374b503b1e5d9a9db4d3d` |
| `include/icereport_platform.hpp` | `d6077f6a46c245319f443610492019adc3b5de5c02eb9d0520133c9895a44977` |
| `lib/libicereport.so.1` | `d8259d838eb88ffb99b158856be3261b330d3cbfbf0f5798a5094579a236f3d7` |
| `share/doc/icereport/LICENSE-APACHE` | `cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30` |
| `share/doc/icereport/LICENSE-MIT` | `7fe4fdeb5c8122ec6be28579e53d0791daaf69fcda7d8564412ae3f13be4f25f` |
| `share/doc/icereport/NOTICE` | `a6ad06add51995ee2c1540c7d22b64c4b6c61c439aa7b46d648438bc30d3acf8` |
| `share/doc/icereport/README.txt` | `a6e97623ea9d4f695bc366ada3eaaf1d25e641683b5c30f667895c6259afca95` |
| `share/doc/icereport/report.c` | `e2fa22f92d634ebbfeb6bc21bf524d6decc6681b5e39e62947aa101140012db2` |
| `share/doc/icereport/third-party/crates.txt` | `4fab3160db1fbc38d9405627601de9f0daff79a2b5a3c2a3ae170a59fe227a16` |
| `share/doc/icereport/third-party/rust-standard-library.html` | `5647be074c8edf7339fd863055923a8fc80bc5610a8d4661ec3b767b9d392c27` |
| `share/icereport/kotlin/Icereport.kt` | `fbbb22efca18e1e60eb5b9ab59a7c746c20954652f808f5dd77739dfd6a1940d` |
| `share/icereport/kotlin/IcereportPlatform.kt` | `f9f9cecbe4c9754b2b42aaef9c5d42df8b2f40f895da61ce65f9d5d88d936d94` |

`lib/libicereport.so` links to the library. The same checksums are in the archive, as `share/doc/icereport/SHA256SUMS`.

**The same source gives the same archive, byte for byte.** CI builds each commit twice, in two folders, and compares. The checksums above are from CI on Ubuntu 24.04. Any change to the library, the bindings or the example changes them, so they are compared once more before the tag.

**Debian 13 gives another library, and that is expected.** The lab built the same source on 2027-01-01 (archive `d24217443e1bfbb36f97ba43b2284ed8fcba9804b358ea86c1139d6f812a2774`): every other file is the same. The Rust compiler and the linker are the same too. But each system's GCC and C library add their own few bytes of start-up code, and Debian's are shorter, which moves the addresses behind them. The library also names the GCC version. So the released file is always CI's, from Ubuntu 24.04.

## Before the yes

| Check | State |
| --- | --- |
| CI: all tests, licences, known vulnerabilities, no build paths, size under 1.5 MB, PII scan | Done |
| The lists for InputCaps and DisplayCaps reports are as new as the libraries | Done 2027-01-01. Repeat on the day |
| Lab: `scripts/gate.sh` on `main` (8c12df25) | Passed 2027-01-01 |
| Lab: fuzzing, 10 minutes per target | `json_roundtrip` and `request_parse` passed on 2027-01-01. **Open:** `prepare_input`, `scrub_canary`, `c_abi` |
| Steam Deck, laptop, IceFin's KDE runtime ([list](BINDINGS.md#to-check-on-real-hardware)) | **Open**; the release page says so |
| Gate 3: a report sent to the real GitHub ([E2E.md](E2E.md)) | **Open**; the release page says that apps shouldn't send by themselves yet |

## Publishing

Only after the owner's yes. Steps 2 and 3 can't be undone cleanly: others may have fetched the tag or the file.

1. Put the date into the changelog's `[0.1.0]` line and merge. The changelog isn't in the archive, so the checksum stays.
2. Take the archive CI built for that commit (run "CI", file `release-archive`) and compare its SHA-256 with this page. Tag the commit `v0.1.0` and push the tag.
3. Create the GitHub release from the tag with the text of `release-notes/v0.1.0.md` without its first line, attach both files, and **mark it as a pre-release**.
4. Download the archive from the release page and compare the SHA-256 again. Then the two apps can pin it.

## Later versions

An incompatible change to the C library raises the ABI number and the file name (`libicereport.so.2`). Before 1.0 that can happen in any 0.x release, and the release page says it in its first lines. A released file is never replaced: a mistake gets a new version.
