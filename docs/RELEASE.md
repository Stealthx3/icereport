# Release 0.1.0 (Linux, pre-release)

Status: **prepared, not published.** Nothing is tagged. It needs the owner's yes ([question 1](BINDINGS-DESIGN.md#questions-for-the-owner)).

Text of the release page: [release-notes/v0.1.0.md](release-notes/v0.1.0.md) · All changes: [CHANGELOG.md](CHANGELOG.md)

## What ships

`icereport-0.1.0-linux-x86_64.tar.gz` and its `.sha256`. `scripts/package-release.sh` builds the archive, unpacks it in a clean folder and tests it there: the C example, the whole test suite of the C++ binding, the version and the checksums.

| | |
| --- | --- |
| SHA-256 | `@ARCHIVE@` |
| Size | @SIZE@ bytes |
| Needs | glibc 2.34 or later, x86_64. Nothing else |

| File | SHA-256 |
| --- | --- |
@FILES@

`lib/libicereport.so` links to the library. The same checksums are in the archive, as `share/doc/icereport/SHA256SUMS`.

**The same source gives the same archive, byte for byte.** CI builds each commit twice, in two folders, and compares. The checksums above are from CI on Ubuntu 24.04. Any change to the library, the bindings or the example changes them, so they are compared once more before the tag. A build on another system (the lab has Debian 13) hasn't been compared yet.

## Before the yes

| Check | State |
| --- | --- |
| CI: all tests, licences, known vulnerabilities, no build paths, size under 1.5 MB, PII scan | Done |
| The lists for InputCaps and DisplayCaps reports are as new as the libraries | Done 2027-01-01. Repeat on the day |
| Lab: `scripts/gate.sh` and all five fuzz targets on `main` | **Open**, planned for 2027-01-02 |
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
