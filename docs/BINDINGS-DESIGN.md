# The first two apps: design proposal for PLAN 4.2

**Status: 1 January 2027.** Reviewed by the coordinator, whose answers are worked in; questions 1, 3 and 4 wait for the owner. The apps' parts aren't built. It covers IceBreaker (`icebreaker-client`, main of 31 December) and IceFin Player (`icefin-player`, main of 1 January). [Questions for the owner](#questions-for-the-owner) are at the end.

**In short**

- IceBreaker calls the C library through **JNA**, which it already ships. IceFin uses a **small C++ header over the C ABI**, loaded at run time like AudioCaps and DisplayCaps.
- The first version sends a report in two ways only: **open it in the browser**, where the user posts it under their own account, or **save it as a file**. It needs no GitHub App, token or relay.
- Nothing is read until the user opens the report window.
- IceFin's consent window must be **native**, not part of the web page.
- Four things in icereport change first: links without labels, the library's size, a readable text for the saved file, and a release to pin.

## 1. Language

### IceBreaker: Kotlin on Java 21, through JNA

The Flathub build installs the JRE of the `openjdk21` SDK extension, and the project's CI and build notes use JDK 21.

| | JNA | Java's own interface (`java.lang.foreign`) |
| --- | --- | --- |
| On Java 21 | Works | Preview only: needs `--enable-preview`, and preview code is tied to that exact Java release. Final from Java 22 |
| In IceBreaker today | Version 5.14.0, used for mpv, SDL3, audio and window tags; already in the offline Flatpak sources | Not used |
| Cost | Slower per call; a report makes about a dozen | A newer Java for the whole app |

**Recommendation: JNA.** Look at the other one again when IceBreaker moves to a Java release after 21.

The development plan names UniFFI for Kotlin. It would export a second set of functions beside the C ABI, and the rule that only `submit` gives a sendable request would have to be proven again there. I recommend JNA straight onto the C ABI ([question 2](#questions-for-the-owner)).

Rules for the binding:

- A returned `char *` is declared as `Pointer`, never `String`: JNA's own guide says so for memory the caller must free. It is copied, then freed with `icereport_string_free`.
- Text goes in as UTF-8 bytes in a buffer that is wiped afterwards.
- **Limit:** a Java `String` can't be wiped. Raw values the app holds as strings stay in memory until Java clears them.

### IceFin: C++, a thin header

IceFin loads its suite libraries with `dlopen` and a table of functions, and runs without them. The C ABI alone would do, but each app would then write its own clean-up code. **Recommendation:** one header, `icereport.hpp`, standard C++17 only:

- the function table, filled by name, with the ABI number checked;
- handles that free themselves, and strings that are copied and freed;
- no JSON library and no Qt: documents go in and out as `std::string`, and IceFin builds them with Qt's JSON classes.

It loads through IceFin's `SuiteLibrary`, with one exception to build in: `ICEFIN_ICECAPS_SONAME` points *every* library of that list at IceCaps. icereport isn't part of IceCaps, so its entry must keep its own name, `libicereport.so.1`.

## 2. Getting the library into each app

- **A pinned release**, as with the Caps libraries: a Flatpak module with the release archive's address and SHA-256, installing `libicereport.so.1`, its licence and those of the Rust crates inside it.
- **The archive holds** the library, `icereport.h`, `icereport.hpp`, the Kotlin source and the licence files. Each app copies the binding source of that release into its repository, as IceBreaker does with `sigil-jvm`.
- **Licence:** IceBreaker is under GPL 3 and IceFin under GPL 2. Both can take icereport under MIT.
- **On Flathub** the library is built from source instead: its rules ask for that ([BINDINGS.md](BINDINGS.md#flathub)).
- **Built on Ubuntu 24.04**, like DisplayCaps (glibc 2.39), so it loads in the same runtimes. **x86_64 only** at first.

**When the library is missing**, or has another ABI number, the app starts and works as usual. "Report a problem" stays visible and says: "This build can't make reports." It offers a link to the repository's plain issue page, and IceFin still has *Copy report*. An app never falls back to sending text that icereport hasn't censored.

## 3. The platform collectors

A collector gets the request's list of fields and reads only those, once, when the report window opens. It starts no program on the host. What it can't read, it **leaves out**: the preview then shows "unknown" and the draft says `absent`. It never guesses.

The Kotlin and C++ collectors are separate code, kept equal by one set of test folders: a pretend `/proc`, `/sys` and `/etc` with the expected values. Both are built, with their exact rules in [BINDINGS.md](BINDINGS.md).

"Tried" means I read it on 1 January inside a Flatpak sandbox with the freedesktop 26.08 runtime and no device or host-file permission, on one desktop computer. IceFin's KDE 6.11 runtime, a Steam Deck and a laptop are still to be tried.

| Field | Read from on Linux | In a Flatpak |
| --- | --- | --- |
| `os.family` | Fixed: `linux` | Same |
| `os.distro`, `os.version` | `ID` and `VERSION_ID` in `/etc/os-release` | `/run/host/os-release` (tried). `/etc/os-release` there is the runtime's, never used. No `VERSION_ID` on a rolling release: unknown |
| `os.arch` | The process's own architecture | Same |
| `os.desktop` | `XDG_CURRENT_DESKTOP`, last part, lower case; `gamescope` when its variable is set | Tried |
| `runtime.sandbox` | `/.flatpak-info`, then the variables `SNAP` and `APPIMAGE`, else `none` | Tried |
| `device.form_factor` | `/sys/class/dmi/id/chassis_type`, for the codes of desktops, laptops, tablets and handhelds | Tried. A TV can't be recognized: unknown |
| `device.model` | `sys_vendor` and `product_name` in the same folder. Never the serial numbers | Tried |
| `hw.cpu`, `hw.cpu_cores` | `/proc/cpuinfo` | Tried |
| `hw.ram` | `MemTotal` in `/proc/meminfo` | Tried |
| `hw.gpu` | The name from the app's own graphics code; else the vendor number in `/sys/class/drm`, as vendor only | Folder tried. With GPUs of two vendors and no name from the app: unknown |
| `hw.gpu_driver` | The app's own graphics code; for NVIDIA also `/proc/driver/nvidia/version` | NVIDIA file tried |
| `display.resolution`, `.refresh`, `.scale`, `.count` | The app's toolkit: Qt's screens; Java's graphics devices | Same. IceBreaker runs through XWayland, whose refresh rate and scale may not be the screen's: unknown there |
| `display.hdr` | IceFin's capability model, only its "yes" or "no" | Same. IceBreaker: unknown |
| `locale.language`, `locale.region` | The app's interface language | Same |
| `locale.timezone` | The system's current offset, as `UTC±HH:MM` | Same |
| `network.type` | `/sys/class/net`: links that are up, and whether wireless. Never addresses or names | Tried. Neither app asks for it, so the collectors leave it out for now |

- Names of CPUs, GPUs and devices are tidied into the form icereport takes, vendor first, words joined by `-`. icereport then cuts them down to the level the request asks for.
- IceBreaker's Settings → Drivers already reads the GPU through `vulkaninfo` and `glxinfo` **on the host**. The report uses that result only if the app already has it from those settings, and otherwise the vendor.

**Privacy signals:** the desktop's problem-reporting switch can be read through the settings portal (tried). It only matters for lasting consent, which the first version doesn't have, so the apps don't read it yet.

## 4. Who does what

| icereport | The app |
| --- | --- |
| Checks the request, censors every value, warns about fields that aren't needed | Chooses the fields, collects the values, passes the names it knows (user, host, server, account) so they are censored |
| Writes the notice: what, why, where, who can read it | Draws the notice and the preview, and asks for consent |
| Refuses to give a link without a valid, unused consent | Gives the time and random bytes, stores the ledger, opens the browser |

### The windows

Both apps use the same steps, in their own look.

1. **Report a problem** (button). IceFin: Client Settings → Hardware, beside *Copy report*. IceBreaker: Settings → About.
2. **Describe.** What kind: looks or behaves wrong (`ui`), plays or runs badly (`performance`), security problem (`security`). Then two text boxes: what happened, and how to repeat it. Both may stay empty, so a report is possible without a keyboard.
3. **Check and send.** The notice's summary, then each field with its exact text, its censored parts marked and a switch to leave it out. Below that the whole notice, and **two separate switches, both off**: "Anyone can read this report" and "It may be stored in another country". Then *Open in browser*, *Save as file* and *Cancel*. Right above *Open in browser* stands: "The report's text becomes part of the web address. Your browser keeps it in its history and may sync it to your other devices. *Save as file* avoids that." *Open in browser* works only with both switches on. Any change makes a new draft and a new notice, and turns both switches off again.
4. **What happens next.** "Your browser has the report. It isn't sent until you post it there." If the text didn't fit into the link, it also says that the whole report is on the clipboard and must be pasted. *Save as file* is offered here too, for when no browser opens.
5. **Save as file**: the system's file dialog.
6. **Can't make reports**: the message from part 2, also used when the ledger can't be read or written. In that case no browser is opened.

**Keyboard and gamepad:** up and down move, left and right change a choice, A or Enter presses, B or Escape goes back one step, the shoulder buttons scroll the preview. The focus starts on the preview, never on a button that sends, and no single button sends from anywhere. In Game Mode there may be no usable browser or clipboard, so *Save as file* comes first there.

- **IceBreaker** has what it needs: a stack of input handlers for windows over windows, and a text entry window for gamepads. Its portal file dialog only opens files, so "save" has to be added.
- **IceFin's report window must be a native Qt Quick layer.** Its interface is a web page that may come from the user's server, and every page there can call the app's `window.api`. If the consent buttons were in the page, a script from a bad server or plugin could press them or read the text before it is censored. So the page may only *ask to open* the window. Nothing about the report goes back to the page. The layer sits inside the main window, so Game Mode has only one window to show. While it is open, controller, remote and CEC input goes to it and not to the page; today all of it goes to the page, so this is new work in IceFin.

**Requirements for IceFin's window**, each with a test that runs a hostile page:

1. **No made-up input.** Only real key, mouse, touch, controller, remote and CEC events reach the window. Nothing a page can call through `window.api`, and no event a page's script creates, moves its focus, presses a button or types into it.
2. **The page can't cover or close it.** It is drawn above the page and everything the page can show, also in full screen. A page that reloads, navigates or asks for full screen changes nothing about it.
3. **The page can't trap the person.** After a *Cancel*, requests from the page are ignored for 60 seconds, unless a real press on the page came right before. A request while the window is open does nothing.


### What stays on the disk

| | Where | Notes |
| --- | --- | --- |
| Consent ledger | `icereport/ledger.json` in the app's data folder (in a Flatpak, under `~/.var/app/<app id>/data`) | Times, kinds of data, destination. No report text. Its "use" entry means "handed to the browser", not "posted": the app can't know that, and never says it. Written to a new file and renamed, readable by the user only, stored **before** the browser opens. IceFin: one for all its profiles. IceBreaker's factory reset deletes it with everything else |
| Signing key | Memory only | 32 random bytes each time the app starts. Each consent is for one report and would last 10 minutes, so no key needs to be kept ([consent.md](../spec/consent.md#token)) |
| Draft, raw values, report key | Memory only | Gone when the window closes |
| Withdraw token, receipts | Not in the first version | The user posts the report and can edit or close it on GitHub. With a relay they go into `icereport/receipts.json`, with the same protection |

## 5. IceFin's *Copy report*

**It stays in the first version, unchanged, next to the new button.** It carries more than a browser link can (8,000 characters): the capability model, the audio state and all settings. The beta checklist and the bug form ask for it, and it is the way out when the library is missing.

**It goes** once icereport's report answers the same questions. That needs sending from the app, the DisplayCaps attachment, and an audio report, which AudioCaps doesn't have yet. These go with it: `diag/Report.*`, `copyReport()`, its test, and the "Diagnostics report" box of the bug form.

**These stay for good:** the last 300 log lines in memory, which feed `log.tail`; the log file's own redaction; and the Hardware page.

IceBreaker has no report to replace. It also has **no log on the desktop**: the switch in Settings → About stores a setting, but only the Android code starts the file log. It needs a list like IceFin's, the last 300 lines in memory. Its bug form still asks for an Android version.

## 6. The first version, without the GitHub App

| Works | Waits for gate 3.6 |
| --- | --- |
| Browser link, save as file, all censoring, notice, consent and ledger | Sending from the app, withdrawing, finding duplicates, attachments from the Caps libraries |

- **Destination:** each app's own public issue tracker.
- **Security problems** open GitHub's private form, with the text on the clipboard. That form is switched on for IceFin and off for IceBreaker, where the choice therefore only offers the file until it is on ([question 4](#questions-for-the-owner)).
- **No crash reports:** neither app notices its own crash today. That is a later piece of work.
- **Rule pack:** `strategy-a`, the strictest default, with the region `unknown`. The app doesn't work out where the user is.

**Changed in icereport for this:**

1. **Links without labels.** GitHub's documentation says a label in a link needs the right to set labels, and that a link without the needed rights gives a "404 Not Found" page. Ordinary users don't have that right.
2. **Text for the saved file.** `icereport_draft_text` gives the same text as an issue's body. It sends nothing, and a file on the user's own computer needs no consent.
3. **How long it is kept.** For a public issue the notice no longer promises a number of days (question 5).

## 7. Size, start-up and tests

Measured on 1 January in CI (Linux x86_64, `build-release.sh ffi`, symbols stripped):

| | |
| --- | --- |
| Library | **1,480,040 bytes**, 677 kB compressed |
| At the app's start | Nothing: it is loaded when the report window opens |
| Loading it | 0.2 ms |
| Censoring a log of 300 lines | 3.9 ms, each line with a user name, an address and a link |
| Memory | About 1.5 MB with that log |

**The library is under the 1.5 MB that the last gate allows, by 20 kB.** With Cargo's default settings it had 1,623,264 bytes. CI refuses a library over the limit. Other platforms aren't measured yet.

**Tests**

- **Conformance through each binding, in icereport's CI:** the Kotlin binding on Java 21 and the C++ header both run what the C ABI's tests run now: every `validate` and `prepare` vector byte for byte, and the path from consent to receipt with its refusals. The other vector kinds run in Rust only, because their entry points aren't in the C ABI. That is a gap for gate 4.5, which asks for the whole suite on every binding.
- **Collectors:** the shared test folders, and one check that a field nobody asked for is never opened.
- **In each app:** the whole flow with the real library up to the finished link, which the test catches instead of opening a browser; the app without the library; the whole flow with a gamepad only; a planted user name, host name and server address that must not appear in the link, the file, the ledger or the log. In IceFin also: the three requirements for its window, and a page script can't read the report.

## Order of pull requests

| # | Repository | What | Needs |
| --- | --- | --- | --- |
| 1 | icereport | Links without labels; `icereport_draft_text`; the key sentence in consent.md; the notice for public issues | This proposal's review |
| 2 | icereport | Library under 1.5 MB | – |
| 3 | icereport | `icereport.hpp`, C++ collector, test folders, conformance | 1 |
| 4 | icereport | Kotlin binding over JNA, Kotlin collector, conformance | 3 |
| 5 | icereport | Release archive: script, licence list, glibc 2.39 build, check from a clean folder | 2, 3, 4 |
| – | icereport | **Release 0.1.0** | 5, the owner (question 1) |
| 6 | icefin-player | Flatpak module; native report window; input to it; the button | Release |
| 7 | icebreaker-client | Flatpak module in both manifests; log lines in memory; "save" in the file dialog; report window; bug form | Release |
| 8 | both | After gate 3.6: sending from the app, withdrawing, Caps attachments; then *Copy report* goes | Gate 3.6 |

6 and 7 don't depend on each other and belong to the apps' own sessions. Each can start in its lab before the release, with a locally built library. In icereport, 2 to 5 need its lab gate. [#27](https://github.com/Stealthx3/icereport/pull/27) (WebAssembly) isn't needed for any of this.

## Questions for the owner

1. **May icereport publish a 0.1.0 pre-release when 1 to 5 are done?** The apps can only pin a release. *Recommended: yes, marked as a pre-release.*
2. **May IceBreaker use JNA on the C ABI instead of UniFFI, which the development plan names for Kotlin?** **Decided by the coordinator, the owner can veto it: yes.** UniFFI is looked at again with Android in 4.3.
3. **Who does the notice name as responsible, and how can people reach them?** icereport refuses to write a notice without both. The text is public. *Recommended: "The IceSuite project" and the address of the app's issue page, with no person's name or email. Until the answer, the apps are built with these, as values they pass in. Whether the law wants a person's or company's name there belongs in the legal review before Phase 5.*
4. **Will you switch on private vulnerability reporting for `icebreaker-client` and `icereport`?** It is on for `icefin-player`. *Recommended: yes, both.*
5. **How long do reports stay?** **Decided by the coordinator, the owner can veto it:** no number of days for a public GitHub issue, and no yearly chore. The notice says the report stays until the project deletes it, that the person can edit or close it but not delete it, and where to ask for that. "Up to N days" stays for places where somebody really enforces it, such as a relay.
