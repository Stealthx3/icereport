# icereport in IceFin Player

What IceFin Player's own session needs to build "Report a problem". Start when release 0.1.0 exists ([RELEASE.md](../RELEASE.md)). Why it is built this way, with the windows and the keys: [BINDINGS-DESIGN.md](../BINDINGS-DESIGN.md#4-who-does-what).

**First version:** a link that opens the browser, and a text file. Not yet: sending from the app, withdrawing, reports of the Caps libraries.

## 1. Files

| From the archive | To |
| --- | --- |
| `include/icereport.h`, `icereport.hpp`, `icereport_platform.hpp` | The source tree, unchanged, with the release's number beside them |
| `lib/libicereport.so.1` | The Flatpak, as a module like DisplayCaps; for the lab a script like `fetch-displaycaps.sh` |

```yaml
- name: icereport
  buildsystem: simple
  only-arches: [x86_64]
  build-commands:
    - install -Dm755 lib/libicereport.so.1 ${FLATPAK_DEST}/lib/libicereport.so.1
    - install -Dm644 -t ${FLATPAK_DEST}/share/licenses/icereport share/doc/icereport/LICENSE-MIT share/doc/icereport/NOTICE share/doc/icereport/third-party/*
  sources:
    - type: archive
      url: https://github.com/Stealthx3/icereport/releases/download/v0.1.0/icereport-0.1.0-linux-x86_64.tar.gz
      sha256: # from the release page
```

- **Don't load it with `Suite::open` and `Suite::close`.** `close` calls `dlclose`, and this library must stay loaded until the app ends. It also isn't a part of IceCaps.
- On Flathub the library has to be built from source: [BINDINGS.md](../BINDINGS.md#flathub).
- C++17, nothing else. Guide: [BINDINGS.md](../BINDINGS.md#c).

## 2. The calls, in this order

`icefin.json` is [`examples/apps/icefin.json`](../../examples/apps/icefin.json): the repository, the notice's fixed parts and one request per kind of problem. Copy it. icereport's tests run exactly this file through the C++ binding.

| When | Call | Note |
| --- | --- | --- |
| The window opens | `dlopen`, then `icereport::Library::load` | Fails: show text 1. Then the stored ledger into `ledger(…)`, or nothing if there is no file yet. A file that can't be read or is refused: text 1 as well, and leave the file alone |
| | `keys()`, then `add("app", 32 random bytes)` | New at every start of the app, in memory only |
| The person chose a kind | `connector("github", connector)` | |
| "Check and send" opens, and after every change there | `prepare(…)` with 32 fresh random bytes | `{request, values, known_values}`. Left out a field: take it out of the request and prepare again |
| | `draft.json()`, `connector.notice(…)` | The notice gets the request and the fixed parts. Show both. Turn both switches off |
| *Save as file* | `draft.text()` | Needs no consent |
| *Open in browser* | `ledger.grant(keys, claims)` | The claims are below. **Store the ledger** |
| | `submit(…)` | **Store the ledger again, also after a refusal**, before the next step |
| | `plan.step()` | `request.url` goes to the browser. First put `request.clipboard` on the clipboard if it is there, and show text 5. One consent gives one link: for another try, turn both switches off and start at `prepare` |
| The window closes | Free draft, plan and connector | Overwrite what you collected |

**The claims:** `schema` `icereport.token/1`, `kid` `app`, `nonce` 32 random hex digits, `issued_at` now and `expires_at` 10 minutes later (`2027-01-01T10:00:00.000Z`), `scope` `report`, `draft` from `draft.digest()`, `category`, `classes` of the draft's fields (sorted, each once), `destination` from the notice's `destination_id`, `basis` `consent`, `capture` `{"method":"user_action","preview":true}`, `notice` its `digest`, `profile` from the notice, `separate` `["cross_border","public_destination"]` (only what the person switched on), `subject` `{"child":false,"parental_consent":false}`.

**The context for `submit`:** `rule_packs` and `region` as in the notice, `signals` `[]`, `now`, `receipt_id` 26 random characters from `a–z0–9`, `notice` the same digest.

**An error inside icereport** (`internal()`): close this report, store the ledger, show text 6.

## 3. What to collect

`icereport::platform::collect` with the request's field ids fills the system's fields. IceFin adds `app.*`, `hw.gpu` (`gpu_model` with the name from its graphics code), `hw.gpu_driver` as `mesa/26.1.0`, `display.*`, `locale.language`, `media.playback` (player state, formats, decoder; **no title, no address**) and `log.tail`: the 300 lines of `Log::recentLines()`, as logged. Leave out what isn't known.

**`known_values`, always:** the system's user name and the person's full name from the account (`username`, `display_name`), the computer's name (`hostname`), the media server's address, host name and display name (`hostname`, `other`), and the names of all the app's profiles and server accounts (`username`). At most 64, each of 2 to 256 characters. icereport finds them as whole words, in capitals or not, and joined differently (`dana.lee`, `DanaLee`), but not inside a longer word. Any other name stays in the report unless its shape gives it away, as an e-mail address does.

`display.hdr` and `display.refresh` give the finding `MIN-001` ("not usual for this kind of report"). That is expected: both decide how IceFin plays video.

## 4. What the windows say

1. **Can't make reports:** "This build can't make reports." With a link to the plain issue page.
2. **Above the preview:** the notice's `summary`; below the preview all its `sections`. Their texts come from icereport, don't shorten them. The notice's `fields` lines are in the request's order, so they name the preview's fields. In the preview, mark the places in the draft's `ledger` (offsets count UTF-8 bytes).
3. **Two switches, both off:** "Anyone can read this report" and "It may be stored in another country". For a security problem only the second one is shown, and `separate` holds only `cross_border`: the form is private.
4. **Right above *Open in browser*:** "The report's text becomes part of the web address. Your browser keeps it in its history and may sync it to your other devices. *Save as file* avoids that."
5. **Afterwards:** "Your browser has the report. It isn't sent until you post it there." With a clipboard text also: "The report was too long for the link. The whole report is on your clipboard: paste it into the form." For a security problem the clipboard text is always there, because GitHub's private form takes none from a link: "The report is on your clipboard: paste it into the form."
6. **After an internal error:** "Something went wrong while the report was made. Nothing more will be sent." With a link to the plain issue page.

Every text needs the app's translations. The notice is in English until the app passes its own table (`strings`).

## 5. Tests the app needs

With the real library, in the app's own lab. Catch the finished link instead of opening a browser.

- The whole way for each kind of problem, up to the link; *Save as file*; *Cancel* at every step.
- **Nothing gets out:** a planted user name, computer name, account name and server address, in the log and in the person's words. None of them is in the link, the clipboard, the saved file, the ledger or the app's log.
- The switches: no link with one of them off; any change turns both off.
- Without the library; with a ledger that is damaged, and one that can't be written. No browser opens, and the app runs on.
- The ledger on the disk has the use entry **before** the link is handed out.
- Everything with a gamepad only, also in Game Mode.

## 6. Only in IceFin

- **The window is native Qt Quick, above the web page.** The page may only ask to open it, and learns nothing about the report. The three requirements in the [design](../BINDINGS-DESIGN.md#the-windows) each need a test with a hostile page, and so does "a page's script can't read the report".
- **The ledger:** `icereport/ledger.json` in the app's data folder, one for all profiles. Write a new file and rename it, readable by the user only.
- **Open the link with `QDesktopServices::openUrl`**, never through a command line: other programs can read those. Never log it.
- ***Copy report* stays** as it is, beside the new button.
