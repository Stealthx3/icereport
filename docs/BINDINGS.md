# Language bindings and platform collectors

Bindings are thin: documents go in and come out as JSON text, and what each call means is written in [`icereport.h`](../include/icereport.h) and [C-ABI.md](C-ABI.md). Why they look like this: [BINDINGS-DESIGN.md](BINDINGS-DESIGN.md). For the two apps: [IceBreaker](apps/ICEBREAKER.md), [IceFin Player](apps/ICEFIN.md).

| Language | Binding | Collector |
| --- | --- | --- |
| C++17 | [`icereport.hpp`](../include/icereport.hpp) | [`icereport_platform.hpp`](../include/icereport_platform.hpp) |
| Kotlin on the JVM | [`Icereport.kt`](../bindings/kotlin/Icereport.kt) | [`IcereportPlatform.kt`](../bindings/kotlin/IcereportPlatform.kt) |

## C++

Two headers that need only the standard library. Copy them into your project together with `icereport.h` of the same release.

```cpp
void *so = dlopen("libicereport.so.1", RTLD_NOW | RTLD_LOCAL);
auto lib = icereport::Library::load([so](const char *name) { return so ? dlsym(so, name) : nullptr; });
if (!lib) return show_cannot_report();          // missing, or another ABI number

auto draft = lib->prepare(std::move(input), report_key);  // wipes `input`
if (!draft) return show_error(draft.error());   // codes and paths, never a value
show_preview(*draft->json());
```

- **Every call gives a `Result`.** Check it before you use `*` or `->`. Nothing throws, except `std::bad_alloc`.
- **Handles free themselves** and can be moved, not copied.
- **Never `dlclose` the library.**
- **Wiping:** `prepare` wipes the text you pass in. Your JSON library's copies and the collected values are yours; `icereport::wipe` overwrites a string.
- **A bug in icereport** is a result with `internal()` true. Then this report is over: drop its draft and plan, store the ledger, send nothing again. A plan refuses further calls by itself ([C-ABI.md](C-ABI.md#after-api_internal)).
- **Store the ledger** after `grant`, `withdraw` and `submit`, whatever the answer, and before you open the browser. If a stored ledger can't be read, don't start an empty one: the app can't make reports then.

## Kotlin

Two source files over JNA (5.12 or later), for Java 17 and up. Copy them into your project; nothing else is needed.

```kotlin
val icereport = try {
    Icereport.load()                                  // "libicereport.so.1"
} catch (e: IcereportException) {
    return showCannotReport()                         // missing, or another ABI number
}
icereport.prepare(input, reportKey).use { draft ->    // wipes `input`
    showPreview(draft.json())
}
```

- **A refusal is an `IcereportException`**; `error` has codes and paths, never a value. Its `isInternal` is C++'s `internal()`.
- **Close every handle**, best with `use`. Nothing else frees it. A closed handle refuses (`API_NULL`) and never crashes.
- **Raw text goes in as bytes**, because a Java `String` can't be wiped. `prepare` wipes the array you pass and its own copies. Raw values your app holds as strings stay in memory until Java clears them.
- **Half a surrogate pair** in a text is refused (`API_UTF8`). Java would otherwise write `?` for it without a word.
- **Shrinkers.** JNA finds the C functions by the names of the methods in `Functions`. ProGuard or R8 would rename or remove them, and `load()` would then say `BINDING_MISSING`. An app that shrinks its code needs these rules:

  ```
  -keep class com.sun.jna.** { *; }
  -keep interface icereport.Functions { *; }
  -keep class icereport.SizeT { *; }
  -dontwarn java.awt.**
  ```

- **Call from ordinary threads**, not from Java's virtual threads: an error's text belongs to the thread that made the call.

## Flathub

**Build the library from source there; the release's finished file isn't enough.** Flathub's [requirements](https://docs.flathub.org/docs/for-app-authors/requirements), read on 1 January 2027, say under "Building from source": "All source available submissions must be built entirely from source code." This covers the app and what its manifest brings along. Reviewers can allow exceptions, mainly for well-known vendors; an unusual build isn't a reason. The page doesn't name the case of a finished library from a release, but nothing in it allows one.

Outside Flathub, in the apps' own Flatpak repositories, the release's file is fine.

**What a Flathub manifest needs.** The build has no network, so everything is a source in the manifest. Not tried yet:

```yaml
sdk-extensions:
  - org.freedesktop.Sdk.Extension.rust-stable
modules:
  - name: icereport
    buildsystem: simple
    only-arches: [x86_64]
    build-options:
      append-path: /usr/lib/sdk/rust-stable/bin
      env:
        CARGO_HOME: /run/build/icereport/cargo
        CARGO_NET_OFFLINE: 'true'
    build-commands:
      - cargo build --release --locked --offline -p icereport-ffi
      - install -Dm755 target/release/libicereport.so ${FLATPAK_DEST}/lib/libicereport.so.1
      - python3 -I tools/third_party_licences.py x86_64-unknown-linux-gnu > crates.txt
      - install -Dm644 -t ${FLATPAK_DEST}/share/licenses/icereport LICENSE-MIT NOTICE crates.txt
    sources:
      - type: git
        url: https://github.com/Stealthx3/icereport.git
        tag: v0.1.0
        commit: # the tag's commit
      - cargo-sources.json
```

- **`cargo-sources.json`** is the list of crates: address and checksum of each of the 39 in `Cargo.lock`. 14 of them end up in the library; the others belong to tests and other parts, but Cargo wants them listed. [`flatpak-cargo-generator`](https://github.com/flatpak/flatpak-builder-tools/tree/master/cargo) writes it from `Cargo.lock`. Make it again for every new version of icereport.
- **Compiler:** icereport needs Rust 1.99. The SDK extension for 26.08 has 1.100.1 (read on 1 January 2027), so the library isn't byte for byte the released one.
- **Still missing:** the licences of Rust's standard library, which the release has as `rust-standard-library.html`. Whether the extension brings that file is to be looked up when this is tried.

## Codes of the bindings

Both bindings add three error codes of their own:

| Code | Meaning |
| --- | --- |
| `BINDING_MISSING` | The library lacks the function named in `path`, or there is no library |
| `BINDING_ABI` | The library has another ABI number than the header |
| `BINDING_NUL` | The argument named in `path` holds a NUL character. C would end the text there, so the library would judge another document than yours |

## Platform collectors

A collector fills the catalog's `source: platform` fields on Linux. It gets the list of fields the request names and reads only what those need, when the user opens the report window. It starts no program. What it can't read or doesn't know for certain it leaves out, and the draft then says `absent`.

```cpp
auto values = icereport::platform::collect({"os.family", "os.version", "hw.cpu"});
```

| Field | Value |
| --- | --- |
| `os.family`, `os.arch` | `linux`, and the architecture the app was built for |
| `os.distro`, `os.version` | `ID` and `VERSION_ID` of the host's os-release. In a Flatpak that is `/run/host/os-release`, never the runtime's own file |
| `os.desktop` | The last part of `XDG_CURRENT_DESKTOP` in lower case; `gamescope` when `GAMESCOPE_WAYLAND_DISPLAY` is set |
| `runtime.sandbox` | `flatpak`, `snap`, `appimage`, else `none` |
| `device.form_factor` | From the chassis type: `desktop`, `laptop`, `tablet` or `handheld` |
| `device.model` | The vendor's first word, then the product name. Left out when the vendor is a placeholder such as "To Be Filled By O.E.M.". Without the product name when that looks like a serial number: a group of six or more digits alone, or of eight or more characters with four or more digits |
| `hw.cpu` | AMD and Intel only: vendor first, without "CPU", "Processor", the core count and the clock |
| `hw.cpu_cores` | Logical CPUs |
| `hw.ram` | MiB the system can use. This is a little less than installed, so a computer with 16 GiB is usually in the band `8-16GiB` |
| `hw.gpu` | The vendor, if all graphics cards have the same one |
| `hw.gpu_driver` | NVIDIA's version, if all graphics cards are NVIDIA's |
| `locale.timezone` | The current offset, `UTC±HH:MM` |

**The app adds the rest**, because only it knows: `hw.gpu` with the real name (`icereport::platform::gpu_model` tidies what Vulkan or OpenGL gives), the driver as `name/version` (`mesa/25.0.3`), `display.*` and `locale.language`, `locale.region`. `network.type` isn't collected: no app asks for it yet.

**Free text from the computer's maker.** `device.model` can hold what an owner or a small maker wrote there. The preview shows it, and icereport drops the whole value when its detectors find something in it: an address, a secret, or a name the app passed in `known_values`. So pass the user's and the computer's name. A person's name that nobody passed can't be recognized; the person sees it in the preview.

## To check on real hardware

The pretend computers are made up. Before a release that isn't marked as a pre-release, run the collector on:

- [ ] a Steam Deck, in Game Mode and on the desktop: which chassis type it reports decides between `handheld` and nothing; also model, processor and distribution
- [ ] a laptop: chassis type and model, and with two graphics cards
- [ ] IceFin's KDE 6.11 runtime: the files inside that sandbox

## Tests

`scripts/check-bindings.sh` runs [`tests/bindings/conformance.py`](../tests/bindings/conformance.py) against the released library. It is the same for every language: a small program per binding takes calls and gives answers. It checks

- that the binding has every function of `icereport.h`;
- every `validate` and `prepare` vector, byte for byte;
- the way from consent to receipt, the browser link, and the refusals;
- the documents in [`examples/apps`](../examples/apps), which IceBreaker and IceFin copy, in every category;
- the collector on the pretend computers of [`collect.json`](../tests/bindings/collect.json), and that each field opens only its own files;
- that icereport keeps every collected value, also those of the computer the test runs on, which it never prints.

The C++ program runs under the address sanitizer, which also finds what isn't freed. The Kotlin one runs on Java 21 with the Kotlin and JNA versions IceBreaker ships, and counts what the library gave out and got back.
