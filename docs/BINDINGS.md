# Language bindings and platform collectors

Bindings are thin: documents go in and come out as JSON text, and what each call means is written in [`icereport.h`](../include/icereport.h) and [C-ABI.md](C-ABI.md). Why they look like this: [BINDINGS-DESIGN.md](BINDINGS-DESIGN.md).

| Language | Binding | Collector |
| --- | --- | --- |
| C++17 | [`icereport.hpp`](../include/icereport.hpp) | [`icereport_platform.hpp`](../include/icereport_platform.hpp) |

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

The binding adds three error codes of its own:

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
| `device.model` | The vendor's first word, then the product name. Left out when the vendor is a placeholder such as "To Be Filled By O.E.M." |
| `hw.cpu` | AMD and Intel only: vendor first, without "CPU", "Processor", the core count and the clock |
| `hw.cpu_cores` | Logical CPUs |
| `hw.ram` | MiB the system can use. This is a little less than installed, so a computer with 16 GiB is usually in the band `8-16GiB` |
| `hw.gpu` | The vendor, if all graphics cards have the same one |
| `hw.gpu_driver` | NVIDIA's version, if all graphics cards are NVIDIA's |
| `locale.timezone` | The current offset, `UTC±HH:MM` |

**The app adds the rest**, because only it knows: `hw.gpu` with the real name (`icereport::platform::gpu_model` tidies what Vulkan or OpenGL gives), the driver as `name/version` (`mesa/25.0.3`), `display.*` and `locale.language`, `locale.region`. `network.type` isn't collected: no app asks for it yet.

## Tests

`scripts/check-bindings.sh` runs [`tests/bindings/conformance.py`](../tests/bindings/conformance.py) against the released library. It is the same for every language: a small program per binding takes calls and gives answers. It checks

- that the binding has every function of `icereport.h`;
- every `validate` and `prepare` vector, byte for byte;
- the way from consent to receipt, the browser link, and the refusals;
- the collector on the pretend computers of [`collect.json`](../tests/bindings/collect.json), and that each field opens only its own files;
- that icereport keeps every collected value, also those of the computer the test runs on, which it never prints.

The C++ program runs under the address sanitizer, which also finds what isn't freed.
