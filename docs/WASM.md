# The WebAssembly builds

Two builds of one interface, both over `icereport-api`, the functions the C ABI runs. The order of calls, the input documents, the rules for the ledger and the error codes are those of [the C ABI](C-ABI.md).

| Build | For | Interface |
| --- | --- | --- |
| `target/wasm/component/icereport.wasm` | Any host of the component model, such as Wasmtime and other WASI P2 runtimes, or JavaScript through jco | [`wit/icereport.wit`](../crates/icereport-wasm/wit/icereport.wit) |
| `target/wasm/browser/` | Browsers and bundlers, as an ES module | `icereport.d.ts` |

Both are compiled for `wasm32-unknown-unknown`. The component therefore **imports nothing**, not even WASI: the runtime enforces that it reaches no network, file, clock or random source. CI fails if an import appears.

## In the browser

```js
import init, { Draft, Connector, Keys, Ledger, notice, grant, submit } from "./icereport.js";
await init();

const key = crypto.getRandomValues(new Uint8Array(32)); // fresh for every report
const draft = Draft.prepare(JSON.stringify({ request, values }), key);
const github = Connector.create("github", JSON.stringify(config));
// Show draft.json() and notice(github, …); then, once the user agrees:
const token = grant(ledger, keys, JSON.stringify(claims));
const plan = submit(draft, token, ledger, keys, JSON.stringify(context), github);
// Store ledger.json() now, before sending anything. Then execute JSON.parse(plan.step()).request
// and call plan.respond(status, body), until there is a receipt.
```

[`tests/run.mjs`](../crates/icereport-wasm/tests/run.mjs) runs the whole flow. The component has the same names through jco.

**Don't ship the token signing key or a GitHub token to a web page**: anyone who opens it can read them. In a page, use the relay or `url` mode, and mint consent tokens only with a key the page's own user may hold (one generated in that browser, for example). An Electron or Tauri app keeps both in its main process.

## Errors

| | Browser build | Component |
| --- | --- | --- |
| A refused call | Throws an `Error`; its `message` is `{"errors":[{"code","path"}]}`, plus `offset` for `API_JSON` | `err(list<problem>)`; jco throws it as `payload` |
| A bug in icereport | Traps: `WebAssembly.RuntimeError`. Drop the instance, don't call it again | Traps |

`API_NULL`, `API_UTF8` and `API_INTERNAL` don't occur here. The report key's length error is `API_INPUT` at `/report_key`.

## Memory

The library wipes the raw input and the keys it is handed once it has read them. It can't wipe the JavaScript strings they came from, nor a partial copy the glue may leave when it moves a string with non-ASCII text into the module. Call `free()` on `Keys` when done; dropping the whole instance releases its memory.

## Building

`scripts/build-wasm.sh` needs the wasm-bindgen and wasm-tools versions it names. `scripts/check-wasm.sh` builds both, checks their imports and size, and runs one test on each in Node: the `validate` and `prepare` conformance vectors byte for byte, a report from values to receipt, and the gate's refusals. That report must match [`examples/report.expected`](../examples/report.expected), which the C example must match too.
