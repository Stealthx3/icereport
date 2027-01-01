# The WebAssembly builds

Two builds of one interface, both over `icereport-api`, the functions the C ABI runs. The order of calls, the input documents, the rules for the ledger and the error codes are those of [the C ABI](C-ABI.md).

| Build | For | Interface |
| --- | --- | --- |
| `target/wasm/component/icereport.wasm` | JavaScript through jco, where CI runs it. It should run in any other host of the component model, such as Wasmtime and other WASI P2 runtimes | [`icereport.wit`](../crates/icereport-wasm-bindings/wit/icereport.wit) |
| `target/wasm/browser/` | Browsers and bundlers, as an ES module | `icereport.d.ts` |

Both are compiled for `wasm32-unknown-unknown`. The component therefore **imports nothing**, not even WASI: the runtime enforces that it reaches no network, file, clock or random source. CI fails if an import appears.

## In the browser

```js
import init, { Draft, Connector, Keys, Ledger, notice, grant, submit } from "./icereport.js";
await init();

const key = crypto.getRandomValues(new Uint8Array(32)); // fresh for every report
const draft = Draft.prepare(JSON.stringify({ request, values }), key);
const github = Connector.create("github", JSON.stringify(config));
// Show draft.json() and notice(github, …); then, once the user agrees (the claims take the
// notice's digest, and its destination_id as destination):
const token = grant(ledger, keys, JSON.stringify(claims));
const plan = submit(draft, token, ledger, keys, JSON.stringify(context), github);
// Store ledger.json() now, before sending anything. Then, until there is a receipt:
const { method, url, headers, body } = JSON.parse(plan.step()).request;
const answer = await fetch(url, { method, headers, body, redirect: "manual" });
plan.respond(answer.status, await answer.text());
```

**Keep `redirect: "manual"`.** `fetch` follows redirects by default, and that would take the report to an address the user never agreed to. A browser then gives a redirect the status 0, Node the real one; `respond` takes neither for a sent report. The example leaves out two things: a request with `secret` also needs `Authorization: Bearer …`, and for the method `OPEN` (`url` mode) you open `url` in a new tab and then call `plan.respond(0, "")`.

[`tests/run.mjs`](../crates/icereport-wasm/tests/run.mjs) runs the whole flow. The component has the same names through jco.

**Don't ship the token signing key or a GitHub token to a web page**: anyone who opens it can read them. In a page, use the relay or `url` mode, and mint consent tokens only with a key the page's own user may hold (one generated in that browser, for example). An Electron or Tauri app keeps both in its main process.

**In a page, the consent check guards against mistakes, not against hostile scripts.** Every script of the page, a third party's or an injected one included, can read the module's memory (`init()` returns it) with the signing key and any raw text left in it, and can call `grant` itself. Keep scripts you don't trust out of a page that holds reports.

**One tab at a time.** Each tab loads its own copy of the stored ledger. Two tabs would each accept the same token, and the one that stores last would undo the other's withdrawal. Hold one lock while you load, change and store it:

```js
await navigator.locks.request("icereport-ledger", async () => {
  const ledger = Ledger.load(await stored()); // always from storage, never a copy kept from before
  // grant, submit or withdraw
  await store(ledger.json()); // also when submit failed
  ledger.free();
});
```

**Run it in a Worker.** `init()` gives the same instance for as long as the page or Worker lives, so the only way to get rid of one, after a bug or to release its memory, is to end the Worker: `worker.terminate()`. That also keeps the module's memory away from the page's own scripts, though they can still ask the Worker for whatever it offers.

## Errors

| | Browser build | Component |
| --- | --- | --- |
| A refused call | Throws an `Error`; its `message` is `{"errors":[{"code","path"}]}`, plus `offset` for `API_JSON` | `err(list<problem>)`; jco throws it as `payload` |
| A bug in icereport | Traps: `WebAssembly.RuntimeError`. End the Worker and start a new one; don't call the old instance again | Traps. Drop the instance |
| A misused object: used after `free()`, or of the wrong class | Throws an `Error` with plain text, **not** JSON, so `JSON.parse(e.message)` fails on it | jco throws an error without `payload` |

`API_NULL`, `API_UTF8` and `API_INTERNAL` don't occur here. The report key's length error is `API_INPUT` at `/report_key`.

## Memory

The library wipes the raw input and the keys it is handed once it has read them. What stays in the module's memory until it is reused or the instance ends:

- Some working copies of raw text after a successful `prepare()` (the residual of T17 in the [threat model](threat-model.md)).
- The text a call returns and the arguments it only borrows, such as a receipt with its `withdraw_token`.
- A partial copy the glue may leave when it moves a string with non-ASCII text into the module.

It can't wipe the JavaScript strings all of this came from either. Call `free()` on `Keys` when done. To release the rest, end the Worker, or drop the instance in a host that can.

## Building

`scripts/build-wasm.sh` needs the wasm-bindgen and wasm-tools versions it names, and stops at any other. The Rust toolchain and every crate are pinned too (`rust-toolchain.toml`, `Cargo.lock`), so everything that ends up in the two builds is. Not pinned, and only used to test: Node's minor version, what jco itself depends on, and CI's actions beyond their major version. `scripts/check-wasm.sh` builds both, checks their imports and size, and runs one test on each in Node: the `validate` and `prepare` conformance vectors byte for byte, a report from values to receipt, and the gate's refusals. That report must match [`examples/report.expected`](../examples/report.expected), which the C example must match too.
