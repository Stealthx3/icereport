// SPDX-License-Identifier: MIT OR Apache-2.0
// One test for both WebAssembly builds: node run.mjs browser|component (scripts/check-wasm.sh).
// Prints what examples/c/report.c prints, for the same report, so the bindings can be compared.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = new URL("../../../", import.meta.url);
const read = (path) => readFileSync(new URL(path, root), "utf8");

/** The build's API, and the errors of something it threw. */
async function load(build) {
  if (build === "browser") {
    const api = await import(new URL("target/wasm/browser/icereport.js", root));
    const wasm = readFileSync(new URL("target/wasm/browser/icereport_bg.wasm", root));
    await api.default({ module_or_path: wasm });
    return [api, (e) => JSON.parse(e.message).errors];
  }
  assert.equal(build, "component");
  const { api } = await import(new URL("target/wasm/component/js/icereport.js", root));
  return [api, (e) => e.payload];
}
const [api, errorsOf] = await load(process.argv[2]);

/** RFC 8785 for what the outputs hold: JavaScript's own number, string and key order. */
function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  const members = Object.keys(v).sort();
  return `{${members.map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
}

/** What `f` returned, or its errors, as canonical JSON. */
function outcome(f) {
  try {
    return f();
  } catch (e) {
    const errors = errorsOf(e);
    assert.ok(Array.isArray(errors) && errors.length > 0, String(e));
    return canonical({ errors: errors.map(({ code, path }) => ({ code, path })) });
  }
}
const refused = (code, f) => {
  const out = outcome(f);
  assert.ok(out.includes(`"code":"${code}"`), `${code}: ${out}`);
  return out;
};

// The conformance vectors, byte for byte.
function vectors(kind, run) {
  const files = readdirSync(fileURLToPath(new URL(`spec/vectors/${kind}/`, root)));
  assert.ok(files.length > 0);
  for (const file of files) {
    const v = JSON.parse(read(`spec/vectors/${kind}/${file}`));
    const { output, errors } = v.expect;
    const want = output ? canonical(Object.values(output)[0]) : canonical({ errors });
    assert.equal(outcome(() => run(v)), want, v.id);
  }
}
vectors("validate", ({ input }) =>
  api.validate(input.request_text ?? JSON.stringify(input.request)),
);
vectors("prepare", ({ input, fixed }) => {
  const key = Uint8Array.from(Buffer.from(fixed.report_key, "hex"));
  return api.Draft.prepare(JSON.stringify(input), key).json();
});

// The report of examples/c/report.c.
const key = (first) => Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? first : 0));
const request = {
  schema: "icereport.request/1",
  category: "crash",
  fields: [{ id: "user.description", purpose: "what the user saw" }],
};
const packs = { rule_packs: ["strategy-a@0.1.0"], region: "DE" };
const values = { "user.description": "Mail to dana.lee@example.com failed" };

const draft = api.Draft.prepare(JSON.stringify({ request, values }), key(1));
const config = { owner: "example-org", repo: "example-app", mode: "token" };
const github = api.Connector.create("github", JSON.stringify(config));
console.log(`preview: ${draft.json()}`);
assert.equal(draft.notes(undefined), "{}");
const notice = api.notice(
  github,
  JSON.stringify({
    request,
    ...packs,
    app: "Example",
    destination: "GitHub",
    controller: "Example Org",
    contact: "privacy@example.com",
    basis: "consent",
  }),
);
console.log(`notice: ${notice}`);

const keys = new api.Keys();
keys.add("host-1", key(2));
const ledger = api.Ledger.load(undefined);
const claims = {
  schema: "icereport.token/1",
  kid: "host-1",
  nonce: "00112233445566778899aabbccddeeff",
  issued_at: "2026-12-27T10:00:00.000Z",
  expires_at: "2026-12-27T10:10:00.000Z",
  scope: "report",
  draft: draft.digest(),
  category: "crash",
  classes: ["S2"],
  basis: "consent",
  capture: { method: "user_action", preview: true },
  notice: JSON.parse(notice).digest,
  // Where the notice said the report goes. Left out until the notice has it (pull request 30).
  destination: JSON.parse(notice).notice.destination_id,
  profile: { packs: packs.rule_packs, region: "DE" },
  separate: ["cross_border", "public_destination"],
  subject: { child: false, parental_consent: false },
};
const context = JSON.stringify({
  ...packs,
  signals: [],
  now: "2026-12-27T10:01:00.000Z",
  receipt_id: "01j9zq4v7e3k8m2n5p6r7s8t9v",
  notice: claims.notice,
});
const submit = (token, l = ledger) => api.submit(draft, token, l, keys, context, github);

refused("CONSENT_TOKEN_MISSING", () => submit(undefined));
const token = api.grant(ledger, keys, JSON.stringify(claims));
refused("CONSENT_SIGNATURE", () => submit(token.replace("10:10:00", "10:11:00")));
const plan = submit(token);
assert.ok(plan.decision().includes('"fields":["user.description"]'));
console.log(`the same token again: ${refused("CONSENT_REPLAYED", () => submit(token))}`);
console.log(`ledger: ${ledger.json()}`);

const step = plan.step();
console.log(step);
refused("RESPONSE_STATUS", () => plan.respond(502, ""));
assert.equal(plan.step(), step);
const url = "https://github.com/example-org/example-app/issues/42";
const sent = plan.respond(201, JSON.stringify({ number: 42, html_url: url }));
console.log(sent);
refused("API_STATE", () => plan.respond(201, "{}"));
const withdrawal = github.withdraw(JSON.stringify(JSON.parse(sent).receipt));
assert.equal(JSON.parse(withdrawal).request.method, "PATCH");

// The stored ledger loads again and still refuses the token; a withdrawn consent is refused.
refused("CONSENT_REPLAYED", () => submit(token, api.Ledger.load(ledger.json())));
const fresh = api.Ledger.load(undefined);
const other = api.grant(fresh, keys, JSON.stringify(claims));
fresh.withdraw("*", "2026-12-27T10:00:30.000Z");
refused("CONSENT_WITHDRAWN", () => submit(other, fresh));

// Bad arguments are errors.
refused("API_INPUT", () => api.Draft.prepare("{}", key(1).subarray(0, 31)));
refused("API_INPUT", () => keys.add("host-2", key(1).subarray(0, 31)));
// Buffers nobody filled with random bytes.
const unfilled = (path) => JSON.stringify({ errors: [{ code: "API_INPUT", path }] });
const zero = new Uint8Array(32);
assert.equal(refused("API_INPUT", () => api.Draft.prepare("{}", zero)), unfilled("/report_key"));
assert.equal(refused("API_INPUT", () => keys.add("host-2", zero)), unfilled("/key"));
const silent = JSON.stringify({ ...JSON.parse(context), notice: undefined });
const unsaid = () => api.submit(draft, token, ledger, keys, silent, github);
assert.equal(refused("API_INPUT", unsaid), '{"errors":[{"code":"API_INPUT","path":"/notice"}]}');
try {
  api.signals("[1,]");
  assert.fail("accepted");
} catch (e) {
  const [{ code, path, offset }] = errorsOf(e);
  assert.deepEqual([code, path, offset], ["API_JSON", "/switches", 3]);
}
assert.equal(api.version(), "0.0.0");
