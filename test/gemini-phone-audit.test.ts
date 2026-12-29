import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalJson, deepFreeze, parseStrictJson } from "../src/canonical.ts";
import { generateTestKey } from "../src/keys.ts";
import { FileAuthorityStore, policyStateShapeProblem } from "../src/store.ts";
import { FileAutonomousStore } from "../src/autonomous.ts";
import { fixture, EVAL } from "./fixture.ts";

/** Gemini phone-audit findings applied in v0.7.2. One named regression
 * per finding; each pins the fail-closed behaviour, not just the fix. */

const tmp = (prefix: string) => mkdtempSync(join(tmpdir(), prefix));
const deadPid = () => spawnSync(process.execPath, ["-e", ""]).pid!;

test("phone-audit parseStrictJson: unsafe integers refused, safe boundary allowed", () => {
  assert.throws(() => parseStrictJson('{"a":9007199254740993}'), /unsafe integer/);
  assert.throws(() => parseStrictJson('{"a":9007199254740992}'), /unsafe integer/);
  assert.throws(() => parseStrictJson('{"a":-9007199254740993}'), /unsafe integer/);
  assert.throws(() => parseStrictJson('[123456789012345678901234567890]'), /unsafe integer/);
  assert.deepEqual(parseStrictJson('{"a":9007199254740991,"b":-9007199254740991}'),
    { a: 9007199254740991, b: -9007199254740991 });
});

test("phone-audit parseStrictJson: -0 refused, 0 allowed", () => {
  assert.throws(() => parseStrictJson('{"a":-0}'), /-0 refused/);
  assert.throws(() => parseStrictJson('[-0]'), /-0 refused/);
  assert.deepEqual(parseStrictJson('{"a":0}'), { a: 0 });
});

test("phone-audit parseStrictJson: DEL 0x7f refused raw and escaped; canonical too", () => {
  assert.throws(() => parseStrictJson('{"a":"x\u007fy"}'), /DEL/);
  assert.throws(() => parseStrictJson('{"a":"x\\u007fy"}'), /DEL/);
  assert.throws(() => parseStrictJson('{"x\u007f":1}'), /DEL/);
  assert.throws(() => canonicalJson({ a: "x\u007fy" }), /DEL/);
});

test("phone-audit parseStrictJson: __proto__ keys refused at any depth, incl. escaped", () => {
  assert.throws(() => parseStrictJson('{"__proto__":{"polluted":true}}'), /__proto__/);
  assert.throws(() => parseStrictJson('{"a":[{"__proto__":1}]}'), /__proto__/);
  assert.throws(() => parseStrictJson('{"\\u005f\\u005fproto\\u005f\\u005f":1}'), /__proto__/);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("phone-audit parseStrictJson: sticky regex, no quadratic slice-per-literal CPU", () => {
  // Behavioural: 100k literals parse fast (the old raw.slice(i) per
  // literal copied the remainder every time: O(n^2) bytes).
  const raw = `[${Array.from({ length: 100_000 }, (_, i) => i % 1000).join(",")}]`;
  const t0 = Date.now();
  const parsed = parseStrictJson(raw) as number[];
  assert.equal(parsed.length, 100_000);
  assert.ok(Date.now() - t0 < 5000, `strict parse too slow: ${Date.now() - t0}ms`);
  // Source pin: sticky anchored regex, no remainder slicing in intake.
  const src = readFileSync(new URL("../src/canonical.ts", import.meta.url), "utf8");
  assert.match(src, /LITERAL_RE = .*\/y;/);
  assert.doesNotMatch(src, /exec\(raw\.slice\(i\)\)/);
});

test("phone-audit deepFreeze: shallow-frozen parent still freezes nested (v0.7.2 regression)", () => {
  const inner = { count: 1, list: [{ x: 1 }] };
  const outer = Object.freeze({ inner }); // shallow: inner still mutable
  assert.equal(Object.isFrozen(outer), true);
  assert.equal(Object.isFrozen(inner), false);
  deepFreeze(outer);
  assert.equal(Object.isFrozen(inner), true);
  assert.equal(Object.isFrozen(inner.list), true);
  assert.equal(Object.isFrozen(inner.list[0]), true);
  assert.throws(() => { (inner as { count: number }).count = 2; }, TypeError);
  // Cycle-safe and getter-safe.
  const cyc: Record<string, unknown> = { a: 1 };
  cyc.self = cyc;
  deepFreeze(cyc);
  assert.equal(Object.isFrozen(cyc), true);
  let getterRan = false;
  const hostile = {};
  Object.defineProperty(hostile, "boom", { enumerable: true,
    get() { getterRan = true; throw new Error("getter"); } });
  // Accessor refused fail-closed, getter never invoked (v0.7.2 GH
  // semantics; the phone build silently skipped it — regression).
  assert.throws(() => deepFreeze(hostile), /accessor property refused/);
  assert.equal(getterRan, false);
});

test("phone-audit deepFreeze: gate receipts nested stateSnapshot/effects are frozen", () => {
  const f = fixture();
  const p = f.pay("2000000");
  f.gate.evaluate(p, f.present(p, 2));
  const r = f.gate.receipts[f.gate.receipts.length - 1];
  assert.equal(Object.isFrozen(r), true);
  assert.equal(Object.isFrozen(r.stateSnapshot), true);
  assert.equal(Object.isFrozen(r.effectiveEffects), true);
  assert.equal(Object.isFrozen(r.evidenceHashes), true);
});

test("phone-audit FileAuthorityStore lock: live-owner lock never stolen, dead-owner recovers", () => {
  const dir = tmp("neuron-phone-lock-");
  const path = join(dir, "state.json");
  const store = new FileAuthorityStore(path, { lockTimeoutMs: 250, staleLockMs: 10 });
  store.transact("h", (s) => { s.paused = true; });
  const before = readFileSync(path, "utf8");
  // Slow LIVE holder (own pid, ancient mtime): age alone must not steal.
  writeFileSync(`${path}.lock`, `${process.pid}:slow-holder`);
  const old = new Date(Date.now() - 600_000);
  utimesSync(`${path}.lock`, old, old);
  assert.throws(() => store.transact("h", (s) => { s.paused = false; }),
    /lock timeout.*fail closed/);
  assert.equal(readFileSync(path, "utf8"), before);
  // Dead owner: crashed holder's lock recovers immediately.
  writeFileSync(`${path}.lock`, `${deadPid()}:crashed-holder`);
  utimesSync(`${path}.lock`, old, old);
  const store2 = new FileAuthorityStore(path, { lockTimeoutMs: 2000, staleLockMs: 10 });
  store2.transact("h", (s) => { s.paused = false; });
  assert.equal(store2.snapshot("h").paused, false);
});

test("phone-audit FileAuthorityStore loadedRaw CAS: mid-transaction change aborts, other writer preserved", () => {
  const dir = tmp("neuron-phone-cas-");
  const path = join(dir, "state.json");
  const store = new FileAuthorityStore(path, {});
  store.transact("h", (s) => { s.paused = true; });
  const external = JSON.stringify({ v: 1, states: { h: { paused: false, calls: ["external"] } } });
  assert.throws(() => store.transact("h", (s) => {
    s.paused = false; s.calls = [];
    writeFileSync(path, external); // concurrent commit lands mid-transaction
  }), /changed mid-transaction/);
  assert.equal(readFileSync(path, "utf8"), external, "external commit not rolled back");
  assert.deepEqual(store.snapshot("h").calls, ["external"]);
});

test("phone-audit strictKeys state envelopes: extra/half-signed/bad-hex refused in both stores", () => {
  const dir = tmp("neuron-phone-env-");
  const stateKey = generateTestKey("TEST phone state");
  // Authority store, signed.
  const aPath = join(dir, "authority.json");
  const a = new FileAuthorityStore(aPath, { stateKey });
  a.transact("h", (s) => { s.paused = true; });
  const aEnv = JSON.parse(readFileSync(aPath, "utf8"));
  writeFileSync(aPath, JSON.stringify({ ...aEnv, evil: 1 }));
  assert.throws(() => a.snapshot("h"), /unknown field "evil"/);
  writeFileSync(aPath, JSON.stringify({ v: 1, states: {}, signerPublicKeyHex: stateKey.publicKeyHex }));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /half-signed/);
  writeFileSync(aPath, JSON.stringify({ v: 1, states: {},
    signerPublicKeyHex: stateKey.publicKeyHex, signatureHex: "zz" }));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /signatureHex must be hex128/);
  writeFileSync(aPath, JSON.stringify({ v: 1, states: [],
    signerPublicKeyHex: "nope", signatureHex: "0".repeat(128) }));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /legacy|shape refused/);
  // Autonomous store, signed.
  const bPath = join(dir, "auto.json");
  const b = new FileAutonomousStore(bPath, { stateKey });
  b.transact("k", () => ({ result: 1,
    next: { v: 1 as const, counter: 1, state: { counter: 1 } as never } }));
  const bEnv = JSON.parse(readFileSync(bPath, "utf8"));
  writeFileSync(bPath, JSON.stringify({ ...bEnv, evil: 1 }));
  assert.throws(() => b.snapshot("k"), /unknown field "evil"/);
  writeFileSync(bPath, JSON.stringify({ v: 1, partitions: {}, signatureHex: "0".repeat(128) }));
  assert.throws(() => new FileAutonomousStore(bPath, {}).snapshot("k"), /half-signed/);
  writeFileSync(bPath, JSON.stringify({ v: 1, partitions: {},
    signerPublicKeyHex: stateKey.publicKeyHex, signatureHex: "abcd" }));
  assert.throws(() => new FileAutonomousStore(bPath, {}).snapshot("k"), /signatureHex must be hex128/);
});

test("phone-audit legacy unsigned shape validation: malformed refused, valid legacy loads", () => {
  const dir = tmp("neuron-phone-legacy-");
  const aPath = join(dir, "authority.json");
  // Bare array / scalar legacy shapes refused (were returned as-is).
  writeFileSync(aPath, JSON.stringify([{ paused: true }]));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /legacy unsigned state shape refused/);
  writeFileSync(aPath, JSON.stringify("fresh authority please"));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /legacy unsigned state shape refused/);
  // Malformed partition inside a legacy map refused.
  writeFileSync(aPath, JSON.stringify({ h: { paused: "yes" } }));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /legacy unsigned state.*paused/);
  writeFileSync(aPath, JSON.stringify({ h: { evilField: 1 } }));
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /unknown field/);
  // Valid legacy map still loads (unsigned = host trust, labelled).
  writeFileSync(aPath, JSON.stringify({ h: { paused: true, calls: ["c1"] } }));
  const snap = new FileAuthorityStore(aPath, {}).snapshot("h");
  assert.equal(snap.paused, true);
  assert.deepEqual(snap.calls, ["c1"]);
  // Autonomous unsigned partitions: strict entry shape + counter binding.
  const bPath = join(dir, "auto.json");
  writeFileSync(bPath, JSON.stringify({ v: 1, partitions: { k: { v: 1, counter: 2, state: { counter: 1 } } } }));
  assert.throws(() => new FileAutonomousStore(bPath, {}).snapshot("k"), /shape refused/);
  writeFileSync(bPath, JSON.stringify({ v: 1, partitions: { k: { v: 1, counter: 1, state: { counter: 1 }, evil: 1 } } }));
  assert.throws(() => new FileAutonomousStore(bPath, {}).snapshot("k"), /shape refused/);
  writeFileSync(bPath, JSON.stringify({ v: 1, partitions: { k: { v: 1, counter: 1, state: { counter: 1 } } } }));
  assert.equal(new FileAutonomousStore(bPath, {}).snapshot("k")?.counter, 1);
});

test("phone-audit signatureHex isHex128: genesis/pending-clock-recovery/state strict schema", () => {
  const hex64 = "a".repeat(64);
  assert.match(policyStateShapeProblem({ genesis: {
    policyHash: hex64, checkerPublicKeyHex: hex64, signatureHex: "x", at: 1 } }) ?? "",
    /genesis marker malformed/);
  assert.equal(policyStateShapeProblem({ genesis: {
    policyHash: hex64, checkerPublicKeyHex: hex64,
    signatureHex: "b".repeat(128), at: 1 } }), null);
  assert.match(policyStateShapeProblem({ genesis: {
    policyHash: hex64, checkerPublicKeyHex: hex64,
    signatureHex: "b".repeat(128), at: 1, evil: 1 } }) ?? "", /strict schema/);
  assert.match(policyStateShapeProblem({ pendingClockRecovery: {
    doc: {}, signer: "issuer", publicKeyHex: hex64, signatureHex: "short",
    domain: "d" } }) ?? "", /pendingClockRecovery malformed/);
  assert.match(policyStateShapeProblem({ unknownField: 1 }) ?? "", /unknown field/);
  assert.match(policyStateShapeProblem({ spendEvents: [
    { action: "pay_tool", amount: "1.5", at: 1, callKey: "c" }] }) ?? "",
    /spendEvents malformed/);
});

test("phone-audit fsync: both stores fsync tmp file and parent dir around rename", () => {
  // Source pin (fsync itself is not observable from JS): the shared
  // helpers fsync the tmp fd before rename and the directory after,
  // and both stores route commits through them.
  const storeSrc = readFileSync(new URL("../src/store.ts", import.meta.url), "utf8");
  const autoSrc = readFileSync(new URL("../src/autonomous.ts", import.meta.url), "utf8");
  assert.match(storeSrc, /writeFileSync\(fd, body\); fsyncSync\(fd\)/);
  assert.match(storeSrc, /openSync\(dirname\(filePath\), "r"\)[\s\S]*?fsyncSync\(fd\)/);
  for (const src of [storeSrc, autoSrc]) {
    assert.match(src, /writeTmpFileFsync\(tmp, body\)/);
    assert.match(src, /renameSync\(tmp, this\.#path\);\s*\n\s*fsyncParentDir\(this\.#path\)/);
  }
  // Behavioural: commits land, no tmp litter remains.
  const dir = tmp("neuron-phone-fsync-");
  const aPath = join(dir, "authority.json");
  new FileAuthorityStore(aPath, {}).transact("h", (s) => { s.paused = true; });
  const bPath = join(dir, "auto.json");
  new FileAutonomousStore(bPath, {}).transact("k", () => ({ result: 1,
    next: { v: 1 as const, counter: 1, state: { counter: 1 } as never } }));
  assert.equal(new FileAuthorityStore(aPath, {}).snapshot("h").paused, true);
  assert.equal(new FileAutonomousStore(bPath, {}).snapshot("k")?.counter, 1);
  assert.deepEqual(readdirSync(dir).filter((f) => f.includes(".tmp-")), []);
});

test("phone-audit offline-guard: Socket/tls/dgram/http2/dns.promises/WebSocket/child_process blocked", () => {
  const guard = fileURLToPath(new URL("../scripts/offline-guard.mjs", import.meta.url));
  const script = `
    const out = [];
    const t = (name, fn) => { try { fn(); out.push(name + ":NOT-BLOCKED"); }
      catch (e) { out.push(name + ":" + (/offline-guard/.test(e.message) ? "blocked" : e.message)); } };
    const net = (await import("node:net")).default;
    t("net.connect", () => net.connect(80, "127.0.0.1"));
    t("net.Socket.connect", () => new net.Socket().connect(80, "127.0.0.1"));
    const tls = (await import("node:tls")).default;
    t("tls.connect", () => tls.connect(443, "example.com"));
    const dgram = (await import("node:dgram")).default;
    t("dgram.createSocket", () => dgram.createSocket("udp4"));
    const http2 = (await import("node:http2")).default;
    t("http2.connect", () => http2.connect("https://example.com"));
    const dns = (await import("node:dns")).default;
    t("dns.lookup", () => dns.lookup("example.com", () => {}));
    t("dns.promises.lookup", () => dns.promises.lookup("example.com"));
    t("dns.promises.resolve4", () => dns.promises.resolve4("example.com"));
    t("WebSocket", () => new WebSocket("ws://127.0.0.1"));
    t("fetch", () => fetch("https://example.com"));
    const cp = (await import("node:child_process")).default;
    t("child_process.spawn", () => cp.spawn("echo", ["hi"]));
    t("child_process.exec", () => cp.exec("echo hi"));
    t("child_process.execFile", () => cp.execFile("echo", ["hi"]));
    t("child_process.fork", () => cp.fork("x.mjs"));
    // env stripped / fake NODE_OPTIONS: guard is forced into the child,
    // so the child runs but its own connect is blocked.
    const strip = cp.spawnSync(process.execPath,
      ["-e", "try{require('node:net').connect(9,'127.0.0.1');console.log('NOT-BLOCKED')}catch(e){console.log('blocked')}"],
      { encoding: "utf8", env: {} });
    out.push("child_process.spawnSync-env-strip:" +
      (strip.stdout.includes("blocked") && !strip.stdout.includes("NOT") ? "blocked" : strip.stdout));
    const fake = cp.spawnSync(process.execPath,
      ["-e", "try{require('node:net').connect(9,'127.0.0.1');console.log('NOT-BLOCKED')}catch(e){console.log('blocked')}"],
      { encoding: "utf8", env: { ...process.env, NODE_OPTIONS: "--max-old-space-size=512 # offline-guard" } });
    out.push("child_process.spawnSync-fake-node-options:" +
      (fake.stdout.includes("blocked") && !fake.stdout.includes("NOT") ? "blocked" : fake.stdout));
    t("child_process.spawnSync-shell", () =>
      cp.spawnSync(process.execPath, ["; echo SHELL_PWNED"], { shell: true, encoding: "utf8" }));
    t("child_process.spawnSync-inspect", () =>
      cp.spawnSync(process.execPath, ["--inspect=127.0.0.1:0", "-e", ""], { encoding: "utf8" }));
    t("dns.Resolver.resolve4", () => new dns.Resolver().resolve4("example.com", () => {}));
    t("dns.promises.Resolver.resolve4", () => new dns.promises.Resolver().resolve4("example.com"));
    const wt = (await import("node:worker_threads")).default;
    t("worker_threads.Worker", () => new wt.Worker("console.log(1)", { eval: true }));
    const ok = cp.spawnSync(process.execPath, ["-e", "console.log(7)"], { encoding: "utf8" });
    out.push("child_process.spawnSync-node:" + (ok.stdout.trim() === "7" ? "allowed" : "broken"));
    console.log(out.join("\\n"));
  `;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8",
    env: { ...process.env, NODE_OPTIONS: `--import ${pathToFileURL(guard).href}` },
  });
  assert.equal(run.status, 0, run.stderr);
  for (const name of ["net.connect", "net.Socket.connect", "tls.connect",
    "dgram.createSocket", "http2.connect", "dns.lookup", "dns.promises.lookup",
    "dns.promises.resolve4", "WebSocket", "fetch", "child_process.spawn",
    "child_process.exec", "child_process.execFile", "child_process.fork",
    "child_process.spawnSync-env-strip", "child_process.spawnSync-fake-node-options",
    "child_process.spawnSync-shell", "child_process.spawnSync-inspect",
    "dns.Resolver.resolve4", "dns.promises.Resolver.resolve4",
    "worker_threads.Worker"])
    assert.ok(run.stdout.includes(`${name}:blocked`), `${name} not blocked:\n${run.stdout}`);
  assert.ok(run.stdout.includes("child_process.spawnSync-node:allowed"), run.stdout);
});

test("phone-audit helper getters fail closed: receipts/allowanceHashFor/spendEventsSnapshot throw on corrupt store", () => {
  const dir = tmp("neuron-phone-helpers-");
  const path = join(dir, "state.json");
  const stateKey = generateTestKey("TEST phone helpers");
  const store = new FileAuthorityStore(path, { stateKey });
  const f = fixture({}, { store, now: () => EVAL });
  assert.equal(f.gate.evaluate(f.read(), { capabilityChain: f.chain }).verdict, "allow");
  assert.ok(f.gate.receipts.length >= 1);
  assert.match(f.gate.allowanceHashFor("pay_tool"), /^[0-9a-f]{64}$/);
  assert.ok(Array.isArray(f.gate.spendEventsSnapshot()));
  // Corrupt the signed state file: helpers must throw, never return
  // [] / zero-hash empty defaults that present a wiped store as fresh.
  writeFileSync(path, '{"v":1,"states":{},"evil":true}');
  assert.throws(() => f.gate.receipts, /receipts unavailable.*fail closed/);
  assert.throws(() => f.gate.allowanceHashFor("pay_tool"),
    /allowanceHashFor unavailable.*fail closed/);
  assert.throws(() => f.gate.spendEventsSnapshot(),
    /spendEventsSnapshot unavailable.*fail closed/);
});

test("phone-audit CI byte equality: docs/ci-workflow.yml identical to .github/workflows/ci.yml", (t) => {
  const docs = new URL("../docs/ci-workflow.yml", import.meta.url);
  const live = new URL("../.github/workflows/ci.yml", import.meta.url);
  if (!existsSync(live)) { t.skip(".github/workflows/ci.yml not present"); return; }
  assert.ok(readFileSync(docs).equals(readFileSync(live)),
    "docs CI copy and .github workflow diverged");
});

test("reverse-audit phone fixes: empty existing state file refused in both stores, unsigned too", () => {
  const dir = tmp("neuron-phone-empty-");
  const aPath = join(dir, "authority.json");
  writeFileSync(aPath, "");
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /empty.*truncated/);
  writeFileSync(aPath, "  \n");
  assert.throws(() => new FileAuthorityStore(aPath, {}).snapshot("h"), /empty.*truncated/);
  const bPath = join(dir, "auto.json");
  writeFileSync(bPath, "");
  assert.throws(() => new FileAutonomousStore(bPath, {}).snapshot("k"), /empty.*truncated/);
  // Absent file is still fresh.
  assert.equal(new FileAuthorityStore(join(dir, "absent.json"), {}).snapshot("h").paused, false);
});

test("reverse-audit phone fixes: strictKeys refuses symbol and non-enumerable hidden fields", () => {
  assert.match(policyStateShapeProblem({ paused: true, [Symbol("x")]: 1 }) ?? "",
    /unknown field/);
  const o: Record<string, unknown> = {};
  Object.defineProperty(o, "paused", { value: true, enumerable: false });
  assert.match(policyStateShapeProblem(o) ?? "", /hidden non-enumerable/);
});

test("reverse-audit phone fixes: parseStrictJson node bound refuses intake flood", () => {
  const raw = `[${"0,".repeat(1_000_001)}0]`;
  assert.throws(() => parseStrictJson(raw), /too many nodes/);
});
