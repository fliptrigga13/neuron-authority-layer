/** Offline tests for tester-pack logic. No network, no subprocess
 * demos: pure gate/assert/summary functions only. */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  nodeGate, missingLines, hasFailureMarker, summarize, parseTestCounts,
  classifyDevnetProblems, redactPaths,
} from "../scripts/tester-pack.ts";

test("tester-pack node gate: 22.18 floor, newer majors pass", () => {
  assert.equal(nodeGate("v22.18.0"), null);
  assert.equal(nodeGate("v22.19.1"), null);
  assert.equal(nodeGate("v24.22.1"), null);
  assert.match(nodeGate("v22.17.9")!, /cannot start this pack/);
  assert.match(nodeGate("v20.11.0")!, /22\.18\+ within the 22 line, or 23\.6\+/);
  assert.match(nodeGate("v23.2.0")!, /cannot start this pack/);
  assert.equal(nodeGate("v23.6.0"), null);
  assert.match(nodeGate("garbage")!, /cannot read/);
});

test("tester-pack missingLines: every needle must appear", () => {
  assert.deepEqual(missingLines("a b c", ["a", "c"]), []);
  assert.deepEqual(missingLines("a b c", ["a", "z", "y"]), ["z", "y"]);
  assert.deepEqual(missingLines("", ["x"]), ["x"]);
});

test("tester-pack failure marker: error at exit 0 is not green", () => {
  assert.equal(hasFailureMarker("all good\napprove: EXECUTED\n"), false);
  assert.equal(hasFailureMarker("ERROR something broke"), true);
  assert.equal(hasFailureMarker("ok\nError: boom"), true);
  assert.equal(hasFailureMarker("offline-guard: fetch blocked (tests must be offline)"), true);
  assert.equal(hasFailureMarker("not ok 3 - a test"), true);
  // Verdict words are not failure markers.
  assert.equal(hasFailureMarker("-> REFUSE tier=2 certificate_replay"), false);
});

test("tester-pack summarize: FAIL exits nonzero, SKIP does not", () => {
  const ok = summarize([
    { name: "a", status: "PASS", detail: "" },
    { name: "b", status: "SKIP", detail: "" },
  ]);
  assert.equal(ok.exitCode, 0);
  assert.equal(ok.line, "tester-pack: 1 PASS, 0 FAIL, 1 SKIP");
  const bad = summarize([
    { name: "a", status: "PASS", detail: "" },
    { name: "b", status: "FAIL", detail: "" },
  ]);
  assert.equal(bad.exitCode, 1);
  assert.equal(bad.line, "tester-pack: 1 PASS, 1 FAIL, 0 SKIP");
});

test("tester-pack parseTestCounts: summary lines only, names cannot forge", () => {
  const out = "✔ pass 2 round holds\nℹ tests 293\nℹ pass 292\nℹ fail 0\nℹ skipped 1\n";
  assert.deepEqual(parseTestCounts(out),
    { tests: "293", pass: "292", fail: "0", skipped: "1",
      cancelled: null, todo: null });
  assert.deepEqual(parseTestCounts("no summary here"),
    { tests: null, pass: null, fail: null, skipped: null,
      cancelled: null, todo: null });
  // Glyph forgery mid-line and early fake summary lose to the real one.
  const forged = "x ℹ pass 999\nℹ pass 999\nℹ tests 5\nℹ pass 5\n" +
    "ℹ fail 0\nℹ skipped 0\nℹ cancelled 0\nℹ todo 0\n";
  assert.equal(parseTestCounts(forged).pass, "5");
});

test("tester-pack devnet classifier: content FAILs, network SKIPs", () => {
  const content = [
    "transaction meta.err is set (failed on chain)",
    "transaction carries inner instructions (not a plain memo anchor)",
    "transaction base64 is non-canonical",
    "second account key is not the Memo program",
    "payer and memo program keys collide",
    "memo instruction must carry exactly one account",
    "transaction slot malformed (RPC-reported)",
    "transaction blockTime missing (RPC-reported)",
    "transaction blockTime predates pin issuedAt (RPC-reported)",
    "signature must be base58 64 bytes",
    "memo payload does not match the pin (pinHash/policy/envelope/count/head/seq)",
    "transaction payer does not match expected payer",
    "Ed25519 signature does not verify over wire message for payer key",
    "wire tx must carry exactly one signature",
    "some problem string nobody listed yet",
  ];
  for (const c of content) assert.equal(classifyDevnetProblems([c]), "FAIL", c);
  const network = [
    "devnet RPC getTransaction HTTP 503",
    "devnet RPC getTransaction error: rate limited",
    "devnet RPC getGenesisHash malformed response",
    "RPC genesis hash is not Solana devnet; refusing (endpoint identity check)",
    "transaction not found on devnet (not finalized or wrong cluster)",
    "TypeError: fetch failed",
    "The operation was aborted due to timeout",
  ];
  for (const n of network) assert.equal(classifyDevnetProblems([n]), "SKIP", n);
  // Mixed: one content problem poisons the SKIP.
  assert.equal(classifyDevnetProblems(
    ["devnet RPC getTransaction HTTP 503", content[0]]), "FAIL");
  assert.equal(classifyDevnetProblems([]), "FAIL");
});

test("tester-pack redactPaths: home paths never reach the summary", () => {
  assert.equal(
    redactPaths("Error: Cannot find module /home/alice/repo/src/cli.ts"),
    "Error: Cannot find module <path>");
  assert.equal(redactPaths("at C:\\Users\\alice\\repo\\x.ts:1"),
    "at <path>");
  assert.equal(redactPaths("plain verdict line"), "plain verdict line");
});
