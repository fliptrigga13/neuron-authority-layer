/** External tester pack: one command, no network by default.
 *
 * Run: node scripts/tester-pack.ts [--full] [--devnet]
 *
 * Default checks run offline under scripts/offline-guard.mjs and
 * assert named verdict lines, never exit code alone. --full adds the
 * whole test suite. --devnet adds a read-only verify of the one
 * published devnet anchor proof; a network/RPC failure there is
 * SKIP/UNKNOWN, never PASS and never a code FAIL. No keys, no
 * wallet, no faucet, nothing written on chain. (--full runs the
 * test suite, which writes its own temp files like any test run.)
 *
 * Synthetic yard prototype. No Neuron affiliation/integration, no
 * mainnet, no money, no production or person-protection claim. */
import { spawnSync } from "node:child_process";
import { readFileSync, readdirSync, realpathSync } from "node:fs";
import { platform, arch } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { verifyDevnetAnchor } from "../src/solana-anchor.ts";

export type CheckStatus = "PASS" | "FAIL" | "SKIP";
export interface CheckResult { name: string; status: CheckStatus; detail: string; }

export const DEVNET_TX =
  "vxPwBXCFVHWc6xdkrf63v42qn9xyCFUdPTJu7Ne2S7zvsTXKYPrj4NxoJkXJdh4UEebPnBA79445fyKWXNaLcgW";
export const DEVNET_SLOT = 537593717;
export const DEVNET_PAYER = "HqH9P6oM6Xwc2oXCZJZuy8wqBY8wPSVijaTfH7zwSzxv";

/** Node 22.18+ within 22, or 23.6+ gate. Returns null when OK, else a plain fix line. */
export function nodeGate(version: string): string | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(version.trim());
  if (!m) return `cannot read Node version "${version}"; install Node 22.18+ within the 22 line, or 23.6+, from nodejs.org`;
  const [major, minor] = [Number(m[1]), Number(m[2])];
  // Type stripping unflagged: 22.18+ and 23.6+. 23.0-23.5 cannot
  // start this .ts entry even though they are "newer than 22".
  if ((major === 22 && minor >= 18) || (major === 23 && minor >= 6) ||
      major >= 24) return null;
  return `Node ${version} cannot start this pack; needs Node 22.18+ within the 22 line, or 23.6+ (nodejs.org), then re-run`;
}

/** Needles missing from output. Every PASS is tied to these strings. */
export function missingLines(output: string,
  needles: (string | RegExp)[]): string[] {
  return needles
    .filter((n) => typeof n === "string" ? !output.includes(n) : !n.test(output))
    .map((n) => String(n));
}

/** False-green guard: an error marker fails the check even at exit 0. */
export function hasFailureMarker(output: string): boolean {
  return /(^|\n)\s*(ERROR\b|\w*Error:|error:|✖|FAIL\b|not ok \d|offline-guard:.*blocked)/.test(output);
}

/** Parse node --test summary counts. Anchored to the summary glyph
 * lines so a test name containing "pass 2" cannot forge the count. */
export function parseTestCounts(out: string): {
  tests: string | null; pass: string | null; fail: string | null;
  skipped: string | null; cancelled: string | null; todo: string | null;
} {
  // Line-anchored, last match wins: a test name or printed line
  // containing the glyph mid-line cannot forge the summary count.
  const grab = (label: string) => {
    const all = [...out.matchAll(
      new RegExp(`^(?:ℹ|#) ${label} (\\d+)\\s*$`, "gm"))];
    return all.length ? all[all.length - 1][1] : null;
  };
  return { tests: grab("tests"), pass: grab("pass"), fail: grab("fail"),
    skipped: grab("skipped"), cancelled: grab("cancelled"), todo: grab("todo") };
}

/** Devnet problems that mean "network weather", reported SKIP.
 * Everything else is a content/on-chain/local failure and FAILs.
 * Fail-closed: an unlisted problem string is a FAIL, never SKIP. */
const DEVNET_NETWORK_PROBLEMS: RegExp[] = [
  /^devnet RPC \S+ HTTP \d+$/,
  /^devnet RPC \S+ error:/,
  /^devnet RPC \S+ malformed response$/,
  /genesis hash is not Solana devnet/,
  /^transaction not found on devnet/,
  /fetch failed|ECONN\w*|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|abort|timed? ?out/i,
];
export function classifyDevnetProblems(problems: string[]): "FAIL" | "SKIP" {
  if (!problems.length) return "FAIL";
  return problems.every((p) =>
    DEVNET_NETWORK_PROBLEMS.some((re) => re.test(p))) ? "SKIP" : "FAIL";
}

/** Strip absolute/home paths so a summary block is safe to paste. */
export function redactPaths(text: string): string {
  return text
    .replace(/[A-Za-z]:\\[^\s"']+/g, "<path>")
    .replace(/(?:\/[\w.@-]+){2,}/g, "<path>")
    .replace(/\/(?:home|Users)\/[^\s"']+/g, "<path>");
}

export function summarize(results: CheckResult[]): { exitCode: number; line: string } {
  const pass = results.filter((r) => r.status === "PASS").length;
  const fail = results.filter((r) => r.status === "FAIL").length;
  const skip = results.filter((r) => r.status === "SKIP").length;
  return {
    exitCode: fail > 0 ? 1 : 0,
    line: `tester-pack: ${pass} PASS, ${fail} FAIL, ${skip} SKIP`,
  };
}

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function runNode(args: string[], offline: boolean): { status: number | null; out: string } {
  const env = { ...process.env, FORCE_COLOR: "0", NO_COLOR: "1" };
  if (offline) {
    env.NODE_OPTIONS =
      `--import ${pathToFileURL(join(root, "scripts", "offline-guard.mjs")).href}`;
  } else delete env.NODE_OPTIONS;
  const r = spawnSync(process.execPath, args, {
    cwd: root, encoding: "utf8", timeout: 300_000, env,
    maxBuffer: 16 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

function asserted(name: string, args: string[],
  needles: (string | RegExp)[]): CheckResult {
  const { status, out } = runNode(args, true);
  const missing = missingLines(out, needles);
  if (status !== 0)
    return { name, status: "FAIL", detail: `exit ${status}; first error line: ${firstError(out)}` };
  if (hasFailureMarker(out))
    return { name, status: "FAIL", detail: `error marker in output at exit 0; first error line: ${firstError(out)}` };
  if (missing.length)
    return { name, status: "FAIL", detail: `missing expected lines: ${missing.join(" | ")}` };
  return { name, status: "PASS", detail: `${needles.length} expected lines asserted, exit 0, offline guard on` };
}

function firstError(out: string): string {
  const line = out.split("\n").find((l) => /error|fail|blocked/i.test(l));
  return redactPaths((line ?? "(none captured)").trim()).slice(0, 200);
}

async function devnetCheck(): Promise<CheckResult> {
  const name = "devnet-anchor-verify (read-only)";
  let proof: { pin: never; checkerPublicKeyHex: string };
  try {
    proof = JSON.parse(
      readFileSync(join(root, "docs", "devnet-anchor-proof.json"), "utf8"));
  } catch (e) {
    // A broken local artifact is a FAIL, never network weather.
    return { name, status: "FAIL",
      detail: `local proof file unreadable: ${redactPaths(String(e)).slice(0, 200)}` };
  }
  try {
    const check = await verifyDevnetAnchor({
      signature: DEVNET_TX, pin: proof.pin,
      checkerPublicKeyHex: proof.checkerPublicKeyHex,
      expectedPayer: DEVNET_PAYER,
      // Hang becomes SKIP/UNKNOWN with a summary, never a hung pack.
      fetchFn: ((url: string, init: object) =>
        fetch(url, { ...init, signal: AbortSignal.timeout(15_000) })) as never,
    });
    if (check.ok && check.slot === DEVNET_SLOT)
      return { name, status: "PASS",
        detail: `finalized slot ${check.slot}, memo and payer match published proof` };
    if (check.ok)
      return { name, status: "FAIL",
        detail: `verify ok but slot ${check.slot} != published ${DEVNET_SLOT}` };
    const status = classifyDevnetProblems(check.problems);
    return { name, status,
      detail: `${status === "SKIP" ? "UNKNOWN (network/RPC/devnet reset?): " : ""}` +
        redactPaths(check.problems.join("; ")).slice(0, 300) };
  } catch (e) {
    const msg = redactPaths(String(e)).slice(0, 200);
    const status = classifyDevnetProblems([msg]);
    return { name, status,
      detail: status === "SKIP"
        ? `UNKNOWN (network/RPC/devnet reset?): ${msg}` : msg };
  }
}

function commitShort(): string {
  try {
    const top = spawnSync("git", ["rev-parse", "--show-toplevel"],
      { cwd: root, encoding: "utf8", timeout: 10_000 });
    // Zip extracted inside some other repo: HEAD there is not this
    // code. Only claim a commit when this folder is the repo root.
    if (top.status !== 0 ||
        realpathSync((top.stdout ?? "").trim()) !== realpathSync(root))
      return "unknown (not a git clone of this repo)";
    const r = spawnSync("git", ["rev-parse", "--short", "HEAD"],
      { cwd: root, encoding: "utf8", timeout: 10_000 });
    const s = (r.stdout ?? "").trim();
    if (r.status !== 0 || !/^[0-9a-f]{4,40}$/.test(s))
      return "unknown (not a git clone of this repo)";
    const dirty = spawnSync("git", ["status", "--porcelain"],
      { cwd: root, encoding: "utf8", timeout: 10_000 });
    return (dirty.stdout ?? "").trim() ? `${s}+dirty` : s;
  } catch { return "unknown (not a git clone of this repo)"; }
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const unknown = argv.filter((a) => a !== "--full" && a !== "--devnet");
  if (unknown.length) {
    console.error(`unknown flag(s): ${unknown.join(" ")}; use --full and/or --devnet`);
    process.exit(2);
  }
  const results: CheckResult[] = [];
  const gate = nodeGate(process.version);
  results.push(gate
    ? { name: "node-version", status: "FAIL", detail: gate }
    : { name: "node-version", status: "PASS", detail: `${process.version} meets 22.18+ within 22, or 23.6+ rule` });
  if (!gate) {
    results.push(asserted("synthetic-demo", ["src/cli.ts"], [
      "-> ALLOW tier=0",
      "-> REFUSE tier=2 certificate_replay",
      "HALT_UNKNOWN",
      "-> ESCALATE tier=3",
      "offline log verify vs pins: ok=true ; truncated: ok=false",
    ]));
    results.push(asserted("approver-demo", ["scripts/approver-demo.ts"], [
      /^submit: PENDING_APPROVAL /m,
      /^approve: EXECUTED /m,
      /^executions: 1$/m,
      /^receipt chain ok: true$/m,
    ]));
    if (argv.includes("--full")) {
      const files = readdirSync(join(root, "test"))
        .filter((f) => f.endsWith(".test.ts")).sort()
        .map((f) => join("test", f));
      const { status, out } = runNode(["--test", ...files], true);
      const c = parseTestCounts(out);
      const n = (v: string | null) => v === null ? null : Number(v);
      const consistent = c.tests !== null && c.pass !== null &&
        c.fail !== null && c.skipped !== null &&
        n(c.pass)! + n(c.fail)! + n(c.skipped)! +
          (n(c.cancelled) ?? 0) + (n(c.todo) ?? 0) === n(c.tests);
      const suiteOk = status === 0 && c.fail === "0" &&
        c.pass !== null && Number(c.pass) > 0 && consistent &&
        !hasFailureMarker(out);
      results.push(suiteOk
        ? { name: "full-test-suite", status: "PASS",
            detail: `${c.pass} pass, ${c.skipped} skipped, 0 fail of ${c.tests}, offline guard on` }
        : { name: "full-test-suite", status: "FAIL",
            detail: `exit ${status}, pass ${c.pass ?? "?"}, fail ${c.fail ?? "?"}, tests ${c.tests ?? "?"}; first error line: ${firstError(out)}` });
    } else {
      results.push({ name: "full-test-suite", status: "SKIP",
        detail: "not run; add --full (or npm test)" });
    }
    if (argv.includes("--devnet")) results.push(await devnetCheck());
    else results.push({ name: "devnet-anchor-verify (read-only)", status: "SKIP",
      detail: "not run; add --devnet (network, read-only, no wallet)" });
  }
  console.log("--- tester-pack summary (paste this block back) ---");
  console.log(`os: ${platform()} ${arch()}`);
  console.log(`node: ${process.version}`);
  console.log(`commit: ${commitShort()}`);
  for (const r of results) console.log(`${r.status} ${r.name} — ${r.detail}`);
  const s = summarize(results);
  console.log(s.line);
  console.log("fence: Synthetic yard prototype. No Neuron affiliation/integration, no");
  console.log("mainnet, no money, no production or person-protection claim. Devnet is a");
  console.log("test cluster, data can reset, no economic security. Gemini audit zero");
  console.log("proven breaks was v0.7.7 code reading + probes, not a professional");
  console.log("security audit. GitHub Actions ran green on main on 2026-12-28; CI");
  console.log("is a check, not a security audit.");
  console.log("--- end summary ---");
  process.exit(s.exitCode);
}

if (process.argv[1] &&
    import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => { console.error(String(e)); process.exit(1); });
}
