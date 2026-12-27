import { readFileSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import { randomBytes } from "node:crypto";
import { DOMAINS, signed, type KeyPair } from "./keys.ts";
import { signApproverDecision, type PendingDetail } from "./approver-gateway.ts";

/** Approver CLI (synthetic yard). Key file stays local, never sent.
 * Usage: node src/approver-cli.ts <list|show|approve|deny> [pendingId]
 *   --key <keyfile.json> --approver <name> --url http://127.0.0.1:PORT
 *   --policy-hash <hex64>
 * Approve prints the rendering verbatim and requires typing the last
 * 6 chars of the payload hash. No --yes flag exists. */
const args = process.argv.slice(2);
const cmd = args[0];
const pendingId = args[1]?.startsWith("--") ? undefined : args[1];
const flag = (name: string): string => {
  const i = args.indexOf(`--${name}`);
  if (i < 0 || !args[i + 1]) throw new Error(`--${name} required`);
  return args[i + 1];
};
const key = JSON.parse(readFileSync(flag("key"), "utf8")) as KeyPair;
const approver = flag("approver");
const base = flag("url").replace(/\/$/, "");
if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(base))
  throw new Error("approver CLI only talks to http://127.0.0.1:PORT (yard fence)");
const policyHash = flag("policy-hash");

const fetchAuth = (forPending: string | null = null) => {
  const now = Date.now();
  const doc = signApproverDecision(key, { v: 1, decision: "fetch", approver,
    pendingId: forPending, payloadHash: null, renderingHash: null, policyHash,
    nonce: randomBytes(16).toString("hex"), issuedAt: now, expiresAt: now + 60_000 });
  return Buffer.from(JSON.stringify(doc), "utf8").toString("base64url");
};
const get = async (path: string, forPending: string | null = null) => {
  const r = await fetch(`${base}${path}`, { headers: { "x-approver-auth": fetchAuth(forPending) } });
  return { status: r.status, body: await r.json() as Record<string, unknown> };
};
const post = async (path: string, body: unknown) => {
  const r = await fetch(`${base}${path}`, { method: "POST",
    headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { status: r.status, body: await r.json() as Record<string, unknown> };
};

if (cmd === "list") {
  console.log(JSON.stringify(await get("/v1/pending"), null, 2));
} else if (cmd === "show" || cmd === "approve" || cmd === "deny") {
  if (!pendingId) throw new Error("pendingId required");
  const { status, body } = await get(`/v1/pending/${pendingId}`, pendingId);
  if (status !== 200) { console.log(JSON.stringify(body, null, 2)); process.exit(1); }
  const detail = body as unknown as PendingDetail;
  console.log(detail.rendering);
  console.log(`\nPayload hash: ${detail.payloadHash}`);
  console.log(`Expires: ${new Date(detail.expiresAt).toISOString()}`);
  if (cmd === "show") process.exit(0);
  const ch = detail.challenge;
  if (ch.rendering !== detail.rendering || ch.actionHash !== detail.payloadHash
    || ch.approver !== approver || ch.nonce !== `gw:${pendingId}`
    || ch.nonce !== detail.approvalNonce || ch.expiresAt !== detail.expiresAt
    || ch.policyHash !== policyHash || ch.policyHash !== detail.policyHash
    || ch.tier !== detail.tier || ch.renderingHash !== detail.renderingHash
    || ch.issuedAt !== detail.serverNow || ch.v !== 4)
    throw new Error("challenge does not match shown rendering/detail; refusing to sign");
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const typed = await rl.question(
    `Type last 6 chars of payload hash to ${cmd}: `);
  rl.close();
  if (typed.trim() !== detail.payloadHash.slice(-6))
    throw new Error("hash suffix mismatch; nothing signed");
  if (cmd === "approve") {
    const token = { ...signed(key, DOMAINS.approval, detail.challenge), signer: approver };
    console.log(JSON.stringify(await post(`/v1/pending/${pendingId}/approve`,
      { approvalToken: token }), null, 2));
  } else {
    const now = Date.now();
    const denyDoc = signApproverDecision(key, { v: 1, decision: "deny", approver,
      pendingId, payloadHash: detail.payloadHash,
      renderingHash: detail.renderingHash, policyHash,
      nonce: detail.approvalNonce, issuedAt: now, expiresAt: now + 60_000 });
    console.log(JSON.stringify(await post(`/v1/pending/${pendingId}/deny`,
      { denyDoc }), null, 2));
  }
} else {
  throw new Error("usage: approver-cli <list|show|approve|deny> [pendingId] --key f --approver n --url u --policy-hash h");
}
