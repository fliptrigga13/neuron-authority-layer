import { generateKeyPairSync, sign, verify, createPublicKey, createPrivateKey } from "node:crypto";
import { canonicalJson, errorText, isHex64, isHex128, snapshotFreeze, strictKeys } from "./canonical.ts";
/** Ed25519, domain-separated. TEST KEYS ONLY in this yard build.
 * Algorithm pinning (Gemini audit v2): the algorithm is NOT negotiated
 * and NOT carried in any envelope. There is no alg field; strictKeys
 * refuses one (alg:"none" and friends are unknown-field rejects).
 * Every signature is Ed25519 over `${domain}\n${canonicalJson(doc)}`
 * with a pinned per-purpose domain string below. A bare hash is never
 * treated as authentication anywhere in this codebase. */
export const SIGNATURE_ALG = "Ed25519" as const;
export interface KeyPair { name: string; publicKeyHex: string; privateKeyHex: string; testOnly: true; }
/** Snapshot-copy key material at construction so later mutation of the
 * caller's opts/key object cannot swap signing keys (RA pass1 opts probe).
 * Accessor/hostile key objects throw here; callers convert to their
 * construction/halt path. Private hex stays in process memory: yard only,
 * any real use needs hardware-backed custody, no raw hex. */
export function cloneKeyPair(key: KeyPair): KeyPair {
  const snap = snapshotFreeze(key) as KeyPair;
  return Object.freeze({ name: snap.name, publicKeyHex: snap.publicKeyHex,
    privateKeyHex: snap.privateKeyHex, testOnly: true as const });
}
export const DOMAINS = {
  policy: "neuron-authority/policy/v3",
  capability: "neuron-authority/capability/v3",
  approval: "neuron-authority/approval/v3",
  wideningAck: "neuron-authority/policy-widening-ack/v3",
  revocation: "neuron-authority/revocation/v3",
  presenter: "neuron-authority/presenter-proof/v3",
  evidence: "neuron-authority/evidence/v3",
  receipt: "neuron-authority/approval-receipt/v3",
  admin: "neuron-authority/admin/v3",
  storeState: "neuron-authority/store-state/v3",
  successorReset: "neuron-authority/successor-reset/v3",
  freshStart: "neuron-authority/fresh-start/v3",
  genesis: "neuron-authority/state-genesis/v3",
} as const;
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
export function generateTestKey(name: string): KeyPair {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const privDer = privateKey.export({ type: "pkcs8", format: "der" }) as Buffer;
  return { name, publicKeyHex: pubDer.subarray(pubDer.length - 32).toString("hex"),
    privateKeyHex: privDer.subarray(privDer.length - 32).toString("hex"), testOnly: true };
}
const message = (domain: string, doc: unknown): Buffer => Buffer.from(`${domain}\n${canonicalJson(doc)}`, "utf8");
export function signDoc(key: KeyPair, domain: string, doc: unknown): string {
  const priv = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, Buffer.from(key.privateKeyHex, "hex")]), format: "der", type: "pkcs8" });
  return sign(null, message(domain, doc), priv).toString("hex");
}
export function verifyDoc(publicKeyHex: unknown, domain: string, doc: unknown, signatureHex: unknown): boolean {
  try {
    if (!isHex64(publicKeyHex) || !isHex128(signatureHex)) return false;
    const pub = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKeyHex, "hex")]), format: "der", type: "spki" });
    return verify(null, message(domain, doc), pub, Buffer.from(signatureHex, "hex"));
  } catch { return false; }
}
/** K7: validate private key material by sign-and-verify probe. Returns a
 * problem string or null; never throws on malformed hex. */
export function keyMaterialProblem(key: unknown, expectedPublicKeyHex?: string): string | null {
  try {
    if (!key || typeof key !== "object") return "key material missing";
    const k = key as KeyPair;
    if (!isHex64(k.publicKeyHex)) return "publicKeyHex must be hex64";
    if (!isHex64(k.privateKeyHex)) return "privateKeyHex must be hex64 (malformed key material refused)";
    if (expectedPublicKeyHex !== undefined && k.publicKeyHex !== expectedPublicKeyHex)
      return "public key does not match the expected (policy-registered) key";
    const probe = { probe: "key-material-check", publicKeyHex: k.publicKeyHex };
    const sig = signDoc(k, "neuron-authority/key-probe/v3", probe);
    if (!verifyDoc(k.publicKeyHex, "neuron-authority/key-probe/v3", probe, sig))
      return "private key does not correspond to the public key (sign-and-verify probe failed)";
    return null;
  } catch (e) { return `key material malformed: ${errorText(e)}`; }
}
export interface Signed<T> { doc: T; signer: string; publicKeyHex: string; signatureHex: string; domain: string; }
export function signed<T>(key: KeyPair, domain: string, doc: T): Signed<T> {
  return { doc, signer: key.name, publicKeyHex: key.publicKeyHex, signatureHex: signDoc(key, domain, doc), domain };
}
export function signedEnvelopeProblem(env: unknown, domain: string, label: string): string | null {
  try { return signedEnvelopeProblemInner(env, domain, label); }
  catch { return `${label} is not a plain object (strict schema)`; }
}
function signedEnvelopeProblemInner(env: unknown, domain: string, label: string): string | null {
  const strict = strictKeys(env, ["doc", "signer", "publicKeyHex", "signatureHex", "domain"], label);
  if (strict) return strict;
  const e = env as Signed<unknown>;
  if (e.domain !== domain) return `${label} signature domain mismatch`;
  if (typeof e.signer !== "string" || !e.signer) return `${label} signer missing`;
  if (!isHex64(e.publicKeyHex)) return `${label} publicKeyHex must be hex64`;
  if (!isHex128(e.signatureHex)) return `${label} signatureHex must be hex128`;
  if (!e.doc || typeof e.doc !== "object" || Array.isArray(e.doc)) return `${label} doc missing`;
  return null;
}
