import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync,
  statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { randomUUID } from "node:crypto";
import type { ApprovalReceipt } from "./neuron.ts";
import { DOMAINS, cloneKeyPair, keyMaterialProblem, signDoc, verifyDoc, type KeyPair, type Signed } from "./keys.ts";
import { errorText, isHex64, isHex128, parseStrictJson, snapshotFreeze } from "./canonical.ts";
import type { AdminDoc } from "./gate.ts";

/** Pluggable atomic authority store, Round 3.
 * - K9: in-memory drafts are structuredClone deep copies; a throw rolls
 *   back nested mutations too, not just array pushes.
 * - Clock rollback: PolicyState.highWaterMs is a monotonic high-water mark;
 *   the gate decides at monotonic logical time max(now, highWaterMs, recoveryFloorMs); pruning retention is floor-bounded so ratchet+recovery cannot refill caps (gate.ts M1).
 * - Successor inheritance: inheritState copies runtime pause/revocation/
 *   spend/nonce state from a predecessor policy partition into an
 *   uninitialized successor partition (idempotent). Receipts/head do not
 *   carry; the successor log starts a fresh chain whose prior state is
 *   exportable as a verifier pin.
 * - File store: optional signed/authenticated state envelope (stateKey).
 *   With a key configured, unsigned or tampered state is refused, never
 *   silently trusted. Lock files carry an ownership token; a stale lock
 *   (older than staleLockMs) is recovered in bounded time, and a lock lost
 *   mid-transaction aborts the commit instead of overwriting.
 * In-memory default is single-process unless the same instance is shared.
 * A live deployment needs a real atomic store (DB/chain) behind this seam. */
export interface SpendEvent { action: string; amount: string; at: number; callKey: string; }
/** Signed genesis marker: created by the checker on the first committed
 * decision/admin success for a policy partition, never by mere gate
 * construction. Successor inheritance requires it (RA pass2 M2: a stray
 * construction must not manufacture predecessor-state proof). */
export interface GenesisMarker {
  policyHash: string; checkerPublicKeyHex: string; signatureHex: string; at: number;
}
export interface PartitionInfo {
  policyHash: string; initialized: boolean; hasGenesis: boolean;
  inheritedFrom?: string; successorClaim?: string; sealedBySuccessor?: string;
}
export interface PolicyState {
  nonces: string[]; certNonces: string[]; calls: string[];
  presenterNonces: string[]; adminNonces: string[];
  spendEvents: SpendEvent[]; paused: boolean;
  revokedCaps: string[]; revokedApprovers: string[];
  receipts: ApprovalReceipt[]; headHash: string;
  highWaterMs: number;
  initialized: boolean;
  inheritedFrom?: string;
  /** Burn timestamps keyed "approval:<key>" / "cert:<key>" /
   * "presenter:<key>" / "call:<key>" / "admin:<key>". Pruning may only
   * remove entries with a known burn time past the safe retention window;
   * unknown-age entries are retained (safe retention rule). */
  burnedAt: Record<string, number>;
  /** Pruned commitments not yet signalled in a receipt. The next receipt
   * carries these hashes so the log verifier can drop the same entries
   * from its tracked state before checking stateHash. */
  pendingPrunedBurnHashes: string[];
  pendingPrunedSpendCommitments: string[];
  /** Issuer clock-recovery doc not yet signalled in a receipt. */
  pendingClockRecovery?: Signed<AdminDoc>;
  /** Head hash pruned through by an issuer prune_receipts admin doc;
   * suffix verification needs the archived checkpoint pin + state. */
  checkpointPrevHash?: string;
  genesis?: GenesisMarker;
  /** Single successor claim: the one successor policy hash that claimed
   * this partition (inheritance or signed reset). A second, different
   * successor is a fork and refused. */
  successorClaim?: string;
  /** Set with successorClaim: this predecessor is sealed; evaluate halts
   * and admin refuses (except archival prune_receipts). */
  sealedBySuccessor?: string;
  /** Hash of the issuer fresh-start ack that authorized opening this
   * partition while other policy state existed in the store. */
  freshStartAckHash?: string;
  /** Clock-recovery floor (monotonic logical time lower bound). Pruning
   * retention and recovery targets are bounded by it; see gate.ts M1. */
  recoveryFloorMs: number;
  /** Refusal/escalation/halt receipt rate-limit window (logical time). */
  refusalWindowStart: number;
  refusalCount: number;
}
export const emptyPolicyState = (): PolicyState => ({
  nonces: [], certNonces: [], calls: [], presenterNonces: [], adminNonces: [],
  spendEvents: [], paused: false, revokedCaps: [], revokedApprovers: [],
  receipts: [], headHash: "0".repeat(64), highWaterMs: 0, initialized: false,
  burnedAt: {}, pendingPrunedBurnHashes: [], pendingPrunedSpendCommitments: [],
  recoveryFloorMs: 0, refusalWindowStart: 0, refusalCount: 0,
});
export interface AuthorityStore {
  readonly label: string;
  readonly shared: boolean;
  transact<T>(policyHash: string, fn: (state: PolicyState) => T): T;
  snapshot(policyHash: string): PolicyState;
  inheritState(fromPolicyHash: string, toPolicyHash: string): boolean;
  /** Enumerate partitions (successor fencing: fresh-compile rotation
   * detection). Required by the gate for non-test construction. */
  listPartitions(): PartitionInfo[];
  /** Atomically claim+seal a predecessor for exactly one successor.
   * False when a different successor already claimed it (fork). */
  claimSuccessor(fromPolicyHash: string, toPolicyHash: string): boolean;
}

// Deep clone for rollback (K9); receipts are deep-frozen at commit, so a
// shallow array copy cannot be mutated through nested receipt objects.
const cloneState = (s: PolicyState): PolicyState => {
  const { receipts, ...rest } = s;
  return { ...structuredClone(rest), receipts: [...receipts] };
};
const STRING_LIST_FIELDS = ["nonces","certNonces","calls","presenterNonces","adminNonces",
  "revokedCaps","revokedApprovers","pendingPrunedBurnHashes","pendingPrunedSpendCommitments"] as const;
/** Shape-validate a loaded/seeded state. Malformed state is refused
 * (throw, fail closed), never silently coerced into fresh authority. */
export function policyStateShapeProblem(partial: unknown): string | null {
  if (partial === undefined) return null;
  if (!partial || typeof partial !== "object" || Array.isArray(partial)) return "policy state is not an object";
  const s = partial as Record<string, unknown>;
  for (const f of STRING_LIST_FIELDS)
    if (s[f] !== undefined && (!Array.isArray(s[f]) || !(s[f] as unknown[]).every((x) => typeof x === "string")))
      return `policy state ${f} must be a list of strings`;
  if (s.spendEvents !== undefined && (!Array.isArray(s.spendEvents) || !(s.spendEvents as unknown[]).every((e) =>
      e && typeof e === "object" && typeof (e as SpendEvent).action === "string" &&
      typeof (e as SpendEvent).amount === "string" && Number.isSafeInteger((e as SpendEvent).at) &&
      typeof (e as SpendEvent).callKey === "string")))
    return "policy state spendEvents malformed";
  if (s.receipts !== undefined && !Array.isArray(s.receipts)) return "policy state receipts must be a list";
  if (s.paused !== undefined && typeof s.paused !== "boolean") return "policy state paused must be boolean";
  if (s.initialized !== undefined && typeof s.initialized !== "boolean") return "policy state initialized must be boolean";
  if (s.highWaterMs !== undefined && !Number.isSafeInteger(s.highWaterMs)) return "policy state highWaterMs must be a safe integer";
  if (s.headHash !== undefined && !isHex64(s.headHash)) return "policy state headHash must be hex64";
  if (s.burnedAt !== undefined && (!s.burnedAt || typeof s.burnedAt !== "object" || Array.isArray(s.burnedAt) ||
      !Object.values(s.burnedAt as Record<string, unknown>).every((x) => Number.isSafeInteger(x))))
    return "policy state burnedAt malformed";
  if (s.inheritedFrom !== undefined && typeof s.inheritedFrom !== "string") return "policy state inheritedFrom must be string";
  if (s.checkpointPrevHash !== undefined && !isHex64(s.checkpointPrevHash)) return "policy state checkpointPrevHash must be hex64";
  for (const f of ["successorClaim","sealedBySuccessor","freshStartAckHash"])
    if (s[f] !== undefined && typeof s[f] !== "string") return `policy state ${f} must be string`;
  for (const f of ["recoveryFloorMs","refusalWindowStart","refusalCount"])
    if (s[f] !== undefined && !Number.isSafeInteger(s[f])) return `policy state ${f} must be a safe integer`;
  if (s.genesis !== undefined) {
    const g = s.genesis as Record<string, unknown>;
    if (!g || typeof g !== "object" || Array.isArray(g) || !isHex64(g.policyHash) ||
        !isHex64(g.checkerPublicKeyHex) || typeof g.signatureHex !== "string" ||
        !Number.isSafeInteger(g.at))
      return "policy state genesis marker malformed";
  }
  return null;
}
function normalize(partial: Partial<PolicyState> | undefined): PolicyState {
  const base = emptyPolicyState();
  if (!partial) return base;
  const problem = policyStateShapeProblem(partial);
  if (problem) throw new Error(`authority store state refused: ${problem}`);
  const { receipts, ...rest } = partial;
  const merged = { ...base, ...structuredClone(rest),
    receipts: receipts ? [...receipts] : [] } as PolicyState;
  return merged;
}
function inheritedCopy(from: PolicyState, fromHash: string): PolicyState {
  const copy = cloneState(from);
  copy.receipts = []; copy.headHash = "0".repeat(64);
  copy.initialized = true; copy.inheritedFrom = fromHash;
  // Successor gets its own genesis on its first decision; it is not
  // itself sealed/claimed by the predecessor's claim.
  delete copy.genesis; delete copy.successorClaim; delete copy.sealedBySuccessor;
  delete copy.freshStartAckHash; delete copy.checkpointPrevHash;
  return copy;
}
const partitionInfo = (policyHash: string, s: PolicyState): PartitionInfo => ({
  policyHash, initialized: s.initialized, hasGenesis: s.genesis !== undefined,
  ...(s.inheritedFrom ? { inheritedFrom: s.inheritedFrom } : {}),
  ...(s.successorClaim ? { successorClaim: s.successorClaim } : {}),
  ...(s.sealedBySuccessor ? { sealedBySuccessor: s.sealedBySuccessor } : {}),
});

export class InMemoryAuthorityStore implements AuthorityStore {
  readonly label = "in-memory (single-process unless this instance is shared across gates)";
  readonly shared: boolean;
  #states = new Map<string, PolicyState>();
  constructor(opts: { sharedInstance?: boolean; initial?: Record<string, Partial<PolicyState>> } = {}) {
    let snap: typeof opts;
    try { snap = snapshotFreeze(opts); }
    catch (e) { throw new Error(`InMemoryAuthorityStore opts malformed: ${errorText(e)}`); }
    this.shared = snap.sharedInstance === true;
    for (const [k, v] of Object.entries(snap.initial ?? {})) {
      const s = normalize(v); s.initialized = true; this.#states.set(k, s);
    }
  }
  transact<T>(policyHash: string, fn: (state: PolicyState) => T): T {
    const current = this.#states.get(policyHash) ?? emptyPolicyState();
    const draft = cloneState(current);
    const result = fn(draft);
    draft.initialized = true;
    this.#states.set(policyHash, draft);
    return result;
  }
  snapshot(policyHash: string): PolicyState {
    return cloneState(this.#states.get(policyHash) ?? emptyPolicyState());
  }
  inheritState(fromPolicyHash: string, toPolicyHash: string): boolean {
    const target = this.#states.get(toPolicyHash);
    if (target?.initialized) return false;
    const from = this.#states.get(fromPolicyHash);
    if (!from?.initialized || !from.genesis) return false;
    if (from.successorClaim !== undefined && from.successorClaim !== toPolicyHash) return false;
    if (from.pendingClockRecovery || from.pendingPrunedBurnHashes.length > 0 ||
        from.pendingPrunedSpendCommitments.length > 0) return false;
    from.successorClaim = toPolicyHash; from.sealedBySuccessor = toPolicyHash;
    this.#states.set(toPolicyHash, inheritedCopy(from, fromPolicyHash));
    return true;
  }
  listPartitions(): PartitionInfo[] {
    return [...this.#states.entries()].map(([h, s]) => partitionInfo(h, s));
  }
  claimSuccessor(fromPolicyHash: string, toPolicyHash: string): boolean {
    const from = this.#states.get(fromPolicyHash) ?? emptyPolicyState();
    if (from.successorClaim !== undefined && from.successorClaim !== toPolicyHash) return false;
    from.successorClaim = toPolicyHash; from.sealedBySuccessor = toPolicyHash;
    from.initialized = true;
    this.#states.set(fromPolicyHash, from);
    return true;
  }
}

export interface FileStoreOptions {
  stateKey?: KeyPair;
  statePublicKeyHex?: string;
  lockTimeoutMs?: number;
  staleLockMs?: number;
}
interface StateEnvelope {
  v: 1; states: Record<string, PolicyState>;
  signerPublicKeyHex?: string; signatureHex?: string;
}

export class FileAuthorityStore implements AuthorityStore {
  readonly label: string;
  readonly shared = true;
  #path: string;
  #stateKey?: KeyPair;
  #statePublicKeyHex?: string;
  #lockTimeoutMs: number;
  #staleLockMs: number;
  constructor(path: string, optsIn: FileStoreOptions = {}) {
    this.#path = path;
    mkdirSync(dirname(path), { recursive: true });
    // Snapshot opts + clone key material: mutating the caller's opts or
    // key object after construction cannot swap the state signing key.
    let opts: FileStoreOptions;
    try {
      const { stateKey, ...rest } = optsIn;
      opts = { ...snapshotFreeze(rest), ...(stateKey ? { stateKey: cloneKeyPair(stateKey) } : {}) };
    } catch (e) { throw new Error(`FileAuthorityStore opts malformed: ${errorText(e)}`); }
    if (opts.stateKey) {
      const problem = keyMaterialProblem(opts.stateKey, opts.statePublicKeyHex);
      if (problem) throw new Error(`FileAuthorityStore stateKey invalid: ${problem}`);
      this.#stateKey = opts.stateKey;
      this.#statePublicKeyHex = opts.stateKey.publicKeyHex;
    } else if (opts.statePublicKeyHex !== undefined) {
      if (!isHex64(opts.statePublicKeyHex)) throw new Error("FileAuthorityStore statePublicKeyHex must be hex64");
      this.#statePublicKeyHex = opts.statePublicKeyHex;
    }
    this.#lockTimeoutMs = opts.lockTimeoutMs ?? 10_000;
    this.#staleLockMs = opts.staleLockMs ?? 5_000;
    this.label = this.#statePublicKeyHex
      ? "file-backed shared store (signed state, lock-file serialized; yard proof)"
      : "file-backed shared store (UNSIGNED state: host file trust; lock-file serialized; yard proof)";
  }
  #acquireLock(): { fd: number; token: string } {
    const lockPath = `${this.#path}.lock`;
    const deadline = Date.now() + this.#lockTimeoutMs;
    const token = `${process.pid}:${randomUUID()}`;
    for (;;) {
      try {
        const fd = openSync(lockPath, "wx");
        writeFileSync(fd, token);
        return { fd, token };
      } catch {
        try {
          const st = statSync(lockPath);
          if (Date.now() - st.mtimeMs > this.#staleLockMs) {
            const again = statSync(lockPath);
            if (again.ino === st.ino && again.mtimeMs === st.mtimeMs) {
              try { unlinkSync(lockPath); } catch { /* raced */ }
              continue;
            }
          }
        } catch { continue; }
        if (Date.now() > deadline) throw new Error("FileAuthorityStore: lock timeout");
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
  }
  #releaseLock(lock: { fd: number; token: string }): void {
    try { closeSync(lock.fd); } catch { /* already closed */ }
    try {
      if (readFileSync(`${this.#path}.lock`, "utf8") === lock.token)
        unlinkSync(`${this.#path}.lock`);
    } catch { /* already gone or replaced: not ours to remove */ }
  }
  #loadAll(): Record<string, PolicyState> {
    if (!existsSync(this.#path)) return {};
    const raw = readFileSync(this.#path, "utf8");
    if (!raw.trim()) {
      if (this.#statePublicKeyHex) throw new Error("FileAuthorityStore: state file empty but signed state is required");
      return {};
    }
    let parsed: unknown;
    try { parsed = parseStrictJson(raw); }
    catch { throw new Error("FileAuthorityStore: state file is corrupt JSON (fail closed)"); }
    const env = parsed as StateEnvelope;
    if (!env || typeof env !== "object" || env.v !== 1 || typeof env.states !== "object" || env.states === null) {
      if (this.#statePublicKeyHex)
        throw new Error("FileAuthorityStore: unsigned/legacy state refused (signed state required)");
      return parsed as Record<string, PolicyState>;
    }
    if (this.#statePublicKeyHex) {
      if (env.signerPublicKeyHex !== this.#statePublicKeyHex || !isHex128(env.signatureHex) ||
          !verifyDoc(this.#statePublicKeyHex, DOMAINS.storeState,
            { v: 1, states: env.states }, env.signatureHex))
        throw new Error("FileAuthorityStore: state signature does not verify (tampered state refused)");
    }
    for (const [hash, st] of Object.entries(env.states)) {
      const problem = policyStateShapeProblem(st);
      if (problem) throw new Error(`FileAuthorityStore: stored state for ${hash.slice(0, 8)} refused: ${problem}`);
    }
    return env.states;
  }
  #saveAll(all: Record<string, PolicyState>, lock: { fd: number; token: string }): void {
    let held = "";
    try { held = readFileSync(`${this.#path}.lock`, "utf8"); } catch { held = ""; }
    if (held !== lock.token)
      throw new Error("FileAuthorityStore: lock lost mid-transaction; commit aborted (rollback)");
    let envelope: StateEnvelope;
    if (this.#stateKey) {
      envelope = { v: 1, states: all, signerPublicKeyHex: this.#stateKey.publicKeyHex,
        signatureHex: signDoc(this.#stateKey, DOMAINS.storeState, { v: 1, states: all }) };
    } else if (this.#statePublicKeyHex) {
      throw new Error("FileAuthorityStore: verify-only pin cannot write signed state (stateKey required)");
    } else {
      envelope = { v: 1, states: all };
    }
    const tmp = `${this.#path}.tmp-${process.pid}-${randomUUID()}`;
    writeFileSync(tmp, JSON.stringify(envelope));
    renameSync(tmp, this.#path);
  }
  transact<T>(policyHash: string, fn: (state: PolicyState) => T): T {
    const lock = this.#acquireLock();
    try {
      const all = this.#loadAll();
      const draft = normalize(all[policyHash]);
      const result = fn(draft);
      draft.initialized = true;
      all[policyHash] = draft;
      this.#saveAll(all, lock);
      return result;
    } finally { this.#releaseLock(lock); }
  }
  snapshot(policyHash: string): PolicyState {
    return normalize(this.#loadAll()[policyHash]);
  }
  inheritState(fromPolicyHash: string, toPolicyHash: string): boolean {
    const lock = this.#acquireLock();
    try {
      const all = this.#loadAll();
      const target = all[toPolicyHash] ? normalize(all[toPolicyHash]) : undefined;
      if (target?.initialized) return false;
      const from = all[fromPolicyHash] ? normalize(all[fromPolicyHash]) : undefined;
      if (!from?.initialized || !from.genesis) return false;
      if (from.successorClaim !== undefined && from.successorClaim !== toPolicyHash) return false;
      if (from.pendingClockRecovery || from.pendingPrunedBurnHashes.length > 0 ||
          from.pendingPrunedSpendCommitments.length > 0) return false;
      from.successorClaim = toPolicyHash; from.sealedBySuccessor = toPolicyHash;
      all[fromPolicyHash] = from;
      all[toPolicyHash] = inheritedCopy(from, fromPolicyHash);
      this.#saveAll(all, lock);
      return true;
    } finally { this.#releaseLock(lock); }
  }
  listPartitions(): PartitionInfo[] {
    return Object.entries(this.#loadAll()).map(([h, s]) => partitionInfo(h, normalize(s)));
  }
  claimSuccessor(fromPolicyHash: string, toPolicyHash: string): boolean {
    const lock = this.#acquireLock();
    try {
      const all = this.#loadAll();
      const from = all[fromPolicyHash] ? normalize(all[fromPolicyHash]) : emptyPolicyState();
      if (from.successorClaim !== undefined && from.successorClaim !== toPolicyHash) return false;
      from.successorClaim = toPolicyHash; from.sealedBySuccessor = toPolicyHash;
      from.initialized = true;
      all[fromPolicyHash] = from;
      this.#saveAll(all, lock);
      return true;
    } finally { this.#releaseLock(lock); }
  }
}
