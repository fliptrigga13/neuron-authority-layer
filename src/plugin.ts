import { errorText, snapshotFreeze } from "./canonical.ts";
import { presenterProofFor, type ActionCertificate, type ApprovalGate,
  type ApprovalTokenDoc, type Proposal } from "./gate.ts";
import { cloneKeyPair, keyMaterialProblem, type KeyPair, type Signed } from "./keys.ts";
import type { CapabilityDoc } from "./capability.ts";
import type { EvidenceCommitment } from "./evidence.ts";
import { EFFECT_SEVERITY, type EffectClass } from "./policy.ts";

/** Plugin adapter (synthetic yard; no Neuron SDK integration proven).
 * K5: tool config is validated against the signed registry at handler
 * construction (snapshot-frozen) and re-checked per call; any binding
 * disagreement (action/effect/amountArg/recipientArg/mint/
 * irreversibleOnPerson) is a config error / veto, never an override.
 * Economics are read from the registry arg names only.
 * K6 callback semantics: gate.evaluate commits (or not) once; onReceipt
 * is then invoked once with that committed receipt, and onAllowSnapshot
 * once on allow with the frozen executor snapshot. Callback throws,
 * including hostile throwables with throwing message accessors (L1), are
 * isolated via safe errorText: collected in callbackErrors, reported to
 * onCallbackError as a plain Error, and can never veto, rewrite, or
 * retry a committed allow. The executor must execute proposalSnapshot;
 * complete mediation is assumed, not proven. */
export interface ToolBeforePayload {
  agentId: string; sessionId: string; toolName: string; toolCallId: string;
  args: Record<string, unknown>;
}
export type VetoDecision =
  | { allow: true; proposalSnapshot: Proposal; receipt: unknown; callbackErrors: string[] }
  | { allow: false; reason: string; receipt?: unknown; callbackErrors: string[] };
export interface ToolGateConfig {
  action: string; effect: EffectClass;
  amountArg?: string; recipientArg?: string; mint?: string; irreversibleOnPerson?: boolean;
}
export interface GatePluginOptions {
  agentIdHex: string;
  agentKey?: KeyPair;
  tools?: Record<string, ToolGateConfig>;
  capabilityChain?: Signed<CapabilityDoc>[];
  capabilityChainFor?: (p: ToolBeforePayload) => Signed<CapabilityDoc>[] | undefined;
  approvalTokenFor?: (p: ToolBeforePayload) => Signed<ApprovalTokenDoc> | undefined;
  certificateFor?: (p: ToolBeforePayload) => ActionCertificate | undefined;
  evidenceFor?: (p: ToolBeforePayload) => EvidenceCommitment[] | undefined;
  onReceipt?: (receipt: unknown) => void;
  onAllowSnapshot?: (snapshot: Proposal) => void;
  onCallbackError?: (error: Error, phase: "onReceipt" | "onAllowSnapshot") => void;
  expectedSessionId?: string;
  now?: () => number;
}

function configProblem(gate: ApprovalGate, tool: string, cfg: ToolGateConfig): string | null {
  const reg = gate.toolRegistration(tool);
  if (!reg) return `plugin config for unregistered tool "${tool}" (registry is the only binding source)`;
  if (cfg.action !== reg.action)
    return `plugin config action "${cfg.action}" disagrees with registry action "${reg.action}" for tool ${tool}`;
  if (!reg.effects.includes(cfg.effect))
    return `plugin config effect "${cfg.effect}" is not a registered effect of tool ${tool} (${reg.effects.join("+")})`;
  if (cfg.amountArg !== undefined && cfg.amountArg !== reg.amountArg)
    return `plugin config amountArg "${cfg.amountArg}" disagrees with registry amountArg "${reg.amountArg ?? "none"}" for tool ${tool}; config cannot override registry economics`;
  if (cfg.recipientArg !== undefined && cfg.recipientArg !== reg.recipientArg)
    return `plugin config recipientArg "${cfg.recipientArg}" disagrees with registry recipientArg "${reg.recipientArg ?? "none"}" for tool ${tool}`;
  if (cfg.mint !== undefined && reg.mintArg !== undefined)
    return `plugin config fixed mint disagrees with registry mintArg "${reg.mintArg}" for tool ${tool}; mint must come from args.${reg.mintArg}`;
  const regIrreversible = reg.irreversibleOnPerson ?? reg.effects.includes("irreversible_person");
  if (cfg.irreversibleOnPerson !== undefined && cfg.irreversibleOnPerson !== regIrreversible)
    return `plugin config irreversibleOnPerson disagrees with registry for tool ${tool}`;
  return null;
}

export function createGateHandler(gate: ApprovalGate, optsIn: GatePluginOptions) {
  // Plugin is the deployment surface: it refuses an unsigned TEST_ONLY
  // replay gate outright (RA pass2 residual — the handler previously
  // returned allow=true with an unsigned receipt).
  if (!gate || typeof gate !== "object" || gate.unsignedTestOnly)
    throw new Error("plugin refuses an unsigned TEST_ONLY replay gate (deployment surface requires a signed checker gate)");
  // Snapshot opts by descriptor + clone key: mutating the caller's opts
  // after construction cannot swap callbacks, chain, or agent key.
  if (!optsIn || typeof optsIn !== "object" || Array.isArray(optsIn))
    throw new Error("GatePluginOptions must be an object");
  const raw: Record<string, unknown> = {};
  for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(optsIn))) {
    if (d.get || d.set) throw new Error(`GatePluginOptions.${k} is an accessor; plain values only`);
    if (d.value !== undefined) raw[k] = d.value;
  }
  const opts = raw as unknown as GatePluginOptions;
  if (opts.agentKey) {
    try { opts.agentKey = cloneKeyPair(opts.agentKey); }
    catch (e) { throw new Error(`plugin agentKey malformed: ${errorText(e)}`); }
  }
  if (opts.capabilityChain) opts.capabilityChain = snapshotFreeze(opts.capabilityChain);
  // K5 fail fast at construction; snapshot so later cfg mutation cannot drift.
  const tools = snapshotFreeze(opts.tools ?? {}) as Record<string, ToolGateConfig>;
  for (const [tool, cfg] of Object.entries(tools)) {
    const problem = configProblem(gate, tool, cfg);
    if (problem) throw new Error(problem);
  }
  if (opts.agentKey) {
    const agent = gate.compiledPolicy.agentsById.get(opts.agentIdHex);
    const problem = keyMaterialProblem(opts.agentKey, agent?.publicKeyHex);
    if (!agent || problem) throw new Error(`plugin agentKey invalid: ${problem ?? "agent not registered"}`);
  }
  return (pIn: ToolBeforePayload): VetoDecision => {
    const callbackErrors: string[] = [];
    let receiptDelivered = false;
    const deliverReceipt = (receipt: unknown): void => {
      if (receiptDelivered) return;
      receiptDelivered = true; // exactly once, even if the callback throws
      try { opts.onReceipt?.(receipt); }
      catch (e) {
        callbackErrors.push(`onReceipt: ${errorText(e)}`);
        try { opts.onCallbackError?.(new Error(errorText(e)), "onReceipt"); } catch { /* isolated */ }
      }
    };
    const deliverSnapshot = (snapshot: Proposal): void => {
      try { opts.onAllowSnapshot?.(snapshot); }
      catch (e) {
        callbackErrors.push(`onAllowSnapshot: ${errorText(e)}`);
        try { opts.onCallbackError?.(new Error(errorText(e)), "onAllowSnapshot"); } catch { /* isolated */ }
      }
    };
    try {
      const p = snapshotFreeze(pIn);
      const reg = gate.toolRegistration(p.toolName);
      const cfg = tools[p.toolName];
      if (cfg) {
        const problem = configProblem(gate, p.toolName, cfg);
        if (problem) throw new Error(problem);
      }
      let proposal: Proposal;
      if (!reg) {
        proposal = { agentId: opts.agentIdHex, callId: p.toolCallId, tool: p.toolName,
          action: "__unknown_tool__", effect: "unknown", args: p.args };
      } else {
        const args = p.args; // null/non-object args reach the gate and halt; never coerced to {}
        const str = (v: unknown) => (typeof v === "string" && v ? v : undefined);
        const argObj = (args && typeof args === "object" && !Array.isArray(args))
          ? args as Record<string, unknown> : {};
        const highest = [...reg.effects].sort((a, b) => EFFECT_SEVERITY[b] - EFFECT_SEVERITY[a])[0];
        proposal = {
          agentId: opts.agentIdHex, callId: p.toolCallId, tool: p.toolName,
          action: reg.action,
          effect: cfg?.effect ?? highest,
          args,
          ...(reg.amountArg && str(argObj[reg.amountArg])
            ? { amount: str(argObj[reg.amountArg]) } : {}),
          ...(reg.recipientArg && str(argObj[reg.recipientArg])
            ? { recipient: str(argObj[reg.recipientArg]) } : {}),
          ...(reg.mintArg && str(argObj[reg.mintArg])
            ? { mint: str(argObj[reg.mintArg]) }
            : cfg?.mint ? { mint: cfg.mint } : {}),
          ...(reg.irreversibleOnPerson !== undefined
            ? { irreversibleOnPerson: reg.irreversibleOnPerson } : {}),
        };
      }
      const mismatch = p.agentId !== opts.agentIdHex ? "agentId"
        : (opts.expectedSessionId !== undefined && p.sessionId !== opts.expectedSessionId)
          ? "sessionId" : null;
      if (mismatch) {
        const result = gate.evaluate(
          { ...proposal, action: `__${mismatch}_mismatch__`, effect: "unknown" }, {});
        deliverReceipt(result.receipt);
        return { allow: false, receipt: result.receipt, callbackErrors,
          reason: `veto: payload ${mismatch} does not match the gated session (${result.reasonCode})` };
      }
      const chain = opts.capabilityChainFor?.(p) ?? opts.capabilityChain;
      const rawNow: unknown = (opts.now ?? Date.now)();
      if (typeof rawNow !== "number" || !Number.isSafeInteger(rawNow))
        throw new Error("plugin clock invalid");
      const now = rawNow;
      const presenterProof = opts.agentKey && reg
        ? presenterProofFor(opts.agentKey, { proposal, capabilityChain: chain ?? null,
            policyHash: gate.policyHash,
            nonce: `plugin:${p.toolCallId}`, issuedAt: now, expiresAt: now + 300_000 })
        : undefined;
      const result = gate.evaluate(proposal, {
        capabilityChain: chain,
        approvalToken: opts.approvalTokenFor?.(p),
        certificate: opts.certificateFor?.(p),
        evidence: opts.evidenceFor?.(p),
        presenterProof,
      });
      // Commit point has passed. Callbacks observe; they cannot veto.
      deliverReceipt(result.receipt);
      if (result.verdict === "allow" && result.proposalSnapshot) {
        deliverSnapshot(result.proposalSnapshot);
        return { allow: true, proposalSnapshot: result.proposalSnapshot,
          receipt: result.receipt, callbackErrors };
      }
      return { allow: false, receipt: result.receipt, callbackErrors,
        reason: `${result.verdict} tier${result.tier} ${result.reasonCode}: ${result.reason}` };
    } catch (e) {
      // Pre-commit handler error: fail closed with a halt receipt attempt.
      // (Callback throws never reach here; they are isolated above.)
      let receipt: unknown;
      try {
        const safeField = (k: string): string => {
          try {
            const d = pIn && typeof pIn === "object"
              ? Object.getOwnPropertyDescriptor(pIn, k) : undefined;
            return d && !d.get && !d.set && typeof d.value === "string" && d.value
              ? d.value : "unknown";
          } catch { return "unknown"; }
        };
        const result = gate.evaluate(
          { agentId: opts.agentIdHex, callId: safeField("toolCallId"),
            tool: safeField("toolName"),
            action: "__handler_error__", effect: "unknown", args: {} }, {});
        receipt = result.receipt;
        deliverReceipt(result.receipt);
      } catch { /* veto stands even if the halt receipt cannot be written */ }
      return { allow: false, receipt, callbackErrors,
        reason: `veto: gate handler error, fail closed: ${errorText(e)}` };
    }
  };
}

export function createGatePlugin(gate: ApprovalGate, opts: GatePluginOptions) {
  if (!gate || typeof gate !== "object" || gate.unsignedTestOnly)
    throw new Error("plugin refuses an unsigned TEST_ONLY replay gate (deployment surface requires a signed checker gate)");
  return {
    manifestVersion: 1 as const, key: "authority-proof-gate", displayName: "Authority Proof Gate",
    description: "Synthetic yard signed-policy authority checker (custom format, compiles to no external target; no Neuron integration proven): signed policy + tool registry, presenter-bound attenuated capability, tier routing, Tier 3 named approval, unknown halt, hash-only signed chained receipts.",
    hooks: {
      events: ["tool.before@v1"] as const, failureMode: "fail" as const,
      register(ctx: { on: (event: "tool.before@v1", handler: (p: ToolBeforePayload) => VetoDecision,
        options?: { priority?: number }) => () => void }) {
        return ctx.on("tool.before@v1", createGateHandler(gate, opts), { priority: 100 });
      },
    },
  };
}
