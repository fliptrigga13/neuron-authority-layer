import { DOMAINS, generateTestKey, signed, type Signed } from "../src/keys.ts";
import { compilePolicy, type PolicyDoc } from "../src/policy.ts";
import { mintCapability, type CapabilityDoc } from "../src/capability.ts";
import {
  ApprovalGate, approvalTokenFor, buildCertificate, presenterProofFor, signAdmin,
  type ActionCertificate, type AdminDoc, type ApprovalTokenDoc, type Proposal,
} from "../src/gate.ts";
import { signEvidence, type EvidenceCommitment, type UnsignedEvidence } from "../src/evidence.ts";
import { hashJson } from "../src/canonical.ts";
import type { AuthorityStore } from "../src/store.ts";

export const NOW = 1_800_000_000_000;
export const EVAL = NOW + 1000;
export const AGENT_ID = hashJson("agent");
export const SUB_ID = hashJson("sub-agent");

export function fixture(policyOverrides: Partial<PolicyDoc> = {},
  gateOpts: { store?: AuthorityStore; now?: () => number; session?: boolean } = {}) {
  const issuer = generateTestKey("TEST issuer");
  const approver = generateTestKey("TEST approver ApproverA");
  const agent = generateTestKey("TEST agent");
  const sub = generateTestKey("TEST sub-agent");
  const checker = generateTestKey("TEST checker");
  const evidenceIssuer = generateTestKey("TEST evidence issuer");
  const doc: PolicyDoc = {
    v: 3, issuer: issuer.name, version: 1,
    issuedAt: NOW, expiresAt: NOW + 86_400_000,
    approvers: [{ name: "ApproverA", publicKeyHex: approver.publicKeyHex }],
    agents: [
      { agentId: AGENT_ID, publicKeyHex: agent.publicKeyHex },
      { agentId: SUB_ID, publicKeyHex: sub.publicKeyHex },
    ],
    evidenceIssuers: [{ name: "TEST evidence issuer", publicKeyHex: evidenceIssuer.publicKeyHex,
      kinds: ["model", "tool", "payment", "data"] }],
    checkerPublicKeyHex: checker.publicKeyHex,
    rules: [
      { action: "read", effects: ["read"], autoTierCeiling: 0 },
      { action: "pay_tool", effects: ["money"], autoTierCeiling: 1,
        maxAmount: "5000000", askFirstAbove: "1000000",
        allowedRecipients: ["PayeeA"], allowedTools: ["paid_api"], allowedMints: ["Mint"],
        periodLimit: "3000000", periodSeconds: 86400 },
      { action: "send_message", effects: ["external_send", "irreversible_person"], autoTierCeiling: 0 },
      { action: "export_data", effects: ["data_release"], autoTierCeiling: 0 },
      { action: "write_doc", effects: ["write_reversible"], autoTierCeiling: 1,
        maxAmount: "500000", askFirstAbove: "100000", allowedRecipients: ["PayeeA"],
        periodLimit: "1000000", periodSeconds: 86400 },
    ],
    toolRegistry: [
      { tool: "search", action: "read", effects: ["read"], allowedArgs: ["q"] },
      { tool: "paid_api", action: "pay_tool", effects: ["money"],
        allowedArgs: ["endpoint", "amount", "recipient"], amountArg: "amount", recipientArg: "recipient" },
      { tool: "messenger", action: "send_message", effects: ["external_send", "irreversible_person"],
        allowedArgs: ["to", "text"] },
      { tool: "exporter", action: "export_data", effects: ["data_release"], allowedArgs: ["dataset"] },
      { tool: "writer", action: "write_doc", effects: ["write_reversible"],
        allowedArgs: ["to", "amount", "text"], amountArg: "amount", recipientArg: "to" },
    ],
    forbids: [
      { id: "no-payee-blocked", recipient: "BlockedPayee", reason: "blocked payee" },
      { id: "no-huge-pay", action: "pay_tool", minAmount: "4000000", reason: "payments at/above 4.00 forbidden outright" },
    ],
    revokedCapabilityIds: [], revokedNonces: [],
    maxDelegationDepth: 3, approvalMaxAgeMs: 600_000,
    evidence: { tier2MaxAgeMs: 300_000, tier3MaxAgeMs: 120_000,
      requiredTier2: [], requiredTier3: ["memory"] },
    mints: [{ mint: "Mint", label: "TEST Mint (synthetic)", decimals: 6 }],
    ...policyOverrides,
  };
  const trusted = new Map([[issuer.name, issuer.publicKeyHex]]);
  const signedPolicy = signed(issuer, DOMAINS.policy, doc);
  const policy = compilePolicy(signedPolicy, trusted);
  const capDoc: CapabilityDoc = {
    v: 3, id: "cap1", policyHash: policy.policyHash,
    holder: AGENT_ID, holderPublicKeyHex: agent.publicKeyHex,
    actions: ["read", "pay_tool", "send_message", "export_data", "write_doc"],
    tools: ["paid_api", "search", "messenger", "exporter", "writer"],
    effects: ["read", "money", "external_send", "irreversible_person", "data_release", "write_reversible"],
    maxAmount: "500000", recipients: ["PayeeA"], mints: ["Mint"],
    notBefore: NOW, expiresAt: NOW + 3600_000, tierCeiling: 1, delegationDepthRemaining: 2,
  };
  const chain = [mintCapability(issuer, capDoc, { policy })];
  const gate = new ApprovalGate(policy, {
    now: gateOpts.now ?? (() => EVAL), checkerKey: checker, store: gateOpts.store,
    includeAuditPayload: true,
    ...(gateOpts.session === false ? {} : { sessionAgentId: AGENT_ID, sessionKey: agent }),
  });

  let callSeq = 0;
  const pay = (amount: string, extra: Partial<Proposal> = {}): Proposal => ({
    agentId: AGENT_ID, callId: `c-${++callSeq}`, tool: "paid_api",
    action: "pay_tool", effect: "money", args: { endpoint: "/x" },
    amount, mint: "Mint", recipient: "PayeeA", ...extra,
  });
  const read = (extra: Partial<Proposal> = {}): Proposal => ({
    agentId: AGENT_ID, callId: `r-${++callSeq}`, tool: "search", action: "read",
    effect: "read", args: { q: "neuron" }, ...extra,
  });

  const memoryEvidence = (extra: Partial<UnsignedEvidence> = {}): EvidenceCommitment => {
    const doc: Record<string, unknown> = {
      kind: "memory", hash: hashJson("memory-record-1"), source: "synthetic-memory",
      issuedAt: EVAL - 1000, expiresAt: EVAL + 600_000, approvedBy: "ApproverA", ...extra,
    };
    for (const k of Object.keys(doc)) if (doc[k] === undefined) delete doc[k];
    return signEvidence(approver, (extra.approvedBy as string) ?? "ApproverA", doc as UnsignedEvidence);
  };

  let certSeq = 0;
  const certificateFor = (p: Proposal, tier: 2 | 3,
    opts: { evidence?: EvidenceCommitment[]; chain?: Signed<CapabilityDoc>[] | null;
      gateRef?: ApprovalGate } = {}): ActionCertificate =>
    buildCertificate({ proposal: p, policy,
      capabilityChain: opts.chain === null ? undefined : (opts.chain ?? chain),
      evidence: opts.evidence ?? [],
      allowanceHash: (opts.gateRef ?? gate).allowanceHashFor(p.action),
      tier, nonce: `cert-${++certSeq}`, expiresAt: EVAL + 300_000 });

  let nonceSeq = 0;
  const tokenFor = (p: Proposal, tier: 2 | 3,
    opts: { nonce?: string; evidence?: EvidenceCommitment[];
      chain?: Signed<CapabilityDoc>[] | null; extra?: Partial<ApprovalTokenDoc> } = {}) =>
    approvalTokenFor(approver, { approver: "ApproverA", proposal: p, policy,
      capabilityChain: opts.chain === null ? null : (opts.chain ?? chain),
      evidence: opts.evidence ?? [], tier, nonce: opts.nonce ?? `n-${++nonceSeq}`,
      issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000, extra: opts.extra });

  let proofSeq = 0;
  const proofFor = (p: Proposal, key = agent, chainArg: Signed<CapabilityDoc>[] | null = chain) =>
    presenterProofFor(key, { proposal: p, capabilityChain: chainArg, policy,
      nonce: `proof-${++proofSeq}`, issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });

  const present = (p: Proposal, tier: 2 | 3,
    opts: { evidence?: EvidenceCommitment[]; nonce?: string } = {}) => ({
    capabilityChain: chain, evidence: opts.evidence ?? [],
    certificate: certificateFor(p, tier, { evidence: opts.evidence }),
    approvalToken: tokenFor(p, tier, { evidence: opts.evidence, nonce: opts.nonce }),
    presenterProof: proofFor(p),
  });

  let adminSeq = 0;
  const admin = (action: AdminDoc["action"], target: string | null = null, key = issuer) =>
    signAdmin(key, { v: 1, action, target, policyHash: policy.policyHash,
      nonce: `admin-${++adminSeq}`, issuedAt: EVAL - 1000, expiresAt: EVAL + 300_000 });

  const pins = { trustedIssuers: trusted, pinnedPolicyHash: policy.policyHash,
    pinnedCheckerPublicKeyHex: checker.publicKeyHex };

  return { issuer, approver, agent, sub, checker, evidenceIssuer, doc, trusted, signedPolicy,
    policy, capDoc, chain, gate, pay, read, memoryEvidence, certificateFor, tokenFor,
    proofFor, present, admin, pins, agentId: AGENT_ID, subId: SUB_ID };
}
