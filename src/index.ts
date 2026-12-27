export * from "./canonical.ts";
// Narrowed (Gemini audit P2-2): raw signing helpers (signDoc,
// cloneKeyPair) are not public surface; importers get verification,
// domains, and test-key generation only.
export { DOMAINS, SIGNATURE_ALG, generateTestKey, keyMaterialProblem, signed,
  signedEnvelopeProblem, verifyDoc, type KeyPair, type Signed } from "./keys.ts";
export * from "./policy.ts";
export * from "./capability.ts";
export * from "./evidence.ts";
export * from "./neuron.ts";
export * from "./store.ts";
export * from "./gate.ts";
export * from "./verify.ts";
export * from "./plugin.ts";
export * from "./decision.ts";
export * from "./autonomous.ts";

export * from "./solana-anchor.ts";
export * from "./approver-gateway.ts";
