import { createHash } from "node:crypto";
/** Deterministic JSON + intake snapshot. Round 2: snapshot rejects accessors
 * (getter TOCTOU), bigint/function/symbol/Date/class/circular/undefined,
 * non-finite/-0/unsafe-integer numbers, then deep-freezes the clone. */
const MAX_DEPTH = 32;
/** Canonical hashing budget (internal state hashes grow with spend history);
 * intake snapshotFreeze keeps its own tighter 10k-node DoS budget below. */
const MAX_NODES = 1_000_000;
const SNAPSHOT_MAX_NODES = 10000;
const SNAPSHOT_MAX_STRING = 65536;
const SNAPSHOT_MAX_TOTAL_CHARS = 262144;
/** Safe error text for hostile throwables (L1/L6/L7 family). Never invokes
 * a getter: the message is read from a data descriptor only, so an object
 * whose message accessor throws yields a fixed fallback. Bounded length.
 * This is the ONLY error-text path in src/; grep for a dot-message
 * dereference must stay empty. */
export function errorText(e: unknown): string {
  try {
    if (typeof e === "string") return e.slice(0, 500) || "unknown error";
    if (e && (typeof e === "object" || typeof e === "function")) {
      let obj: object | null = e as object;
      for (let depth = 0; obj && depth < 8; depth++) {
        const d = Object.getOwnPropertyDescriptor(obj, "message");
        if (d) {
          if (d.get || d.set) return "unknown error (hostile message accessor)";
          if (typeof d.value === "string" && d.value) return d.value.slice(0, 500);
          return "unknown error";
        }
        obj = Object.getPrototypeOf(obj);
      }
      return "unknown error";
    }
    if (typeof e === "number" || typeof e === "boolean" || typeof e === "bigint")
      return String(e).slice(0, 500);
    return "unknown error";
  } catch { return "unknown error"; }
}
export function canonicalJson(value: unknown): string {
  let nodes = 0;
  const enc = (v: unknown, depth: number): string => {
    if (++nodes > MAX_NODES) throw new Error("canonicalJson: too many nodes");
    if (depth > MAX_DEPTH) throw new Error("canonicalJson: too deep");
    if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
    if (typeof v === "number") {
      if (!Number.isFinite(v) || Object.is(v, -0)) throw new Error("canonicalJson: bad number");
      if (Number.isInteger(v) && !Number.isSafeInteger(v)) throw new Error("canonicalJson: unsafe integer");
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) return `[${v.map((x) => enc(x, depth + 1)).join(",")}]`;
    if (typeof v === "object") {
      const obj = v as Record<string, unknown>;
      const proto = Object.getPrototypeOf(obj);
      if (proto !== Object.prototype && proto !== null) throw new Error("canonicalJson: non-plain object");
      const fields = Object.keys(obj).sort().map((k) => {
        const d = Object.getOwnPropertyDescriptor(obj, k);
        if (!d || d.get || d.set) throw new Error("canonicalJson: accessor field");
        if (d.value === undefined) throw new Error("canonicalJson: undefined field");
        return `${JSON.stringify(k)}:${enc(d.value, depth + 1)}`;
      });
      return `{${fields.join(",")}}`;
    }
    throw new Error(`canonicalJson: unsupported type ${typeof v}`);
  };
  return enc(value, 0);
}
export const sha256 = (...parts: Uint8Array[]): Buffer => {
  const h = createHash("sha256"); for (const p of parts) h.update(p); return h.digest();
};
export const hashJson = (value: unknown): string => sha256(Buffer.from(canonicalJson(value), "utf8")).toString("hex");
export const isHex64 = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
export const isHex128 = (v: unknown): v is string => typeof v === "string" && /^[0-9a-f]{128}$/.test(v);
export function parseAmount(v: unknown): bigint | null {
  if (typeof v !== "string" || v.length === 0 || v.length > 78) return null;
  if (!/^(0|[1-9][0-9]*)$/.test(v)) return null;
  try { return BigInt(v); } catch { return null; }
}
export function isCleanString(v: unknown): v is string {
  if (typeof v !== "string" || v.length === 0 || v.length > 512) return false;
  if (v !== v.trim() || v.normalize("NFC") !== v) return false;
  if (/[\u0000-\u001f\u007f\u061c\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/.test(v)) return false;
  return true;
}
export function strictKeys(obj: unknown, allowed: readonly string[], label: string): string | null {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return `${label} is not an object`;
  for (const k of Object.keys(obj as object)) if (!allowed.includes(k)) return `${label} has unknown field "${k}" (strict schema)`;
  return null;
}
export function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    for (const k of Object.keys(value as object)) deepFreeze((value as Record<string, unknown>)[k]);
    Object.freeze(value);
  }
  return value;
}
export function snapshotFreeze<T>(value: T): T {
  let nodes = 0; let totalChars = 0; const seen = new Set<object>();
  const clone = (v: unknown, depth: number): unknown => {
    if (++nodes > SNAPSHOT_MAX_NODES) throw new Error("snapshot: too many nodes");
    if (depth > MAX_DEPTH) throw new Error("snapshot: too deep");
    if (typeof v === "string") {
      totalChars += v.length;
      if (v.length > SNAPSHOT_MAX_STRING || totalChars > SNAPSHOT_MAX_TOTAL_CHARS)
        throw new Error("snapshot: string too large (arg size bound)");
      return v;
    }
    if (v === null || typeof v === "boolean") return v;
    if (typeof v === "number") {
      if (!Number.isFinite(v) || Object.is(v, -0)) throw new Error("snapshot: bad number");
      if (Number.isInteger(v) && !Number.isSafeInteger(v)) throw new Error("snapshot: unsafe integer");
      return v;
    }
    if (Array.isArray(v)) {
      if (seen.has(v)) throw new Error("snapshot: circular"); seen.add(v);
      for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(v)))
        if (k !== "length" && (d.get || d.set)) throw new Error("snapshot: accessor property");
      if (Object.getOwnPropertySymbols(v).length) throw new Error("snapshot: symbol key");
      const out = v.map((x) => clone(x, depth + 1)); seen.delete(v); return Object.freeze(out);
    }
    if (typeof v === "object") {
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new Error("snapshot: non-plain object");
      if (seen.has(v as object)) throw new Error("snapshot: circular"); seen.add(v as object);
      if (Object.getOwnPropertySymbols(v).length) throw new Error("snapshot: symbol key");
      const out: Record<string, unknown> = Object.create(null);
      for (const [k, d] of Object.entries(Object.getOwnPropertyDescriptors(v))) {
        if (d.get || d.set) throw new Error(`snapshot: accessor property "${k}"`);
        if (!d.enumerable) throw new Error(`snapshot: non-enumerable field "${k}"`);
        if (d.value === undefined) throw new Error(`snapshot: undefined field "${k}"`);
        Object.defineProperty(out, k, { value: clone(d.value, depth + 1), enumerable: true, writable: false, configurable: false });
      }
      seen.delete(v as object); return Object.freeze(out);
    }
    throw new Error(`snapshot: unsupported type ${typeof v}`);
  };
  return clone(value, 0) as T;
}
