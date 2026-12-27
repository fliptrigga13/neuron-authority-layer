import { createHash } from "node:crypto";
/** Deterministic JSON + intake snapshot. Round 2: snapshot rejects accessors
 * (getter TOCTOU), bigint/function/symbol/Date/class/circular/undefined,
 * non-finite/-0/unsafe-integer numbers, then deep-freezes the clone. */
const MAX_DEPTH = 32;
/** Canonical hashing budget (internal state hashes grow with spend history);
 * intake snapshotFreeze keeps its own tighter 10k-node DoS budget below. */
const MAX_NODES = 1_000_000;
/** plainArrayValues length budgets (v0.7.6): intake lists 10k (snapshot
 * node budget), log/state lists 1M (canonical node budget). Every caller
 * passes one; a huge dense array refuses O(1) before descriptor reads. */
export const PLAIN_ARRAY_INTAKE_MAX = 10000;
export const PLAIN_ARRAY_LOG_MAX = MAX_NODES;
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
/** Strict canonical string rule (Gemini audit v2): NFC only, LF only
 * (any CR refused, caller normalizes before signing), no lone
 * surrogates (not valid Unicode scalar text; UTF-8 encoders disagree). */
export function canonicalStringProblem(s: string): string | null {
  if (s.includes("\r")) return "CR refused (LF only)";
  // DEL (0x7f) is a control character some parsers/terminals strip or
  // reinterpret; it has no place in signed/canonical text (phone audit).
  if (s.includes("\u007f")) return "DEL (0x7f) refused";
  if (s.normalize("NFC") !== s) return "non-NFC string refused";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const d = s.charCodeAt(i + 1);
      if (!(d >= 0xdc00 && d <= 0xdfff)) return "lone surrogate refused";
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return "lone surrogate refused";
  }
  return null;
}

/** Plain-array fence (v0.7.4 reverse audit): Array.isArray alone admits
 * subclasses whose prototype lies (map/includes/species), extra own
 * props invisible to hashing, holes that collide with shorter arrays,
 * and accessor indices that run getters during hashing. Returns element
 * values read from data descriptors by index loop; never calls any
 * method on the unvalidated array. Throws on any non-plain shape. */
export function plainArrayValues(v: unknown, label: string, maxLen?: number): unknown[] {
  if (!Array.isArray(v)) throw new Error(`${label}: not an array`);
  if (Object.getPrototypeOf(v) !== Array.prototype)
    throw new Error(`${label}: non-plain array refused`);
  const len = v.length;
  // Length budget before the descriptor loop: a huge dense array must
  // refuse in O(1), not after seconds of per-index descriptor reads
  // (v0.7.5 reverse audit, adjacent-throw pass).
  if (maxLen !== undefined && len > maxLen)
    throw new Error(`${label}: array too long (${len} > ${maxLen})`);
  const keys = Reflect.ownKeys(v);
  if (keys.length !== len + 1)
    throw new Error(`${label}: array extra/hidden fields refused`);
  const out: unknown[] = new Array(len);
  for (let i = 0; i < len; i++) {
    const d = Object.getOwnPropertyDescriptor(v, String(i));
    if (!d) throw new Error(`${label}: array hole refused`);
    if (d.get || d.set) throw new Error(`${label}: array accessor index refused`);
    if (!d.enumerable) throw new Error(`${label}: array hidden index refused`);
    out[i] = d.value;
  }
  return out;
}
export function canonicalJson(value: unknown): string {
  let nodes = 0;
  const enc = (v: unknown, depth: number): string => {
    if (++nodes > MAX_NODES) throw new Error("canonicalJson: too many nodes");
    if (depth > MAX_DEPTH) throw new Error("canonicalJson: too deep");
    if (v === null || typeof v === "boolean") return JSON.stringify(v);
    if (typeof v === "string") {
      const p = canonicalStringProblem(v);
      if (p) throw new Error(`canonicalJson: ${p}`);
      return JSON.stringify(v);
    }
    if (typeof v === "number") {
      // Integers only: floats have no cross-language canonical form here;
      // amounts are decimal strings, budgets milli-point integers.
      if (!Number.isSafeInteger(v) || Object.is(v, -0)) throw new Error("canonicalJson: non-integer/unsafe number refused");
      return JSON.stringify(v);
    }
    if (Array.isArray(v)) {
      const vals = plainArrayValues(v, "canonicalJson", MAX_NODES);
      nodes += vals.length; // sparse-length budget counted before encoding
      if (nodes > MAX_NODES) throw new Error("canonicalJson: too many nodes");
      return `[${vals.map((x) => enc(x, depth + 1)).join(",")}]`;
    }
    if (typeof v === "object") {
      const obj = v as Record<string, unknown>;
      const proto = Object.getPrototypeOf(obj);
      if (proto !== Object.prototype && proto !== null) throw new Error("canonicalJson: non-plain object");
      for (const k of Reflect.ownKeys(obj)) {
        if (typeof k !== "string") throw new Error("canonicalJson: symbol key refused");
        const kd = Object.getOwnPropertyDescriptor(obj, k);
        if (kd && !kd.enumerable) throw new Error("canonicalJson: hidden field refused");
      }
      const fields = Object.keys(obj).sort().map((k) => {
        const kp = canonicalStringProblem(k);
        if (kp) throw new Error(`canonicalJson: key ${kp}`);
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
  // Verdict helper: hostile proxies (revoked/throwing traps) must return
  // a problem string, never throw into verdict callers (v0.7.5 RA).
  try { return strictKeysInner(obj, allowed, label); }
  catch { return `${label} is not a plain object (strict schema)`; }
}
function strictKeysInner(obj: unknown, allowed: readonly string[], label: string): string | null {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return `${label} is not an object`;
  const proto = Object.getPrototypeOf(obj);
  if (proto !== Object.prototype && proto !== null)
    return `${label} is not a plain object (strict schema)`;
  // Reflect.ownKeys, not Object.keys: symbol-keyed and non-enumerable
  // fields are hidden authority a strict schema must refuse, not miss
  // (reverse audit of the phone fixes).
  for (const k of Reflect.ownKeys(obj as object)) {
    if (typeof k !== "string" || !allowed.includes(k))
      return `${label} has unknown field "${String(k)}" (strict schema)`;
    const d = Object.getOwnPropertyDescriptor(obj as object, k);
    if (d && (d.get || d.set))
      return `${label} has accessor field "${k}" (strict schema)`;
    if (d && !d.enumerable)
      return `${label} has hidden non-enumerable field "${k}" (strict schema)`;
  }
  return null;
}
/** Deep-freeze plain data only (plain objects and arrays; non-proxy).
 * Reflect.ownKeys covers symbol keys and non-enumerable fields that
 * Object.keys misses. Data descriptors only: invoking an accessor during
 * freezing would be a getter TOCTOU, so accessors fail closed. Internal-
 * slot types (Map/Set/Date/typed arrays/class instances/functions) are
 * refused, never half-frozen. Preflight collects and validates every
 * node before any freeze, so a refusal leaves the graph untouched.
 * Traverse even already-frozen parents; their children may be mutable.
 * Proxy traps cannot be detected in JS and can lie about descriptors;
 * callers must pass non-proxy plain data (built-in callers do). */
export function deepFreeze<T>(value: T): T {
  if (typeof value === "function") throw new Error("deepFreeze: function value refused");
  const seen = new Set<object>();
  const nodes: object[] = [];
  const stack: unknown[] = [value];
  while (stack.length) {
    const v = stack.pop();
    if (!v || typeof v !== "object" || seen.has(v)) continue;
    if (seen.size >= MAX_NODES) throw new Error("deepFreeze: too many nodes");
    const proto = Object.getPrototypeOf(v);
    if (Array.isArray(v)) {
      // Array subclasses carry a custom prototype (methods, species,
      // hidden state) the plain-data fence must refuse, not freeze
      // (Gemini v0.7.3 fixes-pack audit, proven minor break).
      if (proto !== Array.prototype)
        throw new Error("deepFreeze: non-plain array refused");
    } else if (proto !== Object.prototype && proto !== null) {
      throw new Error("deepFreeze: non-plain object refused");
    }
    seen.add(v); nodes.push(v);
    for (const k of Reflect.ownKeys(v)) {
      const d = Object.getOwnPropertyDescriptor(v, k);
      if (!d) continue;
      if (d.get || d.set) throw new Error("deepFreeze: accessor property refused");
      if (d.value && typeof d.value === "object") stack.push(d.value);
      else if (typeof d.value === "function") throw new Error("deepFreeze: function value refused");
    }
  }
  for (const n of nodes) Object.freeze(n);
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
      const vals = plainArrayValues(v, "snapshot", SNAPSHOT_MAX_NODES);
      nodes += vals.length; // sparse-length budget counted before cloning
      if (nodes > SNAPSHOT_MAX_NODES) throw new Error("snapshot: too many nodes");
      const out = vals.map((x) => clone(x, depth + 1)); seen.delete(v); return Object.freeze(out);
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
/** Strict JSON text intake (Gemini audit v2 + phone audit v0.7.2):
 * JSON.parse silently keeps the last duplicate key, rounds unsafe
 * integers, normalizes -0 to 0, and materializes "__proto__" keys that
 * downstream spreads/assignments can turn into prototype pollution, so
 * parser A can approve what parser B reads differently. Scan first:
 * duplicate keys at any object level (after escape decoding, so "a"
 * and "\u0061" collide), "__proto__" keys, CR bytes, DEL (0x7f) raw or
 * escaped, non-NFC/lone-surrogate strings, non-integer numbers, -0,
 * and integers outside the safe range are refused before JSON.parse
 * runs. Throws on any problem; callers fail closed. */
const LITERAL_RE = /(true|false|null|-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?)/y;
export function parseStrictJson(raw: string): unknown {
  if (typeof raw !== "string" || raw.includes("\r")) throw new Error("strictJson: CR refused (LF only)");
  if (typeof raw === "string" && raw.includes("\u007f"))
    throw new Error("strictJson: DEL (0x7f) refused");
  let i = 0; const n = raw.length; let nodes = 0;
  const ws = () => { while (i < n && (raw[i] === " " || raw[i] === "\n" || raw[i] === "\t")) i++; };
  const str = (): string => {
    if (raw[i] !== '"') throw new Error("strictJson: expected string");
    let j = i + 1;
    while (j < n) {
      const c = raw[j];
      if (c === "\\") { j += 2; continue; }
      if (c === '"') break;
      if (c < " ") throw new Error("strictJson: control char in string");
      j++;
    }
    if (j >= n) throw new Error("strictJson: unterminated string");
    const token = raw.slice(i, j + 1); i = j + 1;
    let decoded: unknown;
    try { decoded = JSON.parse(token); } catch { throw new Error("strictJson: bad string escape"); }
    const p = canonicalStringProblem(decoded as string);
    if (p) throw new Error(`strictJson: ${p}`);
    return decoded as string;
  };
  const value = (depth: number): void => {
    if (++nodes > MAX_NODES) throw new Error("strictJson: too many nodes (intake size bound)");
    if (depth > MAX_DEPTH) throw new Error("strictJson: too deep");
    ws();
    const c = raw[i];
    if (c === "{") {
      i++; ws(); const seen = new Set<string>();
      if (raw[i] === "}") { i++; return; }
      for (;;) {
        ws(); const k = str();
        if (k === "__proto__")
          throw new Error('strictJson: "__proto__" key refused (prototype pollution)');
        if (seen.has(k)) throw new Error(`strictJson: duplicate key "${k}" refused`);
        seen.add(k); ws();
        if (raw[i] !== ":") throw new Error("strictJson: expected colon");
        i++; value(depth + 1); ws();
        if (raw[i] === ",") { i++; continue; }
        if (raw[i] === "}") { i++; return; }
        throw new Error("strictJson: expected comma or }");
      }
    }
    if (c === "[") {
      i++; ws();
      if (raw[i] === "]") { i++; return; }
      for (;;) {
        value(depth + 1); ws();
        if (raw[i] === ",") { i++; continue; }
        if (raw[i] === "]") { i++; return; }
        throw new Error("strictJson: expected comma or ]");
      }
    }
    if (c === '"') { str(); return; }
    // Sticky regex anchored at i: slicing raw.slice(i) per literal
    // copies the whole remainder each time (O(n^2) CPU/memory on a
    // long array of numbers — a CPU DoS in state-file intake).
    LITERAL_RE.lastIndex = i;
    const m = LITERAL_RE.exec(raw);
    if (!m) throw new Error("strictJson: bad literal");
    if (m[3] || m[4]) throw new Error("strictJson: non-integer number refused (amounts are decimal strings)");
    const token = m[0];
    if (token === "-0") throw new Error("strictJson: -0 refused (sign of zero is not canonical)");
    if (token !== "true" && token !== "false" && token !== "null") {
      // JSON.parse would silently round 9007199254740993 to ...992;
      // compare exactly with BigInt before any Number conversion.
      const v = BigInt(token);
      if (v > BigInt(Number.MAX_SAFE_INTEGER) || v < BigInt(Number.MIN_SAFE_INTEGER))
        throw new Error("strictJson: unsafe integer refused (outside safe-integer range)");
    }
    i += token.length;
  };
  value(0); ws();
  if (i !== n) throw new Error("strictJson: trailing data refused");
  return JSON.parse(raw);
}
