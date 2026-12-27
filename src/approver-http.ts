import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { parseStrictJson } from "./canonical.ts";
import type { ApproverGateway } from "./approver-gateway.ts";

/** Localhost HTTP adapter for ApproverGateway (synthetic yard).
 * Binds 127.0.0.1 only. No TLS, no CORS, no remote bind: not a
 * production channel. Strict JSON intake, 256KB body cap. */
const MAX_BODY = 256 * 1024;

function send(res: ServerResponse, status: number, body: unknown): void {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json",
    "content-length": Buffer.byteLength(text) });
  res.end(text);
}

export function createApproverHttpHandler(core: ApproverGateway) {
  return (req: IncomingMessage, res: ServerResponse): void => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const parts = url.pathname.split("/").filter(Boolean);
    const route = parts.join("/");
    const readBody = (fn: (body: Record<string, unknown>) => void): void => {
      const ct = req.headers["content-type"] ?? "";
      if (!ct.startsWith("application/json"))
        return send(res, 400, { ok: false, reasonCode: "content_type", reason: "application/json required" });
      const chunks: Buffer[] = []; let size = 0; let over = false;
      req.on("data", (c: Buffer) => {
        size += c.length;
        if (size > MAX_BODY) { over = true; return; }
        chunks.push(c);
      });
      req.on("end", () => {
        if (over) return send(res, 413, { ok: false, reasonCode: "body_too_large", reason: "body exceeds 256KB" });
        let body: unknown;
        try { body = parseStrictJson(Buffer.concat(chunks).toString("utf8")); }
        catch { return send(res, 400, { ok: false, reasonCode: "strict_json", reason: "body is not strict JSON" }); }
        if (!body || typeof body !== "object" || Array.isArray(body))
          return send(res, 400, { ok: false, reasonCode: "body_object", reason: "body must be a JSON object" });
        try { fn(body as Record<string, unknown>); }
        catch { send(res, 500, { ok: false, reasonCode: "internal", reason: "gateway error, fail closed" }); }
      });
      req.on("error", () => send(res, 400, { ok: false, reasonCode: "read_error", reason: "request read failed" }));
    };
    const authHeader = (): unknown => {
      const h = req.headers["x-approver-auth"];
      if (typeof h !== "string") return null;
      try { return parseStrictJson(Buffer.from(h, "base64url").toString("utf8")); }
      catch { return null; }
    };

    if (req.method === "POST" && route === "v1/submit")
      return readBody((b) => {
        const r = core.submit(b.proposal, b.presented ?? {});
        send(res, r.state === "PENDING_APPROVAL" ? 202 : r.ok ? 200
          : r.reasonCode === "queue_full" ? 429
          : r.reasonCode === "duplicate_call_conflict" ? 409 : 200, r);
      });
    if (req.method === "GET" && route === "v1/pending") {
      const r = core.listPending(authHeader());
      return send(res, Array.isArray(r) ? 200 : 401, Array.isArray(r) ? { ok: true, pending: r } : r);
    }
    if (req.method === "GET" && parts.length === 3 && parts[0] === "v1" && parts[1] === "pending") {
      const r = core.showPending(parts[2], authHeader());
      return send(res, "rendering" in r ? 200
        : r.reasonCode === "pending_not_found" ? 404 : 401, r);
    }
    if (req.method === "POST" && parts.length === 4 && parts[0] === "v1"
      && parts[1] === "pending" && parts[3] === "approve")
      return readBody((b) => {
        const r = core.approve(parts[2], b.approvalToken);
        send(res, r.ok ? 200 : r.reasonCode === "pending_not_found" ? 404
          : r.state === "EXPIRED" ? 410 : 409, r);
      });
    if (req.method === "POST" && parts.length === 4 && parts[0] === "v1"
      && parts[1] === "pending" && parts[3] === "deny")
      return readBody((b) => {
        const r = core.deny(parts[2], b.denyDoc);
        send(res, r.ok ? 200 : r.reasonCode === "pending_not_found" ? 404
          : r.state === "EXPIRED" ? 410 : 409, r);
      });
    if (req.method === "GET" && parts.length === 3 && parts[0] === "v1" && parts[1] === "status") {
      const r = core.status(parts[2]);
      return send(res, r.state === "UNKNOWN" ? 404 : 200, r);
    }
    const known = ["v1/submit", "v1/pending"].includes(route)
      || (parts[0] === "v1" && ["pending", "status"].includes(parts[1] ?? ""));
    return send(res, known ? 405 : 404,
      { ok: false, reasonCode: known ? "method_not_allowed" : "not_found", reason: "unknown route/method" });
  };
}

export function listenApproverGateway(core: ApproverGateway, port: number): Server {
  const server = createServer(createApproverHttpHandler(core));
  server.listen(port, "127.0.0.1");
  return server;
}
