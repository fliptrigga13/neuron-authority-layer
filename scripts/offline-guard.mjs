// Offline guard: any network attempt during tests/demo throws.
// Loaded via NODE_OPTIONS=--import in CI; also runnable locally.
import net from "node:net";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
const block = (name) => () => { throw new Error(`offline-guard: ${name} blocked (tests must be offline)`); };
net.connect = block("net.connect");
net.createConnection = block("net.createConnection");
dns.lookup = block("dns.lookup");
dns.resolve = block("dns.resolve");
http.request = block("http.request");
http.get = block("http.get");
https.request = block("https.request");
https.get = block("https.get");
globalThis.fetch = block("fetch");
