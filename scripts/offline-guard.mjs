// Offline guard: any network attempt during tests/demo throws.
// Loaded into node directly in CI (NODE_OPTIONS=--import around
// `node --test`, or `node --import` for the demo); also runnable
// locally. Never wrap npm with it: npm spawns a shell for scripts,
// and this guard blocks child_process shell-outs.
//
// Coverage (phone audit v0.7.2): fetch, http/https, net.connect AND
// net.Socket.prototype.connect (the backstop under http/https/tls/
// http2/WebSocket clients), tls.connect + TLSSocket, dgram createSocket
// + Socket send/connect/bind, http2.connect, dns callback + dns.promises
// (whole surface), WebSocket constructor, and child_process (a spawned
// curl/wget is a network exfil channel).
//
// Known limit, stated plainly: this is defense-in-depth for the test
// process, not a sandbox. ESM named imports from node: builtins are
// snapshots taken at import time, so patching module exports cannot
// retroactively replace an already-bound named import for every
// surface; the prototype patches (net.Socket, dgram.Socket) and the
// dns.promises object patch are shared-object backstops that do apply
// regardless of import style, and real network I/O still has to pass
// through a socket. child_process spawn/spawnSync of THIS node binary
// (process.execPath) stays allowed so lock-contention tests can run
// child gateways — the child inherits NODE_OPTIONS and therefore this
// same guard (forced via NODE_OPTIONS replacement, shell/inspect
// refused); spawning any other binary, or exec/execFile/fork at all,
// throws. dns.Resolver prototypes, net.Server listen, and
// worker_threads.Worker are blocked too.
import net from "node:net";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import tls from "node:tls";
import dgram from "node:dgram";
import http2 from "node:http2";
import childProcess from "node:child_process";
import workerThreads from "node:worker_threads";

const block = (name) => () => {
  throw new Error(`offline-guard: ${name} blocked (tests must be offline)`);
};

// fetch / WebSocket globals
globalThis.fetch = block("fetch");
globalThis.WebSocket = class WebSocket {
  constructor() {
    throw new Error("offline-guard: WebSocket blocked (tests must be offline)");
  }
};

// http / https
http.request = block("http.request");
http.get = block("http.get");
https.request = block("https.request");
https.get = block("https.get");

// net: module functions + Socket prototype backstop
net.connect = block("net.connect");
net.createConnection = block("net.createConnection");
net.Socket.prototype.connect = block("net.Socket.prototype.connect");
net.Server.prototype.listen = block("net.Server.prototype.listen");

// tls
tls.connect = block("tls.connect");
if (tls.TLSSocket) tls.TLSSocket.prototype.connect = block("tls.TLSSocket.prototype.connect");

// http2
http2.connect = block("http2.connect");

// dgram: factory + prototype backstop
dgram.createSocket = block("dgram.createSocket");
dgram.Socket.prototype.send = block("dgram.Socket.prototype.send");
dgram.Socket.prototype.connect = block("dgram.Socket.prototype.connect");
dgram.Socket.prototype.bind = block("dgram.Socket.prototype.bind");

// dns: callback surface + the whole promises surface
for (const name of ["lookup", "lookupService", "resolve", "resolve4", "resolve6",
  "resolveAny", "resolveCaa", "resolveCname", "resolveMx", "resolveNaptr",
  "resolveNs", "resolvePtr", "resolveSoa", "resolveSrv", "resolveTxt",
  "reverse"]) {
  if (typeof dns[name] === "function") dns[name] = block(`dns.${name}`);
  if (dns.promises && typeof dns.promises[name] === "function")
    dns.promises[name] = block(`dns.promises.${name}`);
}
if (dns.promises && typeof dns.promises.lookupService === "function")
  dns.promises.lookupService = block("dns.promises.lookupService");
// Resolver instances query c-ares directly, bypassing dns.lookup patches.
for (const ResolverClass of [dns.Resolver, dns.promises?.Resolver]) {
  if (!ResolverClass) continue;
  for (const name of ["resolve", "resolve4", "resolve6", "resolveAny",
    "resolveCaa", "resolveCname", "resolveMx", "resolveNaptr", "resolveNs",
    "resolvePtr", "resolveSoa", "resolveSrv", "resolveTxt", "reverse"])
    if (typeof ResolverClass.prototype[name] === "function")
      ResolverClass.prototype[name] = block(`dns.Resolver.prototype.${name}`);
}
// A worker thread is a fresh JS realm the guard does not patch.
workerThreads.Worker = class Worker {
  constructor() {
    throw new Error("offline-guard: worker_threads.Worker blocked (tests must be offline)");
  }
};

// child_process: no shell-out exfil. Only re-spawning this same node
// binary via spawn/spawnSync is allowed, and the guard is FORCED into
// the child: caller NODE_OPTIONS is replaced with this guard's exact
// --import (a substring check accepted fake/comment NODE_OPTIONS, and
// env-undefined inheritance left --import-loaded children unguarded).
// shell:true is refused (it concatenates args into a shell command:
// spawn(execPath, ["; curl ..."], {shell:true}) ran the shell), as are
// --inspect/--debug args (they open a network debug port).
const guardSpawn = (name, orig) => (command, args, options) => {
  const argList = Array.isArray(args) ? args : [];
  const opts = (Array.isArray(args) ? options : args) ?? {};
  const badArg = argList.find((a) => typeof a === "string" &&
    /^--(inspect|inspect-brk|debug)(=|$)/.test(a));
  if (command !== process.execPath || (opts && opts.shell) || badArg)
    throw new Error(
      `offline-guard: child_process.${name} blocked (tests must be offline; only process.execPath re-spawn, no shell, no inspect, guard forced into child)`);
  const env = { ...((opts && typeof opts === "object" && opts.env) || process.env),
    NODE_OPTIONS: `--import ${import.meta.url}` };
  return Array.isArray(args)
    ? orig(command, args, { ...opts, env })
    : orig(command, { ...opts, env });
};
childProcess.spawn = guardSpawn("spawn", childProcess.spawn);
childProcess.spawnSync = guardSpawn("spawnSync", childProcess.spawnSync);
childProcess.exec = block("child_process.exec");
childProcess.execSync = block("child_process.execSync");
childProcess.execFile = block("child_process.execFile");
childProcess.execFileSync = block("child_process.execFileSync");
childProcess.fork = block("child_process.fork");
