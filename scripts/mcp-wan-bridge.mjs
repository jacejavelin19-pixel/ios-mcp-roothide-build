#!/usr/bin/env node
/**
 * iOS MCP v3.0.0 Wi-Fi + Cellular WAN Reverse Bridge, Event Relay & Multi-Path Router (Host Daemon)
 *
 * Preserves 100% of v2.2.4 reverse-TCP (8091), local HTTP (8090), and MCP-ROTATING queue behavior.
 * Adds:
 *   - GET /health returning structured reachability, transport, respring heuristic, and client counts
 *   - Respring/reconnect backoff queue (250->500->1000->2000ms up to --respring-wait-ms, 503 JSON on expiry)
 *   - Local SSE (GET /events) + RFC 6455 WebSocket (GET /ws) relay backed by 1 upstream /events stream
 *   - Optional loopback-only --enable-host-ipatool hook (POST /host/ipatool_download)
 *
 * Zero external npm dependencies (Node.js standard library only).
 *
 * Usage:
 *   node scripts/mcp-wan-bridge.mjs --http-port 8090 --bridge-port 8091 [--bridge-secret <secret>]
 *     [--respring-wait-ms 15000] [--enable-host-ipatool] [--ipatool-bin ipatool]
 */

import net from "node:net";
import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFile } from "node:child_process";

const VERSION = "3.0.0";
const RFC6455_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_WS_FRAME_BYTES = 1024 * 1024;
const EVENT_RING_CAPACITY = 256;
const SAFE_BUFFER_LIMIT = 64 * 1024;
const SSE_KEEPALIVE_MS = 15000;
const HOST_IPATOOL_MAX_BODY = 32 * 1024;

function parseArgs(argv) {
  const opts = {
    httpHost: process.env.IOS_MCP_HTTP_HOST || "127.0.0.1",
    httpPort: Number(process.env.IOS_MCP_HTTP_PORT || 8090),
    bridgeHost: process.env.IOS_MCP_BRIDGE_BIND || "::",
    bridgePort: Number(process.env.IOS_MCP_BRIDGE_PORT || 8091),
    phoneIp: process.env.IOS_MCP_PHONE_IP || "",
    phonePort: Number(process.env.IOS_MCP_PHONE_PORT || 8090),
    tailscaleIp: process.env.IOS_MCP_TAILSCALE_IP || "",
    bridgeSecret: process.env.IOS_MCP_BRIDGE_SECRET || process.env.IOS_MCP_AUTH_TOKEN || "",
    rotateWaitMs: Number(process.env.IOS_MCP_ROTATE_WAIT_MS || 30000),
    respringWaitMs: Number(process.env.IOS_MCP_RESPRING_WAIT_MS || 15000),
    enableHostIpatool: process.env.IOS_MCP_ENABLE_HOST_IPATOOL === "1",
    ipatoolBin: process.env.IOS_MCP_IPATOOL_BIN || "ipatool",
    stateFile: path.join(os.homedir(), ".ios-mcp-wan-state.json"),
  };

  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--http-host" && argv[i + 1]) opts.httpHost = argv[++i];
    else if (a === "--http-port" && argv[i + 1]) opts.httpPort = Number(argv[++i]);
    else if (a === "--bridge-host" && argv[i + 1]) opts.bridgeHost = argv[++i];
    else if (a === "--bridge-port" && argv[i + 1]) opts.bridgePort = Number(argv[++i]);
    else if (a === "--phone-ip" && argv[i + 1]) opts.phoneIp = argv[++i];
    else if (a === "--phone-port" && argv[i + 1]) opts.phonePort = Number(argv[++i]);
    else if (a === "--tailscale-ip" && argv[i + 1]) opts.tailscaleIp = argv[++i];
    else if ((a === "--bridge-secret" || a === "--token") && argv[i + 1]) opts.bridgeSecret = argv[++i];
    else if (a === "--rotate-wait-ms" && argv[i + 1]) opts.rotateWaitMs = Number(argv[++i]);
    else if (a === "--respring-wait-ms" && argv[i + 1]) opts.respringWaitMs = Number(argv[++i]);
    else if (a === "--enable-host-ipatool") opts.enableHostIpatool = true;
    else if (a === "--ipatool-bin" && argv[i + 1]) opts.ipatoolBin = argv[++i];
    else if (a === "--state-file" && argv[i + 1]) opts.stateFile = argv[++i];
  }
  if (!Number.isFinite(opts.respringWaitMs) || opts.respringWaitMs < 500) {
    opts.respringWaitMs = 15000;
  }
  if (!Number.isFinite(opts.rotateWaitMs) || opts.rotateWaitMs < 1000) {
    opts.rotateWaitMs = 30000;
  }
  return opts;
}

const opts = parseArgs(process.argv);

const pool = [];
const pendingWaiters = [];
let rotatingUntilMs = 0;
let lastRotationNotice = null;
let lastTransportUsed = "reconnecting";
let lastDirectOkAt = 0;
let lastDisconnectAt = 0;
let consecutiveFailures = 0;
let shuttingDown = false;

let lastPhoneHello = {
  wifi_ip: opts.phoneIp || "",
  wifi_ipv4: opts.phoneIp || "",
  cellular_ipv4: "",
  cellular_ipv6: "",
  vpn_ip: opts.tailscaleIp || "",
  vpn_tailscale_ipv4: opts.tailscaleIp || "",
  port: opts.phonePort || 8090,
  bound_if: "unknown",
  bound_interface: "unknown",
  remoteAddress: "",
  lastSeenAt: 0,
};

let metrics = {
  totalRequests: 0,
  routedViaReverseBridge: 0,
  routedViaDirectSocket: 0,
  queuedDuringRotation: 0,
  respringRetries: 0,
  respringTimeouts: 0,
  rejectedBadSecret: 0,
  failedRequests: 0,
  totalBridgeHandshakes: 0,
  eventsRelayed: 0,
  hostIpatoolUploads: 0,
};

try {
  if (fs.existsSync(opts.stateFile)) {
    const saved = JSON.parse(fs.readFileSync(opts.stateFile, "utf8"));
    lastPhoneHello = { ...lastPhoneHello, ...saved };
    if (opts.phoneIp) {
      lastPhoneHello.wifi_ip = opts.phoneIp;
      lastPhoneHello.wifi_ipv4 = opts.phoneIp;
    }
    if (opts.tailscaleIp) {
      lastPhoneHello.vpn_ip = opts.tailscaleIp;
      lastPhoneHello.vpn_tailscale_ipv4 = opts.tailscaleIp;
    }
  }
} catch {}

let savingState = false;
let pendingState = null;

function flushPhoneState() {
  if (savingState || pendingState === null) return;
  const snapshot = pendingState;
  pendingState = null;
  savingState = true;
  const done = () => {
    savingState = false;
    flushPhoneState();
  };
  try {
    fs.writeFile(opts.stateFile, snapshot, "utf8", done);
  } catch {
    done();
  }
}

function saveLastPhoneState() {
  try {
    pendingState = JSON.stringify(lastPhoneHello, null, 2) + "\n";
    flushPhoneState();
  } catch {}
}

function getLocalHostAddresses() {
  const ifs = os.networkInterfaces();
  const out = [];
  for (const [name, list] of Object.entries(ifs)) {
    for (const info of list || []) {
      if (info.internal) continue;
      if (info.family === "IPv4" || (info.family === "IPv6" && !info.address.startsWith("fe80:"))) {
        out.push({ interface: name, family: info.family, address: info.address });
      }
    }
  }
  return out;
}

function isLoopbackAddress(addr) {
  if (!addr) return false;
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

function constantTimeEquals(a, b) {
  const ba = Buffer.from(String(a || ""), "utf8");
  const bb = Buffer.from(String(b || ""), "utf8");
  if (ba.length !== bb.length) {
    crypto.timingSafeEqual(ba, Buffer.alloc(ba.length));
    return false;
  }
  return crypto.timingSafeEqual(ba, bb);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function parseHTTPHeaderBlock(buf) {
  const sep = buf.indexOf("\r\n\r\n");
  if (sep === -1) return null;
  const headText = buf.subarray(0, sep).toString("utf8");
  const lines = headText.split("\r\n");
  const reqLine = lines[0] || "";
  const parts = reqLine.split(" ");
  const method = parts[0] || "";
  const rawTarget = parts[1] || "/";
  const httpVersion = parts[2] || "HTTP/1.1";
  const qIdx = rawTarget.indexOf("?");
  const pathname = qIdx === -1 ? rawTarget : rawTarget.slice(0, qIdx);
  const queryString = qIdx === -1 ? "" : rawTarget.slice(qIdx + 1);
  const headers = Object.create(null);
  for (let i = 1; i < lines.length; i++) {
    const colon = lines[i].indexOf(":");
    if (colon <= 0) continue;
    const key = lines[i].slice(0, colon).trim().toLowerCase();
    const val = lines[i].slice(colon + 1).trim();
    headers[key] = val;
  }
  const contentLength = headers["content-length"] ? Number(headers["content-length"]) : -1;
  const chunked = (headers["transfer-encoding"] || "").toLowerCase().includes("chunked");
  const query = new URLSearchParams(queryString);
  return {
    headerEnd: sep + 4,
    method,
    rawTarget,
    pathname,
    queryString,
    query,
    httpVersion,
    headers,
    contentLength: Number.isFinite(contentLength) && contentLength >= 0 ? contentLength : -1,
    chunked,
  };
}

function sendJSON(socket, statusCode, statusText, obj, extraHeaders = {}) {
  if (socket.destroyed || !socket.writable) return;
  const body = JSON.stringify(obj);
  const extras = Object.entries(extraHeaders)
    .map(([k, v]) => `${k}: ${v}\r\n`)
    .join("");
  const resp =
    `HTTP/1.1 ${statusCode} ${statusText}\r\n` +
    `Content-Type: application/json\r\n` +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    extras +
    `Connection: close\r\n\r\n` +
    body;
  try {
    socket.end(resp);
  } catch {}
}

/**
 * 1. Reverse Bridge Pool & Listener (TCP 8091)
 */
function removeSocketFromPool(sock) {
  const idx = pool.findIndex((entry) => entry.socket === sock);
  if (idx !== -1) {
    pool.splice(idx, 1);
    lastDisconnectAt = Date.now();
  }
}

function acquireReverseBridgeSocket(reserveForRPC = false) {
  const minRemain = reserveForRPC ? 1 : 0;
  if (pool.length <= minRemain) return null;
  while (pool.length > minRemain) {
    const entry = pool.shift();
    if (entry && entry.socket && !entry.socket.destroyed && entry.socket.writable && entry.socket.readable) {
      entry.detachHandshakeListeners();
      return entry.socket;
    }
  }
  return null;
}

function wakePendingWaiters() {
  while (pendingWaiters.length > 0 && pool.length > 0) {
    const sock = acquireReverseBridgeSocket(false);
    if (!sock) break;
    const waiter = pendingWaiters.shift();
    clearTimeout(waiter.timer);
    waiter.resolve(sock);
  }
}

function waitForReverseBridgeSocket(timeoutMs, abortTarget = null) {
  const immediate = acquireReverseBridgeSocket(false);
  if (immediate) return Promise.resolve(immediate);
  if (abortTarget && (abortTarget.destroyed || !abortTarget.writable)) return Promise.resolve(null);
  return new Promise((resolve) => {
    const waiter = {
      timer: null,
      resolve: (socket) => {
        clearTimeout(waiter.timer);
        if (abortTarget) abortTarget.removeListener("close", cancel);
        resolve(socket);
      },
    };
    const cancel = () => {
      const idx = pendingWaiters.indexOf(waiter);
      if (idx === -1) return;
      pendingWaiters.splice(idx, 1);
      waiter.resolve(null);
    };
    waiter.timer = setTimeout(cancel, Math.max(50, timeoutMs));
    if (abortTarget) abortTarget.once("close", cancel);
    pendingWaiters.push(waiter);
  });
}

const bridgeServer = net.createServer({ allowHalfOpen: false }, (socket) => {
  socket.setNoDelay(true);
  socket.setKeepAlive(true, 15000);

  let handshakeDone = false;
  let leasedForHttp = false;
  let lineBuffer = "";

  const onData = (chunk) => {
    if (leasedForHttp) return;
    lineBuffer += chunk.toString("utf8");
    let nlIdx;
    while ((nlIdx = lineBuffer.indexOf("\n")) !== -1) {
      const line = lineBuffer.slice(0, nlIdx).replace(/\r$/, "");
      lineBuffer = lineBuffer.slice(nlIdx + 1);

      if (line.startsWith("MCP-HELLO ")) {
        const jsonPart = line.slice("MCP-HELLO ".length).trim();
        let meta = {};
        try {
          meta = JSON.parse(jsonPart);
        } catch {}

        if (opts.bridgeSecret && !constantTimeEquals(meta.bridge_secret, opts.bridgeSecret)) {
          metrics.rejectedBadSecret++;
          socket.destroy();
          return;
        }

        const wifiIp = meta.wifi_ipv4 || meta.wifi_ip || opts.phoneIp || "";
        const vpnIp = meta.vpn_tailscale_ipv4 || meta.vpn_ip || opts.tailscaleIp || "";
        const boundIf = meta.bound_interface || meta.bound_if || "net";

        lastPhoneHello = {
          ...lastPhoneHello,
          ...meta,
          wifi_ip: wifiIp,
          wifi_ipv4: wifiIp,
          vpn_ip: vpnIp,
          vpn_tailscale_ipv4: vpnIp,
          bound_if: boundIf,
          bound_interface: boundIf,
          remoteAddress: socket.remoteAddress || "",
          lastSeenAt: Date.now(),
        };
        delete lastPhoneHello.bridge_secret;
        saveLastPhoneState();
        rotatingUntilMs = 0;
        consecutiveFailures = 0;
        lastTransportUsed = "reverse";

        if (!handshakeDone) {
          handshakeDone = true;
          metrics.totalBridgeHandshakes++;
          pool.push({
            socket,
            meta: lastPhoneHello,
            connectedAt: Date.now(),
            lastHeartbeatAt: Date.now(),
            detachHandshakeListeners: () => {
              leasedForHttp = true;
              socket.removeListener("data", onData);
            },
          });
          console.log(
            `[wan-bridge] iPhone connected via ${boundIf} (remote=${socket.remoteAddress}, wifi=${wifiIp || "-"}, cell4=${meta.cellular_ipv4 || "-"}, cell6=${meta.cellular_ipv6 || "-"}, pool=${pool.length})`
          );
          wakePendingWaiters();
          ensureUpstreamEventRelay();
        }
      } else if (line.startsWith("MCP-ROTATING")) {
        const jsonPart = line.slice("MCP-ROTATING".length).trim();
        let notice = {};
        try {
          notice = jsonPart ? JSON.parse(jsonPart) : {};
        } catch {}
        const holdMs = Math.max(Number(notice.hold_sec || 6) * 1000 + 15000, opts.rotateWaitMs);
        rotatingUntilMs = Date.now() + holdMs;
        lastRotationNotice = { ...notice, receivedAt: Date.now() };
        console.log(
          `[wan-bridge] iPhone rotating cellular egress IP (job=${notice.job_id || "-"}, queuing requests up to ${Math.round(holdMs / 1000)}s)`
        );
      } else if (line === "MCP-PING") {
        lastPhoneHello.lastSeenAt = Date.now();
        consecutiveFailures = 0;
        const entry = pool.find((e) => e.socket === socket);
        if (entry) entry.lastHeartbeatAt = Date.now();
        try {
          socket.write("MCP-PONG\n");
        } catch {}
      }
    }
  };

  socket.on("data", onData);
  socket.on("error", () => removeSocketFromPool(socket));
  socket.on("close", () => removeSocketFromPool(socket));
});

bridgeServer.on("error", (err) => {
  if (err.code === "EAFNOSUPPORT" && opts.bridgeHost === "::") {
    bridgeServer.listen(opts.bridgePort, "0.0.0.0");
    return;
  }
  console.error("[wan-bridge] Bridge server error:", err.message);
});

bridgeServer.listen(opts.bridgePort, opts.bridgeHost, () => {
  console.log(`[wan-bridge] Listening for iPhone reverse cellular/WAN connections on ${opts.bridgeHost}:${opts.bridgePort}`);
});

/**
 * 2. Direct Candidate Discovery & Upstream Acquisition
 */
function getDirectCandidates() {
  const port = Number(lastPhoneHello.port || opts.phonePort || 8090);
  const candidates = [];
  const seen = new Set();

  const add = (host, label) => {
    if (!host || seen.has(host)) return;
    seen.add(host);
    candidates.push({ host, port, label });
  };

  add(opts.phoneIp, "cli_phone_ip");
  add(lastPhoneHello.wifi_ipv4 || lastPhoneHello.wifi_ip, "wifi_en0");
  add(opts.tailscaleIp, "cli_tailscale_ip");
  add(lastPhoneHello.vpn_tailscale_ipv4 || lastPhoneHello.vpn_ip, "vpn_tailscale_utun");
  add(lastPhoneHello.cellular_ipv6, "cellular_ipv6_pdp_ip0");
  add(lastPhoneHello.cellular_ipv4, "cellular_ipv4_pdp_ip0");
  return candidates;
}

function connectDirectCandidate(candidates, index = 0, timeoutMs = 2200) {
  return new Promise((resolve, reject) => {
    if (index >= candidates.length) {
      reject(new Error("No reachable direct Wi-Fi/Tailscale/Cellular endpoint and reverse bridge pool is empty"));
      return;
    }
    const cand = candidates[index];
    const sock = net.connect({ host: cand.host, port: cand.port, timeout: timeoutMs });
    let settled = false;

    const failNext = () => {
      if (settled) return;
      settled = true;
      sock.destroy();
      connectDirectCandidate(candidates, index + 1, timeoutMs).then(resolve, reject);
    };

    sock.once("connect", () => {
      if (settled) return;
      settled = true;
      sock.setTimeout(0);
      sock.setNoDelay(true);
      lastDirectOkAt = Date.now();
      lastPhoneHello.lastSeenAt = Date.now();
      consecutiveFailures = 0;
      lastTransportUsed = "direct";
      resolve({ socket: sock, candidate: cand });
    });
    sock.once("timeout", failNext);
    sock.once("error", failNext);
  });
}

async function acquireUpstreamSocket({ waitMs = 1500, abortTarget = null, preferDirect = false } = {}) {
  if (preferDirect) {
    try {
      const { socket } = await connectDirectCandidate(getDirectCandidates(), 0, 1500);
      return { socket, reverse: false };
    } catch {}
    const rev = acquireReverseBridgeSocket(true);
    if (rev) return { socket: rev, reverse: true };
  } else {
    let rev = acquireReverseBridgeSocket(false);
    if (rev) return { socket: rev, reverse: true };
    if (Date.now() < rotatingUntilMs || metrics.totalBridgeHandshakes > 0) {
      const isRot = Date.now() < rotatingUntilMs;
      if (isRot) metrics.queuedDuringRotation++;
      const budget = isRot ? Math.max(5000, rotatingUntilMs - Date.now()) : waitMs;
      rev = await waitForReverseBridgeSocket(Math.min(budget, opts.rotateWaitMs), abortTarget);
      if (rev) return { socket: rev, reverse: true };
    }
    try {
      const { socket } = await connectDirectCandidate(getDirectCandidates());
      return { socket, reverse: false };
    } catch {}
  }
  return null;
}

/**
 * 3. Safe Idempotent Detection & Exponential Backoff Respring Retry
 */
const IDEMPOTENT_RPC_METHODS = new Set([
  "initialize",
  "ping",
  "tools/list",
  "resources/list",
  "resources/read",
  "prompts/list",
]);

const IDEMPOTENT_TOOL_PREFIXES = [
  "get_",
  "list_",
  "read_",
  "describe_",
  "observe_",
  "inspect_",
  "dump_",
  "search_",
  "find_",
  "hash_",
  "tail_",
  "diagnose_",
  "audit_",
  "probe_",
  "symbolicate_",
  "decode_",
];

const IDEMPOTENT_TOOL_NAMES = new Set([
  "screenshot",
  "ocr_screen",
  "appstore_status",
  "appstore_search_and_versions",
  "wait_for_condition",
  "wait_for_element",
  "wait_for_disappear",
  "wait_for_otp",
  "wait_until_texts",
  "query_sqlite",
  "port_forward",
  "photos_list",
  "photos_ensure",
  "net_status",
  "net_dump",
  "engine_ping",
  "engine_modules",
  "engine_classes",
  "engine_describe_class",
]);

function isIdempotentRequest(parsed, bodyBuf) {
  const m = (parsed.method || "").toUpperCase();
  if (m === "GET" || m === "HEAD" || m === "OPTIONS") return true;
  if (m !== "POST" || parsed.pathname !== "/mcp" || !bodyBuf || !bodyBuf.length) return false;
  try {
    const rpc = JSON.parse(bodyBuf.toString("utf8"));
    if (!rpc || typeof rpc !== "object") return false;
    if (IDEMPOTENT_RPC_METHODS.has(rpc.method)) return true;
    if (rpc.method === "tools/call" && rpc.params && typeof rpc.params.name === "string") {
      const name = rpc.params.name;
      if (IDEMPOTENT_TOOL_NAMES.has(name)) return true;
      for (const p of IDEMPOTENT_TOOL_PREFIXES) {
        if (name.startsWith(p)) return true;
      }
    }
  } catch {}
  return false;
}

function sendRespring503(clientSocket, elapsedMs, attempts, detail) {
  metrics.respringTimeouts++;
  sendJSON(
    clientSocket,
    503,
    "Service Unavailable",
    {
      ok: false,
      error: "device_respringing_or_reconnecting",
      retry_after_ms: 2000,
      transport: "reconnecting",
      elapsed_ms: Math.round(elapsedMs),
      attempts,
      detail: detail || "Device disconnected or unreachable during request",
    },
    { "Retry-After": "2" }
  );
}

/**
 * Buffers and retries a safe idempotent HTTP request against upstream sockets
 * with exponential backoff (250 -> 500 -> 1000 -> 2000ms) up to respringWaitMs.
 */
async function executeBufferedRequestWithRetry(rawRequestBuf, { timeoutMs = 20000, maxWaitMs = opts.respringWaitMs, abortTarget = null } = {}) {
  const startMs = Date.now();
  const delays = [250, 500, 1000, 2000];
  let attempt = 0;
  let lastErr = null;

  while (Date.now() - startMs <= maxWaitMs) {
    if (abortTarget && (abortTarget.destroyed || !abortTarget.writable)) {
      throw new Error("Client closed");
    }
    attempt++;
    const acquired = await acquireUpstreamSocket({ waitMs: 500, abortTarget });
    if (!acquired) {
      consecutiveFailures++;
      lastErr = new Error("No upstream device socket available");
      if (Date.now() - startMs >= maxWaitMs) break;
      const delay = delays[Math.min(attempt - 1, delays.length - 1)];
      metrics.respringRetries++;
      await sleep(Math.min(delay, Math.max(50, maxWaitMs - (Date.now() - startMs))));
      continue;
    }

    const { socket: upstream, reverse } = acquired;
    try {
      const responseBuf = await sendSingleBufferedUpstream(upstream, rawRequestBuf, reverse, timeoutMs);
      if (responseBuf && responseBuf.length > 0) {
        if (reverse) metrics.routedViaReverseBridge++;
        else metrics.routedViaDirectSocket++;
        lastTransportUsed = reverse ? "reverse" : "direct";
        lastPhoneHello.lastSeenAt = Date.now();
        consecutiveFailures = 0;
        return { responseBuf, reverse, attempts: attempt };
      }
      throw new Error("Empty upstream response (possible respring)");
    } catch (err) {
      lastErr = err;
      lastDisconnectAt = Date.now();
      consecutiveFailures++;
      const retryable =
        !err.code ||
        err.code === "ECONNRESET" ||
        err.code === "EPIPE" ||
        err.code === "ECONNREFUSED" ||
        err.code === "ETIMEDOUT" ||
        /empty upstream|respring|closed/i.test(err.message || "");
      if (!retryable || Date.now() - startMs >= maxWaitMs) break;
      const delay = delays[Math.min(attempt - 1, delays.length - 1)];
      metrics.respringRetries++;
      await sleep(Math.min(delay, Math.max(50, maxWaitMs - (Date.now() - startMs))));
    }
  }

  const outErr = new Error(lastErr ? lastErr.message : "device_respringing_or_reconnecting");
  outErr.elapsedMs = Date.now() - startMs;
  outErr.attempts = attempt;
  outErr.respringExhausted = true;
  throw outErr;
}

function sendSingleBufferedUpstream(upstream, rawRequestBuf, reverse, timeoutMs) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    let headerEnd = -1;
    let expectedLength = -1;
    let isChunked = false;

    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      upstream.removeAllListeners("data");
      upstream.removeAllListeners("end");
      upstream.removeAllListeners("error");
      upstream.removeAllListeners("close");
      try {
        upstream.destroy();
      } catch {}
      if (err) reject(err);
      else resolve(data);
    };

    const timer = setTimeout(() => {
      const e = new Error("Upstream request timed out");
      e.code = "ETIMEDOUT";
      finish(e);
    }, timeoutMs);

    upstream.on("data", (chunk) => {
      chunks.push(chunk);
      total += chunk.length;
      if (headerEnd === -1) {
        const joined = chunks.length === 1 ? chunk : Buffer.concat(chunks, total);
        const sep = joined.indexOf("\r\n\r\n");
        if (sep !== -1) {
          headerEnd = sep + 4;
          const headStr = joined.subarray(0, sep).toString("utf8").toLowerCase();
          const clMatch = headStr.match(/\r\ncontent-length:\s*(\d+)/);
          if (clMatch) expectedLength = Number(clMatch[1]);
          isChunked = headStr.includes("\r\ntransfer-encoding:") && headStr.includes("chunked");
          if (expectedLength === 0 || (!isChunked && expectedLength >= 0 && total >= headerEnd + expectedLength)) {
            finish(null, joined.subarray(0, expectedLength >= 0 ? headerEnd + expectedLength : total));
          }
        }
      } else if (!isChunked && expectedLength >= 0 && total >= headerEnd + expectedLength) {
        const joined = Buffer.concat(chunks, total);
        finish(null, joined.subarray(0, headerEnd + expectedLength));
      } else if (isChunked && total >= headerEnd + 5) {
        const joined = Buffer.concat(chunks, total);
        if (joined.indexOf("0\r\n\r\n", headerEnd) !== -1) {
          finish(null, joined);
        }
      }
    });

    upstream.once("end", () => {
      if (total === 0) {
        const e = new Error("Empty upstream response (device closed socket)");
        e.code = "ECONNRESET";
        finish(e);
        return;
      }
      finish(null, Buffer.concat(chunks, total));
    });
    upstream.once("error", (err) => finish(err));
    upstream.once("close", () => {
      if (!settled) {
        if (total > 0) finish(null, Buffer.concat(chunks, total));
        else {
          const e = new Error("Upstream closed before response");
          e.code = "ECONNRESET";
          finish(e);
        }
      }
    });

    try {
      if (reverse) upstream.write("MCP-REQ\n");
      upstream.write(rawRequestBuf);
    } catch (err) {
      finish(err);
    }
  });
}

function relayStreamingRequest(client, upstream, prefix, reverse, onDisconnect) {
  let upstreamBytes = 0;
  const abort = () => {
    client.destroy();
    upstream.destroy();
  };
  const startBody = () => {
    if (client.destroyed || upstream.destroyed || !upstream.writable) return abort();
    client.pipe(upstream);
  };
  upstream.on("data", (c) => {
    upstreamBytes += c.length;
    lastPhoneHello.lastSeenAt = Date.now();
  });
  client.once("error", abort);
  upstream.once("error", (err) => {
    if (upstreamBytes === 0 && onDisconnect) {
      upstream.destroy();
      onDisconnect(err);
      return;
    }
    abort();
  });
  client.once("close", () => upstream.destroy());
  upstream.once("close", () => {
    upstream.removeListener("drain", startBody);
    if (!upstream.readableEnded) {
      if (upstreamBytes === 0 && onDisconnect) {
        onDisconnect(new Error("Upstream dropped before sending bytes"));
        return;
      }
      client.destroy();
    }
  });
  try {
    upstream.pipe(client);
    if (reverse) upstream.write("MCP-REQ\n");
    if (upstream.write(prefix)) startBody();
    else upstream.once("drain", startBody);
  } catch (err) {
    if (upstreamBytes === 0 && onDisconnect) onDisconnect(err);
    else abort();
  }
}

/**
 * 4. Unified Upstream /events SSE Relay + Local SSE & RFC 6455 WebSocket Fan-Out
 */
const sseSubscribers = new Set();
const wsSubscribers = new Set();
const eventRing = [];
let lastUpstreamEventId = "";
let upstreamRelaySocket = null;
let upstreamRelayConnecting = false;
let upstreamRelayTimer = null;
let upstreamRelayBackoffMs = 500;
let syntheticLocalSeq = 0;

function recordAndBroadcastEvent(eventType, dataStr, idStr = "") {
  const seqNum = idStr && /^\d+$/.test(idStr) ? Number(idStr) : ++syntheticLocalSeq;
  const eventId = idStr || String(seqNum);
  lastUpstreamEventId = eventId;
  metrics.eventsRelayed++;

  let parsedData = dataStr;
  try {
    parsedData = JSON.parse(dataStr);
  } catch {}

  const entry = {
    seq: seqNum,
    id: eventId,
    event: eventType || "message",
    ts: Date.now() / 1000,
    data: parsedData,
    rawSSE: `id: ${eventId}\nevent: ${eventType || "message"}\ndata: ${dataStr}\n\n`,
    rawWS: buildWSFrame(
      0x1,
      Buffer.from(
        JSON.stringify({
          event: eventType || "message",
          id: eventId,
          seq: seqNum,
          ts: Date.now() / 1000,
          data: parsedData,
        }),
        "utf8"
      )
    ),
  };

  if (eventRing.length >= EVENT_RING_CAPACITY) eventRing.shift();
  eventRing.push(entry);

  for (const sub of Array.from(sseSubscribers)) {
    if (sub.topics && sub.topics.size > 0 && !sub.topics.has(entry.event) && !sub.topics.has("*")) continue;
    if (sub.socket.destroyed || !sub.socket.writable) {
      sseSubscribers.delete(sub);
      continue;
    }
    try {
      sub.socket.write(entry.rawSSE);
      sub.lastSendAt = Date.now();
    } catch {
      sseSubscribers.delete(sub);
      sub.socket.destroy();
    }
  }

  for (const ws of Array.from(wsSubscribers)) {
    if (ws.topics && ws.topics.size > 0 && !ws.topics.has(entry.event) && !ws.topics.has("*")) continue;
    if (ws.socket.destroyed || !ws.socket.writable) {
      wsSubscribers.delete(ws);
      continue;
    }
    try {
      ws.socket.write(entry.rawWS);
      ws.lastSendAt = Date.now();
    } catch {
      wsSubscribers.delete(ws);
      ws.socket.destroy();
    }
  }
}

function scheduleUpstreamRelayReconnect() {
  if (shuttingDown || upstreamRelayTimer || upstreamRelaySocket) return;
  if (sseSubscribers.size === 0 && wsSubscribers.size === 0) return;
  const delay = upstreamRelayBackoffMs;
  upstreamRelayBackoffMs = Math.min(4000, upstreamRelayBackoffMs * 2);
  upstreamRelayTimer = setTimeout(() => {
    upstreamRelayTimer = null;
    ensureUpstreamEventRelay();
  }, delay);
}

async function ensureUpstreamEventRelay() {
  if (shuttingDown || upstreamRelaySocket || upstreamRelayConnecting) return;
  if (sseSubscribers.size === 0 && wsSubscribers.size === 0) return;
  upstreamRelayConnecting = true;
  try {
    // Prefer direct socket for long-lived /events so we do not hold a scarce reverse pool slot.
    let acquired = null;
    try {
      const { socket } = await connectDirectCandidate(getDirectCandidates(), 0, 1500);
      acquired = { socket, reverse: false };
    } catch {}
    if (!acquired && pool.length >= 2) {
      const rev = acquireReverseBridgeSocket(true);
      if (rev) acquired = { socket: rev, reverse: true };
    } else if (!acquired && pool.length === 1 && (sseSubscribers.size > 0 || wsSubscribers.size > 0)) {
      const rev = acquireReverseBridgeSocket(false);
      if (rev) acquired = { socket: rev, reverse: true };
    }
    if (!acquired) {
      upstreamRelayConnecting = false;
      scheduleUpstreamRelayReconnect();
      return;
    }

    const { socket, reverse } = acquired;
    upstreamRelaySocket = socket;
    upstreamRelayConnecting = false;
    upstreamRelayBackoffMs = 500;

    let hdr =
      `GET /events HTTP/1.1\r\n` +
      `Host: ios-mcp-device\r\n` +
      `Accept: text/event-stream\r\n` +
      `Cache-Control: no-cache\r\n` +
      `Connection: keep-alive\r\n`;
    if (opts.bridgeSecret) {
      hdr += `Authorization: Bearer ${opts.bridgeSecret}\r\n`;
    }
    if (lastUpstreamEventId) {
      hdr += `Last-Event-ID: ${lastUpstreamEventId}\r\n`;
    }
    hdr += `\r\n`;

    let headerParsed = false;
    let rawBuf = "";
    let curId = "";
    let curEvent = "";
    let curDataLines = [];

    const onClose = () => {
      if (upstreamRelaySocket === socket) upstreamRelaySocket = null;
      scheduleUpstreamRelayReconnect();
    };
    socket.on("close", onClose);
    socket.on("error", () => {
      try { socket.destroy(); } catch {}
    });
    socket.on("data", (chunk) => {
      lastPhoneHello.lastSeenAt = Date.now();
      rawBuf += chunk.toString("utf8");
      if (!headerParsed) {
        const idx = rawBuf.indexOf("\r\n\r\n");
        if (idx === -1) return;
        headerParsed = true;
        rawBuf = rawBuf.slice(idx + 4);
      }
      let nl;
      while ((nl = rawBuf.indexOf("\n")) !== -1) {
        const line = rawBuf.slice(0, nl).replace(/\r$/, "");
        rawBuf = rawBuf.slice(nl + 1);
        if (line === "") {
          if (curDataLines.length > 0) {
            recordAndBroadcastEvent(curEvent || "message", curDataLines.join("\n"), curId);
          }
          curId = "";
          curEvent = "";
          curDataLines = [];
        } else if (line.startsWith(":")) {
          continue;
        } else if (line.startsWith("id:")) {
          curId = line.slice(3).trim();
        } else if (line.startsWith("event:")) {
          curEvent = line.slice(6).trim();
        } else if (line.startsWith("data:")) {
          curDataLines.push(line.slice(5).replace(/^ /, ""));
        }
      }
    });

    if (reverse) socket.write("MCP-REQ\n");
    socket.write(hdr);
  } catch {
    upstreamRelayConnecting = false;
    scheduleUpstreamRelayReconnect();
  }
}

function parseTopicSet(query) {
  const raw = query.get("topics") || "";
  if (!raw.trim()) return null;
  const set = new Set();
  for (const t of raw.split(",")) {
    const trimmed = t.trim();
    if (trimmed) set.add(trimmed);
  }
  return set.size > 0 ? set : null;
}

function handleLocalSSE(socket, parsed) {
  const topics = parseTopicSet(parsed.query);
  const lastIdRaw = parsed.headers["last-event-id"] || parsed.query.get("last_event_id") || "";
  const lastIdNum = /^\d+$/.test(lastIdRaw) ? Number(lastIdRaw) : 0;

  socket.write(
    "HTTP/1.1 200 OK\r\n" +
      "Content-Type: text/event-stream\r\n" +
      "Cache-Control: no-cache\r\n" +
      "Connection: keep-alive\r\n" +
      "X-Accel-Buffering: no\r\n" +
      "Access-Control-Allow-Origin: *\r\n\r\n"
  );
  const initPayload = JSON.stringify({
    bridge: "ios-mcp-wan-bridge",
    version: VERSION,
    device_reachable: isDeviceReachable(),
    transport: computeCurrentTransport(),
  });
  socket.write(`event: connected\ndata: ${initPayload}\n\n`);

  if (lastIdNum > 0) {
    for (const ev of eventRing) {
      if (ev.seq > lastIdNum && (!topics || topics.has(ev.event) || topics.has("*"))) {
        socket.write(ev.rawSSE);
      }
    }
  }

  const sub = { socket, topics, lastSendAt: Date.now() };
  sseSubscribers.add(sub);
  const cleanup = () => sseSubscribers.delete(sub);
  socket.once("close", cleanup);
  socket.once("error", cleanup);
  socket.resume();
  ensureUpstreamEventRelay();
}

function buildWSFrame(opcode, payloadBuf) {
  const body = payloadBuf ? Buffer.from(payloadBuf) : Buffer.alloc(0);
  const len = body.length;
  let hdr;
  if (len <= 125) {
    hdr = Buffer.alloc(2);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = len;
  } else if (len <= 65535) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 126;
    hdr.writeUInt16BE(len, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | (opcode & 0x0f);
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([hdr, body]);
}

function buildWSCloseFrame(code) {
  const buf = Buffer.alloc(2);
  buf.writeUInt16BE(code, 0);
  return buildWSFrame(0x8, buf);
}

function handleLocalWebSocket(socket, parsed, leftoverBuf) {
  const upgrade = (parsed.headers["upgrade"] || "").toLowerCase();
  const key = (parsed.headers["sec-websocket-key"] || "").trim();
  if (upgrade !== "websocket" || !key) {
    sendJSON(socket, 400, "Bad Request", { ok: false, error: "Invalid WebSocket upgrade headers" });
    return;
  }
  const accept = crypto.createHash("sha1").update(key + RFC6455_GUID).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );

  const sub = {
    socket,
    topics: parseTopicSet(parsed.query),
    lastSendAt: Date.now(),
    buf: leftoverBuf && leftoverBuf.length ? Buffer.from(leftoverBuf) : Buffer.alloc(0),
    fragOp: 0,
    fragChunks: null,
  };
  wsSubscribers.add(sub);

  socket.write(
    buildWSFrame(
      0x1,
      Buffer.from(
        JSON.stringify({
          event: "connected",
          ts: Date.now() / 1000,
          data: {
            bridge: "ios-mcp-wan-bridge",
            version: VERSION,
            device_reachable: isDeviceReachable(),
            transport: computeCurrentTransport(),
          },
        }),
        "utf8"
      )
    )
  );

  const handleText = async (textBuf) => {
    let msg;
    try {
      msg = JSON.parse(textBuf.toString("utf8"));
    } catch {
      socket.write(
        buildWSFrame(0x1, Buffer.from(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })))
      );
      return;
    }
    if (msg.type === "subscribe" || msg.method === "events/subscribe") {
      const list = msg.params?.topics || msg.topics;
      if (Array.isArray(list) && list.length > 0) {
        sub.topics = new Set(list.filter((x) => typeof x === "string" && x.length > 0));
      } else {
        sub.topics = null;
      }
      const reply = msg.id !== undefined
        ? { jsonrpc: "2.0", id: msg.id, result: { subscribed: list || ["*"] } }
        : { event: "subscribed", data: { topics: list || ["*"] } };
      if (!socket.destroyed) socket.write(buildWSFrame(0x1, Buffer.from(JSON.stringify(reply))));
      return;
    }
    if (typeof msg.method === "string" && msg.method.length > 0) {
      const body = Buffer.from(JSON.stringify(msg), "utf8");
      const reqHdr =
        `POST /mcp HTTP/1.1\r\n` +
        `Host: ios-mcp-device\r\n` +
        `Content-Type: application/json\r\n` +
        `Content-Length: ${body.length}\r\n` +
        (opts.bridgeSecret ? `Authorization: Bearer ${opts.bridgeSecret}\r\n` : "") +
        `Connection: close\r\n\r\n`;
      const rawReq = Buffer.concat([Buffer.from(reqHdr, "utf8"), body]);
      try {
        const { responseBuf } = await executeBufferedRequestWithRetry(rawReq, {
          timeoutMs: 30000,
          maxWaitMs: isIdempotentRequest({ method: "POST", pathname: "/mcp" }, body) ? opts.respringWaitMs : 2500,
          abortTarget: socket,
        });
        const sep = responseBuf.indexOf("\r\n\r\n");
        if (sep !== -1 && !socket.destroyed) {
          const respBody = responseBuf.subarray(sep + 4).toString("utf8").trim();
          if (respBody) {
            socket.write(buildWSFrame(0x1, Buffer.from(respBody, "utf8")));
          }
        }
      } catch (err) {
        if (!socket.destroyed) {
          socket.write(
            buildWSFrame(
              0x1,
              Buffer.from(
                JSON.stringify({
                  jsonrpc: "2.0",
                  id: msg.id ?? null,
                  error: { code: -32001, message: "device_respringing_or_reconnecting", data: { detail: err.message } },
                })
              )
            )
          );
        }
      }
    }
  };

  const processFrames = () => {
    while (sub.buf.length >= 2) {
      const b0 = sub.buf[0];
      const b1 = sub.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (!masked) {
        socket.end(buildWSCloseFrame(1002));
        return;
      }
      if (payloadLen === 126) {
        if (sub.buf.length < 4) return;
        payloadLen = sub.buf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (sub.buf.length < 10) return;
        const big = sub.buf.readBigUInt64BE(2);
        if (big > BigInt(MAX_WS_FRAME_BYTES)) {
          socket.end(buildWSCloseFrame(1009));
          return;
        }
        payloadLen = Number(big);
        offset = 10;
      }
      if (payloadLen > MAX_WS_FRAME_BYTES) {
        socket.end(buildWSCloseFrame(1009));
        return;
      }
      const totalLen = offset + 4 + payloadLen;
      if (sub.buf.length < totalLen) return;

      const mask = sub.buf.subarray(offset, offset + 4);
      const payload = Buffer.from(sub.buf.subarray(offset + 4, totalLen));
      for (let i = 0; i < payload.length; i++) {
        payload[i] ^= mask[i & 3];
      }
      sub.buf = sub.buf.subarray(totalLen);

      if (opcode === 0x8) {
        socket.end(buildWSCloseFrame(1000));
        return;
      } else if (opcode === 0x9) {
        socket.write(buildWSFrame(0xa, payload));
      } else if (opcode === 0xa) {
        sub.lastSendAt = Date.now();
      } else if (opcode === 0x0) {
        if (!sub.fragChunks) {
          socket.end(buildWSCloseFrame(1002));
          return;
        }
        sub.fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(sub.fragChunks);
          const origOp = sub.fragOp;
          sub.fragChunks = null;
          sub.fragOp = 0;
          if (full.length > MAX_WS_FRAME_BYTES) {
            socket.end(buildWSCloseFrame(1009));
            return;
          }
          if (origOp === 0x1) handleText(full);
        }
      } else if (opcode === 0x1) {
        if (!fin) {
          sub.fragOp = 0x1;
          sub.fragChunks = [payload];
        } else {
          handleText(payload);
        }
      }
    }
  };

  socket.on("data", (chunk) => {
    sub.buf = sub.buf.length ? Buffer.concat([sub.buf, chunk]) : chunk;
    if (sub.buf.length > MAX_WS_FRAME_BYTES * 2) {
      socket.end(buildWSCloseFrame(1009));
      return;
    }
    processFrames();
  });
  const cleanup = () => wsSubscribers.delete(sub);
  socket.once("close", cleanup);
  socket.once("error", cleanup);
  socket.resume();
  if (sub.buf.length > 0) processFrames();
  ensureUpstreamEventRelay();
}

const keepaliveTimer = setInterval(() => {
  const now = Date.now();
  for (const sub of Array.from(sseSubscribers)) {
    if (sub.socket.destroyed || !sub.socket.writable) {
      sseSubscribers.delete(sub);
      continue;
    }
    if (now - sub.lastSendAt >= SSE_KEEPALIVE_MS) {
      try {
        sub.socket.write(": keepalive\n\n");
        sub.lastSendAt = now;
      } catch {
        sseSubscribers.delete(sub);
        sub.socket.destroy();
      }
    }
  }
  for (const ws of Array.from(wsSubscribers)) {
    if (ws.socket.destroyed || !ws.socket.writable) {
      wsSubscribers.delete(ws);
      continue;
    }
    if (now - ws.lastSendAt >= SSE_KEEPALIVE_MS) {
      try {
        ws.socket.write(buildWSFrame(0x9, Buffer.alloc(0)));
        ws.lastSendAt = now;
      } catch {
        wsSubscribers.delete(ws);
        ws.socket.destroy();
      }
    }
  }
}, 5000);
keepaliveTimer.unref();

/**
 * 5. Optional Loopback-Only Host ipatool Helper Hook (POST /host/ipatool_download)
 */
function runExecFile(bin, args, timeoutMs = 300000) {
  return new Promise((resolve, reject) => {
    execFile(bin, args, { timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => {
      if (err) {
        err.stdout = stdout;
        err.stderr = stderr;
        reject(err);
      } else {
        resolve({ stdout, stderr });
      }
    });
  });
}

function hashFileSHA256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    let size = 0;
    const stream = fs.createReadStream(filePath);
    stream.on("data", (chunk) => {
      size += chunk.length;
      hash.update(chunk);
    });
    stream.on("end", () => resolve({ sha256: hash.digest("hex"), size }));
    stream.on("error", reject);
  });
}

async function uploadFileToDevice(filePath, filename, size) {
  const acquired = await acquireUpstreamSocket({ waitMs: opts.respringWaitMs });
  if (!acquired) {
    throw new Error("iPhone unreachable for /upload_file");
  }
  const { socket: upstream, reverse } = acquired;
  return new Promise((resolve, reject) => {
    let hdr =
      `POST /upload_file?filename=${encodeURIComponent(filename)} HTTP/1.1\r\n` +
      `Host: ios-mcp-device\r\n` +
      `Content-Type: application/octet-stream\r\n` +
      `X-Filename: ${filename.replace(/[\r\n]/g, "")}\r\n` +
      `Content-Length: ${size}\r\n` +
      (opts.bridgeSecret ? `Authorization: Bearer ${opts.bridgeSecret}\r\n` : "") +
      `Connection: close\r\n\r\n`;

    const respChunks = [];
    let done = false;
    const finish = (err, val) => {
      if (done) return;
      done = true;
      try { upstream.destroy(); } catch {}
      if (err) reject(err);
      else resolve(val);
    };

    let totalRespBytes = 0;
    let respHeaderEnd = -1;
    let respExpectedLen = -1;
    const handleCompleteResponse = () => {
      const joined = Buffer.concat(respChunks, totalRespBytes);
      const sep = joined.indexOf("\r\n\r\n");
      if (sep === -1) return finish(new Error("Invalid response from device /upload_file"));
      const head = joined.subarray(0, sep).toString("utf8");
      const statusMatch = head.match(/^HTTP\/1\.\d\s+(\d+)/);
      const code = statusMatch ? Number(statusMatch[1]) : 500;
      const bodyEnd = respExpectedLen >= 0 ? Math.min(joined.length, sep + 4 + respExpectedLen) : joined.length;
      const bodyStr = joined.subarray(sep + 4, bodyEnd).toString("utf8");
      let parsedBody = {};
      try { parsedBody = JSON.parse(bodyStr); } catch {}
      if (code < 200 || code >= 300 || !parsedBody.path) {
        return finish(new Error(`Device /upload_file failed (${code}): ${parsedBody.error || bodyStr}`));
      }
      metrics.hostIpatoolUploads++;
      finish(null, parsedBody);
    };

    upstream.on("data", (c) => {
      respChunks.push(c);
      totalRespBytes += c.length;
      if (respHeaderEnd === -1) {
        const joined = Buffer.concat(respChunks, totalRespBytes);
        const sep = joined.indexOf("\r\n\r\n");
        if (sep !== -1) {
          respHeaderEnd = sep + 4;
          const headLower = joined.subarray(0, sep).toString("utf8").toLowerCase();
          const clMatch = headLower.match(/\r\ncontent-length:\s*(\d+)/);
          if (clMatch) respExpectedLen = Number(clMatch[1]);
        }
      }
      if (respHeaderEnd !== -1 && respExpectedLen >= 0 && totalRespBytes >= respHeaderEnd + respExpectedLen) {
        handleCompleteResponse();
      }
    });
    upstream.once("error", (err) => finish(err));
    upstream.once("end", () => handleCompleteResponse());

    try {
      if (reverse) upstream.write("MCP-REQ\n");
      upstream.write(hdr);
      const rs = fs.createReadStream(filePath);
      rs.on("error", (err) => finish(err));
      rs.pipe(upstream, { end: false });
      rs.on("end", () => {});
    } catch (err) {
      finish(err);
    }
  });
}

async function handleHostIpatoolDownload(clientSocket, parsed, bodyBuf) {
  if (!opts.enableHostIpatool) {
    sendJSON(clientSocket, 403, "Forbidden", {
      ok: false,
      error: "host_ipatool_disabled",
      hint: "Restart mcp-wan-bridge.mjs with --enable-host-ipatool (loopback-only).",
    });
    return;
  }
  if (!isLoopbackAddress(clientSocket.remoteAddress)) {
    sendJSON(clientSocket, 403, "Forbidden", {
      ok: false,
      error: "loopback_only",
    });
    return;
  }

  let payload = {};
  try {
    payload = bodyBuf.length ? JSON.parse(bodyBuf.toString("utf8")) : {};
  } catch {
    sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: "Invalid JSON body" });
    return;
  }

  const adamId = payload.adam_id ? String(payload.adam_id).trim() : "";
  const bundleId = payload.bundle_id ? String(payload.bundle_id).trim() : "";
  const extVrsId = payload.external_version_id ? String(payload.external_version_id).trim() : "";

  if (!adamId && !bundleId) {
    sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: "Provide adam_id or bundle_id" });
    return;
  }
  if (adamId && !/^\d+$/.test(adamId)) {
    sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: "Invalid adam_id" });
    return;
  }
  if (bundleId && !/^[A-Za-z0-9._-]+$/.test(bundleId)) {
    sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: "Invalid bundle_id" });
    return;
  }
  if (extVrsId && !/^\d+$/.test(extVrsId)) {
    sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: "Invalid external_version_id" });
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "ios-mcp-ipa-"));
  const safeBase = (payload.output_name || `${bundleId || adamId}${extVrsId ? "-" + extVrsId : ""}.ipa`)
    .replace(/[^A-Za-z0-9._-]/g, "_");
  const ipaFilename = safeBase.endsWith(".ipa") ? safeBase : `${safeBase}.ipa`;
  const ipaPath = path.join(tmpDir, ipaFilename);

  const args = ["download", "--output", ipaPath, "--purchase"];
  if (adamId) args.push("--app-id", adamId);
  else args.push("--bundle-identifier", bundleId);
  if (extVrsId) args.push("--external-version-id", extVrsId);

  try {
    await runExecFile(opts.ipatoolBin, args, 300000);
    if (!fs.existsSync(ipaPath)) {
      throw new Error("ipatool exited cleanly but produced no output .ipa file");
    }
    const { sha256, size } = await hashFileSHA256(ipaPath);
    const uploadResp = await uploadFileToDevice(ipaPath, ipaFilename, size);
    sendJSON(clientSocket, 200, "OK", {
      ok: true,
      device_path: uploadResp.path,
      filename: uploadResp.filename || ipaFilename,
      sha256,
      size,
      adam_id: adamId || null,
      bundle_id: bundleId || null,
      external_version_id: extVrsId || null,
    });
  } catch (err) {
    sendJSON(clientSocket, 502, "Bad Gateway", {
      ok: false,
      error: "host_ipatool_failed",
      detail: err.message,
      stderr: (err.stderr || "").slice(0, 1024),
    });
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
  }
}

/**
 * 6. Health & Status Computation
 */
function computeCurrentTransport() {
  if (pool.length > 0) return "reverse";
  if (Date.now() < rotatingUntilMs || consecutiveFailures > 0) return "reconnecting";
  if (lastDirectOkAt > 0 && Date.now() - lastDirectOkAt < 30000) return "direct";
  if (metrics.totalBridgeHandshakes > 0) return "reconnecting";
  return lastTransportUsed || "direct";
}

function isDeviceReachable() {
  if (pool.length > 0) return true;
  if (lastPhoneHello.lastSeenAt > 0 && Date.now() - lastPhoneHello.lastSeenAt < 15000 && consecutiveFailures === 0) {
    return true;
  }
  return false;
}

function isRespringSuspected() {
  const now = Date.now();
  if (pool.length > 0 || now < rotatingUntilMs) return false;
  const recentDisconnect = lastDisconnectAt > 0 && now - lastDisconnectAt < Math.max(opts.respringWaitMs, 20000);
  const recentSeen = lastPhoneHello.lastSeenAt > 0 && now - lastPhoneHello.lastSeenAt < 60000;
  return (recentDisconnect || consecutiveFailures > 0) && recentSeen;
}

/**
 * 7. Local Host MCP HTTP Endpoint / Transparent Proxy (TCP 8090)
 */
const httpProxyServer = net.createServer((clientSocket) => {
  clientSocket.setNoDelay(true);
  const initialChunks = [];
  let initialLength = 0;
  let marker = 0;
  let headerParsed = false;

  const readRemainingFixedBody = (initialBuf, expectedLen, limitBytes) =>
    new Promise((resolve, reject) => {
      if (expectedLen < 0) return resolve(initialBuf.subarray(0, 0));
      if (expectedLen > limitBytes) return reject(new Error("Body too large to buffer"));
      if (initialBuf.length >= expectedLen) return resolve(initialBuf.subarray(0, expectedLen));
      const parts = [initialBuf];
      let got = initialBuf.length;
      const timer = setTimeout(() => {
        clientSocket.removeListener("data", onChunk);
        reject(new Error("Body read timeout"));
      }, 10000);
      const onChunk = (c) => {
        parts.push(c);
        got += c.length;
        if (got >= expectedLen) {
          clearTimeout(timer);
          clientSocket.removeListener("data", onChunk);
          clientSocket.pause();
          resolve(Buffer.concat(parts, got).subarray(0, expectedLen));
        }
      };
      clientSocket.on("data", onChunk);
      clientSocket.once("close", () => {
        clearTimeout(timer);
        reject(new Error("Client closed during body read"));
      });
      clientSocket.resume();
    });

  const onClientData = async (chunk) => {
    if (headerParsed) return;
    initialChunks.push(chunk);
    initialLength += chunk.length;
    if (initialLength < 16384) {
      for (const byte of chunk) {
        marker = ((marker << 8) | byte) >>> 0;
        if (marker === 0x0d0a0d0a) break;
      }
      if (marker !== 0x0d0a0d0a) return;
    }
    const combined = initialChunks.length === 1 ? chunk : Buffer.concat(initialChunks, initialLength);
    initialChunks.length = 0;

    headerParsed = true;
    clientSocket.removeListener("data", onClientData);
    clientSocket.pause();
    metrics.totalRequests++;

    const parsed = parseHTTPHeaderBlock(combined);
    if (!parsed) {
      sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: "Malformed HTTP request headers" });
      return;
    }

    const headBytes = combined.subarray(0, parsed.headerEnd);
    const bodyPrefix = combined.subarray(parsed.headerEnd);

    // 7a. New GET /health endpoint
    if (parsed.method === "GET" && parsed.pathname === "/health") {
      const lastSeenMsAgo = lastPhoneHello.lastSeenAt > 0 ? Math.max(0, Date.now() - lastPhoneHello.lastSeenAt) : null;
      sendJSON(clientSocket, 200, "OK", {
        ok: true,
        device_reachable: isDeviceReachable(),
        transport: computeCurrentTransport(),
        last_seen_ms_ago: lastSeenMsAgo,
        respring_suspected: isRespringSuspected(),
        active_events_clients: sseSubscribers.size,
        active_ws_clients: wsSubscribers.size,
        version: VERSION,
      });
      return;
    }

    // 7b. Preserved GET /bridge_status endpoint
    if (parsed.method === "GET" && parsed.pathname === "/bridge_status") {
      sendJSON(clientSocket, 200, "OK", {
        ok: true,
        daemon: "ios-mcp-wan-bridge",
        version: VERSION,
        reverse_pool_idle: pool.length,
        pending_waiters: pendingWaiters.length,
        rotating: Date.now() < rotatingUntilMs,
        respring_suspected: isRespringSuspected(),
        active_events_clients: sseSubscribers.size,
        active_ws_clients: wsSubscribers.size,
        host_ipatool_enabled: Boolean(opts.enableHostIpatool),
        last_rotation_notice: lastRotationNotice,
        bridge_secret_required: Boolean(opts.bridgeSecret),
        last_phone_hello: lastPhoneHello,
        direct_candidates: getDirectCandidates(),
        host_interfaces: getLocalHostAddresses(),
        metrics,
      });
      return;
    }

    // 7c. Local SSE event relay (GET /events)
    if (parsed.method === "GET" && parsed.pathname === "/events") {
      handleLocalSSE(clientSocket, parsed);
      return;
    }

    // 7d. Local RFC 6455 WebSocket relay + RPC (GET /ws)
    if (parsed.method === "GET" && parsed.pathname === "/ws") {
      handleLocalWebSocket(clientSocket, parsed, bodyPrefix);
      return;
    }

    // 7e. Optional loopback-only host ipatool download hook
    if (parsed.method === "POST" && parsed.pathname === "/host/ipatool_download") {
      try {
        const bodyBuf = await readRemainingFixedBody(bodyPrefix, parsed.contentLength, HOST_IPATOOL_MAX_BODY);
        await handleHostIpatoolDownload(clientSocket, parsed, bodyBuf);
      } catch (err) {
        sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: err.message });
      }
      return;
    }

    // 7f. Safe idempotent buffering & respring backoff retry for small POST /mcp requests
    if (
      parsed.method === "POST" &&
      parsed.pathname === "/mcp" &&
      !parsed.chunked &&
      parsed.contentLength >= 0 &&
      parsed.contentLength <= SAFE_BUFFER_LIMIT
    ) {
      try {
        const fullBody = await readRemainingFixedBody(bodyPrefix, parsed.contentLength, SAFE_BUFFER_LIMIT);
        const fullReq = Buffer.concat([headBytes, fullBody]);
        if (isIdempotentRequest(parsed, fullBody)) {
          try {
            const { responseBuf } = await executeBufferedRequestWithRetry(fullReq, {
              timeoutMs: 30000,
              maxWaitMs: opts.respringWaitMs,
              abortTarget: clientSocket,
            });
            if (!clientSocket.destroyed && clientSocket.writable) {
              clientSocket.end(responseBuf);
            }
          } catch (err) {
            if (!clientSocket.destroyed && clientSocket.writable) {
              sendRespring503(clientSocket, err.elapsedMs || 0, err.attempts || 1, err.message);
            }
          }
          return;
        }
        // Non-idempotent POST /mcp: only retry if upstream failed BEFORE sending any response bytes
        const acquired = await acquireUpstreamSocket({ waitMs: 1500, abortTarget: clientSocket });
        if (!acquired) {
          sendRespring503(clientSocket, 0, 1, "Device unreachable on reverse bridge and direct candidates");
          return;
        }
        const { socket: upstream, reverse } = acquired;
        if (reverse) metrics.routedViaReverseBridge++;
        else metrics.routedViaDirectSocket++;
        relayStreamingRequest(clientSocket, upstream, fullReq, reverse, () => {
          sendRespring503(clientSocket, 0, 1, "Device disconnected before responding");
        });
        return;
      } catch (err) {
        sendJSON(clientSocket, 400, "Bad Request", { ok: false, error: err.message });
        return;
      }
    }

    // 7g. Streaming passthrough (large uploads, downloads, MJPEG, chunked RPC)
    const startMs = Date.now();
    const acquired = await acquireUpstreamSocket({ waitMs: 1500, abortTarget: clientSocket });
    if (clientSocket.destroyed || !clientSocket.writable) {
      acquired?.socket?.destroy();
      return;
    }

    if (acquired) {
      const { socket: upstream, reverse } = acquired;
      if (reverse) metrics.routedViaReverseBridge++;
      else metrics.routedViaDirectSocket++;
      relayStreamingRequest(clientSocket, upstream, combined, reverse, () => {
        if (!clientSocket.destroyed && clientSocket.writable) {
          sendRespring503(clientSocket, Date.now() - startMs, 1, "Upstream reset before sending bytes");
        }
      });
      return;
    }

    metrics.failedRequests++;
    sendRespring503(
      clientSocket,
      Date.now() - startMs,
      1,
      "iPhone unreachable on both Cellular Reverse Bridge and Direct Wi-Fi/VPN"
    );
  };

  clientSocket.on("data", onClientData);
  clientSocket.on("error", () => {});
});

httpProxyServer.listen(opts.httpPort, opts.httpHost, () => {
  console.log(`[wan-bridge] v${VERSION} HTTP/SSE/WS router listening at http://${opts.httpHost}:${opts.httpPort}/mcp`);
  console.log(`[wan-bridge] Health: http://${opts.httpHost}:${opts.httpPort}/health`);
  console.log(`[wan-bridge] Events: http://${opts.httpHost}:${opts.httpPort}/events | WS: ws://${opts.httpHost}:${opts.httpPort}/ws`);
  if (opts.enableHostIpatool) {
    console.log(`[wan-bridge] Loopback-only host ipatool hook ENABLED at POST /host/ipatool_download (bin=${opts.ipatoolBin})`);
  }
  const addrs = getLocalHostAddresses();
  if (addrs.length > 0) {
    console.log("[wan-bridge] Configure iPhone Settings -> iOS MCP -> Home PC Host (wanBridgeHost) with one of:");
    for (const a of addrs) {
      const formatted = a.family === "IPv6" ? `[${a.address}]:${opts.bridgePort}` : `${a.address}:${opts.bridgePort}`;
      console.log(`             - ${formatted} (${a.interface})`);
    }
  }
});

function gracefulShutdown() {
  if (shuttingDown) return;
  shuttingDown = true;
  clearInterval(keepaliveTimer);
  if (upstreamRelayTimer) clearTimeout(upstreamRelayTimer);
  try { upstreamRelaySocket?.destroy(); } catch {}
  for (const s of sseSubscribers) { try { s.socket.destroy(); } catch {} }
  for (const w of wsSubscribers) { try { w.socket.destroy(); } catch {} }
  try { httpProxyServer.close(); } catch {}
  try { bridgeServer.close(); } catch {}
  process.exit(0);
}

process.once("SIGTERM", gracefulShutdown);
process.once("SIGINT", gracefulShutdown);
