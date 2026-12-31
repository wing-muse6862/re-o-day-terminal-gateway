// Re : O Day . The Circlo Diary — SSH/SFTP terminal gateway.
//
// Why this exists: Cloudflare Workers has no SSH client (ssh2 needs Node
// net/stream/crypto; Workers provides neither net nor stream), so the
// backend cannot speak SSH/SFTP itself. This small Node service runs on a
// separate host (Render Free recommended — see README.md) and bridges:
//
//   app --wss--> gateway --ssh2--> user's SSH/SFTP server
//
// Trust model:
// - The backend (Workers) mints a short-lived (90s), single-use HMAC token
//   binding {sub, profileId, protocol, host, port, username}. The gateway
//   only ever connects to the host/port inside a valid token — clients
//   cannot ask it to connect anywhere else.
// - SSH credentials (password / private key) are supplied by the user in
//   the app, travel over wss to this gateway, live in memory only for the
//   duration of the auth attempt, and are never logged or stored.
// - Host-key verification is two-phase: phase 1 connects WITHOUT any
//   credentials and aborts inside hostVerifier after capturing the host
//   key; the fingerprint is shown to the user; only after the user
//   confirms does phase 2 connect, with a verifier that accepts ONLY the
//   exact fingerprint captured in phase 1, and only then are credentials
//   presented. Credentials therefore never reach an unverified host, and
//   a host key that changes between the two phases aborts the login.
// - SSRF guard re-validated here (defense in depth, independent of the
//   backend): private/reserved/localhost/metadata targets blocked, DNS
//   answers checked, connection made to the validated IP literal so DNS
//   rebinding cannot swap the target between check and connect.
// - Audit log lines contain only timestamp, userId, host, port, protocol
//   and result. Never credentials, never terminal/file content.
//
// Mosh is REAL, gateway-bridged: after the same host-key confirmation and
// credential auth as SSH, the gateway uses that SSH session only to run
// `mosh-server new` on the target (the standard Mosh bootstrap), then
// spawns a genuine mosh-client (mosh-bridge.py PTY) speaking SSP over UDP
// to the target. App<->gateway stays WSS; gateway<->target is true Mosh.
// The session key reaches mosh-client via its MOSH_KEY env, never argv,
// and is never logged. The target must have mosh-server installed and its
// UDP port (default 60001+) reachable from this gateway.
"use strict";

const http = require("node:http");
const crypto = require("node:crypto");
const dns = require("node:dns").promises;
const net = require("node:net");
const { WebSocketServer } = require("ws");
const { Client: SshClient } = require("ssh2");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const PORT = Number(process.env.PORT) || 8080;
const SECRET = process.env.TERMINAL_GATEWAY_SECRET || "";
// LOCAL TEST ONLY. Never set in production: it disables the SSRF guard so a
// localhost SSH server can be used for verification (see test/proof.js).
const ALLOW_PRIVATE = process.env.TERMINAL_GATEWAY_ALLOW_PRIVATE === "1";

const TOKEN_AUD = "terminal-gateway";
const AUTH_TIMEOUT_MS = 10_000; // first message must be auth
const HOSTKEY_CONFIRM_TIMEOUT_MS = 120_000; // user reading fingerprint + typing password
const SSH_CONNECT_TIMEOUT_MS = 20_000;
const IDLE_TIMEOUT_MS = 10 * 60 * 1000;
const MAX_SESSIONS_GLOBAL = 20;
const MAX_SESSIONS_PER_IP = 3;
const AUTH_ATTEMPTS_PER_IP = 30;
const AUTH_WINDOW_MS = 10 * 60 * 1000;
const SFTP_MAX_BYTES = 5 * 1024 * 1024;
const MAX_WS_PAYLOAD = 8 * 1024 * 1024; // headroom for base64 SFTP upload
const MOSH_BOOTSTRAP_TIMEOUT_MS = 20_000;
// Mosh is available only when a real mosh-client binary is present (the
// Docker image installs the mosh package). /health reports this honestly.
const MOSH_CLIENT_BIN = process.env.MOSH_CLIENT_BIN || "mosh-client";
const MOSH_BRIDGE = path.join(__dirname, "mosh-bridge.py");
const MOSH_AVAILABLE = (() => {
  try {
    if (!fs.existsSync(MOSH_BRIDGE)) return false;
    const r = spawnSync(MOSH_CLIENT_BIN, ["--version"], { timeout: 5000 });
    return r.status === 0 || /mosh/i.test(String(r.stdout || "") + String(r.stderr || ""));
  } catch { return false; }
})();

// Parse the `MOSH CONNECT <udp-port> <session-key>` line mosh-server
// prints on bootstrap. Returns null on anything unexpected.
function parseMoshConnect(output) {
  const m = /^MOSH CONNECT (\d{1,5}) ([A-Za-z0-9+/=]{22,})\s*$/m.exec(String(output || ""));
  if (!m) return null;
  const port = Number(m[1]);
  if (port < 1 || port > 65535) return null;
  return { port, key: m[2] };
}

function audit(userId, host, port, protocol, result) {
  // Metadata only — never credentials, never content.
  console.log(JSON.stringify({
    ts: new Date().toISOString(), audit: "terminal-gateway",
    userId: userId || null, host: host || null, port: port || null,
    protocol: protocol || null, result,
  }));
}

// ---------- token verification ----------
const usedJti = new Map(); // jti -> exp (seconds); single-use enforcement
function pruneJti(nowSec) {
  for (const [jti, exp] of usedJti) if (exp < nowSec) usedJti.delete(jti);
}
function b64urlDecode(s) {
  return Buffer.from(s.replaceAll("-", "+").replaceAll("_", "/"), "base64");
}
function verifyToken(token) {
  if (!SECRET) throw new Error("gateway_not_configured");
  if (typeof token !== "string" || token.length > 4096) throw new Error("bad_token");
  const parts = token.split(".");
  if (parts.length !== 2) throw new Error("bad_token");
  const [payloadPart, sigPart] = parts;
  const expected = crypto.createHmac("sha256", SECRET).update(payloadPart).digest();
  const given = b64urlDecode(sigPart);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw new Error("bad_signature");
  }
  let claims;
  try { claims = JSON.parse(b64urlDecode(payloadPart).toString("utf8")); }
  catch { throw new Error("bad_payload"); }
  const nowSec = Math.floor(Date.now() / 1000);
  if (claims.aud !== TOKEN_AUD) throw new Error("bad_aud");
  if (!Number.isFinite(claims.exp) || claims.exp < nowSec) throw new Error("expired");
  if (!Number.isFinite(claims.iat) || claims.iat > nowSec + 60 ||
      claims.exp - claims.iat > 120 || claims.exp - claims.iat < 1) {
    throw new Error("bad_lifetime");
  }
  if (typeof claims.jti !== "string" || !claims.jti) throw new Error("bad_jti");
  pruneJti(nowSec);
  if (usedJti.has(claims.jti)) throw new Error("replayed");
  usedJti.set(claims.jti, claims.exp);
  if (!["ssh", "sftp", "mosh"].includes(claims.protocol)) throw new Error("bad_protocol");
  if (typeof claims.host !== "string" || !claims.host ||
      !Number.isInteger(claims.port) || claims.port < 1 || claims.port > 65535 ||
      typeof claims.username !== "string" || !claims.username ||
      typeof claims.sub !== "string" || !claims.sub) {
    throw new Error("bad_claims");
  }
  if (claims.moshPort !== undefined &&
      (!Number.isInteger(claims.moshPort) || claims.moshPort < 1024 || claims.moshPort > 65535)) {
    throw new Error("bad_claims");
  }
  return claims;
}

// ---------- SSRF guard (mirrors backend/src/terminal.js) ----------
function ipv4Parts(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  if (m.slice(1).some((s) => s.length > 1 && s.startsWith("0"))) return "invalid";
  return parts;
}
function isPrivateIp(host) {
  const h = String(host || "").toLowerCase().replace(/^\[|\]$/g, "");
  const v4 = ipv4Parts(h);
  if (v4 === "invalid") return true;
  if (v4) {
    const [a, b] = v4;
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) || (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19 || b === 51)) ||
      (a === 203 && b === 0) || (a === 100 && b >= 64 && b <= 127);
  }
  if (h.includes(":")) {
    if (h === "::" || h === "::1") return true;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h);
    if (mapped) return isPrivateIp(mapped[1]);
    const first = parseInt(h.split(":")[0] || "0", 16);
    if ((first & 0xffc0) === 0xfe80) return true;
    if ((first & 0xfe00) === 0xfc00) return true;
    if ((first & 0xff00) === 0xff00) return true;
    if (h.startsWith("2001:db8:") || h === "2001:db8::") return true;
    return false;
  }
  return false;
}
const BLOCKED_SUFFIXES = [".localhost", ".local", ".internal", ".home", ".lan", ".corp", ".intranet"];
// Returns the IP literal to connect to (validated), or throws.
async function resolveTarget(rawHost) {
  const host = String(rawHost).trim().toLowerCase().replace(/\.$/, "").replace(/^\[|\]$/g, "");
  if (!host || host.length > 253 || /[\s/@\\]/.test(host) || host.includes("://")) {
    throw new Error("bad_host");
  }
  if (/^(0x[0-9a-f]+|\d+)$/.test(host) || (/^[\d.]+$/.test(host) && !ipv4Parts(host))) {
    throw new Error("bad_host");
  }
  if (ALLOW_PRIVATE) {
    if (net.isIP(host)) return host;
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs.length) throw new Error("dns_no_answer");
    return addrs[0].address;
  }
  if (host === "localhost" || host === "metadata.google.internal" ||
      BLOCKED_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new Error("blocked_host");
  }
  if (net.isIP(host)) {
    if (isPrivateIp(host)) throw new Error("blocked_host");
    return host;
  }
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host)) {
    throw new Error("bad_host");
  }
  const addrs = await dns.lookup(host, { all: true, verbatim: true });
  if (!addrs.length) throw new Error("dns_no_answer");
  if (addrs.some((a) => isPrivateIp(a.address))) throw new Error("blocked_host");
  const v4 = addrs.find((a) => a.family === 4);
  return (v4 || addrs[0]).address;
}

// ---------- host key helpers ----------
function keyTypeOf(keyBlob) {
  try {
    const len = keyBlob.readUInt32BE(0);
    return keyBlob.subarray(4, 4 + len).toString("ascii");
  } catch { return "unknown"; }
}
function fingerprintOf(keyBlob) {
  // OpenSSH-style SHA256 fingerprint.
  return "SHA256:" + crypto.createHash("sha256").update(keyBlob).digest("base64").replace(/=+$/, "");
}

// Phase 1: connect with NO credentials; capture the host key inside
// hostVerifier and abort the handshake there (verify(false)), so no
// username/password/key is ever presented to an unverified host.
function captureHostKey(ip, port, username) {
  return new Promise((resolve, reject) => {
    const conn = new SshClient();
    let captured = null;
    const timer = setTimeout(() => { conn.end(); reject(new Error("connect_timeout")); },
      SSH_CONNECT_TIMEOUT_MS);
    conn.on("error", (err) => {
      clearTimeout(timer);
      if (captured) resolve(captured);
      else reject(err);
    });
    conn.connect({
      host: ip, port, username,
      readyTimeout: SSH_CONNECT_TIMEOUT_MS,
      hostVerifier: (key, verify) => {
        captured = { keyType: keyTypeOf(key), fingerprint: fingerprintOf(key) };
        verify(false); // abort before any auth attempt
      },
    });
  });
}

// Phase 2: connect with credentials; verifier accepts ONLY the exact
// fingerprint the user confirmed. Resolves on ssh2 'ready'.
function connectWithCredentials(ip, port, username, creds, expectedFingerprint) {
  return new Promise((resolve, reject) => {
    const conn = new SshClient();
    let settled = false;
    const fail = (err) => { if (!settled) { settled = true; try { conn.end(); } catch {} reject(err); } };
    conn.on("ready", () => { if (!settled) { settled = true; resolve(conn); } });
    conn.on("error", fail);
    const config = {
      host: ip, port, username,
      readyTimeout: SSH_CONNECT_TIMEOUT_MS,
      hostVerifier: (key, verify) => verify(fingerprintOf(key) === expectedFingerprint),
    };
    if (creds.method === "password") config.password = creds.password;
    else if (creds.method === "key") {
      config.privateKey = creds.privateKey;
      if (creds.passphrase) config.passphrase = creds.passphrase;
    } else { fail(new Error("bad_auth_method")); return; }
    try { conn.connect(config); } catch (err) { fail(err); }
  });
}

// ---------- rate limiting / session caps ----------
const authAttempts = new Map(); // ip -> [timestamps]
function authRateLimited(ip) {
  const now = Date.now();
  const list = (authAttempts.get(ip) || []).filter((t) => now - t < AUTH_WINDOW_MS);
  list.push(now);
  authAttempts.set(ip, list);
  return list.length > AUTH_ATTEMPTS_PER_IP;
}
let activeSessions = 0;
const sessionsPerIp = new Map();

// ---------- per-connection session ----------
function handleConnection(ws, req) {
  const ip = req.socket.remoteAddress || "unknown";
  let claims = null;
  let stage = "await-auth"; // await-auth -> await-ssh-auth -> ready -> closed
  let hostKey = null;
  let targetIp = null;
  let ssh = null;
  let shellStream = null;
  let sftp = null;
  let moshProc = null;
  let counted = false;

  const sendJson = (obj) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(obj)); };
  const fail = (code, message, result) => {
    audit(claims?.sub, claims?.host, claims?.port, claims?.protocol, result || code);
    sendJson({ type: "error", code, message });
    cleanup();
    try { ws.close(4000, code); } catch {}
  };

  let idleTimer = null;
  const touch = () => {
    clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
      sendJson({ type: "closed", reason: "idle_timeout" });
      audit(claims?.sub, claims?.host, claims?.port, claims?.protocol, "idle_timeout");
      cleanup();
      try { ws.close(4001, "idle_timeout"); } catch {}
    }, IDLE_TIMEOUT_MS);
  };
  let stageTimer = setTimeout(() => fail("auth_timeout", "認證逾時，請重新連接。"), AUTH_TIMEOUT_MS);

  function cleanup() {
    if (stage === "closed") return;
    stage = "closed";
    clearTimeout(stageTimer);
    clearTimeout(idleTimer);
    try { shellStream?.close(); } catch {}
    try { ssh?.end(); } catch {}
    if (moshProc) {
      const p = moshProc; moshProc = null;
      try { p.stdin.end(); } catch {}
      try { p.kill("SIGHUP"); } catch {}
      setTimeout(() => { try { p.kill("SIGKILL"); } catch {} }, 2000).unref();
    }
    if (counted) {
      counted = false;
      activeSessions -= 1;
      sessionsPerIp.set(ip, Math.max(0, (sessionsPerIp.get(ip) || 1) - 1));
    }
  }
  ws.on("close", () => {
    if (stage !== "closed") {
      audit(claims?.sub, claims?.host, claims?.port, claims?.protocol, "client_closed");
    }
    cleanup();
  });
  ws.on("error", () => cleanup());

  ws.on("message", async (data, isBinary) => {
    touch();
    if (stage === "ready" && (claims.protocol === "ssh" || claims.protocol === "mosh") && isBinary) {
      if (claims.protocol === "mosh") { try { moshProc?.stdin.write(data); } catch {} }
      else shellStream?.write(data);
      return;
    }
    let msg;
    try { msg = JSON.parse(data.toString("utf8")); }
    catch { if (stage !== "ready") fail("bad_message", "訊息格式唔正確。"); return; }

    if (stage === "await-auth") {
      clearTimeout(stageTimer);
      if (msg.type !== "auth" || typeof msg.token !== "string") {
        return fail("bad_auth", "第一個訊息必須係 auth token。");
      }
      if (authRateLimited(ip)) return fail("rate_limited", "連接嘗試太頻密，請稍後再試。");
      try { claims = verifyToken(msg.token); }
      catch (err) {
        return fail(err.message === "gateway_not_configured" ? "gateway_not_configured" : "bad_token",
          err.message === "gateway_not_configured"
            ? "Gateway 未設定 secret，未接通。"
            : "Token 無效或已過期／已使用，請重新連接。");
      }
      if (activeSessions >= MAX_SESSIONS_GLOBAL ||
          (sessionsPerIp.get(ip) || 0) >= MAX_SESSIONS_PER_IP) {
        return fail("too_many_sessions", "Gateway session 已滿，請稍後再試。");
      }
      counted = true;
      activeSessions += 1;
      sessionsPerIp.set(ip, (sessionsPerIp.get(ip) || 0) + 1);
      stage = "connecting";
      try {
        targetIp = await resolveTarget(claims.host);
      } catch {
        return fail("blocked_target", "目標主機被拒絕（私人／保留地址或 DNS 檢查失敗）。", "blocked_target");
      }
      try {
        hostKey = await captureHostKey(targetIp, claims.port, claims.username);
      } catch {
        return fail("connect_failed", "連接唔到 SSH 主機（拒絕連接、逾時或主機唔係 SSH server）。", "connect_failed");
      }
      stage = "await-ssh-auth";
      stageTimer = setTimeout(
        () => fail("confirm_timeout", "等候確認 host key／輸入憑證逾時，請重新連接。"),
        HOSTKEY_CONFIRM_TIMEOUT_MS);
      sendJson({
        type: "hostkey", keyType: hostKey.keyType, fingerprint: hostKey.fingerprint,
        host: claims.host, port: claims.port, protocol: claims.protocol,
        username: claims.username,
      });
      return;
    }

    if (stage === "await-ssh-auth") {
      if (msg.type === "reject-hostkey") {
        return fail("hostkey_rejected", "你已拒絕呢個 host key，連接取消。", "hostkey_rejected");
      }
      if (msg.type !== "ssh-auth") return fail("bad_message", "等緊 ssh-auth 訊息。");
      clearTimeout(stageTimer);
      stage = "authenticating";
      // Credentials: memory only, discarded right after the auth attempt.
      const creds = {
        method: msg.method,
        password: typeof msg.password === "string" ? msg.password : undefined,
        privateKey: typeof msg.privateKey === "string" ? msg.privateKey : undefined,
        passphrase: typeof msg.passphrase === "string" ? msg.passphrase : undefined,
      };
      msg.password = msg.privateKey = msg.passphrase = undefined;
      if ((creds.method === "password" && !creds.password) ||
          (creds.method === "key" && !creds.privateKey) ||
          !["password", "key"].includes(creds.method)) {
        creds.password = creds.privateKey = creds.passphrase = undefined;
        return fail("bad_credentials", "憑證格式唔正確。", "bad_credentials");
      }
      try {
        ssh = await connectWithCredentials(
          targetIp, claims.port, claims.username, creds, hostKey.fingerprint);
      } catch (err) {
        const hostkeyChanged = /host key/i.test(String(err?.message || ""));
        return fail(hostkeyChanged ? "hostkey_changed" : "ssh_auth_failed",
          hostkeyChanged
            ? "Host key 喺確認後改變咗，已中止登入（可能係中間人攻擊），憑證冇送出。"
            : "SSH 登入失敗：用戶名／密碼／私鑰唔正確，或主機唔接受呢種登入方式。",
          hostkeyChanged ? "hostkey_changed" : "auth_failed");
      } finally {
        creds.password = creds.privateKey = creds.passphrase = undefined;
      }
      ssh.on("close", () => {
        if (claims.protocol === "mosh" && moshProc) return; // bootstrap SSH done; Mosh carries on
        if (stage !== "closed") {
          sendJson({ type: "closed", reason: "ssh_closed" });
          audit(claims.sub, claims.host, claims.port, claims.protocol, "ssh_closed");
          cleanup();
          try { ws.close(1000, "ssh_closed"); } catch {}
        }
      });
      ssh.on("error", () => { /* close handler reports */ });
      try {
        if (claims.protocol === "ssh") await openShell();
        else if (claims.protocol === "mosh") await openMosh();
        else await openSftp();
      } catch (err) {
        if (claims.protocol === "mosh") {
          return fail("mosh_bootstrap_failed",
            "Mosh 起唔到：目標主機要安裝 mosh（mosh-server），而且 UDP port（預設 60001 起）要俾 gateway 連到。SSH 登入本身已成功，唔係密碼問題。",
            "mosh_bootstrap_failed");
        }
        return fail("channel_failed", "開唔到 SSH channel／SFTP subsystem。", "channel_failed");
      }
      stage = "ready";
      audit(claims.sub, claims.host, claims.port, claims.protocol, "connected");
      sendJson({ type: "ready", protocol: claims.protocol });
      touch();
      return;
    }

    if (stage === "ready") {
      if (msg.type === "ping") { sendJson({ type: "pong" }); return; }
      if ((claims.protocol === "ssh" || claims.protocol === "mosh") && msg.type === "resize") {
        const cols = Math.max(10, Math.min(500, Number(msg.cols) || 80));
        const rows = Math.max(5, Math.min(300, Number(msg.rows) || 24));
        if (claims.protocol === "mosh") {
          try { moshProc?.stdio[3].write(JSON.stringify({ cols, rows }) + "\n"); } catch {}
        } else shellStream?.setWindow(rows, cols, 0, 0);
        return;
      }
      if (claims.protocol === "sftp" && msg.type === "sftp") {
        return handleSftpOp(msg);
      }
      if (msg.type === "close") { cleanup(); try { ws.close(1000, "bye"); } catch {} }
    }
  });

  function openShell() {
    return new Promise((resolve, reject) => {
      ssh.shell({ term: "xterm-256color", cols: 80, rows: 24 }, (err, stream) => {
        if (err) return reject(err);
        shellStream = stream;
        stream.on("data", (chunk) => {
          touch();
          if (ws.readyState === ws.OPEN) ws.send(chunk, { binary: true });
        });
        stream.stderr?.on("data", (chunk) => {
          if (ws.readyState === ws.OPEN) ws.send(chunk, { binary: true });
        });
        stream.on("close", () => {
          if (stage !== "closed") {
            sendJson({ type: "closed", reason: "shell_closed" });
            cleanup();
            try { ws.close(1000, "shell_closed"); } catch {}
          }
        });
        resolve();
      });
    });
  }

  // Real Mosh: bootstrap mosh-server over the authenticated SSH session
  // (credentials already verified against the confirmed host key; password
  // never touches argv/env/logs), then bridge a genuine mosh-client PTY.
  function openMosh() {
    return new Promise((resolve, reject) => {
      if (!MOSH_AVAILABLE) return reject(new Error("mosh_client_missing"));
      const portArg = claims.moshPort ? ` -p ${claims.moshPort}` : "";
      const cmd = `mosh-server new -s -c 256 -l LANG=C.UTF-8${portArg}`;
      const timer = setTimeout(() => reject(new Error("mosh_bootstrap_timeout")),
        MOSH_BOOTSTRAP_TIMEOUT_MS);
      ssh.exec(cmd, (err, stream) => {
        if (err) { clearTimeout(timer); return reject(err); }
        let out = "";
        stream.on("data", (d) => { out += d.toString("utf8"); if (out.length > 8192) out = out.slice(-8192); });
        stream.stderr?.on("data", () => { /* mosh-server banner; not forwarded/logged */ });
        stream.on("close", () => {
          clearTimeout(timer);
          const conn = parseMoshConnect(out);
          out = "";
          if (!conn) return reject(new Error("mosh_server_no_connect_line"));
          const proc = spawn("python3",
            [MOSH_BRIDGE, targetIp, String(conn.port), "80", "24"],
            { env: { ...process.env, MOSH_KEY: conn.key, MOSH_CLIENT_BIN,
                     TERM: "xterm-256color", LANG: "C.UTF-8" },
              stdio: ["pipe", "pipe", "pipe", "pipe"] });
          conn.key = "";
          moshProc = proc;
          let started = false;
          proc.stdout.on("data", (chunk) => {
            touch();
            if (ws.readyState === ws.OPEN) ws.send(chunk, { binary: true });
          });
          proc.stderr.on("data", () => { /* bridge diagnostics never forwarded */ });
          proc.on("error", (e) => { if (!started) reject(e); });
          proc.on("exit", () => {
            if (moshProc === proc) moshProc = null;
            if (stage !== "closed") {
              sendJson({ type: "closed", reason: "mosh_closed" });
              audit(claims.sub, claims.host, claims.port, claims.protocol, "mosh_closed");
              cleanup();
              try { ws.close(1000, "mosh_closed"); } catch {}
            }
          });
          // Bootstrap SSH session is no longer needed.
          try { ssh.end(); } catch {}
          started = true;
          resolve();
        });
      });
    });
  }

  function openSftp() {
    return new Promise((resolve, reject) => {
      ssh.sftp((err, sftpStream) => {
        if (err) return reject(err);
        sftp = sftpStream;
        resolve();
      });
    });
  }

  function handleSftpOp(msg) {
    const id = msg.id;
    const reply = (obj) => sendJson({ type: "sftp-result", id, ...obj });
    const path = typeof msg.path === "string" && msg.path ? msg.path : ".";
    if (path.length > 4096) return reply({ ok: false, error: "path_too_long" });
    const done = (err, extra) => reply(err
      ? { ok: false, error: "sftp_error", message: "SFTP 操作失敗（路徑唔存在／冇權限）。" }
      : { ok: true, ...extra });
    try {
      if (msg.op === "list") {
        sftp.readdir(path, (err, list) => done(err, {
          entries: (list || []).map((e) => ({
            name: e.filename,
            size: e.attrs?.size ?? null,
            isDirectory: typeof e.attrs?.isDirectory === "function" ? e.attrs.isDirectory() : null,
            modifiedAt: e.attrs?.mtime ? new Date(e.attrs.mtime * 1000).toISOString() : null,
          })),
        }));
      } else if (msg.op === "stat") {
        sftp.stat(path, (err, attrs) => done(err, {
          size: attrs?.size ?? null,
          isDirectory: typeof attrs?.isDirectory === "function" ? attrs.isDirectory() : null,
          modifiedAt: attrs?.mtime ? new Date(attrs.mtime * 1000).toISOString() : null,
        }));
      } else if (msg.op === "download") {
        sftp.stat(path, (err, attrs) => {
          if (err) return done(err);
          if ((attrs?.size ?? 0) > SFTP_MAX_BYTES) {
            return reply({ ok: false, error: "too_large",
              message: `檔案太大（上限 ${SFTP_MAX_BYTES / 1024 / 1024}MB）。` });
          }
          sftp.readFile(path, (err2, buf) => {
            if (err2) return done(err2);
            if (buf.length > SFTP_MAX_BYTES) {
              return reply({ ok: false, error: "too_large", message: "檔案太大。" });
            }
            done(null, { dataBase64: buf.toString("base64"), size: buf.length });
          });
        });
      } else if (msg.op === "upload") {
        if (typeof msg.dataBase64 !== "string") {
          return reply({ ok: false, error: "bad_data" });
        }
        const buf = Buffer.from(msg.dataBase64, "base64");
        if (buf.length > SFTP_MAX_BYTES) {
          return reply({ ok: false, error: "too_large",
            message: `檔案太大（上限 ${SFTP_MAX_BYTES / 1024 / 1024}MB）。` });
        }
        sftp.writeFile(path, buf, (err) => done(err, { size: buf.length }));
      } else {
        reply({ ok: false, error: "bad_op" });
      }
    } catch {
      reply({ ok: false, error: "sftp_error", message: "SFTP 操作失敗。" });
    }
  }

  touch();
}

// ---------- HTTP + WS server ----------
const server = http.createServer((req, res) => {
  if (req.method === "GET" && (req.url === "/health" || req.url === "/")) {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({
      ok: true, service: "re-o-day-terminal-gateway",
      ssh: true, sftp: true, mosh: MOSH_AVAILABLE,
      configured: Boolean(SECRET),
      note: MOSH_AVAILABLE
        ? "Mosh gateway-bridged: real mosh-client SSP/UDP from gateway to target (target needs mosh-server + UDP 60001+ reachable); app leg is WSS."
        : "Mosh unavailable: mosh-client binary not present in this gateway image.",
    }));
    return;
  }
  res.writeHead(404, { "content-type": "application/json" });
  res.end(JSON.stringify({ error: "not_found" }));
});
const wss = new WebSocketServer({ server, maxPayload: MAX_WS_PAYLOAD });
wss.on("connection", handleConnection);

if (require.main === module) {
  if (!SECRET) {
    console.log("WARNING: TERMINAL_GATEWAY_SECRET unset — health OK, all auth refused.");
  }
  if (ALLOW_PRIVATE) {
    console.log("WARNING: TERMINAL_GATEWAY_ALLOW_PRIVATE=1 — SSRF guard OFF (local test only).");
  }
  server.listen(PORT, () => console.log(`terminal-gateway listening on :${PORT}`));
}

module.exports = { verifyToken, isPrivateIp, resolveTarget, fingerprintOf, keyTypeOf, parseMoshConnect, MOSH_AVAILABLE, server };
