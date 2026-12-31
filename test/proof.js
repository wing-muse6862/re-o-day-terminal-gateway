// Local end-to-end proof for the terminal gateway. No real credentials:
// a throwaway SSH server (generated host key, test-only password, shell
// echo + in-memory SFTP) and the gateway with a throwaway secret.
// Proves: token auth -> host-key fingerprint -> password auth -> shell
// echo round-trip; SFTP list/download/upload; token replay, wrong
// password, bad signature and SSRF-blocked target are all refused.
// Run: npm run proof
"use strict";

const crypto = require("node:crypto");
const net = require("node:net");
const { spawn } = require("node:child_process");
const path = require("node:path");
const WebSocket = require("ws");
const { Server: SshServer, utils } = require("ssh2");

const TEST_USER = "proofuser";
const TEST_PASSWORD = "proof-only-password"; // test fixture, not a real credential
const SECRET = crypto.randomBytes(32).toString("hex"); // throwaway, never printed

let failures = 0;
function check(label, ok, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures += 1;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => resolve(p)); });
  });
}

// ---- throwaway SSH/SFTP server ----
const files = new Map([["/hello.txt", Buffer.from("hello from sftp\n")]]);
function startSshServer() {
  const hostKey = utils.generateKeyPairSync("ed25519").private;
  const server = new SshServer({ hostKeys: [hostKey] }, (client) => {
    client.on("authentication", (ctx) => {
      if (ctx.method === "password" && ctx.username === TEST_USER &&
          ctx.password === TEST_PASSWORD) ctx.accept();
      else ctx.reject();
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        const session = accept();
        session.on("pty", (acceptPty) => acceptPty());
        session.on("shell", (acceptShell) => {
          const stream = acceptShell();
          stream.write("proof-shell ready\r\n");
          stream.on("data", (d) => stream.write(`echo:${d.toString().trim()}\r\n`));
        });
        session.on("sftp", (acceptSftp) => {
          const sftp = acceptSftp();
          const { STATUS_CODE } = utils.sftp;
          const handles = new Map();
          let nextHandle = 1;
          const norm = (p) => (p === "." || p === "" ? "/" : p.startsWith("/") ? p : `/${p}`);
          const attrsFor = (p) => p === "/"
            ? { mode: 0o040755, uid: 0, gid: 0, size: 0, atime: 0, mtime: 0 }
            : { mode: 0o100644, uid: 0, gid: 0, size: files.get(p)?.length ?? 0, atime: 0, mtime: 0 };
          sftp.on("REALPATH", (reqid, p) => {
            sftp.name(reqid, [{ filename: norm(p), longname: norm(p), attrs: attrsFor(norm(p)) }]);
          });
          sftp.on("STAT", (reqid, p) => {
            p = norm(p);
            if (p !== "/" && !files.has(p)) return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            sftp.attrs(reqid, attrsFor(p));
          });
          sftp.on("LSTAT", (reqid, p) => sftp.emit("STAT", reqid, p));
          sftp.on("OPENDIR", (reqid, p) => {
            const handle = Buffer.alloc(4);
            handle.writeUInt32BE(nextHandle);
            handles.set(nextHandle, { dir: norm(p), sent: false });
            nextHandle += 1;
            sftp.handle(reqid, handle);
          });
          sftp.on("READDIR", (reqid, handle) => {
            const entry = handles.get(handle.readUInt32BE(0));
            if (!entry || entry.sent) return sftp.status(reqid, STATUS_CODE.EOF);
            entry.sent = true;
            const names = [...files.keys()].map((f) => f.slice(1));
            sftp.name(reqid, names.map((n) => ({
              filename: n, longname: `-rw-r--r-- 1 0 0 ${files.get(`/${n}`).length} ${n}`,
              attrs: attrsFor(`/${n}`),
            })));
          });
          sftp.on("OPEN", (reqid, filename, flags) => {
            const p = norm(filename);
            const writing = (flags & 0x00000002) !== 0; // SSH_FXF_WRITE
            if (!writing && !files.has(p)) return sftp.status(reqid, STATUS_CODE.NO_SUCH_FILE);
            if (writing && !files.has(p)) files.set(p, Buffer.alloc(0));
            const handle = Buffer.alloc(4);
            handle.writeUInt32BE(nextHandle);
            handles.set(nextHandle, { file: p });
            nextHandle += 1;
            sftp.handle(reqid, handle);
          });
          sftp.on("READ", (reqid, handle, offset, length) => {
            const entry = handles.get(handle.readUInt32BE(0));
            const buf = files.get(entry?.file) || Buffer.alloc(0);
            if (offset >= buf.length) return sftp.status(reqid, STATUS_CODE.EOF);
            sftp.data(reqid, buf.subarray(offset, offset + length));
          });
          sftp.on("WRITE", (reqid, handle, offset, data) => {
            const entry = handles.get(handle.readUInt32BE(0));
            const cur = files.get(entry.file) || Buffer.alloc(0);
            const next = Buffer.alloc(Math.max(cur.length, offset + data.length));
            cur.copy(next); data.copy(next, offset);
            files.set(entry.file, next);
            sftp.status(reqid, STATUS_CODE.OK);
          });
          sftp.on("CLOSE", (reqid, handle) => {
            handles.delete(handle.readUInt32BE(0));
            sftp.status(reqid, STATUS_CODE.OK);
          });
        });
      });
    });
    client.on("error", () => {});
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve({ server, port: server.address().port }));
  });
}

// ---- gateway child process ----
async function startGateway(allowPrivate) {
  const port = await freePort();
  const child = spawn(process.execPath, [path.join(__dirname, "..", "server.js")], {
    env: {
      ...process.env, PORT: String(port), TERMINAL_GATEWAY_SECRET: SECRET,
      ...(allowPrivate ? { TERMINAL_GATEWAY_ALLOW_PRIVATE: "1" } : {}),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.on("data", (d) => process.stdout.write(`  [gateway] ${d}`));
  child.stderr.on("data", (d) => process.stdout.write(`  [gateway!] ${d}`));
  for (let i = 0; i < 50; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/health`);
      if (res.ok) return { child, port, health: await res.json() };
    } catch { /* not up yet */ }
    await sleep(100);
  }
  throw new Error("gateway did not start");
}

function mintToken({ protocol, host, port, username = TEST_USER, secret = SECRET }) {
  const iat = Math.floor(Date.now() / 1000);
  const claims = {
    sub: "proof-user-id", profileId: "proof-profile", protocol, host, port,
    username, jti: crypto.randomUUID(), iat, exp: iat + 90, aud: "terminal-gateway",
  };
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return `${payload}.${sig}`;
}

// Drive one WS session: auth -> hostkey -> ssh-auth -> ready. Returns
// {ws, hostkey, messages, waitFor(predicate)} or throws with the error msg.
function gatewaySession(gatewayPort, token, password) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${gatewayPort}`);
    const state = { ws, hostkey: null, text: "", json: [] };
    const waiters = [];
    state.waitFor = (pred, timeoutMs = 8000) => new Promise((res, rej) => {
      const existing = pred(state);
      if (existing) return res(existing);
      const timer = setTimeout(() => rej(new Error("waitFor timeout")), timeoutMs);
      waiters.push({ pred, res, timer });
    });
    const notify = () => {
      for (let i = waiters.length - 1; i >= 0; i--) {
        const v = waiters[i].pred(state);
        if (v) { clearTimeout(waiters[i].timer); waiters[i].res(v); waiters.splice(i, 1); }
      }
    };
    const timer = setTimeout(() => reject(new Error("session timeout")), 15000);
    ws.on("open", () => ws.send(JSON.stringify({ type: "auth", token })));
    ws.on("message", (data, isBinary) => {
      if (isBinary) { state.text += data.toString("utf8"); notify(); return; }
      const msg = JSON.parse(data.toString("utf8"));
      state.json.push(msg);
      if (msg.type === "hostkey") {
        state.hostkey = msg;
        ws.send(JSON.stringify({ type: "ssh-auth", method: "password", password }));
      } else if (msg.type === "ready") {
        clearTimeout(timer);
        resolve(state);
      } else if (msg.type === "error") {
        clearTimeout(timer);
        reject(Object.assign(new Error(msg.message), { code: msg.code }));
      }
      notify();
    });
    ws.on("error", (err) => { clearTimeout(timer); reject(err); });
  });
}

async function main() {
  const { server: sshServer, port: sshPort } = await startSshServer();
  const gw = await startGateway(true); // ALLOW_PRIVATE: local test only
  console.log(`ssh server :${sshPort}, gateway :${gw.port}`);
  check("GET /health", gw.health.ok === true && gw.health.configured === true &&
    gw.health.ssh === true && gw.health.sftp === true && typeof gw.health.mosh === "boolean",
    JSON.stringify(gw.health));

  // SSH happy path.
  const token = mintToken({ protocol: "ssh", host: "127.0.0.1", port: sshPort });
  const sess = await gatewaySession(gw.port, token, TEST_PASSWORD);
  check("hostkey fingerprint presented before credentials",
    /^SHA256:[A-Za-z0-9+/]+$/.test(sess.hostkey.fingerprint) &&
    sess.hostkey.keyType === "ssh-ed25519",
    `${sess.hostkey.keyType} ${sess.hostkey.fingerprint}`);
  await sess.waitFor((s) => s.text.includes("proof-shell ready"));
  sess.ws.send(Buffer.from("hello-gateway\r"));
  await sess.waitFor((s) => s.text.includes("echo:hello-gateway"));
  check("SSH shell echo round-trip", true, JSON.stringify(sess.text.trim().split("\r\n").pop()));
  sess.ws.close();
  await sleep(200);

  // Token replay refused.
  try {
    await gatewaySession(gw.port, token, TEST_PASSWORD);
    check("token replay refused", false, "second use was accepted");
  } catch (err) {
    check("token replay refused", err.code === "bad_token", err.code);
  }

  // Wrong password refused.
  try {
    await gatewaySession(gw.port,
      mintToken({ protocol: "ssh", host: "127.0.0.1", port: sshPort }), "wrong-password");
    check("wrong password refused", false, "accepted");
  } catch (err) {
    check("wrong password refused", err.code === "ssh_auth_failed", err.code);
  }

  // Bad signature refused.
  try {
    await gatewaySession(gw.port,
      mintToken({ protocol: "ssh", host: "127.0.0.1", port: sshPort, secret: "not-the-secret" }),
      TEST_PASSWORD);
    check("bad signature refused", false, "accepted");
  } catch (err) {
    check("bad signature refused", err.code === "bad_token", err.code);
  }

  // SFTP happy path: list, download, upload, download back.
  const sftpSess = await gatewaySession(gw.port,
    mintToken({ protocol: "sftp", host: "127.0.0.1", port: sshPort }), TEST_PASSWORD);
  const sftpOp = async (op, opPath, extra = {}) => {
    const id = `op-${Math.random().toString(36).slice(2)}`;
    sftpSess.ws.send(JSON.stringify({ type: "sftp", id, op, path: opPath, ...extra }));
    return sftpSess.waitFor((s) =>
      s.json.find((m) => m.type === "sftp-result" && m.id === id));
  };
  const list = await sftpOp("list", ".");
  check("SFTP list", list.ok && list.entries.some((e) => e.name === "hello.txt"),
    JSON.stringify(list.entries?.map((e) => e.name)));
  const dl = await sftpOp("download", "/hello.txt");
  check("SFTP download", dl.ok &&
    Buffer.from(dl.dataBase64, "base64").toString() === "hello from sftp\n");
  const up = await sftpOp("upload", "/uploaded.txt",
    { dataBase64: Buffer.from("uploaded via gateway\n").toString("base64") });
  const dl2 = await sftpOp("download", "/uploaded.txt");
  check("SFTP upload + download back", up.ok && dl2.ok &&
    Buffer.from(dl2.dataBase64, "base64").toString() === "uploaded via gateway\n");
  sftpSess.ws.close();
  gw.child.kill();

  // SSRF guard with ALLOW_PRIVATE off: localhost target refused.
  const gwStrict = await startGateway(false);
  try {
    await gatewaySession(gwStrict.port,
      mintToken({ protocol: "ssh", host: "127.0.0.1", port: sshPort }), TEST_PASSWORD);
    check("SSRF guard blocks localhost (production mode)", false, "accepted");
  } catch (err) {
    check("SSRF guard blocks localhost (production mode)",
      err.code === "blocked_target", err.code);
  }
  gwStrict.child.kill();
  sshServer.close();

  console.log(failures === 0 ? "\nALL PROOF CHECKS PASSED" : `\n${failures} CHECK(S) FAILED`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => { console.error("proof crashed:", err); process.exit(1); });
