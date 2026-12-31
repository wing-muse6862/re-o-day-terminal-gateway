# Re : O Day — SSH/SFTP Terminal Gateway

Small Node service (`ssh2` + `ws`) that bridges the app to users' SSH/SFTP
servers. It exists because Cloudflare Workers has no SSH client (ssh2 needs
Node `net`/`stream`/`crypto`), so the backend cannot speak SSH/SFTP itself.

**Status: code ready and locally verified (`npm run proof`), NOT hosted
yet.** Until it is deployed and the backend Worker secrets below are set,
SSH/SFTP in the app honestly return a 501 blocker. Nothing here fakes a
connection.

**Mosh is real, gateway-bridged.** After the same host-key confirmation and
credential auth as SSH, the gateway uses that SSH session only to run
`mosh-server new` on the target (standard Mosh bootstrap), then spawns a
genuine `mosh-client` in a PTY (`mosh-bridge.py`) speaking SSP over UDP to
the target. App↔gateway stays WSS; gateway↔target is true Mosh. The target
must have `mosh-server` installed and UDP 60001+ reachable from the gateway.
`/health` reports `mosh:true` only when the mosh-client binary is present
(the Docker image installs the `mosh` package).

## How it works

```
app --(1) POST /api/v1/terminal/profiles/:id/gateway-token--> Workers backend
app <--{gatewayUrl, token}------------------------------------ Workers backend
app --wss--> gateway --ssh2--> user's SSH/SFTP server
app --wss--> gateway --mosh-client SSP/UDP--> user's mosh-server (Mosh)
```

1. Backend checks auth + consent + profile ownership, then mints a 90-second
   single-use HMAC-SHA256 token binding `{sub, profileId, protocol, host,
   port, username}`. The gateway only connects where a valid token says.
2. App opens `wss://…`, sends `{type:"auth", token}` as the first message.
3. Gateway re-validates the target (SSRF guard: private/reserved/localhost/
   metadata blocked, DNS answers checked, connects to the validated IP),
   then connects **without credentials** and aborts during host-key
   verification after capturing the host key. It sends
   `{type:"hostkey", keyType, fingerprint}` to the app.
4. User confirms the fingerprint and supplies password/private key in the
   app. Only then does the app send `{type:"ssh-auth", …}`; the gateway
   reconnects with a verifier that accepts **only** the confirmed
   fingerprint, and only then presents the credentials. Credentials live in
   memory for the auth attempt only — never logged, never stored.
5. SSH: binary WebSocket frames are terminal bytes; JSON control messages
   `{type:"resize",cols,rows}` / `{type:"ping"}`. SFTP: JSON ops
   `{type:"sftp",id,op:"list"|"stat"|"download"|"upload",path,dataBase64?}`
   (5 MB cap), replies `{type:"sftp-result",id,ok,…}`.
6. Limits: per-IP auth rate limit, global + per-IP concurrent session caps,
   10-minute idle timeout. Audit log lines contain only timestamp, userId,
   host, port, protocol, result — never credentials or content.

## Environment variables

| Variable | Required | Notes |
| --- | --- | --- |
| `TERMINAL_GATEWAY_SECRET` | yes | Shared HMAC secret; must match the Worker secret of the same name. Generate with `openssl rand -hex 32`. Never commit it. |
| `PORT` | no | Injected by Render/Railway; defaults to 8080. |
| `TERMINAL_GATEWAY_ALLOW_PRIVATE` | **never in production** | `=1` disables the SSRF guard for the local proof script only. |

Backend Worker secrets (set by the operator after deploying):

| Variable | Value |
| --- | --- |
| `TERMINAL_GATEWAY_URL` | `wss://<gateway-host>` (no path needed) |
| `TERMINAL_GATEWAY_SECRET` | Same value as on the gateway |

## Deploy — Render Free (recommended, no card)

1. Sign up at <https://render.com> (GitHub login works; free plan needs no
   credit card). This signup needs a human in a browser.
2. **New → Web Service**, connect this repo.
   - Root Directory: `gateway`
   - Runtime: Node, Region: **Singapore**, Instance type: **Free**
   - Build command: `npm ci --omit=dev`
   - Start command: `node server.js`
   - Health check path: `/health`
   (Or **New → Blueprint** and point it at `gateway/render.yaml`.)
3. Add environment variable `TERMINAL_GATEWAY_SECRET` = output of
   `openssl rand -hex 32` (keep it somewhere safe; it goes in two places).
4. Deploy, wait for the service URL, e.g.
   `https://re-o-day-terminal-gateway.onrender.com`.
   Check `GET /health` returns `{"ok":true,…,"configured":true}`.
5. Point the backend at it (from `backend/`):
   ```sh
   npx wrangler secret put TERMINAL_GATEWAY_URL
   # paste: wss://re-o-day-terminal-gateway.onrender.com
   npx wrangler secret put TERMINAL_GATEWAY_SECRET
   # paste: the same secret as on Render
   ```
6. SSH/SFTP in the app now connect for real. Note the Render Free caveat:
   the service spins down after ~15 minutes idle, so the first connect
   after a quiet period can take ~30–60 s to wake. The app surfaces that
   wait/failure honestly; retrying works once it is awake.

## Deploy — Railway (alternative)

Railway needs account re-authorisation first (the stored credential was
Not Authorized). After re-auth: New Project → Deploy from repo, root
directory `gateway` (the `Dockerfile` is picked up automatically), set
`TERMINAL_GATEWAY_SECRET`, generate a public domain, then set the two
Worker secrets as above with `wss://<railway-domain>`.

## Local run + proof

```sh
cd gateway
npm install
TERMINAL_GATEWAY_SECRET=$(openssl rand -hex 32) npm start   # :8080
curl localhost:8080/health
npm run proof   # end-to-end: local ssh2 server + gateway + WS client
```

`test/proof.js` starts a throwaway SSH server on 127.0.0.1 (generated host
key, password auth, shell echo), starts this gateway with
`TERMINAL_GATEWAY_ALLOW_PRIVATE=1` (local test only) and a throwaway
secret, then proves: token auth → host-key fingerprint → password auth →
shell echo round-trip, plus token-replay and wrong-password rejection.
