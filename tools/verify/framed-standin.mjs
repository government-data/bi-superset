// A stand-in of the core for a module's page framed in the shell: the
// core's OIDC provider (its session cookie SameSite=Strict, authorize that
// redirects with a code only with that session, token, userinfo, JWKS; RS256
// id tokens) and a shell page that frames a path, like the core's
// /apps/<id>. Then it drives a headless Chromium: signs in at the top level,
// opens the shell page framing the module, and reports where the frame
// lands. Node 22 or later (its WebSocket), no dependencies; throwaway keys.
// Prints paths and statuses, never a token.
//
//   node framed-standin.mjs PORT APP_ORIGIN FRAME_PATH CHECK
//
// PORT: where the provider listens (Traefik routes /api/ and /shell to it).
// APP_ORIGIN: https://<host>:<port> as the browser reaches Traefik.
// FRAME_PATH: the module's path to frame (/bi/, /grafana/).
// CHECK: a JavaScript expression evaluated in the frame's window once its
// page settles; truthy means signed in.
// Claims: env STANDIN_CLAIMS (JSON) merged into the id token and userinfo.
import { createServer } from "node:http";
import { generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const [port, origin, framePath, check] = process.argv.slice(2);
const host = new URL(origin).hostname;
const issuer = `http://issuer:${port}/api`;
const extra = JSON.parse(process.env.STANDIN_CLAIMS ?? "{}");
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "k1", use: "sig", alg: "RS256" };
const codes = new Map();
const log = [];

const b64 = (b) => Buffer.from(b).toString("base64url");
function jwt(claims) {
  const head = b64(JSON.stringify({ alg: "RS256", typ: "JWT", kid: "k1" }));
  const body = b64(JSON.stringify(claims));
  const sig = sign("sha256", Buffer.from(`${head}.${body}`), privateKey);
  return `${head}.${body}.${b64(sig)}`;
}
const person = (aud, nonce) => ({
  iss: issuer, sub: "standin-person", aud, email: "person@example.test", name: "Stand In",
  email_verified: true, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 3600,
  ...(nonce ? { nonce } : {}), ...extra,
});

function json(res, body, status = 200) {
  res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" });
  res.end(JSON.stringify(body));
}
async function form(req) {
  let raw = "";
  for await (const c of req) raw += c;
  return Object.fromEntries(new URLSearchParams(raw));
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, origin);
  const p = url.pathname;
  log.push(`${req.method} ${p}`);
  // As the core's pages: never framed by anyone.
  res.setHeader("x-frame-options", "DENY");
  if (p === "/api/.well-known/openid-configuration") {
    return json(res, {
      issuer, authorization_endpoint: `${origin}/api/oauth/authorize`,
      token_endpoint: `${issuer}/oauth/token`, userinfo_endpoint: `${issuer}/oauth/userinfo`,
      jwks_uri: `${issuer}/oauth/jwks`, response_types_supported: ["code"],
      id_token_signing_alg_values_supported: ["RS256"], subject_types_supported: ["public"],
      code_challenge_methods_supported: ["S256"],
    });
  }
  if (p === "/api/oauth/jwks") return json(res, { keys: [jwk] });
  if (p === "/api/login") {
    res.writeHead(200, {
      "set-cookie": "qd_session=standin; Path=/; Secure; HttpOnly; SameSite=Strict",
      "content-type": "text/plain",
    });
    return res.end("signed in");
  }
  if (p === "/api/oauth/authorize") {
    const q = url.searchParams;
    if (!/(^|;\s*)qd_session=standin/.test(req.headers.cookie ?? "")) {
      res.writeHead(302, { location: "/login" });
      return res.end();
    }
    const code = randomBytes(16).toString("hex");
    codes.set(code, { aud: q.get("client_id"), nonce: q.get("nonce") });
    const back = new URL(q.get("redirect_uri"));
    back.searchParams.set("code", code);
    if (q.get("state")) back.searchParams.set("state", q.get("state"));
    res.writeHead(302, { location: back.href });
    return res.end();
  }
  if (p === "/api/oauth/token" && req.method === "POST") {
    const f = await form(req);
    const auth = req.headers.authorization ?? "";
    const basic = auth.startsWith("Basic ") ? Buffer.from(auth.slice(6), "base64").toString() : "";
    const grant = codes.get(f.code);
    codes.delete(f.code);
    if (!grant) return json(res, { error: "invalid_grant" }, 400);
    const aud = grant.aud ?? f.client_id ?? basic.split(":")[0];
    const access = randomBytes(16).toString("hex");
    codes.set(`access:${access}`, aud);
    return json(res, {
      access_token: access, token_type: "Bearer", expires_in: 3600,
      id_token: jwt(person(aud, grant.nonce)), scope: "openid email profile",
    });
  }
  if (p === "/api/oauth/userinfo") {
    const token = (req.headers.authorization ?? "").replace(/^Bearer /, "");
    const aud = codes.get(`access:${token}`);
    if (!aud) return json(res, { error: "invalid_token" }, 401);
    const { iss, aud: _a, iat, exp, nonce, ...claims } = person(aud);
    return json(res, claims);
  }
  if (p === "/shell") {
    // The shell's own page, as the core's: it may frame this site only.
    res.removeHeader("x-frame-options");
    res.writeHead(200, {
      "content-type": "text/html",
      "content-security-policy": "frame-src 'self'; frame-ancestors 'none'",
    });
    const src = url.searchParams.get("src") ?? "/";
    return res.end(`<!doctype html><title>shell</title><iframe src="${encodeURI(src)}"
      style="position:fixed;top:60px;left:0;width:100%;height:calc(100% - 60px);border:0"></iframe>`);
  }
  res.writeHead(404, { "content-type": "text/plain" });
  res.end("not found");
});

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function cdp(wsUrl) {
  const ws = new WebSocket(wsUrl);
  await new Promise((ok, fail) => { ws.onopen = ok; ws.onerror = fail; });
  let id = 0;
  const waiting = new Map();
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && waiting.has(msg.id)) { waiting.get(msg.id)(msg); waiting.delete(msg.id); }
  };
  const call = (method, params = {}) =>
    new Promise((ok) => { const n = ++id; waiting.set(n, ok); ws.send(JSON.stringify({ id: n, method, params })); });
  return { call, close: () => ws.close() };
}

async function evaluate(page, expression) {
  const r = await page.call("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true });
  return r.result?.result?.value;
}

async function main() {
  await new Promise((ok) => server.listen(Number(port), "0.0.0.0", ok));
  const profile = mkdtempSync(join(tmpdir(), "qs-verify-chromium-"));
  const target = new URL(origin);
  const chrome = spawn(process.env.CHROMIUM ?? "chromium", [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--ignore-certificate-errors",
    `--user-data-dir=${profile}`, "--remote-debugging-port=0",
    `--host-resolver-rules=MAP ${host} 127.0.0.1`, "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  let finish = () => {};
  const done = new Promise((r) => (finish = r));
  try {
    let wsUrl;
    chrome.stderr.on("data", (d) => {
      const m = /DevTools listening on (ws:\S+)/.exec(String(d));
      if (m) wsUrl = m[1];
    });
    for (let i = 0; i < 50 && !wsUrl; i++) await sleep(200);
    if (!wsUrl) throw new Error("chromium did not start");
    const browser = await cdp(wsUrl);
    const { result } = await browser.call("Target.createTarget", { url: "about:blank" });
    const { result: att } = await browser.call("Target.attachToTarget", { targetId: result.targetId, flatten: false });
    const list = await (await fetch(`http://127.0.0.1:${new URL(wsUrl).port}/json`)).json();
    const page = await cdp(list.find((t) => t.id === result.targetId).webSocketDebuggerUrl);
    void att;
    await page.call("Runtime.enable");
    // Signed in to the core, at the top level.
    await page.call("Page.navigate", { url: `${target.origin}/api/login` });
    await sleep(1500);
    // The shell framing the module.
    await page.call("Page.navigate", { url: `${target.origin}/shell?src=${encodeURIComponent(framePath)}` });
    let state;
    for (let i = 0; i < 60; i++) {
      await sleep(1000);
      state = await evaluate(page, `(() => {
        const f = document.querySelector('iframe');
        try {
          const w = f.contentWindow;
          if (w.document.readyState !== 'complete') return { path: w.location.pathname, ready: false };
          return { path: w.location.pathname, ready: true, ok: !!(${check}) };
        } catch (e) { return { blocked: String(e).slice(0, 120) }; }
      })()`);
      if (state?.ok || state?.blocked) break;
    }
    console.log(`frame: ${JSON.stringify(state)}`);
    console.log(`provider saw: ${[...new Set(log)].join(", ")}`);
    browser.close();
    page.close();
    finish(state?.ok ? 0 : 1);
  } catch (e) {
    console.log(`error: ${e.message}`);
    finish(1);
  }
  const code = await done;
  chrome.kill("SIGKILL");
  server.close();
  rmSync(profile, { recursive: true, force: true });
  process.exit(code);
}
main();
