// Single user OAuth 2.1 authorization server for the MCP endpoint.
//
// Flow used by Claude custom connectors:
//   discovery  -> /.well-known/oauth-protected-resource, /.well-known/oauth-authorization-server
//   register   -> POST /register (dynamic client registration, public clients, PKCE)
//   authorize  -> GET /authorize shows a passphrase page, POST /authorize issues a code
//   token      -> POST /token (authorization_code with S256 PKCE, refresh_token with rotation)
//
// Only the owner knows OAUTH_PASSPHRASE. Tokens and codes are stored in KV as
// SHA-256 hashes, never in clear text. Attempt counters live in a Durable
// Object (see guard.js) so they are strongly consistent.

import { makeLimiter } from "./guard.js";

const encoder = new TextEncoder();

const ACCESS_TTL = 3600; // 1 hour
const REFRESH_TTL = 60 * 60 * 24 * 30; // 30 days
const CLIENT_TTL = 60 * 60 * 24 * 180; // 180 days, renewed on every token issue
const CODE_TTL = 600; // 10 minutes
const FAIL_WINDOW = 900; // 15 minutes
const FAIL_LIMIT_IP = 5;
const FAIL_LIMIT_GLOBAL = 30;
const REGISTER_LIMIT = 20; // per IP per hour
const REDIRECT_PATH_PREFIX = "/api/mcp/";

function b64url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomToken(n = 32) {
  const bytes = new Uint8Array(n);
  crypto.getRandomValues(bytes);
  return b64url(bytes);
}

export async function sha256b64url(text) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(text));
  return b64url(new Uint8Array(digest));
}

async function timingSafeEqual(a, b) {
  // Compare fixed length digests so timing does not depend on input length.
  const [da, db] = await Promise.all([sha256b64url(String(a)), sha256b64url(String(b))]);
  let diff = 0;
  for (let i = 0; i < da.length; i++) diff |= da.charCodeAt(i) ^ db.charCodeAt(i);
  return diff === 0 && da.length === db.length;
}

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...extra },
  });
}

function oauthError(error, description, status = 400) {
  return json({ error, error_description: description }, status);
}

const CORS = { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization, content-type, mcp-protocol-version" };

export function origin(request) {
  const u = new URL(request.url);
  return `${u.protocol}//${u.host}`;
}

function clientIp(request) {
  return request.headers.get("cf-connecting-ip") || "unknown";
}

function allowedRedirect(env, uri) {
  let u;
  try {
    u = new URL(uri);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash) return false;
  const hosts = String(env.ALLOWED_REDIRECT_HOSTS || "claude.ai,claude.com")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (u.protocol === "https:" && u.port === "" && hosts.includes(u.hostname.toLowerCase()) && u.pathname.startsWith(REDIRECT_PATH_PREFIX)) return true;
  // Loopback redirects for local MCP clients are allowed only if explicitly enabled.
  if (env.ALLOW_LOOPBACK_REDIRECTS === "true" && u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost")) return true;
  return false;
}

export function protectedResourceMetadata(request) {
  const o = origin(request);
  return json({ resource: `${o}/mcp`, authorization_servers: [o], bearer_methods_supported: ["header"] }, 200, CORS);
}

export function authorizationServerMetadata(request) {
  const o = origin(request);
  return json(
    {
      issuer: o,
      authorization_endpoint: `${o}/authorize`,
      token_endpoint: `${o}/token`,
      registration_endpoint: `${o}/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: ["mail.read"],
    },
    200,
    CORS,
  );
}

export async function register(request, env) {
  // Validate first; only a valid request costs a rate limit hit and a KV write.
  let body;
  try {
    body = await request.json();
  } catch {
    return oauthError("invalid_client_metadata", "Body must be JSON");
  }
  const uris = Array.isArray(body && body.redirect_uris) ? body.redirect_uris.map(String) : [];
  if (!uris.length || uris.length > 5) return oauthError("invalid_redirect_uri", "Provide 1 to 5 redirect_uris");
  for (const u of uris) {
    if (!allowedRedirect(env, u)) return oauthError("invalid_redirect_uri", `Redirect URI not allowed: ${u.slice(0, 200)}`);
  }
  const limiter = makeLimiter(env);
  const hit = await limiter.hit(`reg:${clientIp(request)}`, REGISTER_LIMIT, 3600);
  if (!hit.allowed) return oauthError("slow_down", "Too many registrations", 429);

  const clientId = "c_" + randomToken(18);
  const client = {
    client_id: clientId,
    client_name: String(body.client_name || "MCP client").replace(/[\x00-\x1f\x7f]/g, " ").slice(0, 100),
    redirect_uris: uris,
    created_at: Math.floor(Date.now() / 1000),
  };
  await env.OAUTH_KV.put(`client:${clientId}`, JSON.stringify(client), { expirationTtl: CLIENT_TTL });
  return json(
    {
      ...client,
      client_id_issued_at: client.created_at,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    },
    201,
    CORS,
  );
}

async function loadClient(env, clientId) {
  if (!clientId || !/^c_[A-Za-z0-9_-]{10,40}$/.test(clientId)) return null;
  return env.OAUTH_KV.get(`client:${clientId}`, "json");
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}

const AUTH_PARAMS = ["response_type", "client_id", "redirect_uri", "code_challenge", "code_challenge_method", "state", "scope", "resource"];

function authorizePage(params, clientName, message) {
  const hidden = AUTH_PARAMS.filter((k) => params[k] != null)
    .map((k) => `<input type="hidden" name="${k}" value="${escapeHtml(params[k])}">`)
    .join("");
  const redirectOrigin = new URL(params.redirect_uri).origin;
  return new Response(
    `<!doctype html><html lang="hr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Tower Bridge</title>
<style>
:root{color-scheme:dark light}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0b0b10;color:#e8e8f0;font:16px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}
.card{width:min(92vw,380px);padding:28px 24px;border:1px solid #2a2a38;border-radius:14px;background:#14141c}
h1{font-size:20px;margin:0 0 6px}p{margin:0 0 18px;color:#a8a8b8;font-size:14px}
b{color:#e8e8f0}
input[type=password]{width:100%;box-sizing:border-box;padding:12px;border-radius:10px;border:1px solid #3a3a4c;background:#0b0b10;color:#fff;font-size:16px}
button{margin-top:14px;width:100%;padding:12px;border:0;border-radius:10px;background:#7c5cff;color:#fff;font-size:16px;font-weight:600}
.err{color:#ff7a7a;margin-bottom:12px;font-size:14px}
</style></head><body><form class="card" method="post" action="/authorize">
<h1>Tower Bridge</h1><p>${escapeHtml(clientName)} traži pristup za čitanje tvojih sandučića. Nakon odobrenja vraćaš se na <b>${escapeHtml(new URL(params.redirect_uri).hostname)}</b>.</p>
${message ? `<div class="err">${escapeHtml(message)}</div>` : ""}
${hidden}<input type="password" name="passphrase" placeholder="Lozinka bridgea" autocomplete="current-password" autofocus required>
<button type="submit">Odobri pristup</button></form></body></html>`,
    {
      status: message ? 401 : 200,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "x-frame-options": "DENY",
        // form-action must include the redirect origin: Chrome applies it to
        // the 302 that follows a successful form post.
        "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${redirectOrigin}; frame-ancestors 'none'`,
        "referrer-policy": "no-referrer",
      },
    },
  );
}

function plainError(message, status = 400) {
  return new Response(message, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
}

async function validateAuthParams(env, params) {
  if (params.response_type !== "code") return { error: "response_type must be code" };
  const client = await loadClient(env, params.client_id);
  if (!client) return { error: "Unknown client_id" };
  if (!params.redirect_uri || !client.redirect_uris.includes(params.redirect_uri)) return { error: "redirect_uri does not match the registered client" };
  if (!allowedRedirect(env, params.redirect_uri)) return { error: "redirect_uri is no longer allowed" };
  if (!params.code_challenge || params.code_challenge_method !== "S256") return { error: "PKCE with S256 is required", client };
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(params.code_challenge)) return { error: "Invalid code_challenge", client };
  if (params.state != null && params.state.length > 1000) return { error: "state too long", client };
  return { client };
}

export async function authorize(request, env) {
  if (!env.OAUTH_PASSPHRASE || String(env.OAUTH_PASSPHRASE).length < 12) {
    return plainError("Bridge is not configured: set secret OAUTH_PASSPHRASE (12+ characters).", 503);
  }
  let params;
  let passphrase = null;
  if (request.method === "GET") {
    params = Object.fromEntries(new URL(request.url).searchParams);
  } else if (request.method === "POST") {
    const form = await request.formData();
    params = {};
    for (const k of AUTH_PARAMS) {
      const v = form.get(k);
      if (v != null) params[k] = String(v);
    }
    passphrase = String(form.get("passphrase") || "");
  } else {
    return plainError("Method not allowed", 405);
  }

  const { error, client } = await validateAuthParams(env, params);
  if (error) return plainError(error, 400);

  if (request.method === "GET") return authorizePage(params, client.client_name);

  const limiter = makeLimiter(env);
  const ipKey = `auth:${clientIp(request)}`;
  const [ipState, globalState] = await Promise.all([
    limiter.check(ipKey, FAIL_LIMIT_IP, FAIL_WINDOW),
    limiter.check("auth:global", FAIL_LIMIT_GLOBAL, FAIL_WINDOW),
  ]);
  if (!ipState.allowed || !globalState.allowed) {
    return authorizePage(params, client.client_name, "Previše pogrešnih pokušaja. Pričekaj 15 minuta.");
  }
  if (!(await timingSafeEqual(passphrase, env.OAUTH_PASSPHRASE))) {
    await Promise.all([limiter.hit(ipKey, FAIL_LIMIT_IP, FAIL_WINDOW), limiter.hit("auth:global", FAIL_LIMIT_GLOBAL, FAIL_WINDOW)]);
    return authorizePage(params, client.client_name, "Pogrešna lozinka.");
  }

  const code = randomToken(32);
  await env.OAUTH_KV.put(
    `code:${await sha256b64url(code)}`,
    JSON.stringify({
      client_id: client.client_id,
      redirect_uri: params.redirect_uri,
      code_challenge: params.code_challenge,
      scope: "mail.read",
      resource: params.resource || null,
    }),
    { expirationTtl: CODE_TTL },
  );
  const redirect = new URL(params.redirect_uri);
  redirect.searchParams.set("code", code);
  if (params.state != null) redirect.searchParams.set("state", params.state);
  redirect.searchParams.set("iss", origin(request));
  return new Response(null, { status: 302, headers: { location: redirect.toString(), "cache-control": "no-store" } });
}

async function issueTokens(env, client, scope, family) {
  const access = randomToken(32);
  const refresh = randomToken(32);
  const epoch = String(env.TOKEN_EPOCH || "1");
  const meta = { client_id: client.client_id, scope, epoch, family };
  await Promise.all([
    env.OAUTH_KV.put(`at:${await sha256b64url(access)}`, JSON.stringify(meta), { expirationTtl: ACCESS_TTL }),
    env.OAUTH_KV.put(`rt:${await sha256b64url(refresh)}`, JSON.stringify(meta), { expirationTtl: REFRESH_TTL }),
    // Keep the client registration alive while it is in use.
    env.OAUTH_KV.put(`client:${client.client_id}`, JSON.stringify(client), { expirationTtl: CLIENT_TTL }),
  ]);
  return json({ access_token: access, token_type: "Bearer", expires_in: ACCESS_TTL, refresh_token: refresh, scope }, 200, CORS);
}

async function familyRevoked(env, family) {
  return Boolean(family) && (await env.OAUTH_KV.get(`fam:${family}`)) === "revoked";
}

export async function token(request, env) {
  if (request.method !== "POST") return oauthError("invalid_request", "POST only", 405);
  let form;
  try {
    form = await request.formData();
  } catch {
    return oauthError("invalid_request", "Body must be application/x-www-form-urlencoded");
  }
  const grant = String(form.get("grant_type") || "");
  const clientId = String(form.get("client_id") || "");

  if (grant === "authorization_code") {
    const code = String(form.get("code") || "");
    const verifier = String(form.get("code_verifier") || "");
    const redirectUri = String(form.get("redirect_uri") || "");
    // redirect_uri is checked when sent; PKCE already binds the code to the
    // client that started the flow, and some clients omit it under OAuth 2.1.
    if (!code || !clientId) return oauthError("invalid_request", "code and client_id are required");
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return oauthError("invalid_request", "code_verifier must be 43 to 128 unreserved characters");
    const key = `code:${await sha256b64url(code)}`;
    const data = await env.OAUTH_KV.get(key, "json");
    if (!data) return oauthError("invalid_grant", "Code is invalid or expired");
    await env.OAUTH_KV.delete(key); // single use, even if a check below fails
    if (clientId !== data.client_id) return oauthError("invalid_grant", "client_id mismatch");
    if (redirectUri && redirectUri !== data.redirect_uri) return oauthError("invalid_grant", "redirect_uri mismatch");
    if ((await sha256b64url(verifier)) !== data.code_challenge) return oauthError("invalid_grant", "PKCE verification failed");
    const client = await loadClient(env, data.client_id);
    if (!client) return oauthError("invalid_client", "Client no longer registered");
    return issueTokens(env, client, data.scope, randomToken(12));
  }

  if (grant === "refresh_token") {
    const rt = String(form.get("refresh_token") || "");
    if (!rt) return oauthError("invalid_request", "refresh_token is required");
    const key = `rt:${await sha256b64url(rt)}`;
    const data = await env.OAUTH_KV.get(key, "json");
    if (!data || data.epoch !== String(env.TOKEN_EPOCH || "1") || (await familyRevoked(env, data.family))) {
      return oauthError("invalid_grant", "Refresh token is invalid or expired");
    }
    if (clientId && clientId !== data.client_id) return oauthError("invalid_grant", "client_id mismatch");
    // Rotation with a short grace: the old token may be used once more within
    // 60 seconds (two parallel refreshes). Any further reuse looks like theft,
    // so the whole token family is revoked.
    if (!data.rotated_at) {
      await env.OAUTH_KV.put(key, JSON.stringify({ ...data, rotated_at: Date.now(), reuse: 0 }), { expirationTtl: 60 });
    } else if (Date.now() - data.rotated_at <= 60_000 && !data.reuse) {
      await env.OAUTH_KV.put(key, JSON.stringify({ ...data, reuse: 1 }), { expirationTtl: 60 });
    } else {
      if (data.family) await env.OAUTH_KV.put(`fam:${data.family}`, "revoked", { expirationTtl: REFRESH_TTL });
      await env.OAUTH_KV.delete(key);
      return oauthError("invalid_grant", "Refresh token reuse detected; sign in again");
    }
    const client = await loadClient(env, data.client_id);
    if (!client) return oauthError("invalid_client", "Client no longer registered");
    return issueTokens(env, client, data.scope, data.family);
  }

  return oauthError("unsupported_grant_type", "Use authorization_code or refresh_token");
}

// Returns token data or null.
export async function verifyBearer(request, env) {
  const auth = request.headers.get("authorization") || "";
  const m = /^Bearer\s+([A-Za-z0-9_-]{20,200})$/i.exec(auth);
  if (!m) return null;
  const data = await env.OAUTH_KV.get(`at:${await sha256b64url(m[1])}`, "json");
  if (!data || data.epoch !== String(env.TOKEN_EPOCH || "1")) return null;
  if (await familyRevoked(env, data.family)) return null;
  return data;
}

export function unauthorized(request) {
  return new Response(JSON.stringify({ error: "invalid_token", error_description: "Missing or invalid access token" }), {
    status: 401,
    headers: {
      "content-type": "application/json",
      "www-authenticate": `Bearer resource_metadata="${origin(request)}/.well-known/oauth-protected-resource"`,
      ...CORS,
    },
  });
}

export { CORS };
