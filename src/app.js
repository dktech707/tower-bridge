// Request router. Runtime agnostic: the socket factory is injected so the
// same code runs in Cloudflare Workers and in Node tests.

import { handleMcp } from "./mcp.js";
import {
  CORS,
  authorizationServerMetadata,
  authorize,
  protectedResourceMetadata,
  register,
  token,
  unauthorized,
  verifyBearer,
} from "./oauth.js";

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

function withHeaders(response, headers) {
  const r = new Response(response.body, response);
  for (const [k, v] of Object.entries(headers)) if (!r.headers.has(k)) r.headers.set(k, v);
  return r;
}

export function createApp(deps) {
  async function route(request, env) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, "") || "/";

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: { ...CORS, "access-control-allow-methods": "GET, POST, OPTIONS" } });
    }
    if (!env.OAUTH_KV) {
      return new Response("Bridge is not configured: KV binding OAUTH_KV is missing.", { status: 503 });
    }

    switch (path) {
      case "/":
        return new Response("mail bridge ok\n", { headers: { "content-type": "text/plain" } });
      case "/.well-known/oauth-protected-resource":
      case "/.well-known/oauth-protected-resource/mcp":
        return protectedResourceMetadata(request);
      case "/.well-known/oauth-authorization-server":
      case "/.well-known/oauth-authorization-server/mcp":
        return authorizationServerMetadata(request);
      case "/register":
        if (request.method !== "POST") return new Response("POST only", { status: 405 });
        return register(request, env);
      case "/authorize":
        return authorize(request, env);
      case "/token":
        return token(request, env);
      case "/mcp": {
        const auth = await verifyBearer(request, env);
        if (!auth) return unauthorized(request);
        return handleMcp(request, env, deps);
      }
      default:
        return new Response("Not found", { status: 404 });
    }
  }

  return {
    async fetch(request, env) {
      try {
        return withHeaders(await route(request, env), SECURITY_HEADERS);
      } catch (err) {
        console.error(err && err.stack ? err.stack : String(err));
        return new Response("Internal error", { status: 500 });
      }
    },
  };
}
