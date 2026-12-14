// Strongly consistent attempt counter for the approval page and client
// registration. One Durable Object instance holds every counter, so parallel
// requests and requests through different Cloudflare locations all see the
// same numbers (KV could not guarantee that).

export class AuthGuard {
  constructor(state) {
    this.storage = state.storage;
  }

  async fetch(request) {
    const { op, key, limit, window } = await request.json();
    if (typeof key !== "string" || !Number.isFinite(limit) || !Number.isFinite(window)) {
      return new Response("bad request", { status: 400 });
    }
    const now = Date.now();
    let rec = await this.storage.get(key);
    if (!rec || now >= rec.reset) rec = { count: 0, reset: now + window * 1000 };
    if (op === "hit") {
      rec.count += 1;
      await this.storage.put(key, rec);
      if (Math.random() < 0.02) await this.prune(now);
    } else if (op !== "check") {
      return new Response("bad op", { status: 400 });
    }
    return new Response(JSON.stringify({ count: rec.count, allowed: rec.count < limit || (op === "hit" && rec.count <= limit), reset: rec.reset }), {
      headers: { "content-type": "application/json" },
    });
  }

  async prune(now) {
    const all = await this.storage.list({ limit: 1000 });
    const stale = [];
    for (const [k, v] of all) if (!v || now >= v.reset) stale.push(k);
    if (stale.length) await this.storage.delete(stale);
  }
}

// Client side helper. Uses the Durable Object when bound, otherwise falls back
// to KV counters (weaker, kept so the Worker still runs without the binding).
export function makeLimiter(env) {
  if (env.AUTH_GUARD) {
    const stub = env.AUTH_GUARD.get(env.AUTH_GUARD.idFromName("global"));
    const call = async (op, key, limit, window) => {
      const res = await stub.fetch("https://guard/", { method: "POST", body: JSON.stringify({ op, key, limit, window }) });
      if (!res.ok) throw new Error(`guard ${res.status}`);
      return res.json();
    };
    return {
      strong: true,
      check: (key, limit, window) => call("check", key, limit, window),
      hit: (key, limit, window) => call("hit", key, limit, window),
    };
  }
  const kvKey = (key, window) => `rl:${key}:${Math.floor(Date.now() / 1000 / window)}`;
  return {
    strong: false,
    async check(key, limit, window) {
      const count = Number((await env.OAUTH_KV.get(kvKey(key, window))) || 0);
      return { count, allowed: count < limit };
    },
    async hit(key, limit, window) {
      const k = kvKey(key, window);
      const count = Number((await env.OAUTH_KV.get(k)) || 0) + 1;
      await env.OAUTH_KV.put(k, String(count), { expirationTtl: Math.max(60, window) });
      return { count, allowed: count <= limit };
    },
  };
}
