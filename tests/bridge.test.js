import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { once } from "node:events";
import { Duplex } from "node:stream";

import { createApp } from "../src/app.js";
import { ImapClient, assertReadOnly, decodeMailboxName, encodeMailboxName, isAllowedFetchItems } from "../src/imap.js";
import { decodeWords, htmlToText, parseMessage } from "../src/mime.js";
import { AuthGuard } from "../src/guard.js";
import { sha256b64url } from "../src/oauth.js";
import { startFakeImap } from "./fake-imap.js";

// ---------- fixtures ----------

const b64 = (s) => Buffer.from(s, "utf8").toString("base64");
const cp1250 = (s) => {
  // Encode a JS string to windows-1250 for the handful of Croatian letters we use.
  const map = { "č": 0xe8, "ć": 0xe6, "ž": 0x9e, "š": 0x9a, "đ": 0xf0, "Č": 0xc8, "Ć": 0xc6, "Ž": 0x8e, "Š": 0x8a, "Đ": 0xd0 };
  return [...s].map((ch) => (map[ch] ? String.fromCharCode(map[ch]) : ch)).join("");
};
const utf8bin = (s) => Buffer.from(s, "utf8").toString("latin1");

const MSG_UTF8 = [
  `From: =?UTF-8?B?${b64("Ivana Horvat")}?= <ivana@example.org>`,
  "To: owner@example.com",
  `Subject: =?UTF-8?B?${b64("Račun za listopad čćžšđ")}?=`,
  "Date: Mon, 19 Oct 2026 10:00:00 +0200",
  "Message-ID: <a1@example.org>",
  "Content-Type: text/plain; charset=utf-8",
  "Content-Transfer-Encoding: 8bit",
  "",
  utf8bin("Pozdrav Dino,\r\nšaljem račun. Hvala!\r\n"),
].join("\r\n");

const qp = (bin) => bin.replace(/[\x80-\xff=]/g, (c) => "=" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));

const MSG_ALT_1250 = [
  "From: =?windows-1250?Q?Marko_Mari=E8?= <marko@example.org>",
  "To: info@example.com",
  "Subject: =?windows-1250?Q?Ponuda_=9Aljunak?=",
  "Date: Tue, 20 Oct 2026 09:00:00 +0200",
  "Message-ID: <a2@example.org>",
  "MIME-Version: 1.0",
  'Content-Type: multipart/alternative; boundary="ALT"',
  "",
  "--ALT",
  "Content-Type: text/plain; charset=windows-1250",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  qp(cp1250("Cijena je 120 EUR po toni, isporuka u četvrtak. Žurno.")),
  "--ALT",
  "Content-Type: text/html; charset=windows-1250",
  "",
  "<p>HTML verzija</p>",
  "--ALT--",
  "",
].join("\r\n");

const MSG_ATTACH = [
  "From: Legal <legal@example.com>",
  "To: owner@example.com",
  "Subject: Ugovor",
  "Date: Tue, 20 Oct 2026 12:00:00 +0200",
  "Message-ID: <a3@example.com>",
  'Content-Type: multipart/mixed; boundary="MIX"',
  "",
  "preamble",
  "--MIX",
  "Content-Type: text/plain; charset=us-ascii",
  "",
  "U privitku je ugovor.",
  "--MIX",
  "Content-Type: application/pdf",
  "Content-Disposition: attachment; filename*=UTF-8''Ugovor%20%C5%A1ifra.pdf",
  "Content-Transfer-Encoding: base64",
  "",
  Buffer.alloc(3000, 7).toString("base64").replace(/.{76}/g, "$&\r\n"),
  "--MIX--",
  "",
].join("\r\n");

const MSG_HTML = [
  "From: Newsletter <news@example.com>",
  "To: owner@example.com",
  "Subject: Novosti",
  "Date: Wed, 21 Oct 2026 08:00:00 +0200",
  "Message-ID: <a4@example.com>",
  "Content-Type: text/html; charset=utf-8",
  "",
  utf8bin('<html><head><style>p{}</style></head><body><p>Prvi&nbsp;red</p><p>Drugi red <a href="https://example.com/x">link</a></p><ul><li>jedan</li></ul></body></html>'),
].join("\r\n");

function msg(uid, raw, extra) {
  return { uid, raw, internalDate: "21-Oct-2026 08:00:00 +0200", flags: [], ...extra };
}

const MAILBOXES = [
  {
    name: "INBOX",
    messages: [
      msg(11, MSG_UTF8, { flags: ["\\Seen"], from: "Ivana Horvat ivana@example.org", subject: "Račun za listopad čćžšđ", text: "šaljem račun", date: "2026-10-19" }),
      msg(12, MSG_ALT_1250, { from: "marko@example.org", subject: "Ponuda šljunak", text: "Cijena je 120 EUR", date: "2026-10-20" }),
      msg(13, MSG_ATTACH, { flags: ["\\Seen"], from: "legal@example.com", subject: "Ugovor", text: "U privitku", date: "2026-10-20" }),
      msg(14, MSG_HTML, { from: "news@example.com", subject: "Novosti", text: "Prvi red", date: "2026-10-21" }),
    ],
  },
  { name: "[Gmail]/All Mail", special: "\\All", messages: [] },
  { name: "[Gmail]/Sent Mail", special: "\\Sent", messages: [] },
  { name: "Računi", literalName: true, messages: [msg(5, MSG_UTF8, { from: "ivana", subject: "Račun", text: "", date: "2026-10-19" })] },
];

// ---------- harness ----------

class MemoryKV {
  constructor() { this.map = new Map(); }
  async get(key, type) {
    const v = this.map.get(key);
    if (v === undefined) return null;
    const t = typeof type === "string" ? type : type && type.type;
    return t === "json" ? JSON.parse(v) : v;
  }
  async put(key, value, opts = {}) {
    if (opts.expirationTtl !== undefined && opts.expirationTtl < 60) throw new Error("KV expirationTtl must be >= 60");
    this.map.set(key, String(value));
  }
  async delete(key) { this.map.delete(key); }
}

class MemoryStorage {
  constructor() { this.map = new Map(); }
  async get(k) { return this.map.has(k) ? structuredClone(this.map.get(k)) : undefined; }
  async put(k, v) { this.map.set(k, structuredClone(v)); }
  async delete(keys) { for (const k of [].concat(keys)) this.map.delete(k); }
  async list() { return new Map(this.map); }
}

function guardNamespace() {
  const guard = new AuthGuard({ storage: new MemoryStorage() });
  return {
    idFromName: () => "global",
    get: () => ({ fetch: (url, init) => guard.fetch(new Request(url, init)) }),
  };
}

async function nodeConnect({ host, port }) {
  const sock = net.connect(port, host);
  await once(sock, "connect");
  const { readable, writable } = Duplex.toWeb(sock);
  return { readable, writable, close: async () => sock.destroy() };
}

let fake;
let env;
let app;
const ORIGIN = "https://bridge.test";
const PASSPHRASE = "correct horse battery staple";

before(async () => {
  fake = await startFakeImap({ user: "account_a@example.com", pass: "app pass ž\"\\x", mailboxes: MAILBOXES });
  env = {
    OAUTH_KV: new MemoryKV(),
    AUTH_GUARD: guardNamespace(),
    OAUTH_PASSPHRASE: PASSPHRASE,
    ACCOUNTS: JSON.stringify([
      { id: "account_a", label: "Example account A", system: "music/account_a", user: "account_a@example.com", host: "127.0.0.1", port: fake.port, tls: false },
      { id: "account_b", label: "Example account B", system: "business/account_b", user: "owner@example.com", host: "127.0.0.1", port: fake.port, tls: false },
    ]),
    IMAP_PASS_ACCOUNT_A: "app pass ž\"\\x",
  };
  app = createApp({ connect: nodeConnect, allowPlaintext: true, timeoutMs: 5000, maxMessageBytes: 200000 });
});

after(async () => {
  await fake.close();
});

function req(path, init = {}) {
  return app.fetch(new Request(ORIGIN + path, init), env);
}

async function authorizeAndGetToken() {
  const reg = await req("/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ client_name: "Claude", redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }),
  });
  assert.equal(reg.status, 201);
  const client = await reg.json();
  const verifier = "v".repeat(20) + Math.random().toString(36).slice(2) + "x".repeat(30);
  const challenge = await sha256b64url(verifier);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: client.client_id,
    redirect_uri: "https://claude.ai/api/mcp/auth_callback",
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: "st8",
  });
  const page = await req("/authorize?" + params);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Tower Bridge/);

  const form = new URLSearchParams(params);
  form.set("passphrase", PASSPHRASE);
  const ok = await req("/authorize", { method: "POST", body: form });
  assert.equal(ok.status, 302);
  const loc = new URL(ok.headers.get("location"));
  assert.equal(loc.origin + loc.pathname, "https://claude.ai/api/mcp/auth_callback");
  assert.equal(loc.searchParams.get("state"), "st8");
  const code = loc.searchParams.get("code");

  const tok = await req("/token", {
    method: "POST",
    body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier, client_id: client.client_id, redirect_uri: "https://claude.ai/api/mcp/auth_callback" }),
  });
  assert.equal(tok.status, 200);
  const tokens = await tok.json();
  return { client, tokens, code, verifier };
}

let rpcId = 0;
async function rpc(token, method, params) {
  const res = await req("/mcp", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: ++rpcId, method, params }),
  });
  assert.equal(res.status, 200);
  return res.json();
}

async function tool(token, name, args = {}) {
  const r = await rpc(token, "tools/call", { name, arguments: args });
  const c = r.result;
  return { isError: c.isError, data: c.isError ? c.content[0].text : JSON.parse(c.content[0].text) };
}

// ---------- tests ----------

test("metadata endpoints describe the OAuth server", async () => {
  const prm = await (await req("/.well-known/oauth-protected-resource")).json();
  assert.equal(prm.resource, ORIGIN + "/mcp");
  assert.deepEqual(prm.authorization_servers, [ORIGIN]);
  const asm = await (await req("/.well-known/oauth-authorization-server")).json();
  assert.equal(asm.token_endpoint, ORIGIN + "/token");
  assert.deepEqual(asm.code_challenge_methods_supported, ["S256"]);
});

test("mcp endpoint rejects requests without a token", async () => {
  const res = await req("/mcp", { method: "POST", body: "{}" });
  assert.equal(res.status, 401);
  assert.match(res.headers.get("www-authenticate"), /resource_metadata=/);
});

test("registration only accepts allowed redirect hosts and paths", async () => {
  for (const uri of ["https://evil.example/cb", "https://claude.ai/evil", "http://claude.ai/api/mcp/auth_callback", "https://claude.ai:8443/api/mcp/x", "https://user@claude.ai/api/mcp/x"]) {
    const bad = await req("/register", { method: "POST", body: JSON.stringify({ redirect_uris: [uri] }) });
    assert.equal(bad.status, 400, uri);
  }
  const before = env.OAUTH_KV.map.size;
  await req("/register", { method: "POST", body: "not json" });
  assert.equal(env.OAUTH_KV.map.size, before, "invalid registrations must not write to KV");
});

test("wrong passphrase is refused and rate limited", async () => {
  const reg = await (await req("/register", { method: "POST", body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }) })).json();
  const base = {
    response_type: "code",
    client_id: reg.client_id,
    redirect_uri: "https://claude.ai/api/mcp/auth_callback",
    code_challenge: await sha256b64url("x".repeat(50)),
    code_challenge_method: "S256",
  };
  const attempt = (pw) =>
    app.fetch(new Request(ORIGIN + "/authorize", { method: "POST", body: new URLSearchParams({ ...base, passphrase: pw }), headers: { "cf-connecting-ip": "203.0.113.9" } }), env);
  for (let i = 0; i < 5; i++) assert.equal((await attempt("nope")).status, 401);
  const locked = await attempt(PASSPHRASE);
  assert.equal(locked.status, 401, "correct passphrase must still be refused while locked out");
  assert.match(await locked.text(), /Previše pogrešnih/);
});

test("PKCE, single use codes and refresh rotation", async () => {
  const { client, tokens, code, verifier } = await authorizeAndGetToken();
  const reuse = await req("/token", { method: "POST", body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: verifier }) });
  assert.equal(reuse.status, 400, "code must be single use");

  const refreshed = await req("/token", { method: "POST", body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: tokens.refresh_token, client_id: client.client_id }) });
  assert.equal(refreshed.status, 200);
  const t2 = await refreshed.json();
  assert.notEqual(t2.access_token, tokens.access_token);

  const init = await rpc(t2.access_token, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
  assert.equal(init.result.serverInfo.name, "tower-bridge");

  // Token epoch bump revokes everything.
  env.TOKEN_EPOCH = "2";
  const revoked = await req("/mcp", { method: "POST", headers: { authorization: `Bearer ${t2.access_token}` }, body: "{}" });
  assert.equal(revoked.status, 401);
  delete env.TOKEN_EPOCH;
});

test("refresh token reuse beyond the grace use revokes the whole family", async () => {
  const { client, tokens } = await authorizeAndGetToken();
  const refresh = (rt) => req("/token", { method: "POST", body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: rt, client_id: client.client_id }) });
  const first = await refresh(tokens.refresh_token);
  assert.equal(first.status, 200);
  const t2 = await first.json();
  assert.equal((await refresh(tokens.refresh_token)).status, 200, "one parallel reuse inside the grace window is allowed");
  const third = await refresh(tokens.refresh_token);
  assert.equal(third.status, 400);
  assert.match((await third.json()).error_description, /reuse/);
  const dead = await req("/mcp", { method: "POST", headers: { authorization: `Bearer ${t2.access_token}` }, body: "{}" });
  assert.equal(dead.status, 401, "tokens of a revoked family stop working");
});

test("PKCE verifier mismatch is refused", async () => {
  const reg = await (await req("/register", { method: "POST", body: JSON.stringify({ redirect_uris: ["https://claude.ai/api/mcp/auth_callback"] }) })).json();
  const params = {
    response_type: "code",
    client_id: reg.client_id,
    redirect_uri: "https://claude.ai/api/mcp/auth_callback",
    code_challenge: await sha256b64url("a".repeat(50)),
    code_challenge_method: "S256",
  };
  const ok = await app.fetch(new Request(ORIGIN + "/authorize", { method: "POST", body: new URLSearchParams({ ...params, passphrase: PASSPHRASE }), headers: { "cf-connecting-ip": "198.51.100.1" } }), env);
  const code = new URL(ok.headers.get("location")).searchParams.get("code");
  const tok = await req("/token", { method: "POST", body: new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: "b".repeat(50), client_id: reg.client_id }) });
  assert.equal(tok.status, 400);
  assert.equal((await tok.json()).error, "invalid_grant");
});

test("tools: list, accounts, status, folders", async () => {
  const { tokens } = await authorizeAndGetToken();
  const t = tokens.access_token;
  const list = await rpc(t, "tools/list", {});
  assert.deepEqual(list.result.tools.map((x) => x.name), ["mail_accounts", "mail_status", "mail_folders", "mail_search", "mail_read"]);
  assert.ok(list.result.tools.every((x) => x.annotations.readOnlyHint === true));

  const acc = await tool(t, "mail_accounts");
  assert.equal(acc.data.accounts.length, 2);
  assert.equal(acc.data.accounts[0].password_configured, true);
  assert.equal(acc.data.accounts[1].password_configured, false);
  assert.ok(!JSON.stringify(acc.data).includes("app pass"), "passwords must never be returned");

  const st = await tool(t, "mail_status", { account: "account_a" });
  assert.deepEqual([st.data.inbox_messages, st.data.inbox_unread, st.data.gmail], [4, 2, true]);

  const missing = await tool(t, "mail_status", { account: "account_b" });
  assert.equal(missing.isError, true);
  assert.match(missing.data, /IMAP_PASS_ACCOUNT_B/);

  const unknown = await tool(t, "mail_status", { account: "nope" });
  assert.equal(unknown.isError, true);

  const folders = await tool(t, "mail_folders", { account: "account_a" });
  const racuni = folders.data.folders.find((f) => f.display === "Računi");
  assert.ok(racuni, "literal mailbox name with non ASCII must decode");
  assert.equal(racuni.name, encodeMailboxName("Računi"));
});

test("search returns newest first with decoded headers", async () => {
  const { tokens } = await authorizeAndGetToken();
  const t = tokens.access_token;
  const all = await tool(t, "mail_search", { account: "account_a" });
  assert.deepEqual(all.data.messages.map((m) => m.uid), [14, 13, 12, 11]);
  const m11 = all.data.messages.find((m) => m.uid === 11);
  assert.equal(m11.subject, "Račun za listopad čćžšđ");
  assert.equal(m11.from, "Ivana Horvat <ivana@example.org>");
  const m12 = all.data.messages.find((m) => m.uid === 12);
  assert.equal(m12.from, "Marko Marič <marko@example.org>");
  assert.equal(m12.subject, "Ponuda šljunak");
  assert.equal(m12.unread, true);

  const unread = await tool(t, "mail_search", { account: "account_a", unread_only: true, limit: 1 });
  assert.deepEqual(unread.data.messages.map((m) => m.uid), [14]);
  assert.equal(unread.data.matched, 2);

  const utf = await tool(t, "mail_search", { account: "account_a", subject: "šljunak" });
  assert.deepEqual(utf.data.messages.map((m) => m.uid), [12], "non ASCII search must go through a literal with CHARSET UTF-8");

  const gm = await tool(t, "mail_search", { account: "account_a", gmail_query: "from:legal@example.com" });
  assert.deepEqual(gm.data.messages.map((m) => m.uid), [13]);

  const dated = await tool(t, "mail_search", { account: "account_a", since: "2026-10-20", before: "2026-10-21" });
  assert.deepEqual(dated.data.messages.map((m) => m.uid).sort(), [12, 13]);

  const special = await tool(t, "mail_search", { account: "account_a", folder: "all" });
  assert.equal(special.data.folder, "[Gmail]/All Mail");

  const folderByDisplay = await tool(t, "mail_search", { account: "account_a", folder: "Računi" });
  assert.deepEqual(folderByDisplay.data.messages.map((m) => m.uid), [5]);

  const badDate = await tool(t, "mail_search", { account: "account_a", since: "20.10.2026" });
  assert.equal(badDate.isError, true);
});

test("read decodes bodies and never marks mail as read", async () => {
  const { tokens } = await authorizeAndGetToken();
  const t = tokens.access_token;

  const r12 = await tool(t, "mail_read", { account: "account_a", uid: 12 });
  assert.equal(r12.data.text, "Cijena je 120 EUR po toni, isporuka u četvrtak. Žurno.");
  assert.equal(r12.data.unread, true);

  const r11 = await tool(t, "mail_read", { account: "account_a", uid: 11 });
  assert.match(r11.data.text, /šaljem račun/);

  const r13 = await tool(t, "mail_read", { account: "account_a", uid: 13 });
  assert.equal(r13.data.text, "U privitku je ugovor.");
  assert.equal(r13.data.attachments.length, 1);
  assert.equal(r13.data.attachments[0].filename, "Ugovor šifra.pdf");
  assert.ok(Math.abs(r13.data.attachments[0].size - 3000) <= 3);

  const r14 = await tool(t, "mail_read", { account: "account_a", uid: 14 });
  assert.match(r14.data.text, /Prvi red/);
  assert.match(r14.data.text, /link \(https:\/\/example\.com\/x\)/);
  assert.match(r14.data.text, /• jedan/);
  assert.doesNotMatch(r14.data.text, /p\{\}/);

  const missing = await tool(t, "mail_read", { account: "account_a", uid: 999 });
  assert.equal(missing.isError, true);

  const inbox = MAILBOXES[0].messages;
  assert.deepEqual(inbox.find((m) => m.uid === 12).flags, [], "uid 12 must stay unread");
  assert.deepEqual(inbox.find((m) => m.uid === 14).flags, [], "uid 14 must stay unread");
  assert.deepEqual(fake.state.violations, [], "server saw no state changing command");
  for (const c of fake.state.commands) {
    assert.ok(["CAPABILITY", "LOGIN", "LIST", "EXAMINE", "STATUS", "UID SEARCH", "UID FETCH", "LOGOUT", "NOOP"].includes(c), `unexpected command ${c}`);
  }
});

test("client refuses state changing commands before sending them", () => {
  for (const [name, args] of [
    ["SELECT", ['"INBOX"']],
    ["STORE", ["1", "+FLAGS", "(\\Deleted)"]],
    ["UID STORE", ["1", "+FLAGS", "(\\Seen)"]],
    ["EXPUNGE", []],
    ["APPEND", ['"INBOX"']],
    ["UID MOVE", ["1", '"Trash"']],
    ["UID COPY", ["1", '"x"']],
    ["DELETE", ['"x"']],
    ["UID FETCH", ["1", "(BODY[])"]],
    ["UID FETCH", ["1", "(RFC822)"]],
    ["UID FETCH", ["1", "(RFC822.TEXT)"]],
    ["UID FETCH", ["1", "(UID BODY[TEXT])"]],
  ]) {
    assert.throws(() => assertReadOnly(name, args), /READ_ONLY|not allowed|BODY.PEEK/i, `${name} ${args.join(" ")}`);
  }
  assert.doesNotThrow(() => assertReadOnly("UID FETCH", ["1", "(UID FLAGS RFC822.SIZE BODY.PEEK[]<0.100>)"]));
  assert.doesNotThrow(() => assertReadOnly("UID FETCH", ["1", "(BODY.PEEK[HEADER.FIELDS (FROM)])"]));
});

test("wrong IMAP password is reported without leaking it", async () => {
  const { tokens } = await authorizeAndGetToken();
  const saved = env.IMAP_PASS_ACCOUNT_A;
  env.IMAP_PASS_ACCOUNT_A = "wrong-secret-value";
  try {
    const r = await tool(tokens.access_token, "mail_status", { account: "account_a" });
    assert.equal(r.isError, true);
    assert.match(r.data, /AUTH_FAILED/);
    assert.doesNotMatch(r.data, /wrong-secret-value/);
  } finally {
    env.IMAP_PASS_ACCOUNT_A = saved;
  }
});

test("plaintext IMAP is refused outside tests", async () => {
  const strict = createApp({ connect: nodeConnect, allowPlaintext: false });
  const { tokens } = await authorizeAndGetToken();
  const res = await strict.fetch(
    new Request(ORIGIN + "/mcp", {
      method: "POST",
      headers: { authorization: `Bearer ${tokens.access_token}` },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "mail_status", arguments: { account: "account_a" } } }),
    }),
    env,
  );
  const body = await res.json();
  assert.equal(body.result.isError, true);
  assert.match(body.result.content[0].text, /Plaintext/);
});

test("notifications get 202 and unknown methods an error", async () => {
  const { tokens } = await authorizeAndGetToken();
  const res = await req("/mcp", {
    method: "POST",
    headers: { authorization: `Bearer ${tokens.access_token}` },
    body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
  });
  assert.equal(res.status, 202);
  const r = await rpc(tokens.access_token, "resources/list", {});
  assert.equal(r.error.code, -32601);
});

test("mime and mailbox name helpers", () => {
  assert.equal(decodeWords("=?UTF-8?Q?=C5=A1ljunak?= =?UTF-8?Q?_i_pijesak?="), "šljunak i pijesak");
  assert.equal(decodeWords("=?iso-8859-2?Q?=B9koda?="), "škoda");
  assert.equal(decodeMailboxName("Ra&AQ0-uni &- test"), "Računi & test");
  assert.equal(encodeMailboxName("Računi & test"), "Ra&AQ0-uni &- test");
  const truncated = parseMessage('Content-Type: multipart/alternative; boundary="X"\r\n\r\n--X\r\nContent-Type: text/plain\r\n\r\nhalf a mess');
  assert.equal(truncated.text, "half a mess");
});

test("IMAP literal responses parse byte accurately", async () => {
  // Server sends a header literal containing multi byte UTF-8; lengths are in bytes.
  const server = net.createServer((s) => {
    s.write("* OK [CAPABILITY IMAP4rev1] hi\r\n");
    s.on("data", (d) => {
      const line = d.toString();
      const tag = line.split(" ")[0];
      if (/LOGIN/.test(line)) s.write(`${tag} OK [CAPABILITY IMAP4rev1] ok\r\n`);
      if (/EXAMINE/.test(line)) s.write(`* 1 EXISTS\r\n${tag} OK [READ-ONLY] ok\r\n`);
      if (/UID FETCH/.test(line)) {
        const body = Buffer.from("Subject: čćž\r\n\r\n", "utf8");
        s.write(Buffer.concat([Buffer.from(`* 1 FETCH (UID 7 BODY[HEADER.FIELDS (SUBJECT)] {${body.length}}\r\n`), body, Buffer.from(` FLAGS (\\Seen))\r\n${tag} OK done\r\n`)]));
      }
      if (/LOGOUT/.test(line)) { s.write(`* BYE\r\n${tag} OK\r\n`); s.end(); }
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const c = new ImapClient(await nodeConnect({ host: "127.0.0.1", port: server.address().port }), { timeoutMs: 3000 });
  await c.greeting();
  await c.login("u", "p");
  await c.examine("INBOX");
  const res = await c.uidFetch([7], "UID FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)]");
  const rec = res.get(7);
  assert.deepEqual(rec.flags, ["\\Seen"], "data after a literal on the same response must still parse");
  assert.equal(Buffer.from(rec.sections["BODY[HEADER.FIELDS (SUBJECT)]"]).toString("utf8"), "Subject: čćž\r\n\r\n");
  await c.logout();
  server.close();
});

test("user input with control characters never reaches IMAP", async () => {
  const { tokens } = await authorizeAndGetToken();
  const t = tokens.access_token;
  const before = fake.state.commands.length;
  for (const args of [
    { account: "account_a", subject: "x\r\nB9 STORE 1 +FLAGS (\\Deleted)" },
    { account: "account_a", folder: "INBOX\r\nB9 DELETE INBOX" },
    { account: "account_a", gmail_query: "a\u0000b" },
    { account: "account_a", folder: { evil: true } },
  ]) {
    const r = await tool(t, "mail_search", args);
    assert.equal(r.isError, true, JSON.stringify(args));
    assert.match(r.data, /BAD_INPUT/);
  }
  assert.deepEqual(fake.state.violations, []);
  assert.ok(!fake.state.commands.slice(before).some((c) => /STORE|DELETE/.test(c)));
  const big = await tool(t, "mail_read", { account: "account_a", uid: 1e21 });
  assert.equal(big.isError, true);
});

test("fetch items are checked against an allowlist", () => {
  for (const bad of ["(BODY [])", "(BODY[])", "(RFC822)", "(UID BINARY[1])", "(UID) (UID)", "UID", "(UID FLAGS RFC822.TEXT)", "()"]) {
    assert.equal(isAllowedFetchItems(bad), false, bad);
  }
  for (const ok of ["(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID)])", "(UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[]<0.512000>)"]) {
    assert.equal(isAllowedFetchItems(ok), true, ok);
  }
  assert.throws(() => assertReadOnly("UID FETCH", ["1:*", "(UID)"]), /BODY.PEEK|READ_ONLY/);
});

test("a stalled command is torn down and nothing more is written", async () => {
  let received = Buffer.alloc(0);
  const server = net.createServer((s) => {
    s.write("* OK [CAPABILITY IMAP4rev1] hi\r\n");
    s.on("data", (d) => { received = Buffer.concat([received, d]); }); // never answers, never sends "+"
    s.on("error", () => {});
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const c = new ImapClient(await nodeConnect({ host: "127.0.0.1", port: server.address().port }), { timeoutMs: 300 });
  await c.greeting();
  await assert.rejects(c.login("user", "pässword"), /Timed out/);
  assert.equal(c.dead, true);
  await c.logout();
  await new Promise((r) => setTimeout(r, 300));
  const text = received.toString("utf8");
  assert.equal(text, 'B1 LOGIN "user" {9}\r\n', "only the literal announcement may have been sent");
  server.close();
});

test("hostile HTML and entities cannot break or stall reading", () => {
  const started = performance.now();
  htmlToText("<script".repeat(80000));
  htmlToText("<!--".repeat(100000));
  htmlToText('<a href="x">'.repeat(30000));
  htmlToText("<".repeat(400000));
  assert.ok(performance.now() - started < 1000, "must stay linear");
  assert.equal(htmlToText("<p>a &#99999999; b &#xD800; c &amp;</p>"), "a \ufffd b \ufffd c &");
});

test("oversized lines from the server are refused", async () => {
  const server = net.createServer((s) => {
    s.write("* OK " + "x".repeat(5000));
    s.on("error", () => {});
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const c = new ImapClient(await nodeConnect({ host: "127.0.0.1", port: server.address().port }), { timeoutMs: 2000, maxLine: 1000 });
  await assert.rejects(c.greeting(), /too long/);
  await c.close();
  server.close();
});

test("batches are capped", async () => {
  const { tokens } = await authorizeAndGetToken();
  const res = await req("/mcp", {
    method: "POST",
    headers: { authorization: `Bearer ${tokens.access_token}` },
    body: JSON.stringify(Array.from({ length: 6 }, (_, i) => ({ jsonrpc: "2.0", id: i, method: "ping" }))),
  });
  assert.equal(res.status, 400);
});

test("pasted secrets are normalised", async () => {
  const { normalizePassword } = await import("../src/mail.js");
  assert.equal(normalizePassword({ host: "imap.gmail.com" }, "abcd efgh ijkl mnop"), "abcdefghijklmnop");
  assert.equal(normalizePassword({ host: "imap.gmail.com" }, "abcdefghijklmnop\n"), "abcdefghijklmnop");
  assert.equal(normalizePassword({ host: "mail.spacemail.com" }, "my pass word\r\n"), "my pass word");
  assert.equal(normalizePassword({ host: "mail.spacemail.com" }, "abcd efgh ijkl mnop"), "abcd efgh ijkl mnop");
});
