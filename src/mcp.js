// MCP over Streamable HTTP (JSON responses, no server initiated streams).

import { ImapError } from "./imap.js";
import { listFolders, loadAccounts, mailboxStatus, publicAccount, readMail, searchMail } from "./mail.js";

export const SERVER_NAME = "tower-bridge";
export const SERVER_VERSION = "1.0.0";
const SUPPORTED_PROTOCOLS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_BATCH = 5;

const INSTRUCTIONS = [
  "Read only access to several separate mailboxes. Each account belongs to a different system or business.",
  "Always name the account a result came from. Do not merge, summarise together or move information between accounts unless the user asks for it explicitly.",
  "Workflow: mail_accounts to see account ids, mail_search to find messages (newest first), mail_read with the uid and the same folder to open one.",
  "Nothing here can send, delete, move or mark mail; opening a message does not mark it as read.",
].join(" ");

const ACCOUNT = { type: "string", description: "Account id from mail_accounts, for example account_a or account_b." };
const FOLDER = {
  type: "string",
  description: "Folder name from mail_folders, or one of: INBOX (default), all, sent, drafts, trash, junk, archive.",
};

export const TOOLS = [
  {
    name: "mail_accounts",
    title: "List mail accounts",
    description: "Lists the configured mailboxes with their id, owner system and address. Call this first.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: "mail_status",
    title: "Mailbox status",
    description: "Logs in to one account and returns the inbox message count and unread count. Useful to test that an account works.",
    inputSchema: { type: "object", properties: { account: ACCOUNT }, required: ["account"], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "mail_folders",
    title: "List folders",
    description: "Lists the folders (and Gmail labels) of one account. Use the returned name in other tools.",
    inputSchema: { type: "object", properties: { account: ACCOUNT }, required: ["account"], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "mail_search",
    title: "Search mail",
    description:
      "Searches one account and returns message headers, newest first. All filters are optional and combined with AND. On Gmail and Google Workspace accounts gmail_query accepts normal Gmail search syntax.",
    inputSchema: {
      type: "object",
      properties: {
        account: ACCOUNT,
        folder: FOLDER,
        from: { type: "string", description: "Sender contains this text." },
        to: { type: "string", description: "Recipient contains this text." },
        subject: { type: "string", description: "Subject contains this text." },
        text: { type: "string", description: "Headers or body contain this text." },
        since: { type: "string", description: "On or after this date, YYYY-MM-DD." },
        before: { type: "string", description: "Before this date, YYYY-MM-DD." },
        unread_only: { type: "boolean", description: "Only unread messages." },
        gmail_query: { type: "string", description: "Gmail search syntax, Gmail and Workspace accounts only, e.g. from:x has:attachment newer_than:7d." },
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Max messages to return, default 20." },
      },
      required: ["account"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: "mail_read",
    title: "Read message",
    description: "Opens one message by uid (from mail_search, same folder) and returns headers, plain text body and attachment list. Does not mark it as read.",
    inputSchema: {
      type: "object",
      properties: {
        account: ACCOUNT,
        uid: { type: "integer", minimum: 1, description: "uid from mail_search." },
        folder: FOLDER,
        max_chars: { type: "integer", minimum: 500, maximum: 100000, description: "Max body characters, default 20000." },
      },
      required: ["account", "uid"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
];

function rpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}

function rpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function toolText(data, isError = false) {
  return { content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }], isError };
}

async function callTool(name, args, env, deps) {
  const a = args && typeof args === "object" ? args : {};
  switch (name) {
    case "mail_accounts":
      return { accounts: loadAccounts(env).map((x) => publicAccount(env, x)) };
    case "mail_status":
      return mailboxStatus(env, deps, String(a.account || ""));
    case "mail_folders":
      return { account: a.account, folders: await listFolders(env, deps, String(a.account || "")) };
    case "mail_search":
      return searchMail(env, deps, String(a.account || ""), a);
    case "mail_read":
      return readMail(env, deps, String(a.account || ""), a);
    default:
      throw new ImapError(`Unknown tool ${name}`, { code: "UNKNOWN_TOOL" });
  }
}

async function handleMessage(msg, env, deps) {
  if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    // Responses from the client (to server requests) are not expected; ignore them.
    if (msg && msg.jsonrpc === "2.0" && ("result" in msg || "error" in msg)) return null;
    return rpcError(msg && msg.id, -32600, "Invalid request");
  }
  const isNotification = msg.id === undefined;
  const params = msg.params || {};
  switch (msg.method) {
    case "initialize": {
      const requested = params.protocolVersion;
      // Answer with the client's version when we know it, otherwise our newest.
      const protocolVersion = SUPPORTED_PROTOCOLS.includes(requested) ? requested : SUPPORTED_PROTOCOLS[0];
      return rpcResult(msg.id, {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: SERVER_NAME, title: "Tower Bridge", version: SERVER_VERSION },
        instructions: INSTRUCTIONS,
      });
    }
    case "ping":
      return isNotification ? null : rpcResult(msg.id, {});
    case "tools/list":
      return rpcResult(msg.id, { tools: TOOLS });
    case "tools/call": {
      const started = Date.now();
      const name = String(params.name || "");
      const account = params.arguments && params.arguments.account;
      try {
        const data = await callTool(name, params.arguments, env, deps);
        console.log(JSON.stringify({ tool: name, account, ms: Date.now() - started, ok: true }));
        return rpcResult(msg.id, toolText(data));
      } catch (err) {
        const known = err instanceof ImapError;
        console.log(JSON.stringify({ tool: name, account, ms: Date.now() - started, ok: false, code: known ? err.code : "INTERNAL" }));
        if (!known) console.error(err && err.stack ? err.stack : String(err));
        const message = known ? `${err.code}: ${err.message}` : "INTERNAL: unexpected error, see Worker logs";
        return rpcResult(msg.id, toolText(message, true));
      }
    }
    default:
      if (isNotification || msg.method.startsWith("notifications/")) return null;
      return rpcError(msg.id, -32601, `Method not found: ${msg.method}`);
  }
}

export async function handleMcp(request, env, deps) {
  if (request.method === "GET") {
    return new Response("This server does not open server initiated streams.", { status: 405, headers: { allow: "POST" } });
  }
  if (request.method === "DELETE") return new Response(null, { status: 204 });
  if (request.method !== "POST") return new Response("Method not allowed", { status: 405, headers: { allow: "POST" } });

  let body;
  try {
    body = await request.json();
  } catch {
    return Response.json(rpcError(null, -32700, "Parse error"), { status: 400 });
  }
  const batch = Array.isArray(body);
  const msgs = batch ? body : [body];
  if (!msgs.length) return Response.json(rpcError(null, -32600, "Empty batch"), { status: 400 });
  if (msgs.length > MAX_BATCH) return Response.json(rpcError(null, -32600, `At most ${MAX_BATCH} messages per batch`), { status: 400 });
  const replies = (await Promise.all(msgs.map((m) => handleMessage(m, env, deps)))).filter(Boolean);
  if (!replies.length) return new Response(null, { status: 202 });
  return new Response(JSON.stringify(batch ? replies : replies[0]), {
    status: 200,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}
