// Mail operations on top of the IMAP client. Every call opens its own
// connection, logs in, does one read only operation and logs out.

import { ImapClient, ImapError, astring, bytesToBinary, encodeMailboxName, imapDate, needsUtf8, tokenText } from "./imap.js";
import { parseHeaderBlock, parseMessage } from "./mime.js";

const ID_RE = /^[a-z][a-z0-9_]{0,31}$/;
const HEADER_FIELDS = "BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT DATE MESSAGE-ID)]";

export function loadAccounts(env) {
  let list = env.ACCOUNTS || [];
  if (typeof list === "string") {
    try {
      list = JSON.parse(list);
    } catch {
      throw new ImapError("ACCOUNTS is not valid JSON", { code: "CONFIG" });
    }
  }
  if (!Array.isArray(list)) throw new ImapError("ACCOUNTS must be a JSON array", { code: "CONFIG" });
  const seen = new Set();
  return list.map((a) => {
    if (!a || !ID_RE.test(a.id || "")) throw new ImapError(`Invalid account id ${a && a.id}`, { code: "CONFIG" });
    if (seen.has(a.id)) throw new ImapError(`Duplicate account id ${a.id}`, { code: "CONFIG" });
    seen.add(a.id);
    if (!a.host || !a.user) throw new ImapError(`Account ${a.id} needs host and user`, { code: "CONFIG" });
    return {
      id: a.id,
      label: a.label || a.id,
      system: a.system || null,
      user: a.user,
      host: a.host,
      port: Number(a.port || 993),
      tls: a.tls !== false,
      secretName: `IMAP_PASS_${a.id.toUpperCase()}`,
    };
  });
}

export function publicAccount(env, a) {
  return {
    id: a.id,
    label: a.label,
    system: a.system,
    address: a.user,
    host: a.host,
    password_configured: Boolean(env[a.secretName]),
  };
}

function getAccount(env, id) {
  const accounts = loadAccounts(env);
  const a = accounts.find((x) => x.id === id);
  if (!a) {
    throw new ImapError(`Unknown account "${id}". Known: ${accounts.map((x) => x.id).join(", ") || "none"}`, { code: "BAD_INPUT" });
  }
  return a;
}

// Pasted secrets sometimes carry a trailing newline, and Google shows app
// passwords in four groups of four letters. Neither belongs in the login.
export function normalizePassword(account, raw) {
  if (raw == null) return raw;
  let p = String(raw).replace(/^[\r\n]+|[\r\n]+$/g, "");
  if (/(^|\.)gmail\.com$|googlemail\.com$/i.test(account.host) && /^[a-z]{4}( [a-z]{4}){3}$/i.test(p.trim())) {
    p = p.replace(/\s+/g, "");
  }
  return p;
}

async function withSession(env, deps, accountId, fn) {
  const account = getAccount(env, accountId);
  const password = normalizePassword(account, env[account.secretName]);
  if (!password) {
    throw new ImapError(`No password set for account ${account.id}. Add secret ${account.secretName} in Cloudflare.`, { code: "CONFIG" });
  }
  if (!account.tls && !deps.allowPlaintext) {
    throw new ImapError("Plaintext IMAP is only allowed in tests", { code: "CONFIG" });
  }
  let stream;
  try {
    stream = await deps.connect({ host: account.host, port: account.port, tls: account.tls });
  } catch (err) {
    throw new ImapError(`Could not connect to ${account.host}:${account.port}: ${String((err && err.message) || err).slice(0, 200)}`, { code: "CONNECT_FAILED" });
  }
  const maxMessageBytes = deps.maxMessageBytes || 1_000_000;
  const client = new ImapClient(stream, {
    timeoutMs: deps.timeoutMs || 25000,
    maxLiteral: maxMessageBytes + 64 * 1024,
    maxResponseBytes: maxMessageBytes + 4 * 1024 * 1024,
  });
  try {
    await client.greeting();
    await client.login(account.user, password);
    return await fn(client, account);
  } finally {
    await client.logout();
  }
}

// User supplied strings (from tool arguments, which email content can steer)
// must never carry control characters into an IMAP command.
function cleanInput(value, field, max = 500) {
  if (value == null || value === "") return undefined;
  if (typeof value !== "string" && typeof value !== "number") {
    throw new ImapError(`${field} must be a string`, { code: "BAD_INPUT" });
  }
  const v = String(value);
  if (/[\x00-\x1f\x7f]/.test(v)) throw new ImapError(`${field} contains control characters`, { code: "BAD_INPUT" });
  if (v.length > max) throw new ImapError(`${field} is too long`, { code: "BAD_INPUT" });
  return v;
}

const SPECIAL = { all: "\\All", sent: "\\Sent", drafts: "\\Drafts", trash: "\\Trash", junk: "\\Junk", spam: "\\Junk", archive: "\\Archive" };

async function resolveFolder(client, folder) {
  const f = (cleanInput(folder, "folder", 200) || "INBOX").trim();
  if (f.toUpperCase() === "INBOX") return "INBOX";
  const special = SPECIAL[f.toLowerCase()];
  if (special) {
    const boxes = await client.list();
    const hit = boxes.find((b) => b.flags.some((x) => x.toLowerCase() === special.toLowerCase()));
    if (!hit) throw new ImapError(`This mailbox has no ${f} folder`, { code: "BAD_INPUT" });
    return hit.name;
  }
  // Accept either the raw IMAP name or the human readable one.
  return /[^\x20-\x7e]/.test(f) ? encodeMailboxName(f) : f;
}

export async function listFolders(env, deps, accountId) {
  return withSession(env, deps, accountId, async (client) => {
    const boxes = await client.list();
    return boxes
      .filter((b) => !b.flags.some((f) => /\\Noselect|\\NonExistent/i.test(f)))
      .map((b) => ({ name: b.name, display: b.display, special: b.flags.filter((f) => /\\(All|Sent|Drafts|Trash|Junk|Archive|Flagged|Important)/i.test(f)) }));
  });
}

export async function mailboxStatus(env, deps, accountId) {
  return withSession(env, deps, accountId, async (client, account) => {
    const st = await client.status("INBOX");
    return { account: account.id, address: account.user, inbox_messages: st.messages, inbox_unread: st.unseen, gmail: client.isGmail };
  });
}

function buildCriteria(raw, isGmail) {
  const q = {
    from: cleanInput(raw.from, "from"),
    to: cleanInput(raw.to, "to"),
    subject: cleanInput(raw.subject, "subject"),
    text: cleanInput(raw.text, "text"),
    gmail_query: cleanInput(raw.gmail_query, "gmail_query"),
    since: cleanInput(raw.since, "since", 10),
    before: cleanInput(raw.before, "before", 10),
    unread_only: raw.unread_only === true,
  };
  const crit = [];
  const textValues = [q.from, q.to, q.subject, q.text, q.gmail_query];
  if (q.gmail_query) {
    if (!isGmail) throw new ImapError("gmail_query works only on Gmail and Google Workspace accounts", { code: "BAD_INPUT" });
    crit.push("X-GM-RAW", astring(q.gmail_query));
  }
  if (q.from) crit.push("FROM", astring(q.from));
  if (q.to) crit.push("TO", astring(q.to));
  if (q.subject) crit.push("SUBJECT", astring(q.subject));
  if (q.text) crit.push("TEXT", astring(q.text));
  if (q.since) crit.push("SINCE", imapDate(q.since));
  if (q.before) crit.push("BEFORE", imapDate(q.before));
  if (q.unread_only) crit.push("UNSEEN");
  // X-GM-RAW takes its own UTF-8; CHARSET is only needed for the standard keys.
  const utf8Charset = needsUtf8([q.from, q.to, q.subject, q.text]);
  return { crit: crit.length ? crit : ["ALL"], utf8Charset, hasText: textValues.some(Boolean) };
}

export async function searchMail(env, deps, accountId, q) {
  const limit = Math.max(1, Math.min(Number(q.limit) || 20, 50));
  return withSession(env, deps, accountId, async (client, account) => {
    const folder = await resolveFolder(client, q.folder);
    const box = await client.examine(folder);
    const { crit, utf8Charset } = buildCriteria(q, client.isGmail);
    const uids = await client.uidSearch(crit, { utf8Charset });
    const pick = uids.slice(-limit).reverse();
    const fetched = await client.uidFetch(pick, `UID FLAGS INTERNALDATE RFC822.SIZE ${HEADER_FIELDS}`);
    const messages = pick
      .map((uid) => fetched.get(uid))
      .filter(Boolean)
      .map((r) => {
        const key = Object.keys(r.sections).find((k) => k.startsWith("BODY[HEADER"));
        const raw = key ? r.sections[key] : null;
        const bin = raw instanceof Uint8Array ? bytesToBinary(raw) : tokenText(raw) || "";
        const h = parseHeaderBlock(bin);
        return {
          uid: r.uid,
          date: h.date || r.internalDate,
          from: h.from,
          to: h.to,
          subject: h.subject,
          unread: !r.flags.some((f) => f.toLowerCase() === "\\seen"),
          size: r.size,
        };
      });
    return {
      account: account.id,
      folder,
      uid_validity: box.uidValidity,
      total_in_folder: box.exists,
      matched: uids.length,
      returned: messages.length,
      messages,
    };
  });
}

export async function readMail(env, deps, accountId, { uid, folder, max_chars }) {
  const n = Number(uid);
  if (!Number.isInteger(n) || n <= 0 || n > 4294967295) throw new ImapError("uid must be a positive integer from mail_search", { code: "BAD_INPUT" });
  const maxChars = Math.max(500, Math.min(Number(max_chars) || 20000, 100000));
  const maxBytes = deps.maxMessageBytes || 1_000_000;
  return withSession(env, deps, accountId, async (client, account) => {
    const box = await resolveFolder(client, folder);
    await client.examine(box);
    const fetched = await client.uidFetch([n], `UID FLAGS INTERNALDATE RFC822.SIZE BODY.PEEK[]<0.${maxBytes}>`);
    const r = fetched.get(n);
    if (!r) throw new ImapError(`No message with uid ${n} in ${box}. UIDs come from mail_search on the same folder.`, { code: "NOT_FOUND" });
    const key = Object.keys(r.sections).find((k) => k.startsWith("BODY[]"));
    const raw = key ? r.sections[key] : null;
    const bin = raw instanceof Uint8Array ? bytesToBinary(raw) : tokenText(raw) || "";
    let msg;
    try {
      msg = parseMessage(bin);
    } catch (err) {
      // A malformed message must not make itself unreadable: fall back to raw text.
      console.error("parseMessage failed", err && err.message);
      msg = { from: "", to: "", cc: "", date: null, subject: "", messageId: null, attachments: [], text: bin.slice(0, 20000), parseError: true };
    }
    const truncatedSource = r.size != null && r.size > maxBytes;
    const text = msg.text.length > maxChars ? msg.text.slice(0, maxChars) : msg.text;
    return {
      account: account.id,
      folder: box,
      uid: n,
      date: msg.date || r.internalDate,
      from: msg.from,
      to: msg.to,
      cc: msg.cc || undefined,
      subject: msg.subject,
      message_id: msg.messageId,
      unread: !r.flags.some((f) => f.toLowerCase() === "\\seen"),
      size: r.size,
      attachments: msg.attachments,
      text,
      text_truncated: msg.text.length > maxChars || truncatedSource,
    };
  });
}
