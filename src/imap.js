// Minimal read only IMAP4rev1 client.
//
// Runtime agnostic: it talks to a byte stream { readable, writable, close }.
// In Cloudflare Workers that stream comes from cloudflare:sockets connect(),
// in tests from a Node socket.
//
// Read only guarantees, enforced here and not left to callers:
//   1. Mailboxes are only ever opened with EXAMINE (RFC 3501 read only mode).
//   2. Only an allowlist of commands can be sent. SELECT, STORE, COPY, MOVE,
//      APPEND, EXPUNGE, DELETE, CREATE, RENAME and friends are refused before
//      anything reaches the server.
//   3. FETCH may only use BODY.PEEK[...] so the \Seen flag is never set.

const encoder = new TextEncoder();
const utf8 = new TextDecoder("utf-8");

export class ImapError extends Error {
  constructor(message, { code = "IMAP_ERROR" } = {}) {
    super(message);
    this.name = "ImapError";
    this.code = code;
  }
}

const ALLOWED_COMMANDS = new Set([
  "CAPABILITY",
  "LOGIN",
  "LIST",
  "EXAMINE",
  "STATUS",
  "UID SEARCH",
  "UID FETCH",
  "NOOP",
  "LOGOUT",
]);

// FETCH items are checked against an allowlist: only these items may appear,
// so nothing that sets \Seen (BODY[...], RFC822, RFC822.TEXT, BINARY[...]) can.
const FETCH_ITEM = /(?:UID|FLAGS|INTERNALDATE|RFC822\.SIZE|BODY\.PEEK\[(?:HEADER\.FIELDS \([A-Z0-9 -]+\)|HEADER|TEXT)?\](?:<\d+\.\d+>)?)/y;

export function isAllowedFetchItems(items) {
  if (typeof items !== "string" || !items.startsWith("(") || !items.endsWith(")")) return false;
  const inner = items.slice(1, -1);
  let i = 0;
  while (i < inner.length) {
    FETCH_ITEM.lastIndex = i;
    const m = FETCH_ITEM.exec(inner);
    if (!m) return false;
    i += m[0].length;
    if (i < inner.length) {
      if (inner[i] !== " ") return false;
      i++;
    }
  }
  return inner.length > 0;
}

export function assertReadOnly(name, args) {
  const upper = name.toUpperCase();
  if (!ALLOWED_COMMANDS.has(upper)) {
    throw new ImapError(`Command ${upper} is not allowed by the read only bridge`, { code: "READ_ONLY_VIOLATION" });
  }
  if (upper === "UID FETCH") {
    const [set, items, ...rest] = args;
    if (typeof set !== "string" || !/^\d+(,\d+)*$/.test(set) || rest.length || !isAllowedFetchItems(items)) {
      throw new ImapError("FETCH must use BODY.PEEK so messages stay unread", { code: "READ_ONLY_VIOLATION" });
    }
  }
  for (const a of args) {
    if (typeof a === "string" && /[\r\n\0]/.test(a)) {
      throw new ImapError("Control characters are not allowed in IMAP arguments", { code: "BAD_INPUT" });
    }
  }
}

// Growable byte queue. Avoids re-copying the whole buffer on every network
// chunk, which matters for CPU time on large messages.
class ByteQueue {
  constructor() {
    this.data = new Uint8Array(64 * 1024);
    this.start = 0;
    this.end = 0;
    this.scanned = 0; // bytes after start already searched for CRLF
  }
  get length() {
    return this.end - this.start;
  }
  push(chunk) {
    const len = this.length;
    if (this.end + chunk.length > this.data.length) {
      const need = len + chunk.length;
      const target = need > this.data.length / 2 ? new Uint8Array(Math.max(this.data.length * 2, need)) : this.data;
      target.set(this.data.subarray(this.start, this.end), 0);
      this.data = target;
      this.start = 0;
      this.end = len;
    }
    this.data.set(chunk, this.end);
    this.end += chunk.length;
  }
  indexOfCRLF() {
    for (let i = this.start + Math.max(0, this.scanned - 1); i + 1 < this.end; i++) {
      if (this.data[i] === 13 && this.data[i + 1] === 10) return i - this.start;
    }
    this.scanned = this.length;
    return -1;
  }
  // View valid only until the next push.
  view(n) {
    return this.data.subarray(this.start, this.start + n);
  }
  take(n) {
    const out = this.data.slice(this.start, this.start + n);
    this.skip(n);
    return out;
  }
  skip(n) {
    this.start += n;
    this.scanned = 0;
    if (this.start === this.end) {
      this.start = 0;
      this.end = 0;
    }
  }
}

// Converts bytes to a "binary string" (one char per byte, 0..255).
// Fast path: widen to UTF-16 code units and let the native decoder build the
// string. Values 0..255 are never surrogates, so this is byte exact.
let utf16;
try {
  utf16 = new TextDecoder("utf-16le");
} catch {
  utf16 = null;
}

export function bytesToBinary(bytes) {
  if (utf16 && bytes.length > 4096) {
    const wide = new Uint16Array(bytes.length);
    wide.set(bytes);
    return utf16.decode(wide);
  }
  let out = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return out;
}

// Quoting for IMAP astring arguments. Printable ASCII becomes a quoted string,
// anything else becomes a synchronising literal.
export function astring(value) {
  const v = String(value);
  if (/^[\x20-\x7e]*$/.test(v)) {
    return '"' + v.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  }
  return { literal: encoder.encode(v) };
}

export function needsUtf8(values) {
  return values.some((v) => v != null && !/^[\x20-\x7e]*$/.test(String(v)));
}

// Tokenizer for one IMAP response (array of text parts and literal bytes).
// Returns nested arrays. Atoms are strings, quoted strings are { q }, literals
// are Uint8Array, NIL is null.
export function tokenize(parts) {
  const root = [];
  const stack = [root];
  const top = () => stack[stack.length - 1];
  for (let p = 0; p < parts.length; p++) {
    const part = parts[p];
    if (part instanceof Uint8Array) {
      top().push(part);
      continue;
    }
    let s = part;
    if (p + 1 < parts.length && parts[p + 1] instanceof Uint8Array) {
      s = s.replace(/\{\d+\+?\}$/, "");
    }
    let i = 0;
    while (i < s.length) {
      const c = s[i];
      if (c === " ") {
        i++;
      } else if (c === "(") {
        const list = [];
        top().push(list);
        stack.push(list);
        i++;
      } else if (c === ")") {
        if (stack.length > 1) stack.pop();
        i++;
      } else if (c === '"') {
        let j = i + 1;
        let out = "";
        while (j < s.length && s[j] !== '"') {
          if (s[j] === "\\" && j + 1 < s.length) j++;
          out += s[j];
          j++;
        }
        top().push({ q: out });
        i = j + 1;
      } else {
        let j = i;
        while (j < s.length && s[j] !== " " && s[j] !== "(" && s[j] !== ")" && s[j] !== '"') {
          if (s[j] === "[") {
            const k = s.indexOf("]", j);
            j = k < 0 ? s.length : k + 1;
          } else {
            j++;
          }
        }
        const atom = s.slice(i, j);
        top().push(atom.toUpperCase() === "NIL" ? null : atom);
        i = j;
      }
    }
  }
  return root;
}

export function tokenText(t) {
  if (t == null) return null;
  if (typeof t === "string") return t;
  if (t instanceof Uint8Array) return utf8.decode(t);
  if (typeof t === "object" && "q" in t) return t.q;
  return null;
}

// Modified UTF-7 (RFC 3501 5.1.3) for mailbox names.
export function decodeMailboxName(name) {
  return name.replace(/&([^-]*)-/g, (_, b64) => {
    if (b64 === "") return "&";
    const std = b64.replace(/,/g, "/");
    const padded = std + "===".slice((std.length + 3) % 4);
    let bin;
    try {
      bin = atob(padded);
    } catch {
      return "&" + b64 + "-";
    }
    let out = "";
    for (let i = 0; i + 1 < bin.length; i += 2) {
      out += String.fromCharCode((bin.charCodeAt(i) << 8) | bin.charCodeAt(i + 1));
    }
    return out;
  });
}

export function encodeMailboxName(name) {
  let out = "";
  let pending = "";
  const flush = () => {
    if (!pending) return;
    let bin = "";
    for (const ch of pending) {
      const code = ch.charCodeAt(0);
      bin += String.fromCharCode(code >> 8, code & 0xff);
    }
    out += "&" + btoa(bin).replace(/=+$/, "").replace(/\//g, ",") + "-";
    pending = "";
  };
  for (let i = 0; i < name.length; i++) {
    const ch = name[i];
    const code = name.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      flush();
      out += ch === "&" ? "&-" : ch;
    } else {
      pending += ch;
    }
  }
  flush();
  return out;
}

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

export function imapDate(iso) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(iso || ""));
  if (!m) throw new ImapError(`Date must be YYYY-MM-DD, got ${iso}`, { code: "BAD_INPUT" });
  const month = Number(m[2]);
  if (month < 1 || month > 12) throw new ImapError(`Invalid month in ${iso}`, { code: "BAD_INPUT" });
  return `${Number(m[3])}-${MONTHS[month - 1]}-${m[1]}`;
}

// Codes for errors after which the connection is still in a known state
// (the server answered the command with a tagged NO or BAD).
const CLEAN_ERRORS = new Set(["REJECTED", "AUTH_FAILED", "BAD_INPUT", "READ_ONLY_VIOLATION"]);

export class ImapClient {
  constructor(stream, { timeoutMs = 25000, maxLine = 2 * 1024 * 1024, maxLiteral = 2 * 1024 * 1024, maxResponseBytes = 16 * 1024 * 1024 } = {}) {
    this.stream = stream;
    this.reader = stream.readable.getReader();
    this.writer = stream.writable.getWriter();
    this.buf = new ByteQueue();
    this.tagCounter = 0;
    this.timeoutMs = timeoutMs;
    this.maxLine = maxLine;
    this.maxLiteral = maxLiteral;
    this.maxResponseBytes = maxResponseBytes;
    this.bytesThisCommand = 0;
    this.capabilities = new Set();
    this.closed = false;
    this.dead = false;
    this.busy = false;
    this.log = [];
  }

  // After a timeout or protocol error the stream is in an unknown state:
  // tear it down at once so nothing more is written to it.
  kill() {
    if (this.dead) return;
    this.dead = true;
    this.closed = true;
    try { this.reader.cancel().catch(() => {}); } catch {}
    try { this.writer.abort().catch(() => {}); } catch {}
    try { Promise.resolve(this.stream.close()).catch(() => {}); } catch {}
  }

  async withTimeout(promise, what) {
    // If the timeout wins, the abandoned command will reject once the socket
    // is torn down; mark that rejection as handled.
    promise.catch(() => {});
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => {
        this.kill();
        reject(new ImapError(`Timed out during ${what}${this.phase ? ` (${this.phase})` : ""}`, { code: "TIMEOUT" }));
      }, this.timeoutMs);
    });
    try {
      return await Promise.race([promise, timeout]);
    } catch (err) {
      if (!(err instanceof ImapError) || !CLEAN_ERRORS.has(err.code)) this.kill();
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  async readMore() {
    if (this.dead) throw new ImapError("Connection closed", { code: "CONNECTION_CLOSED" });
    let value, done;
    try {
      ({ value, done } = await this.reader.read());
    } catch (err) {
      throw new ImapError(`Network error: ${String((err && err.message) || err).slice(0, 200)}`, { code: "NETWORK" });
    }
    if (done || this.dead) throw new ImapError("Connection closed by server", { code: "CONNECTION_CLOSED" });
    if (value && value.length) {
      this.bytesThisCommand += value.length;
      if (this.bytesThisCommand > this.maxResponseBytes) throw new ImapError("Server response too large", { code: "PROTOCOL" });
      this.buf.push(value);
    }
  }

  // Reads one complete response, following literals across lines.
  async readResponse() {
    const parts = [];
    for (;;) {
      let idx;
      while ((idx = this.buf.indexOfCRLF()) < 0) {
        if (this.buf.length > this.maxLine) throw new ImapError("Server line too long", { code: "PROTOCOL" });
        await this.readMore();
      }
      if (idx > this.maxLine) throw new ImapError("Server line too long", { code: "PROTOCOL" });
      const line = utf8.decode(this.buf.view(idx));
      this.buf.skip(idx + 2);
      const lit = /\{(\d{1,10})\+?\}$/.exec(line);
      if (!lit) {
        parts.push(line);
        return parts;
      }
      const n = Number(lit[1]);
      if (n > this.maxLiteral) throw new ImapError("Literal too large", { code: "PROTOCOL" });
      while (this.buf.length < n) await this.readMore();
      parts.push(line);
      parts.push(this.buf.take(n));
    }
  }

  async write(data) {
    if (this.dead) throw new ImapError("Connection closed", { code: "CONNECTION_CLOSED" });
    try {
      await this.writer.write(typeof data === "string" ? encoder.encode(data) : data);
    } catch (err) {
      throw new ImapError(`Network error: ${String((err && err.message) || err).slice(0, 200)}`, { code: "NETWORK" });
    }
  }

  async greeting() {
    const parts = await this.withTimeout(this.readResponse(), "greeting");
    const first = parts[0] || "";
    if (/^\* BYE/i.test(first)) throw new ImapError(`Server refused connection: ${first}`, { code: "CONNECT_REFUSED" });
    if (!/^\* (OK|PREAUTH)/i.test(first)) throw new ImapError("Unexpected IMAP greeting", { code: "PROTOCOL" });
    this.absorbCapabilities(tokenize(parts));
  }

  // Response code form: "* OK [CAPABILITY IMAP4rev1 ...] text" tokenizes the
  // bracketed part as one atom.
  absorbCapabilities(tokens) {
    for (const t of tokens) {
      if (typeof t === "string" && /^\[CAPABILITY /i.test(t)) {
        this.capabilities = new Set(t.slice(1, t.indexOf("]")).split(" ").slice(1).map((c) => c.toUpperCase()));
        return true;
      }
    }
    return false;
  }

  // Sends a command. args are strings (joined by spaces) or { literal: Uint8Array }.
  async command(name, args = []) {
    assertReadOnly(name, args);
    if (this.closed || this.dead) throw new ImapError("Connection already closed", { code: "CONNECTION_CLOSED" });
    if (this.busy) throw new ImapError("Commands must run one at a time", { code: "PROTOCOL" });
    this.busy = true;
    this.phase = "sending";
    this.bytesThisCommand = 0;
    const tag = "B" + ++this.tagCounter;
    this.log.push(name.toUpperCase());
    try {
      return await this.withTimeout(this.runCommand(tag, name, args), name);
    } finally {
      this.busy = false;
    }
  }

  async runCommand(tag, name, args) {
    const untagged = [];
    let line = `${tag} ${name}`;
    for (const arg of args) {
      if (typeof arg === "string") {
        line += " " + arg;
        continue;
      }
      // Synchronising literal: announce, wait for continuation, then send bytes.
      this.phase = "waiting for literal continuation";
      await this.write(`${line} {${arg.literal.length}}\r\n`);
      for (;;) {
        const parts = await this.readResponse();
        const head = typeof parts[0] === "string" ? parts[0] : "";
        if (head.startsWith("+")) break;
        if (head.startsWith(tag + " ")) throw new ImapError(`Server rejected ${name}: ${head.slice(tag.length + 1)}`, { code: "REJECTED" });
        untagged.push(parts);
      }
      await this.write(arg.literal);
      line = "";
    }
    await this.write(line + "\r\n");
    this.phase = "waiting for server reply";
    for (;;) {
      const parts = await this.readResponse();
      const head = typeof parts[0] === "string" ? parts[0] : "";
      if (head.startsWith(tag + " ")) {
        const rest = head.slice(tag.length + 1);
        if (!/^OK/i.test(rest)) {
          throw new ImapError(`${name} failed: ${rest}`, { code: /AUTHENTICATIONFAILED|Invalid credentials|LOGIN failed|authentication failed/i.test(rest) ? "AUTH_FAILED" : "REJECTED" });
        }
        return { raw: untagged, get untagged() { return (this._t ||= untagged.map((p) => tokenize(p))); }, status: rest };
      }
      if (head.startsWith("+")) {
        // Unexpected continuation; abort cleanly.
        throw new ImapError(`Unexpected continuation during ${name}`, { code: "PROTOCOL" });
      }
      untagged.push(parts);
    }
  }

  async login(user, password) {
    if (/LOGINDISABLED/.test([...this.capabilities].join(" "))) {
      throw new ImapError("Server disabled LOGIN on this connection", { code: "AUTH_FAILED" });
    }
    const res = await this.command("LOGIN", [astring(user), astring(password)]);
    // Capabilities often change after authentication.
    if (!this.absorbCapabilitiesFrom(res)) {
      const cap = await this.command("CAPABILITY");
      this.absorbCapabilitiesFrom(cap);
    }
  }

  absorbCapabilitiesFrom(res) {
    let found = false;
    for (const t of res.untagged) {
      if (t[0] === "*" && typeof t[1] === "string" && t[1].toUpperCase() === "CAPABILITY") {
        this.capabilities = new Set(t.slice(2).filter((c) => typeof c === "string").map((c) => c.toUpperCase()));
        found = true;
      }
    }
    if (/^OK \[CAPABILITY /i.test(res.status)) {
      const inner = res.status.slice(res.status.indexOf("[") + 1, res.status.indexOf("]"));
      this.capabilities = new Set(inner.split(" ").slice(1).map((c) => c.toUpperCase()));
      found = true;
    }
    return found;
  }

  get isGmail() {
    return this.capabilities.has("X-GM-EXT-1");
  }

  async list() {
    const res = await this.command("LIST", ['""', '"*"']);
    const out = [];
    for (const t of res.untagged) {
      if (t[0] !== "*" || String(t[1]).toUpperCase() !== "LIST") continue;
      const flags = Array.isArray(t[2]) ? t[2].filter((f) => typeof f === "string") : [];
      const delimiter = tokenText(t[3]);
      const raw = tokenText(t[4]);
      if (raw == null) continue;
      out.push({ name: raw, display: decodeMailboxName(raw), delimiter, flags });
    }
    return out;
  }

  async examine(mailbox) {
    const res = await this.command("EXAMINE", [astring(mailbox)]);
    const info = { exists: 0, uidValidity: null, readOnlyConfirmed: /\[READ-ONLY\]/i.test(res.status) };
    for (const t of res.untagged) {
      if (t[0] !== "*") continue;
      if (String(t[2]).toUpperCase() === "EXISTS") info.exists = Number(t[1]);
      for (const x of t) {
        if (typeof x === "string") {
          const m = /^\[UIDVALIDITY (\d+)\]$/i.exec(x);
          if (m) info.uidValidity = Number(m[1]);
        }
      }
    }
    // EXAMINE is read only by definition (RFC 3501 6.3.2); most servers also
    // confirm it with [READ-ONLY] in the tagged response.
    return info;
  }

  async status(mailbox) {
    const res = await this.command("STATUS", [astring(mailbox), "(MESSAGES UNSEEN)"]);
    const out = { messages: null, unseen: null };
    for (const t of res.untagged) {
      if (String(t[1]).toUpperCase() !== "STATUS") continue;
      const items = t[3];
      if (!Array.isArray(items)) continue;
      for (let i = 0; i + 1 < items.length; i += 2) {
        const k = String(items[i]).toUpperCase();
        if (k === "MESSAGES") out.messages = Number(items[i + 1]);
        if (k === "UNSEEN") out.unseen = Number(items[i + 1]);
      }
    }
    return out;
  }

  // criteria: array of segments (strings and { literal }). Returns ascending UIDs.
  async uidSearch(criteria, { utf8Charset = false } = {}) {
    const args = utf8Charset ? ["CHARSET", "UTF-8", ...criteria] : criteria;
    const res = await this.command("UID SEARCH", args.length ? args : ["ALL"]);
    // SEARCH can return tens of thousands of numbers; parse the raw line
    // directly instead of running the general tokenizer over it.
    const uids = [];
    for (const parts of res.raw) {
      const line = typeof parts[0] === "string" ? parts[0] : "";
      if (!/^\* SEARCH\b/i.test(line)) continue;
      for (const x of line.slice(8).split(" ")) {
        if (x && /^\d+$/.test(x)) uids.push(Number(x));
      }
    }
    return uids.sort((a, b) => a - b);
  }

  // Returns Map uid -> { uid, flags, internalDate, size, sections: { KEY: bytes|string } }
  async uidFetch(uids, items) {
    if (!uids.length) return new Map();
    const set = uids.map((u) => {
      if (!Number.isInteger(u) || u <= 0 || u > 4294967295) throw new ImapError(`Invalid UID ${u}`, { code: "BAD_INPUT" });
      return String(u);
    }).join(",");
    const res = await this.command("UID FETCH", [set, `(${items})`]);
    const out = new Map();
    for (const t of res.untagged) {
      if (t[0] !== "*" || String(t[2]).toUpperCase() !== "FETCH" || !Array.isArray(t[3])) continue;
      const data = t[3];
      const rec = { uid: null, flags: [], internalDate: null, size: null, sections: {} };
      for (let i = 0; i + 1 < data.length; i += 2) {
        const key = String(data[i]).toUpperCase();
        const val = data[i + 1];
        if (key === "UID") rec.uid = Number(val);
        else if (key === "FLAGS") rec.flags = Array.isArray(val) ? val.filter((f) => typeof f === "string") : [];
        else if (key === "INTERNALDATE") rec.internalDate = tokenText(val);
        else if (key === "RFC822.SIZE") rec.size = Number(val);
        else if (key.startsWith("BODY[")) rec.sections[key] = val;
      }
      if (rec.uid != null) {
        const prev = out.get(rec.uid);
        if (prev) Object.assign(prev.sections, rec.sections);
        else out.set(rec.uid, rec);
      }
    }
    return out;
  }

  async logout() {
    if (this.closed) return;
    try {
      await this.command("LOGOUT");
    } catch {
      // ignore; we are closing anyway
    }
    await this.close();
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    try { this.reader.releaseLock(); } catch {}
    try { this.writer.releaseLock(); } catch {}
    try { await this.stream.close(); } catch {}
  }
}
