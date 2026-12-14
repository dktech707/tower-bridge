// Small MIME parser for reading mail as text.
// Input is a "binary string" (one char per byte). Output is decoded text.
// Handles RFC 2047 encoded words, RFC 2231 parameters, quoted printable,
// base64, multipart, and legacy charsets common in Croatian mail.

import { UPPER_HALF } from "./charsets.js";

const CHARSET_ALIASES = {
  utf8: "utf-8",
  "us-ascii": "utf-8",
  ascii: "utf-8",
  latin1: "iso-8859-1",
  "iso8859-1": "iso-8859-1",
  "iso_8859-1": "iso-8859-1",
  latin2: "iso-8859-2",
  "iso8859-2": "iso-8859-2",
  "iso_8859-2": "iso-8859-2",
  cp1250: "windows-1250",
  "x-cp1250": "windows-1250",
  cp1252: "windows-1252",
  "x-cp1252": "windows-1252",
};

function binaryToBytes(bin) {
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i) & 0xff;
  return bytes;
}

export function decodeCharset(bin, charset) {
  let cs = String(charset || "utf-8").trim().toLowerCase().replace(/^"|"$/g, "");
  cs = CHARSET_ALIASES[cs] || cs;
  if (cs === "utf-8") {
    return new TextDecoder("utf-8").decode(binaryToBytes(bin));
  }
  const table = UPPER_HALF[cs];
  if (table) {
    let out = "";
    for (let i = 0; i < bin.length; i++) {
      const c = bin.charCodeAt(i);
      out += c < 0x80 ? bin[i] : table[c - 0x80];
    }
    return out;
  }
  try {
    return new TextDecoder(cs).decode(binaryToBytes(bin));
  } catch {
    // Unknown charset: try UTF-8, which is right far more often than not.
    return new TextDecoder("utf-8").decode(binaryToBytes(bin));
  }
}

export function decodeQuotedPrintable(s, { header = false } = {}) {
  let t = s;
  if (header) t = t.replace(/_/g, " ");
  else t = t.replace(/=\r?\n/g, "");
  return t.replace(/=([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

export function decodeBase64(s) {
  const clean = s.replace(/[^A-Za-z0-9+/=]/g, "");
  const trimmed = clean.replace(/=+$/, "");
  const padded = trimmed + "===".slice((trimmed.length + 3) % 4);
  try {
    return atob(padded.length % 4 === 1 ? padded.slice(0, -1) : padded);
  } catch {
    return "";
  }
}

// Bytes in a header that are not encoded words: try UTF-8 first.
function decodeRawHeaderBytes(bin) {
  if (!/[\x80-\xff]/.test(bin)) return bin;
  const bytes = binaryToBytes(bin);
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return decodeCharset(bin, "windows-1250");
  }
}

export function decodeWords(value) {
  if (value == null) return "";
  const re = /=\?([^?\s]+)\?([bBqQ])\?([^?]*)\?=/g;
  let out = "";
  let last = 0;
  let prevWasWord = false;
  let m;
  while ((m = re.exec(value))) {
    const between = value.slice(last, m.index);
    if (!(prevWasWord && /^\s*$/.test(between))) out += decodeRawHeaderBytes(between);
    const charset = m[1].split("*")[0];
    const bin = m[2].toUpperCase() === "B" ? decodeBase64(m[3]) : decodeQuotedPrintable(m[3], { header: true });
    out += decodeCharset(bin, charset);
    last = re.lastIndex;
    prevWasWord = true;
  }
  out += decodeRawHeaderBytes(value.slice(last));
  return out.replace(/\s+/g, " ").trim();
}

export function splitHeaderBody(bin) {
  const m = /\r?\n\r?\n/.exec(bin);
  if (!m) return { head: bin, body: "" };
  return { head: bin.slice(0, m.index), body: bin.slice(m.index + m[0].length) };
}

export function parseHeaders(head) {
  const unfolded = head.replace(/\r?\n[ \t]+/g, " ");
  const out = [];
  for (const line of unfolded.split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    out.push([line.slice(0, idx).trim().toLowerCase(), line.slice(idx + 1).trim()]);
  }
  return out;
}

export function header(headers, name) {
  const h = headers.find(([k]) => k === name);
  return h ? h[1] : null;
}

// Parses "type/sub; a=b; c*=utf-8''x" into { value, params }.
export function parseParams(v) {
  const parts = [];
  let cur = "";
  let inQuote = false;
  for (let i = 0; i < (v || "").length; i++) {
    const c = v[i];
    if (c === '"' && v[i - 1] !== "\\") inQuote = !inQuote;
    if (c === ";" && !inQuote) {
      parts.push(cur);
      cur = "";
    } else {
      cur += c;
    }
  }
  parts.push(cur);
  const value = (parts.shift() || "").trim().toLowerCase();
  const raw = {};
  for (const p of parts) {
    const idx = p.indexOf("=");
    if (idx < 0) continue;
    const k = p.slice(0, idx).trim().toLowerCase();
    let val = p.slice(idx + 1).trim();
    if (val.startsWith('"') && val.endsWith('"')) val = val.slice(1, -1).replace(/\\(.)/g, "$1");
    raw[k] = val;
  }
  // RFC 2231: name*=charset'lang'value and name*0*=..., name*1*=...
  const params = {};
  const continued = {};
  for (const [k, val] of Object.entries(raw)) {
    const m = /^([^*]+)\*(\d+)?(\*)?$/.exec(k);
    if (!m) {
      if (!(k in params)) params[k] = decodeWords(val);
      continue;
    }
    const base = m[1];
    if (m[2] === undefined) {
      params[base] = decode2231(val, true);
    } else {
      (continued[base] = continued[base] || []).push({ n: Number(m[2]), val, enc: Boolean(m[3]) });
    }
  }
  for (const [base, segs] of Object.entries(continued)) {
    segs.sort((a, b) => a.n - b.n);
    let charset = "utf-8";
    let bin = "";
    for (const s of segs) {
      let val = s.val;
      if (s.n === 0 && s.enc) {
        const q = val.split("'");
        if (q.length >= 3) {
          charset = q[0] || "utf-8";
          val = q.slice(2).join("'");
        }
      }
      bin += s.enc ? unpercent(val) : val;
    }
    params[base] = decodeCharset(bin, charset);
  }
  return { value, params };
}

function unpercent(s) {
  return s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
}

function decode2231(val, extended) {
  if (!extended) return val;
  const q = val.split("'");
  if (q.length < 3) return decodeCharset(unpercent(val), "utf-8");
  return decodeCharset(unpercent(q.slice(2).join("'")), q[0] || "utf-8");
}

function decodeTransfer(body, cte) {
  const enc = String(cte || "7bit").trim().toLowerCase();
  if (enc === "base64") return decodeBase64(body);
  if (enc === "quoted-printable") return decodeQuotedPrintable(body);
  return body;
}

const ENTITIES = { nbsp: " ", amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'", ndash: "–", mdash: "—", hellip: "…", euro: "€", copy: "©", reg: "®" };

function safeCodePoint(n) {
  if (!Number.isFinite(n) || n < 0 || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return "�";
  return String.fromCodePoint(n);
}

export function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]{1,8}|#\d{1,9}|[a-z]{2,8});/gi, (m, e) => {
    const k = e.toLowerCase();
    if (k.startsWith("#x")) return safeCodePoint(parseInt(k.slice(2), 16));
    if (k.startsWith("#")) return safeCodePoint(parseInt(k.slice(1), 10));
    return ENTITIES[k] ?? m;
  });
}

const MAX_HTML = 300_000;
const DROP_BLOCKS = ["script", "style", "head", "title"];
const BREAK_TAGS = new Set(["br", "p", "/p", "div", "/div", "tr", "/tr", "/table", "/blockquote", "h1", "/h1", "h2", "/h2", "h3", "/h3", "h4", "/h4", "/li"]);

// Linear time HTML to text. A single pass with indexOf: no regex that can
// backtrack over unclosed tags or comments.
export function htmlToText(input) {
  const html = input.length > MAX_HTML ? input.slice(0, MAX_HTML) : input;
  let out = "";
  let i = 0;
  let link = null; // { href, start }
  while (i < html.length) {
    const lt = html.indexOf("<", i);
    if (lt < 0) {
      out += html.slice(i);
      break;
    }
    out += html.slice(i, lt);
    if (html.startsWith("<!--", lt)) {
      const end = html.indexOf("-->", lt + 4);
      i = end < 0 ? html.length : end + 3;
      continue;
    }
    const gt = html.indexOf(">", lt + 1);
    if (gt < 0) {
      // No more tags anywhere after this point: the rest is text.
      out += html.slice(lt);
      break;
    }
    const tag = html.slice(lt + 1, gt);
    const name = /^\/?[a-z0-9]+/i.exec(tag);
    const tagName = name ? name[0].toLowerCase() : "";
    i = gt + 1;
    if (DROP_BLOCKS.includes(tagName)) {
      const closeRe = new RegExp(`</${tagName}`, "ig");
      closeRe.lastIndex = i;
      const found = closeRe.exec(html);
      if (!found) break;
      const closeEnd = html.indexOf(">", found.index);
      i = closeEnd < 0 ? html.length : closeEnd + 1;
      continue;
    }
    if (tagName === "li") out += "\n• ";
    else if (BREAK_TAGS.has(tagName)) out += "\n";
    else if (tagName === "a") {
      const href = /href\s*=\s*"([^"]{0,2000})"|href\s*=\s*'([^']{0,2000})'/i.exec(tag);
      link = href ? { href: href[1] ?? href[2], start: out.length } : null;
    } else if (tagName === "/a" && link) {
      const text = out.slice(link.start).trim();
      const href = decodeEntities(link.href);
      if (href && !href.startsWith("mailto:") && text !== href) out += ` (${href})`;
      else if (!text) out += href;
      link = null;
    }
  }
  return decodeEntities(out)
    .replace(/[ \t ]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function approxDecodedSize(body, cte) {
  const enc = String(cte || "").trim().toLowerCase();
  if (enc === "base64") return Math.floor((body.replace(/[^A-Za-z0-9+/]/g, "").length * 3) / 4);
  return body.length;
}

function walk(bin, ctx, depth) {
  if (depth > 12) return;
  const { head, body } = splitHeaderBody(bin);
  const headers = parseHeaders(head);
  const ct = parseParams(header(headers, "content-type") || "text/plain; charset=us-ascii");
  const cd = parseParams(header(headers, "content-disposition") || "");
  const cte = header(headers, "content-transfer-encoding");
  const type = ct.value || "text/plain";

  if (type.startsWith("multipart/") && ct.params.boundary) {
    const delim = "--" + ct.params.boundary;
    const segments = body.split(delim);
    // segments[0] is the preamble; a segment starting with "--" is the epilogue.
    for (const seg of segments.slice(1)) {
      if (seg.startsWith("--")) break;
      walk(seg.replace(/^[ \t]*\r?\n/, ""), ctx, depth + 1);
    }
    return;
  }

  const filename = cd.params.filename || ct.params.name || null;
  const isAttachment = cd.value === "attachment" || (filename && !type.startsWith("text/"));
  if (isAttachment || type === "message/rfc822" && cd.value === "attachment") {
    ctx.attachments.push({ filename: filename || "(bez imena)", type, size: approxDecodedSize(body, cte) });
    return;
  }
  if (type === "text/plain") {
    ctx.plain.push(decodeCharset(decodeTransfer(body, cte), ct.params.charset));
  } else if (type === "text/html") {
    ctx.html.push(decodeCharset(decodeTransfer(body, cte), ct.params.charset));
  } else if (type === "message/rfc822") {
    walk(decodeTransfer(body, cte), ctx, depth + 1);
  } else if (filename || type.startsWith("image/") || type.startsWith("application/")) {
    ctx.attachments.push({ filename: filename || "(bez imena)", type, size: approxDecodedSize(body, cte) });
  }
}

export function parseMessage(bin) {
  const { head } = splitHeaderBody(bin);
  const headers = parseHeaders(head);
  const ctx = { plain: [], html: [], attachments: [] };
  walk(bin, ctx, 0);
  const text = ctx.plain.length
    ? ctx.plain.join("\n\n").replace(/\r\n/g, "\n").trim()
    : htmlToText(ctx.html.join("\n"));
  return {
    headers,
    from: decodeWords(header(headers, "from")),
    to: decodeWords(header(headers, "to")),
    cc: decodeWords(header(headers, "cc")),
    date: header(headers, "date"),
    subject: decodeWords(header(headers, "subject")),
    messageId: header(headers, "message-id"),
    text,
    attachments: ctx.attachments,
  };
}

export function parseHeaderBlock(bin) {
  const headers = parseHeaders(bin);
  return {
    from: decodeWords(header(headers, "from")),
    to: decodeWords(header(headers, "to")),
    cc: decodeWords(header(headers, "cc")),
    date: header(headers, "date"),
    subject: decodeWords(header(headers, "subject")),
    messageId: header(headers, "message-id"),
  };
}
