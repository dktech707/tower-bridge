// Tiny fake IMAP server for tests. Supports just enough of RFC 3501 to
// exercise the bridge, including synchronising literals in both directions,
// and records anything that would change mailbox state.

import net from "node:net";

const latin1 = (s) => Buffer.from(s, "latin1");

function encodeMailbox(name) {
  // Modified UTF-7, enough for test names.
  return name.replace(/[^\x20-\x7e]+/g, (run) => {
    const buf = Buffer.alloc(run.length * 2);
    for (let i = 0; i < run.length; i++) buf.writeUInt16BE(run.charCodeAt(i), i * 2);
    return "&" + buf.toString("base64").replace(/=+$/, "").replace(/\//g, ",") + "-";
  }).replace(/&(?![A-Za-z0-9+,]*-)/g, "&-");
}

function headerSection(raw, fields) {
  const end = raw.search(/\r\n\r\n/);
  const head = raw.slice(0, end < 0 ? raw.length : end);
  const lines = head.replace(/\r\n([ \t])/g, "\u0000$1").split("\r\n");
  const keep = lines.filter((l) => fields.includes(l.split(":")[0].trim().toUpperCase()));
  return keep.map((l) => l.replace(/\u0000/g, "\r\n")).join("\r\n") + "\r\n\r\n";
}

export function startFakeImap({ user, pass, gmail = true, mailboxes }) {
  const state = { commands: [], violations: [], logins: 0, connections: 0 };
  const caps = `IMAP4rev1 LITERAL+ ${gmail ? "X-GM-EXT-1 " : ""}AUTH=PLAIN`;

  const server = net.createServer((sock) => {
    state.connections++;
    let buf = Buffer.alloc(0);
    let pending = null; // { line, parts } while collecting a literal
    let selected = null;
    let readOnly = false;

    const send = (s) => sock.write(typeof s === "string" ? latin1(s) : s);
    send(`* OK [CAPABILITY ${caps}] Fake IMAP ready\r\n`);

    function parseArgs(parts) {
      // parts: array of strings and Buffers (literals). Returns tokens.
      const tokens = [];
      for (const p of parts) {
        if (Buffer.isBuffer(p)) {
          tokens.push(p.toString("utf8"));
          continue;
        }
        const re = /"((?:[^"\\]|\\.)*)"|\(([^)]*)\)|(\S+)/g;
        let m;
        while ((m = re.exec(p))) {
          if (m[1] !== undefined) tokens.push(m[1].replace(/\\(.)/g, "$1"));
          else if (m[2] !== undefined) tokens.push("(" + m[2] + ")");
          else tokens.push(m[3]);
        }
      }
      return tokens;
    }

    function box(name) {
      return mailboxes.find((b) => encodeMailbox(b.name) === name || b.name === name);
    }

    function matches(msg, crit) {
      let i = 0;
      let ok = true;
      while (i < crit.length) {
        const k = crit[i++].toUpperCase();
        const lower = (x) => String(x || "").toLowerCase();
        if (k === "ALL") continue;
        if (k === "CHARSET") { i++; continue; }
        const takesValue = ["FROM", "TO", "SUBJECT", "TEXT", "SINCE", "BEFORE"].includes(k);
        const v = takesValue ? crit[i++] : undefined;
        if (k === "UNSEEN") ok = ok && !msg.flags.includes("\\Seen");
        else if (k === "FROM") ok = ok && lower(msg.from).includes(lower(v));
        else if (k === "TO") ok = ok && lower(msg.to).includes(lower(v));
        else if (k === "SUBJECT") ok = ok && lower(msg.subject).includes(lower(v));
        else if (k === "TEXT") ok = ok && lower(msg.subject + " " + msg.text).includes(lower(v));
        else if (k === "SINCE") ok = ok && new Date(msg.date) >= new Date(v);
        else if (k === "BEFORE") ok = ok && new Date(msg.date) < new Date(v);
        else if (k === "X-GM-RAW") {
          const q = crit[i++];
          const m = /^from:(\S+)$/.exec(q);
          ok = ok && (m ? lower(msg.from).includes(lower(m[1])) : lower(msg.subject + " " + msg.text).includes(lower(q)));
        } else {
          state.violations.push(`unknown search key ${k}`);
        }
      }
      return ok;
    }

    function handle(tag, cmd, args, rawLine) {
      const C = cmd.toUpperCase();
      state.commands.push(C);
      const ok = (text = `${C} completed`) => send(`${tag} OK ${text}\r\n`);
      if (C === "CAPABILITY") {
        send(`* CAPABILITY ${caps}\r\n`);
        return ok();
      }
      if (C === "NOOP") return ok();
      if (C === "LOGIN") {
        if (args[0] === user && args[1] === pass) {
          state.logins++;
          return send(`${tag} OK [CAPABILITY ${caps}] Logged in\r\n`);
        }
        return send(`${tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n`);
      }
      if (C === "LOGOUT") {
        send("* BYE bye\r\n");
        ok();
        return sock.end();
      }
      if (C === "LIST") {
        for (const b of mailboxes) {
          const enc = encodeMailbox(b.name);
          if (b.literalName) {
            send(`* LIST (\\HasNoChildren${b.special ? " " + b.special : ""}) "/" {${enc.length}}\r\n${enc}\r\n`);
          } else {
            send(`* LIST (\\HasNoChildren${b.special ? " " + b.special : ""}) "/" "${enc}"\r\n`);
          }
        }
        return ok();
      }
      if (C === "EXAMINE" || C === "SELECT") {
        if (C === "SELECT") state.violations.push("SELECT");
        const b = box(args[0]);
        if (!b) return send(`${tag} NO Mailbox does not exist\r\n`);
        selected = b;
        readOnly = C === "EXAMINE";
        send(`* ${b.messages.length} EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 42] UIDs valid\r\n`);
        return send(`${tag} OK [${readOnly ? "READ-ONLY" : "READ-WRITE"}] ${C} completed\r\n`);
      }
      if (C === "STATUS") {
        const b = box(args[0]);
        if (!b) return send(`${tag} NO Mailbox does not exist\r\n`);
        const unseen = b.messages.filter((m) => !m.flags.includes("\\Seen")).length;
        send(`* STATUS "${encodeMailbox(b.name)}" (MESSAGES ${b.messages.length} UNSEEN ${unseen})\r\n`);
        return ok();
      }
      if (C === "UID") {
        const sub = String(args[0] || "").toUpperCase();
        state.commands[state.commands.length - 1] = `UID ${sub}`;
        if (!selected) return send(`${tag} BAD No mailbox selected\r\n`);
        if (sub === "SEARCH") {
          const crit = args.slice(1);
          const uids = selected.messages.filter((m) => matches(m, crit)).map((m) => m.uid);
          send(`* SEARCH${uids.length ? " " + uids.join(" ") : ""}\r\n`);
          return ok();
        }
        if (sub === "FETCH") {
          const set = String(args[1]).split(",").map(Number);
          const items = rawLine.slice(rawLine.indexOf("(")).toUpperCase();
          if (/(^|[\s(])BODY\[/.test(items) || /RFC822[.]TEXT|RFC822(\s|\))/.test(items)) {
            state.violations.push(`non peek fetch: ${items}`);
            if (!readOnly) for (const m of selected.messages) if (set.includes(m.uid) && !m.flags.includes("\\Seen")) m.flags.push("\\Seen");
          }
          selected.messages.forEach((m, idx) => {
            if (!set.includes(m.uid)) return;
            let out = `* ${idx + 1} FETCH (UID ${m.uid} FLAGS (${m.flags.join(" ")}) INTERNALDATE "${m.internalDate}" RFC822.SIZE ${m.raw.length}`;
            const chunks = [];
            const hf = /BODY\.PEEK\[HEADER\.FIELDS \(([^)]*)\)\]/.exec(items);
            if (hf) {
              const section = latin1(headerSection(m.raw, hf[1].split(" ")));
              chunks.push([` BODY[HEADER.FIELDS (${hf[1]})] {${section.length}}\r\n`, section]);
            }
            const full = /BODY\.PEEK\[\]<0\.(\d+)>/.exec(items);
            if (full) {
              const bytes = latin1(m.raw).subarray(0, Number(full[1]));
              chunks.push([` BODY[]<0> {${bytes.length}}\r\n`, bytes]);
            }
            send(out);
            for (const [head, body] of chunks) {
              send(head);
              send(body);
            }
            send(")\r\n");
          });
          return ok();
        }
        state.violations.push(`UID ${sub}`);
        return send(`${tag} BAD Not supported\r\n`);
      }
      state.violations.push(C);
      return send(`${tag} BAD Unknown or forbidden command\r\n`);
    }

    sock.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (pending && pending.need) {
          if (buf.length < pending.need) return;
          pending.parts.push(buf.subarray(0, pending.need));
          buf = buf.subarray(pending.need);
          pending.need = 0;
        }
        const idx = buf.indexOf("\r\n");
        if (idx < 0) return;
        const line = buf.subarray(0, idx).toString("utf8");
        buf = buf.subarray(idx + 2);
        const lit = /\{(\d+)(\+?)\}$/.exec(line);
        if (!pending) pending = { parts: [], raw: "" };
        if (lit) {
          pending.parts.push(line.slice(0, lit.index));
          pending.raw += line.slice(0, lit.index) + " ";
          pending.need = Number(lit[1]);
          if (!lit[2]) send("+ go ahead\r\n");
          continue;
        }
        pending.parts.push(line);
        pending.raw += line;
        const parts = pending.parts;
        const rawLine = pending.raw;
        pending = null;
        const tokens = parseArgs(parts);
        const [tag, cmd, ...args] = tokens;
        handle(tag, cmd, args, rawLine);
      }
    });
    sock.on("error", () => {});
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      resolve({ port: server.address().port, state, close: () => new Promise((r) => server.close(r)) });
    });
  });
}
