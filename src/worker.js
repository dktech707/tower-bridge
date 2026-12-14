// Cloudflare Workers entry point.
import { connect } from "cloudflare:sockets";
import { createApp } from "./app.js";

export { AuthGuard } from "./guard.js";

const app = createApp({
  async connect({ host, port, tls }) {
    const socket = connect({ hostname: host, port }, { secureTransport: tls ? "on" : "off", allowHalfOpen: false });
    if (socket.opened) await socket.opened;
    return {
      readable: socket.readable,
      writable: socket.writable,
      close: () => socket.close(),
    };
  },
  allowPlaintext: false,
  timeoutMs: 50000,
  maxMessageBytes: 512_000,
});

export default {
  fetch(request, env, ctx) {
    return app.fetch(request, env, ctx);
  },
};
