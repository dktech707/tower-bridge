# Tower Bridge

A self-hosted, read-only IMAP-to-MCP server for Cloudflare Workers. Connect multiple isolated mailboxes to an AI client without giving it send, delete, move, or flag-changing capabilities.

[![Tests](https://github.com/dktech707/tower-bridge/actions/workflows/ci.yml/badge.svg)](https://github.com/dktech707/tower-bridge/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Why Tower Bridge?

AI assistants often need to retrieve email across different accounts without being granted write access. Tower Bridge exposes a deliberately narrow interface, keeps account identity explicit, and runs on infrastructure controlled by its operator.

- Dependency-free JavaScript runtime; Cloudflare Workers with TCP sockets and TLS.
- MCP Streamable HTTP, JSON responses.
- One mailbox per tool call; separate credentials and explicit account IDs.
- Read-only IMAP commands enforced by an allowlist; EXAMINE and BODY.PEEK.
- OAuth authorization code flow with S256 PKCE, hashed tokens and rate-limited owner approval.
- MIME parsing, legacy charsets and bounded message reads.
- Fake IMAP integration tests and in-memory OAuth test harness; no real mailbox needed.

## Architecture

```text
MCP client -> HTTPS / OAuth -> MCP router -> account selector
                                              |
                                   read-only IMAP client
                                              |
                                     TLS mailbox server
```

Cloudflare KV stores OAuth records. A Durable Object handles rate limiting. Mailbox credentials are configured separately as Worker secrets.

## Tools

| Tool | Purpose |
| --- | --- |
| mail_accounts | List configured accounts |
| mail_status | Inbox and unread counts |
| mail_folders | List folders and labels |
| mail_search | Search message headers in one account |
| mail_read | Read one message and attachment metadata |

## Try the test suite

Requires Node.js 20 or newer. No npm dependencies or credentials are required for tests.

```sh
git clone https://github.com/dktech707/tower-bridge.git
cd tower-bridge
npm test
```

## Deploy your own instance

1. Copy `wrangler.example.jsonc` to `wrangler.jsonc`. The real config is intentionally ignored by Git.
2. Authenticate with Cloudflare Wrangler using `npx wrangler login`. Create a KV namespace with `npx wrangler kv namespace create OAUTH_KV` and replace the placeholder ID.
3. Configure your own mailbox entries in `vars.ACCOUNTS`. Use lowercase account IDs, valid IMAP hosts, port 993 and TLS.
4. Deploy with `npx wrangler deploy`. Configure a unique, strong `OAUTH_PASSPHRASE` and `IMAP_PASS_<UPPERCASE_ID>` secrets using `npx wrangler secret put SECRET_NAME` or the Cloudflare dashboard.
5. Connect your supported MCP client to `https://<your-worker>.<your-subdomain>.workers.dev/mcp`. Approve access on the owner authorization page.

The included OAuth redirect validation is designed for Claude custom connectors (claude.ai and claude.com, /api/mcp/ callbacks). Other clients have not been verified. This is a single-operator server, not a multi-tenant SaaS.

## Security and limitations

Read-only is enforced at the IMAP command layer, but anyone with a valid access token can read configured accounts. Mail content remains untrusted input. Never deploy with example credentials or commit real configuration. Message bodies are bounded; search returns at most 50 results per call. Workers quotas may require a paid plan. No external security audit has been performed.

See [SECURITY.md](SECURITY.md) for disclosure guidance and [CONTRIBUTING.md](CONTRIBUTING.md) to contribute.

## Maintainer and license

Created and maintained by Dino Egredžija ([dktech707](https://github.com/dktech707)). MIT licensed. This is the initial standalone public edition of an existing self-hosted project; no adoption metrics are claimed.
