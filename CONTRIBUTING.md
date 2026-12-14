# Contributing

Open an issue for non-security bugs or proposed improvements. Describe expected and actual behavior, the Node or Workers runtime, and a minimal reproduction with synthetic mailbox data only.

Run `npm test` before submitting a pull request. Add regression tests for changes to IMAP, OAuth, account isolation or MIME parsing. Preserve read-only behavior, bounded parsing, TLS enforcement in production and explicit account selection. Do not include real email content, tokens, credentials or deployment configuration in issues, tests or pull requests.

For vulnerabilities see SECURITY.md.
