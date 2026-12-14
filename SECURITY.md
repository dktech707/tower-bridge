# Security policy

This project is maintained on a best-effort basis and has not undergone an independent security audit. It is intended for single-operator self-hosting.

Please report vulnerabilities privately via GitHub private vulnerability reporting if enabled, or contact the maintainer through the GitHub profile: https://github.com/dktech707. Do not publish live credentials, mail contents or exploit details in a public issue.

Use unique secrets, TLS, a dedicated Cloudflare deployment and a trusted client. Treat every email and attachment as untrusted. If you suspect a token compromise, rotate TOKEN_EPOCH and reconnect clients. If an IMAP credential is exposed, revoke it with the mailbox provider. Review logs and access on your own deployment.
