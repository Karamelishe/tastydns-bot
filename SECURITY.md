# Security

This project is a small personal VPS operations tool. It is not an independently audited multi-tenant hosting platform.

- Use a dedicated host. Keep Ubuntu packages updated.
- Restrict incoming proxy access to intended clients. The domain allowlist does not authenticate proxy users.
- Keep Telegram tokens, pairing codes, heartbeat URLs, SSH keys, real logs and state files out of Git, Issues and screenshots.
- The bot user must not be able to modify `/opt/tastydns-bot`, its root helper, deployment config or sudoers rule.
- Changes affecting sudo, domain validation, transactional recovery, owner checks or egress filtering require particular care.
- Runtime egress filtering is scoped to the Nginx worker account `www-data`. Hosts with a different worker user need adaptation before deployment.

Please report ordinary bugs through Issues with sanitized diagnostics. For a security vulnerability, use GitHub private vulnerability reporting if available on this repository. Otherwise ask the maintainer for a private reporting channel without publishing exploit details or credentials in a public issue.

No credentials or production configuration are distributed in this repository. JSON files with `.example` in their name contain placeholders only.
