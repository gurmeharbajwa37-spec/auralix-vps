# Auralix VPS — Security Summary

## Model

- **Deny by default.** Every command declares one permission (`public`, `vpsuser`,
  `admin`, `owner`); a single central check (`commands::check_permission`) enforces it
  before any handler runs. Roles are derived from config owners (`AURALIX_OWNER_IDS`),
  the DB `admins` table and VPS ownership. Whitelisted users can manage a shared VPS.
- **Secrets.** Only from environment variables. Generated passwords and tokens use the
  OS CSPRNG (`getrandom`). Every secret value is registered with a global redactor and
  scrubbed from all logs, errors and user-facing text.
- **DM-only delivery.** SSH details and passwords are sent exclusively by DM. On DM
  failure the channel shows a notice + *Retry DM* button; payloads are parked in the
  database under `dm-pending:<token>` and never in channels or logs.
- **Secret-containing command messages** (e.g. `&ssh-add-key`) are deleted after parsing
  when the bot has permission (`AURALIX_DELETE_SECRET_MESSAGES`).

## Input validation

- Prefixes: 1-5 chars, no whitespace/backticks, no mention form, no leading `/`.
- VPS/snapshot names: `^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$`.
- Ports: 1024-65535 plus a reserved-port blocklist (~90 entries).
- Resources: bounded by configured maximums.
- SSH keys: type + base64 body validation; fingerprints hex-with-colons.
- URLs: HTTPS enforced for remote node agents and the Pterodactyl panel.

## Process execution

External programs (`lxc`, `incus`, `ssh` (Pinggy/Serveo tunnels), `cloudflared`, guest `sh`)
are executed via `tokio::process::Command` with argument vectors, hard timeouts, captured
stdout/stderr and `kill_on_drop`. No shell strings are built from user input: guest scripts
use `sh -c` with positional parameters (`"$1"`) or stdin (passwords via `chpasswd`, keys via
`cat`), so user-controlled values never become shell syntax. Public tunnel endpoints
(Pinggy/Serveo `host:port`) and SSH passwords are secrets: they are delivered by DM only
and never written to channel cards, audit details, or logs.

## Remote node agents

- API keys compared in **constant time**; minimum key length enforced.
- HTTPS required in production; keys are delivered by DM once and redacted everywhere else.
- Node health probes send `Authorization: Bearer <key>`; keys are never logged.

## Audit trail

Every admin and destructive action (lifecycle changes, deletes, purges, policy changes,
admin grants, broadcasts) is written to the `audit_log` table (actor, target, action,
result, detail, ref id, timestamp) and to tracing. Error cards carry a reference id that
matches a log line, so users can quote it to admins.

## Rate limiting

Central per-user sliding window (8 commands / 30 s) plus command-level buckets. Mass DMs
are paced (1.2 s between messages) and owner-only.

## Cryptography

- CSPRNG: `getrandom` (OS entropy).
- Passwords: 20 chars from a 70-char alphabet, guaranteed complexity classes.
- Tokens: URL-safe CSPRNG, 16-40 chars.
- Key "fingerprints" are FNV-1a derived identifiers for list matching (not security
  claims); real signatures are verified by SSH itself.

## Dependency status (cargo audit at build time)

Patched upgrades were applied where semver-compatible (tokio 1.54, rustls 0.23.49,
rustls-webpki 0.103.17, libsqlite3-sys 0.40). Remaining advisories are upstream-bounded:

| Advisory | Crate | Why it remains |
|---|---|---|
| RUSTSEC-2026-0346/0349 | rustls 0.22.x | required by serenity 0.12 (poise 0.7) via tokio-tungstenite 0.21; fix needs serenity 0.13+/poise 0.8 |
| RUSTSEC-2026-0049/0098/0099/0104/0382 | rustls-webpki 0.102.x | same chain as above |
| RUSTSEC-2023-0071 | rsa 0.9 | transitive of sqlx; not reachable in sqlite-only builds |
| RUSTSEC-2026-0543 | chrono | unmaintained upstream; no drop-in replacement that keeps the pinned stack working |
| RUSTSEC-2025-0134 | rustls-pemfile | unmaintained upstream |

The bot's own TLS traffic (node agents, OpenAI) uses reqwest 0.13 with rustls 0.23.49 and
webpki 0.103.17, which include the fixes.

## Known limitations

- `&create` (alias `&deploy`) secrets are generated server-side; users should rotate with
  `&password-rotate` after first login (one command, DM-delivered).
- Shareable terminal sessions use the `sshx` binary when present. The resulting
  `sshx.io` link grants terminal access and is treated as a secret (DM-only, never
  posted publicly, 30-minute lifetime, shell scoped to the VPS guest). Without the
  `sshx` binary a token-protected web-terminal link is issued and the operator must
  expose the internal endpoint deliberately.
- Node agent remote execution trusts the node operator; agent responses are treated as
  data, never as commands.
