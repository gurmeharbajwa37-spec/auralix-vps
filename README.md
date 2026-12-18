# Auralix VPS

A production-grade Discord bot — **100% Rust** — that provisions and manages VPS instances
on LXD/Incus (LXC containers and KVM virtual machines). Prefix commands only, card-driven
premium UI, persistent job queue, RBAC, audit trails and DM-only secret delivery.

## Highlights

- **Prefix commands only.** Default prefix `&`, per-guild configurable. No slash commands
  exist anywhere in the codebase (enforced by a test that greps the sources).
- **Premium UI.** One design system: consistent cards, unicode progress bars, footers,
  confirm dialogs, pagination and author-only buttons.
- **Secrets by DM.** SSH details and passwords are delivered only by direct message. If the
  DM fails, the channel gets a notice plus a *Retry DM* button — the secret never touches
  the channel or the logs.
- **Pluggable runtimes.** `mock` (in-memory, for CI/dev), `lxc` (LXD) and `incus` (Incus),
  all behind one async trait. External binaries are always run with argument vectors,
  timeouts and captured output — never shell strings.
- **Persistent job queue.** Long operations survive restarts; a stale-job reaper recovers
  from crashes; `&deploy-status` reports progress.
- **Security-first.** Central RBAC (deny by default), per-user rate limits, strict input
  validation, CSPRNG passwords, constant-time API-key comparison, full audit log.

## Requirements

- Rust 1.82+ (built and tested with 1.100)
- A Discord bot token
- **Gateway intents:** the bot enables `GUILD_MESSAGES`, `MESSAGE_CONTENT`,
  `GUILD_MEMBERS` and `GUILD_INVITES`. `MESSAGE_CONTENT` and `GUILD_MEMBERS` are
  privileged — **you must enable both in the Discord Developer Portal**
  (Bot → Privileged Gateway Intents) or prefix commands will not work.
- Optional: `lxc` (LXD) or `incus` (Incus) binary on the host, `cloudflared`
  for the optional Cloudflare helper, `sshx` for shareable terminal
  sessions. **SSH exposure needs no tunnel service on a host with a
  dedicated public IP:** set `AURALIX_PUBLIC_HOST=<ip-or-hostname>` and
  open TCP 20000–60000 in the host firewall — users connect in Termius
  straight to that IP on their allocated port (stable, free, unlimited).
  The free Pinggy tunnel (`ssh` client) is only a fallback for hosts
  without a public IP.

## Quick start

```sh
cp .env.example .env
$EDITOR .env          # set DISCORD_TOKEN
make run              # or: cargo run --locked
```

Verify an install without Discord:

```sh
./target/release/auralix-vps --self-check
./target/release/auralix-vps --serve-health   # standalone health exporter
```

## First commands

```
&help              categorized help with a select menu
&create 2 2 20            admin/bot-admin only: guided deploy, pick node/type/OS (password by DM)
&create 2 2 20 @user      admin/bot-admin only: create a VPS owned by another user
&myvps             your instances
&manage            button panel to manage your VPS (admins: &manage @user)
&ssh web-1         SSH details by DM
&set-prefix $      per-guild prefix (admins)
```

The prefix is validated: 1-5 characters, no whitespace or backticks, no mention-style
prefixes, and it must not start with `/`. Mentioning the bot with no command replies with
a card showing the current prefix.

## Configuration

All configuration comes from the environment (see `.env.example` for every variable with
neutral defaults). Key variables:

| Variable | Default | Meaning |
|---|---|---|
| `DISCORD_TOKEN` | — | bot token (required) |
| `AURALIX_PREFIX` | `&` | default command prefix |
| `AURALIX_DATABASE_URL` | `sqlite://data/auralix.db` | SQLite file (WAL mode) |
| `AURALIX_RUNTIME` | `mock` | `mock` \| `lxd` \| `incus` |
| `AURALIX_FREE_DEPLOY_LIMIT` | `2` | per-user concurrent VPS limit |
| `AURALIX_GLOBAL_SLOT_CAP` | `20` | fleet-wide slot cap |
| `AURALIX_EXPIRE_DEFAULT_DAYS` | `30` | default VPS lifetime |
| `AURALIX_AI_ENABLED` | `true` | rule-based auto-heal (no key needed) |
| `AURALIX_HEALTH_ENABLED` | `false` | internal health endpoint (localhost only) |
| `AURALIX_OPENAI_API_KEY` | — | optional AI advisor (off by default) |

Secrets are only ever read from the environment. Tokens, keys and generated passwords are
registered with a redactor and scrubbed from every log line and error message.

## Development

```sh
make build   # debug build
make test    # all unit + integration tests
make lint    # fmt --check + clippy -D warnings
make audit   # cargo audit / cargo deny (when installed)
make release # optimized release build
```

Project layout: `src/config` (typed env config), `src/db` (SQLite + migrations),
`src/runtime` (VmRuntime trait + LXD/Incus/Mock), `src/vps` (orchestration, jobs,
quotas, expiry), `src/ui` (design tokens and card builders), `src/commands` (thin
prefix-command handlers + catalog), `src/security`, `src/nodes`, `src/monitoring`,
`src/ai`, `src/invites`, `src/plans`, `src/ptero`, `src/tasks` (background loops),
`migrations/` (embedded SQL), `tests/` (integration flows).

## Deployment

- **systemd:** install `auralix-vps.service` (hardened: NoNewPrivileges, ProtectSystem,
  PrivateTmp) and an `EnvironmentFile=/opt/auralix-vps/.env`.
- **Docker:** multi-stage `Dockerfile`, non-root user, SQLite under `/data`.
- Graceful shutdown on SIGINT/SIGTERM: shards stop, in-flight jobs settle, logs flush.

See `SECURITY.md` for the security model and `FEATURE_STATUS.md` for per-feature status.
