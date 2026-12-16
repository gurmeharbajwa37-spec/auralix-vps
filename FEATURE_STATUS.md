# Feature Status

Status key: **done** (implemented + tested), **partial** (works with noted limits),
**not done**. 180 tests pass (`cargo test`), `cargo clippy -D warnings` clean.

## Lifecycle

| Feature | Status | Notes |
|---|---|---|
| create (alias: deploy) | done | guided flow: resources → node select → container/VM → OS select → background deploy; new VPS names follow the target owner's Discord username (numbered on collisions); quota gates, persisted job, DM delivery |
| deploy-status | done | reads the persistent job queue |
| manage | done | unified button panel (start/stop/restart/reinstall with confirm → OS picker, SSH/SSHX/Tunnel/status/health); panel and all non-secret button results are posted **publicly** in-channel (updates replace the original panel message); secrets (SSH/tunnel addresses, passwords, SSHX links) still DM-only and never shown on cards; owner/admin re-checked on every press (non-owner refusals are ephemeral); admins may target another user and get a confirm-gated Delete button |
| delete-vps | done | confirm button, runtime delete + soft delete, audit |
| start / stop / restart-vps | done | lifecycle with DB sync + button actions on cards |
| stop-vps-all | done | owner-only, typed `confirm` or button |
| resize-vps | done | validates against maxima, updates runtime + DB |
| clone-vps | done | name validation, duplicate rejection |
| backup-vps / restore-vps | done | archive under `data/backups`, restore to new name |
| migrate-vps | done | archive-based migration, confirm dialog; cross-node via agents is agent-future |
| snapshot-create/list/delete | done | confirm on delete |
| renew / renew-vps | done | extend from max(now, expiry) |
| setexpire / removeexpire / extendexpire | done | days or YYYY-MM-DD, audit recorded |
| suspend-vps / unsuspend-vps / suspension-logs | done | suspension history table |
| purge-inactive | done | confirm; deletes expired VPS |
| cleanup-safe | done | removes orphaned `auralix-*` runtime instances |
| claim | done | admin ownership transfer, audited |
| list-all / lxc-list / lxc-instance-find | done | admin inventory views |

## Access

| Feature | Status | Notes |
|---|---|---|
| ssh | done | always gives a **reachable** Termius address by DM: in direct mode the stable `<public_host>:<allocated port>`; on hosts without a public IP a real Pinggy tunnel endpoint (no longer DMs the unreachable container `10.x` IP unless tunnels are disabled); best-effort sshd ensure + root password sync |
| ssh-status | done | port, address, key count |
| password view / password-rotate | done | CSPRNG, DM-only, redacted in logs |
| ssh-add-key / ssh-keys / ssh-remove-key | done | key deleted from channel after parsing |
| terminal (web terminal) | done | token-based link, 30 min TTL, DM-delivered |
| shareable terminal session | done | real `sshx.io` link via host `sshx` CLI on Linux guests (link DM-only, 30 min TTL); token link fallback when binary is absent |
| share-user / share-ruser / whitelist | done | whitelist table drives shared management |
| pinggy / tunnel / reconnect-pinggy | done | preferred **direct mode** when `AURALIX_PUBLIC_HOST` is set (dedicated-IP hosts): Termius connects straight to `<public_host>:<allocated 20000–60000 port>` — free, unlimited across VPSs, stable, no expiry; `&ssh` and the manage 🔗 Tunnel button allocate/reuse the stable host→guest forward and DM the address + root login (address never posted in channels/audit). SSH and tunnel setup survive transient runtime database timeouts: host→guest tunnel forwards use an in-process TCP relay when the guest IP is known, and guest exec for sshd setup/passwords uses `nsenter` on running Incus containers before falling back to the runtime CLI. Pinggy free TCP via system `ssh` remains only for hosts without a public IP; it retries once on a fresh circuit, its addresses expire (~60 min), and `&ssh` / manage SSH always use it instead of exposing the unreachable container IP |
| tunnel-status | done | active mode (direct/pinggy/disabled), allocated-forward state, binary presence |
| cloudflare-status / cloudflare-fix | done | probe via `cloudflared --version` |
| ports / ports-add-user / ports-remove-user | done | proxy devices in runtime, reserved-port rules |
| ports-revoke / repair-ports | done | admin revoke per user; device re-creation |

## OS and images

| Feature | Status | Notes |
|---|---|---|
| os-list | done | 8 distros with per-OS defaults, select menu |
| per-OS defaults in deploy | done | cpu/mem/disk defaults per image key |

## KVM

| Feature | Status | Notes |
|---|---|---|
| kvm-list / kvm-status | partial | implemented via runtime `kvm` flag (`--vm` instances); LXD/Incus list both types |
| kvm-repair / kvm-network-repair | partial | restart + port-device rebuild path; no direct qm hookups |
| kvm-selftest / kvm-cpu-check | partial | capability reported from runtime kind + binary presence; `/dev/kvm` probe planned |
| kvm-qga-check | not done | requires direct QEMU guest agent socket access on the host |

## Nodes

| Feature | Status | Notes |
|---|---|---|
| node add / list | done | remote agents require HTTPS + API key (DM'd once) |
| node-check / node-health | done | local runtime ping / agent health probe |
| node-capacity / node-slot-add/remove | done | slot accounting per node |
| node-capabilities / node-logs / node-resource-health | done | from audit trail + fleet metrics |
| automatic placement on healthiest node | done | free-slot + latency scoring (`nodes::best_node`) |

## Monitoring

| Feature | Status | Notes |
|---|---|---|
| dashboard | done | live card with refresh/stop buttons |
| stats / serverstats | done | fleet + per-guild snapshots |
| cpu-monitor / bandwidth / uptime | done | live metrics per VPS |
| system-health | done | host uptime, DB state, disk, backlog |
| resource-check / thresholds / set-threshold | done | per-guild thresholds, alert rows |
| processes | done | top-8 by CPU inside the guest |
| neofetch | done | neofetch-style card |
| network-test | done | guest outbound connectivity probe |
| security-check | done | password/keys/ports posture |
| diagnostics / vps-audit / vps-audit-all | done | health score 0-100 from cpu/ram/disk/net/uptime |

## AI and auto-heal

| Feature | Status | Notes |
|---|---|---|
| ai-check / ai-vps / ai-fleet | done | rule-based diagnosis (no key needed) |
| ai-fix / ai-optimize | done | safe fixes (stopped/flapping) + sizing tips |
| ai-status / ai-agent | done | config report + agent toggle (persisted) |
| background recovery loop | done | interval/cooldown/max-per-cycle from config |
| OpenAI advisor | partial | implemented, off by default; used only when `AURALIX_OPENAI_API_KEY` is set |

## Invites

| Feature | Status | Notes |
|---|---|---|
| invite / invite-stats / invite-audit | done | per-guild tracking via invite diffing |
| invite-sync | done | snapshot of invite use-counts (Manage Server permission needed) |
| invite-rewards + add/edit/update/toggle/remove | done | role tiers, qualifying math, unit tested |
| automatic crediting on join | done | `GuildMemberAddition` handler diffs snapshots |

## Plans

| Feature | Status | Notes |
|---|---|---|
| plans / plan-add / plan-remove | done | per-guild plan catalog |
| plan-request / plan-requests / plan-close | done | open/approved/deny lifecycle, audited |

## Admin

| Feature | Status | Notes |
|---|---|---|
| admin-panel / admin-add / admin-remove / admin-list | done | owner-only mutations, audited |
| admin-vps-policy (incl. unlimited) | done | per-user limits persisted |
| permissions / apply-permissions | done | central RBAC explainer + re-sync |
| set-status / motd / maintenance / announce | done | presence, per-guild motd & maintenance gate |
| dm-mass | done | owner-only, rate-paced, failure counted |
| set-prefix / prefix / free-deploy | done | validated per-guild prefix; persisted deploy switch |

## Logging

| Feature | Status | Notes |
|---|---|---|
| log-channel / logs-test | done | per-guild channel + test entry |
| log-vps / log-node | done | from audit trail + node events |
| log-config / update-logs | done | config view + persisted update notes |

## Pterodactyl (optional module)

| Feature | Status | Notes |
|---|---|---|
| ptero-status | done | reports disabled until env vars are set |
| ptero-nodes / ptero-servers / ptero-create | done | application API over HTTPS; needs `AURALIX_PTERO_URL` + `AURALIX_PTERO_KEY` |

## Misc

| Feature | Status | Notes |
|---|---|---|
| about / help (search) / quickhelp / commands | done | catalog-driven; fuzzy suggestions |
| ping / status / info / userinfo | done | |
| myvps / vpsinfo | done | card with buttons |
| runtime-info / db-health / db-backup | done | |
| self-check | done | startup + admin command + `--self-check` CLI |
| jobs (queue view) | done | via `&deploy-status` list |

## Background tasks

| Feature | Status | Notes |
|---|---|---|
| expiration warnings + enforcement | done | sweep loop, warn window, stop expired, audited |
| free-VPS cleanup (purge) | done | command + confirm flow |
| anti-mining monitor | partial | metrics collection + cpu-saturated rule feed the AI healer; dedicated kill-action pending |
| resource autoscale | partial | `&ai-optimize` recommends; no auto-apply |
| nightly DB backup | done | WAL checkpoint + file copy |
| AI recovery loop | done | |
| presence status | done | initial presence + `&set-status` |
| stale-job reaper | done | 1 h threshold |

## Platform / quality

| Feature | Status | Notes |
|---|---|---|
| Prefix-only framework | done | no slash commands anywhere (grep-enforced test) |
| Per-guild prefixes | done | dynamic prefix strips from message content |
| Case-insensitive commands + aliases | done | poise `case_insensitive_commands` + catalog aliases |
| Mention with no command | done | replies with prefix card |
| Buttons / select menus / modals | done | modals available via poise `execute_modal_on_component_interaction`; current flows use confirm dialogs + selects |
| Author-only buttons | done | card author registry + admin bypass |
| Error reference ids | done | `AUR-*` ids shared by cards and logs |
| Persistent job queue | done | survives restarts, reaper, status command |
| Graceful shutdown | done | SIGINT/SIGTERM → shard shutdown |
| Health endpoint | done | optional, localhost-only, `--serve-health` standalone mode |
| systemd unit + Dockerfile | done | hardened unit, multi-stage non-root image |
| cargo audit | done | run; residual upstream advisories documented in SECURITY.md |
| cargo deny | not done | not installed in the build environment |
| Idle RSS < 30 MB | done | 9.9 MB measured (standalone exporter, release build) |
