# Auralix VPS Installer

A one‑line installer that sets up the Auralix VPS Discord bot on a fresh VPS.

## How to use

```bash
curl -fsSL https://github.com/gurmeharbajwa37-spec/auralix-vps/raw/master/install.sh | bash
```

The script will:

1. Detect the OS and install required packages.
2. Install Rust (if needed) via rustup.
3. Create a dedicated `auralix` user.
4. Clone the repository.
5. Build the release binary.
6. Install the binary to `/usr/local/bin`.
7. Create a hardened `.env` template (you must edit it to set `DISCORD_TOKEN` and `AURALIX_OWNER_IDS`).
8. Install a systemd service (`auralix-vps.service`) with security hardening.
9. Enable and start the service.

## Post‑install steps

1. Edit the generated `.env` file:
   ```bash
   nano /opt/auralix-vps/.env
   ```
   Set at minimum:
   ```
   DISCORD_TOKEN=your-bot-token
   AURALIX_OWNER_IDS=your-discord-user-id
   ```

2. (Optional) Set `AURALIX_PUBLIC_HOST` if you want direct SSH tunnels.

3. Start the bot:
   ```bash
   systemctl start auralix-vps
   ```

4. Check status and logs:
   ```bash
   systemctl status auralix-vps
   journalctl -u auralix-vps -f
   ```

## Bot privileged intents (enable in Discord Developer Portal)

- MESSAGE_CONTENT
- GUILD_MEMBERS

## Available commands

See `cmds.txt` for a full list with usage examples.