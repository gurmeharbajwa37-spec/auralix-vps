#!/usr/bin/env bash
# Auralix VPS one-line installer for fresh VPS deployment.
# Usage: curl -fsSL https://github.com/gurmeharbajwa37-spec/auralix-vps/raw/master/install.sh | bash
# Or: wget -qO- https://github.com/gurmeharbajwa37-spec/auralix-vps/raw/master/install.sh | bash

set -euo pipefail

# Configuration
REPO_URL="https://github.com/gurmeharbajwa37-spec/auralix-vps"
BINARY_NAME="auralix-vps"
INSTALL_DIR="/opt/auralix-vps"
DATA_DIR="/opt/auralix-vps/data"
SERVICE_FILE="/etc/systemd/system/auralix-vps.service"
ENV_FILE="$INSTALL_DIR/.env"
MIN_RUST_VERSION="1.82"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log_info()  { echo -e "${BLUE}[INFO]${NC} $*"; }
log_ok()    { echo -e "${GREEN}[OK]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC} $*"; }
log_err()   { echo -e "${RED}[ERR]${NC}  $*"; }

require_root() {
    if [[ $EUID -ne 0 ]]; then
        log_err "This installer must run as root (use sudo)."
        exit 1
    fi
}

detect_os() {
    if [[ -f /etc/os-release ]]; then
        . /etc/os-release
        OS_ID="$ID"
        OS_VERSION="$VERSION_ID"
    else
        log_err "Cannot detect OS (/etc/os-release missing)."
        exit 1
    fi
    log_info "Detected OS: $OS_ID $OS_VERSION"
}

install_dependencies() {
    log_info "Installing system dependencies..."
    case "$OS_ID" in
        ubuntu|debian)
            apt-get update -qq
            apt-get install -y -qq \
                ca-certificates curl git build-essential pkg-config \
                libssl-dev libsqlite3-dev clang lld \
                sqlite3 >/dev/null
            ;;
        fedora|rhel|centos|rocky|almalinux)
            dnf install -y -q \
                ca-certificates curl git gcc gcc-c++ make pkgconfig \
                openssl-devel sqlite-devel clang lld \
                sqlite >/dev/null
            ;;
        arch|manjaro)
            pacman -Sy --noconfirm --needed \
                ca-certificates curl git base-devel pkgconfig \
                openssl-devel sqlite-devel clang lld >/dev/null
            ;;
        alpine)
            apk add --no-cache \
                ca-certificates curl git base-devel pkgconfig \
                openssl-dev sqlite-dev clang lld \
                sqlite >/dev/null
            ;;
        *)
            log_warn "Unknown distro '$OS_ID'; assuming Debian-like. Install deps manually if needed."
            apt-get update -qq && apt-get install -y -qq \
                ca-certificates curl git build-essential pkg-config \
                libssl-dev libsqlite3-dev clang lld \
                sqlite3 >/dev/null || true
            ;;
    esac
    log_ok "Dependencies installed"
}

install_rust() {
    if command -v cargo >/dev/null 2>&1; then
        local current
        current=$(cargo --version | awk '{print $2}')
        if [[ "$(printf '%s\n' "$MIN_RUST_VERSION" "$current" | sort -V | head -n1)" == "$MIN_RUST_VERSION" ]]; then
            log_ok "Rust $current already installed (>= $MIN_RUST_VERSION)"
            return
        fi
        log_warn "Rust $current found but < $MIN_RUST_VERSION; updating via rustup"
    fi
    log_info "Installing Rust via rustup..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --no-modify-path
    source "$HOME/.cargo/env"
    export PATH="$HOME/.cargo/bin:$PATH"
    log_ok "Rust $(cargo --version | awk '{print $2}') installed"
}

create_user() {
    if ! id "auralix" >/dev/null 2>&1; then
        useradd -r -m -d "$INSTALL_DIR" -s /bin/bash auralix
        log_ok "Created user 'auralix'"
    else
        log_ok "User 'auralix' already exists"
    fi
}

clone_repo() {
    log_info "Cloning repository..."
    if [[ -d "$INSTALL_DIR/.git" ]]; then
        log_info "Repository exists, pulling latest..."
        git -C "$INSTALL_DIR" fetch --all --tags --prune
        git -C "$INSTALL_DIR" reset --hard origin/master
    else
        git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
    fi
    chown -R auralix:auralix "$INSTALL_DIR"
    log_ok "Repository ready at $INSTALL_DIR"
}

build_binary() {
    log_info "Building release binary (this takes a few minutes)..."
    sudo -u auralix bash -c "
        cd '$INSTALL_DIR'
        export PATH=\"\$HOME/.cargo/bin:\$PATH\"
        cargo build --release --locked
    "
    log_ok "Binary built at $INSTALL_DIR/target/release/$BINARY_NAME"
}

install_binary() {
    log_info "Installing binary to /usr/local/bin..."
    install -m 755 "$INSTALL_DIR/target/release/$BINARY_NAME" "/usr/local/bin/$BINARY_NAME"
    log_ok "Binary installed"
}

setup_env() {
    if [[ -f "$ENV_FILE" ]]; then
        log_info "Existing .env found, keeping it"
        return
    fi
    log_info "Creating .env template..."
    mkdir -p "$DATA_DIR"
    cat > "$ENV_FILE" <<'EOF'
# Auralix VPS - fill in required values
# REQUIRED: Discord bot token (from Discord Developer Portal)
DISCORD_TOKEN=

# REQUIRED: Bot owner user IDs (comma-separated, e.g. 123456789012345678)
AURALIX_OWNER_IDS=

# Optional: default prefix (per-guild prefixes stored in DB)
AURALIX_PREFIX=&

# Optional: runtime backend (mock|lxd|incus)
AURALIX_RUNTIME=mock

# Optional: production host public IP for direct SSH tunnels
# AURALIX_PUBLIC_HOST=203.0.113.10

# Optional: database path
AURALIX_DATABASE_URL=sqlite:///opt/auralix-vps/data/auralix.db

# Optional: log level
AURALIX_LOG_LEVEL=info
EOF
    chown auralix:auralix "$ENV_FILE"
    chmod 600 "$ENV_FILE"
    log_warn "Created $ENV_FILE — EDIT IT and set DISCORD_TOKEN + AURALIX_OWNER_IDS before starting"
}

install_service() {
    log_info "Installing systemd service..."
    cat > "$SERVICE_FILE" <<'EOF'
[Unit]
Description=Auralix VPS Discord bot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=auralix
Group=auralix
WorkingDirectory=/opt/auralix-vps
EnvironmentFile=-/opt/auralix-vps/.env
ExecStart=/usr/local/bin/auralix-vps
Restart=on-failure
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=30

# Hardening
NoNewPrivileges=true
ProtectSystem=full
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/opt/auralix-vps
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable auralix-vps >/dev/null
    log_ok "Service installed and enabled"
}

print_next_steps() {
    echo
    log_info "=========================================="
    log_info "  Installation complete!"
    log_info "=========================================="
    echo
    log_info "Next steps:"
    log_info "  1. Edit $ENV_FILE and set:"
    echo "       DISCORD_TOKEN=your-bot-token"
    echo "       AURALIX_OWNER_IDS=your-discord-user-id"
    echo "  2. (Optional) Set AURALIX_PUBLIC_HOST for direct SSH tunnels"
    echo "  3. Start the bot:"
    echo "       systemctl start auralix-vps"
    echo "  4. Check status:"
    echo "       systemctl status auralix-vps"
    echo "       journalctl -u auralix-vps -f"
    echo
    log_info "Required Discord privileged intents (enable in Developer Portal):"
    echo "  - MESSAGE_CONTENT"
    echo "  - GUILD_MEMBERS"
    echo
    log_info "Bot commands: &help, &create, &myvps, &manage, &ssh, &status"
}

main() {
    echo "=========================================="
    echo "  Auralix VPS Installer"
    echo "=========================================="
    echo
    require_root
    detect_os
    install_dependencies
    install_rust
    create_user
    clone_repo
    build_binary
    install_binary
    setup_env
    install_service
    print_next_steps
}

main "$@"