//! Central command catalog: names, aliases, usage, examples, categories and
//! permissions. Single source of truth for help, usage errors and RBAC.

use crate::security::rbac::{Permission, Role};

/// One catalog entry.
#[derive(Debug, Clone, Copy)]
pub struct CommandInfo {
    /// Command name (without prefix).
    pub name: &'static str,
    /// Alternative names.
    pub aliases: &'static [&'static str],
    /// Usage line (without prefix).
    pub usage: &'static str,
    /// Example invocation (without prefix).
    pub example: &'static str,
    /// Category key.
    pub category: &'static str,
    /// Minimum permission.
    pub permission: Permission,
    /// One-line description.
    pub description: &'static str,
}

/// Category list with display names.
pub const CATEGORIES: &[(&str, &str)] = &[
    ("general", "General"),
    ("vps", "VPS lifecycle"),
    ("access", "Access & tunnels"),
    ("network", "Ports"),
    ("os", "OS & images"),
    ("kvm", "KVM"),
    ("nodes", "Nodes"),
    ("monitoring", "Monitoring"),
    ("ai", "AI & auto-heal"),
    ("invites", "Invites"),
    ("plans", "Plans"),
    ("admin", "Admin"),
    ("logging", "Logging"),
    ("ptero", "Pterodactyl"),
    ("misc", "Miscellaneous"),
];

/// The full command catalog.
pub const COMMANDS: &[CommandInfo] = &[
    // ---------------- general ----------------
    CommandInfo {
        name: "help",
        aliases: &["h", "commands-help"],
        usage: "help [command]",
        example: "help deploy",
        category: "general",
        permission: Permission::Public,
        description: "Show categorized help or details for one command",
    },
    CommandInfo {
        name: "ping",
        aliases: &[],
        usage: "ping",
        example: "ping",
        category: "general",
        permission: Permission::Public,
        description: "Measure bot latency",
    },
    CommandInfo {
        name: "about",
        aliases: &["info-bot"],
        usage: "about",
        example: "about",
        category: "general",
        permission: Permission::Public,
        description: "About this bot",
    },
    CommandInfo {
        name: "quickhelp",
        aliases: &["qh"],
        usage: "quickhelp",
        example: "quickhelp",
        category: "general",
        permission: Permission::Public,
        description: "Compact cheat-sheet of the most used commands",
    },
    CommandInfo {
        name: "commands",
        aliases: &["cmds"],
        usage: "commands [category]",
        example: "commands vps",
        category: "general",
        permission: Permission::Public,
        description: "List all commands, optionally filtered by category",
    },
    // ---------------- vps lifecycle ----------------
    CommandInfo {
        name: "create",
        aliases: &["deploy", "new"],
        usage: "create <ram_gb> <cpu> <disk_gb> [@user]",
        example: "create 2 2 20 @user",
        category: "vps",
        permission: Permission::Admin,
        description: "Admin-only guided VPS creation: node → virtualization → OS → deploy",
    },
    CommandInfo {
        name: "deploy-status",
        aliases: &[],
        usage: "deploy-status [job-id]",
        example: "deploy-status 12",
        category: "vps",
        permission: Permission::Public,
        description: "Show progress of a deploy job",
    },
    CommandInfo {
        name: "myvps",
        aliases: &["my"],
        usage: "myvps",
        example: "myvps",
        category: "vps",
        permission: Permission::VpsUser,
        description: "List your VPS instances",
    },
    CommandInfo {
        name: "vpsinfo",
        aliases: &["vps-card"],
        usage: "vpsinfo <name>",
        example: "vpsinfo web-1",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Show the full card for one of your VPS",
    },
    CommandInfo {
        name: "manage",
        aliases: &["mng"],
        usage: "manage [vps] [@user]",
        example: "manage vps-abc12345",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Button panel to manage a VPS (admins may target another user)",
    },
    CommandInfo {
        name: "start",
        aliases: &[],
        usage: "start <name>",
        example: "start web-1",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Power on a VPS",
    },
    CommandInfo {
        name: "stop",
        aliases: &[],
        usage: "stop <name>",
        example: "stop web-1",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Power off a VPS",
    },
    CommandInfo {
        name: "restart-vps",
        aliases: &["restart"],
        usage: "restart-vps <name>",
        example: "restart-vps web-1",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Restart a VPS",
    },
    CommandInfo {
        name: "delete-vps",
        aliases: &["destroy"],
        usage: "delete-vps <name>",
        example: "delete-vps web-1",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Delete a VPS (confirm required)",
    },
    CommandInfo {
        name: "resize-vps",
        aliases: &["resize"],
        usage: "resize-vps <name> <cpu> <memory> <disk>",
        example: "resize-vps web-1 4 4096 40",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Change VPS resources",
    },
    CommandInfo {
        name: "clone-vps",
        aliases: &["clone"],
        usage: "clone-vps <name> <new-name>",
        example: "clone-vps web-1 web-2",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Clone a VPS",
    },
    CommandInfo {
        name: "backup-vps",
        aliases: &["backup"],
        usage: "backup-vps <name>",
        example: "backup-vps web-1",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Create a backup archive",
    },
    CommandInfo {
        name: "restore-vps",
        aliases: &["restore"],
        usage: "restore-vps <name> <archive> <new-name>",
        example: "restore-vps web-1 /backups/x.tar web-2",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Restore a backup to a new VPS",
    },
    CommandInfo {
        name: "migrate-vps",
        aliases: &["migrate"],
        usage: "migrate-vps <name> <target-node>",
        example: "migrate-vps web-1 node-2",
        category: "vps",
        permission: Permission::Admin,
        description: "Migrate a VPS to another node (confirm required)",
    },
    CommandInfo {
        name: "renew",
        aliases: &[],
        usage: "renew <name> [days]",
        example: "renew web-1 30",
        category: "vps",
        permission: Permission::VpsUser,
        description: "Extend expiry of your VPS",
    },
    CommandInfo {
        name: "renew-vps",
        aliases: &[],
        usage: "renew-vps <name> <days>",
        example: "renew-vps web-1 14",
        category: "vps",
        permission: Permission::Admin,
        description: "Admin: extend expiry of any VPS",
    },
    CommandInfo {
        name: "setexpire",
        aliases: &[],
        usage: "setexpire <name> <days|date YYYY-MM-DD>",
        example: "setexpire web-1 2026-12-31",
        category: "vps",
        permission: Permission::Admin,
        description: "Set an exact expiry",
    },
    CommandInfo {
        name: "removeexpire",
        aliases: &[],
        usage: "removeexpire <name>",
        example: "removeexpire web-1",
        category: "vps",
        permission: Permission::Admin,
        description: "Make a VPS permanent",
    },
    CommandInfo {
        name: "extendexpire",
        aliases: &[],
        usage: "extendexpire <name> <days>",
        example: "extendexpire web-1 7",
        category: "vps",
        permission: Permission::Admin,
        description: "Extend expiry by days",
    },
    CommandInfo {
        name: "days-add",
        aliases: &["add-days"],
        usage: "days-add <name> <days>",
        example: "days-add web-1 30",
        category: "vps",
        permission: Permission::Admin,
        description: "Add days to a VPS expiry",
    },
    CommandInfo {
        name: "resource-add",
        aliases: &["add-resources"],
        usage: "resource-add <name> <cpu> <ram_gb> <disk_gb>",
        example: "resource-add web-1 2 4 20",
        category: "vps",
        permission: Permission::Admin,
        description: "Add CPU / RAM / disk to a VPS",
    },
    CommandInfo {
        name: "suspend-vps",
        aliases: &["suspend"],
        usage: "suspend-vps <name> [reason]",
        example: "suspend-vps web-1 abuse",
        category: "vps",
        permission: Permission::Admin,
        description: "Suspend a VPS",
    },
    CommandInfo {
        name: "unsuspend-vps",
        aliases: &["unsuspend"],
        usage: "unsuspend-vps <name>",
        example: "unsuspend-vps web-1",
        category: "vps",
        permission: Permission::Admin,
        description: "Resume a suspended VPS",
    },
    CommandInfo {
        name: "suspend-user",
        aliases: &["sus-user"],
        usage: "suspend-user <@user> [reason]",
        example: "suspend-user @user abuse",
        category: "vps",
        permission: Permission::Admin,
        description: "Suspend every VPS owned by a user",
    },
    CommandInfo {
        name: "suspension-logs",
        aliases: &[],
        usage: "suspension-logs <name>",
        example: "suspension-logs web-1",
        category: "vps",
        permission: Permission::Admin,
        description: "Show suspension history",
    },
    CommandInfo {
        name: "stop-all",
        aliases: &["stop-vps-all", "fleet-stop"],
        usage: "stop-all",
        example: "stop-all",
        category: "vps",
        permission: Permission::Owner,
        description: "Stop every running VPS fleet-wide (owner only)",
    },
    CommandInfo {
        name: "restart-all",
        aliases: &["fleet-restart"],
        usage: "restart-all",
        example: "restart-all",
        category: "vps",
        permission: Permission::Admin,
        description: "Restart every running VPS fleet-wide",
    },
    CommandInfo {
        name: "start-all",
        aliases: &["fleet-start"],
        usage: "start-all",
        example: "start-all",
        category: "vps",
        permission: Permission::Admin,
        description: "Start every stopped VPS fleet-wide",
    },
    CommandInfo {
        name: "purge",
        aliases: &["request-purge"],
        usage: "purge <name>",
        example: "purge web-1",
        category: "vps",
        permission: Permission::Admin,
        description: "Request a purge; the owner has 12h to confirm or it is deleted",
    },
    CommandInfo {
        name: "purge-inactive",
        aliases: &[],
        usage: "purge-inactive [confirm]",
        example: "purge-inactive confirm",
        category: "vps",
        permission: Permission::Admin,
        description: "Delete expired VPS instances",
    },
    CommandInfo {
        name: "cleanup-safe",
        aliases: &[],
        usage: "cleanup-safe",
        example: "cleanup-safe",
        category: "vps",
        permission: Permission::Admin,
        description: "Stop orphaned instances that have no DB row",
    },
    CommandInfo {
        name: "claim",
        aliases: &[],
        usage: "claim <name>",
        example: "claim web-1",
        category: "vps",
        permission: Permission::Admin,
        description: "Take ownership of a VPS",
    },
    CommandInfo {
        name: "list-all",
        aliases: &["fleet"],
        usage: "list-all",
        example: "list-all",
        category: "vps",
        permission: Permission::Admin,
        description: "List every VPS in the fleet",
    },
    CommandInfo {
        name: "list-all-vps",
        aliases: &["all-vps"],
        usage: "list-all-vps",
        example: "list-all-vps",
        category: "vps",
        permission: Permission::Admin,
        description: "List every VPS in the fleet",
    },
    CommandInfo {
        name: "list-all-stopped",
        aliases: &["stopped-vps"],
        usage: "list-all-stopped",
        example: "list-all-stopped",
        category: "vps",
        permission: Permission::Admin,
        description: "List every stopped VPS",
    },
    CommandInfo {
        name: "list-all-running",
        aliases: &["running-vps"],
        usage: "list-all-running",
        example: "list-all-running",
        category: "vps",
        permission: Permission::Admin,
        description: "List every running VPS",
    },
    CommandInfo {
        name: "lxc-list",
        aliases: &["instances"],
        usage: "lxc-list",
        example: "lxc-list",
        category: "vps",
        permission: Permission::Admin,
        description: "List raw runtime instances",
    },
    CommandInfo {
        name: "lxc-instance-find",
        aliases: &["instance-find"],
        usage: "lxc-instance-find <term>",
        example: "lxc-instance-find web",
        category: "vps",
        permission: Permission::Admin,
        description: "Find runtime instances by name fragment",
    },
    // ---------------- access ----------------
    CommandInfo {
        name: "ssh",
        aliases: &[],
        usage: "ssh <name>",
        example: "ssh web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "Get SSH connection details (delivered by DM)",
    },
    CommandInfo {
        name: "ssh-status",
        aliases: &[],
        usage: "ssh-status <name>",
        example: "ssh-status web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "SSH service status and port",
    },
    CommandInfo {
        name: "password",
        aliases: &["passwd"],
        usage: "password <name>",
        example: "password web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "View the VPS password (delivered by DM)",
    },
    CommandInfo {
        name: "password-rotate",
        aliases: &["rotate"],
        usage: "password-rotate <name>",
        example: "password-rotate web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "Generate a new password (delivered by DM)",
    },
    CommandInfo {
        name: "ssh-add-key",
        aliases: &["add-key"],
        usage: "ssh-add-key <name> <key>",
        example: "ssh-add-key web-1 ssh-ed25519 AAAA... me@laptop",
        category: "access",
        permission: Permission::VpsUser,
        description: "Install an SSH public key",
    },
    CommandInfo {
        name: "ssh-keys",
        aliases: &["keys"],
        usage: "ssh-keys <name>",
        example: "ssh-keys web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "List installed SSH keys",
    },
    CommandInfo {
        name: "ssh-remove-key",
        aliases: &["remove-key"],
        usage: "ssh-remove-key <name> <fingerprint>",
        example: "ssh-remove-key web-1 aa:bb:..",
        category: "access",
        permission: Permission::VpsUser,
        description: "Remove an SSH key",
    },
    CommandInfo {
        name: "terminal",
        aliases: &["web-terminal"],
        usage: "terminal <name>",
        example: "terminal web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "Create a web terminal link (token by DM)",
    },
    CommandInfo {
        name: "share-terminal",
        aliases: &["shareterm"],
        usage: "share-terminal <name> <user>",
        example: "share-terminal web-1 @friend",
        category: "access",
        permission: Permission::VpsUser,
        description: "Share a terminal session with another user",
    },
    CommandInfo {
        name: "share-user",
        aliases: &[],
        usage: "share-user <name> <user>",
        example: "share-user web-1 @friend",
        category: "access",
        permission: Permission::VpsUser,
        description: "Grant full VPS access to a user",
    },
    CommandInfo {
        name: "share-ruser",
        aliases: &[],
        usage: "share-ruser <name> <user>",
        example: "share-ruser web-1 @friend",
        category: "access",
        permission: Permission::VpsUser,
        description: "Revoke a user's shared access",
    },
    CommandInfo {
        name: "whitelist",
        aliases: &[],
        usage: "whitelist <name> [user]",
        example: "whitelist web-1 @friend",
        category: "access",
        permission: Permission::VpsUser,
        description: "Manage the VPS whitelist",
    },
    CommandInfo {
        name: "pinggy",
        aliases: &["tunnel"],
        usage: "pinggy <name> [port]",
        example: "pinggy web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "Open a public tunnel to your VPS — direct on the host's public IP when configured, Pinggy fallback otherwise (SSH for Termius by default; address by DM)",
    },
    CommandInfo {
        name: "reconnect-pinggy",
        aliases: &["reconnect-tunnel"],
        usage: "reconnect-pinggy <name>",
        example: "reconnect-pinggy web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "Re-send tunnel details (fresh Pinggy address, or the same stable direct address)",
    },
    CommandInfo {
        name: "tunnel-status",
        aliases: &[],
        usage: "tunnel-status <name>",
        example: "tunnel-status web-1",
        category: "access",
        permission: Permission::VpsUser,
        description: "Show tunnel status for a VPS",
    },
    CommandInfo {
        name: "cloudflare-status",
        aliases: &["cf-status"],
        usage: "cloudflare-status",
        example: "cloudflare-status",
        category: "access",
        permission: Permission::Admin,
        description: "Cloudflared integration status",
    },
    CommandInfo {
        name: "cloudflare-fix",
        aliases: &["cf-fix"],
        usage: "cloudflare-fix",
        example: "cloudflare-fix",
        category: "access",
        permission: Permission::Admin,
        description: "Attempt to repair cloudflared",
    },
    // ---------------- network / ports ----------------
    CommandInfo {
        name: "ports",
        aliases: &[],
        usage: "ports <name>",
        example: "ports web-1",
        category: "network",
        permission: Permission::VpsUser,
        description: "List open ports of a VPS",
    },
    CommandInfo {
        name: "ports-add-user",
        aliases: &["open-port"],
        usage: "ports-add-user <name> <port> [tcp|udp]",
        example: "ports-add-user web-1 3000 tcp",
        category: "network",
        permission: Permission::Admin,
        description: "Open a port on a VPS (admin only)",
    },
    CommandInfo {
        name: "ports-remove-user",
        aliases: &["close-port"],
        usage: "ports-remove-user <name> <port> [tcp|udp]",
        example: "ports-remove-user web-1 3000 tcp",
        category: "network",
        permission: Permission::Admin,
        description: "Close a port on a VPS (admin only)",
    },
    CommandInfo {
        name: "ports-revoke",
        aliases: &[],
        usage: "ports-revoke <name> <user>",
        example: "ports-revoke web-1 @user",
        category: "network",
        permission: Permission::Admin,
        description: "Revoke all ports granted to a user",
    },
    CommandInfo {
        name: "repair-ports",
        aliases: &[],
        usage: "repair-ports <name>",
        example: "repair-ports web-1",
        category: "network",
        permission: Permission::Admin,
        description: "Recreate missing port devices",
    },
    // ---------------- os ----------------
    CommandInfo {
        name: "os-list",
        aliases: &["images"],
        usage: "os-list",
        example: "os-list",
        category: "os",
        permission: Permission::Public,
        description: "Browse supported OS images (select menu)",
    },
    // ---------------- kvm ----------------
    CommandInfo {
        name: "kvm-list",
        aliases: &["vms"],
        usage: "kvm-list",
        example: "kvm-list",
        category: "kvm",
        permission: Permission::Admin,
        description: "List KVM virtual machines",
    },
    CommandInfo {
        name: "kvm-status",
        aliases: &[],
        usage: "kvm-status <name>",
        example: "kvm-status vm-1",
        category: "kvm",
        permission: Permission::Admin,
        description: "KVM instance status",
    },
    CommandInfo {
        name: "kvm-repair",
        aliases: &[],
        usage: "kvm-repair <name>",
        example: "kvm-repair vm-1",
        category: "kvm",
        permission: Permission::Admin,
        description: "Repair a KVM instance",
    },
    CommandInfo {
        name: "kvm-selftest",
        aliases: &[],
        usage: "kvm-selftest",
        example: "kvm-selftest",
        category: "kvm",
        permission: Permission::Admin,
        description: "Verify KVM capabilities of the node",
    },
    CommandInfo {
        name: "kvm-cpu-check",
        aliases: &[],
        usage: "kvm-cpu-check",
        example: "kvm-cpu-check",
        category: "kvm",
        permission: Permission::Admin,
        description: "Check CPU virtualization support",
    },
    CommandInfo {
        name: "kvm-qga-check",
        aliases: &[],
        usage: "kvm-qga-check <name>",
        example: "kvm-qga-check vm-1",
        category: "kvm",
        permission: Permission::Admin,
        description: "Check QEMU guest agent",
    },
    CommandInfo {
        name: "kvm-network-repair",
        aliases: &[],
        usage: "kvm-network-repair <name>",
        example: "kvm-network-repair vm-1",
        category: "kvm",
        permission: Permission::Admin,
        description: "Repair KVM networking",
    },
    // ---------------- nodes ----------------
    CommandInfo {
        name: "node",
        aliases: &[],
        usage: "node add <name> <url> <api-key> | node list",
        example: "node add node-2 https://node2.example.invalid  KEY",
        category: "nodes",
        permission: Permission::Owner,
        description: "Add or list nodes",
    },
    CommandInfo {
        name: "node-check",
        aliases: &[],
        usage: "node-check <name>",
        example: "node-check node-2",
        category: "nodes",
        permission: Permission::Admin,
        description: "Probe a node now",
    },
    CommandInfo {
        name: "node-health",
        aliases: &[],
        usage: "node-health",
        example: "node-health",
        category: "nodes",
        permission: Permission::Admin,
        description: "Health summary of all nodes",
    },
    CommandInfo {
        name: "node-capacity",
        aliases: &[],
        usage: "node-capacity",
        example: "node-capacity",
        category: "nodes",
        permission: Permission::Admin,
        description: "Slot usage per node",
    },
    CommandInfo {
        name: "node-capabilities",
        aliases: &[],
        usage: "node-capabilities <name>",
        example: "node-capabilities node-2",
        category: "nodes",
        permission: Permission::Admin,
        description: "What a node supports",
    },
    CommandInfo {
        name: "node-logs",
        aliases: &[],
        usage: "node-logs <name>",
        example: "node-logs node-2",
        category: "nodes",
        permission: Permission::Admin,
        description: "Recent node events",
    },
    CommandInfo {
        name: "node-resource-health",
        aliases: &[],
        usage: "node-resource-health",
        example: "node-resource-health",
        category: "nodes",
        permission: Permission::Admin,
        description: "CPU/RAM/disk pressure per node",
    },
    CommandInfo {
        name: "node-slot-add",
        aliases: &[],
        usage: "node-slot-add <name> <count>",
        example: "node-slot-add node-2 5",
        category: "nodes",
        permission: Permission::Owner,
        description: "Increase node capacity",
    },
    CommandInfo {
        name: "node-slot-remove",
        aliases: &[],
        usage: "node-slot-remove <name> <count>",
        example: "node-slot-remove node-2 5",
        category: "nodes",
        permission: Permission::Owner,
        description: "Decrease node capacity",
    },
    // ---------------- monitoring ----------------
    CommandInfo {
        name: "dashboard",
        aliases: &["dash"],
        usage: "dashboard",
        example: "dashboard",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Live auto-refreshing dashboard card",
    },
    CommandInfo {
        name: "stats",
        aliases: &[],
        usage: "stats",
        example: "stats",
        category: "monitoring",
        permission: Permission::Public,
        description: "Fleet statistics snapshot",
    },
    CommandInfo {
        name: "serverstats",
        aliases: &[],
        usage: "serverstats",
        example: "serverstats",
        category: "monitoring",
        permission: Permission::Public,
        description: "This server's VPS statistics",
    },
    CommandInfo {
        name: "cpu-monitor",
        aliases: &[],
        usage: "cpu-monitor [name]",
        example: "cpu-monitor web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "CPU usage now",
    },
    CommandInfo {
        name: "bandwidth",
        aliases: &[],
        usage: "bandwidth <name>",
        example: "bandwidth web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Network throughput of a VPS",
    },
    CommandInfo {
        name: "uptime",
        aliases: &[],
        usage: "uptime <name>",
        example: "uptime web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Uptime of a VPS",
    },
    CommandInfo {
        name: "system-health",
        aliases: &[],
        usage: "system-health",
        example: "system-health",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Bot host system health",
    },
    CommandInfo {
        name: "usage",
        aliases: &["host-usage", "host"],
        usage: "usage",
        example: "usage",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Host machine CPU / RAM / disk usage and uptime",
    },
    CommandInfo {
        name: "resource-check",
        aliases: &[],
        usage: "resource-check [name]",
        example: "resource-check web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Threshold check with per-resource results",
    },
    CommandInfo {
        name: "thresholds",
        aliases: &[],
        usage: "thresholds",
        example: "thresholds",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Show alert thresholds",
    },
    CommandInfo {
        name: "set-threshold",
        aliases: &[],
        usage: "set-threshold <cpu> <mem> <disk>",
        example: "set-threshold 85 85 90",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Set alert thresholds",
    },
    CommandInfo {
        name: "processes",
        aliases: &["top"],
        usage: "processes <name>",
        example: "processes web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Top processes inside a VPS",
    },
    CommandInfo {
        name: "neofetch",
        aliases: &["fetch"],
        usage: "neofetch <name>",
        example: "neofetch web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Neofetch-style VPS info card",
    },
    CommandInfo {
        name: "network-test",
        aliases: &["pingtest"],
        usage: "network-test <name>",
        example: "network-test web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Run a connectivity test inside a VPS",
    },
    CommandInfo {
        name: "security-check",
        aliases: &["seccheck"],
        usage: "security-check <name>",
        example: "security-check web-1",
        category: "monitoring",
        permission: Permission::VpsUser,
        description: "Basic security posture check",
    },
    CommandInfo {
        name: "diagnostics",
        aliases: &["diag"],
        usage: "diagnostics <name>",
        example: "diagnostics web-1",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Full diagnostics bundle for a VPS",
    },
    CommandInfo {
        name: "vps-audit",
        aliases: &[],
        usage: "vps-audit <name>",
        example: "vps-audit web-1",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Audit one VPS",
    },
    CommandInfo {
        name: "vps-audit-all",
        aliases: &[],
        usage: "vps-audit-all",
        example: "vps-audit-all",
        category: "monitoring",
        permission: Permission::Admin,
        description: "Audit every VPS",
    },
    // ---------------- ai ----------------
    CommandInfo {
        name: "ai-check",
        aliases: &[],
        usage: "ai-check [name]",
        example: "ai-check web-1",
        category: "ai",
        permission: Permission::VpsUser,
        description: "AI diagnosis of one or all VPS",
    },
    CommandInfo {
        name: "ai-fix",
        aliases: &[],
        usage: "ai-fix <name>",
        example: "ai-fix web-1",
        category: "ai",
        permission: Permission::Admin,
        description: "Apply AI-suggested fixes",
    },
    CommandInfo {
        name: "ai-optimize",
        aliases: &[],
        usage: "ai-optimize <name>",
        example: "ai-optimize web-1",
        category: "ai",
        permission: Permission::Admin,
        description: "Optimization suggestions",
    },
    CommandInfo {
        name: "ai-vps",
        aliases: &[],
        usage: "ai-vps <name>",
        example: "ai-vps web-1",
        category: "ai",
        permission: Permission::VpsUser,
        description: "AI report for a VPS",
    },
    CommandInfo {
        name: "ai-fleet",
        aliases: &[],
        usage: "ai-fleet",
        example: "ai-fleet",
        category: "ai",
        permission: Permission::Admin,
        description: "AI fleet report",
    },
    CommandInfo {
        name: "ai-status",
        aliases: &[],
        usage: "ai-status",
        example: "ai-status",
        category: "ai",
        permission: Permission::Admin,
        description: "AI subsystem status and config",
    },
    CommandInfo {
        name: "ai-agent",
        aliases: &[],
        usage: "ai-agent on|off",
        example: "ai-agent on",
        category: "ai",
        permission: Permission::Owner,
        description: "Toggle the background recovery agent",
    },
    // ---------------- invites ----------------
    CommandInfo {
        name: "invite",
        aliases: &["invites"],
        usage: "invite",
        example: "invite",
        category: "invites",
        permission: Permission::Public,
        description: "Show your invite count",
    },
    CommandInfo {
        name: "invite-stats",
        aliases: &[],
        usage: "invite-stats",
        example: "invite-stats",
        category: "invites",
        permission: Permission::Admin,
        description: "Server invite leaderboard",
    },
    CommandInfo {
        name: "invite-sync",
        aliases: &[],
        usage: "invite-sync",
        example: "invite-sync",
        category: "invites",
        permission: Permission::Admin,
        description: "Rebuild invite tracking from Discord",
    },
    CommandInfo {
        name: "invite-audit",
        aliases: &[],
        usage: "invite-audit [user]",
        example: "invite-audit @user",
        category: "invites",
        permission: Permission::Admin,
        description: "Invite audit trail",
    },
    CommandInfo {
        name: "invite-rewards",
        aliases: &[],
        usage: "invite-rewards",
        example: "invite-rewards",
        category: "invites",
        permission: Permission::Public,
        description: "List invite rewards",
    },
    CommandInfo {
        name: "invite-reward-add",
        aliases: &[],
        usage: "invite-reward-add <invites> <role>",
        example: "invite-reward-add 10 @VIP",
        category: "invites",
        permission: Permission::Admin,
        description: "Add an invite reward tier",
    },
    CommandInfo {
        name: "invite-reward-edit",
        aliases: &["invite-reward-update"],
        usage: "invite-reward-edit <id> <invites> <role>",
        example: "invite-reward-edit 1 15 @VIP",
        category: "invites",
        permission: Permission::Admin,
        description: "Edit a reward tier",
    },
    CommandInfo {
        name: "invite-reward-toggle",
        aliases: &[],
        usage: "invite-reward-toggle <id>",
        example: "invite-reward-toggle 1",
        category: "invites",
        permission: Permission::Admin,
        description: "Enable/disable a reward tier",
    },
    CommandInfo {
        name: "invite-reward-remove",
        aliases: &[],
        usage: "invite-reward-remove <id>",
        example: "invite-reward-remove 1",
        category: "invites",
        permission: Permission::Admin,
        description: "Remove a reward tier",
    },
    // ---------------- plans ----------------
    CommandInfo {
        name: "plans",
        aliases: &[],
        usage: "plans",
        example: "plans",
        category: "plans",
        permission: Permission::Public,
        description: "List available plans",
    },
    CommandInfo {
        name: "plan-add",
        aliases: &[],
        usage: "plan-add <code> <cpu> <mem> <disk>",
        example: "plan-add pro 4 8192 80",
        category: "plans",
        permission: Permission::Admin,
        description: "Add a plan",
    },
    CommandInfo {
        name: "plan-remove",
        aliases: &[],
        usage: "plan-remove <code>",
        example: "plan-remove pro",
        category: "plans",
        permission: Permission::Admin,
        description: "Remove a plan",
    },
    CommandInfo {
        name: "plan-request",
        aliases: &[],
        usage: "plan-request <code> [note]",
        example: "plan-request pro gaming server",
        category: "plans",
        permission: Permission::Public,
        description: "Request a plan upgrade",
    },
    CommandInfo {
        name: "plan-requests",
        aliases: &[],
        usage: "plan-requests [open]",
        example: "plan-requests open",
        category: "plans",
        permission: Permission::Admin,
        description: "List plan requests",
    },
    CommandInfo {
        name: "plan-close",
        aliases: &[],
        usage: "plan-close <id> <approve|deny> [reason]",
        example: "plan-close 3 approve",
        category: "plans",
        permission: Permission::Admin,
        description: "Close a plan request",
    },
    // ---------------- admin ----------------
    CommandInfo {
        name: "admin-panel",
        aliases: &["panel"],
        usage: "admin-panel",
        example: "admin-panel",
        category: "admin",
        permission: Permission::Admin,
        description: "Admin control panel card",
    },
    CommandInfo {
        name: "admin-add",
        aliases: &[],
        usage: "admin-add <user>",
        example: "admin-add @user",
        category: "admin",
        permission: Permission::Owner,
        description: "Grant bot admin",
    },
    CommandInfo {
        name: "admin-remove",
        aliases: &[],
        usage: "admin-remove <user>",
        example: "admin-remove @user",
        category: "admin",
        permission: Permission::Owner,
        description: "Revoke bot admin",
    },
    CommandInfo {
        name: "admin-list",
        aliases: &["admins"],
        usage: "admin-list",
        example: "admin-list",
        category: "admin",
        permission: Permission::Admin,
        description: "List bot admins",
    },
    CommandInfo {
        name: "admin-vps-policy",
        aliases: &[],
        usage: "admin-vps-policy <user> <limit|unlimited>",
        example: "admin-vps-policy @user 5",
        category: "admin",
        permission: Permission::Admin,
        description: "Set per-user deploy policy",
    },
    CommandInfo {
        name: "permissions",
        aliases: &["perms"],
        usage: "permissions [user]",
        example: "permissions",
        category: "admin",
        permission: Permission::Public,
        description: "Explain the permission model / show a user's role",
    },
    CommandInfo {
        name: "apply-permissions",
        aliases: &[],
        usage: "apply-permissions",
        example: "apply-permissions",
        category: "admin",
        permission: Permission::Owner,
        description: "Re-sync role-based permissions",
    },
    CommandInfo {
        name: "set-status",
        aliases: &[],
        usage: "set-status <text>",
        example: "set-status managing the fleet",
        category: "admin",
        permission: Permission::Admin,
        description: "Set the bot presence status",
    },
    CommandInfo {
        name: "motd",
        aliases: &[],
        usage: "motd [text]",
        example: "motd Welcome to Auralix",
        category: "admin",
        permission: Permission::Admin,
        description: "Set or show the message of the day",
    },
    CommandInfo {
        name: "maintenance",
        aliases: &[],
        usage: "maintenance on|off [reason]",
        example: "maintenance on upgrading",
        category: "admin",
        permission: Permission::Admin,
        description: "Toggle maintenance mode",
    },
    CommandInfo {
        name: "announce",
        aliases: &[],
        usage: "announce <text>",
        example: "announce New node online",
        category: "admin",
        permission: Permission::Admin,
        description: "Post an announcement",
    },
    CommandInfo {
        name: "dm-mass",
        aliases: &[],
        usage: "dm-mass <text>",
        example: "dm-mass Maintenance tonight",
        category: "admin",
        permission: Permission::Owner,
        description: "DM all VPS owners (rate-safe)",
    },
    CommandInfo {
        name: "set-prefix",
        aliases: &[],
        usage: "set-prefix <prefix>",
        example: "set-prefix $",
        category: "admin",
        permission: Permission::Admin,
        description: "Change the command prefix for this server",
    },
    CommandInfo {
        name: "prefix",
        aliases: &[],
        usage: "prefix",
        example: "prefix",
        category: "admin",
        permission: Permission::Public,
        description: "Show the current prefix",
    },
    CommandInfo {
        name: "free-deploy",
        aliases: &[],
        usage: "free-deploy on|off",
        example: "free-deploy off",
        category: "admin",
        permission: Permission::Admin,
        description: "Toggle the free deploy switch",
    },
    // ---------------- logging ----------------
    CommandInfo {
        name: "log-channel",
        aliases: &[],
        usage: "log-channel <channel>",
        example: "log-channel #logs",
        category: "logging",
        permission: Permission::Admin,
        description: "Set the audit log channel",
    },
    CommandInfo {
        name: "log-vps",
        aliases: &[],
        usage: "log-vps <name>",
        example: "log-vps web-1",
        category: "logging",
        permission: Permission::Admin,
        description: "Show lifecycle log for a VPS",
    },
    CommandInfo {
        name: "log-node",
        aliases: &[],
        usage: "log-node <name>",
        example: "log-node node-2",
        category: "logging",
        permission: Permission::Admin,
        description: "Show events for a node",
    },
    CommandInfo {
        name: "log-config",
        aliases: &[],
        usage: "log-config",
        example: "log-config",
        category: "logging",
        permission: Permission::Admin,
        description: "Show logging configuration",
    },
    CommandInfo {
        name: "update-logs",
        aliases: &[],
        usage: "update-logs",
        example: "update-logs",
        category: "logging",
        permission: Permission::Admin,
        description: "Show recent bot update entries",
    },
    CommandInfo {
        name: "logs-test",
        aliases: &[],
        usage: "logs-test",
        example: "logs-test",
        category: "logging",
        permission: Permission::Admin,
        description: "Send a test entry to the log channel",
    },
    // ---------------- ptero ----------------
    CommandInfo {
        name: "ptero-status",
        aliases: &[],
        usage: "ptero-status",
        example: "ptero-status",
        category: "ptero",
        permission: Permission::Admin,
        description: "Pterodactyl module status (optional)",
    },
    CommandInfo {
        name: "ptero-nodes",
        aliases: &[],
        usage: "ptero-nodes",
        example: "ptero-nodes",
        category: "ptero",
        permission: Permission::Admin,
        description: "List Pterodactyl nodes",
    },
    CommandInfo {
        name: "ptero-servers",
        aliases: &[],
        usage: "ptero-servers",
        example: "ptero-servers",
        category: "ptero",
        permission: Permission::Admin,
        description: "List Pterodactyl servers",
    },
    CommandInfo {
        name: "ptero-create",
        aliases: &[],
        usage: "ptero-create <name>",
        example: "ptero-create game-1",
        category: "ptero",
        permission: Permission::Admin,
        description: "Create a Pterodactyl server",
    },
    // ---------------- misc ----------------
    CommandInfo {
        name: "status",
        aliases: &[],
        usage: "status",
        example: "status",
        category: "misc",
        permission: Permission::Public,
        description: "Bot and fleet status",
    },
    CommandInfo {
        name: "userinfo",
        aliases: &["whois"],
        usage: "userinfo [user]",
        example: "userinfo @user",
        category: "misc",
        permission: Permission::Public,
        description: "Show user info card",
    },
    CommandInfo {
        name: "runtime-info",
        aliases: &[],
        usage: "runtime-info",
        example: "runtime-info",
        category: "misc",
        permission: Permission::Admin,
        description: "Show the active runtime backend",
    },
    CommandInfo {
        name: "db-backup",
        aliases: &[],
        usage: "db-backup",
        example: "db-backup",
        category: "misc",
        permission: Permission::Owner,
        description: "Backup the SQLite database",
    },
    CommandInfo {
        name: "db-health",
        aliases: &[],
        usage: "db-health",
        example: "db-health",
        category: "misc",
        permission: Permission::Admin,
        description: "Database health report",
    },
    CommandInfo {
        name: "self-check",
        aliases: &["check"],
        usage: "self-check",
        example: "self-check",
        category: "misc",
        permission: Permission::Admin,
        description: "Run the startup self-check now",
    },
    CommandInfo {
        name: "jobs",
        aliases: &["queue"],
        usage: "jobs",
        example: "jobs",
        category: "misc",
        permission: Permission::Admin,
        description: "Show the persistent job queue",
    },
];

/// Find a command by name or alias (case-insensitive).
pub fn find(name: &str) -> Option<&'static CommandInfo> {
    let needle = name.to_ascii_lowercase();
    COMMANDS
        .iter()
        .find(|c| c.name == needle || c.aliases.iter().any(|a| *a == needle))
}

/// Suggest the closest command for an unknown input (Levenshtein based).
pub fn suggest(input: &str, max_distance: usize) -> Option<&'static CommandInfo> {
    let needle = input.to_ascii_lowercase();
    let mut best: Option<(usize, &CommandInfo)> = None;
    for c in COMMANDS {
        for candidate in std::iter::once(c.name).chain(c.aliases.iter().copied()) {
            let d = levenshtein(&needle, candidate);
            if d <= max_distance && best.map(|(bd, _)| d < bd).unwrap_or(true) {
                best = Some((d, c));
            }
        }
    }
    best.map(|(_, c)| c)
}

/// All commands in a category.
pub fn by_category(category: &str) -> Vec<&'static CommandInfo> {
    COMMANDS.iter().filter(|c| c.category == category).collect()
}

/// Categories a non-admin user is allowed to see (VPS management only).
const USER_CATEGORIES: &[&str] = &["vps", "access", "network", "os", "monitoring"];

/// Whether `cmd` is visible to a user holding `role`.
///
/// A command must be runnable by the role, and non-admins only see the
/// VPS-management categories — admins and owners see the entire catalog.
pub fn visible(cmd: &CommandInfo, role: Role) -> bool {
    if cmd.permission.min_role() > role {
        return false;
    }
    role >= Role::Admin || USER_CATEGORIES.contains(&cmd.category)
}

/// Categories visible to `role` that still contain at least one command.
pub fn visible_categories(role: Role) -> Vec<(&'static str, &'static str)> {
    CATEGORIES
        .iter()
        .copied()
        .filter(|(key, _)| role >= Role::Admin || USER_CATEGORIES.contains(key))
        .filter(|(key, _)| by_category(key).iter().any(|c| visible(c, role)))
        .collect()
}

/// Commands in `category` that are visible to `role`.
pub fn visible_by_category(category: &str, role: Role) -> Vec<&'static CommandInfo> {
    by_category(category)
        .into_iter()
        .filter(|c| visible(c, role))
        .collect()
}

/// Resolve a command name/alias only if it is visible to `role`.
pub fn find_visible(name: &str, role: Role) -> Option<&'static CommandInfo> {
    find(name).filter(|c| visible(c, role))
}

/// Resolve a category key or display name to its canonical key.
pub fn category_key(input: &str) -> Option<&'static str> {
    let needle = input.trim().to_ascii_lowercase();
    CATEGORIES
        .iter()
        .find(|(key, name)| *key == needle || name.to_ascii_lowercase() == needle)
        .map(|(key, _)| *key)
}

/// Category display name.
pub fn category_name(key: &str) -> &'static str {
    CATEGORIES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, n)| *n)
        .unwrap_or("Other")
}

/// Levenshtein edit distance (small inputs only).
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (rows, cols) = (a.len() + 1, b.len() + 1);
    let mut prev: Vec<usize> = (0..cols).collect();
    let mut cur = vec![0usize; cols];
    for i in 1..rows {
        cur[0] = i;
        for j in 1..cols {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[cols - 1]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_by_name_and_alias() {
        assert!(find("help").is_some());
        assert!(find("HELP").is_some());
        assert_eq!(find("restart").unwrap().name, "restart-vps");
        assert!(find("definitely-not-a-command").is_none());
    }

    #[test]
    fn create_replaces_deploy() {
        let create = find("create").expect("create entry");
        assert_eq!(create.name, "create");
        assert!(create.aliases.contains(&"deploy"));
        assert_eq!(find("deploy").map(|c| c.name), Some("create"));
        assert_eq!(create.usage, "create <ram_gb> <cpu> <disk_gb> [@user]");
        assert_eq!(create.permission, Permission::Admin);
    }

    #[test]
    fn manage_is_catalogued() {
        let manage = find("manage").expect("manage entry");
        assert_eq!(manage.name, "manage");
        assert_eq!(manage.permission, Permission::VpsUser);
        assert_eq!(manage.usage, "manage [vps] [@user]");
    }

    #[test]
    fn suggestions() {
        assert_eq!(suggest("hlep", 2).map(|c| c.name), Some("help"));
        assert_eq!(suggest("deploy", 2).map(|c| c.name), Some("create"));
        assert_eq!(suggest("create", 2).map(|c| c.name), Some("create"));
        assert!(suggest("zzzzzzzz", 2).is_none());
    }

    #[test]
    fn catalog_has_no_duplicates() {
        let mut names: Vec<&str> = Vec::new();
        for c in COMMANDS {
            names.push(c.name);
        }
        names.sort_unstable();
        let len = names.len();
        names.dedup();
        assert_eq!(names.len(), len, "duplicate command names in catalog");
    }

    #[test]
    fn every_category_known() {
        for c in COMMANDS {
            assert!(
                CATEGORIES.iter().any(|(k, _)| *k == c.category),
                "unknown category {} for {}",
                c.category,
                c.name
            );
        }
    }

    #[test]
    fn levenshtein_basics() {
        assert_eq!(levenshtein("", ""), 0);
        assert_eq!(levenshtein("abc", "abc"), 0);
        assert_eq!(levenshtein("abc", "abd"), 1);
        assert_eq!(levenshtein("kitten", "sitting"), 3);
    }
}
