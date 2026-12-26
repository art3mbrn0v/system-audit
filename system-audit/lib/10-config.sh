# Settings, defaults and tunables of the audit.

# The caller's locale decides whether the terminal can show Unicode glyphs; read it before
# parsing is switched to the C locale below
ORIGINAL_LOCALE="${LC_ALL:-${LC_CTYPE:-${LANG:-}}}"
# Was stdout a terminal when the audit started? (it becomes a pipe into tee later)
STDOUT_IS_TTY=false
[[ -t 1 ]] && STDOUT_IS_TTY=true

# Locale-independent parsing of tool output (ss, last, passwd -S, top, ...)
export LC_ALL=C
umask 077
# With pipefail, `producer | grep -q` reports failure whenever grep exits early and the
# producer dies of SIGPIPE. Never test such a pipeline: capture the text, then use matches().
set -o pipefail

VERSION="5.2"
# Resolve sbin tools even when sudo/su did not set a root PATH (the $PATH audit checks the original)
ORIGINAL_PATH="$PATH"
PATH="/usr/local/sbin:/usr/sbin:/sbin:${PATH}"

# --- Run modes: safe by default, the audit only READS. Every change is opt-in via a flag ---
AUTO_FIX=false
CLEAN_CACHE=false
CLEAN_HISTORY=false
AUTO_RESTART_SERVICES=false
INSTALL_MISSING_PKGS=false
UPDATE_SECURITY_DATABASES=false
FETCH_EXTERNAL_PASSWORDS=true
REFRESH_EXTERNAL_PASSWORDS=false
QUICK_MODE=false          # --quick: skip slow external scanners
OFFLINE_MODE=false        # --offline: no outbound probes (host key fetch, LAN scan)
THERMAL_TEST_SECONDS=0    # CPU load test length; 0 = off. Set by parse_args: 60 in a full
                          # run, 0 with --quick or --no-thermal-test, SECONDS from --thermal-test=
THERMAL_TEST_MODE=auto    # auto (full run; skipped on battery) | on (asked for) | off
USE_COLOR=auto            # auto | always | never (--color / --no-color, NO_COLOR)
REPORT_DIR="${AUDIT_ROOT}/reports"
ONLY_SECTIONS=""
SKIP_SECTIONS=""

# Rotation reminders: user SSH keys and account passwords older than this are reported
KEY_MAX_AGE_DAYS=365
PASSWORD_MAX_AGE_DAYS=365

# Detail lines shown per finding (terminal and report); the rest is summarized as "... N more"
MAX_DETAILS=20

# Skipped by filesystem-wide scans (world-writable, orphaned, SUID ...): pseudo filesystems and
# container / VM / sandbox storage. Their content belongs to images, sits under root-only
# directories and is full of world-writable paths that are no risk to the host.
# Patterns are find(1) -path globs; --exclude adds more.
SCAN_EXCLUDES=(
    /proc /sys /dev /run
    /var/lib/docker /var/lib/containerd /var/lib/containers
    /var/lib/lxc /var/lib/lxd /var/lib/libvirt/images
    /var/lib/flatpak /var/lib/snapd /snap
    "/home/*/.local/share/containers" "/home/*/.local/share/flatpak"
)

# Shell-history keywords that suggest a secret was typed on the command line
SENSITIVE_PATTERNS=(
    "password" "secret" "token" "passwd" "auth.db"
    "credentials" "api_key" "access_key" "private_key" "id_rsa"
    "account_info" "pass_keys" "access_keys"
)

# Public weak-password lists. Cached under the report dir as raw files + one combined,
# deduplicated dictionary; downloaded only with --refresh-dict.
EXTERNAL_PASSWORD_LIST_URLS=(
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10k-most-common.txt"
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/500-worst-passwords.txt"
    "https://raw.githubusercontent.com/berzerk0/Probable-Wordlists/master/Real-Passwords/Top12Thousand-probable-v2.txt"
)
DICT_DOWNLOAD_TIMEOUT_SEC=300   # overall download budget: 5 minutes

# Applications whose pending updates are named explicitly in the updates section
KEY_APPS=("code" "google-chrome-stable" "firefox" "firefox-esr" "docker-ce" "docker-ce-cli" "docker-cli" "kubernetes1.34-client" "clamav")

# Tools the audit runs, looked up in the pre-flight check:
#   "tool|apt package|dnf package|kind|what the audit uses it for"
# kind: base     part of every installation; reported when missing, never installed
#       scan     an audit check runs it; offered for installation when missing
#       context  only matters when the host uses it (Docker, Bluetooth ...); its checks fall
#                back to other sources or do not apply, so it is never installed
#       loadtest needed only by an opt-in test (--thermal-test); offered like a scanner when
#                that test is requested, ignored otherwise
# Package "-" means the tool does not exist in that distribution family (it is not
# looked up there); an empty package name means no package is known for it.
AUDIT_TOOLS=(
    "sudo|sudo|sudo|base|sudo rules"
    "systemctl|systemd|systemd|base|services, timers and units"
    "journalctl|systemd|systemd|base|system and kernel logs"
    "ss|iproute2|iproute|base|listening sockets"
    "ip|iproute2|iproute|base|network interfaces and routes"
    "sysctl|procps|procps-ng|base|kernel parameters"
    "ssh-keygen|openssh-client|openssh-clients|base|SSH keys and saved host keys"
    "df|coreutils|coreutils|base|disk space"
    "who|coreutils|coreutils|base|logged-in users"
    "awk|||base|text parsing"
    "grep|grep|grep|base|text search"
    "sed|sed|sed|base|text editing"
    "find|findutils|findutils|base|filesystem scans"
    "pwck|passwd|shadow-utils|base|account database consistency"
    "grpck|passwd|shadow-utils|base|group database consistency"
    "last|wtmpdb|util-linux|base|login history"
    "lsblk|util-linux|util-linux|base|block devices"
    "flock|util-linux|util-linux|base|one audit at a time"
    "dpkg-query|dpkg|-|base|installed packages"
    "apt-get|apt|-|base|package updates"
    "dnf|-|dnf|base|package updates"
    "rpm|-|rpm|base|installed packages"
    "clamscan|clamav|clamav|scan|malware scan (ClamAV)"
    "freshclam|clamav-freshclam|clamav-update|scan|ClamAV signature updates"
    "chkrootkit|chkrootkit|chkrootkit|scan|rootkit scan"
    "unhide|unhide|unhide|scan|hidden process scan"
    "lynis|lynis|lynis|scan|hardening audit (Lynis)"
    "debsums|debsums|-|scan|changed package files"
    "debsecan|debsecan|-|scan|known CVEs in installed packages"
    "needrestart|needrestart|-|scan|services still running outdated libraries"
    "nmap|nmap|nmap|scan|LAN host scan"
    "smartctl|smartmontools|smartmontools|scan|disk health (SMART)"
    "fwupdmgr|fwupd|fwupd|scan|firmware updates (LVFS)"
    "cryptsetup|cryptsetup-bin|cryptsetup|scan|disk encryption (LUKS)"
    "lsusb|usbutils|usbutils|scan|USB devices"
    "lspci|pciutils|pciutils|scan|PCI devices"
    "ssh-keyscan|openssh-client|openssh-clients|scan|live SSH host keys"
    "curl|curl|curl|scan|weak-password list download"
    "python3|python3|python3|scan|weak-password scan, firmware data"
    "openssl|openssl|openssl|scan|key and certificate checks"
    "modinfo|kmod|kmod|base|kernel module information"
    "logrotate|logrotate|logrotate|scan|log rotation check"
    "stress-ng|stress-ng|stress-ng|loadtest|CPU load for --thermal-test"
    "getcap|libcap2-bin|libcap|base|file capabilities"
    "certutil|libnss3-tools|nss-tools|context|root certificates added inside browsers"
    "flatpak|flatpak|flatpak|context|Flatpak applications"
    "snap|snapd|snapd|context|Snap packages"
    "crontab|cron|cronie|context|cron jobs"
    "mokutil|mokutil|mokutil|context|Secure Boot keys (UEFI only)"
    "nmcli|network-manager|NetworkManager|context|Wi-Fi profiles"
    "bluetoothctl|bluez|bluez|context|Bluetooth state"
    "gsettings|libglib2.0-bin|glib2|context|desktop screen lock"
    "docker|||context|Docker containers"
    "podman|podman|podman|context|Podman containers"
    "trivy|||context|code and image vulnerability scan (https://trivy.dev)"
    "wget|wget|wget|context|download fallback for curl"
    "lastb|||context|failed logins (the journal is used instead)"
    "lastlog|||context|last login per account"
    "lastlog2|||context|last login per account"
)

# --- Presentation (set by init_presentation, see lib/20-output.sh) ---
RED="" GREEN="" YELLOW="" BLUE="" CYAN="" BOLD="" DIM="" NC=""
C_OK="" C_WARN="" C_CRIT="" C_INFO="" C_SKIP=""
TERM_WIDTH=80
SPINNER_ENABLED=false

# Runtime state
declare -A TOOL_FOUND=()
declare -A AUDIT_INSTALLED_PKGS=()   # packages installed BY THIS RUN (--install)
PKG_MGR=""          # apt | dnf | empty
WORK_DIR=""         # private scratch dir, removed on exit
REPORT_FILE=""      # Markdown summary
LOG_FILE=""         # full plain-text output
FINDINGS_FILE=""    # machine-readable findings, compared with the previous run
TEE_PID=""
AUDIT_INTERRUPTED=false
