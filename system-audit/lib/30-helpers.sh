# Generic helpers used by the checks.

# have TOOL: available on this system (pre-flight result if the tool was checked there)
have() {
    if [[ -n "${TOOL_FOUND[$1]+set}" ]]; then
        [[ "${TOOL_FOUND[$1]}" -eq 1 ]]
    else
        command -v "$1" &>/dev/null
    fi
}

# matches REGEX TEXT: extended-regex match on captured text (safe under pipefail)
matches() { grep -qE -- "$1" <<< "$2"; }

# count_lines TEXT: number of non-empty lines
count_lines() { grep -c . <<< "$1"; }

unit_active() { systemctl is-active --quiet "$1" 2>/dev/null; }
unit_exists() { [[ -n "$(systemctl list-unit-files --no-legend "$1" 2>/dev/null)" ]]; }
# systemd_reachable: systemctl can talk to the system manager (not in a container, chroot or
# user namespace); without it "inactive" answers mean nothing
systemd_reachable() {
    [[ -n "${SYSTEMD_REACHABLE:-}" ]] || { systemctl show-environment &>/dev/null && SYSTEMD_REACHABLE=yes || SYSTEMD_REACHABLE=no; }
    [[ "$SYSTEMD_REACHABLE" == yes ]]
}

file_mode() { stat -L -c %a "$1" 2>/dev/null; }
# mode_has MODE BITS: any of the octal BITS is set in MODE (mode_has 755 022 -> group/other writable?)
mode_has() { [[ "$1" =~ ^[0-7]+$ ]] && (( 8#$1 & 8#$2 )); }
human_size() { numfmt --to=iec-i --suffix=B "$1" 2>/dev/null || echo "$(( $1 / 1048576 ))MiB"; }

# Home directory of the user who ran sudo (empty when started as root directly)
invoking_home() { [[ -n "${SUDO_USER:-}" ]] && getent passwd "$SUDO_USER" | cut -d: -f6; }

# Account lists as "name:uid:home:shell" lines (passwd fields never contain ':')
all_accounts()   { awk -F: '{print $1":"$3":"$6":"$7}' /etc/passwd; }
# root and regular users (UID >= 1000, without 'nobody')
# human_accounts: "user:uid:home:shell" for root and people (UID_MIN..UID_MAX of login.defs;
# Debian gives package accounts such as libvirt-qemu numbers from 60001 to 64999)
human_accounts() {
    local min max
    min=$(awk '$1 == "UID_MIN" {print $2; exit}' /etc/login.defs 2>/dev/null)
    max=$(awk '$1 == "UID_MAX" {print $2; exit}' /etc/login.defs 2>/dev/null)
    awk -F: -v min="${min:-1000}" -v max="${max:-60000}" \
        '$3 == 0 || ($3 >= min && $3 <= max) {print $1":"$3":"$6":"$7}' /etc/passwd
}
# in_user_namespace: running as a mapped root (unshare -r, rootless containers), where files of
# the real root show up as owned by "nobody" and ownership checks would all fail
in_user_namespace() {
    [[ "$(awk '{print $1, $2, $3; exit}' /proc/self/uid_map 2>/dev/null)" != "0 0 4294967295" ]]
}
has_login_shell() { [[ ! "$1" =~ (nologin|false|sync|halt|shutdown|null)$ ]]; }
user_is_admin() {
    local groups_re=' (sudo|wheel|admin) '
    [[ " $(id -nG "$1" 2>/dev/null) " =~ $groups_re ]]
}

root_on_luks() {
    local src
    src=$(findmnt -n -o SOURCE / 2>/dev/null)
    [[ -n "$src" ]] && matches '^crypt$' "$(lsblk -s -n -o TYPE "$src" 2>/dev/null)"
}

# The root filesystem plus the usual separate mounts: with -xdev each is walked exactly once
local_fs_roots() {
    local mp
    echo /
    for mp in /home /var /opt /srv /usr /boot /tmp; do
        mountpoint -q "$mp" 2>/dev/null && echo "$mp"
    done
}

# scan_find ROOT... [GLOBAL-OPTION...] -- TEST...: find on local filesystems that skips
# SCAN_EXCLUDES (pseudo filesystems, container/VM storage) and prints the matches.
#   scan_find /etc /var -maxdepth 4 -- \( -nouser -o -nogroup \)
scan_find() {
    local roots=() opts=() prune=() pattern
    while [[ $# -gt 0 && "$1" != "--" ]]; do
        if [[ "$1" == -* ]]; then opts+=("$1"); else roots+=("$1"); fi
        # option values (e.g. the 4 of -maxdepth 4) follow their option
        if [[ "$1" == -maxdepth || "$1" == -mindepth ]]; then opts+=("$2"); shift; fi
        shift
    done
    shift
    for pattern in "${SCAN_EXCLUDES[@]}"; do
        prune+=(-path "$pattern" -o)
    done
    unset 'prune[${#prune[@]}-1]'
    find "${roots[@]}" "${opts[@]}" -xdev \( "${prune[@]}" \) -prune -o \( "$@" \) -print 2>/dev/null
}

# slow_scan NAME: false (with a note) in --quick mode, which skips the slow external scanners
slow_scan() {
    [[ "$QUICK_MODE" == true ]] || return 0
    log_skip "${1}: skipped (--quick)."
    return 1
}

# fetch_url URL DEST TIMEOUT_SEC: download with curl or wget into DEST (atomic)
fetch_url() {
    local url=$1 dest=$2 timeout=$3
    if have curl; then
        curl -sL --max-time "$timeout" -o "${dest}.tmp" "$url" 2>/dev/null
    else
        wget -q --timeout="$timeout" -O "${dest}.tmp" "$url" 2>/dev/null
    fi
    if [[ $? -eq 0 && -s "${dest}.tmp" ]]; then
        mv -f "${dest}.tmp" "$dest"
    else
        rm -f "${dest}.tmp"
        return 1
    fi
}

# remote_size URL: Content-Length reported by the server (empty if unknown)
remote_size() {
    if have curl; then
        curl -sIL --max-time 20 "$1" 2>/dev/null | grep -i '^Content-Length:' | tail -n 1 | tr -dc '0-9'
    else
        wget --spider -S --timeout=20 "$1" 2>&1 | grep -i 'Content-Length' | tail -n 1 | tr -dc '0-9'
    fi
}

restart_service() {   # restart_service UNIT [REASON]
    local service="$1" reason="${2:-auto-remediation}"
    if [[ "$AUTO_RESTART_SERVICES" != true ]]; then
        log_skip "Service restart skipped for '${service}' (use --restart-services)."
        return 0
    fi
    # Never restart units that would tear down the running desktop session / network
    case "$service" in
        gdm*|lightdm*|sddm*|display-manager*|systemd-logind*|dbus*|user@*|user-runtime-dir@*|getty@*|NetworkManager*|wpa_supplicant*)
            log_skip "'${service}' not restarted automatically (would disrupt the active session) - reboot or restart it manually."
            return 0
            ;;
    esac
    echo -n "Restarting service '${service}' (${reason})... "
    if systemctl restart "$service" 2>/dev/null; then
        log_pass "Service '${service}' restarted successfully."
    else
        log_warn "Failed to restart service '${service}'."
        return 1
    fi
}

# promisc_interfaces: "NAME capture|bridge-port" for every interface in promiscuous mode.
# Uses the promiscuity COUNTER (ip -d): packet sniffers (tcpdump, libpcap) raise it without
# setting the PROMISC flag that plain 'ip link' shows. Bridge ports (VM taps, container veths)
# need promiscuous mode to forward traffic, so they are labeled separately.
promisc_interfaces() {
    local name count
    while read -r name count; do
        [[ "$count" =~ ^[0-9]+$ && "$count" -gt 0 ]] || continue
        if [[ -e "/sys/class/net/${name}/brport" ]]; then echo "${name} bridge-port"; else echo "${name} capture"; fi
    done < <(ip -d -o link show 2>/dev/null \
        | awk '{n = $2; sub(/:$/, "", n); sub(/@.*/, "", n); for (i = 3; i < NF; i++) if ($i == "promiscuity") print n, $(i + 1)}')
}

# Background jobs: slow scanners started before the sections and collected later, so the
# other checks run meanwhile. Output goes to $WORK_DIR; on_exit stops what is still running.
declare -A BG_PIDS=() BG_STARTED=()
bg_start() {   # bg_start NAME CMD...
    local name=$1
    shift
    nice -n 10 "$@" > "$WORK_DIR/bg-${name}.out" 2> "$WORK_DIR/bg-${name}.err" < /dev/null &
    BG_PIDS[$name]=$!
    BG_STARTED[$name]=$SECONDS
}
bg_running() { [[ -n "${BG_PIDS[$1]:-}" ]]; }
# bg_wait NAME: wait for the job to finish and return its exit code. Must run in the main
# shell, not in $(...): a subshell is not the job's parent and its 'wait' returns at once.
bg_wait() {
    local name=$1 pid rc
    bg_running "$name" || return 127
    pid=${BG_PIDS[$name]}
    if kill -0 "$pid" 2>/dev/null; then
        note "${name} has been running in the background for $(format_duration $(( SECONDS - BG_STARTED[$name] )))."
    fi
    with_spinner "Waiting for ${name}" wait "$pid" 2>/dev/null
    rc=$?
    unset 'BG_PIDS[$name]'
    return "$rc"
}
bg_output() { cat "$WORK_DIR/bg-${1}.out" 2>/dev/null; }
bg_errors() { cat "$WORK_DIR/bg-${1}.err" 2>/dev/null; }
# leftover_processes PS_TEXT ROOT_PID "KEEP_PIDS": descendants of ROOT_PID in
# `ps -eo pid=,ppid=,stat=,args=` text that still run ("pid args"), except the subtrees of
# KEEP_PIDS (background jobs, the log writer), zombies and the ps that took the snapshot
leftover_processes() {
    awk -v root="$2" -v keep=" $3 " '
        {
            pid = $1; parent[pid] = $2; stat[pid] = $3; order[++n] = pid
            a = $0; for (i = 1; i <= 3; i++) sub(/^[ \t]*[^ \t]+/, "", a); sub(/^[ \t]+/, "", a); args[pid] = a
        }
        END {
            for (i = 1; i <= n; i++) {
                p = order[i]
                if (p == root || stat[p] ~ /^Z/ || args[p] ~ /^ps -eo pid=,ppid=,stat=,args=/) continue
                owned = 0
                for (q = p; q != "" && q + 0 > 1; q = parent[q]) {
                    if (index(keep, " " q " ")) break
                    if (parent[q] == root) { owned = 1; break }
                }
                if (owned) print p " " args[p]
            }
        }' <<< "$1"
}

bg_stop_all() {
    local pid
    for pid in "${BG_PIDS[@]}"; do
        kill "$pid" 2>/dev/null
    done
}

# nft_filters_input RULESET: the nftables ruleset filters inbound traffic - a chain on the
# input hook with a drop policy or with drop/reject rules. Docker and libvirt add tables of
# their own, which do NOT filter what reaches the host.
nft_filters_input() {
    awk '
        /^[[:space:]]*chain [^ ]+ \{/ { in_chain = 1; input = 0; next }
        in_chain && /hook input/      { input = 1; if (/policy drop/) found = 1; next }
        in_chain && /^[[:space:]]*\}/ { in_chain = 0; input = 0; next }
        in_chain && input && /(^|[[:space:]])(drop|reject)([[:space:];]|$)/ { found = 1 }
        END { exit !found }' <<< "$1"
}

# A host firewall that filters inbound traffic and that users rely on (ufw / firewalld)
host_firewall_frontend() {
    if have ufw && matches '^Status: active' "$(ufw status 2>/dev/null)"; then
        echo ufw
    elif have firewall-cmd && [[ "$(firewall-cmd --state 2>/dev/null)" == running ]]; then
        echo firewalld
    fi
}

# socket_scope ADDRESS PORT BRIDGE_IFACES BRIDGE_IPS: who can reach a listening socket
#   Localhost | Link-local | Multicast | VM-bridge | Public
socket_scope() {
    local addr=$1 port=$2 bridge_ifaces=$3 bridge_ips=$4 bare
    bare=$(tr -d '[]' <<< "${addr%%\%*}")
    if [[ "$bare" =~ ^127\. || "$bare" == "::1" ]]; then
        echo Localhost
    elif [[ "$bare" =~ ^(22[4-9]|23[0-9])\. || "$bare" =~ ^[fF][fF][0-9a-fA-F]{2}: ]]; then
        echo Multicast   # group membership for receiving (mDNS, SSDP), not a reachable service
    elif [[ "$addr" == *%* || "$bare" =~ ^[fF][eE]80: ]] && [[ "$port" =~ ^(546|68)$ ]]; then
        echo Link-local  # DHCP client
    elif { [[ "$addr" == *%* ]] && grep -qxF "${addr##*%}" <<< "$bridge_ifaces"; } \
         || { [[ -n "$bridge_ips" ]] && grep -qxF "$bare" <<< "$bridge_ips"; }; then
        echo VM-bridge
    else
        echo Public
    fi
}

# is_removable_device NAME: a USB drive, SD card or other removable disk, or a partition on one
# (sdb, sdb1, mmcblk0p1, mmc0 ...). SD cards report RM=0, so MMC devices are told apart by
# their type: "SD" is a card, "MMC" is soldered-in eMMC storage (cheap laptops boot from it).
is_removable_device() {
    local name=${1#/dev/} parent info
    [[ -n "$name" ]] || return 1
    parent=$(lsblk -ndo PKNAME "/dev/$name" 2>/dev/null)
    [[ -n "$parent" ]] && name=$parent
    if [[ "$name" == mmc* ]]; then
        [[ "$(cat "/sys/block/${name}/device/type" 2>/dev/null)" != MMC ]]
        return
    fi
    info=$(lsblk -dno TRAN,RM "/dev/$name" 2>/dev/null)
    [[ "$info" == usb* || "$info" =~ [[:space:]]1$ ]]
}

# Mount points of removable or external media (USB, SD cards, /media, /run/media, /mnt)
is_external_mount() { [[ "$1" =~ ^/(media|run/media|mnt)(/|$) ]]; }

# newest_installed_kernel: highest kernel release that has an image in /boot
newest_installed_kernel() {
    find /boot -maxdepth 1 -name 'vmlinuz-*' -printf '%f\n' 2>/dev/null | sed 's/^vmlinuz-//' \
        | grep -vE 'rescue|\.old$' | sort -V | tail -n 1
}

# user_gsettings USER HOME SCHEMA KEY: a desktop setting of USER. dconf reads its database
# file directly, so no session bus is needed.
user_gsettings() {
    local user=$1 home=$2
    shift 2
    if [[ "$(id -un)" == "$user" ]]; then
        env -u DBUS_SESSION_BUS_ADDRESS HOME="$home" gsettings get "$@" 2>/dev/null
    elif have runuser; then
        runuser -u "$user" -- env -u DBUS_SESSION_BUS_ADDRESS HOME="$home" XDG_CONFIG_HOME="$home/.config" \
            gsettings get "$@" 2>/dev/null
    fi
}
