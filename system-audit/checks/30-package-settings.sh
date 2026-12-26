# Settings of installed packages: which repositories automatic updates install from, the Docker
# daemon, printing, rarely used kernel protocol modules and SSD TRIM. Each check runs only when
# its package is installed; the fix lines name the setting to add.

APT_LISTS_DIR=/var/lib/apt/lists

# --- Automatic updates: repositories unattended-upgrades installs from -----------------------

# uu_patterns DISTRO_ID CODENAME: read `apt-config dump` on stdin and print the allowed origins
# of unattended-upgrades, one "key=value,key=value" per line, with ${distro_id} and
# ${distro_codename} substituted. Allowed-Origins ("origin:archive") becomes o=,a= and o=,n=
# the way unattended-upgrades converts it.
uu_patterns() {
    awk -v id="$1" -v cn="$2" '
        function subst(s) { gsub(/\$\{distro_id\}/, id, s); gsub(/\$\{distro_codename\}/, cn, s); return s }
        /^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins):: "/ {
            v = $0; sub(/^[^"]*"/, "", v); sub(/";[[:space:]]*$/, "", v); v = subst(v)
            if (v == "") next
            if ($0 ~ /Origins-Pattern/) { print v; next }
            n = index(v, ":")
            if (n) { o = substr(v, 1, n - 1); a = substr(v, n + 1) } else { split(v, p, " "); o = p[1]; a = p[2] }
            print "o=" o ",a=" a
            print "o=" o ",n=" a
        }'
}

# apt_repo_indexes [LISTS_DIR]: one line per package index of a configured repository:
# "site|origin|label|suite|codename|notautomatic|component|Packages file"
apt_repo_indexes() {
    local dir=${1:-$APT_LISTS_DIR} rel prefix fields pkgs comp site
    for rel in "$dir"/*_InRelease "$dir"/*_Release; do
        [[ -f "$rel" ]] || continue
        prefix=${rel%InRelease}
        prefix=${prefix%Release}
        [[ "$rel" == *_Release && -f "${prefix}InRelease" ]] && continue
        fields=$(awk -F': ' '
            /^(Origin|Label|Suite|Codename|NotAutomatic):/ && !($1 in v) { v[$1] = $2 }
            /^(MD5Sum|SHA1|SHA256|SHA512):/ { exit }
            END { printf "%s|%s|%s|%s|%s", v["Origin"], v["Label"], v["Suite"], v["Codename"], v["NotAutomatic"] }' "$rel")
        site=${prefix##*/}
        site=${site%%_*}
        for pkgs in "$prefix"*_binary-*_Packages*; do
            [[ -f "$pkgs" ]] || continue
            comp=${pkgs#"$prefix"}
            comp=${comp%%_binary-*}
            printf '%s|%s|%s|%s\n' "$site" "$fields" "$comp" "$pkgs"
        done
    done
}

# uu_uncovered PATTERNS INDEXES: the index lines that no allowed origin matches. Matching
# follows unattended-upgrades: every key of a pattern must match (shell wildcards allowed).
uu_uncovered() {
    awk -F'|' '
        function trim(s) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", s); return s }
        function glob_re(g,   r, i, c) {
            r = "^"
            for (i = 1; i <= length(g); i++) {
                c = substr(g, i, 1)
                if (c == "*") r = r ".*"
                else if (c == "?") r = r "."
                else if (index("\\^$.[]|()+{}/", c)) r = r "\\" c
                else r = r c
            }
            return r "$"
        }
        function covered(   i, j, n, k, tok, key, val, v, ok) {
            for (i = 1; i <= np; i++) {
                n = split(pat[i], tok, ","); ok = 1
                for (j = 1; j <= n && ok; j++) {
                    k = index(tok[j], "=")
                    if (!k) { ok = 0; break }
                    key = trim(substr(tok[j], 1, k - 1)); val = trim(substr(tok[j], k + 1))
                    gsub(/\001/, ",", val)
                    if (key == "o" || key == "origin") v = origin
                    else if (key == "l" || key == "label") v = label
                    else if (key == "a" || key == "suite" || key == "archive") v = suite
                    else if (key == "n" || key == "codename") v = codename
                    else if (key == "c" || key == "component") v = comp
                    else if (key == "site") v = site
                    else { ok = 0; break }
                    if (v !~ glob_re(val)) ok = 0
                }
                if (ok) return 1
            }
            return 0
        }
        FNR == NR { line = $0; gsub(/\\,/, "\001", line); if (line != "") pat[++np] = line; next }
        {
            site = $1; origin = $2; label = $3; suite = $4; codename = $5; comp = $7
            if (!covered()) print
        }
    ' <(printf '%s\n' "$1") <(printf '%s\n' "$2")
}

# index_text FILE: a package index, also when APT keeps it compressed (Acquire::GzipIndexes)
index_text() {
    case "$1" in
        *_Packages) cat "$1" 2>/dev/null ;;
        *) /usr/lib/apt/apt-helper cat-file "$1" 2>/dev/null ;;
    esac
}

# installed_from_index INSTALLED NOTAUTOMATIC < PACKAGES: installed packages the index offers
# (INSTALLED: "name<TAB>version" lines). For a NotAutomatic repository (backports) only the
# packages installed in a version it carries count: the rest merely have a newer version there.
installed_from_index() {
    awk -F'\t' -v notauto="$2" '
        FNR == NR { inst[$1] = $2; next }
        /^Package: / { p = substr($0, 10) }
        /^Version: / && (p in inst) && !(p in seen) {
            if (notauto != "yes" || inst[p] == substr($0, 10)) { seen[p] = 1; print p }
        }
    ' <(printf '%s\n' "$1") -
}

# uu_pattern_for ORIGIN SUITE CODENAME: an Origins-Pattern line that allows this repository
uu_pattern_for() {
    local origin=${1//,/\\,}
    if [[ -n "$3" ]]; then echo "\"origin=${origin},codename=${3}\";"; else echo "\"origin=${origin},suite=${2}\";"; fi
}

audit_update_coverage() {
    subsection "Automatic Updates: Repositories Covered"
    [[ "$PKG_MGR" == apt ]] || { note "Checked for APT (unattended-upgrades) only."; return 0; }
    if ! pkg_installed unattended-upgrades; then
        note "unattended-upgrades is not installed (see the Updates section)."
        return 0
    fi
    local distro_id codename patterns indexes uncovered installed
    distro_id=$(. /etc/os-release 2>/dev/null; echo "${ID:-}")
    codename=$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")
    patterns=$(apt-config dump 2>/dev/null | uu_patterns "${distro_id^}" "$codename")
    indexes=$(apt_repo_indexes)
    [[ -n "$indexes" ]] || { note "No APT package indexes found (run apt update)."; return 0; }
    uncovered=$(uu_uncovered "$patterns" "$indexes")
    installed=$(dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\n' 2>/dev/null | awk -F'\t' '$1 ~ /^ii/ {print $2 "\t" $3}')

    local site origin label suite codename_r notauto comp file pkgs repo
    declare -A repo_pkgs=() repo_fix=()
    while IFS='|' read -r site origin label suite codename_r notauto comp file; do
        [[ -n "$file" ]] || continue
        pkgs=$(index_text "$file" | installed_from_index "$installed" "$notauto")
        [[ -n "$pkgs" ]] || continue
        repo="${site} ${codename_r:-$suite} (origin \"${origin:-none}\")"
        repo_pkgs[$repo]+="${pkgs}"$'\n'
        repo_fix[$repo]=$(uu_pattern_for "$origin" "$suite" "$codename_r")
    done <<< "$uncovered"

    if [[ ${#repo_pkgs[@]} -eq 0 ]]; then
        log_pass "Automatic updates cover every repository that installed packages come from."
        return 0
    fi
    local lines=() fixes=() names count
    for repo in "${!repo_pkgs[@]}"; do
        names=$(sort -u <<< "${repo_pkgs[$repo]}" | grep .)
        count=$(count_lines "$names")
        lines+=("${repo}: ${count} package(s), e.g. $(head -n 4 <<< "$names" | paste -sd' ')")
        fixes+=("${repo_fix[$repo]}")
    done
    mapfile -t lines < <(printf '%s\n' "${lines[@]}" | LC_ALL=C sort)
    log_info --fix "add to /etc/apt/apt.conf.d/51unattended-upgrades-local: Unattended-Upgrade::Origins-Pattern { $(printf '%s\n' "${fixes[@]}" | LC_ALL=C sort -u | paste -sd' ') };" \
        "Automatic updates never install from these repositories; their packages are updated only by hand (browsers and container engines get urgent security fixes this way):" \
        "${lines[@]}"
}

# --- Docker daemon ----------------------------------------------------------------------------

# docker_daemon_settings FILE: "log-driver|max-size|no-new-privileges|live-restore" from
# daemon.json (Docker's defaults when the file is missing), or "ERROR" for invalid JSON
docker_daemon_settings() {
    python3 -I - "$1" <<'PY' 2>/dev/null
import json, sys
try:
    with open(sys.argv[1]) as f:
        cfg = json.load(f)
except FileNotFoundError:
    cfg = {}
except (OSError, ValueError):
    print("ERROR")
    sys.exit(0)
if not isinstance(cfg, dict):
    print("ERROR")
    sys.exit(0)
opts = cfg.get("log-opts") or {}
print("%s|%s|%s|%s" % (cfg.get("log-driver", "json-file"), opts.get("max-size", ""),
                       str(cfg.get("no-new-privileges", False)).lower(),
                       str(cfg.get("live-restore", False)).lower()))
PY
}

audit_docker_daemon() {
    have dockerd || return 0
    subsection "Docker Daemon Settings (/etc/docker/daemon.json)"
    if ! have python3; then
        note "python3 not found - daemon.json cannot be read."
        return 0
    fi
    local conf=/etc/docker/daemon.json settings driver max_size nnp live
    settings=$(docker_daemon_settings "$conf")
    if [[ "$settings" == ERROR ]]; then
        log_warn --fix "python3 -m json.tool ${conf}" "${conf} is not valid JSON: dockerd refuses to start with it."
        return 0
    fi
    IFS='|' read -r driver max_size nnp live <<< "$settings"

    if [[ "$driver" == json-file && -z "$max_size" ]]; then
        # Container logs live next to the containers; root can measure them
        local biggest total
        biggest=$(find /var/lib/docker/containers -maxdepth 2 -name '*-json.log' -printf '%s %p\n' 2>/dev/null | sort -rn | head -n 3)
        total=$(awk '{s += $1} END {print s + 0}' <<< "$biggest")
        # Name the containers: the folder name is the full container ID
        local details=() names="" id name
        [[ -n "$biggest" ]] && have docker && names=$(timeout 10 docker ps -a --no-trunc --format '{{.ID}} {{.Names}}' 2>/dev/null)
        while read -r size path; do
            [[ -n "$path" ]] || continue
            id=${path%/*}; id=${id##*/}
            name=$(awk -v id="$id" '$1 == id {print $2; exit}' <<< "$names")
            details+=("$(human_size "$size")  ${name:+container ${name}: }${path}")
        done <<< "$biggest"
        local msg="Container logs are never rotated (log driver json-file without max-size): a chatty container fills the disk. Applies to containers created after the change."
        local fix='add to daemon.json: "log-opts": {"max-size": "10m", "max-file": "3"}, then systemctl restart docker and recreate the containers'
        if [[ "$total" -gt 1073741824 ]]; then
            log_warn --fix "$fix" "$msg" "${details[@]}"
        else
            log_info --fix "$fix" "$msg" "${details[@]}"
        fi
    else
        log_pass "Container logs are rotated (log driver ${driver}${max_size:+, max-size ${max_size}})."
    fi

    local missing=()
    [[ "$nnp" == true ]] || missing+=("\"no-new-privileges\": true  (processes in containers cannot gain rights through setuid programs; images that use sudo inside stop working)")
    [[ "$live" == true ]] || missing+=("\"live-restore\": true  (containers keep running while dockerd restarts or is upgraded)")
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_info --fix "add the settings to ${conf}, then systemctl restart docker" "Recommended Docker daemon settings that are not set:" "${missing[@]}"
    else
        log_pass "Docker daemon runs with no-new-privileges and live-restore."
    fi
}

# --- Printing -----------------------------------------------------------------------------------

# cups_network_listeners CUPSD_CONF: Listen / Port lines that accept connections from the network
cups_network_listeners() {
    awk 'tolower($1) == "port" || (tolower($1) == "listen" && $2 !~ /^(localhost|127\.|\[::1\]|\/)/) {print $1 " " $2}' "$1" 2>/dev/null
}

audit_printing() {
    [[ -f /etc/cups/cupsd.conf || -f /etc/cups/cups-browsed.conf ]] || return 0
    subsection "Printing (CUPS / cups-browsed)"
    # cups-browsed bound to UDP 631 takes printer announcements from anyone on the network;
    # in 2024 that was the entry point of a remote code execution chain (CVE-2024-47176)
    if matches '[:.]631[[:space:]]' "$(ss -ulnH 2>/dev/null)"; then
        log_warn --fix "set 'BrowseRemoteProtocols dnssd' (or 'none') in /etc/cups/cups-browsed.conf, then systemctl restart cups-browsed" \
            "cups-browsed listens on UDP 631 and accepts printer announcements from the network (CVE-2024-47176 chain)."
    else
        log_pass "No printer announcements are accepted on UDP 631 (cups-browsed uses DNS-SD only or is off)."
    fi
    local listeners
    listeners=$(cups_network_listeners /etc/cups/cupsd.conf)
    if [[ -n "$listeners" ]]; then
        log_info --fix "use 'Listen localhost:631' in /etc/cups/cupsd.conf unless printers are shared" \
            "CUPS accepts connections from the network:" "$listeners"
    elif [[ -f /etc/cups/cupsd.conf ]]; then
        log_pass "CUPS accepts connections from this machine only."
    fi
}

# --- Kernel modules of rarely used network protocols -----------------------------------------

# Protocol modules that any program can make the kernel load by opening a socket. Few desktops
# use them, and they had privilege-escalation and remote bugs (DCCP CVE-2017-6074,
# RDS CVE-2019-11815, TIPC CVE-2021-43267).
RARE_NET_MODULES=(dccp sctp rds tipc)

# module_available MODULE: a loadable module for the running kernel (not built in)
module_available() {
    local path
    path=$(modinfo -n "$1" 2>/dev/null) || return 1
    [[ -n "$path" && "$path" != "(builtin)" ]]
}

# rare_modules_enabled MODPROBE_CONF_TEXT: the RARE_NET_MODULES that exist and are not disabled
# ("install MOD /bin/false" or "blacklist MOD")
rare_modules_enabled() {
    local mod
    for mod in "${RARE_NET_MODULES[@]}"; do
        matches "^[[:space:]]*(install[[:space:]]+${mod}[[:space:]]+/(usr/)?bin/(false|true)|blacklist[[:space:]]+${mod})([[:space:]]|$)" "$1" && continue
        module_available "$mod" || continue
        echo "$mod"
    done
}

audit_rare_protocols() {
    subsection "Rarely Used Network Protocol Modules"
    have modinfo || { note "modinfo not found - kernel modules are not checked."; return 0; }
    local conf mods=() mod
    conf=$(cat /etc/modprobe.d/*.conf /run/modprobe.d/*.conf /usr/lib/modprobe.d/*.conf /lib/modprobe.d/*.conf 2>/dev/null)
    mapfile -t mods < <(rare_modules_enabled "$conf")
    if [[ ${#mods[@]} -eq 0 ]]; then
        log_pass "DCCP, SCTP, RDS and TIPC cannot be loaded on demand (disabled or not built)."
        return 0
    fi
    local shown=()
    for mod in "${mods[@]}"; do
        if [[ -d "/sys/module/${mod}" ]]; then shown+=("${mod} (loaded now - something uses it)"); else shown+=("$mod"); fi
    done
    log_info --fix "printf 'install %s /bin/false\\n' ${mods[*]} > /etc/modprobe.d/disable-rare-network-protocols.conf" \
        "Rarely used protocol modules can be loaded by any program (past kernel bugs in them gave root access):" "${shown[@]}"
}

# --- SSD TRIM -------------------------------------------------------------------------------------

# crypttab_without_discard CRYPTTAB: names of encrypted volumes without the discard option
crypttab_without_discard() {
    awk '!/^[[:space:]]*(#|$)/ && $4 !~ /(^|,)discard(,|$)/ {print $1}' "$1" 2>/dev/null
}

audit_ssd_trim() {
    subsection "SSD TRIM (free-block hints that keep SSDs fast)"
    local ssds
    ssds=$(lsblk -dno NAME,ROTA,RM,TYPE 2>/dev/null | awk '$2 == 0 && $3 == 0 && $4 == "disk" && $1 !~ /^(zram|loop|mmcblk)/ {print $1}')
    [[ -n "$ssds" ]] || { note "No internal SSD found."; return 0; }
    if ! systemd_reachable; then
        log_skip "systemd is not reachable: fstrim.timer cannot be checked."
    elif [[ "$(systemctl is-enabled fstrim.timer 2>/dev/null)" == enabled ]]; then
        log_pass "fstrim.timer is enabled: free blocks are reported to the SSD weekly ($(paste -sd' ' <<< "$ssds"))."
    else
        log_info --fix "systemctl enable --now fstrim.timer" "fstrim.timer is not enabled: the SSD slows down as it fills ($(paste -sd' ' <<< "$ssds"))."
    fi
    local no_discard
    no_discard=$(crypttab_without_discard /etc/crypttab)
    [[ -n "$no_discard" ]] && log_info --fix "add 'discard' to the options in /etc/crypttab, then update-initramfs -u" \
        "Encrypted volumes without 'discard': TRIM stops at the encryption layer (enabling it reveals which blocks are free, which most setups accept):" "$no_discard"
    return 0
}

section_package_settings() {
    audit_update_coverage
    audit_docker_daemon
    audit_printing
    audit_rare_protocols
    audit_ssd_trim
}

register_section pkgconf "Package Settings: Automatic Updates, Docker, Printing, Kernel Modules & SSD TRIM" section_package_settings "Package settings"
