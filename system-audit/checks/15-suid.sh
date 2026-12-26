# SUID/SGID executables and world-writable system files.

# Capabilities that are as good as root: change user ids, bypass file permissions, load kernel
# modules, trace other processes, administer the system
FILE_CAPS_ROOT_RE='cap_setuid|cap_setgid|cap_sys_admin|cap_sys_ptrace|cap_sys_module|cap_dac_override|cap_dac_read_search|cap_chown|cap_fowner|cap_sys_rawio|cap_bpf|cap_setfcap|^=ep|=eip'
# Programs that run any code they are told to (an interpreter with a capability is a root shell)
CAP_INTERPRETERS_RE='^(python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|node|nodejs|php[0-9.]*|bash|sh|dash|zsh|lua[0-9.]*|tclsh[0-9.]*|gdb|vim?|nvim|tar|env|awk|gawk|busybox)$'

# classify_capability FILE CAPS OWNER_PACKAGE: "crit|..." (interpreter), "warn|..." (no package),
# "info|..." (package-shipped, dangerous capability) or nothing (package-shipped, harmless)
classify_capability() {
    local file=$1 caps=$2 pkg=$3
    if [[ "${file##*/}" =~ $CAP_INTERPRETERS_RE && "$caps" =~ $FILE_CAPS_ROOT_RE ]]; then
        echo "crit|${file} ${caps}"
    elif [[ -z "$pkg" ]]; then
        echo "warn|${file} ${caps}"
    elif [[ "$caps" =~ $FILE_CAPS_ROOT_RE ]]; then
        echo "info|${file} ${caps} (package ${pkg})"
    fi
    return 0
}

audit_file_capabilities() {
    subsection "File Capabilities (root powers given to single programs)"
    if ! have getcap; then
        note "getcap (libcap2-bin) is not installed: file capabilities are not checked."
        return 0
    fi
    local roots caps file cap_text kind msg crit=() warn=() info=() total=0
    mapfile -t roots < <(local_fs_roots)
    # Only executables matter: a capability takes effect when the file is run
    caps=$(scan_find "${roots[@]}" -- -type f -perm /111 | xargs -r -d '\n' getcap 2>/dev/null)
    while read -r file cap_text; do
        [[ -n "$file" ]] || continue
        total=$((total + 1))
        IFS='|' read -r kind msg <<< "$(classify_capability "$file" "$cap_text" "$(pkg_owner "$file")")"
        case "$kind" in
            crit) crit+=("$msg") ;;
            warn) warn+=("$msg") ;;
            info) info+=("$msg") ;;
        esac
    done <<< "$caps"
    [[ ${#crit[@]} -gt 0 ]] && log_crit --fix "setcap -r <file>" \
        "Interpreters or shells with root-level capabilities (any user who runs them can become root):" "${crit[@]}"
    [[ ${#warn[@]} -gt 0 ]] && log_warn --fix "setcap -r <file>  # unless you set it on purpose" \
        "Programs with capabilities that no package installed:" "${warn[@]}"
    [[ ${#info[@]} -gt 0 ]] && log_info "Package programs with powerful capabilities (expected for their job, listed for review):" "${info[@]}"
    [[ ${#crit[@]} -eq 0 && ${#warn[@]} -eq 0 ]] && log_pass "Every program with file capabilities (${total}) comes from a package."
    return 0
}

section_suid() {
    subsection "SUID/SGID Files Outside System Paths"
    local found sfile owner_pkg pkg_owned=() unowned=()
    found=$(scan_find /tmp /var/tmp /dev/shm /home /opt /var/www /srv -- -type f \( -perm -4000 -o -perm -2000 \))
    while read -r sfile; do
        [[ -n "$sfile" ]] || continue
        owner_pkg=$(pkg_owner "$sfile")
        if [[ -n "$owner_pkg" ]]; then pkg_owned+=("${sfile} (package ${owner_pkg})"); else unowned+=("$sfile"); fi
    done <<< "$found"
    [[ ${#pkg_owned[@]} -gt 0 ]] && log_info "SUID/SGID helpers shipped by packages outside /usr (expected, e.g. browser sandboxes):" "${pkg_owned[@]}"
    if [[ ${#unowned[@]} -gt 0 ]]; then
        log_crit "SUID/SGID files not owned by any package in temporary/user/web paths:" "${unowned[@]}"
    else
        log_pass "No foreign SUID/SGID files in /tmp, /dev/shm, /home, /opt, /var/www, /srv."
    fi

    subsection "SUID Binaries in System Paths (GTFOBins privilege escalation)"
    local suid_files gtfobins
    local gtfobins_re='^(find|vim|vi|bash|sh|python|python3|perl|php|awk|less|more|nmap|env|gdb|strace|tcpdump|tar|cp|mv|base64|cpulimit|docker|date|dd|flock|ionice|nice|taskset|time|timeout|watch|xargs|zip|zsh)$'
    suid_files=$(find /usr/bin /usr/sbin /bin /sbin /usr/lib /usr/libexec -type f -perm -4000 2>/dev/null | sort -u)
    echo -e "  SUID binaries in system paths: ${CYAN}$(count_lines "$suid_files")${NC}"
    gtfobins=$(while read -r sfile; do [[ -n "$sfile" && "${sfile##*/}" =~ $gtfobins_re ]] && echo "$sfile"; done <<< "$suid_files")
    if [[ -n "$gtfobins" ]]; then
        log_crit "SUID set on binaries that give a root shell (GTFOBins):" "$gtfobins"
    else
        log_pass "No GTFOBins shell-escape binary has the SUID bit."
    fi

    audit_file_capabilities

    subsection "World-Writable Files in System Directories"
    local ww_files
    ww_files=$(scan_find /etc /var /opt /usr /boot -- -type f -perm -0002)
    if [[ -n "$ww_files" ]]; then
        log_crit "World-writable files in system directories (any user can modify them):" "$ww_files"
    else
        log_pass "No world-writable files in /etc, /var, /opt, /usr, /boot."
    fi
}

register_section suid "SUID / SGID Executables & World-Writable System Files" section_suid "SUID & writable files"
