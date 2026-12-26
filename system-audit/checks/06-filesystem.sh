# Filesystem permissions, integrity and temporary directories.

# Expected permissions: "path:allowed-mode-regex:owner"
CRITICAL_FILES=(
    "/etc/passwd:^644$:root"
    "/etc/group:^644$:root"
    "/etc/shadow:^(600|640)$:root"
    "/etc/gshadow:^(600|640)$:root"
    "/etc/sudoers:^(440|400)$:root"
    "/etc/fstab:^644$:root"
    "/etc/crontab:^(600|644)$:root"
    "/boot/grub/grub.cfg:^(600|700)$:root"
    "/boot/grub2/grub.cfg:^(600|700)$:root"
    "/etc/sysctl.conf:^644$:root"
    "/etc/ssh/sshd_config:^(600|644)$:root"
)
CRITICAL_DIRS=(
    "/etc:^755$:root"
    "/etc/sudoers.d:^(750|755)$:root"
    "/etc/cron.d:^(755|700)$:root"
    "/etc/cron.daily:^(755|700)$:root"
    "/etc/cron.hourly:^(755|700)$:root"
    "/etc/cron.weekly:^(755|700)$:root"
    "/etc/cron.monthly:^(755|700)$:root"
    "/etc/pam.d:^755$:root"
    "/bin:^755$:root"
    "/sbin:^755$:root"
    "/usr/bin:^755$:root"
    "/usr/sbin:^755$:root"
    "/lib:^755$:root"
    "/lib64:^755$:root"
    "/var/log:^(755|775)$:root"
)

audit_permissions_matrix() {
    subsection "Critical System Files & Directories: Permissions and Ownership"
    local item path mode_re owner_want mode owner checked=0 bad_mode=() bad_owner=()
    for item in "${CRITICAL_FILES[@]}" "${CRITICAL_DIRS[@]}"; do
        IFS=":" read -r path mode_re owner_want <<< "$item"
        [[ -e "$path" ]] || continue
        checked=$((checked + 1))
        mode=$(file_mode "$path")
        owner=$(stat -L -c %U "$path" 2>/dev/null)
        [[ "$mode" =~ $mode_re ]] || bad_mode+=("${path}: mode ${mode} (expected ${mode_re//[\^\$()]/})")
        [[ -n "$owner" && "$owner" != "$owner_want" ]] && bad_owner+=("${path}: owner ${owner} (expected ${owner_want})")
    done
    [[ ${#bad_owner[@]} -gt 0 ]] && log_crit "Critical system files/directories NOT owned by root:" "${bad_owner[@]}"
    [[ ${#bad_mode[@]} -gt 0 ]] && log_warn "Critical system files/directories with non-standard permissions:" "${bad_mode[@]}"
    if [[ ${#bad_owner[@]} -eq 0 && ${#bad_mode[@]} -eq 0 ]]; then
        log_pass "All ${checked} critical system files and directories have the expected permissions and root ownership."
    fi

    local hk mode_hk host_keys=0 bad_keys=()
    while read -r hk; do
        host_keys=$((host_keys + 1))
        mode_hk=$(file_mode "$hk")
        [[ "$mode_hk" =~ ^(600|640)$ ]] || bad_keys+=("${hk} (mode ${mode_hk})")
    done < <(find /etc/ssh -maxdepth 1 -type f -name "ssh_host_*_key" 2>/dev/null)
    if [[ ${#bad_keys[@]} -gt 0 ]]; then
        log_crit "SSH private host keys readable by others (must be 600 or 640):" "${bad_keys[@]}"
    elif [[ "$host_keys" -gt 0 ]]; then
        log_pass "SSH private host keys (${host_keys}) are protected (600/640)."
    fi
}

audit_temp_and_home_dirs() {
    subsection "Shared Temporary Directories & Sensitive Dot-Folders"
    local tdir no_sticky=()
    for tdir in /tmp /var/tmp /dev/shm; do
        [[ -d "$tdir" && ! -k "$tdir" ]] && no_sticky+=("${tdir} (mode $(file_mode "$tdir"))")
    done
    if [[ ${#no_sticky[@]} -gt 0 ]]; then
        log_crit "Shared temporary directories WITHOUT sticky bit (users can delete each other's files):" "${no_sticky[@]}"
    else
        log_pass "Sticky bit set on /tmp, /var/tmp and /dev/shm."
    fi

    local user uid home shell dot dot_path mode loose=() loose_paths=()
    while IFS=: read -r user uid home shell; do
        for dot in .ssh .gnupg .aws .kube .docker .config/gcloud; do
            dot_path="$home/$dot"
            [[ -d "$dot_path" ]] || continue
            mode=$(file_mode "$dot_path")
            mode_has "$mode" 077 || continue
            loose+=("${dot_path} (mode ${mode}, $(stat -c %U:%G "$dot_path" 2>/dev/null))")
            loose_paths+=("$dot_path")
        done
    done < <(human_accounts)
    if [[ ${#loose[@]} -gt 0 ]]; then
        log_warn --fix "chmod 700 ${loose_paths[*]}" "Sensitive dot-folders accessible to group/others:" "${loose[@]}"
    else
        log_pass "Sensitive dot-folders (.ssh, .gnupg, .aws, .kube, .docker, gcloud) are private."
    fi
}

audit_world_writable_dirs() {
    subsection "World-Writable Directories Without Sticky Bit"
    local roots dirs no_sticky sticky_count private_count
    mapfile -t roots < <(local_fs_roots)
    dirs=$( { scan_find "${roots[@]}" -- -type d -perm -0002
              find /dev/shm -maxdepth 1 -type d -perm -0002 2>/dev/null; } | sort -u)
    private_count=$(grep -c '/systemd-private-' <<< "$dirs")
    dirs=$(grep -v '/systemd-private-' <<< "$dirs" | sed '/^$/d')

    no_sticky=$(while read -r d; do [[ -n "$d" && ! -k "$d" ]] && echo "$d (mode $(file_mode "$d"))"; done <<< "$dirs")
    sticky_count=$(( $(count_lines "$dirs") - $(count_lines "$no_sticky") ))
    note "World-writable directories with sticky bit: ${sticky_count} (+ ${private_count} systemd PrivateTmp)"
    if [[ -n "$no_sticky" ]]; then
        log_crit "World-writable directories WITHOUT sticky bit (any user can delete or replace others' files):" "$no_sticky"
    else
        log_pass "All world-writable directories on local filesystems have the sticky bit."
    fi
}

audit_package_integrity() {
    subsection "System Binary Integrity (debsums / rpm -V)"
    slow_scan "Package checksum verification" || return 0
    if have debsums; then
        # stdout = files whose checksum really differs; stderr = "missing file" notes.
        # Missing files (e.g. docker-desktop's /DEBIAN/*, Papirus icons) are NOT modifications.
        local changed missing core other
        local core_re='^/(usr/)?(bin|sbin|lib|lib64|libexec)/|^/usr/lib/|^/boot/'
        changed=$(with_spinner "debsums: verifying package checksums" debsums -c 2>"$WORK_DIR/debsums.err")
        missing=$(grep -c 'missing file' "$WORK_DIR/debsums.err" 2>/dev/null)
        core=$(grep -E "$core_re" <<< "$changed")
        other=$(grep -vE "$core_re" <<< "$changed" | sed '/^$/d')
        [[ -n "$core" ]] && log_crit "System binaries/libraries differ from their package checksums (possible tampering):" "$core"
        [[ -n "$other" ]] && log_warn "Package files modified locally (not core binaries):" "$other"
        [[ -z "$changed" ]] && log_pass "debsums: no package file differs from its checksum."
        [[ "${missing:-0}" -gt 0 ]] && log_info "debsums: ${missing} package file(s) are missing on disk (not tampering; usually removed icons or packaging quirks)."
    elif have rpm; then
        local rpm_out
        rpm_out=$(rpm -Vf /bin/ls /bin/login /usr/sbin/sshd 2>/dev/null | grep -E '^..5')
        if [[ -n "$rpm_out" ]]; then
            log_crit "Core system binaries differ from their RPM checksums:" "$rpm_out"
        else
            log_pass "RPM core binary checksums verified."
        fi
    else
        note "debsums/rpm not available for binary checksum verification."
    fi
}

audit_luks_keyfiles_in_tmp() {
    subsection "LUKS Keyfiles in Temporary Directories (/tmp, /var/tmp, /dev/shm)"
    local found=() target dev key_path kfile mode cand

    # crypttab entries whose keyfile lives in a temporary directory
    if [[ -f /etc/crypttab ]]; then
        while read -r target dev key_path _; do
            [[ -z "$target" || "$target" == \#* ]] && continue
            [[ "$key_path" =~ ^(/tmp/|/var/tmp/|/dev/shm/) ]] && found+=("crypttab: ${target} uses keyfile ${key_path}")
        done < /etc/crypttab
    fi
    # Files named like LUKS/encryption keys
    while read -r kfile; do
        mode=$(file_mode "$kfile")
        found+=("${kfile} (mode ${mode}, $(stat -c %U:%G "$kfile" 2>/dev/null))")
        if [[ "$AUTO_FIX" == true ]] && mode_has "$mode" 077; then
            chmod 600 "$kfile" 2>/dev/null && echo -e "  ${GREEN}Auto-fix: ${kfile} set to 600.${NC}"
        fi
    done < <(find /tmp /var/tmp /dev/shm -maxdepth 3 -type f \( -iname "*luks*" -o -iname "*keyfile*" -o -iname "*crypt*key*" -o -iname "*volume.key" \) 2>/dev/null)
    # Binary LUKS headers / containers
    if have cryptsetup; then
        while read -r cand; do
            cryptsetup isLuks "$cand" 2>/dev/null && found+=("${cand} (LUKS header/container)")
        done < <(find /tmp /var/tmp /dev/shm -maxdepth 2 -type f \( -name "*.img" -o -name "*.raw" -o -name "*.luks" -o -name "*.key" \) 2>/dev/null)
    fi

    if [[ ${#found[@]} -gt 0 ]]; then
        log_crit "LUKS keys or containers in temporary directories:" "${found[@]}"
    else
        log_pass "No LUKS keyfiles, containers or crypttab key references in temporary directories."
    fi
}

audit_orphaned_files() {
    subsection "Files Without Owner or Group (-nouser / -nogroup)"
    local orphans
    orphans=$(scan_find /etc /var /opt /home /tmp /usr /srv /boot -maxdepth 4 -- \( -nouser -o -nogroup \))
    if [[ -n "$orphans" ]]; then
        log_warn "Files/directories whose owner or group no longer exists ($(count_lines "$orphans")):" "$orphans"
    else
        log_pass "No files without a valid owner or group."
    fi
}

# Directories whose contents root runs, loads or trusts: services, boot files, modules, shell
# start-up files, package sources and keys, sudo, PAM, polkit, cron, udev. Only root may write
# them, and every directory above them: whoever can rename a parent can swap the whole tree.
ROOT_TRUSTED_DIRS=(
    /etc/systemd/system /etc/systemd/user /etc/systemd/system.conf.d /usr/lib/systemd/system
    /usr/lib/systemd/user /etc/init.d /etc/profile.d /etc/ld.so.conf.d /etc/modprobe.d
    /etc/modules-load.d /etc/udev/rules.d /usr/lib/udev/rules.d /etc/apt/sources.list.d
    /etc/apt/apt.conf.d /etc/apt/trusted.gpg.d /etc/apt/keyrings /etc/apt/preferences.d
    /usr/share/keyrings /etc/yum.repos.d /etc/pki/rpm-gpg /etc/security /etc/pam.d /etc/sudoers.d
    /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /etc/xdg/autostart /etc/cron.d
    /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/logrotate.d
    /etc/NetworkManager/dispatcher.d /etc/network/if-up.d /etc/default /etc/sysctl.d
    /etc/tmpfiles.d /etc/ssh/sshd_config.d /etc/dbus-1/system.d /usr/share/dbus-1/system-services
    /etc/grub.d /boot /boot/grub /usr/lib/modules /usr/local/bin /usr/local/sbin /usr/local/lib
    /etc/docker /root
)

# path_with_parents PATH...: each path and every directory above it, once
path_with_parents() {
    local p
    for p in "$@"; do
        [[ "$p" == /* ]] || continue        # only absolute paths have a parent chain
        while [[ -n "$p" && "$p" != / ]]; do
            echo "$p"
            p=${p%/*}
        done
        echo /
    done | sort -u
}

# writable_by_non_root < "uid|gid|mode|user|group|type|path" lines (from stat): "path|who" for
# each path that someone other than root can change: a non-root owner, a non-root group with
# write permission, or everyone (the sticky bit does not help: a trusted path must not be
# shared). Symlinks are skipped: nobody can rewrite a symlink in place, only replace it, which
# needs write access to its directory (checked), and their targets are checked on their own.
# Device files hold no code (masked units point to /dev/null).
writable_by_non_root() {
    awk -F'|' '
        $6 ~ /special|socket|fifo|symbolic link/ { next }
        {
            mode = $3; g = substr(mode, length(mode) - 1, 1) + 0; o = substr(mode, length(mode), 1) + 0
            who = ""
            if ($1 != 0) who = "owner " $4
            if ((g == 2 || g == 3 || g == 6 || g == 7) && $2 != 0) who = who (who ? ", " : "") "group " $5
            if (o == 2 || o == 3 || o == 6 || o == 7) who = who (who ? ", " : "") "everyone"
            if (who != "") print $7 "|" who " (mode " mode ")"
        }'
}

# stat_lines PATH...: "uid|gid|mode|user|group|type|path" (one stat call for many paths)
stat_lines() {
    [[ $# -gt 0 ]] || return 0
    printf '%s\0' "$@" | xargs -0 -r stat -c '%u|%g|%a|%U|%G|%F|%n' 2>/dev/null
}

# root_service_programs: programs that systemd system services run as root, and the absolute
# commands of root's cron jobs
root_service_programs() {
    if systemd_reachable; then
        local units prog dir
        mapfile -t units < <(systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | awk '$1 ~ /\.service$/ {print $1}')
        [[ ${#units[@]} -gt 0 ]] && systemctl show -p User -p ExecStart -p ExecStartPre -p ExecStartPost "${units[@]}" 2>/dev/null | awk '
            /^Exec/ { while (match($0, /path=[^ ;]+/)) { prog[++n] = substr($0, RSTART + 5, RLENGTH - 5); $0 = substr($0, RSTART + RLENGTH) } next }
            /^User=/ { user = substr($0, 6); next }
            /^$/ { if (user == "" || user == "root") for (i = 1; i <= n; i++) print prog[i]; n = 0; user = "" }
            END { if (user == "" || user == "root") for (i = 1; i <= n; i++) print prog[i] }' \
            | while read -r prog; do
                # A bare name is looked up in systemd's fixed search path
                if [[ "$prog" == /* ]]; then
                    echo "$prog"
                else
                    for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin; do
                        [[ -e "$dir/$prog" ]] && { echo "$dir/$prog"; break; }
                    done
                fi
            done
    fi
    # /etc/crontab and cron.d have a user field: "m h dom mon dow user command"
    awk '!/^[[:space:]]*(#|$)/ && $1 !~ /=/ && $6 == "root" && $7 ~ /^\// {print $7}' /etc/crontab /etc/cron.d/* 2>/dev/null
    return 0
}

audit_root_trusted_paths() {
    subsection "Directories and Programs Root Trusts: Who Else Can Change Them"
    if in_user_namespace; then
        note "Running in a user namespace (fake root): file owners are not real here, ownership is not checked."
        return 0
    fi
    local dirs=() d
    for d in "${ROOT_TRUSTED_DIRS[@]}"; do [[ -d "$d" ]] && dirs+=("$d"); done

    # The directories, their parents, their entries (two levels: unit drop-in folders) and
    # the targets of symlinks in them (systemctl link and enable create symlinks)
    local entries=() targets=() chain=() problems path who
    mapfile -t entries < <(find "${dirs[@]}" -mindepth 1 -maxdepth 2 \( -type f -o -type d \) \
        \( ! -uid 0 -o -perm -0002 -o \( -perm -0020 ! -gid 0 \) \) -print 2>/dev/null)
    mapfile -t targets < <(find "${dirs[@]}" -mindepth 1 -maxdepth 2 -type l -exec readlink -f {} + 2>/dev/null | sort -u)
    mapfile -t chain < <(path_with_parents "${dirs[@]}" "${targets[@]}")
    problems=$( { stat_lines "${chain[@]}"; stat_lines "${entries[@]}"; } | writable_by_non_root | sort -u)

    local progs prog_chain prog_problems
    mapfile -t progs < <(root_service_programs | sort -u)
    # Check the program, the file a symlink points to, and every directory above both
    local real=()
    [[ ${#progs[@]} -gt 0 ]] && mapfile -t real < <(readlink -f "${progs[@]}" 2>/dev/null | sort -u)
    mapfile -t prog_chain < <([[ ${#progs[@]} -gt 0 ]] && path_with_parents "${progs[@]}" "${real[@]}")
    prog_problems=$(stat_lines "${prog_chain[@]}" | writable_by_non_root | sort -u)

    local bad=() lines
    while IFS='|' read -r path who; do
        [[ -n "$path" ]] && bad+=("${path}: ${who}")
    done <<< "$problems"
    while IFS='|' read -r path who; do
        [[ -n "$path" ]] || continue
        # Name the services that run it (or sit under it)
        lines=$(printf '%s\n' "${progs[@]}" | grep -F -- "$path" | head -n 2 | paste -sd' ')
        bad+=("${path}: ${who} - root runs ${lines}")
    done <<< "$prog_problems"
    mapfile -t bad < <(printf '%s\n' "${bad[@]}" | grep . | sort -u)
    if [[ ${#bad[@]} -gt 0 ]]; then
        log_crit --fix "chown root:root <path> && chmod go-w <path>  # then find out how it changed" \
            "Paths root trusts that other users can change (any of them can become root):" "${bad[@]}"
    else
        log_pass "${#dirs[@]} trusted directories, their parents and contents, and ${#progs[@]} programs run by root services can be changed by root only."
    fi
}

audit_home_dirs() {
    subsection "Home Directories: Who Can Enter and Write"
    if in_user_namespace; then
        note "Running in a user namespace (fake root): file owners are not real here, home directories are not checked."
        return 0
    fi
    local user uid home shell mode owner group members open=() readable=() bad_owner=()
    while IFS=: read -r user uid home shell; do
        [[ -d "$home" && "$home" != / ]] || continue
        mode=$(stat -c %a "$home" 2>/dev/null)
        owner=$(stat -c %U "$home" 2>/dev/null)
        group=$(stat -c %G "$home" 2>/dev/null)
        [[ "$owner" == "$user" ]] || bad_owner+=("${home} (owner ${owner}, account ${user})")
        if mode_has "$mode" 002; then
            open+=("${home}: everyone can write (mode ${mode})")
        elif mode_has "$mode" 020; then
            # A private group (named like the user, nobody else in it) is harmless
            members=$(getent group "$group" 2>/dev/null | cut -d: -f4)
            [[ "$group" == "$user" && -z "$members" ]] || open+=("${home}: group ${group} can write (mode ${mode}${members:+, members ${members}})")
        elif mode_has "$mode" 004; then
            readable+=("${home} (mode ${mode})")
        fi
    done < <(human_accounts)
    if [[ ${#open[@]} -gt 0 ]]; then
        log_crit --fix "chmod 700 <home>" "Home directories other users can write (they can plant ~/.bashrc or SSH keys and act as the owner):" "${open[@]}"
    fi
    [[ ${#bad_owner[@]} -gt 0 ]] && log_warn --fix "chown <user>: <home>" "Home directories not owned by their account:" "${bad_owner[@]}"
    [[ ${#readable[@]} -gt 0 ]] && log_info --fix "chmod 700 <home>  # or 750; also set HOME_MODE 0700 in /etc/login.defs for new accounts" \
        "Home directories every local account (and every service user) can read:" "${readable[@]}"
    [[ ${#open[@]} -eq 0 && ${#bad_owner[@]} -eq 0 && ${#readable[@]} -eq 0 ]] && log_pass "Home directories are private to their owners."
    return 0
}

# mount_option_gaps MOUNT OPTIONS: the protective options missing on a shared temporary mount
mount_option_gaps() {
    local o missing=()
    for o in nosuid nodev; do
        [[ ",$2," == *",$o,"* ]] || missing+=("$o")
    done
    [[ ${#missing[@]} -gt 0 ]] && echo "$1: ${missing[*]} missing (options: $2)"
    return 0
}

audit_temp_mounts() {
    subsection "Mount Options of Shared Temporary Directories"
    local mnt opts gaps=() not_separate=() g
    for mnt in /tmp /var/tmp /dev/shm; do
        opts=$(findmnt -n -o OPTIONS --mountpoint "$mnt" 2>/dev/null)
        if [[ -z "$opts" ]]; then
            [[ "$mnt" != /var/tmp ]] && not_separate+=("$mnt")
            continue
        fi
        g=$(mount_option_gaps "$mnt" "$opts")
        [[ -n "$g" ]] && gaps+=("$g")
    done
    if [[ ${#gaps[@]} -gt 0 ]]; then
        log_warn --fix "add nosuid,nodev to the mount in /etc/fstab (or: systemctl edit tmp.mount), then remount" \
            "Shared temporary mounts without nosuid/nodev (a SUID program or device file dropped there works):" "${gaps[@]}"
    else
        log_pass "Separately mounted temporary directories use nosuid and nodev."
    fi
    [[ ${#not_separate[@]} -gt 0 ]] && note "Not a separate mount (shares the root filesystem, so nosuid/nodev cannot be set): ${not_separate[*]}"
    return 0
}

section_filesystem() {
    audit_permissions_matrix
    audit_root_trusted_paths
    audit_home_dirs
    audit_temp_mounts
    audit_temp_and_home_dirs
    audit_world_writable_dirs
    audit_package_integrity
    audit_luks_keyfiles_in_tmp
    audit_orphaned_files
}

register_section files "Filesystem Permissions, Integrity & Temporary Directories" section_filesystem "Filesystem"
