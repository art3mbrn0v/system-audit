# Package repositories, kernel packages, recommended security tools, held packages.

# apt_repo_entries FILE...: "URL|yes|FILE" or "URL|no|FILE" per enabled APT repository: does the entry
# pin its signing key with signed-by / Signed-By? (one-line .list and deb822 .sources formats)
apt_repo_entries() {
    awk '
        function flush(   n, i, u) {
            if (uris != "" && !disabled) {
                n = split(uris, u, /[[:space:]]+/)
                for (i = 1; i <= n; i++) if (u[i] != "") print u[i] "|" (signed == "yes" ? "yes" : "no") "|" file
            }
            uris = ""; signed = "no"; disabled = 0
        }
        FNR == 1 { flush(); deb822 = (FILENAME ~ /\.sources$/); file = FILENAME }
        !deb822 {
            if ($0 ~ /^[[:space:]]*deb(-src)?[[:space:]]/ && match($0, /(https?|ftp):\/\/[^] ]+/))
                print substr($0, RSTART, RLENGTH) "|" ($0 ~ /signed-by=[^] ]/ ? "yes" : "no") "|" FILENAME
            next
        }
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { flush(); next }
        # An inline key follows an empty "Signed-By:" as indented continuation lines
        /^[[:space:]]+[^[:space:]]/ { if (signed == "pending") signed = "yes"; next }
        {
            key = tolower($0); sub(/:.*/, "", key); val = $0; sub(/^[^:]*:[[:space:]]*/, "", val)
            if (key == "uris") uris = val
            else if (key == "signed-by") signed = (val != "") ? "yes" : "pending"
            else if (key == "enabled" && tolower(val) == "no") disabled = 1
        }
        END { flush() }
    ' "$@" 2>/dev/null | sort -u
}

# APT keys that verify EVERY repository: the legacy keyring and unowned files in trusted.gpg.d.
# A vendor key placed there can sign packages that replace Debian's own.
audit_apt_trust() {
    local files=("$@") global=() f url signed source unsigned=()
    [[ -s /etc/apt/trusted.gpg ]] && global+=("/etc/apt/trusted.gpg (legacy apt-key keyring)")
    for f in /etc/apt/trusted.gpg.d/*; do
        [[ -f "$f" ]] || continue
        [[ -n "$(pkg_owner "$f")" ]] || global+=("$f (not from a package)")
    done
    while IFS='|' read -r url signed source; do
        [[ -n "$url" && "$signed" == no ]] && unsigned+=("${url} (${source})")
    done < <(apt_repo_entries "${files[@]}")
    if [[ ${#global[@]} -gt 0 ]]; then
        log_warn --fix "move each vendor key to /etc/apt/keyrings/ and reference it with Signed-By in that vendor's .sources file" \
            "APT keys trusted for every repository (a vendor key here can sign replacements for Debian packages):" "${global[@]}"
    else
        log_pass "No vendor keys in the global APT keyring: each key verifies only its own repository."
    fi
    [[ ${#unsigned[@]} -gt 0 ]] && log_info "Repositories without Signed-By (checked against every trusted key; add the matching keyring path):" "${unsigned[@]}"
}

audit_repositories() {
    subsection "Package Repositories (Official vs Third-Party)"
    local urls official=() third_party=() url domain
    case "$PKG_MGR" in
        apt)
            local files=()
            [[ -f /etc/apt/sources.list ]] && files+=(/etc/apt/sources.list)
            mapfile -t -O "${#files[@]}" files < <(find /etc/apt/sources.list.d -type f \( -name "*.list" -o -name "*.sources" \) 2>/dev/null | sort)
            # One-line "deb URL ..." entries and deb822 "URIs: URL [URL...]" fields
            [[ ${#files[@]} -gt 0 ]] && urls=$(cat "${files[@]}" 2>/dev/null \
                | grep -E '^[[:space:]]*(deb|deb-src)[[:space:]]|^[[:space:]]*URIs:' \
                | grep -oE '(https?|ftp)://[^ "]+' | sort -u)
            local official_re='(^|\.)(debian\.org|ubuntu\.com|kali\.org|raspbian\.org|linuxmint\.com)$'
            ;;
        dnf)
            urls=$(grep -hEi '^[[:space:]]*(baseurl|metalink|mirrorlist)[[:space:]]*=' /etc/yum.repos.d/*.repo 2>/dev/null \
                   | cut -d= -f2- | tr -d ' ' | sort -u)
            local official_re='(^|\.)(fedoraproject\.org|redhat\.com|centos\.org|almalinux\.org|rockylinux\.org)$'
            ;;
        *) return 0 ;;
    esac

    while read -r url; do
        [[ -n "$url" ]] || continue
        domain=$(awk -F/ '{print $3}' <<< "$url")
        if [[ "$domain" =~ $official_re ]]; then official+=("$url"); else third_party+=("$url"); fi
    done <<< "$urls"
    [[ ${#official[@]} -gt 0 ]] && echo "  Official repositories:" && print_details "${official[@]}"
    if [[ ${#third_party[@]} -gt 0 ]]; then
        log_warn "Third-party package repositories (their packages run as root on install - keep only trusted vendors):" "${third_party[@]}"
    else
        log_pass "All ${#official[@]} package repositories belong to the distribution."
    fi
    [[ "$PKG_MGR" == apt && ${#files[@]} -gt 0 ]] && audit_apt_trust "${files[@]}"
}

audit_kernel_packages() {
    subsection "Kernel Updates & Reboot Status"
    local running kernel_updates
    running=$(uname -r)
    echo -e "  Running kernel: ${CYAN}${running}${NC} ($(uname -v))"

    case "$PKG_MGR" in
        apt) kernel_updates=$(pkg_upgrades | awk -F'\t' '$1 ~ /^linux-(image|headers|generic|amd64|arm64)/ {print $1}') ;;
        dnf) kernel_updates=$(pkg_upgrades | awk -F'\t' '$1 ~ /^kernel(-core|-modules)?$/ {print $1}') ;;
    esac
    if [[ -n "$kernel_updates" ]]; then
        log_warn "Kernel update available (install it and reboot):" "$kernel_updates"
    elif [[ -n "$PKG_MGR" ]]; then
        log_pass "Kernel is up to date in the repository."
    fi

    # Debian does not create /var/run/reboot-required: compare with the newest kernel in /boot
    local newest
    newest=$(newest_installed_kernel)
    if [[ -n "$newest" && "$newest" != "$running" ]] \
       && [[ "$(printf '%s\n%s\n' "$running" "$newest" | sort -V | tail -n 1)" == "$newest" ]]; then
        log_warn --fix "systemctl reboot" "Reboot required: a newer kernel is installed but not running (security fixes inactive):" \
            "running ${running}, installed ${newest}"
    elif [[ -f /var/run/reboot-required ]]; then
        log_warn --fix "systemctl reboot" "Reboot required (/var/run/reboot-required) - updated components are not active yet:" \
            "$(cat /var/run/reboot-required.pkgs 2>/dev/null)"
    else
        log_pass "The running kernel is the newest installed one (no reboot pending)."
    fi

    local uptime_days
    uptime_days=$(awk '{printf "%d", $1 / 86400}' /proc/uptime 2>/dev/null)
    if [[ "${uptime_days:-0}" -gt 90 ]]; then
        log_warn --fix "systemctl reboot" "Uptime is ${uptime_days} days: fixes installed since the last boot are not active."
    fi
}

audit_recommended_packages() {
    subsection "Recommended Security Packages"
    # Packages that protect the system. The scanners this audit runs (ClamAV, chkrootkit,
    # Lynis, debsecan ...) are looked up, and offered for installation, in the pre-flight.
    local recommended=() pkg missing=() upgradable
    case "$PKG_MGR" in
        apt)
            recommended=(ufw auditd apparmor unattended-upgrades)
            # fail2ban only makes sense when an SSH daemon is installed
            [[ -f /etc/ssh/sshd_config ]] && recommended+=(fail2ban)
            ;;
        dnf) recommended=(fail2ban firewalld audit policycoreutils crypto-policies) ;;
        *)   return 0 ;;
    esac
    upgradable=$(pkg_upgrades | cut -f1)
    for pkg in "${recommended[@]}"; do
        if ! pkg_installed "$pkg"; then
            missing+=("$pkg")
        elif grep -qxF "$pkg" <<< "$upgradable"; then
            printf '  %s%s%s %s %s(update available)%s\n' "$GREEN" "$G_DOT" "$NC" "$pkg" "$YELLOW" "$NC"
        else
            printf '  %s%s%s %s\n' "$GREEN" "$G_DOT" "$NC" "$pkg"
        fi
    done
    if [[ ${#missing[@]} -gt 0 ]]; then
        log_info --fix "${PKG_MGR} install ${missing[*]}" "Recommended security packages not installed: ${missing[*]}"
    else
        log_pass "All recommended security packages are installed."
    fi

    if have needrestart; then
        local svcs svc
        svcs=$(needrestart -b 2>/dev/null | awk '/^NEEDRESTART-SVC:/ {print $2}')
        if [[ -z "$svcs" ]]; then
            log_pass "needrestart: no service runs outdated binaries/libraries."
        else
            log_warn --fix "systemctl restart $(paste -sd' ' <<< "$svcs")  # or: needrestart -r a" \
                "Services still running outdated binaries/libraries after updates (restart them):" "$svcs"
            if [[ "$AUTO_RESTART_SERVICES" == true ]]; then
                while read -r svc; do
                    restart_service "$svc" "outdated binary/library after package update"
                done <<< "$svcs"
            fi
        fi
    fi
}

audit_held_packages() {
    subsection "Pinned / Held Package Versions"
    local pins="" pkg inst cand outdated=() count=0
    if [[ "$PKG_MGR" == "apt" ]]; then
        pins=$( { apt-mark showhold 2>/dev/null
                  grep -hEi "^[[:space:]]*Package:" /etc/apt/preferences /etc/apt/preferences.d/* 2>/dev/null | awk '{print $2}' | grep -v '\*'
                } | sed '/^[[:space:]]*$/d' | sort -u)
        while read -r pkg; do
            [[ -n "$pkg" ]] || continue
            count=$((count + 1))
            local policy
            policy=$(apt-cache policy "$pkg" 2>/dev/null)
            inst=$(awk '/Installed:/ {print $2; exit}' <<< "$policy")
            cand=$(awk '/Candidate:/ {print $2; exit}' <<< "$policy")
            echo -e "  - ${CYAN}${pkg}${NC}: installed ${inst:-none}, candidate ${cand:-unknown}"
            [[ -n "$cand" && "$inst" != "(none)" && "$inst" != "$cand" ]] && outdated+=("${pkg}: ${inst} -> ${cand}")
        done <<< "$pins"
    elif [[ "$PKG_MGR" == "dnf" && -f /etc/dnf/plugins/versionlock.list ]]; then
        pins=$(grep -v '^[[:space:]]*#' /etc/dnf/plugins/versionlock.list | sed -E 's/-[0-9].*$//' | sed '/^$/d' | sort -u)
        while read -r pkg; do
            [[ -n "$pkg" ]] || continue
            count=$((count + 1))
            inst=$(rpm -q --queryformat '%{VERSION}-%{RELEASE}' "$pkg" 2>/dev/null)
            cand=$(pkg_upgrades | awk -F'\t' -v p="$pkg" '$1 == p {split($2, a, " "); print a[1]; exit}')
            echo -e "  - ${CYAN}${pkg}${NC}: installed ${inst:-none}${cand:+, available ${cand}}"
            [[ -n "$cand" ]] && outdated+=("${pkg}: ${inst} -> ${cand}")
        done <<< "$pins"
    fi

    if [[ ${#outdated[@]} -gt 0 ]]; then
        log_warn "Held/pinned packages kept below the available version (they miss security fixes):" "${outdated[@]}"
    elif [[ "$count" -gt 0 ]]; then
        log_pass "Held/pinned packages (${count}) are at the repository version."
    else
        note "No held or pinned packages."
    fi
}

section_packages() {
    audit_repositories
    audit_kernel_packages
    audit_recommended_packages
    audit_held_packages
}

register_section packages "Package Repositories, Kernel & Recommended Security Packages" section_packages "Packages & kernel"
