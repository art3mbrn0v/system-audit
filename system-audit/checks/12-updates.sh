# Pending updates and automatic security updates.

section_updates() {
    subsection "Pending Package Updates"
    if [[ -z "$PKG_MGR" ]]; then
        echo -e "  ${YELLOW}No supported package manager found.${NC}"
        return 0
    fi
    local names security total app key_apps=() auto=false
    names=$(pkg_upgrades | cut -f1)
    security=$(pkg_security_upgrades)
    total=$(count_lines "$names")
    for app in "${KEY_APPS[@]}"; do
        grep -qxF "$app" <<< "$names" && key_apps+=("$app")
    done
    auto_security_updates_enabled && auto=true
    echo -e "  Packages awaiting update: ${CYAN}${total}${NC}, of them security updates: ${CYAN}$(count_lines "$security")${NC}"
    [[ ${#key_apps[@]} -gt 0 ]] && echo -e "  Key applications with updates: ${CYAN}${key_apps[*]}${NC}"

    if [[ -n "$security" ]]; then
        if [[ "$auto" == true ]]; then
            # unattended-upgrades / dnf-automatic installs these on its next daily run
            log_warn --fix "$([[ "$PKG_MGR" == apt ]] && echo "apt update && apt upgrade" || echo "dnf upgrade --security")" \
                "Security updates pending; automatic updates will install them, or run the update now:" "$security"
        else
            log_crit --fix "$([[ "$PKG_MGR" == apt ]] && echo "apt update && apt upgrade" || echo "dnf upgrade --security")" \
                "Security updates pending and NOT installed automatically - known vulnerabilities stay open:" "$security"
        fi
    elif [[ "$total" -gt 0 ]]; then
        log_info "${total} regular (non-security) package update(s) available."
    else
        log_pass "All installed packages are up to date."
    fi

    subsection "Automatic Security Updates"
    if [[ "$auto" == true ]]; then
        log_pass "Automatic security updates are enabled ($([[ "$PKG_MGR" == apt ]] && echo unattended-upgrades || echo dnf-automatic))."
        [[ "$PKG_MGR" == apt ]] && audit_unattended_runs
    else
        case "$PKG_MGR" in
            apt) log_warn --fix "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades" \
                     "Automatic security updates are NOT enabled." ;;
            dnf) log_warn "Automatic updates are NOT enabled. Configure dnf-automatic (apply_updates = yes) and enable its timer." ;;
        esac
    fi
}

# Enabled is not the same as running: the timers may be off or the job may fail every day
audit_unattended_runs() {
    local timer stopped=() last age log_dir=/var/log/unattended-upgrades
    if systemd_reachable; then
        for timer in apt-daily.timer apt-daily-upgrade.timer; do
            unit_active "$timer" || stopped+=("$timer")
        done
    fi
    if [[ ${#stopped[@]} -gt 0 ]]; then
        log_warn --fix "systemctl enable --now ${stopped[*]}" \
            "Automatic updates are configured, but their timers are not active - they never start:" "${stopped[@]}"
        return 0
    fi
    last=$(cat "$log_dir/unattended-upgrades.log" "$log_dir/unattended-upgrades.log.1" 2>/dev/null \
        | grep 'Starting unattended upgrades script' | sort | tail -n 1 | cut -c1-19)
    [[ -n "$last" ]] || return 0
    age=$(( ( $(date +%s) - $(date -d "$last" +%s 2>/dev/null || date +%s) ) / 86400 ))
    if [[ "$age" -gt 7 ]]; then
        log_warn --fix "journalctl -u apt-daily-upgrade.service -n 50; unattended-upgrade --dry-run --debug" \
            "unattended-upgrades last ran ${age} days ago (${last}): updates are not being installed."
    else
        note "unattended-upgrades last ran ${last}."
    fi
}

register_section updates "Pending Package Updates & Automatic Security Updates" section_updates "Updates"
