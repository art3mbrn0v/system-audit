# Logging and auditing services.

# service_running UNIT PROCESS: systemd reports the unit active, or (without a usable systemd
# bus) a process with that name runs
service_running() { unit_active "$1" || pgrep -x "$2" > /dev/null 2>&1; }

section_logging() {
    subsection "System Logging (journald / rsyslog)"
    local working=false
    if service_running rsyslog rsyslogd; then
        working=true
        log_pass "rsyslog is active."
    elif unit_exists rsyslog.service; then
        log_warn "rsyslog is installed but not running."
    fi
    if service_running systemd-journald systemd-journal; then
        working=true
        log_pass "systemd-journald is active."
    fi

    # Are logs actually being written?
    local auth_log="" age_h
    [[ -f /var/log/auth.log ]] && auth_log=/var/log/auth.log
    [[ -f /var/log/secure ]] && auth_log=/var/log/secure
    if [[ -n "$auth_log" ]]; then
        age_h=$(( ($(date +%s) - $(stat -c %Y "$auth_log" 2>/dev/null || echo 0)) / 3600 ))
        if [[ "$age_h" -le 24 ]]; then
            working=true
        else
            log_warn "${auth_log} has not been written for ${age_h}h: authentication logging may be broken."
        fi
    elif have journalctl; then
        if [[ -n "$(journalctl --since "24 hours ago" -n 1 --no-pager 2>/dev/null)" ]]; then
            [[ "$working" == false ]] && log_pass "The journal records system activity (entries within the last 24 hours)."
            working=true
        else
            log_warn "The journal has no entries for the last 24 hours: system activity is not recorded."
        fi
    fi
    [[ "$working" == false ]] && log_crit "No working system logging found (neither journald nor rsyslog): security events are not recorded."

    subsection "Kernel Audit Framework (auditd)"
    if service_running auditd auditd; then
        log_pass "auditd is active (kernel audit events are recorded; $(wc -l 2>/dev/null < /var/log/audit/audit.log || echo 0) entries in audit.log)."
        local rules
        # auditctl prints exactly "No rules" for an empty rule set; empty output means it could
        # not ask the kernel (no root, audit disabled), which says nothing about the rules
        if rules=$(auditctl -l 2>/dev/null) && [[ "$rules" == "No rules" ]]; then
            log_info "auditd has no audit rules loaded: it records logins and sudo, but no file or syscall watches (see /usr/share/doc/auditd/examples/rules)."
        fi
    elif unit_exists auditd.service || [[ -x /usr/sbin/auditd || -x /sbin/auditd ]]; then
        log_warn --fix "systemctl enable --now auditd" "auditd is installed but not running: security-relevant kernel events are not audited."
        [[ "$AUTO_RESTART_SERVICES" == true ]] && restart_service "auditd" "enabling kernel security auditing"
    else
        log_info "auditd is not installed (optional: apt install auditd / dnf install audit)."
    fi
}

register_section logging "Logging & Auditing Services (journald / rsyslog / auditd)" section_logging "Logging & auditd"
