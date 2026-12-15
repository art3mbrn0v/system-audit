# Log contents and rotation: what services report as errors, who floods the journal, kernel
# warnings, what the firewall blocked, whether the journal survives reboots and is intact, and
# whether logrotate works and covers the large log files. Login failures and crashes are in
# the Logins section; container logs are in Package settings.

LOG_FLOOD_LINES=50000       # messages per day from one source that count as flooding
LOG_BIG_FILE_MB=100         # active log files above this size should be rotated

# log_sources [TOP]: the sources with the most messages in `journalctl -o short` text on stdin:
# "count|source|most frequent message (numbers replaced by N)"
log_sources() {
    LC_ALL=C awk '
        /^-- / { next }
        NF >= 6 {
            src = $5; sub(/\[[0-9]+\]:$/, "", src); sub(/:$/, "", src)
            msg = $0; for (i = 1; i <= 5; i++) sub(/^[^ ]+ +/, "", msg)
            gsub(/0x[0-9a-fA-F]+|[0-9]+/, "N", msg); msg = substr(msg, 1, 110)
            count[src]++; k = src SUBSEP msg
            if (++m[k] > best[src]) { best[src] = m[k]; top[src] = msg }
        }
        END { for (s in count) print count[s] "|" s "|" top[s] }' | sort -t'|' -k1,1nr -k2,2 | head -n "${1:-6}"
}

# firewall_blocks: summary of "[UFW BLOCK]" kernel lines on stdin:
# "unsolicited|stray|top destinations" where unsolicited packets start something (TCP SYN, UDP,
# ICMP, IGMP ...) and stray packets belong to connections that were already closed (ACK, FIN, RST)
firewall_blocks() {
    awk '
        /UFW BLOCK/ {
            proto = ""; dpt = ""
            if (match($0, /PROTO=[A-Za-z0-9]+/)) proto = tolower(substr($0, RSTART + 6, RLENGTH - 6))
            # Protocols without a name in the log line: 1 ICMP, 2 IGMP (multicast group queries
            # from the router), 58 ICMPv6
            if (proto == "1") proto = "icmp"; else if (proto == "2") proto = "igmp"; else if (proto == "58") proto = "icmpv6"
            if (match($0, /DPT=[0-9]+/)) dpt = substr($0, RSTART + 4, RLENGTH - 4)
            if (proto == "tcp" && !($0 ~ / SYN / && $0 !~ / ACK /)) { stray++; next }
            attempts++; dest[(dpt != "" ? dpt "/" : "") proto]++
        }
        END {
            n = 0; out = ""
            for (k in dest) list[++n] = dest[k] " " k
            # top 5 by count (n is small: a simple selection sort)
            for (i = 1; i <= n && i <= 5; i++) {
                for (j = i + 1; j <= n; j++) { split(list[i], a, " "); split(list[j], b, " "); if (b[1] + 0 > a[1] + 0) { t = list[i]; list[i] = list[j]; list[j] = t } }
                split(list[i], a, " "); out = out (out != "" ? ", " : "") a[2] " (" a[1] ")"
            }
            print attempts + 0 "|" stray + 0 "|" out
        }'
}

# logrotate_debug_report: from `logrotate --debug` output on stdin:
# "error|message" for configuration errors and "log|path" for every file logrotate handles
logrotate_debug_report() {
    awk '
        /^error:/ {
            # Reading the state file needs root; that is not a configuration error
            if ($0 ~ /state file/ && $0 ~ /Permission denied/) next
            sub(/^error: */, ""); print "error|" $0; next
        }
        /^considering log / { sub(/^considering log /, ""); print "log|" $0 }'
}

audit_log_errors() {
    subsection "Errors Reported in the Last 24 Hours"
    have journalctl || { note "journalctl not found."; return 0; }
    local errors total lines=() count src msg
    errors=$(journalctl -p err --since "24 hours ago" --no-pager -o short 2>/dev/null)
    total=$(grep -vc '^-- ' <<< "$errors")
    if [[ -z "$errors" || "$total" -eq 0 ]]; then
        log_pass "No error-level messages in the journal (last 24h)."
        return 0
    fi
    while IFS='|' read -r count src msg; do
        [[ -n "$src" ]] && lines+=("${src}: ${count}x, e.g. ${msg}")
    done < <(log_sources 8 <<< "$errors")
    log_info --fix "journalctl -p err --since '24 hours ago'" \
        "${total} error-level message(s) in 24h, by source (a repeating one usually points to a broken setting):" "${lines[@]}"
}

audit_log_volume() {
    subsection "Log Volume (last 24 hours)"
    have journalctl || return 0
    local all total top count src msg flood=()
    all=$(journalctl --since "24 hours ago" --no-pager -o short 2>/dev/null)
    total=$(grep -vc '^-- ' <<< "$all")
    top=$(log_sources 5 <<< "$all")
    note "${total} journal messages in 24h; busiest sources: $(awk -F'|' '{printf "%s%s %s", (NR > 1 ? ", " : ""), $2, $1}' <<< "$top")"
    while IFS='|' read -r count src msg; do
        [[ -n "$src" && "$count" -gt "$LOG_FLOOD_LINES" ]] && flood+=("${src}: ${count} messages, mostly: ${msg}")
    done <<< "$top"
    if [[ ${#flood[@]} -gt 0 ]]; then
        log_info --fix "journalctl -t <source> --since '1 hour ago'  # find out why it repeats" \
            "Sources flooding the journal (more than ${LOG_FLOOD_LINES} messages a day push older events out):" "${flood[@]}"
    else
        log_pass "No source floods the journal (none above ${LOG_FLOOD_LINES} messages a day)."
    fi
}

audit_kernel_log() {
    subsection "Kernel Warnings & Firewall Blocks (last 7 days)"
    have journalctl || return 0
    local klog firmware traces blocks attempts stray dests
    klog=$(journalctl _TRANSPORT=kernel --since "7 days ago" --no-pager -o cat \
        -g 'Direct firmware load for|firmware: failed to load|WARNING: CPU: [0-9]+ PID: [0-9]+ at|UFW BLOCK' 2>/dev/null)
    firmware=$(grep -oE 'Direct firmware load for [^ ]+|firmware: failed to load [^ ]+' <<< "$klog" | awk '{print $NF}' | sort | uniq -c | awk '{print $2 " (" $1 "x)"}')
    traces=$(grep -oE 'WARNING: CPU: [0-9]+ PID: [0-9]+ at [^ ]+' <<< "$klog" | awk '{print $NF}' | sort | uniq -c | awk '{print $2 " (" $1 "x)"}')
    [[ -n "$firmware" ]] && log_info --fix "apt search <file name>  # the firmware-* package that ships it" \
        "Firmware files a driver asked for and did not find (the device may work with reduced features):" "$firmware"
    [[ -n "$traces" ]] && log_info --fix "journalctl _TRANSPORT=kernel -g 'WARNING: CPU' --since '7 days ago'" \
        "Kernel warnings with a call trace (driver or kernel bugs; report them if they repeat):" "$traces"
    [[ -z "$firmware" && -z "$traces" ]] && log_pass "No missing firmware and no kernel warning traces."

    blocks=$(grep 'UFW BLOCK' <<< "$klog" | firewall_blocks)
    IFS='|' read -r attempts stray dests <<< "$blocks"
    if [[ "${attempts:-0}" -gt 0 || "${stray:-0}" -gt 0 ]]; then
        note "Firewall blocked ${attempts} unsolicited inbound packet(s)${dests:+ (by destination: ${dests})} and ${stray} stray packet(s) of already closed connections (harmless)."
    fi
    return 0
}

audit_journal_storage() {
    subsection "Journal Storage & Integrity"
    have journalctl || return 0
    local storage max usage
    if have systemd-analyze; then
        storage=$(systemd-analyze cat-config systemd/journald.conf 2>/dev/null | awk -F= '/^[[:space:]]*Storage=/ {v = $2} END {print v}')
        max=$(systemd-analyze cat-config systemd/journald.conf 2>/dev/null | awk -F= '/^[[:space:]]*SystemMaxUse=/ {v = $2} END {print v}')
    fi
    usage=$(journalctl --disk-usage 2>/dev/null | grep -oE '[0-9.]+[KMGT]?B?' | head -n 1)
    case "${storage:-auto}" in
        volatile|none)
            log_info --fix "set Storage=persistent in /etc/systemd/journald.conf.d/persistent.conf, then systemctl restart systemd-journald" \
                "The journal is kept in memory only (Storage=${storage}): every reboot erases the evidence of what happened before it." ;;
        *)
            if [[ "${storage:-auto}" == auto && ! -d /var/log/journal ]]; then
                log_info --fix "mkdir -p /var/log/journal && systemd-tmpfiles --create --prefix /var/log/journal" \
                    "The journal is not kept across reboots (/var/log/journal is missing)."
            else
                log_pass "The journal is kept across reboots (${usage:-size unknown} on disk, limit ${max:-default: 10% of the filesystem, at most 4G})."
            fi ;;
    esac

    if slow_scan "Journal integrity check"; then
        local bad
        bad=$(with_spinner "Verifying journal files" timeout 120 journalctl --verify -q 2>&1 | grep -E '^FAIL' | sed -E 's/ \(.*//' | head -n 10)
        if [[ -n "$bad" ]]; then
            log_info --fix "journalctl --rotate  # damaged files stay readable in part; they age out with rotation" \
                "Damaged journal files (usually left by a crash or power loss):" "$bad"
        else
            log_pass "All journal files pass the integrity check."
        fi
    fi
}

audit_logrotate() {
    subsection "Log Rotation (logrotate)"
    if ! have logrotate; then
        note "logrotate is not installed: only the journal rotates itself."
        return 0
    fi
    if systemd_reachable && unit_exists logrotate.timer; then
        local enabled result stamp age_days
        enabled=$(systemctl is-enabled logrotate.timer 2>/dev/null)
        result=$(systemctl show logrotate.service -p Result --value 2>/dev/null)
        stamp=$(systemctl show logrotate.service -p ExecMainExitTimestamp --value 2>/dev/null)
        if [[ "$enabled" != enabled ]]; then
            log_warn --fix "systemctl enable --now logrotate.timer" "logrotate.timer is not enabled: log files are never rotated and grow until the disk is full."
        elif [[ "$result" != success ]]; then
            log_warn --fix "journalctl -u logrotate.service -n 30" "The last logrotate run failed (${result})."
        elif [[ -n "$stamp" ]]; then
            age_days=$(( ($(date +%s) - $(date -d "$stamp" +%s 2>/dev/null || date +%s)) / 86400 ))
            if [[ "$age_days" -gt 2 ]]; then
                log_warn --fix "systemctl start logrotate.service" "logrotate last ran ${age_days} days ago (it should run daily)."
            else
                log_pass "logrotate runs daily; the last run succeeded (${stamp})."
            fi
        else
            log_pass "logrotate.timer is enabled (no run recorded since boot yet)."
        fi
    elif [[ -x /etc/cron.daily/logrotate ]]; then
        note "logrotate runs from cron.daily."
    elif ! systemd_reachable; then
        log_skip "systemd is not reachable: the logrotate timer cannot be checked."
    else
        log_warn --fix "systemctl enable --now logrotate.timer" "Neither a logrotate timer nor a cron.daily job exists: log files are never rotated."
    fi

    local report errors handled
    report=$(timeout 60 logrotate --debug /etc/logrotate.conf 2>&1 | logrotate_debug_report)
    errors=$(awk -F'|' '$1 == "error" {print $2}' <<< "$report" | sort -u)
    handled=$(awk -F'|' '$1 == "log" {print $2}' <<< "$report")
    if [[ -n "$errors" ]]; then
        log_warn --fix "logrotate --debug /etc/logrotate.conf" "logrotate configuration errors (the affected logs are not rotated):" "$errors"
    else
        log_pass "The logrotate configuration has no errors ($(count_lines "$handled") log file(s) handled)."
    fi

    # Large active logs that no logrotate rule covers (the journal rotates itself)
    local big=() size path
    while read -r size path; do
        [[ -n "$path" ]] || continue
        grep -qxF "$path" <<< "$handled" && continue
        big+=("$(human_size "$size")  ${path}")
    done < <(find /var/log -xdev -type f -size +"${LOG_BIG_FILE_MB}"M ! -path '/var/log/journal/*' \
        ! -name '*.gz' ! -name '*.xz' ! -name '*.zst' ! -name '*.bz2' ! -name '*.[0-9]' ! -name '*.old' -printf '%s %p\n' 2>/dev/null)
    if [[ ${#big[@]} -gt 0 ]]; then
        log_warn --fix "add a rule to /etc/logrotate.d/ (see man logrotate: size, rotate, compress)" \
            "Large log files that are never rotated:" "${big[@]}"
    else
        log_pass "No log file above ${LOG_BIG_FILE_MB} MB is left without rotation."
    fi

    audit_rotated_logs
}

# Rotated archives in /var/log; with --clean-cache, archives older than 14 days are removed
audit_rotated_logs() {
    local listing count total_bytes
    listing=$(find /var/log -type f \( -name "*.gz" -o -name "*.1" -o -name "*.old" \) -size +0 -printf '%s %p\n' 2>/dev/null)
    if [[ -z "$listing" ]]; then
        note "No rotated log archives in /var/log."
        return 0
    fi
    count=$(count_lines "$listing")
    total_bytes=$(awk '{s += $1} END {print s + 0}' <<< "$listing")
    note "${count} rotated/compressed log file(s) occupy $(human_size "$total_bytes")."
    if [[ "$CLEAN_CACHE" == true ]]; then
        # Only archives older than 14 days: recent logs stay available for incident investigation
        local old_bytes
        old_bytes=$(find /var/log -type f \( -name "*.gz" -o -name "*.1" -o -name "*.old" \) -mtime +14 -printf '%s\n' -delete 2>/dev/null | awk '{s += $1} END {print s + 0}')
        echo -e "  ${GREEN}Removed archives older than 14 days: $(human_size "$old_bytes") reclaimed.${NC}"
    fi
}

section_logs() {
    audit_log_errors
    audit_log_volume
    audit_kernel_log
    audit_journal_storage
    audit_logrotate
}

register_section logreview "Log Contents & Rotation: Errors, Flooding, Kernel Warnings, Journal & logrotate" section_logs "Log review"
