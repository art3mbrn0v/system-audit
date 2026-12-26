# Backups: scheduled backup jobs (systemd timers, cron, Deja Dup, Timeshift, Snapper) and how old
# the newest copy is. A stolen, broken or ransomware-encrypted laptop loses everything written
# since the last copy. Manual copies (a script run by hand) are invisible to the audit unless
# the script leaves a time stamp: touch a file in BACKUP_STAMPS_DIR after each good backup.

BACKUP_STAMPS_DIR=/var/lib/system-audit/backup-stamps
BACKUP_MAX_AGE_DAYS=7
# Programs and words that mark a backup job (Debian's own dpkg-db-backup copies only the package
# database and does not count)
BACKUP_TOOL_RE='restic|borgmatic|borg |kopia|duplicity|duplicati|deja-dup|rsnapshot|timeshift|snapper|rclone|rdiff-backup|backintime|urbackup|bacula|burp|backup'

# backup_cron_jobs FILE...: "file: command" for cron lines that run a backup tool
backup_cron_jobs() {
    local f
    for f in "$@"; do
        [[ -f "$f" ]] || continue
        grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | grep -iE "$BACKUP_TOOL_RE" | grep -v dpkg-db-backup \
            | cut -c1-120 | sed "s|^|${f}: |"
    done
    return 0
}

# age_days EPOCH: whole days since EPOCH
age_days() { echo $(( ( $(date +%s) - $1 ) / 86400 )); }

audit_backups() {
    subsection "Scheduled Backups & the Age of the Newest Copy"
    local jobs=() ages=() failed=() newest=0 epoch name

    # Time stamps left by backup scripts
    local stamp
    for stamp in "$BACKUP_STAMPS_DIR"/*; do
        [[ -f "$stamp" ]] || continue
        epoch=$(stat -c %Y "$stamp")
        jobs+=("stamp ${stamp##*/}")
        ages+=("${stamp##*/}: last good backup $(date -d "@${epoch}" +%F), $(age_days "$epoch") day(s) ago")
        (( epoch > newest )) && newest=$epoch
    done

    # systemd timers of the system
    if systemd_reachable; then
        local timer service result last
        while read -r timer; do
            [[ -n "$timer" ]] || continue
            service=$(systemctl show -P Unit "$timer" 2>/dev/null)
            jobs+=("timer ${timer}")
            result=$(systemctl show -P Result "$service" 2>/dev/null)
            last=$(systemctl show -P ExecMainExitTimestamp "$service" 2>/dev/null)
            [[ "$result" == success || -z "$result" ]] || failed+=("${service}: last run ${result}")
            if [[ -n "$last" && "$result" == success ]]; then
                epoch=$(date -d "$last" +%s 2>/dev/null) || continue
                ages+=("${timer}: last run $(date -d "@${epoch}" +%F), $(age_days "$epoch") day(s) ago")
                (( epoch > newest )) && newest=$epoch
            fi
        done < <(systemctl list-units --type=timer --all --no-legend --plain 2>/dev/null | awk '{print $1}' \
                 | grep -iE "${BACKUP_TOOL_RE// /}" | grep -v '^dpkg-db-backup')
    fi

    # User timers, cron jobs
    local user uid home shell f
    while IFS=: read -r user uid home shell; do
        for f in "$home"/.config/systemd/user/*.timer; do
            [[ -f "$f" ]] || continue
            name=${f##*/}
            [[ "$name" =~ ${BACKUP_TOOL_RE// /} ]] && jobs+=("user timer ${user}: ${name}")
        done
    done < <(human_accounts)
    local cron_jobs
    cron_jobs=$(backup_cron_jobs /etc/crontab /etc/cron.d/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /var/spool/cron/crontabs/*)
    while read -r f; do
        [[ -n "$f" ]] && jobs+=("cron ${f}")
    done <<< "$cron_jobs"

    # Desktop backup tools
    local last periodic
    while IFS=: read -r user uid home shell; do
        [[ "$uid" -ge 1000 ]] || continue
        last=$(user_gsettings "$user" "$home" org.gnome.DejaDup last-backup | tr -d "'")
        periodic=$(user_gsettings "$user" "$home" org.gnome.DejaDup periodic)
        [[ -n "$last$periodic" ]] || continue
        jobs+=("Deja Dup (${user}, automatic: ${periodic:-?})")
        if [[ -n "$last" ]] && epoch=$(date -d "$last" +%s 2>/dev/null); then
            ages+=("Deja Dup (${user}): last backup $(date -d "@${epoch}" +%F), $(age_days "$epoch") day(s) ago")
            (( epoch > newest )) && newest=$epoch
        fi
    done < <(human_accounts)
    local snapshots=()
    if [[ -f /etc/timeshift/timeshift.json || -f /etc/timeshift.json ]]; then
        jobs+=("Timeshift")
        snapshots+=("Timeshift")
    fi
    if have snapper && [[ -n "$(snapper --no-headers list-configs 2>/dev/null)" ]]; then
        jobs+=("Snapper")
        snapshots+=("Snapper")
    fi

    if [[ ${#jobs[@]} -eq 0 ]]; then
        log_info --fix "set up a scheduled backup to another disk or a server (Deja Dup, restic, borg); if you copy by hand, let the script run: mkdir -p ${BACKUP_STAMPS_DIR} && touch ${BACKUP_STAMPS_DIR}/<name>" \
            "No scheduled backup found: a stolen, broken or ransomware-encrypted machine loses everything since the last manual copy (copies made by hand are not visible to the audit)."
        return 0
    fi
    note "Backup jobs: $(printf '%s; ' "${jobs[@]}" | sed 's/; $//')"
    [[ ${#ages[@]} -gt 0 ]] && note "$(printf '%s; ' "${ages[@]}" | sed 's/; $//')"
    [[ ${#failed[@]} -gt 0 ]] && log_warn --fix "journalctl -u <unit> -n 50" "The last run of a backup job failed:" "${failed[@]}"
    if (( newest > 0 )); then
        local days
        days=$(age_days "$newest")
        if (( days > BACKUP_MAX_AGE_DAYS )); then
            log_warn --fix "run the backup now and check why the schedule stopped" \
                "The newest backup is ${days} days old (more than ${BACKUP_MAX_AGE_DAYS})."
        else
            log_pass "The newest backup is ${days} day(s) old."
        fi
    else
        log_info "Backup jobs exist, but the audit cannot tell when they last succeeded (check them by hand)."
    fi
    [[ ${#snapshots[@]} -gt 0 ]] && note "${snapshots[*]} snapshots on the same disk protect against bad updates, not against a lost or broken disk."
    return 0
}

section_backups() {
    audit_backups
}

register_section backups "Backups: Scheduled Jobs and the Age of the Newest Copy" section_backups "Backups"
