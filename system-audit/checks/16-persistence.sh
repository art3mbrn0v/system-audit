# Persistence: cron jobs, systemd timers, at jobs.

section_persistence() {
    # Download-and-execute, reverse shells, encoded payloads, staging dirs. Plain `eval`,
    # `nohup` or /tmp usage is common in legitimate package cron scripts.
    local suspicious_re='(curl|wget)[^|#]*\|[[:space:]]*(ba|z)?sh|/dev/tcp/|base64[[:space:]]+(-d|--decode)|(^|[[:space:]=])/(dev/shm|var/tmp)/|python[0-9.]*[[:space:]]+-c|nc[[:space:]]+-e|chmod[[:space:]]+[0-7]*777'
    local foreign=() package_owned=() user uid home shell jobs hits

    subsection "Cron Jobs"
    while IFS=: read -r user uid home shell; do
        jobs=$(crontab -u "$user" -l 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')
        [[ -n "$jobs" ]] || continue
        echo -e "  ${CYAN}crontab of ${user}:${NC}"
        sed 's/^/    /' <<< "$jobs"
        hits=$(grep -E "$suspicious_re" <<< "$jobs")
        [[ -n "$hits" ]] && foreign+=("crontab ${user}: ${hits}")
    done < <(all_accounts)

    if [[ -f /etc/crontab ]]; then
        echo -e "  ${CYAN}/etc/crontab:${NC}"
        grep -vE '^[[:space:]]*(#|$)|^[A-Z_]+=' /etc/crontab | sed 's/^/    /'
    fi
    local cfile
    while read -r cfile; do
        hits=$(grep -E "$suspicious_re" "$cfile" 2>/dev/null | grep -v '^[[:space:]]*#' | head -n 5)
        [[ -n "$hits" ]] || continue
        if [[ -n "$(pkg_owner "$cfile")" ]]; then
            package_owned+=("${cfile}: ${hits}")
        else
            foreign+=("${cfile}: ${hits}")
        fi
    done < <(find /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly -type f 2>/dev/null; [[ -f /etc/crontab ]] && echo /etc/crontab)

    subsection "Systemd Timers"
    local timer unit exec_path from_tmp=() writable=()
    if have systemctl; then
        systemctl list-timers --no-pager --no-legend 2>/dev/null | awk -v a="$G_ARROW" '{print $(NF-1), a, $NF}' | head -n 15 | sed 's/^/  /'
        # The command a timer runs lives in the unit it activates
        while read -r timer; do
            unit=$(systemctl show -P Unit "$timer" 2>/dev/null)
            [[ -n "$unit" ]] || continue
            while read -r exec_path; do
                if [[ "$exec_path" =~ ^(/tmp|/dev/shm|/var/tmp)/ ]]; then
                    from_tmp+=("${timer}: ${exec_path}")
                elif [[ -f "$exec_path" ]] && mode_has "$(file_mode "$exec_path")" 022; then
                    writable+=("${timer}: ${exec_path} (mode $(file_mode "$exec_path"))")
                fi
            done < <(systemctl show -P ExecStart "$unit" 2>/dev/null | grep -oE 'path=[^ ;]+' | cut -d= -f2)
        done < <(systemctl list-units --type=timer --all --no-legend --plain 2>/dev/null | awk '{print $1}')
    fi

    if have atq; then
        local at_jobs
        at_jobs=$(atq 2>/dev/null)
        [[ -n "$at_jobs" ]] && log_info "Pending 'at' jobs:" "$at_jobs"
    fi

    [[ ${#foreign[@]} -gt 0 ]] && log_crit "Cron jobs with download/decode/reverse-shell patterns:" "${foreign[@]}"
    [[ ${#package_owned[@]} -gt 0 ]] && log_warn "Package-owned cron files match a suspicious pattern (verify with debsums -c):" "${package_owned[@]}"
    [[ ${#from_tmp[@]} -gt 0 ]] && log_crit "systemd timers execute programs from temporary directories:" "${from_tmp[@]}"
    [[ ${#writable[@]} -gt 0 ]] && log_warn "systemd timers execute group/world-writable programs:" "${writable[@]}"
    if [[ ${#foreign[@]} -eq 0 && ${#package_owned[@]} -eq 0 && ${#from_tmp[@]} -eq 0 && ${#writable[@]} -eq 0 ]]; then
        log_pass "No suspicious cron jobs or systemd timers."
    fi
    audit_service_persistence "$suspicious_re"
}

# unit_program EXEC_LINE: the file a unit really runs - the script for "interpreter script ..."
unit_program() {
    local -a words
    read -ra words <<< "$1"
    case "${words[0]##*/}" in
        python*|bash|sh|dash|zsh|perl|ruby|node) [[ "${words[1]:-}" == /* ]] && { echo "${words[1]}"; return; } ;;
    esac
    echo "${words[0]:-}"
}

# Exec lines of service units, unit drop-ins and desktop autostart entries
unit_exec_lines() { grep -hE '^[[:space:]]*(ExecStart|ExecStartPre|ExecStartPost|ExecStop|Exec)=' "$1" 2>/dev/null | cut -d= -f2-; }

# Services and autostart entries that someone created locally: the classic persistence spots
# besides cron. Package-owned files are skipped; locally created ones are listed as a note and
# flagged when they run code from temporary or hidden directories or match a suspicious pattern.
audit_service_persistence() {
    subsection "Systemd Services, User Units, Desktop Autostart & udev RUN Rules"
    local suspicious_re=$1 files=() f exec user uid home shell
    local bad=() hidden=() local_units=() broken=() program

    while read -r f; do files+=("$f"); done < <(
        find /etc/systemd/system -maxdepth 2 -type f \( -name '*.service' -o -path '*.service.d/*.conf' \) 2>/dev/null
        find /etc/xdg/autostart -maxdepth 1 -type f -name '*.desktop' 2>/dev/null
        while IFS=: read -r user uid home shell; do
            find "$home/.config/systemd/user" -maxdepth 2 -type f \( -name '*.service' -o -path '*.service.d/*.conf' \) 2>/dev/null
            find "$home/.config/autostart" -maxdepth 1 -type f -name '*.desktop' 2>/dev/null
        done < <(human_accounts))

    for f in "${files[@]}"; do
        [[ -n "$(pkg_owner "$f")" ]] && continue
        while IFS= read -r exec; do
            [[ -n "$exec" ]] || continue
            exec=${exec#[-@:+!]}   # systemd prefixes such as "-" (ignore failure) or "!"
            # A unit that runs a deleted script fails on every start; it also leaves a path that
            # anyone with write access to the parent directory could fill with their own program
            program=$(unit_program "$exec")
            [[ "$program" == /* && ! -e "$program" ]] && broken+=("${f}: ${program} (missing)")
            if [[ "$exec" =~ (^|[[:space:]])/(tmp|dev/shm|var/tmp)/ ]] || grep -qE "$suspicious_re" <<< "$exec"; then
                bad+=("${f}: ${exec}")
            elif [[ "$exec" =~ /\.[^/.][^/]*/ && ! "$exec" =~ /\.(local|cargo|nix-profile|npm-global|nvm|pyenv|rbenv|sdkman|deno|bun)/ ]]; then
                hidden+=("${f}: ${exec}")
            else
                local_units+=("${f}: ${exec:0:100}")
            fi
        done < <(unit_exec_lines "$f")
    done

    # udev rules run their RUN+= programs as root on every matching device event
    local rule
    while IFS= read -r rule; do
        [[ "$rule" =~ RUN\+?=\"[^\"]*(/tmp/|/dev/shm/|/var/tmp/|/home/) ]] && bad+=("udev: ${rule}")
    done < <(grep -sh 'RUN' /etc/udev/rules.d/*.rules 2>/dev/null | grep -v '^[[:space:]]*#')

    note "Checked ${#files[@]} unit/autostart file(s); package-owned ones are trusted."
    [[ ${#bad[@]} -gt 0 ]] && log_crit "Services, autostart entries or udev rules run code from temporary directories or with download/decode patterns:" "${bad[@]}"
    [[ ${#hidden[@]} -gt 0 ]] && log_warn "Locally created services/autostart entries run programs from hidden directories (common malware hiding spot):" "${hidden[@]}"
    [[ ${#broken[@]} -gt 0 ]] && log_warn --fix "systemctl [--user] disable <unit> and delete the unit file, or restore the program" \
        "Services/autostart entries run programs that no longer exist:" "${broken[@]}"
    [[ ${#local_units[@]} -gt 0 ]] && log_info "Locally created services and autostart entries (make sure you know each one):" "${local_units[@]}"
    [[ ${#bad[@]} -eq 0 && ${#hidden[@]} -eq 0 ]] && log_pass "No service, autostart entry or udev rule runs code from temporary or hidden locations."
}

register_section persistence "Persistence: Cron, Timers, Services, Autostart & at Jobs" section_persistence "Persistence"
