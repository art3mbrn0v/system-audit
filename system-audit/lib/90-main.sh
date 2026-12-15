# Wrap-up and the main flow.

report_footprint() {
    local pkg installed=("${!AUDIT_INSTALLED_PKGS[@]}") lines=()
    # Packages installed by --install are KEPT (scanners stay available for future runs)
    if [[ ${#installed[@]} -gt 0 ]]; then
        lines+=("Packages installed by this run (kept): ${installed[*]} - remove later with: ${PKG_MGR} remove ${installed[*]}")
        case "$PKG_MGR" in
            apt) apt-get clean 2>/dev/null && lines+=("APT archive cache cleaned (/var/cache/apt/archives).") ;;
            dnf) dnf clean all &>/dev/null && lines+=("DNF cache cleaned.") ;;
        esac
    fi

    # Leftovers of an interrupted dictionary download ($WORK_DIR is removed on exit)
    find "$REPORT_DIR" "$DICT_CACHE_DIR" -maxdepth 1 -name "*.tmp" -type f -delete 2>/dev/null

    [[ "$CLEAN_HISTORY" == true ]] && lines+=("History backups: *.audit-backup (they contain the removed lines - delete them when no longer needed).")
    [[ "$AUTO_FIX" == true ]] && lines+=("Remediations applied by --fix are listed above as [ OK ] lines.")
    [[ ${#lines[@]} -gt 0 ]] || return 0
    step "What this run changed on the system"
    for pkg in "${lines[@]}"; do
        printf '  %s%s%s %s\n' "$DIM" "$G_DOT" "$NC" "$pkg"
    done
}

# reap_leftovers SECTION: a section must end what it starts (only bg_start jobs keep running).
# Processes it left behind get 3 seconds to finish, then they are stopped and named, so one
# section cannot load the machine or hold files while the next one is checked.
reap_leftovers() {
    local snapshot="$WORK_DIR/ps.txt" keep left="" pids i
    keep="${TEE_PID} ${BG_PIDS[*]}"
    for (( i = 0; i < 6; i++ )); do
        ps -eo pid=,ppid=,stat=,args= > "$snapshot" 2>/dev/null || return 0
        left=$(leftover_processes "$(< "$snapshot")" "$$" "$keep")
        [[ -z "$left" ]] && return 0
        sleep 0.5
    done
    pids=$(awk '{print $1}' <<< "$left")
    # shellcheck disable=SC2086  # one PID per word
    kill $pids 2>/dev/null
    sleep 1
    # shellcheck disable=SC2086
    kill -9 $pids 2>/dev/null
    printf '  %s%s left %d process(es) running; stopped: %s%s\n' "$C_WARN" "$1" "$(count_lines "$left")" \
        "$(cut -c1-70 <<< "$left" | paste -sd';' | sed 's/;/; /g')" "$NC"
}

start_prestart_jobs() {   # start_prestart_jobs ENTRY...
    local entry id
    for entry in "$@"; do
        id=${entry%%|*}
        [[ -n "${SECTION_PRESTART[$id]:-}" ]] && "${SECTION_PRESTART[$id]}"
    done
    return 0
}

run_sections() {
    local entry id title fn short selected=()
    for entry in "${SECTIONS[@]}"; do
        section_selected "${entry%%|*}" && selected+=("$entry")
    done
    SECTION_TOTAL=${#selected[@]}
    local started=false
    for entry in "${selected[@]}"; do
        IFS='|' read -r id title fn short <<< "$entry"
        # Slow scanners of later sections start before the first section that is not quiet
        # and run while the other sections are checked
        if [[ "$started" == false && -z "${SECTION_QUIET[$id]:-}" ]]; then
            start_prestart_jobs "${selected[@]}"
            started=true
        fi
        section "$title" "$short"
        "$fn"
        reap_leftovers "$short"
        section_end
    done
}

main() {
    parse_args "$@"
    init_presentation
    require_root

    AUDIT_START_TIME_SEC=$(date +%s)
    AUDIT_START_TIME_STR=$(date "+%Y-%m-%d %H:%M:%S %Z")
    setup_output
    print_banner
    preflight_tools

    [[ "$AUTO_FIX" == true ]] && apply_fixes
    [[ "$UPDATE_SECURITY_DATABASES" == true ]] && update_security_databases

    run_sections
    report_footprint
    write_findings_file
    compare_with_previous
    print_scorecard

    [[ "$CRITICAL_COUNT" -gt 0 ]] && exit 1
    exit 0
}
