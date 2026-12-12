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

run_sections() {
    local entry id title fn short selected=()
    for entry in "${SECTIONS[@]}"; do
        section_selected "${entry%%|*}" && selected+=("$entry")
    done
    SECTION_TOTAL=${#selected[@]}
    # Slow scanners of later sections start now and run while the other sections are checked
    for entry in "${selected[@]}"; do
        id=${entry%%|*}
        [[ -n "${SECTION_PRESTART[$id]:-}" ]] && "${SECTION_PRESTART[$id]}"
    done
    for entry in "${selected[@]}"; do
        IFS='|' read -r id title fn short <<< "$entry"
        section "$title" "$short"
        "$fn"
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
