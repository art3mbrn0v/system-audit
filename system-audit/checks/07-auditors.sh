# External auditors: Trivy, Lynis.

section_external_auditors() {
    slow_scan "Trivy and Lynis" || return 0
    if have trivy; then
        local trivy_out
        trivy_out=$(with_spinner "Trivy filesystem scan of ${AUDIT_ROOT}" trivy fs --quiet --severity HIGH,CRITICAL --format table "$AUDIT_ROOT" 2>/dev/null)
        [[ -n "$trivy_out" ]] && sed 's/^/  /' <<< "$trivy_out"
    else
        note "Trivy is not installed (optional scanner for code and container images: https://trivy.dev)."
    fi

    if ! have lynis; then
        note "Lynis is not installed - install lynis for a hardening index and suggestions."
        return 0
    fi
    with_spinner "Lynis system audit" lynis audit system --quick --no-colors > "$WORK_DIR/lynis.out" 2>&1
    local report=/var/log/lynis-report.dat
    [[ -r "$report" ]] || { log_warn "Lynis produced no report (${report}); see: lynis audit system --quick"; return 0; }
    local index
    index=$(awk -F= '$1 == "hardening_index" {print $2; exit}' "$report")
    if [[ "$index" =~ ^[0-9]+$ ]]; then
        # Lynis' own scale; a desktop typically scores 60-70 without server hardening
        log_info "Lynis hardening index: ${index}/100 ($(grep -c '^suggestion\[\]=' "$report") suggestions; details: ${report})."
    fi
    local warnings suggestions
    # Report lines look like "suggestion[]=ID|text|details|solution|"
    warnings=$(grep -E '^warning\[\]=' "$report" | cut -d= -f2- | awk -F'|' '{print $1": "$2}')
    suggestions=$(grep -E '^suggestion\[\]=' "$report" | cut -d= -f2- | awk -F'|' '{d = ($3 != "-" && $3 != "") ? " (" $3 ")" : ""; print $1": "$2 d}')
    # NETW-3015 counts bridge ports of running VMs/containers as "promiscuous"; that is
    # expected, a real capture is reported by the rootkit section
    if matches '^NETW-3015:' "$warnings" && ! matches ' capture$' "$(promisc_interfaces)"; then
        warnings=$(grep -v '^NETW-3015:' <<< "$warnings")
        log_info "Lynis NETW-3015 (promiscuous interface) is explained by bridge ports of VMs/containers - no packet capture running."
    fi
    [[ -n "$warnings" ]] && log_warn "Lynis warnings:" "$warnings"
    if [[ -n "$suggestions" ]]; then
        step "Lynis suggestions (not scored)"
        print_details "$suggestions"
    fi
}

register_section auditors "External Auditors (Trivy / Lynis)" section_external_auditors "Trivy & Lynis"
