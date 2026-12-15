# Arguments, section registry, output files, pre-flight and the opt-in changes.

# --- Section registry -----------------------------------------------------------
SECTIONS=()   # "id|title|function|short title" in run order (filled by checks/*.sh)

register_section() {   # register_section ID TITLE FUNCTION [SHORT_TITLE]
    SECTIONS+=("$1|$2|$3|${4:-$2}")
}

# register_prestart ID FUNCTION: run FUNCTION before the first section when section ID is
# selected (used to start slow scanners in the background, see bg_start)
declare -A SECTION_PRESTART=()
register_prestart() { SECTION_PRESTART[$1]=$2; }

# register_quiet ID: section ID measures the machine at rest (temperatures, load test). Quiet
# sections come first in the run order (file prefix 00) and run before the background
# scanners of register_prestart start.
declare -A SECTION_QUIET=()
register_quiet() { SECTION_QUIET[$1]=1; }

list_sections() {
    local entry id title fn _short
    echo "Sections (ids for --only / --skip):"
    for entry in "${SECTIONS[@]}"; do
        IFS='|' read -r id title fn _short <<< "$entry"
        printf '  %-12s %s\n' "$id" "$title"
    done
}

# resolve_thermal_test: the load test is part of a full run; --quick, --no-thermal-test or a
# section filter without "thermal" turn it off, --thermal-test turns it on in any mode
resolve_thermal_test() {
    case "$THERMAL_TEST_MODE" in
        on)   ;;
        off)  THERMAL_TEST_SECONDS=0 ;;
        auto) [[ "$QUICK_MODE" == true ]] && THERMAL_TEST_SECONDS=0 || THERMAL_TEST_SECONDS=60 ;;
    esac
    section_selected thermal || THERMAL_TEST_SECONDS=0
    return 0
}

section_selected() {
    local id=$1
    if [[ -n "$ONLY_SECTIONS" && ",${ONLY_SECTIONS}," != *",${id},"* ]]; then
        return 1
    fi
    [[ ",${SKIP_SECTIONS}," != *",${id},"* ]]
}

validate_section_ids() {
    local id ids entry known=","
    for entry in "${SECTIONS[@]}"; do
        known+="${entry%%|*},"
    done
    IFS=',' read -ra ids <<< "${ONLY_SECTIONS},${SKIP_SECTIONS}"
    for id in "${ids[@]}"; do
        [[ -z "$id" || "$known" == *",${id},"* ]] && continue
        echo "Unknown section id: ${id} (see --list)" >&2
        exit 2
    done
}

# --- Arguments ------------------------------------------------------------------
usage() { awk 'NR > 2 { if (/^# =+$/) exit; sub(/^# ?/, ""); print }' "$AUDIT_ENTRY"; }

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --fix)              AUTO_FIX=true ;;
            --install)          INSTALL_MISSING_PKGS=true ;;
            --restart-services) AUTO_RESTART_SERVICES=true ;;
            --update-db)        UPDATE_SECURITY_DATABASES=true ;;
            --clean-cache)      CLEAN_CACHE=true ;;
            --clean-history)    CLEAN_HISTORY=true ;;
            --no-dict)          FETCH_EXTERNAL_PASSWORDS=false ;;
            --refresh-dict)     REFRESH_EXTERNAL_PASSWORDS=true ;;
            --quick)            QUICK_MODE=true ;;
            --offline)          OFFLINE_MODE=true ;;
            --thermal-test)     THERMAL_TEST_MODE=on; THERMAL_TEST_SECONDS=60 ;;
            --no-thermal-test)  THERMAL_TEST_MODE=off ;;
            --thermal-test=*)
                THERMAL_TEST_MODE=on
                THERMAL_TEST_SECONDS=${1#*=}
                if [[ ! "$THERMAL_TEST_SECONDS" =~ ^[0-9]+$ ]] || (( THERMAL_TEST_SECONDS < 10 || THERMAL_TEST_SECONDS > 900 )); then
                    echo "Error: --thermal-test=SECONDS needs a number from 10 to 900." >&2
                    exit 2
                fi
                ;;
            --no-color)         USE_COLOR=never ;;
            --color)            USE_COLOR=always ;;
            --report-dir|--only|--skip|--exclude)
                if [[ $# -lt 2 || -z "${2:-}" || "${2:-}" == -* ]]; then
                    echo "Error: $1 requires a value." >&2
                    exit 2
                fi
                case "$1" in
                    --report-dir) REPORT_DIR="$2" ;;
                    --only)       ONLY_SECTIONS="$2" ;;
                    --skip)       SKIP_SECTIONS="$2" ;;
                    --exclude)    SCAN_EXCLUDES+=("${2%/}") ;;
                esac
                shift
                ;;
            --list)             list_sections; exit 0 ;;
            -h|--help)          usage; exit 0 ;;
            *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
        esac
        shift
    done
    validate_section_ids
    resolve_thermal_test

    DICT_CACHE_DIR="${REPORT_DIR}/password-dict-cache"
    DICT_FILE="${DICT_CACHE_DIR}/combined-dict.txt"
}

require_root() {
    if [[ $EUID -ne 0 ]]; then
        echo "${RED}Error: the audit must run as root (sudo bash $(basename "$AUDIT_ENTRY") ...).${NC}" >&2
        exit 1
    fi
}

# One audit at a time: two runs would fight over scanners, caches and the report directory
acquire_lock() {
    have flock || return 0
    exec 9> "$REPORT_DIR/.audit.lock"
    if ! flock -n 9; then
        echo "${RED}Error: another audit is already running (lock: ${REPORT_DIR}/.audit.lock).${NC}" >&2
        exit 2
    fi
}

# --- Output files -----------------------------------------------------------------
setup_output() {
    local created=false
    [[ -d "$REPORT_DIR" ]] || created=true
    if ! mkdir -p "$REPORT_DIR" 2>/dev/null; then
        echo -e "${RED}Error: cannot create report directory '${REPORT_DIR}'.${NC}" >&2
        exit 1
    fi
    if [[ "$created" == true && -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
        chown "$SUDO_USER": "$REPORT_DIR" 2>/dev/null
    fi
    # Reports describe the weak spots of this host: only their owner may list them
    # (711 keeps a foreign-owned directory traversable for the files chowned to the user)
    if [[ "$(stat -c %U "$REPORT_DIR" 2>/dev/null)" == "${SUDO_USER:-root}" ]]; then
        chmod 700 "$REPORT_DIR" 2>/dev/null
    else
        chmod 711 "$REPORT_DIR" 2>/dev/null
    fi
    acquire_lock
    local stamp
    stamp=$(date +%Y-%m-%d_%H-%M-%S)
    REPORT_FILE="$REPORT_DIR/audit-${stamp}.md"
    LOG_FILE="$REPORT_DIR/audit-${stamp}.log"
    FINDINGS_FILE="$REPORT_DIR/audit-${stamp}.findings"
    : > "$REPORT_FILE"
    : > "$LOG_FILE"
    : > "$FINDINGS_FILE"
    chmod 600 "$REPORT_FILE" "$LOG_FILE" "$FINDINGS_FILE"
    # Let the invoking user read the results without sudo
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
        chown "$SUDO_USER": "$REPORT_FILE" "$LOG_FILE" "$FINDINGS_FILE" 2>/dev/null
    fi

    # Private scratch directory: the ONLY place this script creates temp files
    WORK_DIR="$(mktemp -d /tmp/system-audit.XXXXXX)"

    # Everything printed from now on also goes to the log (without colors).
    # tee/sed ignore Ctrl-C/TERM (they stop at end of input), so an interrupted run
    # still gets its last lines into the log.
    exec > >(trap '' INT TERM; tee >(trap '' INT TERM; sed -u -r 's/\x1B\[[0-9;]*[mK]//g' > "$LOG_FILE")) 2>&1
    TEE_PID=$!
    trap on_exit EXIT
    trap on_interrupt INT TERM
}

on_interrupt() {
    AUDIT_INTERRUPTED=true
    trap '' INT TERM   # a second Ctrl-C must not cut the summary short
    printf '\n\n  %sAudit interrupted.%s\n' "$C_CRIT" "$NC"
    print_scorecard
    exit 130
}

on_exit() {
    # Close our end of the log pipe and let tee/sed finish before writing the report
    exec >&- 2>&-
    [[ -n "$TEE_PID" ]] && wait "$TEE_PID" 2>/dev/null
    bg_stop_all
    [[ -n "$FINDINGS_FILE" ]] && write_findings_file
    [[ -n "$REPORT_FILE" ]] && write_report
    [[ -n "$WORK_DIR" ]] && rm -rf "$WORK_DIR"
}

print_banner() {
    local width=$TERM_WIDTH
    printf '%s%s%s\n' "$BOLD$BLUE" "$(repeat_glyph "$G_RULE" "$width")" "$NC"
    printf '  %sSystem Security & Optimization Audit%s  %sv%s%s\n' "$BOLD" "$NC" "$DIM" "$VERSION" "$NC"
    printf '%s%s%s\n' "$BOLD$BLUE" "$(repeat_glyph "$G_RULE" "$width")" "$NC"
    printf '  %-10s %s\n' "Host" "$(hostname 2>/dev/null) ($(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown OS}"), kernel $(uname -r))"
    printf '  %-10s %s\n' "Started" "$AUDIT_START_TIME_STR"
    printf '  %-10s %s\n' "Mode" "$(run_mode)"
    [[ -n "$ONLY_SECTIONS" ]] && printf '  %-10s %s\n' "Only" "$ONLY_SECTIONS"
    [[ -n "$SKIP_SECTIONS" ]] && printf '  %-10s %s\n' "Skipped" "$SKIP_SECTIONS"
    printf '  %-10s %s%s%s\n' "Report" "$CYAN" "$REPORT_FILE" "$NC"
    printf '  %-10s %s%d paths are skipped by filesystem scans (container/VM storage, pseudo filesystems)%s\n' \
        "Excluded" "$DIM" "${#SCAN_EXCLUDES[@]}" "$NC"
}

# --- Pre-flight -----------------------------------------------------------------
install_tool_package() {   # install_tool_package PACKAGE [SERVICE]
    local pkg="$1" service="${2:-}" out="$WORK_DIR/install-${1}.log"
    if with_spinner "Installing ${pkg} via ${PKG_MGR}" pkg_install "$pkg" > "$out" 2>&1; then
        log_pass "Package '${pkg}' installed successfully."
        AUDIT_INSTALLED_PKGS["$pkg"]=1
        if [[ "$AUTO_RESTART_SERVICES" == true && -n "$service" ]]; then
            restart_service "$service" "after package installation"
        fi
    else
        # The package manager's own reason, e.g. "Unable to locate package" or a held lock
        log_warn "Failed to install package '${pkg}' via ${PKG_MGR}:" \
            "$(grep -E '^(E|Error):' "$out" 2>/dev/null | tail -n 2 | grep . || tail -n 1 "$out" 2>/dev/null)"
    fi
}

# preflight_scan: look up every AUDIT_TOOLS entry, fill TOOL_FOUND and the PREFLIGHT_* lists.
# Missing entries are "tool|package|purpose"; PREFLIGHT_INSTALL holds the packages to offer.
PREFLIGHT_FOUND=0
PREFLIGHT_TOTAL=0
PREFLIGHT_MISSING_BASE=()
PREFLIGHT_MISSING_SCAN=()
PREFLIGHT_OPTIONAL=()
PREFLIGHT_INSTALL=()

preflight_scan() {
    local entry tool apt_pkg dnf_pkg kind purpose pkg
    PREFLIGHT_FOUND=0
    PREFLIGHT_TOTAL=0
    PREFLIGHT_MISSING_BASE=()
    PREFLIGHT_MISSING_SCAN=()
    PREFLIGHT_OPTIONAL=()
    PREFLIGHT_INSTALL=()
    for entry in "${AUDIT_TOOLS[@]}"; do
        IFS='|' read -r tool apt_pkg dnf_pkg kind purpose <<< "$entry"
        case "$PKG_MGR" in
            apt) pkg=$apt_pkg ;;
            dnf) pkg=$dnf_pkg ;;
            *)   pkg="" ;;
        esac
        # Tools of the other distribution family (dnf on Debian, debsums on Fedora) do not apply
        [[ "$pkg" == - ]] && continue
        PREFLIGHT_TOTAL=$((PREFLIGHT_TOTAL + 1))
        if command -v "$tool" &>/dev/null; then
            TOOL_FOUND["$tool"]=1
            PREFLIGHT_FOUND=$((PREFLIGHT_FOUND + 1))
            continue
        fi
        TOOL_FOUND["$tool"]=0
        # Tools of an opt-in test count only when that test was requested
        if [[ "$kind" == loadtest ]]; then
            [[ "${THERMAL_TEST_SECONDS:-0}" -gt 0 ]] && kind=scan || kind=context
        fi
        case "$kind" in
            context) PREFLIGHT_OPTIONAL+=("$tool") ;;
            scan)
                PREFLIGHT_MISSING_SCAN+=("${tool}|${pkg}|${purpose}")
                if [[ -n "$pkg" && " ${PREFLIGHT_INSTALL[*]} " != *" ${pkg} "* ]]; then
                    PREFLIGHT_INSTALL+=("$pkg")
                fi
                ;;
            *) PREFLIGHT_MISSING_BASE+=("${tool}|${pkg}|${purpose}") ;;
        esac
    done
}

# ask_yes_no QUESTION: one key press, "y" means yes, anything else (or 2 minutes of silence)
# means no. Asked only in interactive runs; the key is read from the terminal itself, so
# piped input cannot answer it.
ask_yes_no() {
    [[ "$STDOUT_IS_TTY" == true && -t 0 ]] || return 1
    local answer=""
    printf '  %s?%s %s %s[y/N]%s ' "$C_WARN" "$NC" "$1" "$BOLD" "$NC"
    read -r -s -n 1 -t 120 answer < /dev/tty
    if [[ "$answer" == [Yy] ]]; then
        printf 'yes\n'
        return 0
    fi
    printf 'no\n'
    return 1
}

# pkg_install_hint PACKAGE...: the command that installs the packages the way --install does
pkg_install_hint() {
    case "$PKG_MGR" in
        apt) echo "apt install --no-install-recommends $*" ;;
        dnf) echo "dnf install --setopt=install_weak_deps=False $*" ;;
    esac
}

install_missing_tools() {
    step "Installing missing audit tools"
    pkg_index_stale && refresh_step "APT package index (older than a day)" apt-get update -qq
    local pkg tool
    for pkg in "${PREFLIGHT_INSTALL[@]}"; do
        case "$pkg" in
            clamav|clamav-freshclam) install_tool_package "$pkg" clamav-freshclam ;;
            *) install_tool_package "$pkg" ;;
        esac
    done
    # Look the tools up again: one package can bring several (clamav also brings freshclam)
    for tool in "${!TOOL_FOUND[@]}"; do
        [[ "${TOOL_FOUND[$tool]}" -eq 0 ]] && command -v "$tool" &>/dev/null && TOOL_FOUND["$tool"]=1
    done
    return 0
}

preflight_tools() {
    printf '\n%s%s%s\n' "$BOLD$BLUE" "$(rule_title "Pre-flight: tools")" "$NC"
    detect_pkg_mgr
    preflight_scan

    printf '  %s[ OK ]%s %d of %d tools available, package manager: %s%s%s\n' "$C_OK" "$NC" \
        "$PREFLIGHT_FOUND" "$PREFLIGHT_TOTAL" "$CYAN" "${PKG_MGR:-none}" "$NC"
    local entry tool pkg purpose
    if [[ ${#PREFLIGHT_MISSING_BASE[@]} -gt 0 || ${#PREFLIGHT_MISSING_SCAN[@]} -gt 0 ]]; then
        printf '  %s[MISS]%s Missing tools (the checks that need them are skipped):\n' "$C_WARN" "$NC"
        for entry in "${PREFLIGHT_MISSING_BASE[@]}" "${PREFLIGHT_MISSING_SCAN[@]}"; do
            IFS='|' read -r tool pkg purpose <<< "$entry"
            printf '         %-12s %s%-16s%s %s\n' "$tool" "$CYAN" "${pkg:-(no package)}" "$NC" "$purpose"
        done
    fi
    [[ ${#PREFLIGHT_OPTIONAL[@]} -gt 0 ]] && note "Not installed, used only when present: ${PREFLIGHT_OPTIONAL[*]}"
    [[ ${#PREFLIGHT_INSTALL[@]} -gt 0 && -n "$PKG_MGR" ]] || return 0

    if [[ "$INSTALL_MISSING_PKGS" != true ]] \
       && ask_yes_no "Install the missing package(s) now: ${PREFLIGHT_INSTALL[*]}?"; then
        INSTALL_MISSING_PKGS=true
    fi
    if [[ "$INSTALL_MISSING_PKGS" == true ]]; then
        install_missing_tools
    else
        printf '  %s%s install:%s sudo %s  %s(or run with --install)%s\n' "$GREEN" "$G_FIX" "$NC" \
            "$(pkg_install_hint "${PREFLIGHT_INSTALL[@]}")" "$DIM" "$NC"
    fi
}

# --- Opt-in changes: --fix, --update-db -----------------------------------------
# Machine-specific fixes from the system runbook (GTK / ALSA / wtmpdb problems seen before)
apply_runbook_fixes() {
    step "Runbook fixes (wtmpdb, GTK, ALSA)"
    local fixes=0

    # 1. PAM wtmpdb SQLite database permissions (/var/log/wtmp.db -> root:utmp 664)
    if [[ -f "/var/log/wtmp.db" ]]; then
        local w_perm w_owner
        w_perm=$(file_mode /var/log/wtmp.db)
        w_owner=$(stat -c "%U:%G" /var/log/wtmp.db 2>/dev/null)
        if [[ "$w_owner" != "root:utmp" || "$w_perm" != "664" ]]; then
            echo -e "  - ${YELLOW}System Runbook Sec 2.3:${NC} Fixing /var/log/wtmp.db permissions (${w_owner} ${w_perm} -> root:utmp 664)..."
            if chown root:utmp /var/log/wtmp.db 2>/dev/null && chmod 664 /var/log/wtmp.db 2>/dev/null; then
                log_pass "Fixed /var/log/wtmp.db permissions to root:utmp 664 (Resolved PAM wtmpdb SQLITE_READONLY error 8)."
                fixes=$((fixes + 1))
            else
                log_warn "Failed to set /var/log/wtmp.db permissions to root:utmp 664."
            fi
        else
            log_pass "/var/log/wtmp.db permissions verified (root:utmp 664)."
        fi
    fi

    # 2. GTK 3 theme parsing error ('!important' in ~/.config/gtk-3.0/gtk.css)
    local user uid home shell gtk_css
    while IFS=: read -r user uid home shell; do
        gtk_css="$home/.config/gtk-3.0/gtk.css"
        if [[ -f "$gtk_css" ]] && grep -q "!important" "$gtk_css" 2>/dev/null; then
            echo -e "  - ${YELLOW}System Runbook Sec 2.1:${NC} Removing '!important' from ${gtk_css} for user ${user}..."
            sed -i 's/\s*!important//g' "$gtk_css" 2>/dev/null
            log_pass "Removed '!important' from ${gtk_css} (Resolved GTK 3 CSS theme parsing errors)."
            fixes=$((fixes + 1))
        fi
    done < <(all_accounts)

    # 3. ALSA restore udev rule: GOTO="alsa_restore_std" has no matching LABEL (the second
    #    LABEL="alsa_restore_go" should be "alsa_restore_std"). Override in /etc unless fixed.
    local alsa_rule="90-alsa-restore.rules" std_label='LABEL="alsa_restore_std"'
    if [[ -f "/usr/lib/udev/rules.d/${alsa_rule}" ]] \
       && ! grep -q "$std_label" "/usr/lib/udev/rules.d/${alsa_rule}" \
       && ! grep -qs "$std_label" "/etc/udev/rules.d/${alsa_rule}"; then
        echo -e "  - ${YELLOW}System Runbook Sec 2.2:${NC} Creating override /etc/udev/rules.d/${alsa_rule} to fix GOTO label mismatch..."
        mkdir -p /etc/udev/rules.d 2>/dev/null
        # The SECOND line with LABEL="alsa_restore_go" is the one that must be renamed
        awk '/^LABEL="alsa_restore_go"/ && ++n == 2 {sub(/alsa_restore_go/, "alsa_restore_std")} 1' \
            "/usr/lib/udev/rules.d/${alsa_rule}" > "$WORK_DIR/${alsa_rule}" 2>/dev/null \
            && install -m 644 "$WORK_DIR/${alsa_rule}" "/etc/udev/rules.d/${alsa_rule}" 2>/dev/null
        if grep -qs "$std_label" "/etc/udev/rules.d/${alsa_rule}"; then
            have udevadm && udevadm control --reload-rules 2>/dev/null
            log_pass "Created fixed udev rule /etc/udev/rules.d/${alsa_rule} (LABEL=alsa_restore_std)."
            fixes=$((fixes + 1))
        else
            log_warn "Failed to create the fixed udev rule /etc/udev/rules.d/${alsa_rule}."
        fi
    fi

    [[ "$fixes" -gt 0 ]] && note "Applied ${fixes} runbook fix(es)."
}

apply_fixes() {
    printf '\n%s%s%s\n' "$BOLD$BLUE" "$(rule_title "Auto-fix (--fix)")" "$NC"
    local user uid home shell rc alias_cmd

    # Owner-only access for ~/.ssh and Minikube keys of root and regular users
    while IFS=: read -r user uid home shell; do
        if [[ -d "$home/.ssh" ]]; then
            chmod 700 "$home/.ssh" 2>/dev/null
            find "$home/.ssh" -maxdepth 1 -type f -exec chmod 600 {} + 2>/dev/null
        fi
        if [[ -d "$home/.minikube" ]]; then
            find "$home/.minikube" -name "*.pem" -exec chmod 600 {} + 2>/dev/null
        fi
    done < <(human_accounts)

    # Interactive safety aliases for root and the user who ran sudo
    for home in "$HOME" "$(invoking_home)"; do
        [[ -n "$home" ]] || continue
        for rc in "$home/.zshrc" "$home/.bashrc"; do
            [[ -f "$rc" ]] || continue
            for alias_cmd in rm cp mv; do
                grep -q "alias ${alias_cmd}=" "$rc" 2>/dev/null || echo "alias ${alias_cmd}='${alias_cmd} -i'" >> "$rc"
            done
        done
    done

    apply_runbook_fixes
    log_pass "Auto-fix completed: key permissions, safety aliases and runbook fixes applied."
}

# refresh_step LABEL CMD...: one database refresh with a spinner and an OK/failed line
refresh_step() {
    local step_label=$1
    shift
    if with_spinner "$step_label" "$@" &>/dev/null; then
        printf '  %s[ OK ]%s %s\n' "$C_OK" "$NC" "$step_label"
    else
        printf '  %s[FAIL]%s %s %s(offline, locked or already current)%s\n' "$C_WARN" "$NC" "$step_label" "$DIM" "$NC"
    fi
}

update_security_databases() {
    printf '\n%s%s%s\n' "$BOLD$BLUE" "$(rule_title "Updating security databases (--update-db)")" "$NC"
    case "$PKG_MGR" in
        apt) refresh_step "APT package index" apt-get update -qq ;;
        dnf) refresh_step "DNF repository metadata" dnf makecache --refresh ;;
    esac
    if have freshclam; then
        if unit_active clamav-freshclam; then
            note "ClamAV signatures are kept current by the clamav-freshclam daemon."
        else
            refresh_step "ClamAV virus signatures" freshclam --quiet
        fi
    fi
    have fwupdmgr && refresh_step "Firmware metadata (LVFS)" timeout 120 fwupdmgr refresh --force
    have trivy && refresh_step "Trivy vulnerability database" trivy image --download-db-only
    return 0
}
