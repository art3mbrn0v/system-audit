# Presentation, findings, scoring and reports.
#
# A finding is the result of ONE check: log_pass/log_warn/log_crit/log_info MESSAGE [DETAIL...].
# Affected objects (files, users, packages ...) go into the DETAIL arguments, so a check
# that finds 160 bad directories is still one finding and weighs once in the score.
# A command that resolves the finding can be attached: log_warn --fix "COMMAND" MESSAGE ...

# ---------------------------------------------------------------------------------------------
# Terminal capabilities: colors, Unicode glyphs, width, spinner

G_RULE="=" G_SUB=">" G_DOT="-" G_ARROW="->" G_FIX="->" G_END="\`-" G_BAR_ON="#" G_BAR_OFF="-"
SPIN_FRAMES=('|' '/' '-' '\')

init_presentation() {
    local color=false cols=""
    case "$USE_COLOR" in
        always) color=true ;;
        never)  color=false ;;
        *)      [[ "$STDOUT_IS_TTY" == true && -z "${NO_COLOR:-}" && "${TERM:-dumb}" != dumb ]] && color=true ;;
    esac
    if [[ "$color" == true ]]; then
        RED=$'\e[31m' GREEN=$'\e[32m' YELLOW=$'\e[33m' BLUE=$'\e[34m' CYAN=$'\e[36m'
        BOLD=$'\e[1m' DIM=$'\e[2m' NC=$'\e[0m'
        C_OK=$'\e[1;32m' C_WARN=$'\e[1;33m' C_CRIT=$'\e[1;97;41m' C_INFO=$'\e[1;36m' C_SKIP=$'\e[2m'
    fi

    if [[ "$ORIGINAL_LOCALE" =~ [Uu][Tt][Ff]-?8 ]]; then
        G_RULE="━" G_SUB="▸" G_DOT="•" G_ARROW="→" G_FIX="↳" G_END="└" G_BAR_ON="█" G_BAR_OFF="░"
        SPIN_FRAMES=('⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏')
    fi

    # Width of the controlling terminal (stdout is redirected into tee later), 72..100 columns
    [[ "$STDOUT_IS_TTY" == true ]] && cols=$(stty size < /dev/tty 2>/dev/null | awk '{print $2}')
    [[ "$cols" =~ ^[0-9]+$ ]] || cols=${COLUMNS:-80}
    [[ "$cols" =~ ^[0-9]+$ ]] || cols=80
    (( cols > 100 )) && cols=100
    (( cols < 72 )) && cols=72
    TERM_WIDTH=$cols

    # The spinner draws on /dev/tty only, so it never reaches the log or a pipe
    if [[ "$STDOUT_IS_TTY" == true ]] && { : > /dev/tty; } 2>/dev/null; then
        SPINNER_ENABLED=true
    fi
}

# repeat_glyph GLYPH COUNT
repeat_glyph() {
    local out
    printf -v out '%*s' "$2" ''
    printf '%s' "${out// /$1}"
}

# rule_title TEXT: "== TEXT =========" across the terminal width (TEXT is ASCII)
rule_title() {
    local text=$1 fill
    fill=$(( TERM_WIDTH - ${#text} - 4 ))
    (( fill < 3 )) && fill=3
    printf '%s %s %s' "$(repeat_glyph "$G_RULE" 2)" "$text" "$(repeat_glyph "$G_RULE" "$fill")"
}

# ---------------------------------------------------------------------------------------------
# Counters and finding records

PASSED_COUNT=0
WARNING_COUNT=0
CRITICAL_COUNT=0
INFO_COUNT=0
TOTAL_CHECKS=0

# Parallel arrays, one entry per warn/crit/info finding
FINDING_SEV=()
FINDING_SECTION=()
FINDING_SHORT=()
FINDING_MSG=()
FINDING_DETAILS=()   # \n-separated
FINDING_FIX=()

SECTION_NO=0
SECTION_TOTAL=0
CURRENT_SECTION=""
CURRENT_SHORT=""
SECTION_STARTED=0
SEC_PASS=0 SEC_WARN=0 SEC_CRIT=0 SEC_INFO=0
SECTION_RESULTS=()   # "secs|pass|warn|crit|info|title|short" of finished sections

# section TITLE [SHORT]
section() {
    SECTION_NO=$((SECTION_NO + 1))
    CURRENT_SECTION="$1"
    CURRENT_SHORT="${2:-$1}"
    SEC_PASS=0 SEC_WARN=0 SEC_CRIT=0 SEC_INFO=0
    SECTION_STARTED=$SECONDS
    printf '\n%s%s%s\n' "$BOLD$BLUE" "$(rule_title "${SECTION_NO}/${SECTION_TOTAL}  $1")" "$NC"
}

subsection() { printf '\n  %s%s%s %s%s%s\n' "$CYAN" "$G_SUB" "$NC" "$BOLD" "$1" "$NC"; }
step()       { printf '\n  %s%s%s\n' "$CYAN" "$1" "$NC"; }
note()       { printf '  %s%s%s\n' "$DIM" "$1" "$NC"; }

# tally PASS WARN CRIT INFO: "3 ok · 1 warn" with the non-zero problem counts colored
tally() {
    local out="${1} ok"
    [[ "$2" -gt 0 ]] && out+=" ${G_DOT} ${YELLOW}${2} warn${NC}${DIM}"
    [[ "$3" -gt 0 ]] && out+=" ${G_DOT} ${RED}${3} crit${NC}${DIM}"
    [[ "$4" -gt 0 ]] && out+=" ${G_DOT} ${4} info"
    printf '%s' "$out"
}

section_end() {
    local secs=$(( SECONDS - SECTION_STARTED ))
    SECTION_RESULTS+=("${secs}|${SEC_PASS}|${SEC_WARN}|${SEC_CRIT}|${SEC_INFO}|${CURRENT_SECTION}|${CURRENT_SHORT}")
    printf '  %s%s %s %s %s%s\n' "$DIM" "$G_END" "$(tally "$SEC_PASS" "$SEC_WARN" "$SEC_CRIT" "$SEC_INFO")" \
        "$G_DOT" "$(format_duration "$secs")" "$NC"
}

# print_details DETAIL...: non-empty detail lines as a bulleted list, at most MAX_DETAILS
print_details() {
    local lines count line
    lines=$(printf '%s\n' "$@" | sed '/^[[:space:]]*$/d; s/^[[:space:]]*//')
    [[ -n "$lines" ]] || return 0
    count=$(wc -l <<< "$lines")
    while IFS= read -r line; do
        printf '       %s%s%s %s\n' "$DIM" "$G_DOT" "$NC" "$line"
    done < <(head -n "$MAX_DETAILS" <<< "$lines")
    [[ "$count" -gt "$MAX_DETAILS" ]] && printf '       %s... and %d more%s\n' "$DIM" $(( count - MAX_DETAILS )) "$NC"
    return 0
}

print_fix() { [[ -n "$1" ]] && printf '       %s%s fix:%s %s\n' "$GREEN" "$G_FIX" "$NC" "$1"; return 0; }

# _emit SEVERITY [--fix COMMAND] MESSAGE [DETAIL...]: count, record and print one finding
_emit() {
    local sev=$1 fix="" tag color msg_style=""
    shift
    if [[ "${1:-}" == "--fix" ]]; then
        fix=$2
        shift 2
    fi
    local msg=$1
    shift
    case "$sev" in
        pass) tag="[ OK ]" color=$C_OK
              PASSED_COUNT=$((PASSED_COUNT + 1)) SEC_PASS=$((SEC_PASS + 1)) ;;
        warn) tag="[WARN]" color=$C_WARN
              WARNING_COUNT=$((WARNING_COUNT + 1)) SEC_WARN=$((SEC_WARN + 1)) ;;
        crit) tag="[CRIT]" color=$C_CRIT msg_style=$BOLD
              CRITICAL_COUNT=$((CRITICAL_COUNT + 1)) SEC_CRIT=$((SEC_CRIT + 1)) ;;
        info) tag="[INFO]" color=$C_INFO
              INFO_COUNT=$((INFO_COUNT + 1)) SEC_INFO=$((SEC_INFO + 1)) ;;
    esac
    [[ "$sev" == info ]] || TOTAL_CHECKS=$((TOTAL_CHECKS + 1))
    if [[ "$sev" != pass ]]; then
        FINDING_SEV+=("$sev")
        FINDING_SECTION+=("$CURRENT_SECTION")
        FINDING_SHORT+=("$CURRENT_SHORT")
        FINDING_MSG+=("$msg")
        FINDING_DETAILS+=("$(printf '%s\n' "$@" | sed '/^[[:space:]]*$/d; s/^[[:space:]]*//')")
        FINDING_FIX+=("$fix")
    fi
    printf '  %s%s%s %s%s%s\n' "$color" "$tag" "$NC" "$msg_style" "$msg" "$NC"
    print_details "$@"
    print_fix "$fix"
}

log_pass() { _emit pass "$@"; }
log_warn() { _emit warn "$@"; }
log_crit() { _emit crit "$@"; }
# Informational: shown and kept in the report, NOT counted in the score
log_info() { _emit info "$@"; }
log_skip() { printf '  %s[SKIP]%s %s%s%s\n' "$C_SKIP" "$NC" "$DIM" "$1" "$NC"; }

# ---------------------------------------------------------------------------------------------
# Spinner: an animation on /dev/tty while a slow command runs

# _spinner_loop LABEL CALLER_PID: draws until killed or until the caller is gone
_spinner_loop() {
    local label=$1 caller=$2 i=0 start=$SECONDS n=${#SPIN_FRAMES[@]}
    trap 'printf "\r\e[K" > /dev/tty; exit 0' TERM
    while kill -0 "$caller" 2>/dev/null; do
        printf '\r  %s%s%s %s %s(%s)%s\e[K' "$CYAN" "${SPIN_FRAMES[i % n]}" "$NC" "$label" \
            "$DIM" "$(format_duration $(( SECONDS - start )))" "$NC" > /dev/tty
        i=$((i + 1))
        sleep 0.2
    done
    printf '\r\e[K' > /dev/tty
}

# with_spinner LABEL CMD...: run CMD in the foreground (its output and exit code unchanged)
# while a spinner shows that the audit is still working
with_spinner() {
    local label=$1 rc spinner_pid
    shift
    if [[ "$SPINNER_ENABLED" != true ]]; then
        "$@"
        return
    fi
    _spinner_loop "$label" "$BASHPID" > /dev/null 2>&1 &
    spinner_pid=$!
    "$@"
    rc=$?
    kill "$spinner_pid" 2>/dev/null
    wait "$spinner_pid" 2>/dev/null
    return "$rc"
}

# ---------------------------------------------------------------------------------------------
# Score and run summary

format_duration() {   # format_duration SECONDS
    local s="$1"
    if [[ "$s" -ge 60 ]]; then echo "$(( s / 60 ))m $(( s % 60 ))s"; else echo "${s}s"; fi
}

# plural N WORD: "1 note", "3 notes"
plural() { if [[ "$1" -eq 1 ]]; then echo "1 $2"; else echo "$1 ${2}s"; fi; }

# Criticals weigh heavily; warnings are capped so many small suggestions cannot zero the score
security_score() {
    local warn_penalty=$(( WARNING_COUNT > 25 ? 25 : WARNING_COUNT ))
    local score=$(( 100 - CRITICAL_COUNT * 12 - warn_penalty ))
    echo $(( score < 0 ? 0 : score ))
}

score_grade() {   # score_grade SCORE
    if   [[ "$1" -ge 90 ]]; then echo A
    elif [[ "$1" -ge 80 ]]; then echo B
    elif [[ "$1" -ge 65 ]]; then echo C
    elif [[ "$1" -ge 50 ]]; then echo D
    else echo F
    fi
}

run_mode() {
    if [[ "$AUTO_FIX" == true || "$INSTALL_MISSING_PKGS" == true || "$UPDATE_SECURITY_DATABASES" == true || "$CLEAN_CACHE" == true \
          || "$CLEAN_HISTORY" == true || "$AUTO_RESTART_SERVICES" == true || "$REFRESH_EXTERNAL_PASSWORDS" == true ]]; then
        echo -n "changes enabled via flags"
    else
        echo -n "report-only (no changes made)"
    fi
    [[ "$QUICK_MODE" == true ]] && echo -n ", quick (slow scanners skipped)"
    [[ "$OFFLINE_MODE" == true ]] && echo -n ", offline (no outbound probes)"
    [[ "${THERMAL_TEST_SECONDS:-0}" -gt 0 ]] && echo -n ", thermal test ${THERMAL_TEST_SECONDS}s"
    echo
}

# status_tag WARN CRIT: colored tag for a section with these counts, and its plain width 6
status_tag() {
    if [[ "$2" -gt 0 ]]; then printf '%s[CRIT]%s' "$C_CRIT" "$NC"
    elif [[ "$1" -gt 0 ]]; then printf '%s[WARN]%s' "$C_WARN" "$NC"
    else printf '%s[ OK ]%s' "$C_OK" "$NC"
    fi
}

# cell WIDTH VALUE [COLOR]: right-aligned number, '-' for zero, colored when non-zero
cell() {
    local out
    if [[ "$2" == 0 ]]; then
        printf -v out "%${1}s" '-'
        printf '%s%s%s' "$DIM" "$out" "$NC"
    else
        printf -v out "%${1}s" "$2"
        printf '%s%s%s' "${3:-}" "$out" "${3:+$NC}"
    fi
}

print_section_table() {
    [[ ${#SECTION_RESULTS[@]} -gt 0 ]] || return 0
    local entry secs pass warn crit info title short
    printf '\n  %s%-6s %-28s %5s %5s %5s %5s %8s%s\n' "$DIM" "" "Section" "ok" "warn" "crit" "info" "time" "$NC"
    for entry in "${SECTION_RESULTS[@]}"; do
        IFS='|' read -r secs pass warn crit info title short <<< "$entry"
        printf '  %s %-28s %s %s %s %s %8s\n' "$(status_tag "$warn" "$crit")" "${short:0:28}" \
            "$(cell 5 "$pass")" "$(cell 5 "$warn" "$YELLOW")" "$(cell 5 "$crit" "$RED")" \
            "$(cell 5 "$info")" "$(format_duration "$secs")"
    done
}

# The warnings and critical findings again, in one place, with their fix commands
print_findings_summary() {
    local sev i shown=0 details total ndetails line width=0 pad
    local -A label=([crit]="Critical findings" [warn]="Warnings")
    # The section column is as wide as the longest short title among the listed findings
    for i in "${!FINDING_SEV[@]}"; do
        [[ "${FINDING_SEV[$i]}" == info ]] && continue
        [[ ${#FINDING_SHORT[$i]} -gt $width ]] && width=${#FINDING_SHORT[$i]}
    done
    pad=$(( width + 10 ))
    for sev in crit warn; do
        total=0
        for i in "${!FINDING_SEV[@]}"; do [[ "${FINDING_SEV[$i]}" == "$sev" ]] && total=$((total + 1)); done
        [[ "$total" -gt 0 ]] || continue
        shown=1
        printf '\n  %s%s (%d)%s\n' "$BOLD" "${label[$sev]}" "$total" "$NC"
        for i in "${!FINDING_SEV[@]}"; do
            [[ "${FINDING_SEV[$i]}" == "$sev" ]] || continue
            if [[ "$sev" == crit ]]; then printf '  %s[CRIT]%s' "$C_CRIT" "$NC"; else printf '  %s[WARN]%s' "$C_WARN" "$NC"; fi
            printf ' %s%-*s%s %s\n' "$DIM" "$width" "${FINDING_SHORT[$i]}" "$NC" "${FINDING_MSG[$i]}"
            details=${FINDING_DETAILS[$i]}
            if [[ -n "$details" ]]; then
                while IFS= read -r line; do
                    printf '%*s%s%s %s%s\n' "$pad" "" "$DIM" "$G_DOT" "$line" "$NC"
                done < <(head -n 3 <<< "$details")
                ndetails=$(wc -l <<< "$details")
                [[ "$ndetails" -gt 3 ]] && printf '%*s%s... and %d more (see the report)%s\n' "$pad" "" "$DIM" $(( ndetails - 3 )) "$NC"
            fi
            [[ -n "${FINDING_FIX[$i]}" ]] && printf '%*s%s%s fix:%s %s\n' "$pad" "" "$GREEN" "$G_FIX" "$NC" "${FINDING_FIX[$i]}"
        done
    done
    [[ "$shown" -eq 1 ]] || printf '\n  %sNo warnings and no critical findings.%s\n' "$GREEN" "$NC"
}

print_scorecard() {
    local duration score grade grade_color width=24 filled bar slowest
    duration=$(( $(date +%s) - AUDIT_START_TIME_SEC ))
    score=$(security_score)
    grade=$(score_grade "$score")
    case "$grade" in
        A|B) grade_color=$GREEN ;;
        C)   grade_color=$YELLOW ;;
        *)   grade_color=$RED ;;
    esac
    filled=$(( score * width / 100 ))
    bar="$(repeat_glyph "$G_BAR_ON" "$filled")${DIM}$(repeat_glyph "$G_BAR_OFF" $(( width - filled )))"

    printf '\n%s%s%s\n' "$BOLD$BLUE" "$(rule_title "Summary")" "$NC"
    if [[ "$AUDIT_INTERRUPTED" == true ]]; then
        printf '\n  %sINTERRUPTED after %d of %d sections - the results below are incomplete.%s\n' \
            "$C_CRIT" "${#SECTION_RESULTS[@]}" "$SECTION_TOTAL" "$NC"
    fi
    print_section_table
    print_findings_summary
    [[ "$AUDIT_INTERRUPTED" == true ]] || print_changes

    slowest=$(printf '%s\n' "${SECTION_RESULTS[@]}" | sed '/^$/d' | sort -t'|' -k1,1nr | head -n 3 \
        | while IFS='|' read -r secs _ _ _ _ _ short; do printf '%s %s, ' "$short" "$(format_duration "$secs")"; done)
    echo
    printf '  %-9s %s%s%d/100  %s%s   %s%s%s\n' "Score" "$BOLD" "$grade_color" "$score" "$grade" "$NC" \
        "$grade_color" "$bar" "$NC"
    printf '  %-9s %s%s%s %s %s%s%s %s %d passed %s %s  %s(%s)%s\n' "Findings" \
        "$( [[ $CRITICAL_COUNT -gt 0 ]] && printf '%s' "$RED$BOLD")" "$CRITICAL_COUNT critical" "$NC" "$G_DOT" \
        "$( [[ $WARNING_COUNT -gt 0 ]] && printf '%s' "$YELLOW")" "$(plural "$WARNING_COUNT" warning)" "$NC" "$G_DOT" \
        "$PASSED_COUNT" "$G_DOT" "$(plural "$INFO_COUNT" note)" "$DIM" "$(plural "$TOTAL_CHECKS" check)" "$NC"
    changes_summary &>/dev/null && printf '  %-9s %s\n' "Changes" "$(changes_summary)"
    printf '  %-9s %s %s(%s %s %s)%s\n' "Duration" "$(format_duration "$duration")" "$DIM" \
        "${AUDIT_START_TIME_STR#* }" "$G_ARROW" "$(date '+%H:%M:%S')" "$NC"
    [[ -n "$slowest" ]] && printf '  %-9s %s%s%s\n' "Slowest" "$DIM" "${slowest%, }" "$NC"
    printf '  %-9s %s\n' "Mode" "$(run_mode)"
    printf '  %-9s %s%s%s\n' "Report" "$CYAN" "$REPORT_FILE" "$NC"
    printf '  %-9s %s%s%s\n' "Log" "$CYAN" "$LOG_FILE" "$NC"
    printf '%s%s%s\n' "$BOLD$BLUE" "$(repeat_glyph "$G_RULE" "$TERM_WIDTH")" "$NC"
}

# ---------------------------------------------------------------------------------------------
# Markdown report

# Markdown text must not break the list layout: backticks -> quotes
md_escape() { sed 's/`/'"'"'/g' <<< "$1"; }
md_code()   { printf '`%s`' "$(sed 's/^[[:space:]]*//; s/`/'"'"'/g' <<< "$1")"; }

# write_findings_md SEVERITY HEADING: one Markdown list of all findings with that severity
write_findings_md() {
    local sev="$1" heading="$2" i count=0 details lines total line
    for i in "${!FINDING_SEV[@]}"; do
        [[ "${FINDING_SEV[$i]}" == "$sev" ]] && count=$((count + 1))
    done
    echo "## ${heading} (${count})"
    echo
    if [[ "$count" -eq 0 ]]; then
        echo "None."
        echo
        return
    fi
    for i in "${!FINDING_SEV[@]}"; do
        [[ "${FINDING_SEV[$i]}" == "$sev" ]] || continue
        echo "- **${FINDING_SECTION[$i]}**: $(md_escape "${FINDING_MSG[$i]}")"
        details="${FINDING_DETAILS[$i]}"
        if [[ -n "$details" ]]; then
            total=$(wc -l <<< "$details")
            lines=$(head -n "$MAX_DETAILS" <<< "$details")
            while IFS= read -r line; do
                echo "  - $(md_code "$line")"
            done <<< "$lines"
            [[ "$total" -gt "$MAX_DETAILS" ]] && echo "  - ... and $(( total - MAX_DETAILS )) more (see the log)"
        fi
        [[ -n "${FINDING_FIX[$i]}" ]] && echo "  - **Fix:** $(md_code "${FINDING_FIX[$i]}")"
    done
    echo
}

write_sections_md() {
    [[ ${#SECTION_RESULTS[@]} -gt 0 ]] || return 0
    local entry secs pass warn crit info title short status
    echo "## Sections"
    echo
    echo "| Section | Status | OK | Warn | Crit | Info | Time |"
    echo "|---|---|--:|--:|--:|--:|--:|"
    for entry in "${SECTION_RESULTS[@]}"; do
        IFS='|' read -r secs pass warn crit info title short <<< "$entry"
        if [[ "$crit" -gt 0 ]]; then status="critical"
        elif [[ "$warn" -gt 0 ]]; then status="warning"
        else status="ok"
        fi
        echo "| ${title} | ${status} | ${pass} | ${warn} | ${crit} | ${info} | $(format_duration "$secs") |"
    done
    echo
}

# The Markdown report: run summary, changes, findings by severity, sections
write_report() {
    local duration score
    duration=$(( $(date +%s) - AUDIT_START_TIME_SEC ))
    score=$(security_score)
    {
        echo "# System Security Audit: $(hostname 2>/dev/null)"
        echo
        [[ "$AUDIT_INTERRUPTED" == true ]] && echo "> **Interrupted** - results cover only the sections completed before the interruption." && echo
        echo "| | |"
        echo "|---|---|"
        echo "| Started | ${AUDIT_START_TIME_STR} |"
        echo "| Duration | $(format_duration "$duration") |"
        echo "| Version / mode | ${VERSION} / $(run_mode) |"
        echo "| Sections | ${#SECTION_RESULTS[@]} of ${SECTION_TOTAL}${ONLY_SECTIONS:+ (only: ${ONLY_SECTIONS})}${SKIP_SECTIONS:+ (skipped: ${SKIP_SECTIONS})} |"
        echo "| Checks | ${TOTAL_CHECKS}: ${PASSED_COUNT} passed, $(plural "$WARNING_COUNT" warning), ${CRITICAL_COUNT} critical; $(plural "$INFO_COUNT" note) |"
        echo "| **Security score** | **${score}/100 (grade $(score_grade "$score"))** |"
        changes_summary &>/dev/null && echo "| Since previous audit | $(changes_summary) |"
        echo "| Full output | \`$(basename "$LOG_FILE")\` |"
        echo
        write_changes_md
        write_findings_md crit "Critical findings"
        write_findings_md warn "Warnings"
        write_findings_md info "Notes"
        write_sections_md
    } > "$REPORT_FILE"
}

# ---------------------------------------------------------------------------------------------
# Comparison with the previous run.
# Every run saves its findings as audit-<stamp>.findings (tab-separated):
#   #  version=..  quick=..  interrupted=..  score=..     header
#   S  section title                                       a section that finished
#   F  severity  section  message                          a finding
#   D  severity  section  message  detail                  one detail line of that finding
# Matching ignores what changes between runs anyway: every number in a message (counts, sizes)
# and the volatile numbers in details (sizes, percentages, ages, PIDs, times). Other numbers in
# details stay significant: a new port, mode or kernel version is a real change.

CHANGES=""      # NEW / ITEM / GONE lines (tab-separated) versus the previous run
PREV_LABEL=""   # date of the run compared with
PREV_SCORE=""

write_findings_file() {
    local i entry line
    {
        printf '#\tversion=%s\tquick=%s\tinterrupted=%s\tscore=%s\n' \
            "$VERSION" "$QUICK_MODE" "$AUDIT_INTERRUPTED" "$(security_score)"
        for entry in "${SECTION_RESULTS[@]}"; do
            IFS='|' read -r _ _ _ _ _ line _ <<< "$entry"
            printf 'S\t%s\n' "$line"
        done
        for i in "${!FINDING_SEV[@]}"; do
            printf 'F\t%s\t%s\t%s\n' "${FINDING_SEV[$i]}" "${FINDING_SECTION[$i]}" "${FINDING_MSG[$i]//$'\t'/ }"
            [[ -n "${FINDING_DETAILS[$i]}" ]] || continue
            while IFS= read -r line; do
                printf 'D\t%s\t%s\t%s\t%s\n' "${FINDING_SEV[$i]}" "${FINDING_SECTION[$i]}" \
                    "${FINDING_MSG[$i]//$'\t'/ }" "${line//$'\t'/ }"
            done <<< "${FINDING_DETAILS[$i]}"
        done
    } > "$FINDINGS_FILE"
}

# previous_findings_file: newest earlier complete run in the same mode (--quick or full)
# that covered at least as many sections as this one
previous_findings_file() {
    local f header
    while IFS= read -r f; do
        [[ "$f" == "$FINDINGS_FILE" ]] && continue
        header=$(head -n 1 "$f" 2>/dev/null)
        [[ "$header" == *$'\t'"quick=${QUICK_MODE}"$'\t'* && "$header" == *$'\t'"interrupted=false"$'\t'* ]] || continue
        [[ "$(grep -c '^S' "$f")" -ge "$SECTION_TOTAL" ]] || continue
        echo "$f"
        return 0
    done < <(find "$REPORT_DIR" -maxdepth 1 -type f -name 'audit-*.findings' 2>/dev/null | sort -r)
    return 1
}

# Warnings and criticals that are new, have new detail lines, or are gone. Only sections
# that ran in both audits are compared (matched by title); notes (info) are ignored.
compare_with_previous() {
    local prev
    prev=$(previous_findings_file) || return 0
    PREV_LABEL=$(basename "$prev" .findings | sed -E 's/^audit-([0-9-]+)_([0-9]+)-([0-9]+)-[0-9]+$/\1 \2:\3/')
    PREV_SCORE=$(head -n 1 "$prev" | grep -oE 'score=[0-9]+' | cut -d= -f2)
    CHANGES=$(awk -F'\t' -v OFS='\t' '
        function norm(s) { gsub(/[0-9]+([.,][0-9]+)?/, "#", s); gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
        function dnorm(s) {
            gsub(/PID [0-9]+/, "PID #", s)
            gsub(/[0-9][0-9]?:[0-9][0-9](:[0-9][0-9])?/, "#", s)
            gsub(/[0-9]+([.,][0-9]+)? ?(%|[KMGTP]i?B|[KMGTP] |[KMGTP]$|bytes|days|day|hours|min)/, "#", s)
            gsub(/^[ \t]+|[ \t]+$/, "", s); return s
        }
        FNR == NR {
            if ($1 == "S") ps[$2] = 1
            else if ($1 == "F" && $2 != "info") { k = $2 SUBSEP $3 SUBSEP norm($4); pf[k] = 1; pmsg[k] = $4 }
            else if ($1 == "D" && $2 != "info") pd[$2 SUBSEP $3 SUBSEP norm($4) SUBSEP dnorm($5)] = 1
            next
        }
        $1 == "S" { cs[$2] = 1; next }
        $1 == "F" && $2 != "info" {
            k = $2 SUBSEP $3 SUBSEP norm($4); cf[k] = 1
            if (($3 in ps) && !(k in pf)) print "NEW", $2, $3, $4
            next
        }
        $1 == "D" && $2 != "info" {
            k = $2 SUBSEP $3 SUBSEP norm($4)
            if ((k in pf) && !((k SUBSEP dnorm($5)) in pd)) print "ITEM", $2, $3, $4, $5
        }
        END { for (k in pf) { split(k, a, SUBSEP); if ((a[2] in cs) && !(k in cf)) print "GONE", a[1], a[2], pmsg[k] } }
    ' "$prev" "$FINDINGS_FILE" | sort -s -t $'\t' -k1,1r -k2,2)
}

change_count() {
    local n=0
    [[ -n "$CHANGES" ]] && n=$(grep -c "^$1"$'\t' <<< "$CHANGES")
    echo "$n"
}

sev_label() { if [[ "$1" == crit ]]; then echo CRITICAL; else echo WARN; fi; }

print_changes() {
    if [[ -z "$PREV_LABEL" ]]; then
        printf '\n  %sNo earlier complete audit in this mode to compare with - the next run will show what changed.%s\n' "$DIM" "$NC"
        return 0
    fi
    printf '\n  %sChanges since the previous audit (%s)%s\n' "$BOLD" "$PREV_LABEL" "$NC"
    if [[ -z "$CHANGES" ]]; then
        echo "  No new or resolved warnings / critical findings."
        return 0
    fi
    local kind sev _section msg detail color last=""
    while IFS=$'\t' read -r kind sev _section msg detail; do
        if [[ "$sev" == crit ]]; then color=$RED; else color=$YELLOW; fi
        case "$kind" in
            NEW)  printf '  %s+ new%s      %s[%s]%s %s\n' "$color" "$NC" "$DIM" "$(sev_label "$sev")" "$NC" "$msg" ;;
            ITEM)
                [[ "$msg" != "$last" ]] && printf '  %s+ items%s    %s[%s]%s %s\n' "$color" "$NC" "$DIM" "$(sev_label "$sev")" "$NC" "$msg"
                printf '%15s%s%s%s %s\n' "" "$color" "+" "$NC" "${detail#"${detail%%[![:space:]]*}"}"
                last=$msg
                ;;
            GONE) printf '  %s- resolved%s %s[%s]%s %s\n' "$GREEN" "$NC" "$DIM" "$(sev_label "$sev")" "$NC" "$msg" ;;
        esac
    done <<< "$CHANGES"
}

# Markdown version for the report
write_changes_md() {
    [[ -n "$PREV_LABEL" ]] || return 0
    echo "## Changes since the previous audit (${PREV_LABEL})"
    echo
    if [[ -z "$CHANGES" ]]; then
        echo "No new or resolved warnings / critical findings."
        echo
        return 0
    fi
    local kind sev section msg detail last=""
    while IFS=$'\t' read -r kind sev section msg detail; do
        case "$kind" in
            NEW)  echo "- **New** ($(sev_label "$sev")) ${section}: $(md_escape "$msg")" ;;
            ITEM)
                [[ "$msg" != "$last" ]] && echo "- **New items** ($(sev_label "$sev")) ${section}: $(md_escape "$msg")"
                echo "  - $(md_code "$detail")"
                last=$msg
                ;;
            GONE) echo "- **Resolved** ($(sev_label "$sev")) ${section}: $(md_escape "$msg")" ;;
        esac
    done <<< "$CHANGES"
    echo
}

# One line for the summary / report table
changes_summary() {
    [[ -n "$PREV_LABEL" ]] || return 1
    local score
    score=$(security_score)
    echo -n "$(change_count NEW) new, $(change_count ITEM) with new items, $(change_count GONE) resolved"
    [[ -n "$PREV_SCORE" ]] && echo -n "; score ${PREV_SCORE} -> ${score}"
    echo " (vs ${PREV_LABEL})"
}
