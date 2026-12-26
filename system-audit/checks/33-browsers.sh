# Browsers: extensions every user installed (where they came from and what they may read),
# enterprise policies that force extensions, a proxy or a search engine on the browser (the
# usual footprint of adware and of "browser hijackers"), and system-wide proxy settings.
# Only extension metadata is read (lib/browser_extensions.py); history and cookies are not.

# Policy files that Chromium-family browsers and Firefox read at start
BROWSER_POLICY_GLOBS=(
    "/etc/opt/chrome/policies/managed/*.json"
    "/etc/opt/chrome/policies/recommended/*.json"
    "/etc/chromium/policies/managed/*.json"
    "/etc/chromium/policies/recommended/*.json"
    "/etc/chromium-browser/policies/managed/*.json"
    "/etc/brave/policies/managed/*.json"
    "/etc/opt/edge/policies/managed/*.json"
    "/etc/opt/vivaldi/policies/managed/*.json"
    "/etc/firefox/policies/policies.json"
    "/etc/firefox-esr/policies/policies.json"
    "/usr/lib/firefox/distribution/policies.json"
    "/usr/lib/firefox-esr/distribution/policies.json"
    "/usr/lib64/firefox/distribution/policies.json"
    "/opt/firefox/distribution/policies.json"
)

# browser_extension_rows: extension lines of every human account (see lib/browser_extensions.py)
browser_extension_rows() {
    local user uid home shell
    while IFS=: read -r user uid home shell; do
        [[ -d "$home" ]] || continue
        python3 -I "${AUDIT_LIB}/browser_extensions.py" extensions "$home" "$user" 2>/dev/null
    done < <(human_accounts)
}

# extension_findings ROWS: classify extension lines into
#   foreign|line   enabled, not from a store (unpacked, sideloaded, unsigned, self-hosted updates)
#   broad|line     enabled store extensions that may read every site or use powerful APIs
#   count|browser user|n
extension_findings() {
    awk -F'\t' '
        {
            who = $1 " " $2; n[who]++
            if ($8 != "yes") next
            line = $1 " (" $2 ", " $3 "): " $5 " " $6
            if ($7 != "store" || $11 != "") {
                why = ($7 == "store") ? "updates from " $11 : $7
                if ($7 != "store" && $11 != "") why = why ", updates from " $11
                print "foreign|" line " [" why "] id " $4
                next
            }
            what = ""
            if ($9 == "yes") what = "all websites"
            if ($10 != "") what = what (what != "" ? "; " : "") $10
            if (what != "") print "broad|" line " - " what
        }
        END { for (w in n) print "count|" w "|" n[w] }' <<< "$1"
}

audit_browser_extensions() {
    subsection "Browser Extensions (all users)"
    if ! have python3; then
        note "python3 not found - browser extensions are not read."
        return 0
    fi
    local rows findings foreign broad counts
    rows=$(browser_extension_rows)
    if [[ -z "$rows" ]]; then
        note "No browser extensions installed by users (Chrome, Chromium, Brave, Edge, Vivaldi, Firefox)."
        return 0
    fi
    findings=$(extension_findings "$rows")
    counts=$(awk -F'|' '$1 == "count" {printf "%s%s: %s", (n++ ? ", " : ""), $2, $3}' <<< "$findings")
    note "Extensions installed by users: ${counts}."
    foreign=$(awk -F'|' '$1 == "foreign" {print $2}' <<< "$findings")
    broad=$(awk -F'|' '$1 == "broad" {print $2}' <<< "$findings")
    if [[ -n "$foreign" ]]; then
        log_warn --fix "remove the ones you did not install on purpose (chrome://extensions, about:addons); developer-mode extensions get no store review" \
            "Enabled browser extensions that did not come from a store or update from their own server (how malicious extensions are usually installed):" "$foreign"
    else
        log_pass "Every enabled browser extension comes from the browser's store."
    fi
    [[ -n "$broad" ]] && log_info --fix "remove extensions you no longer use; in Chrome restrict site access to 'On click'" \
        "Extensions that can read and change every website you open (passwords, mail, banking) or use powerful browser APIs - keep only ones you trust:" "$broad"
    return 0
}

audit_browser_policies() {
    subsection "Browser Policies & Proxy Settings"
    local glob files=() f
    for glob in "${BROWSER_POLICY_GLOBS[@]}"; do
        for f in $glob; do [[ -f "$f" ]] && files+=("$f"); done
    done
    if [[ ${#files[@]} -eq 0 ]]; then
        log_pass "No enterprise policies are imposed on the installed browsers."
    elif have python3; then
        local path risky keys owner forced=() other=()
        while IFS=$'\t' read -r path risky keys; do
            [[ -n "$path" ]] || continue
            owner=$(pkg_owner "$path")
            if [[ -n "$risky" && -z "$owner" ]]; then
                forced+=("${path}: ${risky}")
            else
                other+=("${path}${owner:+ (package ${owner})}: ${keys:-empty}")
            fi
        done < <(python3 -I "${AUDIT_LIB}/browser_extensions.py" policies "${files[@]}" 2>/dev/null)
        [[ ${#forced[@]} -gt 0 ]] && log_warn --fix "delete the file unless your organisation manages this browser, then restart the browser (chrome://policy shows what is active)" \
            "Browser policies not installed by any package force extensions, a proxy, a home page or a search engine (typical of browser hijackers):" "${forced[@]}"
        [[ ${#other[@]} -gt 0 ]] && note "Browser policy files: $(IFS=';'; echo "${other[*]}" | sed 's/;/; /g')"
        [[ ${#forced[@]} -eq 0 ]] && log_pass "Browser policies do not force extensions, a proxy or a search engine."
    fi

    # A proxy sees (and with an added root certificate can read) all web traffic
    local proxies=() user uid home shell mode
    while read -r f; do
        proxies+=("/etc/environment: ${f}")
    done < <(grep -iE '^[[:space:]]*(export[[:space:]]+)?(https?|ftp|all)_proxy=' /etc/environment 2>/dev/null)
    while read -r f; do
        proxies+=("$f")
    done < <(grep -isE '^[[:space:]]*(export[[:space:]]+)?(https?|all)_proxy=' /etc/profile.d/*.sh 2>/dev/null | cut -c1-120)
    while IFS=: read -r user uid home shell; do
        [[ "$uid" -ge 1000 ]] || continue
        mode=$(user_gsettings "$user" "$home" org.gnome.system.proxy mode)
        case "$mode" in
            "'manual'") proxies+=("GNOME proxy of ${user}: manual ($(user_gsettings "$user" "$home" org.gnome.system.proxy.https host | tr -d "'"):$(user_gsettings "$user" "$home" org.gnome.system.proxy.https port))") ;;
            "'auto'")   proxies+=("GNOME proxy of ${user}: automatic ($(user_gsettings "$user" "$home" org.gnome.system.proxy autoconfig-url | tr -d "'"))") ;;
        esac
    done < <(human_accounts)
    if [[ ${#proxies[@]} -gt 0 ]]; then
        log_info --fix "remove proxy settings you did not set up (GNOME Settings > Network > Proxy, /etc/environment)" \
            "Web traffic goes through a proxy (fine for a company or a local filter; otherwise someone may be watching):" "${proxies[@]}"
    else
        log_pass "No system or desktop proxy is set."
    fi
}

section_browsers() {
    audit_browser_extensions
    audit_browser_policies
}

register_section browsers "Browsers: Extensions, Enterprise Policies & Proxy Settings" section_browsers "Browsers"
