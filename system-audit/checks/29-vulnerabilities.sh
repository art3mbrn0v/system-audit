# Known vulnerabilities: CPU hardware flaws (Spectre, Meltdown and successors) and CVEs in
# installed packages (Debian Security Tracker via debsecan). Pending security updates, services
# running outdated libraries and firmware updates are checked in their own sections.

CPU_FLAWS_DIR=/sys/devices/system/cpu/vulnerabilities

# Kernel name of a CPU flaw -> "common name|CVE IDs" (see the kernel documentation:
# https://docs.kernel.org/admin-guide/hw-vuln/). Names the table does not know are shown as is.
declare -A CPU_FLAW_INFO=(
    [meltdown]="Meltdown|CVE-2017-5754"
    [spectre_v1]="Spectre v1|CVE-2017-5753"
    [spectre_v2]="Spectre v2|CVE-2017-5715"
    [spec_store_bypass]="Speculative Store Bypass|CVE-2018-3639"
    [l1tf]="L1 Terminal Fault|CVE-2018-3615, CVE-2018-3620, CVE-2018-3646"
    [mds]="Microarchitectural Data Sampling|CVE-2018-12126, CVE-2018-12127, CVE-2018-12130, CVE-2019-11091"
    [tsx_async_abort]="TSX Asynchronous Abort|CVE-2019-11135"
    [itlb_multihit]="iTLB multihit|CVE-2018-12207"
    [srbds]="Special Register Buffer Data Sampling|CVE-2020-0543"
    [mmio_stale_data]="MMIO Stale Data|CVE-2022-21123, CVE-2022-21125, CVE-2022-21166"
    [retbleed]="Retbleed|CVE-2022-29900, CVE-2022-29901"
    [spec_rstack_overflow]="Speculative Return Stack Overflow (Inception)|CVE-2023-20569"
    [gather_data_sampling]="Gather Data Sampling (Downfall)|CVE-2022-40982"
    [reg_file_data_sampling]="Register File Data Sampling|CVE-2023-28746"
    [tsa]="Transient Scheduler Attacks|CVE-2024-36350, CVE-2024-36357"
    [indirect_target_selection]="Indirect Target Selection|CVE-2024-28956"
    [vmscape]="VMScape|CVE-2025-40300"
)

# cpu_flaw_states [DIR]: "name|state|kernel text" per flaw the kernel knows.
# state: vulnerable | partial (mitigated, but a part such as SMT or BHI is not) | mitigated |
#        unaffected | unknown (e.g. "Unknown: Dependent on hypervisor status" in a VM)
cpu_flaw_states() {
    local dir=${1:-$CPU_FLAWS_DIR} f text state
    for f in "$dir"/*; do
        [[ -f "$f" && -r "$f" ]] || continue
        text=$(< "$f")
        case "$text" in
            "Not affected"*)        state=unaffected ;;
            Vulnerable*)            state=vulnerable ;;
            Mitigation*ulnerable*)  state=partial ;;
            Mitigation*)            state=mitigated ;;
            *)                      state=unknown ;;
        esac
        printf '%s|%s|%s\n' "${f##*/}" "$state" "$text"
    done
}

# cpu_flaw_label NAME: "Common name (CVE IDs)", or NAME when the table does not know it
cpu_flaw_label() {
    local info=${CPU_FLAW_INFO[$1]:-}
    if [[ -n "$info" ]]; then
        echo "${info%%|*} (${info#*|})"
    else
        echo "$1"
    fi
}

# cpu_flaws_unchecked [DIR]: labels of the flaws in CPU_FLAW_INFO the kernel has no file for.
# A kernel reports only the flaws known when it was built; on x86 it lists every flaw it knows
# (unaffected CPUs read "Not affected"), so a missing file means the kernel predates the flaw.
cpu_flaws_unchecked() {
    local dir=${1:-$CPU_FLAWS_DIR} name
    for name in "${!CPU_FLAW_INFO[@]}"; do
        [[ -e "$dir/$name" ]] || cpu_flaw_label "$name"
    done | LC_ALL=C sort
}

# microcode_package: the distribution package with CPU microcode for this processor
microcode_package() {
    local vendor
    vendor=$(awk -F': ' '/^vendor_id/ {print $2; exit}' /proc/cpuinfo 2>/dev/null)
    case "$PKG_MGR:$vendor" in
        apt:AuthenticAMD) echo amd64-microcode ;;
        apt:GenuineIntel) echo intel-microcode ;;
        dnf:AuthenticAMD) echo linux-firmware ;;
        dnf:GenuineIntel) echo microcode_ctl ;;
    esac
}

# bios_release: "vendor version, released YYYY-MM-DD" from DMI (empty when unknown)
bios_release() {
    local id=/sys/class/dmi/id vendor version date
    vendor=$(cat "$id/bios_vendor" 2>/dev/null)
    version=$(cat "$id/bios_version" 2>/dev/null)
    date=$(cat "$id/bios_date" 2>/dev/null)
    [[ -n "$version" ]] || return 0
    # DMI dates are MM/DD/YYYY
    [[ "$date" =~ ^([0-9]{2})/([0-9]{2})/([0-9]{4})$ ]] \
        && date="${BASH_REMATCH[3]}-${BASH_REMATCH[1]}-${BASH_REMATCH[2]}"
    echo "${vendor:+${vendor} }${version}${date:+, released ${date}}"
}

audit_cpu_flaws() {
    subsection "CPU Hardware Flaws (Spectre, Meltdown and successors)"
    if [[ ! -d "$CPU_FLAWS_DIR" ]]; then
        log_skip "The kernel does not report CPU flaws (no ${CPU_FLAWS_DIR})."
        return 0
    fi
    local name state text vulnerable=() partial=() unknown=() mitigated=0 unaffected=0
    while IFS='|' read -r name state text; do
        case "$state" in
            vulnerable) vulnerable+=("$(cpu_flaw_label "$name"): ${text}") ;;
            partial)    partial+=("$(cpu_flaw_label "$name"): ${text}") ;;
            mitigated)  mitigated=$((mitigated + 1)) ;;
            unaffected) unaffected=$((unaffected + 1)) ;;
            *)          unknown+=("$(cpu_flaw_label "$name"): ${text}") ;;
        esac
    done < <(cpu_flaw_states)

    local revision mc_pkg mc_missing=false bios fix
    revision=$(awk -F': ' '/^microcode/ {print $2; exit}' /proc/cpuinfo 2>/dev/null)
    mc_pkg=$(microcode_package)
    [[ -n "$mc_pkg" ]] && ! pkg_installed "$mc_pkg" && mc_missing=true
    bios=$(bios_release)
    if [[ ${#vulnerable[@]} -gt 0 ]]; then
        # Without a microcode package the kernel lacks the CPU's own fixes; with one, a newer
        # microcode usually comes only with a BIOS/UEFI update from the laptop or board vendor
        if [[ "$mc_missing" == true ]]; then
            fix="${PKG_MGR} install ${mc_pkg}$([[ "$PKG_MGR" == apt ]] && echo " (component non-free-firmware)"), then reboot"
        else
            fix="update the BIOS/UEFI from the vendor's support site${bios:+ (installed: ${bios})}, then reboot"
        fi
        log_warn --fix "$fix" "CPU flaws the kernel reports as NOT mitigated (data can leak between programs or from the kernel):" \
            "${vulnerable[@]}"
    else
        log_pass "No CPU flaw known to the kernel is left unmitigated: ${mitigated} mitigated, ${unaffected} do not affect this CPU."
    fi
    # Other architectures (arm64 ...) list only the flaws that concern them
    local unchecked=()
    [[ "$(uname -m)" =~ ^(x86_64|i[3-6]86)$ ]] && mapfile -t unchecked < <(cpu_flaws_unchecked)
    [[ ${#unchecked[@]} -gt 0 ]] && log_info --fix "install the newest kernel of the release, then reboot" \
        "The running kernel ($(uname -r)) predates these CPU flaws and cannot report or mitigate them:" "${unchecked[@]}"
    [[ ${#partial[@]} -gt 0 ]] && log_info "CPU flaws mitigated only in part (a risk mainly when untrusted code or VMs share the CPU):" "${partial[@]}"
    [[ ${#unknown[@]} -gt 0 ]] && note "Flaws with unknown state (common inside a VM): ${#unknown[@]}"
    # Debian/Ubuntu ship microcode as a separate package (non-free-firmware); Fedora includes
    # it. When a flaw is open, the warning above already names the package.
    if [[ "$PKG_MGR" == apt && "$mc_missing" == true && ${#vulnerable[@]} -eq 0 ]]; then
        log_warn --fix "apt install ${mc_pkg}" \
            "CPU microcode package '${mc_pkg}' is not installed: CPU security fixes are not loaded at boot (needs the non-free-firmware component)."
    fi
    local mc_state=""
    [[ -n "$mc_pkg" ]] && { [[ "$mc_missing" == true ]] && mc_state=", package ${mc_pkg} NOT installed" || mc_state=", package ${mc_pkg}"; }
    note "Microcode revision ${revision:-unknown}${mc_state}${bios:+; BIOS ${bios}}."
}

# debsecan_digest SUMMARY MAP: condense `debsecan --format summary` output
# ("CVE-ID binary-package (notes)") into lines, counting CVEs per source package
# (MAP: "binary<TAB>source" lines, as dpkg-query prints them):
#   fixed|source|count|first CVE IDs   a fix exists in the suite but is not installed
#   urgent|CVE-ID|source               no fix yet, remotely exploitable and high urgency
#   open|source|count                  no fix yet
#   total|open CVEs|fixed CVEs         unique CVE IDs
debsecan_digest() {
    awk '
        FNR == NR { split($0, m, "\t"); if (m[2] != "") src[m[1]] = m[2]; next }
        NF >= 2 && $1 ~ /^(CVE|TEMP)-/ {
            cve = $1; s = ($2 in src) ? src[$2] : $2; notes = ""
            if (match($0, /\(.*\)$/)) notes = substr($0, RSTART + 1, RLENGTH - 2)
            if (notes ~ /(^|, )fixed(,|$)/) {
                if (!((s, cve) in fx)) {
                    fx[s, cve] = 1
                    if (++nfix[s] <= 5) fixlist[s] = fixlist[s] " " cve
                }
                if (!(cve in fixed_ids)) { fixed_ids[cve] = 1; nfixed++ }
            } else {
                if (!((s, cve) in op)) { op[s, cve] = 1; nopen[s]++ }
                if (!(cve in open_ids)) { open_ids[cve] = 1; nopened++ }
                if (notes ~ /remotely exploitable/ && notes ~ /high urgency/ && !((s, cve) in ur)) {
                    ur[s, cve] = 1
                    print "urgent|" cve "|" s
                }
            }
        }
        END {
            for (s in nfix) print "fixed|" s "|" nfix[s] "|" substr(fixlist[s], 2)
            for (s in nopen) print "open|" s "|" nopen[s]
            print "total|" nopened + 0 "|" nfixed + 0
        }
    ' <(printf '%s\n' "$2") <(printf '%s\n' "$1")
}

audit_debian_cves() {
    subsection "Known CVEs in Installed Packages (Debian Security Tracker)"
    local os_id suite
    os_id=$(. /etc/os-release 2>/dev/null; echo "${ID:-}")
    suite=$(. /etc/os-release 2>/dev/null; echo "${VERSION_CODENAME:-}")
    if [[ "$PKG_MGR" != apt || "$os_id" != debian ]]; then
        note "The CVE match uses the Debian Security Tracker and runs on Debian only; pending security updates are listed in the Updates section."
        return 0
    fi
    if ! have debsecan; then
        log_info --fix "$(pkg_install_hint debsecan)" \
            "debsecan is not installed: installed packages are not matched against known CVEs."
        return 0
    fi
    if [[ "$OFFLINE_MODE" == true ]]; then
        log_skip "Debian Security Tracker download: skipped (--offline)."
        return 0
    fi
    if [[ -z "$suite" ]]; then
        log_skip "The Debian release name is unknown (VERSION_CODENAME is empty in /etc/os-release)."
        return 0
    fi

    local out rc err="$WORK_DIR/debsecan.err"
    out=$(with_spinner "Matching installed packages with the Debian Security Tracker" \
        timeout 180 debsecan --suite "$suite" --format summary 2> "$err")
    rc=$?
    if [[ $rc -ne 0 ]]; then
        log_info "debsecan failed (no network, or the tracker is unreachable): $(head -n 1 "$err" 2>/dev/null)"
        return 0
    fi
    if [[ -z "$out" ]]; then
        log_pass "No known CVE affects the installed packages (Debian Security Tracker, ${suite})."
        return 0
    fi

    local digest fixed=() urgent=() top=() kind a b c open_total=0 fixed_total=0
    digest=$(debsecan_digest "$out" "$(dpkg-query -W -f='${Package}\t${source:Package}\n' 2>/dev/null)")
    while IFS='|' read -r kind a b c; do
        case "$kind" in
            fixed)  fixed+=("${a}: ${b} CVE(s), e.g. ${c}") ;;
            urgent) urgent+=("${a} (${b})") ;;
            total)  open_total=$a; fixed_total=$b ;;
        esac
    done <<< "$digest"
    while IFS='|' read -r _ a b; do
        top+=("${a} (${b})")
    done < <(grep '^open|' <<< "$digest" | sort -t'|' -k3,3nr -k2,2 | head -n 5)

    if [[ ${#fixed[@]} -gt 0 ]]; then
        log_warn --fix "apt update && apt upgrade" \
            "${fixed_total} known CVE(s) have a fix in Debian that is not installed yet:" "${fixed[@]}"
    else
        log_pass "Every known CVE that Debian has fixed is patched on this system."
    fi
    [[ ${#urgent[@]} -gt 0 ]] && log_info "Open CVEs that the tracker marks remotely exploitable and high urgency (no Debian fix yet; consider removing the package if unused):" "${urgent[@]}"
    if [[ "$open_total" -gt 0 ]]; then
        note "${open_total} known CVE(s) have no fix in Debian yet (pending, or rated too minor for a security update). Most affected source packages: $(IFS=,; echo "${top[*]}" | sed 's/,/, /g')."
        note "Look one up: https://security-tracker.debian.org/tracker/<CVE-ID>"
    fi
}

section_vulnerabilities() {
    audit_cpu_flaws
    audit_debian_cves
    note "Pending security updates, a pending reboot and services running outdated libraries are in the Packages and Updates sections; firmware updates are in the Firmware & Wi-Fi section."
}

register_section vulns "Known Vulnerabilities: CPU Flaws & CVEs in Installed Packages" section_vulnerabilities "Known CVEs"
