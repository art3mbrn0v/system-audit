# Behavioral rootkit indicators (no signature database).

# is_own_descendant PID: PID belongs to this script's process tree
is_own_descendant() {
    local p="$1" pp
    for _ in {1..40}; do
        [[ "$p" == "$$" ]] && return 0
        pp=$(awk '/^PPid:/ {print $2}' "/proc/$p/status" 2>/dev/null)
        [[ -z "$pp" || "$pp" -le 1 ]] && return 1
        p="$pp"
    done
    return 1
}

# PIDs present in /proc but missing from ps. Race-safe: a PID must still exist and still be
# missing from a FRESH ps snapshot a second later, and must not be one of our own short-lived
# helpers (those caused false "hidden process" alarms before).
detect_hidden_pids() {
    local proc_pids ps_pids candidates pid
    proc_pids=$(find /proc -maxdepth 1 -type d -name '[0-9]*' -printf '%f\n' 2>/dev/null | sort)
    ps_pids=$(ps -e -o pid= 2>/dev/null | tr -d ' ' | sort)
    candidates=$(comm -23 <(echo "$proc_pids") <(echo "$ps_pids"))
    [[ -n "$candidates" ]] || return 0
    sleep 1
    ps_pids=$(ps -e -o pid= 2>/dev/null | tr -d ' ')
    for pid in $candidates; do
        [[ -d "/proc/$pid" ]] || continue              # short-lived process, already gone
        grep -qx "$pid" <<< "$ps_pids" && continue      # visible to ps now
        is_own_descendant "$pid" && continue            # helper spawned by this script
        echo "PID ${pid} (comm: $(cat "/proc/$pid/comm" 2>/dev/null), user: $(stat -c %U "/proc/$pid" 2>/dev/null))"
    done
}

# still_hidden PID: alive, missing from the ps process list (which reads the /proc directory)
# and not one of our own helpers. 'ps -p' is not used: it opens /proc/PID directly and would
# see a process that a rootkit hides only from directory listings.
still_hidden() {
    local pid=$1
    kill -0 "$pid" 2>/dev/null || return 1
    grep -qx "$pid" <<< "$(ps -e -o pid= 2>/dev/null | tr -d ' ')" && return 1
    ! is_own_descendant "$pid"
}

# unhide takes minutes: it starts before the first section and runs in the background
start_unhide_scan() {
    # "quick" combines the proc, procfs and sys tests and is several times faster than
    # "proc sys"; its extra false positives are removed by the still_hidden re-check
    have unhide && [[ "$QUICK_MODE" != true ]] && bg_start unhide unhide quick
}
register_prestart rootkit start_unhide_scan

# Kernel taint and out-of-tree modules. A module that is not installed under /lib/modules was
# loaded from somewhere else (insmod from a temp file): the usual way kernel rootkits arrive.
audit_kernel_modules_taint() {
    local taint f t name path bit flags="" foreign=() external=()
    local letters=(P F S R M B U D A W C I O E L K X T)
    taint=$(cat /proc/sys/kernel/tainted 2>/dev/null)
    for f in /sys/module/*/taint; do
        t=$(cat "$f" 2>/dev/null)
        [[ "$t" == *[OE]* ]] || continue
        name=${f#/sys/module/}
        name=${name%/taint}
        path=$(modinfo -n "$name" 2>/dev/null)
        if [[ -z "$path" || ! -e "$path" ]]; then
            foreign+=("${name} (taint ${t}): no module file under /lib/modules/$(uname -r)")
        else
            external+=("${name} (taint ${t}): ${path}$(o=$(pkg_owner "$path"); [[ -n "$o" ]] && echo " [package ${o}]")")
        fi
    done
    if [[ ${#foreign[@]} -gt 0 ]]; then
        log_crit "Out-of-tree kernel modules loaded from outside /lib/modules (kernel rootkit pattern):" "${foreign[@]}"
    elif [[ ${#external[@]} -gt 0 ]]; then
        log_info "Out-of-tree / unsigned kernel modules (DKMS or vendor drivers; make sure you know each one):" "${external[@]}"
    fi
    if [[ "$taint" =~ ^[0-9]+$ && "$taint" -ne 0 ]]; then
        for bit in "${!letters[@]}"; do
            (( taint & (1 << bit) )) && flags+=${letters[$bit]}
        done
        log_info "Kernel is tainted (flags ${flags}; P/O/E = proprietary, out-of-tree, unsigned module; D/W = oops or warning). Details: https://docs.kernel.org/admin-guide/tainted-kernels.html"
    else
        log_pass "Kernel is not tainted (no proprietary, unsigned or force-loaded modules, no oops)."
    fi
}

section_rootkit_indicators() {
    subsection "Hidden Processes (/proc vs ps, unhide)"
    local hidden unhide_out
    hidden=$(detect_hidden_pids)
    if [[ -n "$hidden" ]]; then
        log_crit "Hidden processes (in /proc, invisible to ps, still alive after re-check):" "$hidden"
    else
        log_pass "Every /proc PID is visible to ps (no hidden processes)."
    fi
    if have unhide && slow_scan "unhide hidden-process scan"; then
        # The other sections ran in parallel, so their short-lived helpers may be reported as
        # "hidden": only PIDs that are still alive and still invisible now count
        local pid line confirmed=()
        bg_running unhide || start_unhide_scan
        bg_wait unhide
        unhide_out=$(bg_output unhide | grep -i "Found HIDDEN")
        while IFS= read -r line; do
            [[ "$line" =~ PID:?[[:space:]]*([0-9]+) ]] || continue
            pid=${BASH_REMATCH[1]}
            still_hidden "$pid" && confirmed+=("$line")
        done <<< "$unhide_out"
        if [[ ${#confirmed[@]} -gt 0 ]]; then
            log_crit "unhide found hidden processes (re-checked: still alive and invisible to ps):" "${confirmed[@]}"
        elif [[ -n "$unhide_out" ]]; then
            log_pass "unhide found no hidden processes ($(count_lines "$unhide_out") PID(s) flagged during the scan have exited or are visible now)."
        else
            log_pass "unhide found no hidden processes."
        fi
    fi

    subsection "Preload Hooks, Deleted Binaries, Sniffing, Hidden Modules"
    local preload
    preload=$(grep -vE '^[[:space:]]*(#|$)' /etc/ld.so.preload 2>/dev/null)
    if [[ -n "$preload" ]]; then
        log_crit "Libraries preloaded into every process via /etc/ld.so.preload (classic userland rootkit):" "$preload"
    else
        log_pass "No system-wide library preload hooks (/etc/ld.so.preload)."
    fi

    local exe target pid deleted=() foreign=()
    for exe in /proc/[0-9]*/exe; do
        target=$(readlink "$exe" 2>/dev/null)
        [[ "$target" == *" (deleted)" ]] || continue
        pid=${exe#/proc/}; pid=${pid%/exe}
        deleted+=("PID ${pid} ($(ps -o user= -p "$pid" 2>/dev/null)): ${target}")
        # Binaries under package-managed paths replaced by an update are stale, not malicious
        [[ "$target" =~ ^/(usr|opt|lib|lib64|bin|sbin)/ ]] || foreign+=("PID ${pid}: ${target} [$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline")]")
    done
    if [[ ${#foreign[@]} -gt 0 ]]; then
        log_crit "Processes running deleted binaries from outside package-managed paths (typical malware pattern):" "${foreign[@]}"
    elif [[ ${#deleted[@]} -gt 0 ]]; then
        log_info "Processes still run binaries replaced by a package update (restart them or reboot):" "${deleted[@]}"
    else
        log_pass "No processes run deleted binaries."
    fi

    local promisc capture bridged
    promisc=$(promisc_interfaces)
    capture=$(awk '$2 == "capture" {print $1}' <<< "$promisc")
    bridged=$(awk '$2 == "bridge-port" {print $1}' <<< "$promisc" | paste -sd ' ' -)
    if [[ -n "$capture" ]]; then
        log_warn "Network interfaces in promiscuous mode - a packet capture (tcpdump, Wireshark) or a sniffer is running:" "$capture"
    elif [[ -n "$bridged" ]]; then
        log_pass "No packet capture on any interface (promiscuous only: bridge ports of VMs/containers, which need it - ${bridged})."
    else
        log_pass "No network interface is in promiscuous mode."
    fi

    local hijack
    hijack=$(find /sbin /usr/sbin /bin /usr/bin -maxdepth 1 -type f \( -name ls -o -name ps -o -name netstat -o -name top -o -name id -o -name who \) -perm -0002 2>/dev/null)
    [[ -n "$hijack" ]] && log_crit "Core system tools are world-writable (can be trojanized):" "$hijack"

    if have lsmod; then
        local lsmod_mods sys_mods hidden_mods d n
        lsmod_mods=$(lsmod 2>/dev/null | awk 'NR > 1 {print $1}' | tr '-' '_' | sort)
        # Only LOADABLE modules expose /sys/module/<name>/initstate; built-in components
        # (acpi, block, apparmor, 8250 ...) have no initstate file and are not modules
        sys_mods=$(for d in /sys/module/*/initstate; do [[ -e "$d" ]] || continue; n=${d#/sys/module/}; echo "${n%/initstate}"; done | tr '-' '_' | sort)
        hidden_mods=$(comm -23 <(echo "$sys_mods") <(echo "$lsmod_mods"))
        if [[ -n "$hidden_mods" ]]; then
            log_crit "Kernel modules loaded but hidden from lsmod (module-hiding rootkit indicator):" "$hidden_mods"
        else
            log_pass "No hidden kernel modules (sysfs and lsmod agree)."
        fi
    fi
    audit_kernel_modules_taint
}

register_section rootkit "Behavioral Rootkit Indicators (hidden processes, preload hooks, modules)" section_rootkit_indicators "Rootkit indicators"
