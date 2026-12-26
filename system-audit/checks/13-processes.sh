# Running processes: malware indicators and resource usage.

# Command lines of reverse / bind shells: a shell wired to /dev/tcp, netcat or socat executing a
# program, interpreters opening a socket and spawning a shell or pty
REVERSE_SHELL_RE='/dev/(tcp|udp)/|(^|[ /])(nc|ncat|netcat)(\.[a-z]+)? .*-(e|c) |socat .*(exec|system):|python[0-9.]* .*-c .*(socket|pty\.spawn)|perl .*-e .*socket|php .*-r .*(fsockopen|socket)|ruby .*-rsocket|mkfifo .*\| *(nc|ncat|netcat) '

# Program names of common crypto-miners and mass scanners. They are matched against the binary
# that actually runs (/proc/PID/exe), not the command line: an argument such as
# "--name sysupdate" or a file being edited is no indicator, and a script named like a miner
# runs its interpreter.
MINER_NAMES_RE='^(xmrig[-a-z]*|minerd|cgminer|cpuminer[-a-z]*|kworkerds|masscan|zmap|kinsing|sysupdate)$'
# A mining pool address: the one argument every miner needs, whatever its binary is called
MINING_POOL_RE='stratum[0-9]*\+(tcp|ssl|tls)://'

# miner_processes [PROC_DIR]: "user PID binary [command line]" for every process whose binary
# has a miner or mass-scanner name, or whose command line names a mining pool
miner_processes() {
    local proc=${1:-/proc} dir pid target args
    for dir in "$proc"/[0-9]*; do
        pid=${dir##*/}
        [[ "$pid" == "$BASHPID" ]] && continue
        # Kernel threads and (without root) other users' processes have no readable binary
        target=$(readlink "$dir/exe" 2>/dev/null)
        target=${target% (deleted)}
        args=$(tr '\0' ' ' 2>/dev/null < "$dir/cmdline")
        args=${args% }
        if [[ "${target##*/}" =~ $MINER_NAMES_RE || "$args" =~ $MINING_POOL_RE ]]; then
            printf '%s %s %s [%s]\n' "$(stat -c %U "$dir" 2>/dev/null)" "$pid" "${target:-?}" "$args"
        fi
    done
}

# without_descendants PID: drop PID and its descendants from `ps -eo user=,pid=,ppid=,args=`
# text on stdin; prints "user pid args" lines
without_descendants() {
    awk -v root="$1" '
        { user[NR] = $1; pid[NR] = $2; parent[$2] = $3; a = $0
          sub(/^[ \t]*[^ \t]+[ \t]+[0-9]+[ \t]+[0-9]+[ \t]*/, "", a); args[NR] = a }
        END {
            for (i = 1; i <= NR; i++) {
                own = 0
                for (q = pid[i]; q != "" && q + 0 > 1 && depth++ < 64; q = parent[q]) if (q == root) { own = 1; break }
                depth = 0
                if (!own) print user[i] " " pid[i] " " args[i]
            }
        }'
}

ZOMBIE_WARN_TOTAL=50       # zombies in all
ZOMBIE_WARN_PER_PARENT=20  # zombies left by one parent

# zombie_groups < `ps -eo pid=,ppid=,stat=,etimes=,comm=`: one "count|parent pid|parent
# name|oldest age in seconds|child names" line per parent that has zombie children
zombie_groups() {
    awk '
        { name[$1] = $5 }
        $3 ~ /^Z/ {
            n[$2]++
            if ($4 + 0 > age[$2]) age[$2] = $4 + 0
            if (index(" " kids[$2] " ", " " $5 " ") == 0) kids[$2] = kids[$2] (kids[$2] ? " " : "") $5
        }
        END { for (p in n) print n[p] "|" p "|" (p in name ? name[p] : "?") "|" age[p] "|" kids[p] }' | sort -t'|' -k1,1nr
}

# human_age SECONDS: "45 s", "12 min", "3 h", "2 days"
human_age() {
    local s=$1
    if (( s < 120 )); then echo "${s} s"
    elif (( s < 7200 )); then echo "$((s / 60)) min"
    elif (( s < 172800 )); then echo "$((s / 3600)) h"
    else echo "$((s / 86400)) days"
    fi
}

audit_zombies() {
    local groups count ppid pname age kids total=0 worst=0 lines=()
    groups=$(ps -eo pid=,ppid=,stat=,etimes=,comm= 2>/dev/null | zombie_groups)
    [[ -n "$groups" ]] || { log_pass "No zombie processes."; return 0; }
    while IFS='|' read -r count ppid pname age kids; do
        [[ -n "$count" ]] || continue
        total=$((total + count))
        (( count > worst )) && worst=$count
        lines+=("${count} zombie(s) of ${pname} (PID ${ppid}), oldest $(human_age "$age"): ${kids}")
    done <<< "$groups"
    # A zombie is already dead and holds no memory, only a process-table slot. Only its parent
    # can clear it, so the fix is the parent (this script never kills processes).
    if (( total >= ZOMBIE_WARN_TOTAL || worst >= ZOMBIE_WARN_PER_PARENT )); then
        log_warn --fix "restart the parent program named above (its children are cleared when it exits)" \
            "Zombie processes are piling up (${total} in all): a program does not collect its finished children:" "${lines[@]}"
    else
        log_info "Zombie processes (finished, waiting for their parent to collect them; harmless in small numbers):" "${lines[@]}"
    fi
}

# session_state ID [SESSIONS_DIR]: the state of a logind session (active, online, closing),
# or "ended" when logind no longer knows it
session_state() {
    local file="${2:-/run/systemd/sessions}/$1" state
    [[ -f "$file" ]] || { echo ended; return 0; }
    state=$(awk -F= '$1 == "STATE" {print $2; exit}' "$file" 2>/dev/null)
    echo "${state:-unknown}"
}

# package_path EXE: the binary sits where package managers install programs
package_path() {
    case "$1" in
        /usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/opt/*|/snap/*|/nix/store/*) return 0 ;;
    esac
    return 1
}

# classify_orphan PID USER EXE CGROUP SESSION_STATE: what a process that lost its parent (it
# now belongs to PID 1 or a user's systemd) means. Prints "warn|text", "info|text" or nothing.
# Services, desktop applications and containers are started that way on purpose; a process
# outside every systemd unit, or a strange binary left behind, is worth a look.
classify_orphan() {
    local pid=$1 user=$2 exe=$3 cgroup=$4 state=$5 what
    what="PID ${pid} (${user}): ${exe:-unknown binary}"
    case "$cgroup" in
        /|/init.scope)
            echo "warn|${what}: outside every systemd unit (started before systemd, or moved out of its control)"
            return 0 ;;
        /system.slice/*.service/*) return 0 ;;     # a sub-group a system service manages itself
    esac
    # The innermost unit decides: user services, desktop applications and containers
    case "${cgroup##*/}" in
        *.service|app-*.scope|snap.*.scope|flatpak-*.scope|docker-*.scope|libpod-*.scope|machine-*.scope) return 0 ;;
    esac
    if [[ -n "$exe" ]] && ! package_path "$exe"; then
        echo "warn|${what}: a detached program from outside the package-managed paths (${cgroup##*/})"
        return 0
    fi
    case "$cgroup" in
        */session-*.scope)
            if [[ "$state" == ended || "$state" == closing ]]; then
                echo "info|${what}: left running after its login session ended (tmux and screen do this on purpose)"
            fi ;;
        */vte-spawn-*.scope|*/*terminal*.scope|*/*konsole*.scope|*/*kitty*.scope)
            echo "info|${what}: kept running after its terminal window was closed" ;;
    esac
    return 0
}

audit_orphans() {
    # Reparented processes: their parent is PID 1, or a user's systemd (a subreaper that adopts
    # the orphans of the user's session). Kernel threads (children of kthreadd) do not count.
    local managers snapshot pid ppid user cg exe sid state kind msg warn=() info=()
    snapshot=$(ps -eo pid=,ppid=,user=,comm= 2>/dev/null)
    managers=$(awk '$4 == "systemd" {printf "%s%s", sep, $1; sep = "|"}' <<< "$snapshot")
    while read -r pid ppid user; do
        [[ -n "$pid" ]] || continue
        is_own_descendant "$pid" && continue
        cg=$(awk -F: '$1 == "0" {print $3; exit}' "/proc/$pid/cgroup" 2>/dev/null)
        [[ -n "$cg" ]] || continue
        exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
        exe=${exe% (deleted)}
        state=""
        if [[ "$cg" =~ /session-([^/]+)\.scope ]]; then
            sid=${BASH_REMATCH[1]}
            state=$(session_state "$sid")
        fi
        IFS='|' read -r kind msg <<< "$(classify_orphan "$pid" "$user" "$exe" "$cg" "$state")"
        case "$kind" in
            warn) warn+=("$msg") ;;
            info) info+=("$msg") ;;
        esac
    done < <(awk -v m="^(${managers:-1})$" '$1 != 1 && $2 != 2 && $1 != 2 && $2 ~ m && $4 != "systemd" {print $1, $2, $3}' <<< "$snapshot")
    [[ ${#warn[@]} -gt 0 ]] && log_warn --fix "check what it is: ls -l /proc/<PID>/exe; cat /proc/<PID>/cmdline | tr '\\0' ' '" \
        "Detached processes worth a look:" "${warn[@]}"
    [[ ${#info[@]} -gt 0 ]] && log_info "Processes left behind by closed sessions or terminals:" "${info[@]}"
    [[ ${#warn[@]} -eq 0 ]] && log_pass "Detached processes all belong to services, desktop applications or the user's own sessions."
    return 0
}

section_processes() {
    # One snapshot for all pattern checks, without the audit's own processes. They are told
    # apart by parentage, not by name: a process could call itself "system-audit" to hide.
    local snapshot
    snapshot=$(ps -eo user=,pid=,ppid=,args= 2>/dev/null | without_descendants "$$")

    subsection "Suspicious Processes"
    local exe target pid temp_procs=()
    for exe in /proc/[0-9]*/exe; do
        target=$(readlink "$exe" 2>/dev/null)
        [[ "$target" =~ ^(/tmp/|/var/tmp/|/dev/shm/) ]] || continue
        pid=${exe#/proc/}; pid=${pid%/exe}
        temp_procs+=("PID ${pid} ($(ps -o user= -p "$pid" 2>/dev/null)): ${target} [$(tr '\0' ' ' 2>/dev/null < "/proc/$pid/cmdline")]")
    done
    if [[ ${#temp_procs[@]} -gt 0 ]]; then
        log_warn "Processes running binaries from temporary directories:" "${temp_procs[@]}"
    else
        log_pass "No processes run binaries from /tmp, /var/tmp or /dev/shm."
    fi

    local hits
    hits=$(miner_processes)
    if [[ -n "$hits" ]]; then
        log_crit "Known crypto-miner or mass-scanner processes:" "$hits"
    else
        log_pass "No known miner or mass-scanner processes."
    fi

    # Shell bound to a network socket. A bare "bash -i" is an ordinary interactive shell and
    # "ssh -i KEY" is a key file, so those alone are not indicators.
    hits=$(grep -Ei "$REVERSE_SHELL_RE" <<< "$snapshot")
    if [[ -n "$hits" ]]; then
        log_crit "Processes matching reverse-shell patterns:" "$hits"
    else
        log_pass "No reverse-shell command patterns."
    fi

    audit_zombies
    audit_orphans

    subsection "CPU & Memory Usage"
    local high_cpu
    # ps %cpu is a lifetime average (a just-started 'ps' reports 100%), so sample 1s with top instead
    high_cpu=$(top -b -n 2 -d 1 -w 512 2>/dev/null | awk '/^top -/ {frame++} frame == 2 && $1 ~ /^[0-9]+$/ && $9 + 0 > 70.0 && $12 != "top" {printf "PID %s %s: %s%% CPU, %s%% MEM\n", $1, $12, $9, $10}')
    if [[ -n "$high_cpu" ]]; then
        log_info "Processes using more than 70% CPU right now:" "$high_cpu"
    else
        note "No process uses more than 70% CPU."
    fi
    step "Top 5 processes by memory:"
    ps -eo pid,user,%cpu,%mem,rss,comm --sort=-%mem | head -n 6 \
        | awk 'NR == 1 {printf "  %7s %-10s %5s %5s %8s  %s\n", $1, $2, $3, $4, "RSS", $6; next}
               {printf "  %7s %-10s %5s %5s %7dM  %s\n", $1, substr($2, 1, 10), $3, $4, $5 / 1024, $6}'
}

register_section processes "Running Processes: Malware Indicators & Resource Usage" section_processes "Processes"
