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

    local zombies
    zombies=$(ps -eo pid=,ppid=,user=,stat=,comm= 2>/dev/null \
              | awk '$4 ~ /^Z/ {print "PID " $1 " (" $5 ", " $3 "), parent PID " $2}')
    if [[ -n "$zombies" ]]; then
        # A zombie is already dead; only its parent can reap it (this script never kills processes)
        log_info "Zombie processes (harmless unless they pile up; restart the parent if they persist):" "$zombies"
    fi

    # Orphans: re-parented to PID 1, owned by a normal user, running a binary OUTSIDE
    # package-managed locations (desktop daemons under /usr or /opt are normal)
    local opid ouser oexe orphans=()
    while read -r opid ouser; do
        oexe=$(readlink "/proc/$opid/exe" 2>/dev/null)
        case "$oexe" in
            ""|/usr/*|/bin/*|/sbin/*|/lib/*|/lib64/*|/opt/*|/snap/*|/nix/store/*) continue ;;
        esac
        orphans+=("PID ${opid} (${ouser}): ${oexe}")
    done < <(ps -eo pid=,ppid=,user= 2>/dev/null | awk '$2 == 1 && $1 != 1 && $3 != "root" {print $1, $3}')
    if [[ ${#orphans[@]} -gt 0 ]]; then
        log_warn "Detached user processes running binaries outside package-managed paths:" "${orphans[@]}"
    else
        log_pass "No detached user processes run binaries from non-system locations."
    fi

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
