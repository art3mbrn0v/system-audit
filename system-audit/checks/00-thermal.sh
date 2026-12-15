# Temperatures: the current readings of every sensor the kernel exposes, overheating and
# throttling events in the kernel log, and a full CPU load test (part of a full run, see
# resolve_thermal_test) that shows how hot the CPU gets and whether it slows down. The test
# changes nothing on the system; it only keeps all cores busy for a minute. This section runs
# first, before the background scanners start (register_quiet), so the audit does not skew it.

# milli_c VALUE: millidegrees -> whole degrees; empty for missing or absurd thresholds
# (some NVMe drives report 65261 °C for sensors without a limit)
milli_c() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( $1 > 0 && $1 <= 150000 )) && echo $(( ($1 + 500) / 1000 ))
    return 0
}

# hwmon_temps [CLASS_DIR]: "chip|label|°C|high °C|critical °C" for every temperature sensor.
# A sensor without limits of its own gets those of its chip (an NVMe drive reports them only
# for the Composite sensor, not for the controller and flash sensors next to it).
hwmon_temps() {
    local dir=${1:-/sys/class/hwmon} h chip t base label v high crit chip_high chip_crit
    for h in "$dir"/hwmon*; do
        [[ -d "$h" ]] || continue
        chip=$(cat "$h/name" 2>/dev/null)
        chip_high="" chip_crit=""
        for t in "$h"/temp*_input; do
            base=${t%_input}
            high=$(milli_c "$(cat "${base}_max" 2>/dev/null)")
            crit=$(milli_c "$(cat "${base}_crit" 2>/dev/null)")
            [[ -n "$high$crit" ]] && { chip_high=$high; chip_crit=$crit; break; }
        done
        for t in "$h"/temp*_input; do
            [[ -r "$t" ]] || continue
            v=$(cat "$t" 2>/dev/null)
            [[ "$v" =~ ^[0-9]+$ ]] || continue
            base=${t%_input}
            label=$(cat "${base}_label" 2>/dev/null)
            high=$(milli_c "$(cat "${base}_max" 2>/dev/null)")
            crit=$(milli_c "$(cat "${base}_crit" 2>/dev/null)")
            [[ -z "$high$crit" ]] && { high=$chip_high; crit=$chip_crit; }
            printf '%s|%s|%s|%s|%s\n' "${chip:-unknown}" "${label:-${base##*/}}" "$(( (v + 500) / 1000 ))" "$high" "$crit"
        done
    done
}

# amd_cpu_limit [MODEL NAME]: maximum operating temperature of an AMD CPU, which its sensor does
# not report. Laptop Ryzen (U, H, HS, HX, Ryzen AI) are rated 100-105 °C, desktop ones 90-95 °C
# (spec databases, e.g. 105 °C for the 5600U and 5800H, 95 °C for the 5600G).
amd_cpu_limit() {
    local model=${1-$(awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo 2>/dev/null)}
    if [[ "$model" =~ Ryzen\ AI|Ryzen\ [0-9]\ (PRO\ )?[0-9]{4}[A-Z]*(U|H|HS|HX)( |$)|Mobile ]]; then
        echo 105
    else
        echo 95
    fi
}

# temp_limits CHIP: "warn|critical" defaults for sensors that do not report their own limits
temp_limits() {
    local amd
    case "$1" in
        k10temp|zenpower) amd=$(amd_cpu_limit); echo "$(( amd - 10 ))|${amd}" ;;
        coretemp|cpu_thermal|x86_pkg_temp)                  echo "85|95" ;;
        amdgpu|radeon|nouveau|i915|xe)                      echo "90|100" ;;
        nvme|drivetemp)                                     echo "70|80" ;;
        *)                                                  echo "85|100" ;;
    esac
}

# temp_state TEMP HIGH CRIT CHIP: ok | high | critical, using the sensor's own limits first
temp_state() {
    local def warn crit
    def=$(temp_limits "$4")
    warn=${2:-${def%|*}}
    crit=${3:-${def#*|}}
    [[ -n "$2" && -z "$3" && "$crit" -le "$warn" ]] && crit=$(( warn + 10 ))
    if (( $1 >= crit )); then echo critical
    elif (( $1 >= warn )); then echo high
    else echo ok
    fi
}

# cpu_temp_input [CLASS_DIR]: the file with the CPU package temperature (millidegrees)
cpu_temp_input() {
    local dir=${1:-/sys/class/hwmon} h t label chip
    for chip in k10temp zenpower coretemp cpu_thermal; do
        for h in "$dir"/hwmon*; do
            [[ "$(cat "$h/name" 2>/dev/null)" == "$chip" ]] || continue
            for t in "$h"/temp*_input; do
                [[ -r "$t" ]] || continue
                label=$(cat "${t%_input}_label" 2>/dev/null)
                if [[ -z "$label" || "$label" =~ ^(Tctl|Tdie|Package\ id\ 0)$ ]]; then echo "$t"; return 0; fi
            done
        done
    done
    # Thermal zones of the CPU itself (ARM boards, Intel without coretemp); the ACPI zone is
    # a motherboard reading, not the CPU
    for t in "${2:-/sys/class/thermal}"/thermal_zone*; do
        [[ "$(cat "$t/type" 2>/dev/null)" =~ ^(x86_pkg_temp|cpu-thermal|cpu_thermal|soc_thermal|cpu0-thermal)$ ]] \
            && { echo "$t/temp"; return 0; }
    done
    return 1
}

# cpu_temp_limit SENSOR_FILE: critical temperature for the CPU sensor: the sensor's own (Intel
# coretemp), the critical trip point of a thermal zone, or the class default (AMD reports none)
cpu_temp_limit() {
    local sensor=$1 crit="" trip limits
    if [[ "$sensor" == */thermal_zone*/temp ]]; then
        for trip in "${sensor%/temp}"/trip_point_*_type; do
            [[ "$(cat "$trip" 2>/dev/null)" == critical ]] || continue
            crit=$(milli_c "$(cat "${trip%_type}_temp" 2>/dev/null)")
            break
        done
    else
        crit=$(milli_c "$(cat "${sensor%_input}_crit" 2>/dev/null)")
    fi
    if [[ -z "$crit" ]]; then
        limits=$(temp_limits "$(cat "${sensor%/*}/name" 2>/dev/null || echo cpu_thermal)")
        crit=${limits#*|}
    fi
    echo "$crit"
}

# cpu_cool_down SENSOR [MAX_SECONDS] [TARGET]: wait until the CPU is at TARGET °C (default 60) or
# below, at most MAX_SECONDS (default 90); prints the seconds waited. A test that starts hot
# reaches the limit at once and measures the power limit rather than the cooling.
cpu_cool_down() {
    local sensor=$1 max=${2:-90} target=${3:-60} waited=0 t
    while (( waited < max )); do
        t=$(read_temp "$sensor")
        [[ -z "$t" ]] || (( t <= target )) && break
        sleep 5
        waited=$(( waited + 5 ))
    done
    echo "$waited"
}

read_temp() { local v; v=$(cat "$1" 2>/dev/null); [[ "$v" =~ ^[0-9]+$ ]] && echo $(( (v + 500) / 1000 )); }

# cpu_freq_mhz: average current clock of all CPUs in MHz (empty without cpufreq)
cpu_freq_mhz() {
    cat /sys/devices/system/cpu/cpu[0-9]*/cpufreq/scaling_cur_freq 2>/dev/null \
        | awk '{s += $1; n++} END {if (n) printf "%d\n", s / n / 1000}'
}

# power_source: "on AC power", "on battery" or "power source unknown" (desktops without a
# power supply class)
power_source() {
    local f
    for f in /sys/class/power_supply/*/online; do
        [[ -r "$f" ]] || continue
        [[ "$(cat "${f%/online}/type" 2>/dev/null)" == Mains ]] || continue
        [[ "$(cat "$f")" == 1 ]] && { echo "on AC power"; return; }
        echo "on battery"
        return
    done
    echo "power source unknown"
}

audit_current_temperatures() {
    subsection "Current Temperatures"
    local readings
    readings=$(hwmon_temps)
    if [[ -z "$readings" ]]; then
        log_skip "The kernel exposes no temperature sensors (common inside a VM)."
        return 0
    fi
    local chip label temp high crit state hot=() critical=() hottest="" hottest_t=-1
    printf '  %s%-10s %-12s %5s %5s %5s  (°C)%s\n' "$DIM" "Sensor" "Label" "Now" "High" "Crit" "$NC"
    while IFS='|' read -r chip label temp high crit; do
        state=$(temp_state "$temp" "$high" "$crit" "$chip")
        printf '  %-10s %-12s %5s %5s %5s  %s\n' "$chip" "${label:0:12}" "$temp" "${high:--}" "${crit:--}" \
            "$([[ "$state" != ok ]] && echo "${C_WARN}${state}${NC}")"
        case "$state" in
            critical) critical+=("${chip} ${label}: ${temp}°C") ;;
            high)     hot+=("${chip} ${label}: ${temp}°C") ;;
        esac
        (( temp > hottest_t )) && { hottest_t=$temp; hottest="${chip} ${label}"; }
    done <<< "$readings"
    note "Read before the audit's scanners start. Fans: $(compgen -G '/sys/class/hwmon/hwmon*/fan*_input' > /dev/null && echo 'reported' || echo 'not reported by this machine')."
    if [[ ${#critical[@]} -gt 0 ]]; then
        log_crit --fix "check that the vents are free and the fan spins; clean dust; on a laptop use a hard surface" \
            "Components at a critical temperature right now:" "${critical[@]}"
    elif [[ ${#hot[@]} -gt 0 ]]; then
        log_warn --fix "check that the vents are free and the fan spins; run --thermal-test to see the behaviour under load" \
            "Components running hot right now:" "${hot[@]}"
    else
        log_pass "All $(count_lines "$readings") temperature sensors are in range (hottest: ${hottest} ${hottest_t}°C)."
    fi
}

audit_thermal_events() {
    subsection "Overheating & Throttling Events (last 30 days)"
    have journalctl || return 0
    local events
    events=$(journalctl _TRANSPORT=kernel --since "30 days ago" --no-pager -o cat \
        -g 'clock throttled|temperature above threshold|critical temperature reached|Thermal Event|thermal shutdown|Critical temperature|over.?temperature' 2>/dev/null \
        | sed -E 's/[0-9]+/N/g' | sort | uniq -c | sort -rn | head -n 5 | sed -E 's/^ *([0-9]+) /\1x /')
    if [[ -n "$events" ]]; then
        log_warn --fix "clean the cooling system; check the fan; on a laptop update the BIOS (fan curves)" \
            "The kernel recorded overheating or thermal throttling:" "$events"
    else
        log_pass "No overheating or thermal throttling recorded by the kernel."
    fi
}

audit_thermal_test() {
    subsection "Thermal Test (full CPU load)"
    if [[ "${THERMAL_TEST_SECONDS:-0}" -le 0 ]]; then
        if [[ "$THERMAL_TEST_MODE" == off ]]; then
            note "Load test turned off (--no-thermal-test)."
        else
            note "Load test skipped in a quick run; add --thermal-test to run it anyway."
        fi
        return 0
    fi
    # A full run tests only on mains power: on battery the CPU runs slower by design and the
    # test only drains the battery. Asked for explicitly, it runs anyway.
    if [[ "$THERMAL_TEST_MODE" == auto && "$(power_source)" == "on battery" ]]; then
        log_skip "Load test skipped: the laptop runs on battery (plug it in, or add --thermal-test to run it anyway)."
        return 0
    fi
    local sensor
    if ! sensor=$(cpu_temp_input); then
        log_skip "No CPU temperature sensor found: the thermal test needs one."
        return 0
    fi
    local secs=$THERMAL_TEST_SECONDS cores idle_t idle_f profile waited
    cores=$(nproc 2>/dev/null || echo 1)
    waited=$(with_spinner "Waiting for the CPU to cool down before the load test" cpu_cool_down "$sensor")
    idle_t=$(read_temp "$sensor")
    idle_f=$(cpu_freq_mhz)
    profile=$(powerprofilesctl get 2>/dev/null)
    note "$(power_source)${profile:+, power profile ${profile}}; ${cores} CPU threads; before the test ${idle_t}°C${idle_f:+, ${idle_f} MHz}$( (( waited > 0 )) && echo " (after ${waited} s of cooling down)"). Other running programs affect the result."
    (( ${idle_t:-0} > 65 )) && note "The CPU did not cool down below 65°C: something else keeps it busy, so the test shows less than the cooling can do."

    # The load ends by itself a few seconds after the last sample, so every sample is taken
    # under full load; Ctrl-C or the end of the audit stop it as well (bg_stop_all).
    # stress-ng's matrix product heats the CPU like real work (vector units included); a shell
    # loop is the fallback and stays a few degrees cooler.
    local i loaders=1 run=$(( secs + 3 ))
    if have stress-ng; then
        note "Load: stress-ng, matrix product on all ${cores} threads."
        stress-ng --cpu 0 --cpu-method matrixprod --timeout "${run}s" --quiet > /dev/null 2>&1 &
        BG_PIDS[thermal_load_0]=$!
    else
        note "Load: a busy loop on each of the ${cores} threads (install stress-ng for a more realistic load)."
        loaders=$cores
        for (( i = 0; i < cores; i++ )); do
            bash -c 'end=$(( SECONDS + $1 )); while (( SECONDS < end )); do :; done' load "$run" &
            BG_PIDS[thermal_load_$i]=$!
        done
    fi
    local temps=() freqs=() t f elapsed=0
    printf '  %s%6s %6s %9s%s\n' "$DIM" "Time" "Temp" "Clock" "$NC"
    while (( elapsed < secs )); do
        sleep 2
        elapsed=$(( elapsed + 2 ))
        t=$(read_temp "$sensor")
        f=$(cpu_freq_mhz)
        temps+=("${t:-0}")
        freqs+=("${f:-0}")
        (( elapsed % 10 == 0 || elapsed >= secs )) && printf '  %5ss %5s°C %6s MHz\n' "$elapsed" "${t:-?}" "${f:-?}"
    done
    for (( i = 0; i < loaders; i++ )); do
        wait "${BG_PIDS[thermal_load_$i]}" 2>/dev/null
        unset "BG_PIDS[thermal_load_$i]"
    done
    sleep 30
    local cooled
    cooled=$(read_temp "$sensor")

    local summary peak peak_at early late
    summary=$(thermal_summary "${temps[*]}" "${freqs[*]}")
    IFS='|' read -r peak peak_at early late <<< "$summary"
    local crit rising=""
    crit=$(cpu_temp_limit "$sensor")
    (( peak_at >= secs - 4 )) && rising=" and was still rising when the load ended"
    note "Peak ${peak}°C after ${peak_at} s${rising}; clock ${early} MHz at the start of the load, ${late} MHz at the end; 30 s after the load ${cooled}°C."

    # Modern CPUs boost until they reach their temperature limit and then hold it; reaching the
    # limit alone is by design. Cooling falls short when the clock has to drop to stay there.
    if (( early > 0 && late * 100 < early * 75 && peak >= crit - 12 )); then
        log_warn --fix "clean the fan and vents; renew the thermal paste on an older machine; check the power profile (powerprofilesctl)" \
            "The CPU slowed down from ${early} to ${late} MHz while it heated up to ${peak}°C: the cooling cannot keep up (thermal throttling)."
    elif (( peak >= crit - 8 )); then
        log_info "Under full load the CPU comes close to its limit (${peak}°C of about ${crit}°C) and holds ${late} MHz: normal for thin laptops, which boost until they get there.${rising:+ The temperature was still rising; a longer test (--thermal-test=300) shows whether the clock drops later.}"
    else
        log_pass "Under full load the CPU peaked at ${peak}°C (limit about ${crit}°C) and kept ${late} MHz."
    fi
}

# thermal_summary "T1 T2 ..." "F1 F2 ...": "peak °C|seconds to peak|MHz in the first 10 s|MHz in the
# last third" for samples taken every 2 seconds
thermal_summary() {
    awk -v t="$1" -v f="$2" 'BEGIN {
        n = split(t, T, " "); m = split(f, F, " ")
        peak = 0; at = 0
        for (i = 1; i <= n; i++) if (T[i] + 0 > peak) { peak = T[i] + 0; at = i * 2 }
        e = 0; ec = 0; for (i = 1; i <= m && i <= 5; i++) { e += F[i]; ec++ }
        l = 0; lc = 0; for (i = int(m * 2 / 3) + 1; i <= m; i++) { l += F[i]; lc++ }
        printf "%d|%d|%d|%d\n", peak, at, (ec ? e / ec : 0), (lc ? l / lc : 0)
    }'
}

section_thermal() {
    audit_current_temperatures
    audit_thermal_events
    audit_thermal_test
}

register_section thermal "Temperatures: Current Readings, Overheating Events & Load Test" section_thermal "Temperatures"
register_quiet thermal
