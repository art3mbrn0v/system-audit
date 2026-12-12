# Hardware health: disk SMART data, kernel storage and machine-check errors, filesystem error
# records, memory error counters and battery wear. Failing disks lose data before anything
# else in this audit matters.

# smart_problems SMARTCTL_TEXT: one line per problem in `smartctl -H -A` output (NVMe and ATA)
smart_problems() {
    awk -F: '
        /overall-health self-assessment test result:/ && $2 !~ /PASSED/ { print "SMART self-assessment:" $2 }
        /^SMART Health Status:/ && $2 !~ /OK/ { print "SMART health status:" $2 }
        /^Critical Warning:/ { v = $2; gsub(/[[:space:]]/, "", v); if (v != "0x00") print "NVMe critical warning " v }
        /^Percentage Used:/ { v = $2; gsub(/[^0-9]/, "", v); if (v + 0 >= 90) print "worn out: " v "% of the rated write endurance used" }
        /^Available Spare:/ { spare = $2; gsub(/[^0-9]/, "", spare) }
        /^Available Spare Threshold:/ { thr = $2; gsub(/[^0-9]/, "", thr) }
        /^Media and Data Integrity Errors:/ { v = $2; gsub(/[^0-9]/, "", v); if (v + 0 > 0) print v " media/data integrity error(s)" }
        # ATA attribute table: ID NAME FLAG VALUE WORST THRESH TYPE UPDATED WHEN_FAILED RAW
        $0 ~ /^[[:space:]]*[0-9]+ [A-Za-z_]+ +0x/ {
            split($0, f, /[[:space:]]+/); o = (f[1] == "") ? 1 : 0
            id = f[1 + o]; name = f[2 + o]; when = f[9 + o]; raw = f[10 + o]
            if (when != "-") print name " is failing (" when ")"
            if ((id == 5 || id == 197 || id == 198) && raw + 0 > 0) print raw " " name
        }
        END { if (spare != "" && thr != "" && spare + 0 < thr + 0) print "spare blocks " spare "% below the threshold " thr "%" }
    ' <<< "$1"
}

# smart_summary SMARTCTL_TEXT: short status such as "PASSED, 3% used, 4512 h"
smart_summary() {
    awk -F: '
        /overall-health self-assessment test result:/ { s = $2; gsub(/^[[:space:]]+/, "", s) }
        /^SMART Health Status:/ { s = $2; gsub(/^[[:space:]]+/, "", s) }
        /^Percentage Used:/ { u = $2; gsub(/[[:space:]]/, "", u) }
        /^Power On Hours:/ { h = $2; gsub(/[^0-9]/, "", h) }
        $0 ~ /^[[:space:]]*9 Power_On_Hours/ { n = split($0, f, /[[:space:]]+/); h = f[n] }
        END { out = (s != "" ? s : "status unknown"); if (u != "") out = out ", " u " used"; if (h != "") out = out ", " h " h"; print out }
    ' <<< "$1"
}

# Kernel messages that mean a storage device or the CPU/memory reported an error
STORAGE_ERROR_RE='I/O error|Buffer I/O error|critical medium error|Medium Error|EXT4-fs error|EXT4-fs \(.*\): (error|corrupt)|BTRFS (error|critical)|XFS .*(corruption|metadata I/O error)|nvme[0-9]+: (I/O [0-9]+ .*timeout|controller is down|Removing after probe failure|Device not ready)|ata[0-9.]+: (exception Emask|failed command)|mmc[0-9]+: .*(error -[0-9]+|timeout waiting)|\[Hardware Error\]|Machine check events logged'

# storage_error_summary KERNEL_LOG: "device<TAB>count<TAB>last message" per affected device
storage_error_summary() {
    grep -E "$STORAGE_ERROR_RE" <<< "$1" | grep -vE '(dev |[^a-z])(loop[0-9]+|sr[0-9]+|fd[0-9]+)' \
      | awk '{
            dev = "other"
            if ($0 ~ /Hardware Error|Machine check/) dev = "cpu/memory (machine check)"
            else if (match($0, /(nvme[0-9]+n[0-9]+|nvme[0-9]+|mmcblk[0-9]+|sd[a-z]+|dm-[0-9]+|ata[0-9]+(\.[0-9]+)?|mmc[0-9]+)/)) dev = substr($0, RSTART, RLENGTH)
            n[dev]++; last[dev] = substr($0, 1, 120)
        }
        END { for (d in n) printf "%s\t%d\t%s\n", d, n[d], last[d] }' | sort
}

# is_removable_device NAME: USB / SD-card / removable block device (sdb, mmcblk0, mmc0 ...)
is_removable_device() {
    local name=$1 info
    [[ "$name" == mmc* ]] && return 0
    info=$(lsblk -dno TRAN,RM "/dev/${name%%p[0-9]*}" 2>/dev/null)
    [[ "$info" == usb* || "$info" =~ [[:space:]]1$ ]]
}

audit_disk_smart() {
    subsection "Disk Health (SMART)"
    local disks dev tran out problems summary failing=() checked=0
    disks=$(lsblk -dnpo NAME,TYPE,TRAN 2>/dev/null | awk '$2 == "disk" && $1 !~ /zram|loop/ {print $1, $3}')
    if [[ -z "$disks" ]]; then
        note "No physical disks found."
        return 0
    fi
    if ! have smartctl; then
        note "smartctl is not installed: disk wear and failure counters are not read (sudo apt install smartmontools)."
        return 0
    fi
    while read -r dev tran; do
        if [[ "$dev" == /dev/mmcblk* ]]; then
            note "${dev}: SD/eMMC cards have no SMART data."
            continue
        fi
        # -n standby: do not spin up a sleeping hard disk just for the audit
        out=$(timeout 30 smartctl -n standby -H -A "$dev" 2>&1)
        if ! matches 'self-assessment|SMART Health Status|SMART/Health Information' "$out"; then
            if matches 'Permission denied|Operation not permitted' "$out"; then
                note "${dev}: SMART data needs root."
            else
                note "${dev}${tran:+ (${tran})}: no SMART data (unsupported USB bridge, standby or virtual disk)."
            fi
            continue
        fi
        checked=$((checked + 1))
        summary=$(smart_summary "$out")
        printf '  %-14s %s\n' "$dev" "$summary"
        problems=$(smart_problems "$out")
        [[ -n "$problems" ]] && failing+=("${dev}: $(paste -sd';' - <<< "$problems")")
    done <<< "$disks"
    [[ "$checked" -gt 0 ]] || return 0
    if [[ ${#failing[@]} -gt 0 ]]; then
        log_crit --fix "back up the data now, then replace the disk (details: smartctl -x <disk>)" \
            "Disks report hardware problems (failure is likely; data loss follows):" "${failing[@]}"
    else
        log_pass "SMART reports no problems on ${checked} disk(s)."
    fi
}

audit_kernel_storage_errors() {
    subsection "Storage & Machine-Check Errors in the Kernel Log (last 7 days)"
    have journalctl || return 0
    local log summary dev count last internal=() removable=()
    log=$(journalctl -k --since "7 days ago" --no-pager -o short 2>/dev/null)
    summary=$(storage_error_summary "$log")
    if [[ -z "$summary" ]]; then
        log_pass "No disk I/O, filesystem or machine-check errors in the kernel log."
        return 0
    fi
    while IFS=$'\t' read -r dev count last; do
        if is_removable_device "$dev"; then
            removable+=("${dev}: ${count} error(s), last: ${last}")
        else
            internal+=("${dev}: ${count} error(s), last: ${last}")
        fi
    done <<< "$summary"
    [[ ${#internal[@]} -gt 0 ]] && log_warn --fix "journalctl -k -g 'I/O error|EXT4-fs error|Hardware Error' --since '7 days ago'" \
        "Internal disk, filesystem or CPU/memory errors in the kernel log (early sign of failing hardware or corruption):" "${internal[@]}"
    [[ ${#removable[@]} -gt 0 ]] && log_info "I/O errors on removable media (worn card, loose cable or unsafe removal):" "${removable[@]}"
}

audit_filesystem_errors() {
    subsection "Recorded Filesystem Errors (ext4 superblock, btrfs device stats)"
    local src fstype target info state errors bad=() checked=0 unreadable=0
    while read -r src fstype target; do
        case "$fstype" in
            ext2|ext3|ext4)
                have dumpe2fs || continue
                info=$(dumpe2fs -h "$src" 2>/dev/null) || { unreadable=$((unreadable + 1)); continue; }
                checked=$((checked + 1))
                state=$(awk -F: '/^Filesystem state:/ {gsub(/^[[:space:]]+/, "", $2); print $2}' <<< "$info")
                errors=$(awk -F: '/^FS Error count:/ {gsub(/[^0-9]/, "", $2); print $2}' <<< "$info")
                if [[ "$state" == *error* || "${errors:-0}" -gt 0 ]]; then
                    bad+=("${target} (${src}): state '${state}', ${errors:-0} recorded error(s), last: $(awk -F': +' '/^Last error time:/ {print $2}' <<< "$info")")
                fi
                ;;
            btrfs)
                have btrfs || continue
                info=$(btrfs device stats "$target" 2>/dev/null) || { unreadable=$((unreadable + 1)); continue; }
                checked=$((checked + 1))
                errors=$(awk '$2 > 0 {print $1 "=" $2}' <<< "$info" | paste -sd' ' -)
                [[ -n "$errors" ]] && bad+=("${target} (${src}): ${errors}")
                ;;
        esac
    done < <(findmnt -rno SOURCE,FSTYPE,TARGET -t ext2,ext3,ext4,btrfs 2>/dev/null | sort -u)
    if [[ "$checked" -eq 0 ]]; then
        [[ "$unreadable" -gt 0 ]] && note "${unreadable} filesystem(s) could not be read (root required)."
        return 0
    fi
    if [[ ${#bad[@]} -gt 0 ]]; then
        log_warn --fix "back up, then check the filesystem offline (ext4: fsck -f from a live system or at boot; btrfs: btrfs scrub start <mount>)" \
            "Filesystems with recorded errors:" "${bad[@]}"
    else
        log_pass "No recorded errors on ${checked} mounted ext4/btrfs filesystem(s)."
    fi
}

audit_memory_and_battery() {
    subsection "Memory Error Counters & Battery Wear"
    local mc ce ue ce_total=0 ue_total=0 have_edac=false
    for mc in /sys/devices/system/edac/mc/mc[0-9]*; do
        [[ -r "$mc/ue_count" ]] || continue
        have_edac=true
        ue=$(cat "$mc/ue_count" 2>/dev/null); ce=$(cat "$mc/ce_count" 2>/dev/null)
        ue_total=$(( ue_total + ${ue:-0} )); ce_total=$(( ce_total + ${ce:-0} ))
    done
    if [[ "$have_edac" == true ]]; then
        if [[ "$ue_total" -gt 0 ]]; then
            log_crit "ECC memory reports ${ue_total} uncorrectable error(s): a memory module is failing."
        elif [[ "$ce_total" -gt 0 ]]; then
            log_warn "ECC memory corrected ${ce_total} error(s) since boot: a module may be degrading (see edac-util / rasdaemon)."
        else
            log_pass "ECC memory reports no corrected or uncorrected errors."
        fi
    fi

    local bat full design cycles health
    for bat in /sys/class/power_supply/BAT*; do
        [[ -d "$bat" ]] || continue
        full=$(cat "$bat/energy_full" 2>/dev/null || cat "$bat/charge_full" 2>/dev/null)
        design=$(cat "$bat/energy_full_design" 2>/dev/null || cat "$bat/charge_full_design" 2>/dev/null)
        cycles=$(cat "$bat/cycle_count" 2>/dev/null)
        [[ "$full" =~ ^[0-9]+$ && "$design" =~ ^[0-9]+$ && "$design" -gt 0 ]] || continue
        health=$(( full * 100 / design ))
        note "${bat##*/}: ${health}% of design capacity${cycles:+, ${cycles} charge cycles}, $(cat "$bat/status" 2>/dev/null)"
        # Not a security finding: a worn battery shortens runtime and can swell when very old
        [[ "$health" -lt 70 ]] && log_info "${bat##*/} holds only ${health}% of its design capacity${cycles:+ after ${cycles} cycles}: plan a replacement."
    done
    [[ "$have_edac" == true ]] || note "No ECC memory controller reporting (normal for laptops and desktop RAM)."
}

section_health() {
    audit_disk_smart
    audit_kernel_storage_errors
    audit_filesystem_errors
    audit_memory_and_battery
}

register_section health "Hardware Health: Disks (SMART), Storage Errors, Memory & Battery" section_health "Hardware health"
