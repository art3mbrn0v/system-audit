# Devices on USB / Thunderbolt ports and removable media: what is connected, what it claims to
# be (a "flash drive" that also types like a keyboard), what was plugged in recently, how media
# are mounted and what is stored on them (autorun files, programs, disguised file names).
# Media are only read: the audit never mounts, unmounts or changes them.

USB_SYSFS=/sys/bus/usb/devices

# usb_interface_kind CLASS SUBCLASS PROTOCOL: a readable name for a USB interface
usb_interface_kind() {
    case "$1:$2:$3" in
        03:01:01) echo keyboard ;;
        03:01:02) echo mouse ;;
        03:*)     echo input ;;
        08:*)     echo storage ;;
        02:*|0a:*) echo network/modem ;;
        e0:01:03|ef:04:01) echo network ;;
        e0:*)     echo wireless ;;
        0e:*)     echo camera ;;
        01:*)     echo audio ;;
        06:*)     echo image ;;
        07:*)     echo printer ;;
        09:*)     echo hub ;;
        0b:*)     echo smartcard ;;
        fe:*)     echo firmware-update ;;
        ff:*)     echo vendor-specific ;;
        *)        echo "class-$1" ;;
    esac
}

# usb_name MAKER PRODUCT: "maker product", without the maker when the product repeats it
usb_name() {
    local maker=${1## } product=${2## }
    if [[ -z "$maker" || "${product,,}" == "${maker,,}"* ]]; then echo "${product:-$maker}"; else echo "${maker}${product:+ ${product}}"; fi
}

# usb_devices [SYSFS_DIR]: one line per connected USB device (root hubs excluded):
# "port|vid:pid|maker product|speed Mbit/s|fixed or removable|kinds|network interfaces"
usb_devices() {
    local dir=${1:-$USB_SYSFS} dev iface kinds nets kind name
    for dev in "$dir"/[0-9]*-*; do
        [[ -d "$dev" && "${dev##*/}" != *:* ]] || continue
        kinds="" nets=""
        for iface in "$dev"/"${dev##*/}":*; do
            [[ -f "$iface/bInterfaceClass" ]] || continue
            kind=$(usb_interface_kind "$(< "$iface/bInterfaceClass")" "$(cat "$iface/bInterfaceSubClass" 2>/dev/null)" \
                "$(cat "$iface/bInterfaceProtocol" 2>/dev/null)")
            [[ ",${kinds}," == *",${kind},"* ]] || kinds+="${kinds:+,}${kind}"
            if [[ -d "$iface/net" ]]; then
                for name in "$iface"/net/*; do nets+="${nets:+ }${name##*/}"; done
            fi
        done
        printf '%s|%s:%s|%s|%s|%s|%s|%s\n' "${dev##*/}" "$(cat "$dev/idVendor" 2>/dev/null)" "$(cat "$dev/idProduct" 2>/dev/null)" \
            "$(usb_name "$(cat "$dev/manufacturer" 2>/dev/null)" "$(cat "$dev/product" 2>/dev/null)")" \
            "$(cat "$dev/speed" 2>/dev/null)" "$(cat "$dev/removable" 2>/dev/null)" "$kinds" "$nets"
    done
}

# usb_history: USB devices the kernel announced, from `journalctl _TRANSPORT=kernel -o short-iso` text on stdin:
# "vid:pid|maker product|last seen (date)|times plugged in"
usb_history() {
    awk '
        match($0, /usb [0-9]+-[0-9.]+: /) {
            port = substr($0, RSTART + 4, RLENGTH - 6); day = substr($1, 1, 10)
            if (match($0, /idVendor=[0-9a-f]+, idProduct=[0-9a-f]+/)) {
                split(substr($0, RSTART, RLENGTH), kv, /[=, ]+/)
                id = kv[2] ":" kv[4]; cur[port] = id; seen[id]++; last[id] = day
                if (!(id in order)) order[id] = ++n
            } else if (port in cur && match($0, /(Manufacturer|Product): .*/)) {
                field = substr($0, RSTART, RLENGTH); id = cur[port]
                if (field ~ /^Manufacturer/) maker[id] = substr(field, 15); else prod[id] = substr(field, 10)
            }
        }
        END {
            for (id in order) {
                name = maker[id]
                if (prod[id] != "") name = (name == "" || index(tolower(prod[id]), tolower(name)) == 1) ? prod[id] : name " " prod[id]
                print order[id] "\t" id "|" name "|" last[id] "|" seen[id]
            }
        }' | sort -n | cut -f2-
}

audit_port_devices() {
    subsection "Devices on USB Ports"
    local devices
    devices=$(usb_devices)
    if [[ -z "$devices" ]]; then
        note "No USB devices besides the root hubs."
    else
        printf '  %s%-9s %-10s %-34s %-8s %s%s\n' "$DIM" "Port" "ID" "Device" "Speed" "Kind" "$NC"
        local port id name speed fixed kinds nets
        while IFS='|' read -r port id name speed fixed kinds nets; do
            printf '  %-9s %-10s %-34s %-8s %s%s\n' "$port" "$id" "${name:0:34}" "${speed:+${speed}M}" "${kinds:-?}" \
                "$([[ "$fixed" == fixed ]] && echo " (built in)")${nets:+ [net: ${nets}]}"
        done <<< "$devices"
    fi

    # A device that is storage and a keyboard at once: keystroke-injection tools (BadUSB, Rubber
    # Ducky) look like a flash drive and type commands as soon as they are plugged in
    local injectors
    injectors=$(awk -F'|' '$6 ~ /(^|,)storage(,|$)/ && $6 ~ /(^|,)keyboard(,|$)/ {print $1 " " $2 " " $3 ": " $6}' <<< "$devices")
    if [[ -n "$injectors" ]]; then
        log_warn --fix "unplug it unless you know why your drive has a keyboard function" \
            "USB device acting as storage AND keyboard (how keystroke-injection tools look):" "$injectors"
    else
        log_pass "No USB device is both storage and keyboard (no keystroke-injection pattern)."
    fi
    local adapters
    adapters=$(awk -F'|' '$7 != "" && $5 != "fixed" {print $1 " " $2 " " $3 ": network interface " $7}' <<< "$devices")
    [[ -n "$adapters" ]] && log_info "USB network adapters (fine for your own dongle or phone tethering; a strange one can capture traffic):" "$adapters"

    if have lsusb; then
        local suspicious
        suspicious=$(lsusb 2>/dev/null | grep -Ei "rubber|ducky|badusb|keysmith|keystroke|wireless[ _]?sniffer|packet[ _]?sniffer|wifi[ _]?pineapple|lan[ _]?turtle|bash[ _]?bunny|pwnagotchi")
        [[ -n "$suspicious" ]] && log_crit "USB devices matching known attack-tool names (keystroke injection / sniffing):" "$suspicious"
    fi

    # Plugged in during the last week but not connected now
    have journalctl || return 0
    local history connected_ids recent=() hid hname hlast hcount
    history=$(journalctl _TRANSPORT=kernel --since "7 days ago" --no-pager -o short-iso \
        -g 'New USB device found|usb [0-9]+-[0-9.]+: (Manufacturer|Product):' 2>/dev/null | usb_history)
    connected_ids=$(cut -d'|' -f2 <<< "$devices")
    while IFS='|' read -r hid hname hlast hcount; do
        [[ -n "$hid" ]] || continue
        grep -qxF "$hid" <<< "$connected_ids" && continue
        recent+=("${hid} ${hname:-unnamed device}: last plugged in ${hlast}$([[ "$hcount" -gt 1 ]] && echo ", ${hcount} times")")
    done <<< "$history"
    [[ ${#recent[@]} -gt 0 ]] && log_info "USB devices plugged in during the last 7 days and not connected now (check that you know each one):" "${recent[@]}"
    return 0
}

# --- Storage on ports: mount options ----------------------------------------------------------

# media_partitions: mounted filesystems on removable storage (USB, SD/MMC, RM=1):
# "device|mount point|fstype|label|options"
media_partitions() {
    local name mnt fstype label opts
    while read -r name; do
        mnt=$(findmnt -rn -o TARGET "/dev/$name" 2>/dev/null | head -n 1)
        [[ -n "$mnt" ]] || continue
        is_removable_device "$name" || continue
        fstype=$(findmnt -n -o FSTYPE "$mnt" 2>/dev/null)
        label=$(lsblk -ndo LABEL "/dev/$name" 2>/dev/null)
        opts=$(findmnt -n -o OPTIONS "$mnt" 2>/dev/null)
        printf '%s|%s|%s|%s|%s\n' "$name" "$mnt" "$fstype" "$label" "$opts"
    done < <(lsblk -rno NAME 2>/dev/null)
}

audit_media_mounts() {
    subsection "Storage Devices & Removable Media Mounts"
    have lsblk || return 0
    lsblk -o NAME,SIZE,TYPE,TRAN,FSTYPE,LABEL,MOUNTPOINT 2>/dev/null | sed 's/^/  /'
    have lspci && lspci 2>/dev/null | grep -Ei "Thunderbolt|USB4|SD Host|Card Reader|NVMe|SATA" | head -n 6 | sed 's/^/  /'
    local dev mnt fstype label opts no_nosuid=() exec_allowed=() unmounted
    while IFS='|' read -r dev mnt fstype label opts; do
        [[ -n "$dev" ]] || continue
        if [[ "$opts" != *nosuid* ]]; then
            no_nosuid+=("${mnt} (/dev/${dev}): ${opts}")
        elif [[ "$opts" != *noexec* ]]; then
            exec_allowed+=("${mnt} (/dev/${dev})")
        fi
    done < <(media_partitions)
    [[ ${#no_nosuid[@]} -gt 0 ]] && log_warn "Removable media mounted without 'nosuid' (a SUID binary on it would run as its owner):" "${no_nosuid[@]}"
    [[ ${#exec_allowed[@]} -gt 0 ]] && log_info "Removable media mounted nosuid but executable (fine for data cards; add noexec if you never run programs from them):" "${exec_allowed[@]}"
    # Partitions on removable disks that are not mounted: their content is not examined
    unmounted=$(lsblk -rno NAME,TYPE,FSTYPE,LABEL,MOUNTPOINT 2>/dev/null | awk '$2 == "part" && $3 != "" && $5 == "" {print $1 " " $3 " " $4}' \
        | while read -r dev fstype label; do
            is_removable_device "$dev" && echo "/dev/${dev} (${fstype}${label:+, ${label}})"
        done)
    [[ -n "$unmounted" ]] && note "Not mounted, contents not checked (the audit does not mount media): $(paste -sd' ' <<< "$unmounted")"
    return 0
}

# --- What is on removable media ---------------------------------------------------------------

MEDIA_WINDOWS_PROGRAMS='exe|scr|com|pif|msi|cpl'
MEDIA_SCRIPTS='bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|ps1|sh'
MEDIA_LAUNCHERS='desktop|appimage|run|lnk'
MEDIA_DOCUMENTS='pdf|docx?|xlsx?|pptx?|odt|ods|rtf|txt|jpe?g|png|gif|mp3|mp4|avi|mkv|zip|rar|7z'

# media_findings MOUNT [TIMEOUT]: risky files on a medium, one "kind|path relative to MOUNT" per
# line. kind: autorun (autostart file at the top), shortcut (.lnk at the top: USB worms hide the
# real folders and leave shortcuts with their names), disguised (document.pdf.exe),
# program, script, launcher
media_findings() {
    local mnt=$1 limit=${2:-120}
    timeout "$limit" find "$mnt" -xdev -type f -printf '%P\n' 2>/dev/null | LC_ALL=C awk -v w="$MEDIA_WINDOWS_PROGRAMS" \
        -v s="$MEDIA_SCRIPTS" -v l="$MEDIA_LAUNCHERS" -v d="$MEDIA_DOCUMENTS" '
        {
            path = $0; n = split(path, parts, "/"); base = tolower(parts[n]); top = (n == 1)
            ext = base; sub(/^.*\./, "", ext); if (ext == base) ext = ""
            if (top && base ~ /^(autorun\.inf|autorun\.sh|\.autorun|autorun)$/) { print "autorun|" path; next }
            if (base ~ ("\\.(" d ")\\.(" w "|" s "|" l "|jar)$")) { print "disguised|" path; next }
            if (top && ext == "lnk") { print "shortcut|" path; next }
            if (ext ~ ("^(" w ")$")) print "program|" path
            else if (ext ~ ("^(" s ")$")) print "script|" path
            else if (ext ~ ("^(" l "|jar)$")) print "launcher|" path
        }'
}

# media_summary FINDINGS: "count kind(s) in TOP-FOLDER" lines for programs, scripts, launchers
media_summary() {
    awk -F'|' '$1 ~ /^(program|script|launcher)$/ {
            top = $2; if (index(top, "/")) top = substr(top, 1, index(top, "/") - 1); else top = "(top level)"
            c[top "|" $1]++
        }
        END { for (k in c) { split(k, p, "|"); print c[k] " " p[2] "(s) in " p[1] } }' <<< "$1" | LC_ALL=C sort -k4
}

audit_media_contents() {
    subsection "What Is on Removable Media"
    local dev mnt fstype label opts any=false
    while IFS='|' read -r dev mnt fstype label opts; do
        [[ -n "$dev" ]] || continue
        any=true
        local files usage findings
        files=$(timeout 120 find "$mnt" -xdev -type f -printf '.' 2>/dev/null | wc -c)
        usage=$(df -h --output=used,size,pcent "$mnt" 2>/dev/null | awk 'NR == 2 {print $1 " of " $2 " used (" $3 ")"}')
        note "${mnt}: /dev/${dev}, ${fstype}${label:+, label ${label}}, ${usage:-size unknown}, ${files} files"
        findings=$(media_findings "$mnt")

        local alarming
        alarming=$(awk -F'|' '$1 ~ /^(autorun|shortcut|disguised)$/ {print $1 ": " $2}' <<< "$findings")
        if [[ -n "$alarming" ]]; then
            log_warn --fix "do not open them; scan the medium (clamscan -r '${mnt}') and check the files on another system" \
                "${mnt}: autostart files, top-level shortcuts or disguised program names (typical of USB malware):" "$alarming"
        else
            log_pass "${mnt}: no autostart files, top-level shortcuts or disguised program names."
        fi
        local summary
        summary=$(media_summary "$findings")
        [[ -n "$summary" ]] && log_info "${mnt}: programs and scripts stored on the medium (run them only if you know where they came from):" "$summary"

        # Only the risky files are scanned: a full scan of a large card would take hours
        if [[ -n "$findings" ]] && have clamscan && slow_scan "ClamAV scan of ${mnt}"; then
            local list="$WORK_DIR/media-scan.list" infected
            awk -F'|' -v m="$mnt" '{print m "/" $2}' <<< "$findings" | head -n 2000 > "$list"
            infected=$(with_spinner "ClamAV: $(count_lines "$(< "$list")") risky file(s) on ${mnt}" \
                timeout 900 clamscan --no-summary --infected --file-list="$list" 2>/dev/null | grep 'FOUND$')
            if [[ -n "$infected" ]]; then
                log_crit --fix "delete or quarantine the files; do not run anything from ${mnt}" "Malware found on ${mnt}:" "$infected"
            else
                log_pass "${mnt}: ClamAV found nothing in $(count_lines "$(< "$list")") program/script file(s)."
            fi
        fi
    done < <(media_partitions)
    [[ "$any" == true ]] || note "No removable media are mounted."
    return 0
}

section_ports_media() {
    audit_port_devices
    audit_media_mounts
    audit_media_contents
}

register_section ports "Ports & Removable Media: Connected Devices and What Is on Them" section_ports_media "Ports & media"
