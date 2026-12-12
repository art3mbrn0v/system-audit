# Hardware devices, removable media, Wi-Fi and the local network.

audit_devices() {
    subsection "USB, Storage & PCI Devices"
    if have lsusb; then
        local usb suspicious
        usb=$(lsusb 2>/dev/null)
        note "USB devices: $(count_lines "$usb")"
        sed -E 's/^Bus ([0-9]+) Device ([0-9]+): ID /  \1:\2  /' <<< "$usb"
        suspicious=$(grep -Ei "rubber|ducky|badusb|keysmith|keystroke|wireless[ _]?sniffer|packet[ _]?sniffer|wifi[ _]?pineapple|lan[ _]?turtle|bash[ _]?bunny|pwnagotchi" <<< "$usb")
        [[ -n "$suspicious" ]] && log_crit "USB devices matching known attack-tool names (keystroke injection / sniffing):" "$suspicious"
    fi
    have lspci && lspci 2>/dev/null | grep -Ei "VGA|Network|Ethernet|Wireless|Thunderbolt|RAID|SATA|NVMe" | head -n 10 | sed 's/^/  /'

    have lsblk || return 0
    lsblk -o NAME,SIZE,TYPE,TRAN,RM,MOUNTPOINT 2>/dev/null | sed 's/^/  /'
    local dev mnt rm tran opts no_nosuid=() exec_allowed=()
    while read -r dev; do
        mnt=$(findmnt -rn -o TARGET "/dev/$dev" 2>/dev/null | head -n 1)
        [[ -n "$mnt" ]] || continue
        rm=$(lsblk -ndo RM "/dev/$dev" 2>/dev/null | tr -d ' ')
        tran=$(lsblk -ndo TRAN "/dev/$dev" 2>/dev/null | tr -d ' ')
        [[ "$rm" == "1" || "$tran" =~ ^(usb|mmc)$ || "$dev" == mmcblk* ]] || continue
        opts=$(findmnt -n -o OPTIONS "$mnt" 2>/dev/null)
        if [[ "$opts" != *nosuid* ]]; then
            no_nosuid+=("${mnt} (/dev/${dev}): ${opts}")
        elif [[ "$opts" != *noexec* ]]; then
            exec_allowed+=("${mnt} (/dev/${dev})")
        fi
    done < <(lsblk -rno NAME 2>/dev/null)
    [[ ${#no_nosuid[@]} -gt 0 ]] && log_warn "Removable media mounted without 'nosuid' (a SUID binary on it would run as its owner):" "${no_nosuid[@]}"
    [[ ${#exec_allowed[@]} -gt 0 ]] && log_info "Removable media mounted nosuid but executable (fine for data cards; add noexec if you never run programs from them):" "${exec_allowed[@]}"
}

audit_bluetooth() {
    subsection "Bluetooth"
    if ! have bluetoothctl; then
        note "bluetoothctl is not available."
        return 0
    fi
    local bt powered discoverable
    bt=$(bluetoothctl show 2>/dev/null)
    if [[ -z "$bt" ]]; then
        note "No Bluetooth controller is active."
        return 0
    fi
    powered=$(awk '/Powered:/ {print $2; exit}' <<< "$bt")
    discoverable=$(awk '/Discoverable:/ {print $2; exit}' <<< "$bt")
    echo -e "  Powered: ${CYAN}${powered:-unknown}${NC}, discoverable: ${CYAN}${discoverable:-unknown}${NC}"
    if [[ "$discoverable" == "yes" ]]; then
        log_warn --fix "bluetoothctl discoverable off" "Bluetooth adapter is discoverable by nearby devices."
    else
        log_pass "Bluetooth adapter is not discoverable."
    fi
}

# nm_open_autoconnect FILE: prints the SSID and succeeds when a NetworkManager profile is a
# Wi-Fi network without encryption (no WPA/WEP/OWE key management) that connects automatically
nm_open_autoconnect() {
    awk -F= '
        /^\[/ { sec = $0; next }
        sec == "[connection]" && $1 == "type" { type = $2 }
        sec == "[connection]" && $1 == "autoconnect" { auto = $2 }
        sec ~ /^\[(wifi|802-11-wireless)\]$/ && $1 == "ssid" { ssid = $2 }
        sec ~ /^\[(wifi-security|802-11-wireless-security)\]$/ && $1 == "key-mgmt" { km = $2 }
        END {
            if ((type == "wifi" || type == "802-11-wireless") && km == "" && auto != "false") { print ssid; exit 0 }
            exit 1
        }' "$1" 2>/dev/null
}

audit_wifi_and_lan() {
    subsection "Wi-Fi & Local Network"
    local route gw iface cidr="" network=""
    route=$(ip route show default 2>/dev/null | head -n 1)
    if [[ -n "$route" ]]; then
        gw=$(awk '{print $3}' <<< "$route")
        iface=$(awk '{for (i = 1; i < NF; i++) if ($i == "dev") print $(i + 1)}' <<< "$route")
        cidr=$(ip -4 -o addr show dev "$iface" 2>/dev/null | awk '{print $4; exit}')
        network=$(ip -4 route show dev "$iface" scope link proto kernel 2>/dev/null | awk '{print $1; exit}')
        echo -e "  Interface ${CYAN}${iface}${NC}, address ${CYAN}${cidr}${NC}, gateway ${CYAN}${gw}${NC}"
    else
        note "No default route."
    fi

    if have nmcli; then
        # Terse output for logic: "IN-USE:SECURITY:SSID" (SSID last: it may contain ':'); empty/'--' = open
        local wifi current open_count
        wifi=$(nmcli -t -f IN-USE,SECURITY,SSID dev wifi 2>/dev/null)
        if awk -F: '$1 == "*" {found = 1} END {exit !found}' <<< "$wifi"; then
            current=$(awk -F: '$1 == "*" {print $2; exit}' <<< "$wifi")
            echo -e "  Connected Wi-Fi: ${CYAN}$(awk -F: '$1 == "*" {sub(/^[^:]*:[^:]*:/, ""); print; exit}' <<< "$wifi")${NC} (${current:-open})"
            case "$current" in
                ""|--)  log_crit "Connected to an OPEN (unencrypted) Wi-Fi network: traffic can be intercepted." ;;
                *WEP*)  log_crit "Connected to a WEP Wi-Fi network: the encryption is broken." ;;
                *WPA3*|*WPA2*) log_pass "Connected Wi-Fi uses ${current}." ;;
                *WPA1*) log_warn "Connected Wi-Fi uses obsolete WPA1." ;;
            esac
        fi
        open_count=$(awk -F: '$2 == "--" || $2 == ""' <<< "$wifi" | grep -c .)
        echo "  Wi-Fi networks in range: $(count_lines "$wifi") (open: ${open_count})"
    fi

    # Saved open networks the laptop joins by itself: anyone can name a hotspot the same
    local f ssid open_auto=() open_names=()
    for f in /etc/NetworkManager/system-connections/*; do
        [[ -f "$f" ]] || continue
        ssid=$(nm_open_autoconnect "$f") || continue
        open_auto+=("${ssid} ($(basename "$f"))")
        open_names+=("'$(awk -F= '$1 == "id" {print $2; exit}' "$f")'")
    done
    [[ ${#open_auto[@]} -gt 0 ]] && log_info --fix "nmcli connection modify ${open_names[0]} connection.autoconnect no  # for each" \
        "Saved OPEN Wi-Fi networks joined automatically (a fake hotspot with the same name receives your traffic):" "${open_auto[@]}"

    [[ -n "$cidr" ]] || return 0
    # Scan the real local network, but never more than a /24 around our address
    local prefix=${cidr#*/} target="${network:-$cidr}" hosts
    [[ "$prefix" =~ ^[0-9]+$ && "$prefix" -lt 24 ]] && target="${cidr%/*}/24"
    if have nmap && [[ "$OFFLINE_MODE" != true ]] && slow_scan "LAN host scan (nmap)"; then
        hosts=$(with_spinner "nmap ping scan of ${target}" nmap -sn --host-timeout 3s "$target" 2>/dev/null \
            | awk '/Nmap scan report/ {sub(/^Nmap scan report for /, ""); print}')
        [[ -n "$hosts" ]] && log_info "Active hosts on the local network ($(count_lines "$hosts")):" "$hosts"
    else
        log_info "Neighbours from the ARP cache:" "$(ip neighbor show 2>/dev/null | grep -v FAILED)"
    fi
}

# Firmware updates (BIOS/UEFI, SSD, docks ...) from LVFS. Report-only: the metadata is not
# refreshed here (fwupd-refresh.timer does that; --update-db forces it).
audit_firmware_updates() {
    subsection "Firmware Updates (fwupd / LVFS)"
    if ! have fwupdmgr; then
        log_info "fwupd is not installed: BIOS/UEFI and device firmware updates are not checked (apt install fwupd)."
        return 0
    fi
    if ! have python3; then
        note "python3 not found - fwupd JSON output cannot be read."
        return 0
    fi
    local lvfs enabled mtime age_days updates
    lvfs=$(timeout 30 fwupdmgr get-remotes --json 2>/dev/null | python3 -I -c '
import json, sys
try:
    remotes = json.load(sys.stdin).get("Remotes", [])
except ValueError:
    sys.exit(1)
for r in remotes:
    if r.get("Id") == "lvfs":
        print(int(bool(r.get("Enabled"))), int(r.get("Mtime") or 0))
' 2>/dev/null)
    read -r enabled mtime <<< "$lvfs"
    if [[ "$enabled" != 1 ]]; then
        log_info "The LVFS firmware remote is not enabled: firmware updates are not checked (fwupdmgr enable-remote lvfs)."
        return 0
    fi
    age_days=$(( ($(date +%s) - ${mtime:-0}) / 86400 ))

    updates=$(timeout 90 fwupdmgr get-updates --json --no-unreported-check --no-metadata-check --no-remote-check 2>/dev/null | python3 -I -c '
import json, sys
try:
    devices = json.load(sys.stdin).get("Devices", [])
except ValueError:
    print("ERROR")
    sys.exit(0)
for d in devices:
    releases = d.get("Releases") or [{}]
    print("%s: %s -> %s" % (d.get("Name", "?"), d.get("Version", "?"), releases[0].get("Version", "?")))
' 2>/dev/null)
    if [[ "$updates" == ERROR || -z "$lvfs" ]]; then
        log_info "fwupd could not be queried for firmware updates (daemon not running?)."
    elif [[ -n "$updates" ]]; then
        log_warn "Firmware updates are available (BIOS/UEFI and device firmware often fix security issues; install: fwupdmgr update):" "$updates"
    elif [[ "$mtime" -eq 0 || "$age_days" -gt 30 ]]; then
        log_info "No firmware updates found, but the LVFS metadata is $([[ "$mtime" -eq 0 ]] && echo "missing" || echo "${age_days} days old"): run 'fwupdmgr refresh' (or use --update-db)."
    else
        log_pass "Firmware is current according to LVFS (metadata ${age_days} day(s) old). Not every vendor publishes its BIOS there."
    fi
}

section_hardware_and_lan() {
    audit_devices
    audit_firmware_updates
    audit_bluetooth
    audit_wifi_and_lan
}

register_section hardware "Hardware Devices, Firmware Updates, Wi-Fi Security & Local Network Hosts" section_hardware_and_lan "Hardware & Wi-Fi"
