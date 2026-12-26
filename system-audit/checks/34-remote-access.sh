# Remote access and privacy: desktop sharing (GNOME Remote Desktop, VNC, RDP), remote-support
# tools that keep a machine reachable through their vendor's cloud (AnyDesk, TeamViewer,
# RustDesk ... - the tools phone scammers ask their victims to install), the camera and the
# microphone being in use right now, and what the system reports about itself (popularity-contest).
# The listening-port view of remote access is in the Network section.

# Remote-access tools: "name|commands or paths|process names|systemd units"
REMOTE_TOOLS=(
    "AnyDesk|anydesk|anydesk|anydesk.service"
    "TeamViewer|teamviewer /opt/teamviewer|teamviewerd TeamViewer_Desk|teamviewerd.service"
    "RustDesk|rustdesk|rustdesk|rustdesk.service"
    "Chrome Remote Desktop|/opt/google/chrome-remote-desktop|chrome-remote-desktop-host|chrome-remote-desktop.service chrome-remote-desktop@*.service"
    "NoMachine|/usr/NX/bin/nxserver|nxserver.bin nxnode.bin|nxserver.service"
    "MeshCentral agent|meshagent /usr/local/mesh_services|meshagent|meshagent.service"
    "ScreenConnect|/opt/screenconnect-*|ScreenConnect.ClientService|screenconnect-*.service connectwisecontrol-*.service"
    "Splashtop|/opt/splashtop-streamer|SRFeature SRStreamer|SRStreamer.service"
    "x11vnc|x11vnc|x11vnc|x11vnc.service"
    "TigerVNC server|vncserver Xtigervnc|Xtigervnc Xvnc|vncserver@*.service"
    "xrdp|xrdp|xrdp xrdp-sesman|xrdp.service xrdp-sesman.service"
)

# remote_tool_state ENTRY: "running", "starts at boot", "installed" or nothing
remote_tool_state() {
    local name cmds procs units c p u state="" installed=false
    IFS='|' read -r name cmds procs units <<< "$1"
    for p in $procs; do
        # The kernel keeps the first 15 characters of a process name
        pgrep -x "${p:0:15}" > /dev/null 2>&1 && { echo running; return 0; }
    done
    if systemd_reachable; then
        for u in $units; do
            [[ "$(systemctl is-enabled "$u" 2>/dev/null)" == enabled ]] && state="starts at boot"
        done
    fi
    [[ -n "$state" ]] && { echo "$state"; return 0; }
    for c in $cmds; do
        if [[ "$c" == /* ]]; then
            compgen -G "$c" > /dev/null && installed=true
        else
            command -v "$c" > /dev/null 2>&1 && installed=true
        fi
    done
    [[ "$installed" == true ]] && echo installed
    return 0
}

audit_remote_desktop() {
    subsection "Remote Desktop & Remote-Support Tools"
    local entry state name active=() idle=()
    for entry in "${REMOTE_TOOLS[@]}"; do
        state=$(remote_tool_state "$entry")
        [[ -n "$state" ]] || continue
        name=${entry%%|*}
        if [[ "$state" == installed ]]; then idle+=("$name"); else active+=("${name}: ${state}"); fi
    done

    # GNOME's own desktop sharing: per user (shares the open session) and system-wide (remote login)
    local user uid home shell rdp vnc
    while IFS=: read -r user uid home shell; do
        [[ "$uid" -ge 1000 ]] || continue
        rdp=$(user_gsettings "$user" "$home" org.gnome.desktop.remote-desktop.rdp enable)
        vnc=$(user_gsettings "$user" "$home" org.gnome.desktop.remote-desktop.vnc enable)
        [[ "$rdp" == true ]] && active+=("GNOME desktop sharing (RDP) of ${user}: on, view-only $(user_gsettings "$user" "$home" org.gnome.desktop.remote-desktop.rdp view-only)")
        [[ "$vnc" == true ]] && active+=("GNOME desktop sharing (VNC) of ${user}: on")
    done < <(human_accounts)
    if systemd_reachable && [[ "$(systemctl is-enabled gnome-remote-desktop.service 2>/dev/null)" == enabled ]]; then
        active+=("GNOME remote login (gnome-remote-desktop.service): starts at boot")
    fi

    if [[ ${#active[@]} -gt 0 ]]; then
        log_warn --fix "turn off what you do not use right now (GNOME Settings > System > Remote Desktop; systemctl disable --now <unit>); never install one because a caller asks you to" \
            "Remote access to this desktop is on (whoever has the ID and password, or the vendor's account, sees and controls the screen):" "${active[@]}"
    else
        log_pass "No remote desktop or remote-support tool is running or starts at boot."
    fi
    [[ ${#idle[@]} -gt 0 ]] && note "Remote-support tools installed but not running: ${idle[*]}"
    return 0
}

# device_users PATTERN [PROC_DIR]: "pid comm user device" for processes holding a device file open
device_users() {
    local pattern=$1 proc=${2:-/proc} fd_dir target dir pid
    # One find over every descriptor: -lname matches the link target against the glob
    find "$proc"/[0-9]*/fd -mindepth 1 -maxdepth 1 -lname "$pattern" -printf '%h %l\n' 2>/dev/null \
        | while read -r fd_dir target; do
            dir=${fd_dir%/fd}
            pid=${dir##*/}
            printf '%s %s %s %s\n' "$pid" "$(cat "$dir/comm" 2>/dev/null)" "$(stat -c %U "$dir" 2>/dev/null)" "$target"
        done | sort -u -k1,1n -k4
}

audit_camera_microphone() {
    subsection "Camera & Microphone in Use Right Now"
    local camera mic
    camera=$(device_users '/dev/video*')
    # Capture devices end in "c" (pcmC0D0c); playback ones in "p"
    mic=$(device_users '/dev/snd/pcmC*c')
    if [[ -n "$camera" ]]; then
        log_info "The camera is open right now (check that you know each program; PipeWire or wireplumber means an application is using it through them):" \
            "$(awk '{print $2 " (PID " $1 ", " $3 "): " $4}' <<< "$camera")"
    else
        log_pass "No program is using the camera right now."
    fi
    if [[ -n "$mic" ]]; then
        log_info "A microphone is being recorded right now (PipeWire or PulseAudio means an application records through them; GNOME shows a microphone icon in the top bar):" \
            "$(awk '{print $2 " (PID " $1 ", " $3 "): " $4}' <<< "$mic")"
    else
        note "No program records from a microphone right now."
    fi
}

audit_telemetry() {
    subsection "What the System Reports About Itself"
    if [[ -f /etc/popularity-contest.conf ]] && grep -qE '^PARTICIPATE="?yes' /etc/popularity-contest.conf; then
        log_info --fix "dpkg-reconfigure popularity-contest  # answer No" \
            "popularity-contest sends the list of installed packages to Debian every week (anonymous, but it shows what this machine runs)."
    else
        log_pass "popularity-contest does not report installed packages."
    fi
    local user uid home shell location problems states=()
    while IFS=: read -r user uid home shell; do
        [[ "$uid" -ge 1000 ]] || continue
        location=$(user_gsettings "$user" "$home" org.gnome.system.location enabled)
        problems=$(user_gsettings "$user" "$home" org.gnome.desktop.privacy report-technical-problems)
        [[ -n "$location$problems" ]] && states+=("${user}: location services ${location:-?}, problem reports ${problems:-?}")
    done < <(human_accounts)
    [[ ${#states[@]} -gt 0 ]] && note "GNOME privacy settings - $(IFS=';'; echo "${states[*]}" | sed 's/;/; /g')."
    return 0
}

section_remote_access() {
    audit_remote_desktop
    audit_camera_microphone
    audit_telemetry
}

register_section remote "Remote Access & Privacy: Desktop Sharing, Remote-Support Tools, Camera, Telemetry" section_remote_access "Remote access"
