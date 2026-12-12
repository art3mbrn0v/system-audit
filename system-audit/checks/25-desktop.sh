# Desktop session: screen lock and automatic login (physical access to a laptop).

# auto_login_setting: "display-manager: user" for every display manager configured to log in
# without a password
auto_login_setting() {
    local f user
    for f in /etc/gdm3/daemon.conf /etc/gdm3/custom.conf /etc/gdm/custom.conf; do
        [[ -f "$f" ]] || continue
        if grep -qiE '^[[:space:]]*AutomaticLoginEnable[[:space:]]*=[[:space:]]*(true|1)' "$f"; then
            user=$(awk -F= 'tolower($1) ~ /^[[:space:]]*automaticlogin[[:space:]]*$/ {gsub(/[[:space:]]/, "", $2); print $2; exit}' "$f")
            echo "GDM (${f}): ${user:-?}"
        fi
    done
    user=$(grep -hsE '^[[:space:]]*autologin-user[[:space:]]*=' /etc/lightdm/lightdm.conf /etc/lightdm/lightdm.conf.d/*.conf 2>/dev/null \
           | tail -n 1 | cut -d= -f2 | tr -d '[:space:]')
    [[ -n "$user" ]] && echo "LightDM: ${user}"
    user=$(awk -F= '/^\[Autologin\]/ {s = 1; next} /^\[/ {s = 0} s && $1 ~ /^User/ {gsub(/[[:space:]]/, "", $2); print $2}' \
           /etc/sddm.conf /etc/sddm.conf.d/*.conf 2>/dev/null | tail -n 1)
    [[ -n "$user" ]] && echo "SDDM: ${user}"
}

audit_auto_login() {
    subsection "Automatic Login"
    local auto
    auto=$(auto_login_setting)
    if [[ -z "$auto" ]]; then
        log_pass "No display manager logs in automatically."
    elif root_on_luks; then
        # The disk passphrase is still required at boot, but a resumed or rebooted session is open
        log_info "Automatic desktop login is enabled (the LUKS passphrase still protects a cold boot):" "$auto"
    else
        log_warn --fix "disable automatic login in the display manager settings" \
            "Automatic desktop login without disk encryption: anyone who powers the machine on gets the session:" "$auto"
    fi
}

audit_screen_lock() {
    subsection "Screen Lock (GNOME / dconf)"
    if ! have gsettings; then
        note "gsettings is not available (no GNOME-based desktop): screen lock not checked."
        return 0
    fi
    local user uid home shell lock idle delay checked=0 problems=() notes=()
    while IFS=: read -r user uid home shell; do
        [[ "$uid" -ge 1000 && -f "$home/.config/dconf/user" ]] || continue
        lock=$(user_gsettings "$user" "$home" org.gnome.desktop.screensaver lock-enabled)
        [[ -n "$lock" ]] || continue
        checked=$((checked + 1))
        idle=$(user_gsettings "$user" "$home" org.gnome.desktop.session idle-delay | awk '{print $NF}')
        delay=$(user_gsettings "$user" "$home" org.gnome.desktop.screensaver lock-delay | awk '{print $NF}')
        printf '  %s: lock %s, blank after %s, lock delay %s\n' "$user" "$lock" \
            "$([[ "$idle" == 0 ]] && echo never || echo "$(( ${idle:-0} / 60 )) min")" "${delay:-0}s"
        if [[ "$lock" != true ]]; then
            problems+=("${user}: the screen is never locked")
        elif [[ "$idle" == 0 ]]; then
            problems+=("${user}: the screen never blanks, so it never locks by itself")
        elif [[ "${idle:-0}" -gt 900 ]]; then
            notes+=("${user}: the screen locks after $(( idle / 60 )) minutes of inactivity")
        fi
        [[ "${delay:-0}" =~ ^[0-9]+$ && "$delay" -gt 60 ]] && notes+=("${user}: lock delay ${delay}s after blanking")
    done < <(human_accounts)

    if [[ "$checked" -eq 0 ]]; then
        note "No GNOME user settings found."
    elif [[ ${#problems[@]} -gt 0 ]]; then
        log_warn --fix "gsettings set org.gnome.desktop.screensaver lock-enabled true; gsettings set org.gnome.desktop.session idle-delay 300  # as the user" \
            "Screen lock is not effective (an unattended laptop stays open):" "${problems[@]}"
    else
        log_pass "The screen locks automatically for ${checked} desktop user(s)."
    fi
    [[ ${#notes[@]} -gt 0 ]] && log_info "Screen lock timing (15 minutes or less is common practice):" "${notes[@]}"
}

section_desktop() {
    audit_auto_login
    audit_screen_lock
}

register_section desktop "Desktop Session: Automatic Login & Screen Lock" section_desktop "Desktop session"
