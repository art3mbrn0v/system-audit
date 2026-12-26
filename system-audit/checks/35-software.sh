# Software outside the system package manager: Flatpak and Snap applications (their own update
# channels and sandbox permissions) and programs installed by hand into /usr/local, /opt, home
# directories (AppImages, downloaded binaries) or with pip / npm as root. None of them get the
# distribution's security updates; the audit lists them so they are updated by hand.

# flatpak_broad_permissions INFO_TEXT: the broad grants in `flatpak info --show-permissions`
# output: host filesystem, home directory, all devices, X11 (any X11 app can read keystrokes)
flatpak_broad_permissions() {
    awk -F= '
        /^filesystems=/ { n = split($2, f, ";"); for (i = 1; i <= n; i++) if (f[i] ~ /^(host|host-os|host-etc|home)(:rw)?$/) out = out (out ? ", " : "") "files: " f[i] }
        /^devices=/ && $2 ~ /(^|;)all(;|$)/ { out = out (out ? ", " : "") "all devices" }
        /^sockets=/ && $2 ~ /(^|;)x11(;|$)/ && $2 !~ /fallback-x11/ { out = out (out ? ", " : "") "X11" }
        END { print out }' <<< "$1"
}

audit_sandboxed_apps() {
    subsection "Flatpak & Snap Applications"
    local any=false
    if have flatpak; then
        any=true
        local apps app perms broad=() count
        apps=$(flatpak list --app --columns=application 2>/dev/null | sort -u)
        count=$(count_lines "$apps")
        note "Flatpak: ${count} application(s)."
        while read -r app; do
            [[ -n "$app" ]] || continue
            perms=$(flatpak_broad_permissions "$(flatpak info --show-permissions "$app" 2>/dev/null)")
            [[ -n "$perms" ]] && broad+=("${app}: ${perms}")
        done <<< "$apps"
        [[ ${#broad[@]} -gt 0 ]] && log_info --fix "flatpak override --user --nofilesystem=home <app>  # or use Flatseal to narrow them" \
            "Flatpak applications with wide access outside their sandbox:" "${broad[@]}"
        if [[ "$OFFLINE_MODE" != true && "$count" -gt 0 ]]; then
            local updates
            updates=$(timeout 60 flatpak remote-ls --updates --columns=application 2>/dev/null | sort -u | grep .)
            if [[ -n "$updates" ]]; then
                log_warn --fix "flatpak update" "Flatpak updates are waiting (apt does not install them):" "$updates"
            else
                log_pass "Flatpak applications and runtimes are up to date."
            fi
        fi
    fi
    if have snap; then
        any=true
        local snaps loose pending
        snaps=$(snap list 2>/dev/null | awk 'NR > 1')
        note "Snap: $(count_lines "$snaps") package(s)."
        loose=$(awk '$NF ~ /devmode|classic|jailmode/ {print $1 " (" $NF ")"}' <<< "$snaps")
        [[ -n "$loose" ]] && log_info "Snaps without full confinement (devmode and classic snaps can reach the whole system):" "$loose"
        if [[ "$OFFLINE_MODE" != true ]]; then
            pending=$(timeout 60 snap refresh --list 2>/dev/null | awk 'NR > 1 {print $1 " " $2}')
            [[ -n "$pending" ]] && log_info --fix "snap refresh" "Snap updates are waiting:" "$pending"
        fi
    fi
    [[ "$any" == true ]] || note "Neither Flatpak nor Snap is installed."
    return 0
}

# is_elf FILE: an ELF executable (a downloaded binary rather than a script)
is_elf() { [[ "$(head -c 4 "$1" 2>/dev/null | od -An -c 2>/dev/null | tr -d ' ')" == '177ELF' ]]; }

# opt_unmanaged [OPT_DIR]: top-level folders of /opt that no package owns and that hold programs
opt_unmanaged() {
    local dir=${1:-/opt} d
    for d in "$dir"/*/; do
        d=${d%/}
        [[ -d "$d" ]] || continue
        [[ -n "$(pkg_owner "$d")" ]] && continue
        [[ -n "$(find "$d" -type f -perm /111 -print -quit 2>/dev/null)" ]] || continue
        echo "$d"
    done
}

# home_programs HOME: programs a user installed by hand: binaries in ~/.local/bin and ~/bin,
# folders in ~/bin and ~/Applications, AppImages anywhere up to three levels deep
home_programs() {
    local home=$1 f out=()
    for f in "$home/.local/bin"/* "$home/bin"/*; do
        [[ -e "$f" ]] || continue
        if [[ -d "$f" ]]; then
            out+=("${f}/")
        elif [[ -x "$f" ]] && is_elf "$(readlink -f "$f")"; then
            out+=("$f")
        fi
    done
    for f in "$home/Applications"/*; do
        [[ -e "$f" && "$f" != *.[Aa]pp[Ii]mage ]] && out+=("$f")
    done
    while read -r f; do
        [[ -n "$f" ]] && out+=("$f")
    done < <(find "$home" -maxdepth 3 -type f -iname '*.appimage' -not -path '*/.cache/*' 2>/dev/null | sort)
    [[ ${#out[@]} -gt 0 ]] && printf '%s\n' "${out[@]}"
    return 0
}

audit_manual_installs() {
    subsection "Programs Installed by Hand (/usr/local, /opt, pip, npm, home folders)"
    local lines=() f target
    # /usr/local belongs to the administrator: nothing in it comes from a package
    for f in /usr/local/bin/* /usr/local/sbin/*; do
        if [[ -L "$f" && ! -e "$f" ]]; then
            lines+=("${f} -> $(readlink "$f") (broken link: the program was removed, delete the link)")
            continue
        fi
        [[ -e "$f" ]] || continue
        target=$(readlink -f "$f")
        lines+=("${f}$([[ "$target" != "$f" ]] && echo " -> ${target}")")
    done
    while read -r f; do
        [[ -n "$f" ]] && lines+=("${f}/ (no package owns it)")
    done < <(opt_unmanaged)
    local pip_pkgs npm_pkgs
    pip_pkgs=$(find /usr/local/lib/python3*/dist-packages /usr/local/lib/python3*/site-packages -maxdepth 1 -name '*.dist-info' -printf '%f\n' 2>/dev/null \
        | sed -E 's/-[0-9][^-]*\.dist-info$//' | sort -u | paste -sd' ')
    [[ -n "$pip_pkgs" ]] && lines+=("pip as root (/usr/local/lib/python3*): ${pip_pkgs}")
    # Plain packages sit at the top, scoped ones (@scope/name) one level down
    npm_pkgs=$(cd /usr/local/lib/node_modules 2>/dev/null && ls -d [!@.]*/ @*/*/ 2>/dev/null | sed 's|/$||' | sort -u | paste -sd' ')
    [[ -n "$npm_pkgs" ]] && lines+=("npm -g (/usr/local/lib/node_modules): ${npm_pkgs}")

    local user uid home shell progs
    while IFS=: read -r user uid home shell; do
        [[ "$uid" -ge 1000 && -d "$home" ]] || continue
        progs=$(home_programs "$home")
        [[ -n "$progs" ]] && lines+=("${user}: $(paste -sd'|' <<< "$progs" | sed 's/|/, /g')")
    done < <(human_accounts)

    if [[ ${#lines[@]} -gt 0 ]]; then
        log_info --fix "update each from where it came from, or remove what you no longer use" \
            "Programs installed outside the package manager (no automatic security updates; some update themselves):" "${lines[@]}"
    else
        log_pass "No programs are installed outside the package manager."
    fi
}

section_software() {
    audit_sandboxed_apps
    audit_manual_installs
}

register_section software "Software Outside the Package Manager: Flatpak, Snap, /usr/local, /opt, AppImages" section_software "Other software"
