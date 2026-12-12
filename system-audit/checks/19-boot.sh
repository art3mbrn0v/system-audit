# Bootloader, Secure Boot, kernel command line and sysctl hardening.

# grub_setting KEY: value of KEY in /etc/default/grub, quotes removed
grub_setting() { grep -m1 "^$1=" /etc/default/grub 2>/dev/null | cut -d= -f2- | tr -d "\"'"; }

audit_grub() {
    subsection "GRUB Configuration, Password & Recovery Mode"
    local cfg found_cfg="" owner mode
    for cfg in /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/efi/EFI/{debian,ubuntu,redhat,centos,fedora}/grub.cfg; do
        [[ -f "$cfg" ]] && { found_cfg="$cfg"; break; }
    done
    if [[ -z "$found_cfg" ]]; then
        echo "  No GRUB configuration found (systemd-boot / EFI stub?)."
        return 0
    fi
    owner=$(stat -c "%U:%G" "$found_cfg" 2>/dev/null)
    mode=$(file_mode "$found_cfg")
    note "${found_cfg}: mode ${mode}, owner ${owner}"
    if [[ "$mode" =~ ^(600|700|400|440)$ && "$owner" == root:* ]]; then
        log_pass "GRUB configuration is root-only (${mode})."
    else
        log_warn --fix "chown root:root ${found_cfg} && chmod 600 ${found_cfg}" "GRUB configuration ${found_cfg} is readable by others or not owned by root (${mode} ${owner})."
    fi

    if grep -qsE "password_pbkdf2|password " "$found_cfg" || grep -rqsE "password_pbkdf2|password " /etc/grub.d/; then
        log_pass "GRUB menu is password protected."
    elif root_on_luks; then
        log_info "GRUB is not password protected, but / is on LUKS: an edited cmdline (init=/bin/bash) still needs the disk passphrase. Remaining risk: tampering with unencrypted /boot (mitigated by Secure Boot)."
    else
        log_warn "GRUB is not password protected and / is not encrypted: console access allows booting into a root shell."
    fi

    local disable_rec root_pw timeout
    disable_rec=$(grub_setting GRUB_DISABLE_RECOVERY)
    if [[ "$disable_rec" == "true" || "$disable_rec" == "1" ]]; then
        log_pass "GRUB recovery mode entries are disabled."
    else
        root_pw=$(passwd -S root 2>/dev/null | awk '{print $2}')
        if [[ "$root_pw" == "P" ]]; then
            log_info "GRUB recovery mode is enabled, but root has a password: recovery mode asks for it (sulogin)."
        else
            log_warn "GRUB recovery mode is enabled and root has no usable password (${root_pw:-unknown}): recovery mode may open a root shell without authentication."
        fi
    fi

    timeout=$(grub_setting GRUB_TIMEOUT)
    if [[ "$timeout" =~ ^-?[0-9]+$ ]] && [[ "$timeout" -eq -1 || "$timeout" -gt 10 ]]; then
        log_warn "GRUB_TIMEOUT=${timeout}: a long boot menu delay widens the tampering window (recommended <= 5)."
    fi
}

audit_boot_state() {
    subsection "Kernel Command Line & Secure Boot"
    local cmdline tok tokens dangerous=() weakened=()
    cmdline=$(cat /proc/cmdline 2>/dev/null)
    printf '  /proc/cmdline: %s%s%s\n' "$CYAN" "$cmdline" "$NC"
    read -ra tokens <<< "$cmdline"
    for tok in "${tokens[@]}"; do
        case "$tok" in
            init=/bin/bash|init=/bin/sh|rd.break|rd.break=*|emergency|systemd.unit=emergency.target|single|s|S|1|systemd.unit=rescue.target)
                dangerous+=("$tok") ;;
            selinux=0|enforcing=0|apparmor=0|mitigations=off|noibrs|noibpb|nopti|nospectre_v1|nospectre_v2|nospec_store_bypass_disable)
                weakened+=("$tok") ;;
        esac
    done
    [[ ${#dangerous[@]} -gt 0 ]] && log_crit "Kernel booted with a root-shell / single-user parameter:" "${dangerous[@]}"
    if [[ ${#weakened[@]} -gt 0 ]]; then
        log_warn "Kernel booted with security features disabled (MAC or CPU vulnerability mitigations):" "${weakened[@]}"
    else
        log_pass "No security features disabled on the kernel command line."
    fi

    # Kernel lockdown keeps even root from modifying the running kernel (kexec, /dev/mem, unsigned modules)
    local lockdown
    lockdown=$(grep -oE '\[[a-z]+\]' /sys/kernel/security/lockdown 2>/dev/null | tr -d '[]')
    case "$lockdown" in
        integrity|confidentiality) log_pass "Kernel lockdown is active (${lockdown})." ;;
        none) log_info "Kernel lockdown is off: root can modify the running kernel (enabled automatically with Secure Boot on most distributions)." ;;
    esac

    # DMA protection: with an IOMMU, a device on a PCIe / Thunderbolt / USB4 port cannot read
    # arbitrary memory (DMA attacks with a malicious plug-in device)
    local tb_domain tb_sec tb_prot iommu_on=false
    compgen -G "/sys/class/iommu/*" > /dev/null && iommu_on=true
    for tb_domain in /sys/bus/thunderbolt/devices/domain*; do
        [[ -d "$tb_domain" ]] || continue
        tb_sec=$(cat "$tb_domain/security" 2>/dev/null)
        tb_prot=$(cat "$tb_domain/iommu_dma_protection" 2>/dev/null)
        if [[ "$tb_prot" == 1 ]]; then
            log_pass "Thunderbolt/USB4 ${tb_domain##*/}: kernel DMA protection is on (security level ${tb_sec:-unknown})."
        elif [[ "$tb_sec" == none ]]; then
            log_warn --fix "enable Kernel DMA Protection / IOMMU in the firmware setup, or set the Thunderbolt security level to 'user'" \
                "Thunderbolt/USB4 ${tb_domain##*/} accepts any device without DMA protection: a plugged-in device can read memory."
        else
            log_info "Thunderbolt/USB4 ${tb_domain##*/}: security level ${tb_sec:-unknown}, but no kernel DMA protection (enable it in the firmware setup)."
        fi
    done
    if [[ "$iommu_on" == true ]]; then
        note "IOMMU is active: devices are limited to the memory the kernel assigns them."
    else
        log_info "IOMMU is off: PCIe/Thunderbolt devices could read any memory via DMA (enable AMD-Vi / VT-d in the firmware setup)."
    fi

    if have mokutil; then
        local sb_state
        sb_state=$(mokutil --sb-state 2>/dev/null)
        if [[ "$sb_state" == *"SecureBoot enabled"* ]]; then
            log_pass "UEFI Secure Boot is enabled."
        else
            log_warn --fix "enable Secure Boot in the UEFI firmware setup" "UEFI Secure Boot is disabled (${sb_state:-state unknown}): boot chain tampering is not detected."
        fi
    elif [[ -d /sys/firmware/efi ]]; then
        local sb_var
        sb_var=$(find /sys/firmware/efi/efivars/ -name "SecureBoot-*" 2>/dev/null | head -n 1)
        if [[ -n "$sb_var" && "$(od -An -t u1 "$sb_var" 2>/dev/null | awk '{print $NF}')" == "1" ]]; then
            log_pass "UEFI Secure Boot is enabled (efivars)."
        elif [[ -n "$sb_var" ]]; then
            log_warn "UEFI Secure Boot is disabled (efivars)."
        fi
    else
        echo "  Legacy BIOS boot (Secure Boot not applicable)."
    fi
}

# "parameter|recommended|explanation"; a recommended value ">=N" accepts N and more
SYSCTL_EXPECTED=(
    "kernel.kptr_restrict|>=1|hides kernel addresses from unprivileged users"
    "kernel.dmesg_restrict|1|kernel log readable by root only"
    "kernel.yama.ptrace_scope|>=1|processes cannot read the memory of other processes of the same user"
    "kernel.randomize_va_space|2|full ASLR"
    "fs.protected_symlinks|1|symlink attacks in sticky directories blocked"
    "fs.protected_hardlinks|1|hardlink attacks blocked"
    "fs.suid_dumpable|0|SUID programs do not write core dumps"
    "net.ipv4.tcp_syncookies|1|SYN flood protection"
    "kernel.unprivileged_bpf_disabled|>=1|unprivileged users cannot load BPF programs (common exploit primitive)"
    "kernel.perf_event_paranoid|>=2|unprivileged users cannot profile the kernel"
    "fs.protected_fifos|>=1|FIFO spoofing in sticky directories blocked"
    "fs.protected_regular|>=1|file spoofing in sticky directories blocked"
    "net.ipv4.conf.all.accept_redirects|0|ICMP redirects cannot reroute traffic"
    "net.ipv6.conf.all.accept_redirects|0|IPv6 ICMP redirects cannot reroute traffic"
    "net.ipv4.conf.all.accept_source_route|0|source-routed packets are dropped"
    "net.ipv4.ip_forward|0|host does not route packets"
    "net.ipv6.conf.all.forwarding|0|host does not route IPv6 packets"
)

audit_sysctl() {
    subsection "Kernel Hardening Parameters (sysctl)"
    local entry param want why value bad=() fix_lines=() bridges=false
    matches ': (virbr|docker)[0-9]' "$(ip -o link show 2>/dev/null)" && bridges=true
    for entry in "${SYSCTL_EXPECTED[@]}"; do
        IFS='|' read -r param want why <<< "$entry"
        value=$(sysctl -n "$param" 2>/dev/null)
        [[ -n "$value" ]] || continue
        printf '  %-40s %s\n' "$param" "$value"
        if [[ "$param" == *forward* && "$value" != "0" && "$bridges" == true ]]; then
            continue   # libvirt/docker NAT networking needs forwarding
        fi
        if [[ "$want" == ">="* ]]; then
            [[ "$value" -ge "${want#>=}" ]] && continue
        else
            [[ "$value" == "$want" ]] && continue
        fi
        bad+=("${param} = ${value} (recommended ${want#>=}: ${why})")
        fix_lines+=("${param} = ${want#>=}")
    done
    [[ "$bridges" == true ]] && note "IP forwarding is allowed: libvirt/docker bridges need it."
    if [[ "$(sysctl -n kernel.randomize_va_space 2>/dev/null)" == "0" ]]; then
        log_crit "ASLR is disabled (kernel.randomize_va_space = 0): memory-corruption exploits become reliable."
    fi
    if [[ ${#bad[@]} -gt 0 ]]; then
        log_warn --fix "printf '%s\n' $(printf "'%s' " "${fix_lines[@]}")>> /etc/sysctl.d/90-hardening.conf && sysctl --system" \
            "Kernel hardening parameters below the recommended value:" "${bad[@]}"
    else
        log_pass "All checked kernel hardening parameters have the recommended values."
    fi

    local core_pattern
    core_pattern=$(cat /proc/sys/kernel/core_pattern 2>/dev/null)
    if [[ "$core_pattern" =~ ^(/tmp/|/var/tmp/|/dev/shm/) ]]; then
        log_crit "Core dumps are written to a world-writable directory (process memory exposed): ${core_pattern}"
    fi
}

# CPU side-channel vulnerabilities as the kernel sees them, and the microcode that fixes many
audit_cpu_vulnerabilities() {
    subsection "CPU Vulnerabilities & Microcode"
    local f state vulnerable=() vendor pkg="" revision
    for f in /sys/devices/system/cpu/vulnerabilities/*; do
        [[ -r "$f" ]] || continue
        state=$(cat "$f" 2>/dev/null)
        [[ "$state" == Vulnerable* ]] && vulnerable+=("${f##*/}: ${state}")
    done
    vendor=$(awk -F': ' '/^vendor_id/ {print $2; exit}' /proc/cpuinfo)
    revision=$(awk -F': ' '/^microcode/ {print $2; exit}' /proc/cpuinfo)
    case "$vendor" in
        GenuineIntel) pkg=intel-microcode ;;
        AuthenticAMD) pkg=amd64-microcode ;;
    esac

    if [[ ${#vulnerable[@]} -gt 0 ]]; then
        local hint="update the BIOS/UEFI from the laptop/board vendor - CPU vendors ship many fixes only there"
        [[ "${vulnerable[*]}" == *microcode* ]] && hint="microcode ${revision:-unknown} lacks the fix: ${hint}; ${pkg:-the microcode package} only helps when it carries a newer revision"
        log_warn "CPU vulnerabilities without full mitigation (${hint}):" "${vulnerable[@]}"
    elif [[ -d /sys/devices/system/cpu/vulnerabilities ]]; then
        log_pass "All known CPU vulnerabilities are mitigated or not applicable (microcode ${revision:-unknown})."
    fi

    # Debian/Ubuntu ship microcode as a separate package (non-free-firmware); Fedora includes it
    if [[ "$PKG_MGR" == apt && -n "$pkg" ]] && ! pkg_installed "$pkg"; then
        log_warn "CPU microcode package '${pkg}' is not installed (security fixes for the CPU; needs the non-free-firmware component): apt install ${pkg}"
    fi
}

section_boot_and_kernel() {
    audit_grub
    audit_boot_state
    audit_cpu_vulnerabilities
    audit_sysctl
}

register_section boot "Bootloader, Secure Boot, CPU Vulnerabilities & Kernel Hardening (sysctl)" section_boot_and_kernel "Boot & kernel hardening"
