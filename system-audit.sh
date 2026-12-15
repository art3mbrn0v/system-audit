#!/usr/bin/env bash
# ==============================================================================
# System Security & Optimization Audit (Debian / Ubuntu / Fedora family)
#
# Usage: sudo ./system-audit.sh [options]
#   (no options)         audit/report mode; no system remediation is performed
#   --fix                apply safe permission/config remediations
#   --install            install the missing scanner packages without asking (an
#                        interactive run asks once; see the pre-flight list)
#   --restart-services   restart services reported by needrestart / failed units
#   --update-db          refresh APT/ClamAV/Trivy databases and fwupd firmware metadata
#   --clean-cache        delete reclaimable user caches (thumbnails, pip, npm ...)
#   --clean-history      remove lines with secrets from shell history (backup kept)
#   --no-dict            disable the weak-password dictionary check
#   --refresh-dict       refresh the external weak-password dictionary cache
#   --quick              skip slow scanners (ClamAV, chkrootkit, debsums, Lynis, Trivy,
#                        unhide, nmap, weak-password dictionary): minutes instead of 10+
#   --offline            no outbound probes: saved SSH host keys are not compared with
#                        the live hosts and the LAN is not scanned
#   --thermal-test[=SEC] CPU load test: all cores busy for SEC seconds (default 60, 10-900),
#                        then peak temperature and clock speed. A full run does it on its own
#                        (not on battery); this flag adds it to --quick or sets the length
#   --no-thermal-test    skip the CPU load test
#   --no-color           plain output (also when NO_COLOR is set or stdout is not a terminal)
#   --color              force colors, e.g. when piping into 'less -R'
#   --report-dir DIR     where to write the report (default: ./reports)
#   --exclude PATH       skip PATH in filesystem-wide scans (repeatable; container
#                        and VM storage such as /var/lib/docker is skipped by default)
#   --only IDS           run only these sections (comma-separated ids, see --list)
#   --skip IDS           run all sections except these
#   --list               list section ids and exit
#   -h, --help           show this help
# Output: <report-dir>/audit-<date>.md (summary & findings) and audit-<date>.log (full output)
#         audit-<date>.findings is compared with the previous run of the same mode:
#         the report lists new, changed and resolved warnings / critical findings
# Exit code: 0 = no critical findings, 1 = critical findings, 2 = usage error or
#            another audit is already running, 130 = interrupted
# ==============================================================================

# Bash 4.4+ is required (associative arrays, mapfile -d, ${var@...}); refuse sh/dash early
if [ -z "${BASH_VERSION:-}" ]; then
    echo "Error: run this script with bash: sudo bash $0" >&2
    exit 2
fi
if (( BASH_VERSINFO[0] < 4 || (BASH_VERSINFO[0] == 4 && BASH_VERSINFO[1] < 4) )); then
    echo "Error: bash 4.4 or newer is required (found ${BASH_VERSION})." >&2
    exit 2
fi

AUDIT_ENTRY="$(readlink -f "${BASH_SOURCE[0]}")"
AUDIT_ROOT="$(dirname "$AUDIT_ENTRY")"
AUDIT_LIB="${AUDIT_ROOT}/system-audit/lib"

# Libraries first (config, output, helpers, run logic), then the checks; each
# checks/NN-*.sh registers its section, and the file name prefix sets the run order
for _module in "$AUDIT_LIB"/*.sh "$AUDIT_ROOT"/system-audit/checks/*.sh; do
    # shellcheck source=/dev/null
    source "$_module" || { echo "Error: cannot load ${_module}" >&2; exit 2; }
done
unset _module

main "$@"
