# system-audit

A security and health check of a Linux machine in a single run: 28 sections, about 90 checks, a score from 0 to 100 and a Markdown report. By default the script changes nothing on the system; it only inspects and writes a report.

Built for Debian and Ubuntu, mostly works on Fedora as well. Requires bash 4.4 or newer.

## Running

```bash
sudo bash ~/Labolatory/system-audit/system-audit.sh            # full audit, about 8 minutes
sudo bash ~/Labolatory/system-audit/system-audit.sh --quick    # without slow scanners, under a minute
sudo bash ~/Labolatory/system-audit/system-audit.sh --list     # section ids for --only / --skip
sudo bash ~/Labolatory/system-audit/system-audit.sh --only network,desktop
```

Without root some checks cannot work: `/etc/shadow` is unreadable, other users' processes and the firewall rules are not visible.

`--help` prints the full list of options. The main ones:

| Option | What it does |
|---|---|
| `--quick` | skips ClamAV, chkrootkit, debsums, Lynis, Trivy, unhide, nmap and the weak-password check |
| `--offline` | makes no outbound connections: saved SSH host keys are not compared with the live hosts, the LAN is not scanned |
| `--fix` | applies safe permission and configuration fixes |
| `--install` | installs missing scanners via apt or dnf |
| `--update-db` | refreshes the APT, ClamAV and Trivy databases and the firmware metadata (fwupd) |
| `--report-dir DIR` | where reports are written (default: `./reports`) |
| `--no-color` | plain output without colors |

Exit code: 0 if there are no critical findings, 1 if there are, 2 on a usage error or when another audit is already running, 130 when interrupted.

## What is checked

Security: firewall and listening ports, SSH server and client, saved SSH host keys, keys and certificates, accounts, passwords and sudo, PAM, file permissions, SUID files, persistence (cron, timers, services, autostart, udev), processes and rootkit indicators, containers, packages, repositories and their signing keys, updates, boot chain, kernel hardening, CPU vulnerabilities, DNS, Wi-Fi, logging, disk encryption, screen lock, and secrets stored in plain files.

Health: disk SMART data, storage and machine-check errors in the kernel log, filesystem error records, memory error counters, battery wear, disk space, failed services and time synchronisation.

### Saved SSH host keys

`known_hosts` remembers the key of every server you have connected to. The audit asks each saved host for its current key with `ssh-keyscan` (it only reads the public key, it does not log in) and compares:

- same key: the host is listed as matching;
- different key: a warning. Either the server or VM was reinstalled, or someone is in the middle; `ssh` refuses such a host until the old line is removed, and the danger is removing it without checking the new fingerprint;
- an old key of the same type still saved next to the current one: a note, because the old key is still trusted.

Debian hashes `known_hosts` entries, so host names cannot be read back from the file. Candidates come from `~/.ssh/config`, shell history (`ssh`, `scp`, `rsync`, `git@host:` remotes) and common Git hosting services, and `ssh-keygen -F` tells which of them are saved. Hosts you never typed by name in those places stay unidentified; the report says how many keys were identified.

## Output

Every run writes three files into the report directory:

- `audit-<date>.md` — the summary: score, section table, every warning and critical finding with its fix command;
- `audit-<date>.log` — the full output without colors;
- `audit-<date>.findings` — a machine-readable list of findings. The next run of the same mode compares against it and shows what is new and what is gone.

The score is 100 minus 12 per critical finding and minus 1 per warning (at most 25 for all warnings together). Notes (`[INFO]`) do not affect the score. Grades: A from 90, B from 80, C from 65, D from 50, F below.

When a finding has a known fix, a `↳ fix:` line with the command follows it. The commands are never run automatically; review them and run them by hand.

## Code layout

```text
system-audit.sh            entry point: loads lib/*.sh, then checks/*.sh, calls main
system-audit/lib/
  10-config.sh             defaults, tool list, global state
  20-output.sh             colors, sections, findings, spinner, scorecard, report files
  30-helpers.sh            shared helpers (filesystem scans, background jobs, network scope)
  40-packages.sh           apt / dnf abstraction
  50-setup.sh              arguments, lock, banner, --fix, --update-db
  90-main.sh               run order
  weak_passwords.py        dictionary check of /etc/shadow hashes
system-audit/checks/NN-*.sh  one section per file; the number sets the order
tests/run-tests.sh         unit tests of the pure functions + shellcheck
```

Each file in `checks/` registers its section with one line:

```bash
register_section desktop "Desktop Session: Automatic Login & Screen Lock" section_desktop "Desktop session"
```

One check produces one finding: `log_pass`, `log_warn`, `log_crit` or `log_info`. The first argument may be a fix command; the remaining arguments become the details:

```bash
log_warn --fix "chmod 700 /home/user/.kube" "Sensitive dot-folders accessible to group/others:" "/home/user/.kube (mode 750)"
```

Long-running checks (unhide, the password dictionary) start in the background before the first section via `register_prestart`; their section later waits for the result with `bg_wait`.

## Tests

```bash
bash tests/run-tests.sh
```

The tests need no root and change nothing. If shellcheck is not installed, static analysis is skipped; its path can be set with the `SHELLCHECK` variable.

The whole script can be run without real root like this:

```bash
unshare -r bash system-audit.sh --quick --report-dir /path/to/test-reports
```

In this mode root-owned files show up as owned by `nobody`, and systemctl and the firewall are unreachable, so some findings are false. That is good enough to check the output and catch bash errors, not to assess the system.
