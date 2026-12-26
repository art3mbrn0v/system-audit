# system-audit

A security and health check of a Linux machine in a single run: 37 sections, about 125 checks, a score from 0 to 100 and a Markdown report. By default the script changes nothing on the system; it only inspects and writes a report.

Built for Debian and Ubuntu, mostly works on Fedora as well. Requires bash 4.4 or newer.

## Running

```bash
sudo bash ~/Labolatory/system-audit/system-audit.sh            # full audit, about 10 minutes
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
| `--install` | installs the missing tools the checks need, without asking (see Missing tools) |
| `--thermal-test[=SEC]` | runs the CPU load test in a `--quick` run too, or sets its length (default 60 s) |
| `--no-thermal-test` | skips the CPU load test of a full run |
| `--update-db` | refreshes the APT, ClamAV and Trivy databases and the firmware metadata (fwupd) |
| `--report-dir DIR` | where reports are written (default: `./reports`) |
| `--no-color` | plain output without colors |

Exit code: 0 if there are no critical findings, 1 if there are, 2 on a usage error or when another audit is already running, 130 when interrupted.

## What is checked

Security: firewall and listening ports, SSH server and client, saved SSH host keys, keys and certificates, accounts, passwords and sudo, PAM, file permissions, SUID files, persistence (cron, timers, services, autostart, udev), processes and rootkit indicators, containers, packages, repositories and their signing keys, updates, boot chain, kernel hardening, CPU hardware flaws, known CVEs in installed packages, DNS, Wi-Fi, logging, disk encryption, screen lock, secrets stored in plain files, the age of SSH keys and passwords, devices on USB ports and the contents of removable media, the settings of installed packages (which repositories automatic updates cover, the Docker daemon, printing, rarely used kernel protocol modules), browser extensions and policies, remote-desktop and remote-support tools, programs using the camera or microphone, software installed outside the package manager, root certificates added to the trust store, file capabilities, polkit rules, shared folders (NFS, Samba), whether the firewall covers IPv6, and backups.

Health: temperatures and an optional load test, disk SMART data, storage and machine-check errors in the kernel log, filesystem error records, memory error counters, battery wear, disk space, failed services, time synchronisation, SSD TRIM, and the logs themselves: errors by source, sources that flood the journal, kernel warnings, firewall blocks, journal persistence and integrity, and log rotation.

### Directories and programs root trusts

Root runs, loads or reads files from a fixed set of places: systemd units, `/etc/profile.d`, `/etc/sudoers.d`, `/etc/pam.d`, APT sources and keys, cron, udev and polkit rules, `/boot`, kernel modules, `/usr/local/bin` and more (`ROOT_TRUSTED_DIRS` in `checks/06-filesystem.sh`). Whoever can change one of them can become root. The audit checks that only root can write each of these directories, every directory above it up to `/` (renaming a parent swaps the whole tree), the files in them and the targets of their symlinks. It does the same for every program a root service starts (from `ExecStart`, `ExecStartPre`, `ExecStartPost`) and every command in root's cron files. Home directories are checked separately: writable by others is critical, readable by everyone is a note.

### Processes: hidden, detached and zombie

- Hidden: a rootkit removes a process from the `/proc` listing, so `ps`, `top` and `find` miss it, but `/proc/PID` still opens by number. The audit opens every possible PID (up to the last one handed out, or the whole range once the counter has wrapped) and compares the result with the listing and with `ps`. A process counts only if it is still hidden a second later. `unhide` runs as a second opinion in a full run.
- Detached: a process whose parent has exited belongs to PID 1 or to the user's systemd. Services, desktop applications and containers live that way on purpose and are skipped. A process outside every systemd unit, or a detached program from outside the package-managed paths, is a warning; processes left by an ended login session (`tmux`, `screen`) or a closed terminal are a note.
- Zombies are grouped by parent. A few are a note; 50 in all, or 20 under one parent, are a warning, because that parent does not collect its finished children.

### Backups

The audit looks for backup jobs in systemd timers, cron files, Deja Dup and Timeshift or Snapper, and reports the age of the newest successful run; older than 7 days is a warning. A backup made by hand leaves no trace the audit can see. Let the backup script mark its success instead:

```bash
sudo mkdir -p /var/lib/system-audit/backup-stamps
sudo touch /var/lib/system-audit/backup-stamps/usb-drive     # at the end of a good backup
```

The modification time of each file in that folder counts as the time of the last good backup.

### Saved SSH host keys

`known_hosts` remembers the key of every server you have connected to. The audit asks each saved host for its current key with `ssh-keyscan` (it only reads the public key, it does not log in) and compares:

- same key: the host is listed as matching;
- different key: a warning. Either the server or VM was reinstalled, or someone is in the middle; `ssh` refuses such a host until the old line is removed, and the danger is removing it without checking the new fingerprint;
- an old key of the same type still saved next to the current one: a note, because the old key is still trusted.

Debian hashes `known_hosts` entries, so host names cannot be read back from the file. Candidates come from `~/.ssh/config`, shell history (`ssh`, `scp`, `rsync`, `git@host:` remotes) and common Git hosting services, and `ssh-keygen -F` tells which of them are saved. Hosts you never typed by name in those places stay unidentified; the report says how many keys were identified.

### Missing tools

Before the first section the audit looks up every program it uses (`AUDIT_TOOLS` in `lib/10-config.sh`) and lists the missing ones with their package and what they are needed for. Programs come in four kinds:

- base: part of every installation (`ss`, `journalctl` ...); reported when missing, never installed;
- scanners: tools a check runs (ClamAV, chkrootkit, Lynis, debsecan, smartmontools ...); the audit offers to install them;
- context: tools that matter only when the host uses them (Docker, Podman, Bluetooth, Trivy); never installed;
- load test: `stress-ng`, offered when the CPU load test will run (a full run, or `--thermal-test`).

In an interactive run the audit asks once, `Install the missing package(s) now? [y/N]`; one key press answers, and anything but `y` means no. With `--install` it installs without asking; when the output is not a terminal (cron, a pipe) it only prints the install command. Packages are installed without recommended dependencies, so `debsecan` and `smartmontools` do not pull in a mail server, and they are kept after the run.

### Known vulnerabilities

- CPU hardware flaws (Spectre, Meltdown and their successors up to TSA and VMScape): the kernel reports for every flaw whether this processor is affected and whether it is mitigated (`/sys/devices/system/cpu/vulnerabilities`). The model-by-model knowledge is the kernel's, so the check works on any Intel or AMD processor. A flaw marked `Vulnerable` is a warning; the fix names the microcode package or a BIOS update. A kernel older than a flaw cannot report it, so the flaws it does not know are listed as well.
- CVEs in installed packages: `debsecan` matches the installed packages with the Debian Security Tracker. A CVE that Debian has fixed but this system has not installed yet is a warning; CVEs without a Debian fix are counted per source package. `--offline` skips the download.

### Devices on ports and removable media

Every USB device is listed with its port, ID, name and what it presents itself as (keyboard, storage, network, camera ...). A device that is storage and keyboard at once is a warning: keystroke-injection tools look like a flash drive and type commands when plugged in. Devices plugged in during the last 7 days that are no longer connected are listed from the kernel log.

For every mounted USB drive or SD card the audit reports the size, the number of files and the risky files on it: autostart files, shortcuts at the top level (USB worms hide the real folders behind them), disguised names such as `report.pdf.exe`, and programs and scripts. In a full run ClamAV scans those risky files, not the whole medium. Media are never mounted or changed.

### Temperatures

The temperature section runs first, before the background scanners start, so the readings are not skewed by the audit itself. It lists every sensor with its limits and looks for overheating and throttling in the kernel log. A full run then does a load test (skipped on battery, with `--quick` and with `--no-thermal-test`; `--thermal-test` forces it): it waits up to 90 seconds for the CPU to cool down to 60°C, keeps all CPU cores busy for 60 seconds (with `stress-ng` when installed, otherwise with shell loops), samples the temperature and clock every 2 seconds and reports the peak, the time to reach it and whether the clock dropped as the CPU heated up. The limit comes from the sensor (Intel) or from the processor class, since AMD sensors report none: 105°C for laptop Ryzen, 95°C for desktop Ryzen. Sensors without limits of their own (the extra NVMe sensors) use their chip's. Reaching the temperature limit alone is a note (CPUs boost until they reach it); a clock drop of more than 25% at the limit is a warning.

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
  50-setup.sh              arguments, lock, banner, pre-flight and tool installation, --fix, --update-db
  90-main.sh               run order
  weak_passwords.py        dictionary check of /etc/shadow hashes
  browser_extensions.py    browser extensions and enterprise policies (metadata only)
  pid_probe.py             finds processes missing from the /proc listing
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

Long-running checks (unhide, the password dictionary) start in the background via `register_prestart`; their section later waits for the result with `bg_wait`. Sections that measure the machine at rest (temperatures) are marked with `register_quiet`, come first and run before the background jobs start.

## Tests

```bash
bash tests/run-tests.sh
```

The tests need no root and change nothing. If shellcheck is not installed, static analysis is skipped; its path can be set with the `SHELLCHECK` variable.

The whole script can be run without real root like this:

```bash
unshare -r bash system-audit.sh --quick --report-dir /path/to/test-reports
```

In this mode root-owned files show up as owned by `nobody`, and systemctl and the firewall are unreachable, so some findings are false. The checks of trusted directories and home directories notice this and skip themselves. That is good enough to check the output and catch bash errors, not to assess the system.
