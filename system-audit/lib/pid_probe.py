"""Find processes that exist but are missing from the /proc directory listing.

A rootkit that hooks getdents (in the kernel) or readdir (through LD_PRELOAD) removes a
process from directory listings, so ps, top and find stop showing it. The process can
still be opened by its number: this probe stats every possible PID and compares the result
with the listing.

Usage: pid_probe.py [--quick] [--root PID]

Prints "limit N" first (the PIDs probed were 1..N-1), then one tab-separated line per
hidden process: pid, comm, uid, ppid. Threads are skipped (their IDs are never listed),
and so are PID ROOT and its descendants (the audit's own helpers).
"""
import os
import sys
import time

QUICK_LIMIT = 131072


def read_int(path, default=None):
    try:
        with open(path) as f:
            return int(f.read().split()[0])
    except (OSError, ValueError, IndexError):
        return default


def forks_since_boot():
    try:
        with open("/proc/stat") as f:
            for line in f:
                if line.startswith("processes "):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def pid_limit(quick):
    """The highest PID worth probing, plus one.

    Until the PID counter wraps around (fewer forks since boot than pid_max), no PID above
    the last one handed out can exist, so the probe can stop a little above it. After a
    wrap the whole range is probed (about 3 seconds per million PIDs).
    """
    pid_max = read_int("/proc/sys/kernel/pid_max", 32768)
    last = read_int("/proc/sys/kernel/ns_last_pid")
    forks = forks_since_boot()
    if last is not None and forks is not None and forks + 300 < pid_max:
        return min(pid_max, last + 4096)
    # After a wrap a PID can be anywhere: --quick probes only the low range
    return min(pid_max, QUICK_LIMIT) if quick else pid_max


def listed():
    return {int(name) for name in os.listdir("/proc") if name.isdigit()}


def status(pid):
    fields = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
    except OSError:
        return None
    return fields


def probe(limit):
    found = []
    stat = os.stat
    for pid in range(1, limit):
        try:
            stat(f"/proc/{pid}")
        except OSError:
            continue
        found.append(pid)
    return found


def descends_from(pid, root):
    for _ in range(64):
        if pid == root:
            return True
        info = status(pid)
        if not info:
            return False
        pid = int(info.get("PPid", "0") or 0)
        if pid <= 1:
            return False
    return False


def hidden_candidates(found, visible):
    out = []
    for pid in found:
        if pid in visible:
            continue
        info = status(pid)
        if not info:
            continue                  # exited in the meantime
        if info.get("Tgid") != str(pid):
            continue                  # a thread: thread IDs never appear in the listing
        out.append(pid)
    return out


def main(argv):
    quick = "--quick" in argv
    root = None
    if "--root" in argv:
        root = int(argv[argv.index("--root") + 1])
    limit = pid_limit(quick)
    print(f"limit {limit}", flush=True)
    candidates = hidden_candidates(probe(limit), listed())
    if not candidates:
        return 0
    # A process that started after the listing looks hidden for a moment: look again later
    time.sleep(1)
    visible = listed()
    for pid in candidates:
        info = status(pid)
        if not info or pid in visible:
            continue
        ppid = int(info.get("PPid", "0") or 0)
        if root is not None and descends_from(pid, root):
            continue
        uid = info.get("Uid", "?").split()[0]
        print(f"{pid}\t{info.get('Name', '?')}\t{uid}\t{ppid}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
