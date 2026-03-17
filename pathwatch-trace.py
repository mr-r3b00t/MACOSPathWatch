#!/usr/bin/env python3
"""
pathwatch-trace.py — Targeted DTrace/fs_usage tracer for specific process
Use when pathwatch.py flags a binary for manual review.

Usage:
    sudo python3 pathwatch-trace.py --pid <PID> [--duration 60]
    sudo python3 pathwatch-trace.py --name <process_name> [--duration 60]

Output: annotated syscall trace highlighting TOCTOU windows and symlink risks
"""

import os
import sys
import re
import time
import signal
import argparse
import subprocess
from collections import defaultdict
from datetime import datetime

class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

# TOCTOU window: seconds between stat and open to flag as race
TOCTOU_WINDOW = 2.0

WRITABLE = ["/tmp", "/private/tmp", "/var/tmp", "/var/folders", "/Users/Shared"]

def resolve_pid(name: str) -> list[int]:
    out = subprocess.run(["pgrep", "-x", name], capture_output=True, text=True)
    return [int(x) for x in out.stdout.strip().splitlines() if x.strip()]

def trace_process(pid: int, duration: int):
    print(f"\n{C.CYAN}[*] Tracing PID {pid} for {duration}s{C.RESET}")
    print(f"  {C.DIM}Watching for: TOCTOU, symlink following, unsafe path ops{C.RESET}\n")

    path_ops = defaultdict(list)  # path -> [(ts, op)]
    toctou_events = []
    symlink_events = []

    cmd = ["fs_usage", "-f", "pathname", str(pid)]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, bufsize=1)

    # Regex patterns for fs_usage output
    op_re = re.compile(
        r"(\d+\.\d+)\s+(\w+(?:64|at)?)\s+(\S+)(?:\s+.*?0x([0-9a-fA-F]+))?"
    )

    deadline = time.time() + duration
    event_count = 0

    try:
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break

            m = op_re.search(line)
            if not m:
                continue

            ts_str, syscall, path, flags_hex = m.groups()
            ts = float(ts_str) if ts_str else time.time()
            event_count += 1

            is_check_op = syscall in ("stat64", "lstat64", "stat", "lstat", "access")
            is_use_op   = syscall in ("open", "openat", "open_nocancel")
            is_priv_op  = syscall in ("chown", "chmod", "chflags", "rename", "unlink", "rmdir")

            # Record op
            path_ops[path].append((ts, syscall))

            # TOCTOU detection: check op followed by use op within window
            if is_use_op:
                recent_checks = [
                    (t, s) for t, s in path_ops[path]
                    if s in ("stat64", "lstat64", "stat", "lstat", "access")
                    and (ts - t) < TOCTOU_WINDOW
                    and (ts - t) > 0
                ]
                if recent_checks:
                    delta = ts - recent_checks[-1][0]
                    toctou_events.append((path, recent_checks[-1][1], syscall, delta))
                    print(f"  {C.RED}{C.BOLD}[TOCTOU]{C.RESET} {path}")
                    print(f"         {recent_checks[-1][1]}() → {syscall}()  window: {delta*1000:.1f}ms")

                    # O_NOFOLLOW check
                    if flags_hex:
                        try:
                            flags = int(flags_hex, 16)
                            if not (flags & 0x100):
                                print(f"         {C.RED}! open() WITHOUT O_NOFOLLOW — symlink following possible{C.RESET}")
                        except ValueError:
                            pass
                    print()

            # Symlink into writable path
            if is_priv_op and any(path.startswith(w) for w in WRITABLE):
                symlink_events.append((syscall, path, ts))
                print(f"  {C.YELLOW}[PRIV_OP_WRITABLE]{C.RESET} {syscall}({path})")
                print()

    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()

    # Summary
    print(f"\n{'─'*60}")
    print(f"{C.BOLD}TRACE SUMMARY — PID {pid}{C.RESET}")
    print(f"  Duration:       {duration}s")
    print(f"  Events:         {event_count}")
    print(f"  TOCTOU windows: {C.RED}{len(toctou_events)}{C.RESET}")
    print(f"  Priv ops/writable: {C.YELLOW}{len(symlink_events)}{C.RESET}")

    if toctou_events:
        print(f"\n{C.BOLD}TOCTOU WINDOWS OBSERVED:{C.RESET}")
        for path, check_op, use_op, delta in toctou_events:
            print(f"  {check_op}→{use_op}  [{delta*1000:.1f}ms]  {path}")

    if symlink_events:
        print(f"\n{C.BOLD}PRIVILEGED OPS ON WRITABLE PATHS:{C.RESET}")
        for op, path, ts in symlink_events:
            print(f"  {op}  {path}")
    print(f"{'─'*60}\n")


def main():
    if os.geteuid() != 0:
        print(f"{C.RED}[!] Requires root. Run with sudo.{C.RESET}")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="PathWatch targeted process tracer")
    grp = parser.add_mutually_exclusive_group(required=True)
    grp.add_argument("--pid", type=int, help="PID to trace")
    grp.add_argument("--name", help="Process name to trace")
    parser.add_argument("--duration", "-d", type=int, default=60)
    args = parser.parse_args()

    if args.name:
        pids = resolve_pid(args.name)
        if not pids:
            print(f"{C.RED}[!] No process found: {args.name}{C.RESET}")
            sys.exit(1)
        print(f"  Resolved '{args.name}' → PIDs: {pids}")
        pid = pids[0]
    else:
        pid = args.pid

    trace_process(pid, args.duration)


if __name__ == "__main__":
    main()
