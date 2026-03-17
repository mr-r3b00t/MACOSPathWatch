#!/usr/bin/env python3
"""
PathWatch - macOS Path Handling LPE Vulnerability Hunter
Targets: TOCTOU, symlink following, path canonicalisation failures in privileged components
CVE class: CVE-2026-20614, CVE-2021-30724, CVE-2023-42931 et al.

Usage:
    sudo python3 pathwatch.py [--mode static|runtime|xpc|all] [--output report.json]

Requires: root (for runtime monitoring), macOS 12+
"""

import os
import sys
import json
import time
import argparse
import subprocess
import plistlib
import tempfile
import threading
import re
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional
from datetime import datetime, timezone
from collections import defaultdict

# ── Colour output ────────────────────────────────────────────────────────────
class C:
    RED    = "\033[91m"
    YELLOW = "\033[93m"
    GREEN  = "\033[92m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

def banner():
    print(f"""{C.CYAN}{C.BOLD}
  ██████╗  █████╗ ████████╗██╗  ██╗██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
  ██╔══██╗██╔══██╗╚══██╔══╝██║  ██║██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
  ██████╔╝███████║   ██║   ███████║██║ █╗ ██║███████║   ██║   ██║     ███████║
  ██╔═══╝ ██╔══██║   ██║   ██╔══██║██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
  ██║     ██║  ██║   ██║   ██║  ██║╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
  ╚═╝     ╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
{C.RESET}{C.DIM}  macOS Path Handling LPE Vulnerability Hunter | CVE class: 2026-20614{C.RESET}
""")

# ── Data structures ──────────────────────────────────────────────────────────

SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEV_COLOUR = {
    "CRITICAL": C.RED + C.BOLD,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
    "INFO":     C.DIM,
}

@dataclass
class Finding:
    id: str
    severity: str
    category: str
    binary: str
    description: str
    detail: str
    recommendation: str
    evidence: list = field(default_factory=list)

findings: list[Finding] = []
finding_counter = 0

def add_finding(severity, category, binary, description, detail, recommendation, evidence=None):
    global finding_counter
    finding_counter += 1
    fid = f"PW-{finding_counter:04d}"
    f = Finding(fid, severity, category, binary, description, detail, recommendation, evidence or [])
    findings.append(f)
    col = SEV_COLOUR.get(severity, C.RESET)
    print(f"  {col}[{severity}]{C.RESET} {fid} {C.BOLD}{description}{C.RESET}")
    print(f"         {C.DIM}→ {binary}{C.RESET}")
    if detail:
        print(f"         {detail[:120]}")
    return f

def run(cmd, timeout=30, check=False) -> tuple[str, str, int]:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=check)
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        return "", "TIMEOUT", -1
    except FileNotFoundError:
        return "", f"NOT_FOUND: {cmd[0]}", -1

# ── Dangerous API catalogue ──────────────────────────────────────────────────
#
# Each entry: (symbol_pattern, severity, description, cwe, recommendation)
# Presence alone isn't conclusive — context matters. We flag and annotate.

DANGEROUS_SYMBOLS = [
    # TOCTOU — check-then-use without atomic open
    ("_access$",          "HIGH",   "access() before open() — classic TOCTOU window",
     "CWE-367", "Replace with O_NOFOLLOW open(); use fstat() on fd instead of path"),
    ("_access\\$UNIX2003","HIGH",   "access() UNIX2003 variant — same TOCTOU risk",
     "CWE-367", "Use faccessat() with AT_EACCESS or eliminate check-then-open pattern"),

    # stat/lstat — only dangerous if open() doesn't use O_NOFOLLOW afterward
    ("_stat$",            "MEDIUM", "stat() on path — TOCTOU if open() follows without O_NOFOLLOW",
     "CWE-362", "Use fstat(fd) after O_NOFOLLOW open; never stat-then-open in privileged context"),
    ("_lstat$",           "LOW",    "lstat() call — check whether symlink detection result is honoured",
     "CWE-362", "Confirm lstat() result gates subsequent operations atomically"),

    # open() without O_NOFOLLOW — follows symlinks
    ("_open$",            "MEDIUM", "open() without guaranteed O_NOFOLLOW — may follow attacker symlink",
     "CWE-61",  "Audit all open() calls in privileged context; enforce O_NOFOLLOW | O_CLOEXEC"),
    ("_fopen$",           "MEDIUM", "fopen() — no O_NOFOLLOW equivalent; symlink following possible",
     "CWE-61",  "Use open()+fdopen() with O_NOFOLLOW; avoid fopen() in privileged path-handling code"),

    # Path canonicalisation — absence of realpath is suspicious
    # (flagged separately by checking absence pattern)

    # NSFileManager — high-level, silently follows symlinks
    ("_NSFileManager",    "MEDIUM", "NSFileManager — follows symlinks by default unless options specified",
     "CWE-61",  "Use NSFileManagerItemReplacementUsingNewMetadataOnly or lower-level fd-based ops"),
    ("copyItemAtPath",    "HIGH",   "NSFileManager copyItemAtPath — follows symlinks to source/dest",
     "CWE-61",  "Use copyItemAtURL with security-scoped bookmarks or fd-based copy in privileged code"),
    ("moveItemAtPath",    "HIGH",   "NSFileManager moveItemAtPath — symlink following in source/dest",
     "CWE-61",  "Prefer rename(2) with O_NOFOLLOW-opened fds; audit for TOCTOU window"),
    ("removeItemAtPath",  "HIGH",   "NSFileManager removeItemAtPath — rmdir/unlink on attacker-symlinked path",
     "CWE-61",  "Use unlinkat(fd, name, 0) relative to O_NOFOLLOW-opened parent directory fd"),

    # Unsafe string-based path resolution
    ("stringByResolvingSymlinksInPath", "MEDIUM",
     "Resolves symlinks in string — result used for privileged op?",
     "CWE-61",  "Only call after privilege drop; never use result path for root-level file ops"),
    ("stringByStandardizingPath", "LOW",
     "Standardises path string — does NOT prevent TOCTOU",
     "CWE-22",  "Path normalisation at string level is insufficient; use fd-based ops"),

    # Temp file patterns — world-writable locations
    ("_mktemp$",          "HIGH",   "mktemp() — insecure temp file creation, race between mktemp and use",
     "CWE-377", "Replace with mkstemp() or mkdtemp()"),
    ("_tmpnam",           "HIGH",   "tmpnam() — deprecated, inherently racy",
     "CWE-377", "Replace with mkstemp(); never use in privileged code"),

    # chmod/chown on paths — can be exploited if path is attacker-controlled
    ("_chown$",           "HIGH",   "chown() on path — if path is attacker-influenced this is LPE primitive",
     "CWE-732", "Use fchown(fd) on O_NOFOLLOW-opened fd; never chown() a string path in privileged code"),
    ("_chmod$",           "HIGH",   "chmod() on path — attacker-controlled path allows arbitrary perm change",
     "CWE-732", "Use fchmod(fd) on O_NOFOLLOW-opened fd"),
    ("_chflags$",         "MEDIUM", "chflags() on path — same symlink/TOCTOU risk as chmod",
     "CWE-732", "Use fchflags(fd)"),

    # XPC path delivery — common vector for CVE-2026-20614 class
    ("xpc_dictionary_get_string", "MEDIUM",
     "XPC string extraction — if used as path in privileged code, attacker controls input",
     "CWE-73",  "Canonicalise and validate any XPC-delivered path before privileged use; use bookmarks"),
    ("NSXPCConnection",   "LOW",    "XPC service — audit for path parameters in exposed interface",
     "CWE-284", "Ensure all path parameters from XPC clients are validated and canonicalised"),

    # AuthorizationExecuteWithPrivileges — legacy, pipe to root process
    ("AuthorizationExecuteWithPrivileges", "HIGH",
     "AuthorizationExecuteWithPrivileges — deprecated LPE vector if path arg is attacker-controlled",
     "CWE-426", "Migrate to SMJobBless/launchd privileged helper with hardened XPC interface"),
]

# Symbols whose ABSENCE in a binary with path operations is suspicious
ABSENCE_INDICATORS = [
    ("_realpath$",  "No realpath() — binary handles paths without canonicalisation",
     "Absence of realpath() in a path-handling binary suggests paths are used verbatim"),
]

# ── World-writable locations (attacker can plant files/symlinks) ─────────────
WRITABLE_LOCS = [
    "/tmp", "/var/tmp", "/var/folders",
    "/private/tmp", "/private/var/tmp",
    "/Library/Application Support",    # writable by admin
    "/Users/Shared",
]

# ── Module 1: Attack Surface Enumeration ────────────────────────────────────

def find_privileged_binaries() -> list[str]:
    """
    Locate binaries that run with elevated privilege:
    - SUID/SGID executables
    - LaunchDaemon-registered binaries (run as root by launchd)
    - PrivilegedHelperTools
    - SetUID wrappers
    """
    targets = set()

    print(f"\n{C.CYAN}[*] Enumerating attack surface...{C.RESET}")

    # 1. SUID/SGID binaries
    search_roots = ["/usr", "/bin", "/sbin", "/Library", "/System/Library"]
    for root in search_roots:
        out, _, rc = run(["find", root, "-perm", "/4111", "-type", "f",
                          "-not", "-path", "*/Backup*"], timeout=60)
        if rc == 0:
            for line in out.strip().splitlines():
                targets.add(line.strip())

    print(f"  {C.DIM}SUID/SGID binaries found: {len(targets)}{C.RESET}")

    # 2. LaunchDaemon registered binaries
    daemon_dirs = [
        "/Library/LaunchDaemons",
        "/System/Library/LaunchDaemons",
    ]
    daemon_binaries = []
    for d in daemon_dirs:
        if not os.path.isdir(d):
            continue
        for fname in os.listdir(d):
            if not fname.endswith(".plist"):
                continue
            fpath = os.path.join(d, fname)
            try:
                with open(fpath, "rb") as fh:
                    plist = plistlib.load(fh)
                prog_args = plist.get("ProgramArguments", []) or [plist.get("Program", "")]
                if prog_args:
                    binary = prog_args[0]
                    if binary and os.path.isfile(binary):
                        targets.add(binary)
                        daemon_binaries.append((binary, fname))
            except Exception:
                pass

    print(f"  {C.DIM}LaunchDaemon binaries: {len(daemon_binaries)}{C.RESET}")

    # 3. PrivilegedHelperTools
    helper_dirs = [
        "/Library/PrivilegedHelperTools",
        "/System/Library/PrivilegedHelperTools",
    ]
    for d in helper_dirs:
        if os.path.isdir(d):
            for entry in os.listdir(d):
                full = os.path.join(d, entry)
                if os.path.isfile(full):
                    targets.add(full)

    # 4. XPC Services
    xpc_dirs = [
        "/System/Library/XPC/Extensions",
        "/Library/Apple/System/Library/Extensions",
    ]
    for d in xpc_dirs:
        if os.path.isdir(d):
            out, _, _ = run(["find", d, "-name", "*.xpc", "-type", "d"])
            for line in out.strip().splitlines():
                exe = os.path.join(line.strip(), "Contents", "MacOS")
                if os.path.isdir(exe):
                    for e in os.listdir(exe):
                        targets.add(os.path.join(exe, e))

    total = len(targets)
    print(f"  {C.GREEN}Total privileged binaries identified: {total}{C.RESET}")
    return sorted(targets)


# ── Module 2: Static Analysis ────────────────────────────────────────────────

def static_analyse_binary(binary: str) -> list[Finding]:
    """
    Static analysis of a single binary:
    1. Symbol table scan for dangerous APIs
    2. String scan for hardcoded writable paths
    3. Absence checks (no realpath = suspicious)
    4. Linked library checks
    """
    local_findings = []

    # --- nm: exported/undefined symbols ---
    out_nm, _, rc = run(["nm", "-u", binary], timeout=15)
    if rc != 0:
        # Try with -arch all for fat binaries
        out_nm, _, rc = run(["nm", "-u", "-arch", "arm64", binary], timeout=15)

    symbols_found = set()
    if out_nm:
        for sym_pattern, severity, description, cwe, rec in DANGEROUS_SYMBOLS:
            matches = re.findall(sym_pattern, out_nm, re.MULTILINE)
            if matches:
                symbols_found.add(sym_pattern)
                local_findings.append(add_finding(
                    severity, f"STATIC/{cwe}", binary,
                    description,
                    f"Symbol matched: {sym_pattern} ({len(matches)} occurrence(s))",
                    rec,
                    evidence=matches[:5]
                ))

        # Absence check: path-handling binary with no realpath
        has_path_ops = any(p in out_nm for p in ["_open$", "_stat$", "copyItemAtPath", "_fopen$"])
        has_realpath  = "_realpath" in out_nm
        if has_path_ops and not has_realpath:
            for sym, desc, detail in ABSENCE_INDICATORS:
                local_findings.append(add_finding(
                    "MEDIUM", "STATIC/CWE-22", binary,
                    desc, detail,
                    "Add realpath() canonicalisation before any privileged path operation"
                ))

    # --- strings: hardcoded writable path patterns ---
    out_str, _, _ = run(["strings", binary], timeout=15)
    if out_str:
        for loc in WRITABLE_LOCS:
            hits = [l.strip() for l in out_str.splitlines() if l.strip().startswith(loc)]
            if hits:
                local_findings.append(add_finding(
                    "MEDIUM", "STATIC/CWE-73", binary,
                    f"Hardcoded world-writable path prefix: {loc}",
                    f"Paths found: {', '.join(hits[:3])}",
                    "Verify these paths are not used in privileged operations without canonicalisation",
                    evidence=hits[:5]
                ))

    # --- otool -L: suspicious linked libraries ---
    out_otool, _, _ = run(["otool", "-L", binary], timeout=10)
    suspicious_libs = []
    if out_otool:
        for line in out_otool.splitlines():
            # Absolute path dylibs not in /System or /usr — unusual for a privileged binary
            if line.strip().startswith("/") and \
               not any(line.strip().startswith(p) for p in
                       ["/System", "/usr/lib", "/usr/local/lib", "@"]):
                suspicious_libs.append(line.strip().split()[0])
        if suspicious_libs:
            local_findings.append(add_finding(
                "LOW", "STATIC/CWE-426", binary,
                "Non-standard dylib linked into privileged binary",
                f"Libraries: {', '.join(suspicious_libs[:3])}",
                "Verify dylib is not attacker-writable (DLL hijacking / path confusion)"
            ))

    return local_findings


def run_static_analysis(binaries: list[str]) -> list[Finding]:
    print(f"\n{C.CYAN}[*] Module 1: Static Analysis{C.RESET}")
    print(f"  {C.DIM}Scanning {len(binaries)} privileged binaries for dangerous API patterns...{C.RESET}\n")

    all_findings = []
    for i, binary in enumerate(binaries):
        sys.stdout.write(f"\r  {C.DIM}[{i+1}/{len(binaries)}] {os.path.basename(binary)[:60]:<60}{C.RESET}")
        sys.stdout.flush()

        if not os.path.isfile(binary):
            continue
        try:
            fs = static_analyse_binary(binary)
            if fs:
                print()  # newline after progress
            all_findings.extend(fs)
        except Exception as e:
            pass

    sys.stdout.write("\r" + " " * 80 + "\r")
    print(f"  {C.GREEN}Static analysis complete. {len(all_findings)} findings.{C.RESET}")
    return all_findings


# ── Module 3: Runtime Monitoring ─────────────────────────────────────────────

def run_runtime_monitor(duration: int = 30) -> list[Finding]:
    """
    Monitor file system operations by root processes using fs_usage.
    Detects:
    - stat() followed by open() on same path (TOCTOU pattern)
    - open() without O_NOFOLLOW on world-writable paths
    - chown/chmod on world-writable paths
    - Rapid repeated stat() — possible race condition attempt
    """
    print(f"\n{C.CYAN}[*] Module 2: Runtime Monitoring ({duration}s){C.RESET}")
    print(f"  {C.DIM}Monitoring root-privilege file operations via fs_usage...{C.RESET}")
    print(f"  {C.DIM}(Trigger app installations, updates, or any privileged actions during this window){C.RESET}\n")

    if os.geteuid() != 0:
        add_finding("INFO", "RUNTIME", "pathwatch",
                    "Runtime monitoring requires root — skipped",
                    "Re-run with sudo to enable fs_usage monitoring",
                    "sudo python3 pathwatch.py --mode runtime")
        return []

    rt_findings = []

    # Track stat→open pairs per path per process (TOCTOU detection)
    path_ops: dict[str, list[tuple[float, str, str]]] = defaultdict(list)
    # Track rapid stat() calls (race condition indicator)
    stat_counts: dict[str, int] = defaultdict(int)

    # Parse fs_usage output
    # Format: timestamp  syscall  path  ... process(pid)
    stat_re  = re.compile(r"^\s*[\d.]+\s+(lstat64|stat64|stat|lstat|access)\s+(\S+)\s+.*?(\w+\.\w+|\w+)\s*$")
    open_re  = re.compile(r"^\s*[\d.]+\s+(open|openat)\s+(\S+)\s+.*?0x([0-9a-fA-F]+).*?(\w+\.\w+|\w+)\s*$")
    chown_re = re.compile(r"^\s*[\d.]+\s+(chown|chmod|chflags)\s+(\S+)")

    cmd = ["fs_usage", "-f", "pathname", "-e", "fs_usage", "-e", "Python"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, bufsize=1)

    deadline = time.time() + duration
    toctou_candidates = []

    try:
        while time.time() < deadline:
            line = proc.stdout.readline()
            if not line:
                break

            # TOCTOU detection: stat followed by open on same path
            m = stat_re.search(line)
            if m:
                syscall, path, proc_name = m.group(1), m.group(2), m.group(3)
                ts = time.time()
                path_ops[path].append((ts, "STAT", proc_name))
                stat_counts[path] += 1

                # Rapid repeated stat — possible race driver
                if stat_counts[path] > 10:
                    toctou_candidates.append((path, proc_name, "rapid_stat"))

            m = open_re.search(line)
            if m:
                syscall, path, flags_hex, proc_name = m.groups()
                ts = time.time()

                # Check for recent stat on same path (within 2 seconds)
                recent_stats = [
                    op for op in path_ops.get(path, [])
                    if op[1] == "STAT" and (ts - op[0]) < 2.0
                ]
                if recent_stats:
                    toctou_candidates.append((path, proc_name, "stat_then_open"))

                # O_NOFOLLOW check: bit 0x100 in flags
                try:
                    flags = int(flags_hex, 16)
                    has_nofollow = bool(flags & 0x100)
                    if not has_nofollow:
                        for wloc in WRITABLE_LOCS:
                            if path.startswith(wloc):
                                rt_findings.append(add_finding(
                                    "HIGH", "RUNTIME/CWE-61", proc_name,
                                    f"open() without O_NOFOLLOW on world-writable path",
                                    f"Path: {path} | Flags: 0x{flags_hex}",
                                    "Privileged process opened world-writable path without O_NOFOLLOW — symlink following possible"
                                ))
                except ValueError:
                    pass

                path_ops[path].append((ts, "OPEN", proc_name))

            # chown/chmod on world-writable path
            m = chown_re.search(line)
            if m:
                syscall, path = m.group(1), m.group(2)
                for wloc in WRITABLE_LOCS:
                    if path.startswith(wloc):
                        rt_findings.append(add_finding(
                            "HIGH", "RUNTIME/CWE-732", "system",
                            f"{syscall}() on world-writable path — potential LPE primitive",
                            f"Path: {path}",
                            f"Verify process performing {syscall}() is not trusting attacker-placed path"
                        ))

    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()

    # Process TOCTOU candidates
    seen_toctou = set()
    for path, proc_name, reason in toctou_candidates:
        key = (path, proc_name, reason)
        if key in seen_toctou:
            continue
        seen_toctou.add(key)
        if reason == "stat_then_open":
            rt_findings.append(add_finding(
                "HIGH", "RUNTIME/CWE-367", proc_name,
                "TOCTOU candidate: stat() then open() on same path",
                f"Path: {path}",
                "Verify open() uses O_NOFOLLOW and fstat() is used instead of path-based stat"
            ))
        elif reason == "rapid_stat":
            rt_findings.append(add_finding(
                "MEDIUM", "RUNTIME/CWE-362", proc_name,
                "Rapid repeated stat() — possible race condition driver",
                f"Path: {path} | stat count: {stat_counts[path]}",
                "Investigate whether application is intentionally polling or indicates a race"
            ))

    print(f"\n  {C.GREEN}Runtime monitoring complete. {len(rt_findings)} findings.{C.RESET}")
    return rt_findings


# ── Module 4: XPC Service Analysis ──────────────────────────────────────────

def analyse_xpc_services() -> list[Finding]:
    """
    Enumerate XPC services running as root and assess path parameter exposure.
    Checks:
    - Services with no SMAuthorizedClients restriction (accepts connections from any process)
    - Entitlement mismatches
    - Services advertising path-like parameters in their bundle
    """
    print(f"\n{C.CYAN}[*] Module 3: XPC Service Analysis{C.RESET}")
    xpc_findings = []

    helper_dirs = [
        "/Library/PrivilegedHelperTools",
        "/System/Library/PrivilegedHelperTools",
    ]

    for d in helper_dirs:
        if not os.path.isdir(d):
            continue
        for entry in sorted(os.listdir(d)):
            binary = os.path.join(d, entry)
            if not os.path.isfile(binary):
                continue

            # Check codesign for entitlements
            out_cs, _, _ = run(["codesign", "-d", "--entitlements", ":-", binary], timeout=10)

            # No SMAuthorizedClients = accepts connections from ANY process
            if out_cs and "SMAuthorizedClients" not in out_cs:
                xpc_findings.append(add_finding(
                    "HIGH", "XPC/CWE-284", binary,
                    "Privileged helper has no SMAuthorizedClients restriction",
                    "Any process can connect to this XPC service without entitlement check",
                    "Add SMAuthorizedClients array to helper's Info.plist to restrict callers"
                ))

            # Strings scan for path-like parameters in XPC interface
            out_str, _, _ = run(["strings", binary], timeout=10)
            if out_str:
                path_params = [l.strip() for l in out_str.splitlines()
                               if re.search(r'(?i)(path|file|dir|url|location|dest|src)', l)
                               and l.strip().startswith("/")]
                if path_params:
                    xpc_findings.append(add_finding(
                        "MEDIUM", "XPC/CWE-73", binary,
                        "XPC helper references path-like strings — check caller validation",
                        f"Strings: {', '.join(path_params[:3])}",
                        "Audit XPC interface definition; validate/canonicalise any path parameter from client"
                    ))

            # Check for hardened runtime
            out_hr, _, _ = run(["codesign", "-d", "--verbose=4", binary], timeout=10)
            if out_hr and "runtime" not in out_hr.lower():
                xpc_findings.append(add_finding(
                    "LOW", "XPC/CWE-693", binary,
                    "Privileged helper not built with Hardened Runtime",
                    "Without Hardened Runtime, dylib injection and other code injection vectors are available",
                    "Enable Hardened Runtime in Xcode signing settings"
                ))

    # Check launchd for unrestricted root services
    out_ld, _, _ = run(["launchctl", "list"], timeout=10)
    if out_ld:
        root_services = [l.split()[-1] for l in out_ld.splitlines()
                         if not l.startswith("PID") and "\t0\t" in l]  # exit code 0 = running
        print(f"  {C.DIM}Active launchd services at root: {len(root_services)}{C.RESET}")

    print(f"  {C.GREEN}XPC analysis complete. {len(xpc_findings)} findings.{C.RESET}")
    return xpc_findings


# ── Module 5: Symlink Atomicity Probe ────────────────────────────────────────

def probe_symlink_following(test_binaries: list[str]) -> list[Finding]:
    """
    For each binary that uses path operations, probe whether it follows
    symlinks into protected directories when operating in world-writable space.
    Non-destructive: creates symlinks in /tmp only.
    """
    print(f"\n{C.CYAN}[*] Module 4: Symlink Following Probe{C.RESET}")
    probe_findings = []

    # Identify binaries that touch /tmp or /var/tmp via strings
    candidates = []
    for binary in test_binaries[:50]:  # cap for speed
        if not os.path.isfile(binary):
            continue
        out, _, _ = run(["strings", binary], timeout=8)
        if out and any(loc in out for loc in ["/tmp", "/var/tmp", "/private/tmp"]):
            candidates.append(binary)

    print(f"  {C.DIM}Candidates referencing writable paths: {len(candidates)}{C.RESET}")

    # For each candidate, check if it can be observed following a symlink
    # We don't execute these binaries — we note them for manual follow-up
    for binary in candidates:
        out_nm, _, _ = run(["nm", "-u", binary], timeout=10)
        if not out_nm:
            continue

        # Has stat() + open() but NO realpath — highest risk profile
        has_stat  = bool(re.search(r"_stat|_lstat|_access", out_nm))
        has_open  = bool(re.search(r"_open|_fopen", out_nm))
        has_rp    = bool(re.search(r"_realpath", out_nm))

        if has_stat and has_open and not has_rp:
            probe_findings.append(add_finding(
                "HIGH", "PROBE/CWE-61", binary,
                "High-risk profile: stat+open, no realpath, references writable path",
                "Binary accesses world-writable paths and has TOCTOU-prone API pattern without canonicalisation",
                "Manual review required: trace with 'sudo fs_usage -p PID' during normal operation"
            ))

    print(f"  {C.GREEN}Probe complete. {len(probe_findings)} candidates flagged.{C.RESET}")
    return probe_findings


# ── Report generation ─────────────────────────────────────────────────────────

def generate_report(output_path: Optional[str]):
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    sorted_findings = sorted(findings,
                             key=lambda f: SEVERITY.get(f.severity, 0),
                             reverse=True)

    counts = {s: sum(1 for f in findings if f.severity == s) for s in severity_order}

    print(f"\n{'─'*70}")
    print(f"{C.BOLD}  PATHWATCH SUMMARY{C.RESET}")
    print(f"{'─'*70}")
    print(f"  Scan completed: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    print(f"  Total findings: {len(findings)}\n")
    for sev in severity_order:
        col = SEV_COLOUR.get(sev, C.RESET)
        bar = "█" * counts[sev]
        print(f"  {col}{sev:<10}{C.RESET}  {counts[sev]:>4}  {bar}")
    print(f"{'─'*70}")

    # Top findings
    print(f"\n{C.BOLD}  TOP FINDINGS{C.RESET}\n")
    for f in sorted_findings[:10]:
        col = SEV_COLOUR.get(f.severity, C.RESET)
        print(f"  {col}[{f.severity}]{C.RESET} {f.id}  {f.description}")
        print(f"         {C.DIM}{f.binary}{C.RESET}")
        print(f"         Rec: {f.recommendation[:100]}\n")

    if output_path:
        report = {
            "tool": "PathWatch",
            "version": "1.0",
            "cve_class": "CVE-2026-20614",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": counts,
            "findings": [asdict(f) for f in sorted_findings],
        }
        with open(output_path, "w") as fh:
            json.dump(report, fh, indent=2)
        print(f"  {C.GREEN}Report saved: {output_path}{C.RESET}")


# ── Entry point ──────────────────────────────────────────────────────────────

def main():
    banner()

    parser = argparse.ArgumentParser(
        description="PathWatch — macOS path handling LPE vulnerability hunter"
    )
    parser.add_argument("--mode", choices=["static", "runtime", "xpc", "probe", "all"],
                        default="all", help="Analysis mode (default: all)")
    parser.add_argument("--output", "-o", help="JSON report output path")
    parser.add_argument("--duration", "-d", type=int, default=30,
                        help="Runtime monitor duration in seconds (default: 30)")
    parser.add_argument("--binary", "-b", help="Analyse a specific binary only")
    args = parser.parse_args()

    if os.geteuid() != 0 and args.mode in ("runtime", "all"):
        print(f"{C.YELLOW}[!] Runtime monitoring requires root. Run with sudo.{C.RESET}")
        print(f"    Static and XPC modes will proceed.\n")

    all_binaries = []

    if args.binary:
        # Single binary mode
        all_binaries = [args.binary]
    else:
        all_binaries = find_privileged_binaries()

    if args.mode in ("static", "all"):
        run_static_analysis(all_binaries)

    if args.mode in ("xpc", "all"):
        analyse_xpc_services()

    if args.mode in ("probe", "all"):
        probe_symlink_following(all_binaries)

    if args.mode in ("runtime", "all"):
        run_runtime_monitor(duration=args.duration)

    generate_report(args.output)


if __name__ == "__main__":
    main()
