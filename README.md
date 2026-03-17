# PathWatch

macOS path handling LPE vulnerability hunter — targets the CVE-2026-20614 class
(privileged component trusting attacker-influenced paths without canonicalisation).

## What it detects

| Vulnerability class | Detection method |
|---|---|
| TOCTOU (stat → open race) | Static symbol pattern + runtime fs_usage correlation |
| open() without O_NOFOLLOW | Static nm scan + runtime flag inspection |
| Unsafe temp file creation (mktemp/tmpnam) | Static symbol scan |
| chown/chmod on attacker-controlled path | Static + runtime |
| XPC service with no caller restriction | Entitlement inspection via codesign |
| No realpath() canonicalisation | Absence detection in path-handling binaries |
| Hardcoded world-writable paths | String scan |
| Non-hardened runtime | codesign --verbose |

## Requirements

- macOS 12+
- Python 3.10+
- `sudo` for runtime monitoring (fs_usage requires root)
- Xcode Command Line Tools (`nm`, `otool`, `codesign`, `strings`)

## Usage

```bash
# Full scan (all modules)
sudo python3 pathwatch.py --output report.json

# Static analysis only (no root required)
python3 pathwatch.py --mode static

# XPC service audit only
python3 pathwatch.py --mode xpc

# Runtime monitoring (30s window)
sudo python3 pathwatch.py --mode runtime --duration 30

# Single binary
python3 pathwatch.py --mode static --binary /Library/PrivilegedHelperTools/com.example.helper

# Targeted process trace (use after pathwatch flags a candidate)
sudo python3 pathwatch-trace.py --name installd --duration 60
sudo python3 pathwatch-trace.py --pid 1234 --duration 30
```

## Interpreting findings

**CRITICAL / HIGH** — Immediate manual review. These represent confirmed dangerous
API patterns in root-context binaries. Not all will be exploitable (the binary
may be safe for other reasons), but each needs a human to verify.

**MEDIUM** — Suspicious but requires context. Static flags like "no realpath()" are
significant only if the binary genuinely handles external path input.

**LOW / INFO** — Hygiene issues. Worth tracking but lower exploitation likelihood.

## Workflow for a confirmed finding

1. PathWatch flags binary with TOCTOU candidate
2. Run `pathwatch-trace.py --name <process>` while triggering normal app operation
   (install, update, VPN connect, etc.)
3. If TOCTOU windows are observed, note the paths involved
4. Check if any of those paths are in world-writable locations
5. Verify whether the path originates from user-controlled input (XPC param, env var, file)
6. Report: binary, syscall sequence, path, window duration, attacker control vector

## Known limitations

- Static analysis produces false positives — symbol presence ≠ vulnerable code path
- fs_usage output format varies slightly across macOS versions
- Some system binaries are SIP-protected and cannot be traced
- Hardened runtime + library validation prevents some injection vectors even where APIs are present

## References

- Apple Security Advisory: CVE-2026-20614 (February 2026)
- CAPEC-126: Path Traversal
- CWE-367: TOCTOU Race Condition
- CWE-61: UNIX Symbolic Link Following
- CWE-732: Incorrect Permission Assignment for Critical Resource
- Prior art: CVE-2021-30724 (CVMServer), CVE-2023-42931 (loginwindow),
  CVE-2019-8513 (tmdiagnose)
