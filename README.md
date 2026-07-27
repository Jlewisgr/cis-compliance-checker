# CIS-Style Linux Compliance Checker

A read-only auditing tool that checks a Linux system's configuration
against a subset of the **CIS Distribution Independent Linux Benchmark**
and generates a pass/fail compliance report (JSON + HTML dashboard),
including severity ratings and remediation guidance for every failed
control.

Built with pure Python (standard library only) — no changes are ever made
to the system; every check is read-only.

## Why this project

This is essentially a small-scale version of what GRC (Governance, Risk,
and Compliance) and IT Audit teams do constantly: verify that systems meet
a defined security baseline, and produce evidence/reports for auditors or
leadership. Real-world tools like **OpenSCAP**, **Tenable**, and
**Qualys** automate this at scale — this project implements the same
underlying idea (declarative checks mapped to a benchmark's control IDs)
at a scope that's easy to read, extend, and explain in an interview.

## Controls implemented (10 of the full CIS benchmark)

| Control ID | Check | Severity |
|---|---|---|
| CIS-6.1.2 | `/etc/passwd` permissions ≤ 644 | High |
| CIS-6.1.3 | `/etc/shadow` permissions ≤ 640 | High |
| CIS-5.2.8 | SSH root login disabled | High |
| CIS-5.2.10 | SSH password authentication disabled (key-based only) | Medium |
| CIS-1.1.1 | No world-writable files in `/etc` | Medium |
| CIS-3.1.1 | IP forwarding disabled | Medium |
| CIS-4.1 | Mandatory Access Control enabled (AppArmor/SELinux) | Medium |
| CIS-5.4.1 | Password expiration policy configured | Low |
| CIS-2.1.1 | No excessive services listening on all interfaces | Low |
| CIS-1.5.1 | Core dumps restricted | Low |

Each check returns `PASS`, `FAIL`, or `NOT APPLICABLE` (used when the
relevant config file doesn't exist on this system — e.g. a container
without an `/etc/ssh/sshd_config`).

## Usage

```bash
python3 checker.py                # runs all checks, writes JSON + HTML report
python3 checker.py --json-only    # skip HTML generation
```

Output:
- `output/compliance_report.json` — machine-readable, suitable for feeding
  into a ticketing system or tracked over time
- `output/compliance_report.html` — a styled report showing pass rate,
  severity breakdown, and remediation steps for every failure

## Design notes

- **Checks are registered with a decorator** (`@check(...)`), so adding a
  new control is just writing a function and tagging it with a control ID,
  title, severity, and remediation string — no need to touch the runner
  or report logic.
- **Every check is read-only.** Nothing in this tool modifies system
  state, which is a deliberate and important design choice for any real
  auditing tool — you never want a security scanner to be able to change
  what it's scanning.
- **Severity is preserved even for later prioritization** — a real GRC
  workflow would triage High severity failures before Medium/Low, which
  this report's layout is built to support.

## Possible extensions

- Implement the full CIS benchmark (hundreds of additional controls)
- Add a `--fix` mode that offers to auto-remediate low-risk findings with
  explicit confirmation
- Export findings to a common compliance format (e.g., OSCAL)
- Support Windows systems via a parallel check module using `Get-ItemProperty`
  and other PowerShell cmdlets, mapped to CIS Windows Benchmark control IDs
- Track pass rate over time by diffing reports across scan dates

## Tech stack

Python 3 (standard library only: `os`, `stat`, `subprocess`, `json`)
