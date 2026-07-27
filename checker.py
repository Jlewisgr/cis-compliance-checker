"""
checker.py

A CIS-Benchmark-style compliance auditor for Linux systems. Runs a set of
read-only checks (no system changes are ever made) against the local
machine and reports pass/fail status for each, mapped to a CIS Benchmark
control ID, with severity and remediation guidance.

This implements a representative SUBSET of the CIS Distribution
Independent Linux Benchmark for demonstration purposes -- a production GRC
tool would implement the full control set and typically use a dedicated
framework like OpenSCAP.

Usage:
    python3 checker.py                  # audit the local machine
    python3 checker.py --json-only      # skip HTML report generation
"""
import os
import stat
import subprocess
import json
import sys
from datetime import datetime

CHECKS = []


def check(control_id, title, severity, remediation):
    """Decorator that registers a function as a compliance check."""
    def decorator(func):
        CHECKS.append({
            "control_id": control_id,
            "title": title,
            "severity": severity,
            "remediation": remediation,
            "func": func,
        })
        return func
    return decorator


def run_cmd(cmd):
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=5)
        return result.stdout.strip()
    except Exception:
        return ""


def file_exists(path):
    return os.path.exists(path)


def file_permissions_at_most(path, max_mode):
    """Returns True if the file's permission bits are <= max_mode (no wider)."""
    if not os.path.exists(path):
        return None  # can't evaluate
    mode = stat.S_IMODE(os.stat(path).st_mode)
    return (mode & ~max_mode) == 0


# ---------------------------------------------------------------------
# CHECKS  (subset inspired by CIS Distribution Independent Linux Benchmark)
# ---------------------------------------------------------------------

@check("CIS-6.1.2", "Ensure /etc/passwd permissions are configured (644 or stricter)",
       "High", "Run: chmod 644 /etc/passwd")
def chk_passwd_perms():
    result = file_permissions_at_most("/etc/passwd", 0o644)
    return result if result is not None else False


@check("CIS-6.1.3", "Ensure /etc/shadow permissions are configured (640 or stricter)",
       "High", "Run: chmod 640 /etc/shadow (or 000 on systems using a shadow group)")
def chk_shadow_perms():
    result = file_permissions_at_most("/etc/shadow", 0o640)
    return result if result is not None else False


@check("CIS-5.2.8", "Ensure SSH root login is disabled",
       "High", "Set 'PermitRootLogin no' in /etc/ssh/sshd_config")
def chk_ssh_root_login():
    if not file_exists("/etc/ssh/sshd_config"):
        return None
    content = open("/etc/ssh/sshd_config").read()
    for line in content.splitlines():
        line = line.strip()
        if line.lower().startswith("permitrootlogin"):
            return "no" in line.lower()
    return False  # not explicitly set -- defaults vary, treat as needing review


@check("CIS-5.2.10", "Ensure SSH password authentication is disabled (key-based only)",
       "Medium", "Set 'PasswordAuthentication no' in /etc/ssh/sshd_config once key-based access is confirmed working")
def chk_ssh_password_auth():
    if not file_exists("/etc/ssh/sshd_config"):
        return None
    content = open("/etc/ssh/sshd_config").read()
    for line in content.splitlines():
        line = line.strip()
        if line.lower().startswith("passwordauthentication"):
            return "no" in line.lower()
    return False


@check("CIS-1.1.1", "Ensure world-writable files do not exist in /etc",
       "Medium", "Locate and correct permissions: find /etc -xdev -type f -perm -0002")
def chk_world_writable_etc():
    output = run_cmd("find /etc -xdev -type f -perm -0002 2>/dev/null")
    return output == ""


@check("CIS-5.4.1", "Ensure password expiration is configured (PASS_MAX_DAYS <= 365)",
       "Low", "Set 'PASS_MAX_DAYS 365' or stricter in /etc/login.defs")
def chk_password_expiration():
    if not file_exists("/etc/login.defs"):
        return None
    content = open("/etc/login.defs").read()
    for line in content.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "PASS_MAX_DAYS":
            try:
                return int(parts[1]) <= 365
            except ValueError:
                return False
    return False


@check("CIS-3.1.1", "Ensure IP forwarding is disabled (unless system is a router)",
       "Medium", "Set net.ipv4.ip_forward = 0 via sysctl")
def chk_ip_forwarding():
    output = run_cmd("sysctl net.ipv4.ip_forward 2>/dev/null")
    if not output:
        return None
    return output.strip().endswith("= 0")


@check("CIS-4.1", "Ensure a Mandatory Access Control system is enabled (AppArmor/SELinux)",
       "Medium", "Install and enable AppArmor (Debian/Ubuntu) or SELinux (RHEL-based)")
def chk_mac_enabled():
    apparmor = run_cmd("which aa-status 2>/dev/null")
    selinux = run_cmd("which sestatus 2>/dev/null")
    return bool(apparmor or selinux)


@check("CIS-2.1.1", "Ensure unnecessary services are not listening on all interfaces",
       "Low", "Review services bound to 0.0.0.0 with `ss -tuln` and restrict to localhost where possible")
def chk_listening_services():
    output = run_cmd("ss -tuln 2>/dev/null | grep '0.0.0.0' | wc -l")
    try:
        count = int(output.strip() or "0")
    except ValueError:
        count = 0
    return count <= 3  # arbitrary demo threshold


@check("CIS-1.5.1", "Ensure core dumps are restricted",
       "Low", "Add 'hard core 0' to /etc/security/limits.conf")
def chk_core_dumps():
    if not file_exists("/etc/security/limits.conf"):
        return None
    content = open("/etc/security/limits.conf").read()
    return "core" in content and "0" in content


# ---------------------------------------------------------------------
# RUNNER
# ---------------------------------------------------------------------

def run_all_checks():
    results = []
    for c in CHECKS:
        try:
            outcome = c["func"]()
        except Exception as e:
            outcome = None
        if outcome is True:
            status = "PASS"
        elif outcome is False:
            status = "FAIL"
        else:
            status = "NOT APPLICABLE"

        results.append({
            "control_id": c["control_id"],
            "title": c["title"],
            "severity": c["severity"],
            "status": status,
            "remediation": c["remediation"] if status == "FAIL" else "",
        })
    return results


def summarize(results):
    return {
        "total_checks": len(results),
        "passed": sum(1 for r in results if r["status"] == "PASS"),
        "failed": sum(1 for r in results if r["status"] == "FAIL"),
        "not_applicable": sum(1 for r in results if r["status"] == "NOT APPLICABLE"),
    }


def write_json_report(summary, results, path):
    with open(path, "w") as f:
        json.dump({"summary": summary, "results": results}, f, indent=2)


def write_html_report(summary, results, path):
    status_color = {"PASS": "#1e8449", "FAIL": "#c0392b", "NOT APPLICABLE": "#7f8c8d"}
    sev_color = {"High": "#c0392b", "Medium": "#d68910", "Low": "#2874a6"}

    rows = ""
    for r in results:
        sc = status_color[r["status"]]
        sv = sev_color.get(r["severity"], "#555")
        remediation = f"<div style='color:#666;font-size:12px;margin-top:4px;'>Remediation: {r['remediation']}</div>" if r["remediation"] else ""
        rows += f"""
        <tr>
          <td><code>{r['control_id']}</code></td>
          <td>{r['title']}{remediation}</td>
          <td><span style="background:{sv};color:white;padding:3px 10px;border-radius:12px;font-size:12px;">{r['severity']}</span></td>
          <td><span style="background:{sc};color:white;padding:3px 10px;border-radius:12px;font-size:12px;">{r['status']}</span></td>
        </tr>"""

    pass_pct = round(100 * summary["passed"] / summary["total_checks"]) if summary["total_checks"] else 0

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Compliance Report</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Arial, sans-serif; background:#f4f6f8; margin:0; padding:32px; color:#222; }}
  h1 {{ margin-bottom:4px; }}
  .subtitle {{ color:#666; margin-bottom:24px; }}
  .cards {{ display:flex; gap:16px; margin-bottom:32px; flex-wrap: wrap; }}
  .card {{ background:white; border-radius:10px; padding:18px 24px; box-shadow:0 1px 3px rgba(0,0,0,0.1); min-width:150px; }}
  .card .num {{ font-size:28px; font-weight:700; }}
  .card .label {{ color:#666; font-size:13px; text-transform:uppercase; letter-spacing:0.03em; }}
  table {{ width:100%; border-collapse:collapse; background:white; border-radius:10px; overflow:hidden; box-shadow:0 1px 3px rgba(0,0,0,0.1); }}
  th, td {{ text-align:left; padding:12px 16px; border-bottom:1px solid #eee; font-size:14px; vertical-align:top; }}
  th {{ background:#2c3e50; color:white; font-weight:600; }}
  code {{ background:#eef1f3; padding:2px 6px; border-radius:4px; }}
</style>
</head>
<body>
  <h1>Compliance Report — CIS Distribution Independent Linux (subset)</h1>
  <div class="subtitle">Generated {datetime.now().strftime('%Y-%m-%d %H:%M')} &middot; {summary['total_checks']} controls evaluated &middot; {pass_pct}% pass rate</div>

  <div class="cards">
    <div class="card"><div class="num">{summary['total_checks']}</div><div class="label">Total Checks</div></div>
    <div class="card"><div class="num" style="color:#1e8449">{summary['passed']}</div><div class="label">Passed</div></div>
    <div class="card"><div class="num" style="color:#c0392b">{summary['failed']}</div><div class="label">Failed</div></div>
    <div class="card"><div class="num" style="color:#7f8c8d">{summary['not_applicable']}</div><div class="label">Not Applicable</div></div>
  </div>

  <table>
    <tr><th>Control ID</th><th>Description</th><th>Severity</th><th>Status</th></tr>
    {rows}
  </table>
</body>
</html>"""
    with open(path, "w") as f:
        f.write(html)


if __name__ == "__main__":
    results = run_all_checks()
    summary = summarize(results)

    os.makedirs("output", exist_ok=True)
    write_json_report(summary, results, "output/compliance_report.json")

    if "--json-only" not in sys.argv:
        write_html_report(summary, results, "output/compliance_report.html")

    print(f"Evaluated {summary['total_checks']} controls: "
          f"{summary['passed']} passed, {summary['failed']} failed, "
          f"{summary['not_applicable']} not applicable.")
    print("Reports written to output/compliance_report.json"
          + ("" if "--json-only" in sys.argv else " and output/compliance_report.html"))
