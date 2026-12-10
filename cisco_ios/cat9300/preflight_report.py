# ==================================================
# CISCO UPGRADE PREFLIGHT SUMMARY
# Reads existing Netmiko output files.
# Does not connect to switches or change configs.
# ==================================================

import csv
import re
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUTPUT = BASE / "outputs"
REPORT = OUTPUT / "preflight_summary.csv"

TARGET_VERSION = "17.15.6"

# ---- Find the latest collection for each switch

latest_files = {}

for file in OUTPUT.rglob("*.txt"):

    # Supports hostname + timestamp filenames.
    hostname = re.sub(
        r"_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}(?:-\d{2})?$",
        "",
        file.stem
    )

    if (hostname not in latest_files or
            file.stat().st_mtime >
            latest_files[hostname].stat().st_mtime):
        latest_files[hostname] = file

# ---- Extract collected command output

def get_command(text, command):
    pattern = (
        r"(?im)^COMMAND:\s*" +
        re.escape(command) +
        r"\s*$"
    )

    match = re.search(pattern, text)

    if not match:
        return ""

    remainder = text[match.end():]

    # Stop at the next command heading.
    next_command = re.search(
        r"(?im)^COMMAND:\s*",
        remainder
    )

    if next_command:
        return remainder[:next_command.start()]

    return remainder

# ---- Analyze the collected information

rows = []

for hostname, file in sorted(latest_files.items()):

    text = file.read_text(
        encoding="utf-8", errors="replace"
    )

    version_output = get_command(text, "show version")
    switch_output = get_command(text, "show switch")

    # Find IOS-XE version.
    version_match = re.search(
        r"Cisco IOS XE Software,\s*Version\s+(\S+)",
        version_output,
        re.IGNORECASE
    )

    version = (
        version_match.group(1).rstrip(",")
        if version_match else "Unknown"
    )

    # Find switch stack rows.
    members = re.findall(
        r"(?im)^\s*\*?\s*\d+\s+"
        r"(?:Active|Standby|Member)\b[^\r\n]*",
        switch_output
    )

    ready = sum(
        1 for member in members
        if re.search(r"\bReady\s*$", member, re.I)
    )

    member_count = len(members)

    stack_status = (
        f"{ready}/{member_count} Ready"
        if members else "Unknown"
    )

    # Read INSTALL / BUNDLE from show version.
    modes = re.findall(
        r"(?im)^\s*\*?\s*\d+\s+\d+\s+"
        r"C9\S+\s+\S+\s+\S+\s+(INSTALL|BUNDLE)\b",
        version_output
    )

    if not modes:
        mode = "Unknown"
    elif len(set(m.upper() for m in modes)) == 1:
        mode = modes[0].upper()
    else:
        mode = "Mixed"

    # Conservative validation:
    # Missing or unhealthy information requires review.
    issues = []

    if version == "Unknown":
        issues.append("Version unknown")

    if not members:
        issues.append("Stack state unknown")
    elif ready != member_count:
        issues.append("Stack member not Ready")

    if mode != "INSTALL":
        issues.append("Install mode not verified")

    if issues:
        status = "REVIEW"
    elif version == TARGET_VERSION:
        status = "ON TARGET"
    else:
        status = "BASIC PASS"

    rows.append({
        "Hostname": hostname,
        "IOS-XE Version": version,
        "Stack Members": stack_status,
        "Boot Mode": mode,
        "Basic Status": status,
        "Findings": "; ".join(issues),
        "Source File": str(file)
    })

# ---- Save the report as a CSV

with REPORT.open(
    "w", newline="", encoding="utf-8-sig"
) as f:

    fields = [
        "Hostname",
        "IOS-XE Version",
        "Stack Members",
        "Boot Mode",
        "Basic Status",
        "Findings",
        "Source File"
    ]

    writer = csv.DictWriter(
        f, fieldnames=fields
    )

    writer.writeheader()
    writer.writerows(rows)

# ---- Display a quick summary

print("\nCISCO UPGRADE PREFLIGHT SUMMARY")
print("=" * 45)

for row in rows:
    print(
        f"{row['Hostname']}: "
        f"{row['IOS-XE Version']} | "
        f"{row['Stack Members']} | "
        f"{row['Boot Mode']} | "
        f"{row['Basic Status']}"
    )

print(f"\nDevices analyzed: {len(rows)}")
print(f"Report saved: {REPORT}")
