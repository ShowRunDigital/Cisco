# ==================================================
# CISCO UPGRADE RUN COMPARISON
# Compares the output files of two collection runs:
# one taken before an upgrade and one taken after.
# Does not connect to switches or change configs.
#
# Exit codes:
#   0  every switch compared cleanly, nothing worse
#   1  something needs review
#   2  usage error
# ==================================================

import argparse
import csv
import os
import re
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUTPUT = BASE / "outputs"
REPORT_NAME = "upgrade_comparison.csv"

FIELDS = [
    "Hostname",
    "Before Version",
    "After Version",
    "Result",
    "Findings",
    "Notes",
]

# Text the CLI prints when it rejects a command.
# Same pattern as preflight_report.py.
CLI_ERROR = re.compile(
    r"(?im)^\s*(?:%%?(?:\s+\S|(?:Invalid|Incomplete|Ambiguous|"
    r"Unknown|Error|Authorization|Command\s+rejected|"
    r"Non-recognized)(?![\w-]))|Command authorization failed)"
)

# The heading the collector writes above each command.
HEADING = r"^={60}\nCOMMAND:[ \t]*"
HEADING_END = r"[ \t]*\n={60}$"


# Output that cannot be relied on. It is always reported,
# never treated as unchanged.
class Unreadable(Exception):
    pass


# ---- Extract one command's output


def get_section(text, command):
    pattern = r"(?im)" + HEADING + re.escape(command) + HEADING_END
    matches = list(re.finditer(pattern, text))

    if not matches:
        raise Unreadable("missing")

    if len(matches) > 1:
        raise Unreadable("appears twice")

    remainder = text[matches[0].end() :]
    next_command = re.search(r"(?im)" + HEADING + r".*" + HEADING_END, remainder)

    if next_command:
        remainder = remainder[: next_command.start()]

    if not remainder.strip():
        raise Unreadable("empty")

    if CLI_ERROR.search(remainder):
        raise Unreadable("CLI error")

    return remainder


# Splits a table into the lines above its header and the
# non-blank lines below it.
def split_table(output, header):
    match = re.search(r"(?m)" + header, output)

    if not match:
        raise Unreadable("not readable")

    above = output[: match.start()]
    below = [line for line in output[match.end() :].splitlines() if line.strip()]

    if not below:
        raise Unreadable("not readable")

    return above, below


# Every row has to match, and no key may appear twice.
def read_rows(lines, pattern):
    rows = {}

    for line in lines:
        match = re.fullmatch(pattern, line)

        if not match or match[1] in rows:
            raise Unreadable("not readable")

        rows[match[1]] = match.groups()[1:]

    return rows


# ---- Parsers, one for each compared command


# 17.15.06 and 17.15.6 are the same version.
def normal_version(version):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)([A-Za-z]?)", version)

    if not match:
        raise Unreadable("not readable")

    *numbers, suffix = match.groups()

    return ".".join(str(int(n)) for n in numbers) + suffix.lower()


# Returns (every version shown, member numbers in the table).
def read_version(output):
    shown = re.search(r"(?i)Cisco IOS XE Software,\s*Version\s+(\S+)", output)
    header = re.search(r"(?m)^Switch\s+Ports\s+Model\s+SW Version.*\n[- \t]+\n", output)

    if not shown or not header:
        raise Unreadable("not readable")

    lines = []

    # A blank line ends the table.
    for line in output[header.end() :].splitlines():
        if not line.strip():
            break

        lines.append(line)

    table = read_rows(
        lines,
        r"\s*\*?\s*(\d+)\s+\d+\s+\S+\s+(\S+)\s+\S+\s+(?:INSTALL|BUNDLE)\s*",
    )

    if not table:
        raise Unreadable("not readable")

    versions = {normal_version(shown[1].rstrip(","))}
    versions |= {normal_version(row[0]) for row in table.values()}

    return versions, set(table)


# Returns {member number: state}.
def read_switch(output):
    _, lines = split_table(
        output,
        r"^Switch#\s+Role\s+Mac Address\s+Priority\s+Version\s+State[ \t]*\n"
        r"-+[ \t]*$",
    )

    # Role, MAC, priority, optional H/W version, state.
    rows = read_rows(
        lines,
        r"\s*\*?\s*(\d+)\s+\S+\s+(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
        r"\s+\d+\s+(?:[VP]?\d[\w.]*\s+)?(\S.*?)\s*",
    )

    return {number: row[0] for number, row in rows.items()}


# Returns {switch number: (model, serial number)}.
# This is the only layout the fixtures show. It has no
# module state, so any other layout is not readable.
def read_platform(output):
    above, lines = split_table(
        output,
        r"^Switch\s+Ports\s+Model\s+Serial No\.\s+MAC address\s+Hw Ver\."
        r"\s+Sw Ver\.[ \t]*\n[- \t]+$",
    )

    if above.strip():
        raise Unreadable("not readable")

    return read_rows(
        lines,
        r"\s*\*?\s*(\d+)\s+\d+\s+(\S+)\s+(\S+)\s+"
        r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\s+\S+\s+\S+\s*",
    )


# Returns {interface: (status, protocol)}.
def read_interfaces(output):
    above, lines = split_table(
        output,
        r"^Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol[ \t]*$",
    )

    if above.strip():
        raise Unreadable("not readable")

    return read_rows(
        lines,
        r"(\S+)\s+\S+\s+(?:YES|NO)\s+\S+\s+(\S.*?)\s+(\S+)\s*",
    )


# Returns {name: (part number, serial number)}.
def read_inventory(output):
    lines = [line for line in output.splitlines() if line.strip()]

    # Every entry is a NAME line followed by a PID line.
    if not lines or len(lines) % 2:
        raise Unreadable("not readable")

    entries = {}

    for first, second in zip(lines[::2], lines[1::2]):
        name = re.fullmatch(r'NAME: "([^"]*)",\s*DESCR: ".*"\s*', first)
        part = re.fullmatch(
            r"PID:[ \t]*([^,]*?)[ \t]*,[ \t]*VID:[^,]*,[ \t]*SN:[ \t]*(\S*)\s*",
            second,
        )

        if not name or not part or name[1] in entries:
            raise Unreadable("not readable")

        entries[name[1]] = (part[1], part[2])

    return entries


PARSERS = {
    "show version": read_version,
    "show switch": read_switch,
    "show platform": read_platform,
    "show ip interface brief": read_interfaces,
    "show inventory": read_inventory,
}


# ---- Read one collected file


# Returns the parsed commands. Anything that could not be
# read is added to findings and left out.
def read_run(file, side, findings):
    try:
        text = file.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        findings.append(f"{side}: file not readable")
        return {}

    parsed = {}

    for command, parser in PARSERS.items():
        try:
            parsed[command] = parser(get_section(text, command))
        except Unreadable as problem:
            findings.append(f"{side}: {command}: {problem}")

    # Every Ready member needs a version table row, and
    # every row needs to be a member.
    if "show version" in parsed and "show switch" in parsed:
        in_table = parsed["show version"][1]
        members = parsed["show switch"]
        ready = {n for n, state in members.items() if state == "Ready"}

        if not ready <= in_table <= set(members):
            findings.append(f"{side}: version table does not match show switch")

    return parsed


# ---- Compare the two runs of one switch


def compare_members(before, after, findings, notes):
    for number in sorted(set(before) | set(after), key=int):
        old = before.get(number, "absent")
        new = after.get(number, "absent")

        if new == "absent":
            findings.append(f"Stack member lost: {number} (was {old})")
        elif new != "Ready" and new != old:
            findings.append(f"Stack member {number}: {old} -> {new}")
        elif new != "Ready":
            notes.append(f"Not Ready in both runs: {number} ({new})")


def compare_platform(before, after, findings, notes):
    for number in sorted(set(before) | set(after), key=int):
        if number not in after:
            findings.append(f"show platform: switch {number} lost")
        elif number not in before:
            notes.append(f"show platform: switch {number} added")
        elif before[number] != after[number]:
            old = " ".join(before[number])
            new = " ".join(after[number])
            findings.append(f"show platform: switch {number}: {old} -> {new}")

    notes.append("show platform lists no module state: module state not checked")


# Only an interface that was up can get worse.
def compare_interfaces(before, after, findings, notes):
    for name, (status, protocol) in before.items():
        if status != "up" and protocol != "up":
            continue

        if name not in after:
            findings.append(f"Interface {name}: {status}/{protocol} -> absent")
            continue

        new_status, new_protocol = after[name]

        if (status == "up" and new_status != "up") or (
            protocol == "up" and new_protocol != "up"
        ):
            findings.append(
                f"Interface {name}: {status}/{protocol} -> {new_status}/{new_protocol}"
            )


def compare_inventory(before, after, findings, notes):
    for name in sorted(set(before) | set(after)):
        if name not in after:
            findings.append(f"Inventory removed: {name}")
        elif name not in before:
            findings.append(f"Inventory added: {name}")
        elif before[name] != after[name]:
            old = " / ".join(before[name])
            new = " / ".join(after[name])
            findings.append(f"Inventory changed: {name}: {old} -> {new}")


COMPARERS = {
    "show switch": compare_members,
    "show platform": compare_platform,
    "show ip interface brief": compare_interfaces,
    "show inventory": compare_inventory,
}


def show_versions(parsed):
    if "show version" not in parsed:
        return "Unknown"

    return " and ".join(sorted(parsed["show version"][0]))


# Returns one report row. A file that is None was not
# collected in that run.
def compare_switch(hostname, before_file, after_file):
    findings = []
    notes = []
    runs = []

    for side, file in (("before", before_file), ("after", after_file)):
        if file:
            runs.append(read_run(file, side, findings))
        else:
            findings.append(f"Not in the {side} run")
            runs.append({})

    before, after = runs

    for command, compare in COMPARERS.items():
        if command in before and command in after:
            compare(before[command], after[command], findings, notes)

    old = show_versions(before)
    new = show_versions(after)

    if "show version" in after and len(after["show version"][0]) > 1:
        findings.append(f"after: different versions shown: {new}")

    if "Unknown" not in (old, new) and old != new:
        notes.insert(0, f"Version changed: {old} -> {new}")

    return {
        "Hostname": hostname,
        "Before Version": old,
        "After Version": new,
        "Result": "REVIEW" if findings else "NOTHING WORSE",
        "Findings": "; ".join(findings),
        "Notes": "; ".join(notes),
    }


# ---- Compare every switch


# The hostnames in devices.csv, or an empty list.
def read_devices(file):
    if not file.is_file():
        return []

    with file.open(newline="", encoding="utf-8-sig") as f:
        return [row["hostname"] for row in csv.DictReader(f) if row.get("hostname")]


def compare_folders(before, after, inventory):
    old = {file.stem: file for file in before.glob("*.txt")}
    new = {file.stem: file for file in after.glob("*.txt")}

    # Every row in devices.csv is listed, so a switch that
    # neither run collected is not forgotten.
    hostnames = list(dict.fromkeys(inventory))
    hostnames += sorted((set(old) | set(new)) - set(hostnames))

    # Names that differ at most in case write the same
    # file, so that file cannot vouch for any of them.
    same_file = {}

    for name in inventory:
        same_file.setdefault(name.casefold(), []).append(name)

    rows = []

    for hostname in hostnames:
        row = compare_switch(hostname, old.get(hostname), new.get(hostname))
        problems = []

        if not inventory:
            problems.append("devices.csv not found or has no hostnames")
        elif hostname not in inventory:
            problems.append("Not listed in devices.csv")

        sharing = same_file.get(hostname.casefold(), [])

        if hostname in inventory and len(sharing) > 1:
            problems.append(
                "devices.csv rows share one output file: " + ", ".join(sharing)
            )

        if problems:
            row["Findings"] = "; ".join(filter(None, [row["Findings"], *problems]))
            row["Result"] = "REVIEW"

        rows.append(row)

    return rows


# ---- Save the report as a CSV


# Writes to a temporary name first, so a failed write
# never leaves part of a report behind.
def write_report(report, rows):
    partial = report.with_suffix(".partial")

    try:
        with partial.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS)
            writer.writeheader()
            writer.writerows(rows)

        os.replace(partial, report)

    finally:
        partial.unlink(missing_ok=True)


# ---- Command line


# The collector names each run folder YYYYMMDD_HHMMSS,
# so sorting by name is sorting by time.
def latest_runs():
    return sorted(
        folder
        for folder in OUTPUT.glob("*")
        if folder.is_dir() and re.fullmatch(r"\d{8}_\d{6}", folder.name)
    )[-2:]


def parse_arguments(argv):
    parser = argparse.ArgumentParser(
        description="Compare a pre-upgrade run folder with a post-upgrade one.",
        epilog="Without --before and --after, the two latest run folders "
        "under outputs/ are compared.",
    )
    parser.add_argument("--before", type=Path, help="pre-upgrade run folder")
    parser.add_argument("--after", type=Path, help="post-upgrade run folder")
    parser.add_argument(
        "--devices",
        type=Path,
        default=BASE / "devices.csv",
        help="switch list (default: devices.csv next to this script)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the comparison and write nothing",
    )
    args = parser.parse_args(argv)

    if (args.before is None) != (args.after is None):
        parser.error("give both --before and --after, or neither")

    if args.before is None:
        runs = latest_runs()

        if len(runs) < 2:
            parser.error(f"need two run folders under {OUTPUT}")

        args.before, args.after = runs

    for folder in (args.before, args.after):
        if not folder.is_dir():
            parser.error(f"not a folder: {folder}")

    if args.before.resolve() == args.after.resolve():
        parser.error("--before and --after are the same folder")

    return args


def main(argv=None):
    args = parse_arguments(argv)
    report = args.after / REPORT_NAME

    try:
        # Remove the last report first. If this run fails, no
        # old result is left behind to be read as current.
        if not args.dry_run:
            report.unlink(missing_ok=True)

        rows = compare_folders(args.before, args.after, read_devices(args.devices))

        print("CISCO UPGRADE RUN COMPARISON")
        print("=" * 45)
        print(f"Before: {args.before.name}")
        print(f"After:  {args.after.name}")

        for row in rows:
            print(
                f"\n{row['Hostname']}: {row['Before Version']} -> "
                f"{row['After Version']} | {row['Result']}"
            )

            for label, column in (("Finding", "Findings"), ("Note", "Notes")):
                for item in filter(None, row[column].split("; ")):
                    print(f"  {label}: {item}")

        review = sum(1 for row in rows if row["Result"] == "REVIEW")
        print(f"\nSwitches compared: {len(rows)}")
        print(f"Need review: {review}")

        if args.dry_run:
            print(f"Dry run: would write {report}")
        else:
            write_report(report, rows)
            print(f"Report saved: {report}")

    except (OSError, UnicodeDecodeError, csv.Error) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    # No switches at all is not a clean comparison.
    return 1 if review or not rows else 0


if __name__ == "__main__":
    raise SystemExit(main())
