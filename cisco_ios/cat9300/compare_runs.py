# ==================================================
# CISCO UPGRADE RUN COMPARISON
# Compares the output files of two collection runs:
# one taken before an upgrade and one taken after.
# Does not connect to switches or change configs.
#
# Compared: version, boot mode, stack members, stack ports,
# neighbors and ring, show platform, interfaces and
# inventory. Nothing else is checked, so exit 0 is not
# proof of a good upgrade.
#
# devices.csv needs hostname and ip columns. A blank
# hostname, or a hostname or ip used twice, needs review.
# A file whose rows cannot be trusted stops the run: an
# unclosed quote, a name or value that spans lines, or
# more fields than columns.
#
# A line break is refused in every column, free text such
# as notes too, although the collector accepts it. This
# is intended: such a value can hide rows.
#
# Exit codes:
#   0  nothing worse only in what was checked
#   1  something needs review
#   2  usage error
# ==================================================

import argparse
import csv
import functools
import ipaddress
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

# The collector names each run folder YYYYMMDD_HHMMSS,
# so sorting by name is sorting by time.
RUN_NAME = r"\d{8}_\d{6}"

# State and status words this script knows. Any other
# word is reported, because it may be garbled or cut off.
SWITCH_STATES = {"Ready", "Provisioned", "Removed", "V-Mismatch", "Initializing"}
INTERFACE_STATUS = {"up", "down", "administratively down"}
INTERFACE_PROTOCOL = {"up", "down"}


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


# Returns (every version shown, {member: (version, mode)}).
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
        r"\s*\*?\s*(\d+)\s+\d+\s+\S+\s+(\S+)\s+\S+\s+(INSTALL|BUNDLE)\s*",
    )

    if not table:
        raise Unreadable("not readable")

    versions = {normal_version(shown[1].rstrip(","))}
    members = {n: (normal_version(v), mode) for n, (v, mode) in table.items()}
    versions |= {version for version, _ in members.values()}

    return versions, members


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


# Returns {switch number: state} from the table that some
# releases print under the switch list.
def read_platform_state(lines):
    layout = (
        r"Switch/Stack Mac Address\s*:\s*\S.*",
        r"Mac persistency wait time:\s*\S.*",
        r"\s*Current\s*",
        r"Switch#\s+Role\s+Priority\s+State\s*",
        r"-+\s*",
    )

    if len(lines) <= len(layout) or not all(map(re.fullmatch, layout, lines)):
        raise Unreadable("not readable")

    rows = read_rows(
        lines[len(layout) :],
        r"\s*\*?\s*(\d+)\s+\S+\s+\d+\s+(\S.*?)\s*",
    )

    return {number: row[0] for number, row in rows.items()}


# Returns {switch number: (model, serial number, Sw Ver,
# state)}. The state is None when there is no state table.
def read_platform(output):
    above, lines = split_table(
        output,
        r"^Switch\s+Ports\s+Model\s+Serial No\.\s+MAC address\s+Hw Ver\."
        r"\s+Sw Ver\.[ \t]*\n[- \t]+$",
    )

    if above.strip():
        raise Unreadable("not readable")

    end = next(
        (i for i, line in enumerate(lines) if line.startswith("Switch/Stack Mac")),
        len(lines),
    )
    rows = read_rows(
        lines[:end],
        r"\s*\*?\s*(\d+)\s+\d+\s+(\S+)\s+(\S+)\s+"
        r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}\s+\S+\s+(\S+)\s*",
    )
    states = {}

    if end < len(lines):
        states = read_platform_state(lines[end:])

        # Both tables have to list the same switches.
        if set(states) != set(rows):
            raise Unreadable("not readable")

    return {number: (*row, states.get(number)) for number, row in rows.items()}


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


# ---- Parsers for the stack ports, neighbors and ring

STACK_PORTS = "show switch stack-ports summary"
STACK_NEIGHBORS = "show switch neighbors"
STACK_RING = "show switch stack-ring speed"

# The column headings of the port summary, for each known
# layout. Same layouts and row as preflight_report.py.
STACK_PORT_HEADERS = (
    (
        "sw#/port# port neighbor cable link link sync #changes in "
        "status length ok active ok to linkok loopback"
    ),
    (
        "sw#/port# port status neighbor cable length link ok link active "
        "sync ok #changes to linkok in loopback"
    ),
)
STACK_PORT_ROW = (
    r"(\d+/[12])\s+(OK|Down|Absent)\s+(None|\d+)\s+"
    r"(?:No cable|Unknown|\d+(?:\.\d+)? ?c?m)\s+"
    r"(Yes|No)\s+(Yes|No)\s+(Yes|No)\s+\d+\s+(Yes|No)"
)


# A log message that arrived while a command was running,
# with any stamp in front of it. Only the text from there to
# the end of the line is removed. get_section has already
# looked for a CLI error, and a row lost or cut this way is
# reported as not listed or not readable.
# Same pattern as preflight_report.py.
SYSLOG = re.compile(
    r"(?:"
    # Month and day, with an optional sequence number.
    r"(?:(?<!\d)\d+: *)?[*.]?"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
    r" +\d{1,2} +(?:\d{4} +)?\d\d:\d\d:\d\d[^%]{0,40}"
    # ISO date, uptime of 00:12:34 or uptime of 1w2d.
    r"|(?:(?<!\d)\d{6,}: *)?[*.]?(?:"
    r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d[^%]{0,40}"
    r"|(?:\d\d:\d\d:\d\d(?:\.\d+)?|\d{1,2}[ywd]\d{1,2}[wdh]): *)"
    # A sequence number only.
    r"|(?<!\d)\d{6,}: *"
    r")?"
    r"%[A-Z0-9_]+-\d-[A-Z0-9_]+:.*"
)


# Lines without log messages, blank lines and rules.
def stack_lines(output):
    lines = (SYSLOG.sub("", line).strip() for line in output.splitlines())

    return [line for line in lines if not re.fullmatch(r"[- \t]*", line)]


# Returns {port: what is wrong with it}.
def read_stack_ports(output):
    lines = stack_lines(output)
    start = next(
        (i for i, line in enumerate(lines) if re.match(r"\d+/", line)), len(lines)
    )
    header = " ".join(" ".join(lines[:start]).split()).lower()

    if header not in STACK_PORT_HEADERS or start == len(lines):
        raise Unreadable("not readable")

    ports = {}

    for port, row in read_rows(lines[start:], STACK_PORT_ROW).items():
        status, neighbor, link, active, sync, loopback = row
        checks = (
            (status != "OK", f"status {status}"),
            (neighbor == "None", "neighbor None"),
            (link == "No", "Link OK No"),
            (active == "No", "Link Active No"),
            (sync == "No", "Sync OK No"),
            (loopback == "Yes", "In Loopback Yes"),
        )
        ports[port] = tuple(fault for bad, fault in checks if bad)

    return ports


# Returns {port: what is wrong with it}.
def read_neighbors(output):
    lines = stack_lines(output)

    if len(lines) < 2 or lines[0].replace(" ", "").lower() != "switch#port1port2":
        raise Unreadable("not readable")

    rows = read_rows(lines[1:], r"(\d+)\s+(None|\d+)\s+(None|\d+)")

    return {
        f"{number}/{port}": ("neighbor None",) if neighbor == "None" else ()
        for number, neighbors in rows.items()
        for port, neighbor in enumerate(neighbors, 1)
    }


# Returns "Full" or "Half".
def read_ring(output):
    rows = [
        re.fullmatch(r"Stack Ring (Speed|Configuration|Protocol)\s*:\s*(\S.*)", line)
        for line in stack_lines(output)
    ]
    values = [row[2] for row in rows if row and row[1] == "Configuration"]

    if not all(rows) or values not in (["Full"], ["Half"]):
        raise Unreadable("not readable")

    return values[0]


# What a single switch prints for neighbors and ring is not
# known, so those two are only read on a stack.
STACK_PARSERS = {
    STACK_PORTS: read_stack_ports,
    STACK_NEIGHBORS: read_neighbors,
    STACK_RING: read_ring,
}


PARSERS = {
    "show version": read_version,
    "show switch": read_switch,
    "show platform": read_platform,
    "show ip interface brief": read_interfaces,
    "show inventory": read_inventory,
}


# ---- Check one run on its own


def same_version(shown, expected):
    try:
        return normal_version(shown) in expected
    except Unreadable:
        return False


# The stack tables have to list both ports of every Ready
# member, and no switch that is not a member.
def check_stack_tables(parsed, side, findings):
    members = parsed.get("show switch", {})

    if not members:
        return

    for command in (STACK_PORTS, STACK_NEIGHBORS):
        if command not in parsed:
            continue

        ports = parsed[command]

        for number in sorted({port.split("/")[0] for port in ports}, key=int):
            if number not in members:
                findings.append(
                    f"{side}: {command}: switch {number} not in show switch"
                )

        for number, state in members.items():
            for port in (f"{number}/1", f"{number}/2"):
                if state == "Ready" and port not in ports:
                    findings.append(f"{side}: {command}: port {port} not listed")


# The commands of one run have to agree with each other,
# and use words this script knows.
def check_run(parsed, side, findings):
    versions, table = parsed.get("show version", (set(), {}))
    members = parsed.get("show switch", {})
    platform = parsed.get("show platform", {})

    # Every Ready member needs a version table row, and
    # every row needs to be a member.
    if table and members:
        ready = {n for n, state in members.items() if state == "Ready"}

        if not ready <= set(table) <= set(members):
            findings.append(f"{side}: version table does not match show switch")

    for number, (_, _, shown, _) in platform.items():
        expected = {table[number][0]} if number in table else versions

        if versions and not same_version(shown, expected):
            findings.append(
                f"{side}: show platform: switch {number} Sw Ver {shown} "
                "does not match show version"
            )

    states = [("show switch", n, state) for n, state in members.items()]
    states += [("show platform", n, row[3]) for n, row in platform.items()]

    for command, number, state in states:
        if state is not None and state not in SWITCH_STATES:
            findings.append(
                f"{side}: {command}: switch {number} state not recognized: {state}"
            )

    interfaces = parsed.get("show ip interface brief", {})

    for name, (status, protocol) in interfaces.items():
        if status not in INTERFACE_STATUS or protocol not in INTERFACE_PROTOCOL:
            findings.append(
                f"{side}: Interface {name}: status not recognized: {status}/{protocol}"
            )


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

    def parse(command, parser):
        try:
            parsed[command] = parser(get_section(text, command))
        except Unreadable as problem:
            findings.append(f"{side}: {command}: {problem}")

    for command, parser in PARSERS.items():
        parse(command, parser)

    stacked = len(parsed.get("show switch", {})) > 1

    for command, parser in STACK_PARSERS.items():
        if stacked or command == STACK_PORTS:
            parse(command, parser)

    check_run(parsed, side, findings)
    check_stack_tables(parsed, side, findings)

    # A single switch has no stack cables to compare.
    if not stacked:
        parsed.pop(STACK_PORTS, None)

    return parsed


# ---- Compare the two runs of one switch


def version_key(version):
    *numbers, suffix = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)([a-z]?)", version).groups()

    return (*map(int, numbers), suffix)


# An upgrade has to leave every member on a higher version
# than any member had before.
def compare_versions(before, after, findings, notes):
    old = " and ".join(sorted(before[0]))
    new = " and ".join(sorted(after[0]))

    if old != new:
        notes.append(f"Version changed: {old} -> {new}")

    if min(map(version_key, after[0])) <= max(map(version_key, before[0])):
        findings.append(f"Version not higher after: {old} -> {new}")

    for number, (_, mode) in after[1].items():
        if mode != "BUNDLE":
            continue

        old_mode = before[1].get(number, (None, "absent"))[1]

        if old_mode == "BUNDLE":
            notes.append(f"Switch {number} in BUNDLE mode in both runs")
        else:
            findings.append(f"Boot mode switch {number}: {old_mode} -> {mode}")


def compare_members(before, after, findings, notes):
    for number in sorted(set(before) | set(after), key=int):
        old = before.get(number, "absent")
        new = after.get(number, "absent")

        if new == "absent":
            findings.append(f"Stack member lost: {number} (was {old})")
        elif old == "absent" or (new != "Ready" and new != old):
            findings.append(f"Stack member {number}: {old} -> {new}")
        elif new != "Ready":
            notes.append(f"Not Ready in both runs: {number} ({new})")


def compare_platform_state(number, old, new, findings, notes):
    # A state that is no longer shown cannot be compared,
    # whatever it was before.
    if new is None:
        if old is not None:
            findings.append(f"show platform: switch {number} state: {old} -> not shown")
    elif new != "Ready" and new != old:
        findings.append(
            f"show platform: switch {number} state: {old or 'not shown'} -> {new}"
        )
    elif new != "Ready":
        notes.append(f"show platform: not Ready in both runs: {number} ({new})")


def compare_platform(before, after, findings, notes):
    for number in sorted(set(before) | set(after), key=int):
        if number not in after:
            findings.append(f"show platform: switch {number} lost")
            continue

        if number not in before:
            findings.append(f"show platform: switch {number} added")
            old_state = None
        else:
            *old, old_state = before[number]
            new = after[number]

            # Model and serial number. Sw Ver is expected to
            # change and is checked against show version.
            if old[:2] != list(new[:2]):
                findings.append(
                    f"show platform: switch {number}: "
                    f"{' '.join(old[:2])} -> {' '.join(new[:2])}"
                )

        compare_platform_state(number, old_state, after[number][3], findings, notes)

    notes.append("show platform lists no module state: module state not checked")


# Only an interface that was up can get worse. One that
# is new may mean the before list was cut short.
def compare_interfaces(before, after, findings, notes):
    for name, (status, protocol) in after.items():
        if name not in before:
            findings.append(f"Interface {name}: absent -> {status}/{protocol}")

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


# As for stack members: a new fault is worse, and one that
# was there before is noted.
def compare_stack_ports(command, before, after, findings, notes):
    def order(port):
        return [int(n) for n in port.split("/")]

    for port in sorted(set(before) | set(after), key=order):
        if port not in after:
            findings.append(f"{command}: port {port} no longer listed")
            continue

        old = before.get(port)
        new = after[port]

        if set(new) - set(old or ()):
            was = "not listed" if old is None else ", ".join(old) or "OK"
            findings.append(f"{command}: port {port}: {was} -> {', '.join(new)}")
        elif new:
            notes.append(f"{command}: port {port} bad in both runs: {', '.join(new)}")


def compare_ring(before, after, findings, notes):
    if after == "Full":
        return

    if before == after:
        notes.append(f"Stack ring configuration {after} in both runs")
    else:
        findings.append(f"Stack ring configuration: {before} -> {after}")


COMPARERS = {
    "show version": compare_versions,
    "show switch": compare_members,
    "show platform": compare_platform,
    "show ip interface brief": compare_interfaces,
    "show inventory": compare_inventory,
    STACK_PORTS: functools.partial(compare_stack_ports, STACK_PORTS),
    STACK_NEIGHBORS: functools.partial(compare_stack_ports, STACK_NEIGHBORS),
    STACK_RING: compare_ring,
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

    return {
        "Hostname": hostname,
        "Before Version": old,
        "After Version": new,
        "Result": "REVIEW" if findings else "NOTHING WORSE",
        "Findings": "; ".join(findings),
        "Notes": "; ".join(notes),
    }


# ---- Compare every switch


# Returns (line number, hostname, ip) for each row of
# devices.csv. A file that may have lost or merged rows is
# refused as a whole.
def read_devices(file):
    if not file.is_file():
        return []

    devices = []

    try:
        with file.open(newline="", encoding="utf-8-sig") as f:
            # strict=True makes a quote that never closes an error.
            # Raw rows, because a dict drops all but the last
            # value of a repeated column name.
            reader = csv.reader(f, strict=True)
            columns = next(reader, [])

            # Such a name or value has swallowed other rows.
            if any("\n" in name or "\r" in name for name in columns):
                raise csv.Error("a column name spans lines")

            missing = [name for name in ("hostname", "ip") if name not in columns]

            if columns and missing:
                raise csv.Error(f"missing column(s): {', '.join(missing)}")

            for cells in reader:
                if not cells:
                    continue

                where = f"line {reader.line_num}:"

                if any("\n" in cell or "\r" in cell for cell in cells):
                    raise csv.Error(
                        f"{where} a value spans lines. This is refused in every "
                        "column, free text too, although the collector accepts "
                        "it, because it can hide rows. Put the value on one line."
                    )

                if len(cells) > len(columns):
                    raise csv.Error(f"{where} more fields than the header has columns")

                # A short row has blanks in its last columns.
                cells += [""] * (len(columns) - len(cells))
                row = dict(zip(columns, cells))
                devices.append((reader.line_num, row["hostname"], row["ip"]))

    except csv.Error as error:
        raise csv.Error(f"cannot read devices.csv: {error}") from error

    return devices


# One spelling for each address, to find repeats.
def address_key(ip):
    text = ip.strip()

    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()

    # 192.0.002.10 is 192.0.2.10. ipaddress refuses the zeros.
    text = re.sub(
        r"(?<![^:])(?:\d{1,3}\.){3}\d{1,3}$",
        lambda match: ".".join(str(int(n)) for n in match[0].split(".")),
        text.rstrip("."),
    )

    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return text.casefold()

    # ::ffff:192.0.2.10 reaches the same switch as 192.0.2.10.
    return str(getattr(address, "ipv4_mapped", None) or address)


def blank_label(line):
    return f"(blank hostname, line {line})"


# Only one switch answers at an ip, so rows that share one
# cannot all have been contacted. Returns {row label: finding}.
def shared_addresses(devices):
    users = {}

    for line, name, ip in devices:
        address = address_key(ip)

        if address:
            label = name if name.strip() else blank_label(line)
            users.setdefault(address, []).append(label)

    return {
        label: "devices.csv rows share one ip: " + ", ".join(labels)
        for labels in users.values()
        if len(labels) > 1
        for label in labels
    }


def compare_folders(before, after, devices):
    old = {file.stem: file for file in before.glob("*.txt")}
    new = {file.stem: file for file in after.glob("*.txt")}
    inventory = [name for _, name, _ in devices if name.strip()]
    same_address = shared_addresses(devices)

    # Every row in devices.csv is listed, so a switch that
    # neither run collected is not forgotten.
    hostnames = list(dict.fromkeys(inventory))
    hostnames += sorted((set(old) | set(new)) - set(hostnames))

    # Names that differ only in case can be one output file,
    # which cannot vouch for any of them. The collector keeps
    # surrounding spaces in the file name, so such names get
    # separate files. They are flagged too, as a likely
    # repeat of one switch.
    same_file = {}

    for name in inventory:
        same_file.setdefault(name.strip().casefold(), []).append(name)

    rows = []

    for hostname in hostnames:
        row = compare_switch(hostname, old.get(hostname), new.get(hostname))
        problems = []

        if not inventory:
            problems.append("devices.csv not found or has no hostnames")
        elif hostname not in inventory:
            problems.append("Not listed in devices.csv")

        sharing = same_file.get(hostname.strip().casefold(), [])

        if hostname in inventory and len(sharing) > 1:
            problems.append(
                "devices.csv rows share one output file: " + ", ".join(sharing)
            )

        if hostname in inventory and hostname in same_address:
            problems.append(same_address[hostname])

        if problems:
            row["Findings"] = "; ".join(filter(None, [row["Findings"], *problems]))
            row["Result"] = "REVIEW"

        rows.append(row)

    # A row without a hostname cannot be collected. It is still
    # listed, so a switch is not silently left out.
    for line, name, _ in devices:
        if name.strip():
            continue

        label = blank_label(line)
        findings = [f"Blank hostname in devices.csv line {line}"]

        if label in same_address:
            findings.append(same_address[label])

        rows.append(
            {
                "Hostname": label,
                "Before Version": "Unknown",
                "After Version": "Unknown",
                "Result": "REVIEW",
                "Findings": "; ".join(findings),
                "Notes": "",
            }
        )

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


def latest_runs():
    return sorted(
        folder
        for folder in OUTPUT.glob("*")
        if folder.is_dir() and re.fullmatch(RUN_NAME, folder.name)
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

    if args.before.samefile(args.after):
        parser.error("--before and --after are the same folder")

    # Swapped runs would report every loss as a gain.
    names = [folder.resolve().name for folder in (args.before, args.after)]

    if not all(re.fullmatch(RUN_NAME, n) for n in names) or names[0] >= names[1]:
        parser.error(
            "--before must be older than --after, "
            "going by run folder names (YYYYMMDD_HHMMSS)"
        )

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
        print(
            "Exit 0 means nothing worse only in what was checked: version, boot "
            "mode,\nstack members, stack ports, neighbors and ring, show platform, "
            "interfaces\nand inventory."
        )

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
