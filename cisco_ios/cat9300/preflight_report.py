# ==================================================
# CISCO UPGRADE PREFLIGHT SUMMARY
# Reads existing Netmiko output files.
# Does not connect to switches or change configs.
# ==================================================

import csv
import ipaddress
import os
import re
import sys
import textwrap
from pathlib import Path

BASE = Path(__file__).resolve().parent
OUTPUT = BASE / "outputs"
REPORT = OUTPUT / "preflight_summary.csv"

TARGET_VERSION = "17.15.6"

# Least free space on each flash: 1 GB.
MIN_FREE_BYTES = 1_000_000_000

# Remove the last report first. If this run fails, no old
# result is left behind to be read as current.
REPORT.unlink(missing_ok=True)

# Text the CLI prints when it rejects a command.
# A hyphen after the first word is a syslog message
# (%FACILITY-SEVERITY-NAME), which is not an error here.
CLI_ERROR = re.compile(
    r"(?im)^\s*(?:%%?(?:\s+\S|(?:Invalid|Incomplete|Ambiguous|"
    r"Unknown|Error|Authorization|Command\s+rejected|"
    r"Non-recognized)(?![\w-]))|Command authorization failed)"
)

# The heading the collector writes above each command.
HEADING = r"^={60}\nCOMMAND:[ \t]*"
HEADING_END = r"[ \t]*\n={60}$"

# ---- Find the latest collection run

# The collector names each run folder YYYYMMDD_HHMMSS,
# so sorting by name is sorting by time.
runs = sorted(
    folder for folder in OUTPUT.glob("*")
    if folder.is_dir() and
    re.fullmatch(r"\d{8}_\d{6}", folder.name)
)

run = runs[-1] if runs else None

collected = (
    {file.stem: file for file in run.glob("*.txt")}
    if run else {}
)

# ---- Load the switch and command lists

# Without devices.csv we cannot tell which switches
# are missing, so nothing is allowed to pass.
inventory_file = BASE / "devices.csv"
inventory = None

# Line numbers of rows that have no hostname.
blank_lines = []

# The rows that use each ip.
same_address = {}


def address_key(ip):
    """One spelling for each address, to find repeats."""

    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        return ip.strip().rstrip(".").casefold()


if inventory_file.is_file():
    try:
        with inventory_file.open(
            newline="", encoding="utf-8-sig"
        ) as f:
            # strict=True makes an unclosed quote an error.
            reader = csv.DictReader(f, strict=True)
            inventory = []

            # Such a name has swallowed switch rows.
            if any("\n" in n or "\r" in n for n in reader.fieldnames or []):
                sys.exit(
                    "ERROR: devices.csv: a column name spans lines; "
                    "look for an unclosed quote."
                )

            for row in reader:
                values = [*row.values(), *row.get(None, [])]

                # Such a value has swallowed other rows.
                if any(
                    "\n" in v or "\r" in v
                    for v in values
                    if isinstance(v, str)
                ):
                    sys.exit(
                        f"ERROR: devices.csv line {reader.line_num}: "
                        "a value spans lines; look for an "
                        "unclosed quote."
                    )

                name = row.get("hostname") or ""

                if name.strip():
                    inventory.append(name)
                    label = name
                else:
                    blank_lines.append(reader.line_num)
                    label = f"(blank hostname, line {reader.line_num})"

                address = address_key(row.get("ip") or "")

                if address:
                    same_address.setdefault(address, []).append(label)

    except csv.Error as error:
        sys.exit(f"ERROR: cannot read devices.csv: {error}")

# Same rules as the collector: skip blanks and # lines.
commands_file = BASE / "commands.txt"
commands = []

if commands_file.is_file():
    commands = [
        line.strip()
        for line in commands_file.read_text(
            encoding="utf-8-sig", errors="replace"
        ).splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]

# ---- Extract collected command output

# Returns None when the command is not in the file.
def get_command(text, command):
    pattern = (
        r"(?im)" + HEADING +
        re.escape(command) +
        HEADING_END
    )

    match = re.search(pattern, text)

    if not match:
        return None

    remainder = text[match.end():]

    # Stop at the next command heading. A line of output
    # that starts with "Command:" is not a heading.
    next_command = re.search(
        r"(?im)" + HEADING + r".*" + HEADING_END,
        remainder
    )

    if next_command:
        return remainder[:next_command.start()]

    return remainder

# ---- Read versions, stack rows and the version table

# 17.15.06 and 17.15.6 are the same version.
# Returns None when the text is not a version we can read.
def parse_version(version):
    match = re.fullmatch(
        r"(\d+)\.(\d+)\.(\d+)([A-Za-z]?)", version
    )

    if not match:
        return None

    *numbers, suffix = match.groups()

    return (*map(int, numbers), suffix.lower())

# Every numbered line in "show switch" is a stack member.
# A row we cannot read is never counted as Ready.
def get_members(switch_output):
    members = []

    for number, rest in re.findall(
        r"(?m)^[ \t]*\*?[ \t]*(\d+)[ \t]+(.*)$",
        switch_output
    ):
        # Role, MAC, priority, optional H/W version, state.
        match = re.match(
            r"\S+\s+(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
            r"\s+\d+\s+(?:[VP]?\d[\w.]*\s+)?(.*)",
            rest
        )

        state = match.group(1).strip() if match else ""

        members.append((int(number), state or "unreadable"))

    return members

# Rows of the member table at the end of "show version".
# A row we cannot read is returned as None.
def get_version_table(version_output):
    header = re.search(
        r"(?m)^Switch\s+Ports\s+Model\s+SW Version.*\n"
        r"[- \t]+\n",
        version_output
    )

    if not header:
        return []

    table = []

    for line in version_output[header.end():].splitlines():

        # A blank line ends the table.
        if not line.strip():
            break

        match = re.match(
            r"\s*\*?\s*(\d+)\s+\d+\s+\S+\s+(\S+)\s+"
            r"\S+\s+(INSTALL|BUNDLE)\s*$",
            line
        )

        table.append(
            (int(match[1]), match[2], match[3])
            if match else None
        )

    return table

# ---- Check that boot and install state are ready

# Each check takes the command output and the stack member
# numbers. Anything it cannot read is an issue. Notes are
# listed in the report but do not change the status.

# A log message that arrived while a command was running,
# with any stamp in front of it. It can start in the middle
# of a line, so only the message is removed.
#
# Every repeat is limited or starts only at the first digit
# of a number, so a long line is searched in linear time.
# Except before a month, a sequence number has six or more
# digits, so the 2 of "flash-2:" is not taken for one.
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

# "show install summary" lines, with single spaces.
INSTALL_GROUP = re.compile(
    r"\[ Switch((?: \d+)+) \] Installed Package\(s\) Information:"
)
INSTALL_COLUMNS = "Type St Filename/Version"
INSTALL_ROW = re.compile(r"([A-Z]+) ([IUCD]) \S+")

# Lines that say nothing about the packages: blank, rules,
# the legend, the command echo and the prompt.
INSTALL_FILLER = re.compile(
    r"-*|State \(St\): I - Inactive, U - Activated & Uncommitted,|"
    r"C - Activated & Committed, D - Deactivated & Uncommitted|"
    r"(?:\S+[#>])? ?(?:show install summary)?"
)


def check_install(output, numbers):
    groups = []
    timers = []
    known = True

    for line in output.splitlines():
        line = " ".join(SYSLOG.sub("", line).split())

        if INSTALL_FILLER.fullmatch(line):
            continue

        group = INSTALL_GROUP.fullmatch(line)
        row = INSTALL_ROW.fullmatch(line)

        if group:
            groups.append({
                "switches": [int(n) for n in group[1].split()],
                "columns": False,
                "rows": []
            })
        elif line.startswith("Auto abort timer:"):
            timers.append(line)
        elif line == INSTALL_COLUMNS and groups:
            groups[-1]["columns"] = True
        elif row and groups and groups[-1]["columns"]:
            groups[-1]["rows"].append(row.groups())
        else:
            known = False

    issues = []
    notes = []

    if not known or not groups:
        issues.append("show install summary layout not recognised")

    states = {state for group in groups for _, state in group["rows"]}

    if states & {"U", "D"}:
        issues.append("Install has uncommitted or deactivated packages")

    # Every member needs a group, and every group an image
    # that is committed.
    listed = set()
    uncommitted = set()

    for group in groups:
        listed.update(group["switches"])

        if ("IMG", "C") not in group["rows"]:
            uncommitted.update(group["switches"])

    uncommitted.update(set(numbers) - listed)

    if uncommitted:
        issues.append(
            "No committed image for switch " +
            " ".join(map(str, sorted(uncommitted)))
        )

    if set(timers) != {"Auto abort timer: inactive"}:
        issues.append("Auto abort timer is not shown as inactive")

    if "I" in states:
        notes.append("Note: inactive package listed")

    return issues, notes


BOOT_FILE = r"(?:boot)?flash:packages\.conf;?"


def check_boot_lines(lines, prefix, where):
    """Check the BOOT and manual boot lines of one switch."""

    boot = [
        line for line in lines
        if line.startswith(prefix + "BOOT variable")
    ]
    manual = [
        line for line in lines
        if line.startswith((
            prefix + "Manual Boot", prefix + "MANUAL_BOOT"
        ))
    ]
    issues = []

    if not boot or not all(
        re.fullmatch(prefix + r"BOOT variable = " + BOOT_FILE, line)
        for line in boot
    ):
        issues.append(f"BOOT variable is not packages.conf on {where}")

    if not manual or not all(
        re.fullmatch(
            prefix + r"(?:Manual Boot|MANUAL_BOOT variable) = no", line
        )
        for line in manual
    ):
        issues.append(f"Manual boot is not 'no' on {where}")

    return issues


def check_boot(output, numbers):
    lines = [" ".join(line.split()) for line in output.splitlines()]

    # A file name on a line of its own is the rest of a
    # BOOT variable that wrapped.
    wrapped = any(re.fullmatch(r"[\w-]+:\S*", line) for line in lines)

    # A stack prints one block under each "Switch N" line.
    blocks = {}
    preamble = []
    block = preamble

    for line in lines:
        header = re.fullmatch(r"Switch (\d+)", line)

        if header:
            block = blocks.setdefault(int(header[1]), [])
        else:
            block.append(line)

    sections = ("Current Boot Variables:", "Boot Variables on next reload:")
    issues = []

    if blocks:
        readable = not any("BOOT" in line for line in preamble)

        for number, block in sorted(blocks.items()):
            issues += check_boot_lines(block, "", f"switch {number}")

            # Both sections must have their own BOOT line.
            section = None
            found = set()

            for line in block:
                if line in sections:
                    section = line
                elif line.startswith("BOOT variable"):
                    found.add(section)

            if not found.issuperset(sections):
                issues.append(
                    "BOOT variable not shown both current and on "
                    f"next reload on switch {number}"
                )

        for number in sorted(set(numbers) - set(blocks)):
            issues.append(f"show boot has no block for switch {number}")

    else:
        # No blocks: one list, then maybe one for the standby.
        readable = (
            any(line.startswith("BOOT variable") for line in lines)
            and not any(line in sections for line in lines)
        )

        if readable:
            issues += check_boot_lines(lines, "", "the active switch")

        standby = any(line.startswith("Standby ") for line in lines)

        if standby:
            issues += check_boot_lines(
                lines, "Standby ", "the standby switch"
            )

        # Other members have no lines here, so cannot be seen.
        covered = 2 if standby else 1

        if readable and len(numbers) > covered:
            issues.append(
                f"show boot covers only {covered} of "
                f"{len(numbers)} stack members"
            )

    if wrapped or not readable:
        issues.append("show boot not readable")

    return issues, []


# flash:, bootflash:, flash-2:, stby-flash: and so on.
FLASH_NAME = r"(?:stby-)?(?:boot)?flash(?:-\d+)?:"


def check_free_space(output, numbers):
    header = re.search(
        r"(?m)^\s*Size\(b\)\s+Free\(b\)\s+Type\s+Flags\s+Prefixes\s*$",
        output
    )
    readable = bool(header)
    listed = []
    issues = []

    for line in output.splitlines():
        line, cut = SYSLOG.subn("", line)

        # A disk row cut off before any name cannot be placed.
        if (
            cut and ":" not in line
            and re.match(r"\*?\s*\d+\s+\d+\s+disk\b", line.strip())
        ):
            readable = False

        if not re.search(r"(?<![\w-])" + FLASH_NAME, line):
            continue

        row = re.fullmatch(
            r"\*?\s*\d+\s+(\d+)\s+disk\s+\S+\s+(.+)", line.strip()
        )

        if not row:
            readable = False
            continue

        names = [
            name for name in row[2].split()
            if re.fullmatch(FLASH_NAME, name)
        ]
        listed += names

        if int(row[1]) < MIN_FREE_BYTES:
            issues.append(
                f"Less than 1 GB free on {' '.join(names)} "
                f"({row[1]} bytes)"
            )

    if not readable or not listed:
        issues.append("Free flash space not readable")

    notes = []

    # In a stack, flash-N: is the flash of switch N.
    numbered = {
        int(match[1])
        for match in (re.fullmatch(r"flash-(\d+):", n) for n in listed)
        if match
    }

    if len(numbers) > 1 and listed:
        if numbered:
            for number in sorted(set(numbers) - numbered):
                issues.append(
                    f"show file systems has no flash for switch {number}"
                )
        else:
            notes.append(
                "Note: free space checked only on the flash listed "
                f"({' '.join(listed)}); stack members cannot be told apart"
            )

    return issues, notes


# ---- Check the stack ports, neighbors and ring

# The column headings of "show switch stack-ports summary",
# for each known layout, in lower case with single spaces.
# Columns in any other order are not read.
STACK_PORT_HEADERS = (
    # Headings on two lines.
    (
        "sw#/port# port neighbor cable link link sync #changes in "
        "status length ok active ok to linkok loopback"
    ),
    # Headings on one line.
    (
        "sw#/port# port status neighbor cable length link ok link active "
        "sync ok #changes to linkok in loopback"
    ),
)

# Port, status, neighbor, cable length, Link OK, Link Active,
# Sync OK, changes to LinkOK, In Loopback.
STACK_PORT_ROW = re.compile(
    r"(\d+)/([12])\s+(OK|Down|Absent)\s+(None|\d+)\s+"
    r"(?:No cable|Unknown|\d+(?:\.\d+)? ?c?m)\s+"
    r"(Yes|No)\s+(Yes|No)\s+(Yes|No)\s+\d+\s+(Yes|No)"
)


def stack_lines(output):
    """Lines without log messages, blank lines and rules."""

    lines = [SYSLOG.sub("", line).strip() for line in output.splitlines()]

    return [line for line in lines if not re.fullmatch(r"[- \t]*", line)]


def check_listed(command, listed, numbers):
    """Every switch in a stack table has to be a stack member."""

    return [
        f"{command}: switch {number} not in show switch"
        for number in sorted(set(listed) - set(numbers))
    ]


# Returns {(switch, port): row}, or None when the table
# cannot be read.
def read_stack_ports(output):
    lines = stack_lines(output)
    start = next(
        (i for i, line in enumerate(lines) if re.match(r"\d+/", line)),
        len(lines)
    )
    header = " ".join(" ".join(lines[:start]).split()).lower()
    rows = [STACK_PORT_ROW.fullmatch(line) for line in lines[start:]]
    ports = {(int(row[1]), int(row[2])): row for row in rows if row}

    # A row that cannot be read, or a port listed twice,
    # leaves fewer ports than rows.
    if header not in STACK_PORT_HEADERS or not rows or len(ports) != len(rows):
        return None

    return ports


# A single switch has no stack cables, so only the layout of
# its table is checked, not the values.
def check_stack_ports(output, numbers):
    command = "show switch stack-ports summary"
    ports = read_stack_ports(output)

    if ports is None:
        return [f"{command} not readable"], []

    if not numbers:
        return [], []

    issues = check_listed(command, [number for number, _ in ports], numbers)

    for number in sorted(set(numbers)):
        for port in (1, 2):
            row = ports.get((number, port))

            if not row:
                issues.append(f"Stack port {number}/{port} not listed")
                continue

            status, neighbor, link, active, sync, loopback = row.groups()[2:]
            faults = [
                fault for bad, fault in (
                    (status != "OK", f"status {status}"),
                    (neighbor == "None", "neighbor None"),
                    (link == "No", "Link OK No"),
                    (active == "No", "Link Active No"),
                    (sync == "No", "Sync OK No"),
                    (loopback == "Yes", "In Loopback Yes"),
                )
                if bad
            ]

            if faults and len(set(numbers)) > 1:
                issues.append(
                    f"Stack port {number}/{port}: {', '.join(faults)}"
                )

    return issues, []


# What a single switch prints for the next two commands is
# not known, so they are only checked on a stack.
def check_neighbors(output, numbers):
    if len(set(numbers)) < 2:
        return [], []

    command = "show switch neighbors"
    lines = stack_lines(output)
    header = "".join(lines[:1]).replace(" ", "").lower()
    rows = [
        re.fullmatch(r"(\d+)\s+(None|\d+)\s+(None|\d+)", line)
        for line in lines[1:]
    ]
    switches = {int(row[1]): row.groups()[1:] for row in rows if row}

    if header != "switch#port1port2" or not rows or len(switches) != len(rows):
        return [f"{command} not readable"], []

    issues = check_listed(command, switches, numbers)

    for number in sorted(set(numbers)):
        if number not in switches:
            issues.append(f"{command}: no row for switch {number}")
            continue

        for port, neighbor in enumerate(switches[number], 1):
            if neighbor == "None":
                issues.append(
                    f"Stack port {number}/{port}: neighbor None in {command}"
                )

    return issues, []


# Returns the ring configuration, or None when the output
# cannot be read.
def read_ring(output):
    rows = [
        re.fullmatch(
            r"Stack Ring (Speed|Configuration|Protocol)\s*:\s*(\S.*)", line
        )
        for line in stack_lines(output)
    ]
    values = [row[2] for row in rows if row and row[1] == "Configuration"]

    if not all(rows) or len(values) != 1:
        return None

    return values[0]


def check_ring(output, numbers):
    if len(set(numbers)) < 2:
        return [], []

    value = read_ring(output)

    if value is None:
        return ["show switch stack-ring speed not readable"], []

    if value != "Full":
        return [f"Stack ring configuration is {value}"], []

    return [], []


# ---- Check entropy, environment and interface counters

def spaced_lines(output):
    """stack_lines with single spaces."""

    return [" ".join(line.split()) for line in stack_lines(output)]


ENTROPY_HEADER = "# Entropy source Type Status Requests Entropy Bits"

# Number, source, type and status.
ENTROPY_ROW = re.compile(
    r"(\d{1,3}) (.{1,40}?) (Prim|Phy|NPhy) (.{1,40}?) "
    r"\d{1,19} \d{1,19}/\d{1,19}(?: \(\*\))?"
)

ENTROPY_SOURCES = ("CPU jitter", "ACT-2", "randfill", "getrandombytes")

# The last line that says something about the sources. Without
# it the output has been cut off. Target and collected bits.
ENTROPY_TOTAL = (
    r"Entropy target = (\d{1,19}) bits; "
    r"entropy actually collected = (\d{1,19}) bits"
)

# Every line that may follow the source rows.
ENTROPY_FOOTER = re.compile(
    r"Secure \(SEC-CRY-PRIM\) mode (?:disabled|enabled)|"
    r"\(\*\) - The entropy collected from NPhy sources was not counted|"
    r"as a part of achieving the entropy target|"
    r"Fresh entropy collected once every \d+ minutes|"
    # How long ago is not judged, so any wording is accepted.
    r"Entropy most recently collected .{1,60} ago|"
    r"-- Primary entropy source version [\d.]+ --|"
    r"Crypto Version:|IC2M \S+|CiscoSSL \S+|" + ENTROPY_TOTAL
)


# Returns the source rows that could be read, and whether the
# whole output could. A broken source must never pass, so one
# line that is not known makes the output unreadable.
def read_entropy(output):
    lines = spaced_lines(output)
    rows = map(ENTROPY_ROW.fullmatch, lines)
    sources = [row.groups() for row in rows if row]

    # A row that is not directly under the heading with the
    # others lands here, and is not a footer line.
    footer = lines[1 + len(sources):]
    readable = (
        lines[:1] == [ENTROPY_HEADER]
        and bool(sources)
        # Numbered from 1, so no row is missing or repeated.
        and [int(row[0]) for row in sources]
        == list(range(1, len(sources) + 1))
        and all(ENTROPY_FOOTER.fullmatch(line) for line in footer)
        and any(re.fullmatch(ENTROPY_TOTAL, line) for line in footer)
    )

    return sources, readable


def check_entropy(output, numbers):
    sources, readable = read_entropy(output)
    issues = [
        f"Entropy source {name}: status {status}"
        for _, name, _, status in sources
        if status != "Working"
    ]

    lines = spaced_lines(output)

    # Without the heading there is no list to be missing from.
    if ENTROPY_HEADER in lines:
        listed = {name for _, name, _, _ in sources}
        issues += [
            f"Entropy source {name}: not listed"
            for name in ENTROPY_SOURCES
            if name not in listed
        ]

    for total in filter(None, map(re.compile(ENTROPY_TOTAL).fullmatch, lines)):
        target, collected = map(int, total.groups())

        if collected < target:
            issues.append(
                f"Entropy collected {collected} bits is below "
                f"target {target} bits"
            )

    if not readable:
        issues.append("show crypto entropy status not readable")

    return issues, []


POWER_HEADER = "SW PID Serial# Status Sys Pwr PoE Pwr Watts"
FAN_HEADER = "Switch FAN Speed State Airflow direction"
SENSOR_HEADER = r"Sensor Location State Reading(?: .*)?"

# PID, serial, status, system power, PoE power and watts.
POWER_ROW = re.compile(
    r"(\S+) (\S+) (.{1,40}?) (\S+) (\S+) (\d{1,6})"
)
FAN_ROW = re.compile(
    r"(\d{1,3}) (\d{1,3}) (\d{1,6}) (.{1,40}?) "
    r"(Front to Back|Back to Front|N/A)"
)
# Name, switch, state and degrees.
TEMPERATURE_ROW = re.compile(
    r"SYSTEM (\S+) (\d{1,3}) (.{1,40}?) (-?\d{1,4}) Celsius "
    r"(?:-?\d{1,4} ?- ?-?\d{1,4}|na)"
)
SYSTEM_SENSORS = ("INLET", "OUTLET", "HOTSPOT")

# The other lines known in the sensor list. The state has no
# digits, so a row joined to the next one does not match.
OTHER_SENSOR_LINE = re.compile(
    r"Sensor List: ?Environmental Monitoring|"
    r"PS\d(?: [A-Za-z]{1,10}){1,2} \d{1,3} [A-Za-z ]{1,20}? "
    r"-?\d{1,7} [A-Za-z]{1,7} (?:-?\d{1,4} ?- ?-?\d{1,4}|na)"
)


# Rows are found by how they start, wherever they are, so a
# blank line or log message cannot hide the rows after it.
# The sensor list runs from its heading to the fan or power
# heading. A line in it that is not known may be a damaged
# SYSTEM row. The values of the PS1 and PS2 rows are not read.
def read_environment(output):
    lines = spaced_lines(output)
    power = []
    fans = []
    temperatures = []
    bad = set()
    sensor_list = False

    for line in lines:
        if re.fullmatch(SENSOR_HEADER, line):
            sensor_list = True
            continue

        if line in (FAN_HEADER, POWER_HEADER):
            sensor_list = False
            continue

        slot = re.match(r"(\d{1,3})([A-Z])\b ?(.*)", line)

        if slot and slot[2] in "AB":
            rest = slot[3]
            row = POWER_ROW.fullmatch(rest)
            power.append((
                int(slot[1]),
                slot[2],
                "Not Present" if rest == "Not Present"
                else row.groups() if row else None
            ))
        elif slot:
            bad.add("power")
        elif line[:1].isdigit():
            row = FAN_ROW.fullmatch(line)

            if row:
                fans.append((int(row[1]), int(row[2]), *row.groups()[2:]))
            else:
                bad.add("fan")
        elif line.startswith("SYSTEM"):
            row = TEMPERATURE_ROW.fullmatch(line)

            if row:
                temperatures.append(
                    (int(row[2]), row[1], row[3], row[4])
                )
            else:
                bad.add("temperature")
        elif sensor_list and not OTHER_SENSOR_LINE.fullmatch(line):
            bad.add("temperature")

    headed = {
        section
        for section, header in (
            ("power", re.escape(POWER_HEADER)),
            ("fan", re.escape(FAN_HEADER)),
            ("temperature", SENSOR_HEADER),
        )
        if any(re.fullmatch(header, line) for line in lines)
    }

    return power, fans, temperatures, headed, bad


def check_environment(output, numbers):
    command = "show environment all"
    power, fans, temperatures, headed, bad = read_environment(output)
    members = sorted(set(numbers))
    issues = [
        f"{command}: {title} not readable"
        for section, title in (
            ("power", "power supply table"),
            ("fan", "fan table"),
            ("temperature", "temperature sensors"),
        )
        if section not in headed or section in bad
    ]

    for number, slot, row in power:
        # With no members read, every supply is judged.
        if members and number not in members:
            continue

        if row is None:
            fault = "row not readable"
        elif row == "Not Present":
            fault = row
        else:
            status, system, poe = row[2:5]
            fault = ", ".join(
                f"{name} {value}"
                for name, value, good in (
                    ("Status", status, ("OK",)),
                    ("Sys Pwr", system, ("Good",)),
                    ("PoE Pwr", poe, ("Good", "n/a", "N/A")),
                )
                if value not in good
            )

        if fault:
            issues.append(f"Power supply {number}{slot}: {fault}")

    issues += [
        f"Fan {number}/{fan}: State {state}"
        for number, fan, _, state, _ in fans
        if state != "OK"
    ]
    issues += [
        f"Temperature {number} {name}: State {state}"
        for number, name, state, _ in temperatures
        if state != "GREEN"
    ]

    # Every member needs both slots, a fan and the sensors.
    slots = {(number, slot) for number, slot, _ in power}

    for number in members:
        if "power" in headed:
            issues += [
                f"Power supply {number}{slot}: not listed"
                for slot in "AB"
                if (number, slot) not in slots
            ]

        if "fan" in headed and number not in {row[0] for row in fans}:
            issues.append(f"{command}: no fan listed for switch {number}")

        listed = {name for member, name, _, _ in temperatures
                  if member == number}
        missing = [name for name in SYSTEM_SENSORS if name not in listed]

        if "temperature" in headed and missing:
            issues.append(
                f"{command}: no SYSTEM {', '.join(missing)} temperature "
                f"sensor for switch {number}"
            )

    return issues, []


# Every counter of the three tables.
ERROR_COUNTERS = {
    "Align-Err", "FCS-Err", "Xmit-Err", "Rcv-Err", "UnderSize",
    "OutDiscards", "Single-Col", "Multi-Col", "Late-Col",
    "Excess-Col", "Carri-Sen", "Runts", "OverSize"
}


# Notes only. The values are for the operator to judge.
def check_counters(output, numbers):
    columns = []
    tables = []
    seen = []
    nonzero = {}
    readable = True

    for line in spaced_lines(output):
        name, *values = line.split()

        if name == "Port":
            columns = values
            seen += values
            tables.append([])
        elif (
            re.fullmatch(r"[A-Za-z-]+\d+(?:/\d+)*", name)
            and columns
            and len(values) == len(columns)
            and all(re.fullmatch(r"\d{1,20}", value) for value in values)
        ):
            tables[-1].append(name)

            for column, value in zip(columns, values):
                if value.strip("0"):
                    nonzero.setdefault(name, []).append(f"{column} {value}")
        else:
            readable = False

    # Every counter once, and the same ports in every table,
    # so output that was cut off is not taken as complete.
    ports = set(tables[0]) if tables else set()

    if (
        not ports
        or len(seen) != len(set(seen))
        or not ERROR_COUNTERS <= set(seen)
        or any(
            len(table) != len(ports) or set(table) != ports
            for table in tables
        )
    ):
        readable = False

    notes = [
        f"Note: {port}: {', '.join(found)}"
        for port, found in nonzero.items()
    ]

    if not readable:
        notes.append("Note: show interfaces counters errors not readable")

    return [], notes


# ---- Facts shown on screen

# Facts are for the operator to read. They never add a
# finding or change a status, and anything that cannot be
# read is "Unknown". They are read only from the commands
# named here, never from the configs.

UPTIME_PART = r"\d{1,4} (?:year|week|day|hour|minute)s?"
UPTIME = UPTIME_PART + r"(?:, " + UPTIME_PART + r"){0,4}"

MAC = r"(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"


def one_value(lines, pattern):
    """The value of the lines that match, if they all agree."""

    matches = (re.fullmatch(pattern, line) for line in lines)
    values = {match[1] for match in matches if match}

    return values.pop() if len(values) == 1 else "Unknown"


def unique(pairs):
    """A dict without the keys that have two different values."""

    found = {}

    for key, value in pairs:
        found.setdefault(key, set()).add(value)

    return {
        key: values.pop()
        for key, values in found.items()
        if len(values) == 1
    }


def read_roles(output):
    """{switch number: role} from "show switch"."""

    matches = (
        re.match(r"\*?[ \t]*(\d{1,3})[ \t]+(\S+)\s+" + MAC + r"\s", line)
        for line in stack_lines(output)
    )

    return unique((int(m[1]), m[2]) for m in matches if m)


def read_hardware(output):
    """{switch number: (model, serial)} from "show platform"."""

    lines = stack_lines(output)
    header = (
        r"Switch\s+Ports\s+Model\s+Serial No\.\s+MAC address\s+"
        r"Hw Ver\.\s+Sw Ver\."
    )
    start = next(
        (i for i, line in enumerate(lines) if re.fullmatch(header, line)),
        len(lines)
    )
    found = []

    for line in lines[start + 1:]:

        # Some releases print another table underneath.
        if line.startswith("Switch/Stack Mac"):
            break

        row = re.fullmatch(
            r"\*?[ \t]*(\d{1,3})\s+\d+\s+(\S+)\s+(\S+)\s+" + MAC +
            r"\s+\S+\s+\S+",
            line
        )

        if row:
            found.append((int(row[1]), (row[2], row[3])))

    return unique(found)


def read_free_flash(output):
    """{flash name: free bytes} from "show file systems"."""

    lines = stack_lines(output)

    if not any(
        re.fullmatch(r"Size\(b\)\s+Free\(b\)\s+Type\s+Flags\s+Prefixes", line)
        for line in lines
    ):
        return {}

    found = []

    for line in lines:
        row = re.fullmatch(
            r"\*?[ \t]*\d{1,19}\s+(\d{1,19})\s+disk\s+\S+\s+(.+)", line
        )

        if row:
            found += [
                (name, int(row[1]))
                for name in row[2].split()
                if re.fullmatch(FLASH_NAME, name)
            ]

    return unique(found)


def member_flash(free, number, members):
    """Free bytes on the flash of one member, or None."""

    if f"flash-{number}:" in free:
        return free[f"flash-{number}:"]

    # Only a single switch is sure to own an unnumbered flash.
    if [n for n, _ in members] != [number] or any(
        name.startswith("flash-") for name in free
    ):
        return None

    return free.get("flash:", free.get("bootflash:"))


# The same rules and words as read_interfaces and get_section
# in compare_runs.py. Log messages are not removed, so one in
# this table makes it unreadable.
INTERFACE_HEADER = (
    r"(?m)^Interface\s+IP-Address\s+OK\?\s+Method\s+Status\s+Protocol[ \t]*$"
)
INTERFACE_ROW = r"(\S+)\s+\S+\s+(?:YES|NO)\s+\S+\s+(\S.*?)\s+(\S+)\s*"
INTERFACE_STATUS = {"up", "down", "administratively down"}
INTERFACE_PROTOCOL = {"up", "down"}


def read_interfaces(text):
    """[(status, protocol)] of each interface, or None."""

    command = "show ip interface brief"
    heading = r"(?im)" + HEADING + re.escape(command) + HEADING_END

    # Missing, or collected twice.
    if len(re.findall(heading, text)) != 1:
        return None

    output = get_command(text, command)
    header = re.search(INTERFACE_HEADER, output)

    if not header or output[:header.start()].strip():
        return None

    rows = [
        re.fullmatch(INTERFACE_ROW, line)
        for line in output[header.end():].splitlines()
        if line.strip()
    ]

    # No rows, a row that cannot be read, or a name twice.
    if not rows or not all(rows) or len({row[1] for row in rows}) != len(rows):
        return None

    states = [(row[2], row[3]) for row in rows]

    if any(
        status not in INTERFACE_STATUS or protocol not in INTERFACE_PROTOCOL
        for status, protocol in states
    ):
        return None

    return states


def get_hardware_facts(text):
    """The entropy sources, power supplies, fans and temperatures."""

    sources, readable = read_entropy(
        get_command(text, "show crypto entropy status") or ""
    )
    facts = [
        f"Entropy source {number} {name}: {status} ({kind})"
        for number, name, kind, status in sources
    ] if readable else ["Entropy sources: Unknown"]

    power, fans, temperatures, headed, bad = read_environment(
        get_command(text, "show environment all") or ""
    )

    if "power" not in headed - bad or not power or any(
        row is None for _, _, row in power
    ):
        facts.append("Power supplies: Unknown")
    else:
        for number, slot, row in sorted(power, key=lambda p: p[:2]):
            if row != "Not Present":
                pid, serial, status, system, poe, watts = row
                row = (
                    f"Status {status}, Sys Pwr {system}, PoE Pwr {poe}, "
                    f"{watts} W, {pid}, serial {serial}"
                )

            facts.append(f"Power supply {number}{slot}: {row}")

    if "fan" not in headed - bad or not fans:
        facts.append("Fans: Unknown")
    else:
        facts += [
            f"Fan {number}/{fan}: {state}, speed {speed}, {airflow}"
            for number, fan, speed, state, airflow in sorted(fans)
        ]

    if "temperature" not in headed - bad or not temperatures:
        facts.append("Temperatures: Unknown")
    else:
        facts += [
            f"Temperature {number} {name}: {state}, {degrees} Celsius"
            for number, name, state, degrees in temperatures
        ]

    return facts


def get_facts(text, members):
    """The lines of facts about one collected switch."""

    version = stack_lines(get_command(text, "show version") or "")
    uptime = one_value(version, r"\S+ uptime is (.+)")

    if not re.fullmatch(UPTIME, uptime):
        uptime = "Unknown"

    facts = [
        f"Uptime: {uptime}",
        "Last reload reason: " +
        one_value(version, r"Last reload reason:\s*(.+)")
    ]

    roles = read_roles(get_command(text, "show switch") or "")
    hardware = read_hardware(get_command(text, "show platform") or "")
    free = read_free_flash(get_command(text, "show file systems") or "")
    states = unique(members)
    numbers = sorted({number for number, _ in members} | set(hardware))

    if not numbers:
        facts.append("Members: Unknown")

    for number in numbers:
        state = states.get(number, "unreadable")

        if state == "unreadable":
            state = "Unknown"

        model, serial = hardware.get(number, ("Unknown", "Unknown"))
        size = member_flash(free, number, members)

        # Rounded down, so too little never looks like enough.
        space = "Unknown" if size is None else (
            f"{size // 10**9}.{size % 10**9 // 10**7:02d} GB ({size} bytes)"
        )

        role = roles.get(number, "Unknown")

        facts += [
            f"Member {number}: role {role}, state {state}",
            f"  model {model}, serial {serial}",
            f"  free flash {space}"
        ]

    ports = read_stack_ports(
        get_command(text, "show switch stack-ports summary") or ""
    )

    if ports is None:
        facts.append("Stack ports: Unknown")
    else:
        for (number, port), row in sorted(ports.items()):
            status, neighbor, link, active, sync, loopback = row.groups()[2:]
            facts.append(
                f"Stack port {number}/{port}: {status}, neighbor {neighbor}, "
                f"link OK {link}, link active {active}, sync OK {sync}, "
                f"loopback {loopback}"
            )

    interfaces = read_interfaces(text)

    if interfaces is None:
        facts.append("Interfaces up: Unknown")
    else:
        facts.append(
            f"Interfaces up: {interfaces.count(('up', 'up'))} of "
            f"{len(interfaces)} (up = status up and protocol up)"
        )

    return facts + get_hardware_facts(text)


# ---- Analyze one collected file

def analyze(file):
    text = file.read_text(
        encoding="utf-8", errors="replace"
    )

    version_output = get_command(text, "show version") or ""
    switch_output = get_command(text, "show switch") or ""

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
    members = get_members(switch_output)

    not_ready = [
        f"{number} ({state})"
        for number, state in members
        if state != "Ready"
    ]

    stack_status = (
        f"{len(members) - len(not_ready)}/{len(members)} Ready"
        if members else "Unknown"
    )

    # Read INSTALL / BUNDLE from show version.
    table = get_version_table(version_output)
    rows_read = [row for row in table if row]
    modes = {row[2] for row in rows_read}

    if not table or len(rows_read) != len(table):
        mode = "Unknown"
    elif len(modes) == 1:
        mode = modes.pop()
    else:
        mode = "Mixed"

    # Conservative validation:
    # Missing or unhealthy information requires review.
    issues = []

    if not commands:
        issues.append("commands.txt not found or empty")

    for command in commands:
        result = get_command(text, command)

        if result is None:
            issues.append(f"Command missing: '{command}'")
        elif not result.strip():
            issues.append(f"No output from '{command}'")
        elif CLI_ERROR.search(result):
            issues.append(f"CLI error in '{command}'")

    # The header version and every table row must be
    # readable and be the same version.
    found = [row[1] for row in rows_read]

    if version == "Unknown":
        issues.append("Version unknown")
    else:
        found.append(version)

    parsed = {parse_version(v) for v in found}

    if None in parsed:
        issues.append("Version not readable")
    elif len(parsed) > 1:
        issues.append("Stack members run different versions")

    if not members:
        issues.append("Stack state unknown")
    elif not_ready:
        issues.append(
            "Stack member not Ready: " + ", ".join(not_ready)
        )

    # One version table row for each stack member.
    if members and table and (
        sorted(row[0] for row in rows_read) !=
        sorted(number for number, _ in members)
    ):
        issues.append(
            "Version table does not match show switch"
        )

    if mode != "INSTALL":
        issues.append("Install mode not verified")

    numbers = [number for number, _ in members]
    notes = []

    for command, check in (
        ("show install summary", check_install),
        ("show boot", check_boot),
        ("show file systems", check_free_space),
        ("show switch stack-ports summary", check_stack_ports),
        ("show switch neighbors", check_neighbors),
        ("show switch stack-ring speed", check_ring),
        ("show crypto entropy status", check_entropy),
        ("show environment all", check_environment),
        ("show interfaces counters errors", check_counters),
    ):
        found_issues, found_notes = check(
            get_command(text, command) or "", numbers
        )
        issues += found_issues
        notes += found_notes

    if issues:
        status = "REVIEW"
    elif parse_version(version) == parse_version(TARGET_VERSION):
        status = "ON TARGET"
    else:
        status = "BASIC PASS"

    # The ring is only checked on a stack.
    if len(set(numbers)) > 1:
        ring = read_ring(
            get_command(text, "show switch stack-ring speed") or ""
        ) or "Unknown"
    else:
        ring = "n/a" if numbers else "Unknown"

    screen = (ring, get_facts(text, members))

    return version, stack_status, mode, status, issues + notes, screen

# ---- Build one row for each switch

# Every row in devices.csv is listed, followed by any
# collected file that devices.csv does not name.
hostnames = list(inventory or [])
hostnames += sorted(set(collected) - set(hostnames))

# Rows whose names differ at most in case write the same
# file, so that file cannot vouch for any of them.
same_file = {}

for name in inventory or []:
    same_file.setdefault(name.casefold(), []).append(name)

rows = []

# For each row, in the same order: the findings as a list,
# the ring and the facts. They are not written to the CSV.
screens = []

for hostname in hostnames:

    file = collected.get(hostname)

    if file:
        version, stack_status, mode, status, issues, screen = (
            analyze(file)
        )

        if inventory is None:
            issues.append("devices.csv not found")
            status = "REVIEW"
        elif hostname not in inventory:
            issues.append("Not listed in devices.csv")
            status = "REVIEW"
    else:
        version = stack_status = mode = "Unknown"
        status = "NOT COLLECTED"
        issues = [
            f"No file in run {run.name}"
            if run else "No collection run found"
        ]
        screen = ("Unknown", ["Unknown (not collected)"])

    sharing = same_file.get(hostname.casefold(), [])

    if hostname in (inventory or []) and len(sharing) > 1:
        issues.append(
            "devices.csv rows share one output file: " +
            ", ".join(sharing)
        )

        if file:
            status = "REVIEW"

    # Only one switch answers at an ip, so rows that share
    # one cannot all have been contacted.
    for names in same_address.values():
        if hostname in names and len(names) > 1:
            issues.append(
                "devices.csv rows share one ip: " +
                ", ".join(names)
            )

            if file:
                status = "REVIEW"

            break

    rows.append({
        "Hostname": hostname,
        "IOS-XE Version": version,
        "Stack Members": stack_status,
        "Boot Mode": mode,
        "Basic Status": status,
        "Findings": "; ".join(issues),
        "Source File": str(file) if file else ""
    })
    screens.append((issues, *screen))

# A row without a hostname cannot be collected. It is still
# listed, so a switch is not silently left out.
for line in blank_lines:
    rows.append({
        "Hostname": f"(blank hostname, line {line})",
        "IOS-XE Version": "Unknown",
        "Stack Members": "Unknown",
        "Boot Mode": "Unknown",
        "Basic Status": "NOT COLLECTED",
        "Findings": f"Blank hostname in devices.csv line {line}",
        "Source File": ""
    })
    screens.append((
        [rows[-1]["Findings"]], "Unknown", ["Unknown (not collected)"]
    ))

# ---- Save the report as a CSV

OUTPUT.mkdir(parents=True, exist_ok=True)

# Write to a temporary name first, so a failed write never
# leaves part of a report behind.
partial = REPORT.with_suffix(".partial")

try:
    with partial.open(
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

    os.replace(partial, REPORT)

finally:
    partial.unlink(missing_ok=True)

# ---- Display the results

# Only plain ASCII is printed, so that nothing from a switch
# or from devices.csv can upset the console.
WIDTH = 100

# Table columns and their widths. Long values wrap inside
# their own column.
COLUMNS = (
    ("Hostname", 26),
    ("Version", 12),
    ("Stack", 11),
    ("Boot", 7),
    ("Ring", 7),
    ("Status", 13),
    ("Findings", 8)
)


def shown_as(match):
    """Control characters as "?", others by their code point."""

    code = ord(match[0])

    return "?" if code < 128 else f"<U+{code:04X}>"


def printable(value):
    return re.sub(r"[^ -~]", shown_as, str(value))


def wrapped(value, width, first="", rest=""):
    """Lines no wider than width. Nothing is cut off."""

    return textwrap.wrap(
        printable(value),
        width=width,
        initial_indent=first,
        subsequent_indent=rest,
        break_on_hyphens=False
    ) or [first.rstrip()]


def say(value, first="", rest=""):
    print("\n".join(wrapped(value, WIDTH, first, rest)))


def table_row(mark, values):
    cells = [
        wrapped(value, width)
        for value, (_, width) in zip(values, COLUMNS)
    ]

    for line in range(max(map(len, cells))):
        text = "  ".join(
            (cell[line] if line < len(cell) else "").ljust(width)
            for cell, (_, width) in zip(cells, COLUMNS)
        )
        # Marked, so the rest of a long value is never
        # mistaken for the row of another switch.
        print(f"{mark if line == 0 else '..'} {text}".rstrip())


def label(row):
    name = row["Hostname"]

    # A name of spaces only would not show.
    return name if name.strip() else f'"{name}"'


def mark(row):
    attention = ("REVIEW", "NOT COLLECTED")

    return "!!" if row["Basic Status"] in attention else "  "


print("\nCISCO UPGRADE PREFLIGHT SUMMARY")
print("=" * WIDTH)
say(f"Collection run: {run.name if run else 'none found'}")
say(f"Target version: {TARGET_VERSION}")

if inventory is None:
    say(
        "WARNING: devices.csv not found. Missing switches "
        "cannot be listed, so nothing can pass."
    )

print(
    "\nSUMMARY   (!! = REVIEW or NOT COLLECTED, "
    ".. = line above continued)"
)
table_row("  ", [title for title, _ in COLUMNS])
table_row("  ", ["-" * width for _, width in COLUMNS])

for row, (issues, ring, _) in zip(rows, screens):
    table_row(mark(row), [
        label(row),
        row["IOS-XE Version"],
        row["Stack Members"],
        row["Boot Mode"],
        ring,
        row["Basic Status"],
        sum(not issue.startswith("Note: ") for issue in issues)
    ])

print("\nDETAILS")

for row, (issues, _, facts) in zip(rows, screens):
    print("-" * WIDTH)
    say(f"{label(row)}: {row['Basic Status']}", f"{mark(row)} ", "   ")

    findings = [i for i in issues if not i.startswith("Note: ")]
    notes = [i for i in issues if i.startswith("Note: ")]

    for title, items in (("Findings", findings), ("Notes", notes)):
        print(f"  {title}:" if items else f"  {title}: none")

        for item in items:
            say(item, "    - ", "      ")

    print("  Facts:")

    for fact in facts:
        indent = " " * (4 + len(fact) - len(fact.lstrip()))
        say(fact.lstrip(), indent, indent + "  ")

not_collected = sum(
    1 for row in rows
    if row["Basic Status"] == "NOT COLLECTED"
)

print(f"\nDevices analyzed: {len(rows) - not_collected}")
print(f"Not collected: {not_collected}")
# The path is not wrapped, so that it can be copied.
print(f"Report saved: {printable(REPORT)}")
