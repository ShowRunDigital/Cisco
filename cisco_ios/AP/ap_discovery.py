"""Read-only Catalyst 9800 discovery. Python 3.10+ and Netmiko 4.x.
Example: python ap_discovery.py --host 192.0.2.10 --limit 3
Exit codes: 0 clean, 1 failed, 2 review needed. Keep reports and raw logs private.
"""
import argparse
import csv
import getpass
import re
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

MAC = r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}"
SUMMARY = re.compile(
    rf"^\s*(\S+)\s+(?:\d+\s+)?(\S+)\s+({MAC})\s+({MAC})(?:\s+(.*))?$", re.I
)
TAGS = re.compile(
    rf"^\s*(\S+)\s+({MAC})\s+(\S+)\s+(\S+)\s+(\S+)\s+(Yes|No)\s+(.+?)\s*$", re.I
)
FIELDS = {
    "Serial": ("AP Serial Number", "Cisco AP Serial Number", "Serial Number"),
    "Location": ("Cisco AP Location", "AP Location"),
    "Mode": ("AP Mode", "Cisco AP Mode"),
    "IP": ("IP Address", "IPv4 Address"),
    "IP_Method": ("IP Address Configuration", "IPv4 Address Configuration"),
    "Mask": ("IP Netmask", "IP Subnet Mask", "Subnet Mask", "Netmask"),
    "Gateway": ("Gateway IP Address", "Default Gateway"),
    "Join_Profile": ("AP Join Profile", "AP Join Profile Name"),
    "Software": ("Software Version", "IOS Version", "AP Software Version"),
    "Power": ("Power Type/Mode", "Power Type"),
    "Primary_WLC": ("Primary Cisco Controller Name",),
    "Primary_IP": ("Primary Cisco Controller IP Address",),
    "Secondary_WLC": ("Secondary Cisco Controller Name",),
    "Secondary_IP": ("Secondary Cisco Controller IP Address",),
    "Tertiary_WLC": ("Tertiary Cisco Controller Name",),
    "Tertiary_IP": ("Tertiary Cisco Controller IP Address",),
}
TAG_FIELDS = ["Site_Tag", "Policy_Tag", "RF_Tag"]
COLUMNS = ["AP_Name", "New_Ethernet_MAC", "New_Serial", "Batch", "Review", "Model",
           "Ethernet_MAC", "Radio_MAC", "State", *TAG_FIELDS, "Tag_Source",
           "Misconfigured", *FIELDS]


def mac(value):
    return re.sub(r"[.:-]", "", value).lower()


def parse_summary(output):
    rows = []
    for line in output.splitlines():
        match = SUMMARY.match(line)
        if match:
            name, model, eth, radio, tail = match.groups()
            state = re.search(r"\b(Registered|Not Registered|Downloading|Provisioning|Joining)\b",
                              tail or "", re.I)
            rows.append(dict(AP_Name=name, Model=model, Ethernet_MAC=eth,
                             Radio_MAC=radio, State=state[0] if state else ""))
    return rows


def parse_tags(output):
    tags = {}
    for line in output.splitlines():
        match = TAGS.match(line)
        if match:
            name, address, site, policy, rf, bad, source = match.groups()
            key = (name, mac(address))
            if key in tags:
                raise ValueError(f"Duplicate tag entry for {name}. Check raw output.")
            tags[key] = dict(Site_Tag=site, Policy_Tag=policy, RF_Tag=rf,
                             Misconfigured=bad, Tag_Source=source)
    return tags


def details(row, output, issues):
    data = {}
    for line in output.splitlines():
        key, sep, value = line.partition(":")
        if sep and value.strip():
            data.setdefault(" ".join(key.lower().split()), value.strip())
    if data.get("cisco ap name", data.get("ap name")) != row["AP_Name"]:
        issues.append("Missing or mismatched detail name")
        return
    for field, labels in FIELDS.items():
        row[field] = next((data[x.lower()] for x in labels if x.lower() in data), "")
    for field in TAG_FIELDS:
        value = data.get(field.lower().replace("_", " ") + " name")
        if value and row.get(field) and value != row[field]:
            issues.append(f"{field} changed during scan")
        if value and not row.get(field):
            row[field] = value


def collect(ssh, args, folder):
    def show(command, filename):
        print("  " + command, flush=True)
        output = ssh.send_command(command, read_timeout=120)
        if args.raw:
            (folder / filename).write_text(output, encoding="utf-8")
        return output

    summary = show("show ap summary", "summary.txt")
    aps = parse_summary(summary)
    if not aps:
        raise ValueError("No AP rows parsed. Check permissions and --raw output.")
    count = re.search(r"Number of APs\s*:\s*(\d+)", summary, re.I)
    warnings = []
    if not count:
        warnings.append(f"No 'Number of APs' line in summary; parsed count {len(aps)} could not be checked")
    elif int(count[1]) != len(aps):
        warnings.append(f"Controller reports {count[1]} APs, parsed {len(aps)}")
    print("Models parsed:", dict(Counter(a["Model"] for a in aps)))
    targets = [a for a in aps if a["Model"].upper().startswith(args.model.upper())]
    if not targets:
        raise ValueError("No matching APs. Verify model prefix and summary output.")
    selected = targets[:args.limit]
    print(f"Matched {len(targets)}. Collecting {len(selected)}.")
    tags = parse_tags(show("show ap tag summary", "tags.txt"))
    names = Counter(a["AP_Name"] for a in aps)
    addresses = Counter(mac(a["Ethernet_MAC"]) for a in aps)
    sources = Counter()
    flagged = 0
    with (folder / "ap_discovery.csv").open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=COLUMNS)
        writer.writeheader()
        for index, row in enumerate(selected, 1):
            name = row["AP_Name"]
            eth = mac(row["Ethernet_MAC"])
            print(f"[{index}/{len(selected)}] {name}", flush=True)
            issues = []
            tag = tags.get((name, eth))
            if tag:
                row.update(tag)
                if tag["Misconfigured"].lower() != "no":
                    issues.append("WLC reports tag misconfiguration")
            else:
                issues.append("No verified tag row for name and Ethernet MAC")
            sources[row.get("Tag_Source", "Unknown")] += 1
            if names[name] != 1 or addresses[eth] != 1:
                issues.append("Duplicate name or Ethernet MAC")
            elif re.fullmatch(r"[A-Za-z0-9_.:-]+", name):
                try:
                    result = show(f"show ap name {name} config general", f"{index:03}_{eth}.txt")
                except Exception as error:  # noqa: BLE001 - one AP failing must not end the run
                    issues.append(f"Detail lookup failed: {type(error).__name__}")
                else:
                    details(row, result, issues)
            else:
                issues.append("Skipped CLI lookup for unusual AP name")
            if row["State"].lower() != "registered":
                issues.append("Registration unverified")
            missing = [key for key in [*TAG_FIELDS, "Mode", "Serial", "IP", "IP_Method",
                                       "Location"] if not row.get(key)]
            if missing:
                issues.append("Missing " + ", ".join(missing))
            if "static" in row.get("IP_Method", "").lower():
                issues.append("Static IP - plan address handoff")
            row["Review"] = " | ".join(issues)
            if issues:
                flagged += 1
                print("  REVIEW:", row["Review"])
            # Prevent Excel formula evaluation for device-supplied strings.
            writer.writerow({k: "'" + v if v.startswith(("=", "+", "-", "@")) else v
                             for k, v in row.items()})
            file.flush()
    report = [f"Controller: {args.host}", f"Parsed: {len(aps)}",
              f"Matched: {len(targets)}", f"Exported: {len(selected)}",
              f"Rows for review: {flagged}", f"Tag sources: {dict(sources)}",
              *["WARNING: " + w for w in warnings]]
    print("\n".join(report))
    (folder / "run.txt").write_text("\n".join(report) + "\n", encoding="utf-8")
    return 2 if warnings or flagged else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", help="Controller IP or DNS name")
    parser.add_argument("--username")
    parser.add_argument("--model", default="C9117AXI", help="Model prefix (default C9117AXI)")
    parser.add_argument("--limit", type=int, help="Maximum matching APs to query")
    parser.add_argument("--raw", action="store_true", help="Save sensitive CLI output locally")
    parser.add_argument("--output", type=Path, default=Path("ap_reports"))
    args = parser.parse_args()
    if args.limit is not None and args.limit < 1:
        parser.error("--limit must be positive")
    from netmiko import ConnectHandler
    args.host = args.host or input("9800 IP or hostname: ").strip()
    user = args.username or input("SSH username: ").strip()
    password = getpass.getpass("SSH password: ")
    folder = args.output / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    folder.mkdir(parents=True, exist_ok=False)
    print("Output:", folder.resolve())
    with ConnectHandler(device_type="cisco_ios", host=args.host, username=user,
                        password=password, fast_cli=False) as ssh:
        return collect(ssh, args, folder)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"Discovery incomplete: {type(error).__name__}: {error}", file=sys.stderr)
        sys.exit(1)
