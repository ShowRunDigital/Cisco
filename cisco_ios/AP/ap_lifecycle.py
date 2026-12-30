"""Catalyst 9800-40: 9117AXI -> 9166. Python 3.10+, pip install netmiko
Run from the directory containing ap_discovery.csv, or specify --csv PATH.
Preview each step first. Add --apply to execute; --validate is always read-only.
Use --only OLD-NAME for a pilot, repeat for several. Blank MACs are skipped.
Use --batch LABEL to run only rows whose Batch cell equals LABEL (repeatable).

  --stage       Before plugging in: map new wired MACs to empty AP-STAGING.
  --restore     Offline recovery: return one --batch to AP-STAGING before reconnecting.
  --verify      While joined: inspect active software and serial, assign STG-MAC.
                Supply --image EXACT_AP_VERSION to apply. Close Excel first.
  --provision   After unplugging staged units: restore destination tags offline.
  --cutover     At destination after old AP removed: rename, restore location and controller preferences, then transfer IP.
  --validate    After rejoin: compare identity, tags, mode and addressing.
  --cleanup     After acceptance: remove only the old static AP tag block.

Create AP-STAGING on the WLC first. Use the same WLC throughout. No automatic
write memory: review and save controller config under your change process.
Commands and manual recovery notes are logged locally. Keep logs private.
No automatic retry of disruptive commands. Recheck live state after any error.
"""

import argparse
import csv
import getpass
import ipaddress
import os
import re
import shutil
import sys
from datetime import datetime
from pathlib import Path

MODES = "stage restore verify provision cutover validate cleanup".split()
KEYS = ("site-tag", "policy-tag", "rf-tag")
DEFAULT = ("default-site-tag", "default-policy-tag", "default-rf-tag")
STAGE = (DEFAULT[0], "AP-STAGING", DEFAULT[2])
MAC = r"[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
REQUIRED = """AP_Name Model Ethernet_MAC New_Ethernet_MAC New_Serial Serial
Site_Tag Policy_Tag RF_Tag Mode IP IP_Method Mask Gateway Tag_Source Review""".split()


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def token(s):
    check(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", s), f"Unsupported CLI value {s!r}")
    return s


def mac(s):
    check(
        re.fullmatch(
            MAC
            + r"|[a-fA-F0-9]{12}|(?:[a-fA-F0-9]{2}:){5}[a-fA-F0-9]{2}|(?:[a-fA-F0-9]{2}-){5}[a-fA-F0-9]{2}",
            s,
        ),
        f"Invalid Ethernet MAC {s!r}",
    )
    h = re.sub("[.:-]", "", s.lower())
    check(int(h, 16) and not int(h[:2], 16) & 1, f"Invalid unicast MAC {s}")
    return ".".join((h[:4], h[4:8], h[8:]))


def prod(r):
    return tuple(token(r[k]) for k in ("Site_Tag", "Policy_Tag", "RF_Tag"))


def batch_labels(batch):
    labels = []
    for label in batch or []:
        label = label.strip()
        check(label, "--batch label is empty")
        if label not in labels:
            labels.append(label)
    return labels


def check_scope(mode, batch):
    if mode == "restore":
        check(len(batch_labels(batch)) == 1, "--restore requires exactly one --batch label")


def unmapped_in_batch(rows, batch):
    labels = batch_labels(batch)
    return [
        r["AP_Name"]
        for r in rows
        if labels and not r["New_Ethernet_MAC"] and r["Batch"] in labels
    ]


def read_csv(path, only, batch=None):
    labels = batch_labels(batch)
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        fields = reader.fieldnames or []
        check(
            set(REQUIRED) <= set(fields) and len(fields) == len(set(fields)),
            "Need original discovery headers. Missing: " + str(set(REQUIRED) - set(fields)),
        )
        rows = list(reader)
    check(not labels or "Batch" in fields, "--batch needs a Batch column in the CSV")
    names, used, addresses = set(), set(), set()
    chosen = []
    for r in rows:
        check(None not in r and None not in r.values(), "Malformed CSV row")
        for k in r:
            r[k] = r[k].strip()
        n = r["AP_Name"]
        check(n and n.lower() not in names, f"Blank or duplicate AP name: {n}")
        names.add(n.lower())
        for key in ("Ethernet_MAC", "New_Ethernet_MAC"):
            if key == "New_Ethernet_MAC" and not r[key]:
                continue
            addr = mac(r[key])
            check(addr not in used, f"Repeated old/new MAC: {addr}")
            used.add(addr)
        if "static" in r["IP_Method"].lower() and r["IP"]:
            check(r["IP"] not in addresses, f"Repeated static IP: {r['IP']}")
            addresses.add(r["IP"])
        in_batch = not labels or r.get("Batch") in labels
        if r["New_Ethernet_MAC"] and (not only or n in only) and in_batch:
            token(n)
            check(
                r["Model"].upper().startswith("C9117AXI") and r["Tag_Source"].lower() == "static",
                f"{n}: expected static-tagged C9117AXI",
            )
            notes = r["Review"].split(" | ") if r["Review"] else []
            check(
                all(x in ("Missing Location", "Static IP - plan address handoff") for x in notes),
                f"{n}: {r['Review']}",
            )
            check(prod(r)[1] != STAGE[1], "Staging policy cannot be production policy")
            chosen.append(r)
    for label in labels:
        check(
            any(r["New_Ethernet_MAC"] and r["Batch"] == label for r in rows),
            f"--batch {label!r} matches no row with a New_Ethernet_MAC",
        )
    check(
        chosen and set(only) <= {r["AP_Name"] for r in chosen},
        "No mapped APs or unknown/unmapped --only name (or not in the --batch selected)",
    )
    return fields, rows, chosen


def general(text):
    d = {}
    for line in text.splitlines():
        k, sep, v = line.partition(":")
        if sep and v.strip():
            d.setdefault(" ".join(k.lower().split()), v.strip())

    def get(*keys):
        return next((d[k] for k in keys if k in d), "")

    return dict(
        Location=get("cisco ap location", "ap location").strip('"'),
        **{role + "_WLC": get(role.lower() + " cisco controller name") for role in ROLES},
        **{role + "_IP": get(role.lower() + " cisco controller ip address") for role in ROLES},
        name=get("cisco ap name", "ap name"),
        serial=get("ap serial number", "cisco ap serial number", "serial number"),
        version=get("software version", "ap software version", "ios version"),
        mode=get("ap mode", "cisco ap mode"),
        ip=get("ip address", "ipv4 address"),
        method=get("ip address configuration", "ipv4 address configuration").lower(),
        mask=get("ip netmask", "ip subnet mask", "subnet mask", "netmask"),
        gateway=get("gateway ip address", "default gateway"),
    )


ROLES = ("Tertiary", "Secondary", "Primary")
UNSET = {"", "none", "not configured", "n/a", "unset"}


def preference_changes(row, info):
    """Return safe CLI suffixes for explicitly populated discovery fields only."""
    changes = []
    # ap_discovery.py prefixes values starting with = + - @ with an apostrophe for Excel.
    location = re.sub(r"^'(?=[=+\-@])", "", row.get("Location", "").strip())
    if location.lower() not in UNSET | {"default location"} and location != info["Location"]:
        check(re.fullmatch(r"[A-Za-z0-9 .,()_:/&'#-]+", location),
              "Unsupported characters in Location; review manually")
        changes.append(f'location "{location}"')
    seen = set()
    for role in ROLES:
        name = row.get(role + "_WLC", "").strip()
        ip = row.get(role + "_IP", "").strip()
        if name.lower() in UNSET and ip.lower() in UNSET | {"0.0.0.0", "::"}:
            continue
        check(name.lower() not in UNSET and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name),
              f"Check {role} controller name/IP pair")
        address = ipaddress.IPv4Address(ip)
        check(not (address.is_unspecified or address.is_multicast or address.is_loopback
                   or address.is_reserved or address.is_link_local), f"Check {role}_IP")
        check(ip not in seen and name.lower() not in seen, "Duplicate controller preference")
        seen.update((ip, name.lower()))
        current = (info[role + "_WLC"], info[role + "_IP"])
        if current != (name, ip):
            changes.append(f"controller {role.lower()} {name} {ip}")
    return changes


def inventory(text):
    count = re.search(r"Number of APs\s*:\s*(\d+)", text, re.I)
    aps = {}
    for line in text.splitlines():
        m = re.match(rf"^\s*(\S+)\s+(?:\d+\s+)?(\S+)\s+({MAC})\s+({MAC})\s+(.+)", line)
        if m:
            name, model, eth, radio, tail = m.groups()
            key = mac(eth)
            check(key not in aps, "Duplicate live Ethernet MAC")
            aps[key] = (name, model.upper(), tail, radio.lower())
    check(count and len(aps) == int(count[1]) and aps, "Incomplete show ap summary; refusing changes")
    return aps


def blocks(text):
    result = {}
    current = None
    for line in text.splitlines():
        m = re.fullmatch(rf"ap ({MAC})\s*", line)
        if m:
            current = mac(m[1])
            check(current not in result, "Duplicate AP configuration")
            result[current] = []
        elif line.startswith(" ") and current and line.strip() not in ("", "!"):
            result[current].append(line.strip())
        elif line.strip():
            current = None
    return result


def mapped(lines):
    tags = dict(zip(KEYS, DEFAULT))
    seen = set()
    for line in lines:
        parts = line.split()
        check(
            len(parts) == 2 and parts[0] in KEYS and parts[0] not in seen,
            "AP block contains unexpected settings; inspect manually",
        )
        seen.add(parts[0])
        tags[parts[0]] = token(parts[1])
    return tuple(tags.values())


def tag_commands(addr, tags):
    if tags is None:
        return ["no ap " + addr]
    return ["ap " + addr, *[f"{k} {v}" for k, v in zip(KEYS, tags)], "exit"]


def csv_addressing(r):
    """Sanity-check the CSV IP, Mask and Gateway; return the subnet. Names the failing field."""
    method = r["IP_Method"].lower()
    check(method == "dhcp" or method.startswith("static"), f"Unknown IP_Method {r['IP_Method']!r}")
    mask = r["Mask"]
    try:
        netmask = ipaddress.IPv4Network(f"0.0.0.0/{mask}").netmask
    except ValueError:
        netmask = None
    check(netmask is not None and str(netmask) == mask, f"CSV Mask {mask!r} missing or not a dotted netmask")
    addrs = {}
    for k in ("IP", "Gateway"):
        try:
            addrs[k] = ipaddress.IPv4Address(r[k])
        except ValueError:
            raise ValueError(f"CSV {k} {r[k]!r} missing or invalid") from None
    net = ipaddress.IPv4Network(f"{r['IP']}/{mask}", strict=False)
    check(8 <= net.prefixlen <= 30, f"CSV Mask {mask} prefix outside /8 to /30")
    for k, a in addrs.items():
        check(
            a in net and a not in (net.network_address, net.broadcast_address),
            f"CSV {k} {r[k]} is not a usable host in the CSV subnet",
        )
    check(addrs["IP"] != addrs["Gateway"], "CSV IP equals Gateway")
    return net


def dhcp_destination(r, info):
    net = csv_addressing(r)
    gw = r["Gateway"]
    a = ipaddress.IPv4Address(info["ip"])
    check(
        a in net and a not in (net.network_address, net.broadcast_address),
        "DHCP address outside usable destination subnet; verify location",
    )
    check(info["ip"] != gw, "DHCP address is the gateway")
    check(
        info["mask"] == r["Mask"] and info["gateway"] == gw,
        "Check destination DHCP gateway and mask",
    )


def addressing(r, info, original=False):
    """Default is strict (replacement, and old AP at stage). original=True: verify/provision."""
    method = r["IP_Method"].lower()
    if method == "dhcp":
        check(ipaddress.IPv4Address(info["ip"]) != ipaddress.IPv4Address(0), "No DHCP address")
        check(info["method"] == "dhcp", "Expected DHCP")
        if not original:
            dhcp_destination(r, info)
        return None
    check(method.startswith("static"), "Unknown address method")
    ip, mask, gw = (r[k] for k in ("IP", "Mask", "Gateway"))
    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
    check(str(net.netmask) == mask and ip != gw and net.prefixlen <= 30, "Check IP/mask/gateway")
    for value in (ip, gw, info["ip"]):
        a = ipaddress.IPv4Address(value)
        check(
            a in net and a not in (net.network_address, net.broadcast_address),
            "Address outside usable destination subnet; verify location",
        )
    if info["method"].startswith("static"):
        check(
            (info["ip"], info["mask"], info["gateway"]) == (ip, mask, gw),
            "Static settings differ or cannot be verified",
        )
        return None
    check(
        info["method"] == "dhcp" and info["gateway"] == gw and info["mask"] == mask,
        "Check destination DHCP gateway and mask before handoff",
    )
    return f"ap name {r['AP_Name']} static-ip ip-address {ip} netmask {mask} gateway {gw}"


class Controller:
    def __init__(self, ssh):
        self.ssh = ssh

    def show(self, cmd):
        out = self.ssh.send_command(cmd, read_timeout=120)
        check(not re.search(r"(?im)^\s*%|--More--", out), f"CLI error: {cmd}: {out[:180]}")
        return out

    def snapshot(self):
        self.live = inventory(self.show("show ap summary"))
        self.cfg = blocks(self.show("show running-config | section ^ap ....[.]....[.]....$"))
        check(self.cfg, "Cannot verify static AP configuration; check privileges/output")

    def empty_policy(self):
        out = self.show("show wireless tag policy detailed AP-STAGING")
        check(
            re.search(r"(?im)^\s*Policy Tag Name\s*:\s*AP-STAGING\s*$", out)
            and re.search(r"(?im)^\s*Number of WLAN[- ]POLICY maps\s*:\s*0\s*$", out),
            "Cannot confirm zero WLAN mappings on AP-STAGING",
        )

    def joined(self, addr, tags, model):
        check(addr in self.live, f"{addr} is offline")
        name, actual, tail, _ = self.live[addr]
        token(name)
        check(
            actual.startswith(model)
            and re.search(r"\bRegistered\b", tail, re.I)
            and "not registered" not in tail.lower(),
            f"{name}: check model/registration",
        )
        data = general(self.show(f"show ap name {name} config general"))
        check(
            data["name"] == name and re.fullmatch("[A-Za-z0-9]{6,32}", data["serial"]),
            f"{name}: missing serial or identity mismatch",
        )
        rows = [l.split() for l in self.show("show ap tag summary").splitlines() if l.split()[:1] == [name]]
        check(
            len(rows) == 1
            and len(rows[0]) >= 7
            and mac(rows[0][1]) == addr
            and tuple(rows[0][2:5]) == tags
            and rows[0][5:7] == ["No", "Static"],
            f"{name}: live tag/source mismatch",
        )
        return data


def staging_record(name, serial):
    return f"{name}/{serial}"


def plan(c, r, mode, image):
    n, old, new = r["AP_Name"], mac(r["Ethernet_MAC"]), mac(r["New_Ethernet_MAC"])
    temp = "STG-" + new.replace(".", "").upper()
    target = prod(r)
    live, cfg = c.live, c.cfg
    check(not any(new == a[3] for a in live.values()), "Replacement is a live radio MAC")
    if mode not in ("cleanup", "validate") or old in cfg:
        check(old in cfg and mapped(cfg[old]) == target, "Original static tags absent or changed")
    current = mapped(cfg[new]) if new in cfg else None

    def config(addr, tags, before):
        return ("config", tag_commands(addr, tags), tag_commands(addr, before), addr, tags, "")

    if mode in ("stage", "restore", "verify", "provision"):
        check(old in live and live[old][:2] == (n, r["Model"].upper()), "Check original AP identity")
        original = c.joined(old, target, "C9117AXI")
        check(original["serial"] == r["Serial"], "Original serial mismatch")
        if mode == "stage":
            csv_addressing(r)
            check(
                r["Mode"] and original["mode"] and original["mode"].lower() == r["Mode"].lower(),
                "CSV Mode missing or differs from the original AP's live mode",
            )
            check(
                not r["IP_Method"].lower().startswith("static")
                or not any(k != old and r["IP"] in v[2].split() for k, v in live.items()),
                "Another joined AP already uses the CSV IP",
            )
        check(
            addressing(r, original, original=mode != "stage") is None,
            "Original addressing differs from inventory",
        )
    if mode in ("stage", "restore", "verify"):
        c.empty_policy()
    if mode == "restore":
        check(new not in live, "Replacement is joined. Disconnect it before restore.")
        check(current in (target, STAGE), "Missing or unexpected replacement tags. Inspect manually.")
        if current == target:
            return config(new, STAGE, target)
        if r.get("Verified_Staging"):
            return ("csv", ["Clear Verified_Staging only"], [], new, STAGE, "")
        return None
    if mode == "stage":
        check(new not in live and current in (None, STAGE), "Replacement online or already assigned")
        return config(new, STAGE, None) if current is None else None
    if mode == "provision":
        check(
            new not in live and current in (STAGE, target) and r["New_Serial"],
            "Verify, record serial and disconnect staged AP first",
        )
        confirmed = r.get("Verified_Staging") == staging_record(temp, r["New_Serial"])
        if current == target:
            if not confirmed:
                log("  Already provisioned. Tags match, staging rename unverified.")
            return None
        check(
            confirmed,
            f"Missing or mismatched staging confirmation for {temp}. "
            "Run --verify --image <version> --apply while joined under AP-STAGING, then unplug.",
        )
        return config(new, target, STAGE)
    check(current == (STAGE if mode == "verify" else target), "Unexpected replacement tag block")
    info = c.joined(new, current, "CW9166")
    name, serial, version = info["name"], info["serial"], info["version"]
    log(f"  {name}  serial={serial}  software={version}  IP={info['ip']}  {info['method']}")
    check(
        re.fullmatch(r"\d+\.\d+\.\d+[A-Za-z0-9.()-]*", version) and (not image or image == version),
        "Missing/unexpected AP software",
    )
    if mode == "verify":
        check(not r["New_Serial"] or serial == r["New_Serial"], "Serial differs from CSV")
        check(info["method"] == "dhcp", "Expected DHCP on lab switch")
        check(
            not any(k != new and v[0].lower() == temp.lower() for k, v in live.items()), "Temp name in use"
        )
        cmds = [] if name == temp else [f"ap name {name} name {temp}"]
        return ("exec", cmds, [f"ap name {temp} name {name}"] if cmds else [], new, temp, serial)
    check(serial == r["New_Serial"] and name in (temp, n), "Check staged serial and name")
    check(
        old not in live and not any(k != new and v[0].lower() == n.lower() for k, v in live.items()),
        "Original AP/name still online",
    )
    check(info["mode"] and info["mode"].lower() == r["Mode"].lower(), "AP mode mismatch")
    ipcmd = addressing(r, info)
    settings = preference_changes(r, info)
    if mode != "cutover":
        check(not settings, "Pending location/controller changes: " + ", ".join(settings))
    if mode == "cutover":
        check(
            not ipcmd or not any(k != new and r["IP"] in v[2].split() for k, v in live.items()),
            "Another joined AP uses destination address",
        )
        cmds, undo = [], []
        if name != n:
            cmds.append(f"ap name {name} name {n}")
            undo.append(f"ap name {n} name {temp}")
        if settings:
            log("  Before changes: " + repr({k: info[k] for k in info
                if k == "Location" or k.endswith(("_IP", "_WLC"))}))
            log("  Review controller reachability. Restore prior preferences manually if needed.")
            cmds.extend(f"ap name {n} {setting}" for setting in settings)
        if ipcmd:
            cmds.append(ipcmd)
            undo.insert(0, f"ap name {n} no static-ip")
        return ("exec", cmds, undo, new, n, serial) if cmds else None
    check(name == n and not ipcmd, "Name or IP handoff incomplete")
    if mode == "cleanup" and old in cfg:
        check(bool(cfg[old]), "Empty original AP block; inspect manually")
        return config(old, None, target)
    return None


def log(message):
    print(message, flush=True)
    if logfile:
        with logfile.open("a", encoding="utf-8") as f:
            print(message, file=f)


logfile = None


def execute(c, action):
    kind, cmds, _, addr, expected, serial = action
    if kind == "config":
        c.ssh.send_config_set(cmds, read_timeout=90, error_pattern=r"(?im)^\s*%|invalid input|failed")
        c.snapshot()
        actual = mapped(c.cfg[addr]) if addr in c.cfg else None
        check(actual == expected, "Controller tag readback failed")
    else:
        for cmd in cmds:
            operation = cmd.split()[3]
            if operation in ("location", "controller"):
                c.snapshot()
                check(addr in c.live and c.live[addr][0] == expected, "Check AP identity before settings")
                query = f"show ap name {expected} config general"
                check(general(c.show(query))["serial"] == serial, "Serial mismatch before settings")
                c.show(cmd)
                data = general(c.show(query))
                check(data["serial"] == serial and data["name"] == expected, "Check controller for AP rejoin")
                if operation == "location":
                    check(data["Location"] == cmd.split('"')[1], "Location readback failed; preview again")
                else:
                    role, wlc, ip = cmd.split()[4:]
                    key = role.title()
                    check((data[key + "_WLC"], data[key + "_IP"]) == (wlc, ip),
                          "Controller readback failed; check AP registration before continuing")
            elif operation == "static-ip":
                c.snapshot()
                check(addr in c.live and c.live[addr][0] == expected, "Name not confirmed before IP change")
                check(
                    general(c.show(f"show ap name {expected} config general"))["serial"] == serial,
                    "Serial mismatch before IP change",
                )
                c.show(cmd)
                log("  IP command sent. Wait for rejoin and run --validate.")
            else:
                c.show(cmd)
                c.snapshot()
                check(
                    addr in c.live and c.live[addr][0] == expected, "Rename unconfirmed; check AP and rerun"
                )


def run(a, ssh):
    global logfile
    path = a.csv.resolve()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    folder = path.parent / "ap_logs"
    folder.mkdir(exist_ok=True)
    logfile = folder / f"{stamp}_{a.mode}.log"
    log(f"{a.host} {a.mode} {'APPLY' if a.apply else 'PREVIEW'} | {logfile}")
    baseline = path.read_bytes()
    batch = getattr(a, "batch", None) or []
    check_scope(a.mode, batch)
    fields, rows, selected = read_csv(path, a.only, batch)
    if batch:
        log("Batch filter: " + ", ".join(batch_labels(batch)))
        skipped = unmapped_in_batch(rows, batch)
        if skipped:
            log(
                f"WARNING: {len(skipped)} row(s) in the requested batch have no New_Ethernet_MAC "
                "and are not processed: " + ", ".join(skipped)
            )
    c = Controller(ssh)
    c.snapshot()
    plans, errors = [], 0
    for i, r in enumerate(selected, 1):
        log(f"[{i}/{len(selected)}] {r['AP_Name']} -> {r['New_Ethernet_MAC']}")
        try:
            action = plan(c, r, a.mode, a.image)
            if action is None:
                log("  PASS / no change")
                continue
            if a.mode == "verify":
                log("  CSV New_Serial = " + action[-1])
                check(
                    not any(x is not r and x["New_Serial"] == action[-1] for x in rows)
                    and not any(p[-1] == action[-1] for _, p in plans),
                    "Duplicate serial",
                )
            log("  " + action[0] + ": " + " ; ".join(action[1]))
            if action[2]:
                log("  Manual recovery (check state first): " + " ; ".join(action[2]))
            plans.append((r, action))
        except ValueError as e:
            errors += 1
            log("  BLOCKED: " + str(e))
    check(not errors, f"{errors} row(s) blocked. No changes submitted.")
    if not plans or not a.apply:
        log("Read-only run complete." if not a.apply else "Nothing to apply.")
        return
    if a.mode == "verify":
        check(a.image, "Supply --image with the expected AP software version to apply")
    if a.mode == "restore":
        log("Keep replacements unplugged. Restore clears staging confirmations. Verify again after join.")
    if a.mode == "cutover":
        log("Confirm old APs unplugged, replacements at destination, IPs free and excluded from DHCP.")
    if a.mode == "cleanup":
        log("Confirm service tested and rollback window closed. Removes retired MAC mappings.")
    phrase = a.mode.upper() + " " + str(len(plans))
    check(input(f"Type {phrase} to proceed: ").strip() == phrase, "Cancelled")

    def save_rows():
        nonlocal baseline
        tmp = path.with_name(f".{stamp}.tmp")
        with tmp.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        check(path.read_bytes() == baseline, "CSV changed; review staging record before rerun")
        os.replace(tmp, path)
        baseline = path.read_bytes()

    if a.mode == "verify" or (
        a.mode in ("stage", "restore") and any(r.get("Verified_Staging") for r, _ in plans)
    ):
        shutil.copy2(path, folder / f"{stamp}_before_{a.mode}.csv")
        if "Verified_Staging" not in fields:
            fields.append("Verified_Staging")
    for i, (r, action) in enumerate(plans, 1):
        log(f"Applying {i}/{len(plans)} {r['AP_Name']}")
        check(path.read_bytes() == baseline, "CSV changed during execution")
        c.snapshot()
        check(plan(c, r, a.mode, a.image) == action, "Live state changed. Preview again.")
        # A failed retry must never leave an older confirmation usable.
        if a.mode in ("stage", "restore", "verify") and r.get("Verified_Staging"):
            r["Verified_Staging"] = ""
            save_rows()
        if action[0] != "csv":
            execute(c, action)
        if a.mode == "verify":
            c.snapshot()
            info = c.joined(action[3], STAGE, "CW9166")
            check(
                (info["name"], info["serial"]) == action[4:],
                "Staging name or serial unconfirmed. Keep AP connected and rerun --verify.",
            )
            r["New_Serial"] = action[-1]
            r["Verified_Staging"] = staging_record(action[4], action[-1])
            save_rows()
        log("  Completed command sequence.")
    log("Review results. Controller configuration was not saved to startup-config.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = p.add_mutually_exclusive_group(required=True)
    for mode in MODES:
        group.add_argument("--" + mode, action="store_const", const=mode, dest="mode")
    p.add_argument("--csv", type=Path, default=Path("ap_discovery.csv"))
    p.add_argument("--host")
    p.add_argument("--username")
    p.add_argument("--only", action="append", default=[], help="Original AP name, repeatable")
    p.add_argument(
        "--batch",
        action="append",
        default=[],
        help="Batch label, exact match, repeatable",
    )
    p.add_argument("--image", help="Exact expected AP Software Version, mandatory for --verify --apply")
    p.add_argument("--apply", action="store_true", help="Execute after interactive confirmation")
    a = p.parse_args()
    check_scope(a.mode, a.batch)
    from netmiko import ConnectHandler

    check(not (a.apply and a.mode == "validate"), "--validate is read-only")
    read_csv(a.csv, a.only, a.batch)
    a.host = a.host or input("WLC IP or hostname: ").strip()
    user = a.username or input("SSH username: ").strip()
    with ConnectHandler(
        device_type="cisco_ios",
        host=a.host,
        username=user,
        password=getpass.getpass("SSH password: "),
        fast_cli=False,
    ) as ssh:
        check(ssh.find_prompt().endswith("#"), "Use an account with privileged EXEC access")
        run(a, ssh)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:
        log(f"STOPPED: {type(exc).__name__}: {exc}. Check live state before rerunning.")
        sys.exit(1)

