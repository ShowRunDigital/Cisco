"""Read-only wireless client check for a Catalyst 9800 (IOS XE 17.12).
Python 3.10+ and Netmiko 4.x. Sends only `show` commands.
Example: python wireless_client_check.py --host 192.0.2.10 --mac aaaa.bbbb.cccc
Offline: --from-capture DIR re-checks a saved raw/ folder with no connection.
Exit codes: 0 nothing wrong, 1 run failed, 2 usage error, 3 findings or a key metric unreadable.
Reports describe a person's device and location. Keep them private.
"""

import argparse
import csv
import getpass
import ipaddress
import itertools
import os
import re
import stat
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

EXIT_OK, EXIT_FAILED, EXIT_FINDINGS = 0, 1, 3

# --------------------------------------------------------------------------
# Thresholds. One table. Tags: CISCO = stated on a Cisco page read 2026-12-24,
# UNVERIFIED = a Cisco page seen only as a search snippet, OURS = our choice.
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Threshold:
    key: str
    label: str
    unit: str
    strict: float
    strict_tag: str
    relaxed: float
    relaxed_tag: str


THRESHOLD_TABLE = (
    Threshold("rssi_warn", "RSSI warn below", "dBm", -67, "UNVERIFIED", -80, "CISCO"),
    Threshold("rssi_poor", "RSSI called poor below", "dBm", -75, "OURS", -75, "OURS"),
    Threshold("snr_warn", "SNR warn below", "dB", 25, "UNVERIFIED", 20, "OURS"),
    Threshold(
        "util_warn",
        "Channel utilisation warn above",
        "%",
        40,
        "UNVERIFIED",
        80,
        "CISCO",
    ),
    Threshold(
        "noise_warn",
        "Serving-channel noise warn above",
        "dBm",
        -70,
        "CISCO",
        -70,
        "CISCO",
    ),
    Threshold(
        "interference_warn", "Interference warn above", "%", 10, "CISCO", 10, "CISCO"
    ),
    Threshold(
        "retry_pct", "Data retries / packets sent above", "%", 10, "OURS", 10, "OURS"
    ),
    Threshold("drop_pct", "Tx drops / packets sent above", "%", 1, "OURS", 1, "OURS"),
    Threshold(
        "min_packets",
        "Packets needed before judging retries/drops",
        "packets",
        100,
        "OURS",
        100,
        "OURS",
    ),
    Threshold("rate_mcs", "Rate poor at MCS or lower", "MCS", 2, "OURS", 2, "OURS"),
    Threshold(
        "rate_legacy",
        "Rate poor at legacy rate or lower",
        "Mbps",
        12,
        "OURS",
        12,
        "OURS",
    ),
    Threshold(
        "roams_per_hour", "Associations in log above", "per hour", 6, "OURS", 6, "OURS"
    ),
)
THRESHOLDS = {t.key: t for t in THRESHOLD_TABLE}


class Limits:
    """Threshold values for strict (default) or relaxed mode."""

    def __init__(self, relaxed: bool):
        self.relaxed = relaxed

    def v(self, key):
        t = THRESHOLDS[key]
        return t.relaxed if self.relaxed else t.strict

    def text(self, key):
        t = THRESHOLDS[key]
        tag = t.relaxed_tag if self.relaxed else t.strict_tag
        mode = "relaxed" if self.relaxed else "strict"
        return f"{self.v(key)} {t.unit} ({mode}, {tag})"


KEY_METRICS = ("state", "rssi", "snr", "util", "interference")
# An unknown in any of these blocks the all-clear. "run": an offline capture
# that cannot show how many samples the original run took.
BLOCKING = (*KEY_METRICS, "run")
METRIC_NAMES = {
    "state": "Client state",
    "rssi": "RSSI",
    "snr": "SNR",
    "util": "Channel utilisation",
    "interference": "Interference on the serving channel",
    "noise": "Noise on the serving channel",
    "rate": "Current rate",
    "retries": "Data retry rate",
    "drops": "Tx drop rate",
    "log": "Wireless log history",
    "run": "Samples taken by the original run",
}
NEXT = {
    "state": "The client is not in Run. It may be joining, failing authentication or held. Read events.txt.",
    "rssi": "Signal is weak. Check AP placement and coverage, and test closer to the AP.",
    "snr": "Signal is low or noise is high. Check for interference and AP placement.",
    "util": "The channel is busy. Check how many clients share this AP and the channel plan.",
    "noise": "Non-Wi-Fi noise on this channel. Look for interference sources or change channel.",
    "interference": "Other devices use this channel. Check neighbouring APs and the channel plan.",
    "retries": "Many frames are resent. Usually weak signal or interference; see RSSI, SNR and interference.",
    "drops": "The controller is dropping frames to this client. Check retries and signal.",
    "rate": "The link runs at a very low rate. Check signal; the client may be at the cell edge.",
    "roams": "The client re-associates often. Check coverage overlap, 802.11k/v/r and the client driver.",
    "delete": "The controller deleted the client entry. Read the reason in events.txt.",
    "band": "2.4 GHz is slower and busier. Check whether the client can use 5 GHz.",
    "absent": "Client is not on the controller. Check it is connected, and the MAC or IP is right.",
    "dropped": "The client left the controller during sampling. Check events.txt for the reason.",
}

# --------------------------------------------------------------------------
# Validation and command building
# --------------------------------------------------------------------------

MAC_ANY = re.compile(
    r"(?<![0-9A-Fa-f:-])(?<![0-9A-Fa-f]\.)"
    r"(?:(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}"
    r"|(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}"
    r"|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})"
    r"(?![0-9A-Fa-f:-]|\.[0-9A-Fa-f])"
)
MAC_INPUT = re.compile(
    r"(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}|(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|[0-9a-f]{12}",
    re.IGNORECASE,
)
AP_NAME = re.compile(r"[A-Za-z0-9_.:-]+")
BAND_WORD = {"2.4": "24ghz", "5": "5ghz", "6": "6ghz", "24": "24ghz"}
BAND_NAME = {"24ghz": "2.4 GHz", "5ghz": "5 GHz", "6ghz": "6 GHz"}


def norm_mac(value):
    """Return dotted lower-case form, or None if not a MAC."""
    if not isinstance(value, str) or not MAC_INPUT.fullmatch(value.strip()):
        return None
    digits = re.sub(r"[.:-]", "", value.strip()).lower()
    return f"{digits[0:4]}.{digits[4:8]}.{digits[8:12]}"


def valid_ap_name(value):
    return isinstance(value, str) and AP_NAME.fullmatch(value) is not None


def parse_ip(value):
    try:
        return ipaddress.ip_address(str(value).strip())
    except ValueError:
        return None


FORBIDDEN_WORDS = {
    "redirect", "tofile", "to-file", "debug", "internal", "clear", "configure",
    "conf", "copy", "delete", "write", "reload", "erase", "terminal", "no",
}  # fmt: skip


class Cmd(str):
    """A command built from a fixed template and validated values.

    `safe` holds the validated values (MAC, AP name). They are exempt from the
    forbidden-word check, because an AP may legitimately be named "Internal".
    """

    safe: tuple = ()

    def __new__(cls, text, safe=()):
        obj = super().__new__(cls, text)
        obj.safe = tuple(safe)
        return obj


def check_command(command, safe=()):
    """Refuse anything that is not a plain `show` command. Raises ValueError."""
    safe = set(safe) | set(getattr(command, "safe", ()))
    if not isinstance(command, str) or not re.fullmatch(
        r"show [A-Za-z0-9_.: -]+", command
    ):
        raise ValueError("Refused a command that is not a plain show command")
    words = {w.lower() for w in command.split()[1:] if w not in safe}
    if FORBIDDEN_WORDS & words:
        raise ValueError("Refused a command containing a forbidden word")
    return command


def need_mac(mac):
    value = norm_mac(mac)
    if value is None:
        raise ValueError("Invalid MAC address")
    return value


def cmd_detail(mac):
    mac = need_mac(mac)
    return check_command(Cmd(f"show wireless client mac-address {mac} detail", (mac,)))


def cmd_mobility_history(mac):
    mac = need_mac(mac)
    return check_command(
        Cmd(f"show wireless client mac-address {mac} mobility history", (mac,))
    )


def cmd_mobility_stats(mac):
    mac = need_mac(mac)
    return check_command(
        Cmd(f"show wireless client mac-address {mac} stats mobility", (mac,))
    )


def cmd_log(mac, hours):
    if not isinstance(hours, int) or isinstance(hours, bool) or not 1 <= hours <= 720:
        raise ValueError("Invalid hours")
    mac = need_mac(mac)
    return check_command(
        Cmd(
            f"show logging profile wireless start last {hours} hours filter mac {mac}",
            (mac,),
        )
    )


def cmd_rf(band, ap):
    if band not in BAND_WORD.values() or not valid_ap_name(ap):
        raise ValueError("Invalid band or AP name")
    return check_command(Cmd(f"show ap auto-rf dot11 {band} {ap}", (ap,)))


# --------------------------------------------------------------------------
# Session: the only place commands are sent
# --------------------------------------------------------------------------

REJECTED = re.compile(
    r"^\s*(%\s*(invalid|incomplete|ambiguous|unrecognized|unknown|error)"
    r"|command authorization failed|authorization failed|command rejected)",
    re.IGNORECASE | re.MULTILINE,
)


@dataclass
class Result:
    ok: bool
    output: str = ""
    error: str = ""
    transport: bool = False  # the command raised: the connection may be gone


class Session:
    def __init__(self, ssh, mask=None):
        self.ssh = ssh
        self.mask = mask  # masks device-sourced names (AP) in the echoed command
        self.log = []  # (label, command, Result)

    def shown(self, command):
        """The command as echoed: AP names from the controller are free text."""
        safe = set(getattr(command, "safe", ()))
        if self.mask is None or not safe:
            return command
        return " ".join(
            self.mask(w) if w in safe and norm_mac(w) is None else w
            for w in command.split(" ")
        )

    def run(self, command, label, timeout=120):
        check_command(command)
        print("  " + self.shown(command), flush=True)
        try:
            output = self.ssh.send_command(command, read_timeout=timeout)
        except Exception as error:  # noqa: BLE001 - a failed command must not end the run
            result = Result(False, "", f"{type(error).__name__}", transport=True)
        else:
            output = output if isinstance(output, str) else ""
            if REJECTED.search(output):
                result = Result(False, output, "controller rejected the command")
            else:
                result = Result(True, output)
        self.log.append((label, command, result))
        return result


# --------------------------------------------------------------------------
# Parsers
# --------------------------------------------------------------------------


def parse_version(text):
    """Return (major, minor, patch) from `show version` text; patch may be None."""
    for pattern in (
        r"IOS[ -]XE Software,?\s+(?:\([^)]*\),?\s*)?(?:[^,\n]*,\s*)?Version\s+(\d+)\.(\d+)\.(\d+)",
        r"Version\s+(\d+)\.(\d+)\.(\d+)",
    ):
        match = re.search(pattern, text or "")
        if match:
            return tuple(int(x) for x in match.groups())
    match = re.search(r"Version\s+(\d+)\.(\d+)(?![\d.])", text or "")
    if match:
        return int(match.group(1)), int(match.group(2)), None
    return None


def crash_gate(version):
    """Return ('block' | 'ok' | 'unchecked', message). Fails closed on 17.12 or unknown."""
    advice = "Rerun with --accept-crash-risk to accept the risk."
    if version is None:
        return "block", (
            "Software version could not be read, so the CSCwj85091 fix (controller "
            "reloads on 'show wireless client mac-address <mac> detail', resolved in "
            f"17.12.5) could not be checked. {advice}"
        )
    major, minor, patch = version
    shown = f"{major}.{minor}" + ("" if patch is None else f".{patch}")
    if (major, minor) == (17, 12):
        if patch is None:
            return "block", (
                f"Controller runs {shown} with no patch number, so the CSCwj85091 fix "
                f"(resolved in 17.12.5) could not be confirmed. {advice}"
            )
        if patch < 5:
            return "block", (
                f"Controller runs {shown}. Cisco bug CSCwj85091 (controller reloads on "
                "'show wireless client mac-address <mac> detail') is listed as resolved in "
                f"17.12.5. Upgrade, or {advice[0].lower() + advice[1:]}"
            )
        return "ok", f"Controller runs {shown} (CSCwj85091 resolved in 17.12.5)."
    return (
        "unchecked",
        f"Controller runs {shown}; the CSCwj85091 fix was not checked for this release.",
    )


def parse_ip_lookup(text, address):
    """MACs on lines holding `address` as a whole token. Returns a set of dotted MACs."""
    target = parse_ip(address)
    found = set()
    for line in text.splitlines():
        if any(parse_ip(tok.strip(",;()[]")) == target for tok in line.split()):
            found.update(norm_mac(m.group(0)) for m in MAC_ANY.finditer(line))
    return found


def looks_like_summary(text):
    """True when the text is recognisably `show wireless client summary` output."""
    return bool(
        re.search(r"Number of Clients\s*:\s*\d+", text or "", re.IGNORECASE)
        or re.search(r"MAC Address\s+AP Name", text or "", re.IGNORECASE)
    )


def parse_summary_row(text, mac):
    """Find the client's row in `show wireless client summary`."""
    for line in text.splitlines():
        tokens = line.split()
        for i, tok in enumerate(tokens):
            if norm_mac(tok) == mac:
                row = {
                    "ap": tokens[i + 1] if len(tokens) > i + 1 else None,
                    "state": None,
                }
                if len(tokens) > i + 4 and tokens[i + 3].isdigit():
                    row["state"] = tokens[i + 4]
                return row
    return None


DETAIL_LABELS = {
    "mac": ("client mac address",),
    "ip": ("client ipv4 address",),
    "username": ("client username",),
    "ap": ("ap name",),
    "ap_slot": ("ap slot",),
    "client_state": ("client state",),
    "ssid": ("wireless lan network name (ssid)", "ssid"),
    "bssid": ("bssid",),
    "protocol": ("protocol",),
    "channel": ("channel",),
    "rate": ("current rate",),
    "pm_state": ("policy manager state",),
    "rssi": ("radio signal strength indicator",),
    "snr": ("signal to noise ratio",),
    "retries": ("number of data retries",),
    "sent": ("number of packets sent to client",),
    "drops": ("number of tx total dropped packets",),
    "decrypt": ("number of decrypt failed packets",),
    "mic": ("number of mic failed packets",),
}
INT_FIELDS = ("ap_slot", "rssi", "snr", "retries", "sent", "drops", "decrypt", "mic")
COUNTERS = ("retries", "sent", "drops", "decrypt", "mic")
LABEL_LINE = re.compile(r"^\s*([^:]{2,80}?)\s*:\s*(\S.*?)\s*$")
NO_VALUE = {"", "n/a", "na", "none", "unknown", "-", "<none>", "(none)"}


def first_int(value):
    match = re.search(r"-?\d+", value or "")
    return int(match.group(0)) if match else None


def label_values(text):
    """Map normalised label -> first value seen. Later repeats never overwrite."""
    data = {}
    for line in text.splitlines():
        match = LABEL_LINE.match(line)
        if match:
            data.setdefault(" ".join(match.group(1).lower().split()), match.group(2))
    return data


def parse_detail(text):
    data = label_values(text)
    out = {}
    for field_name, labels in DETAIL_LABELS.items():
        value = next((data[x] for x in labels if x in data), None)
        if value is not None and field_name in INT_FIELDS:
            value = first_int(value)
        out[field_name] = value
    if out["username"] is not None and out["username"].strip().lower() in NO_VALUE:
        out["username"] = None
    return {k: v for k, v in out.items() if v is not None}


def detect_band(protocol, channel):
    """Return '24ghz', '5ghz', '6ghz' or None. Never guesses."""
    proto = (protocol or "").lower()
    word = re.search(r"(2\.4|\b5|\b6)\s*-?\s*ghz", proto)
    if word:
        return BAND_WORD[word.group(1).strip()]
    number = first_int(channel)
    gens = set(re.findall(r"11(ac|ax|be|a|b|g|n)", proto))
    if gens & {"b", "g"} and not gens & {"a", "ac", "ax", "be"}:
        return "24ghz"
    if gens and gens <= {"a", "ac"}:
        return "5ghz"
    if gens == {"n"} and number is not None:
        if 1 <= number <= 14:
            return "24ghz"
        if 36 <= number <= 177:
            return "5ghz"
    return None


def parse_rate(text):
    """Return ('mcs', n) / ('legacy', mbps) / None."""
    value = (text or "").strip()
    match = re.search(r"\bm(\d+)\s*ss\d+", value, re.IGNORECASE) or re.search(
        r"\bmcs\s*(\d+)", value, re.IGNORECASE
    )
    if match:
        return "mcs", int(match.group(1))
    match = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(?:mbps)?", value, re.IGNORECASE)
    if match:
        return "legacy", float(match.group(1))
    return None


def parse_rf(text, channel, slot=None):
    """Utilisation, attached clients, and noise/interference on `channel`.

    `slot` is the client's AP slot. With `slot` known, only a block whose Slot ID
    is readable and equal to it is used: a block with a different, missing or
    unreadable Slot ID is never used. With `slot` unknown, a single block is
    used (the command already names the band) and several blocks are refused.
    """
    out = {}
    parts = re.split(r"(?m)^\s*Slot ID\s*:\s*", text)
    has_ids = len(parts) > 1
    blocks = parts[1:] if has_ids else parts
    out["slots"] = len(blocks)
    if slot is not None:

        def usable(block):
            block_slot = first_int(block.split("\n", 1)[0]) if has_ids else None
            return block_slot is not None and block_slot == slot

        blocks = [b for b in blocks if usable(b)]
    if len(blocks) != 1:
        out["error"] = (
            "more than one radio slot in the output; cannot tell which one serves the client"
            if slot is None
            else f"no single radio block with Slot ID {slot} in the output"
        )
        return out
    block = blocks[0]
    util = re.search(r"Channel Utilization\s*:\s*(\d+)\s*%", block, re.IGNORECASE)
    if util:
        out["util"] = int(util.group(1))
    attached = re.search(r"Attached Clients\s*:\s*(\d+)", block, re.IGNORECASE)
    if attached:
        out["attached"] = int(attached.group(1))
    if channel is not None:
        for line in block.splitlines():
            noise = re.match(r"^\s*Channel\s+(\d+)\s*:\s*(-?\d+)\s*dBm\s*$", line)
            if noise and int(noise.group(1)) == channel:
                out["noise"] = int(noise.group(2))
            busy = re.match(
                r"^\s*Channel\s+(\d+)\s*:\s*-?\d+\s*dBm\s*@\s*(\d+)\s*%\s*busy",
                line,
                re.IGNORECASE,
            )
            if busy and int(busy.group(1)) == channel:
                out["interference"] = int(busy.group(2))
    return out


def summarise_log(text):
    lines = [x for x in text.splitlines() if x.strip()]
    return {
        "lines": lines,
        "assoc": sum(
            1 for x in lines if re.search(r"association received", x, re.IGNORECASE)
        ),
        "deletes": sum(1 for x in lines if re.search(r"delete", x, re.IGNORECASE)),
    }


# --------------------------------------------------------------------------
# Sampling
# --------------------------------------------------------------------------

SAMPLE_FIELDS = (
    "state", "client_state", "ap", "ap_slot", "bssid", "ssid", "band", "channel", "protocol",
    "rate", "rssi", "snr", "retries", "sent", "drops", "decrypt", "mic", "util",
    "noise", "interference", "attached", "username", "ip",
)  # fmt: skip


class TransportFailure(Exception):
    """A command raised, so the SSH connection may be gone. Sampling ends."""


class CheckStop(Exception):
    """The run cannot continue; the message says why."""


@dataclass
class Report:
    mac: str | None
    host: str
    relaxed: bool
    hours: int
    interval: int
    session: Session | None = None
    version: tuple | None = None
    notes: list = field(default_factory=list)
    samples: list = field(default_factory=list)
    log: dict | None = None
    log_error: str = ""
    mobility: dict = field(default_factory=dict)
    users: set = field(default_factory=set)
    prompt: str = ""
    started: str = ""
    requested: int = 1
    incomplete: str = ""  # why sampling stopped early, if it did
    band: str | None = None  # manual --band override
    login: str = ""
    show_users: bool = False
    offline: str = ""  # set for an offline re-check
    unverified: str = ""  # offline: why the sample count cannot be confirmed

    def identities(self):
        """The strings that identify a user. The one set every output masks."""
        return user_identities(self.users | {self.login})

    def m(self, value):
        """Mask free device text (log, mobility, AP and SSID names).

        Never used on structured values (state, band, channel, protocol, rate,
        BSSID, IP, numbers) or on the script's own wording.
        """
        if self.show_users:
            return str(value)
        return mask_text(str(value), self.identities())

    def user(self, value):
        """The username field itself: replaced whole unless --show-usernames."""
        return value if self.show_users else "<user>"


def new_sample(index):
    sample = dict.fromkeys(SAMPLE_FIELDS)
    sample.update(index=index, time=datetime.now().isoformat(timespec="seconds"))
    sample.update(present=False, absent="", why={}, band_conflict=False)
    return sample


def need(sess, command, label, **kwargs):
    """Run a command; a command that raises ends sampling (transport failure)."""
    result = sess.run(command, label, **kwargs)
    if result.transport:
        raise TransportFailure(f"{label} failed ({result.error})")
    return result


def slot_fallback(sess, s, index):
    """Find the band by asking each band's auto-rf for the client's AP slot.

    Accepts a band only if exactly one block has Slot ID == the client's AP slot
    and lists the client's serving channel. Returns (band, parsed) or (None, None).
    """
    found = []
    for word in ("24ghz", "5ghz", "6ghz"):
        rf = need(sess, cmd_rf(word, s["ap"]), f"auto_rf_{word}_s{index}")
        if rf.ok:
            parsed = parse_rf(rf.output, s["channel"], slot=s["ap_slot"])
            if "error" not in parsed and (
                "noise" in parsed or "interference" in parsed
            ):
                found.append((word, parsed))
    return found[0] if len(found) == 1 else (None, None)


def take_sample(sess, report, index):
    mac = report.mac
    s = new_sample(index)
    summary = need(sess, "show wireless client summary", f"client_summary_s{index}")
    row = parse_summary_row(summary.output, mac) if summary.ok else None
    if summary.ok and row is None and looks_like_summary(summary.output):
        s["absent"] = "not_found"
        return s
    if not summary.ok:
        s["why"]["summary"] = summary.error
    elif row is None:
        s["why"]["summary"] = "output was not recognisable as a client summary"
    detail = need(sess, cmd_detail(mac), f"client_detail_s{index}")
    data = parse_detail(detail.output) if detail.ok else {}
    if detail.ok and data.get("mac") and norm_mac(data["mac"]) != mac:
        data = {}
        detail = Result(False, detail.output, "detail was for a different client")
    if row is None and not data:
        s["absent"] = "unreadable"
        s["why"]["detail"] = detail.error or "no recognised fields in the detail output"
        return s
    s["present"] = True
    if not data:
        s["why"]["detail"] = detail.error or "no recognised fields in the detail output"
    for key in SAMPLE_FIELDS:
        if key in data:
            s[key] = data[key]
    s["state"] = data.get("pm_state") or (row or {}).get("state")
    s["ap"] = data.get("ap") or (row or {}).get("ap")
    if data.get("username"):
        report.users.add(data["username"])
    detected = detect_band(data.get("protocol"), data.get("channel"))
    conflict = bool(report.band and detected and report.band != detected)
    s["band"] = None if conflict else report.band or detected
    s["band_conflict"] = conflict
    s["channel"] = first_int(data.get("channel"))
    parsed = None
    if conflict:
        note = (
            f"WARNING: --band {BAND_NAME[report.band]} conflicts with the band in the "
            f"client's Protocol text ({BAND_NAME[detected]}). The RF check was skipped. "
            "Rerun without --band, or with the right one."
        )
        if note not in report.notes:
            report.notes.append(note)
        s["why"]["rf"] = "--band conflicts with the Protocol band; RF check skipped"
    elif not data:
        s["why"]["rf"] = "detail unreadable, so band and AP are unknown"
    elif not s["ap"]:
        s["why"]["rf"] = "AP name not found"
    elif not valid_ap_name(s["ap"]):
        s["why"]["rf"] = "AP name has unusual characters; command not sent"
    elif s["band"] is None and s["ap_slot"] is not None and s["channel"] is not None:
        s["band"], parsed = slot_fallback(sess, s, index)
        if s["band"]:
            note = "Band came from the AP slot fallback (unverified on 17.12)."
            if note not in report.notes:
                report.notes.append(note)
        else:
            s["why"]["rf"] = (
                "band could not be told from Protocol and Channel, and the AP slot "
                "did not pick exactly one band; RF check skipped (try --band)"
            )
    elif s["band"] is None:
        s["why"]["rf"] = (
            "band could not be told from Protocol and Channel; RF check skipped (try --band)"
        )
    else:
        rf = need(sess, cmd_rf(s["band"], s["ap"]), f"auto_rf_s{index}")
        if not rf.ok:
            s["why"]["rf"] = rf.error
        else:
            parsed = parse_rf(rf.output, s["channel"], slot=s["ap_slot"])
    if parsed is not None:
        if "error" in parsed:
            s["why"]["rf"] = parsed["error"]
        for key in ("util", "noise", "interference", "attached"):
            s[key] = parsed.get(key)
        if "error" not in parsed and s["util"] is None and s["interference"] is None:
            s["why"]["rf"] = "no recognised lines in the auto-rf output"
    return s


def run_check(ssh, args, report):
    """Collect everything. Raises CheckStop when the run must not continue."""
    sess = report.session = Session(ssh, report.m)
    try:
        report.prompt = ssh.find_prompt()
    except Exception:  # noqa: BLE001 - the prompt only helps redaction; any failure is fine
        report.prompt = ""
    version = sess.run("show version", "show_version")
    report.version = parse_version(version.output) if version.ok else None
    verdict, message = crash_gate(report.version)
    if verdict == "block" and not args.accept_crash_risk:
        raise CheckStop(message)
    if verdict == "block":
        report.notes.append("WARNING: crash risk accepted. " + message)
    elif verdict == "unchecked":
        report.notes.append("WARNING: " + message)
    if report.mac is None:
        lookup = sess.run(
            "show wireless device-tracking database ip", "device_tracking_ip"
        )
        if not lookup.ok:
            raise CheckStop(
                f"Could not read the device-tracking database ({lookup.error})."
            )
        macs = parse_ip_lookup(lookup.output, args.ip)
        if not macs:
            raise CheckStop(
                f"No client with address {args.ip} in the device-tracking database. Try --mac."
            )
        if len(macs) > 1:
            raise CheckStop(
                f"Address {args.ip} maps to several MACs ({', '.join(sorted(macs))}). Use --mac."
            )
        report.mac = macs.pop()
        print(f"Resolved {args.ip} to {report.mac}")
    collect(sess, report, args.repeat, args.interval, args.log_hours)


def collect(sess, report, repeat, interval, log_hours):
    """Take the samples, then read mobility and the log. Live and offline share it.

    `log_hours` None means the log window is unknown: the log is not read.
    """
    report.requested = repeat
    try:
        for index in range(1, repeat + 1):
            print(f"Sample {index}/{repeat}", flush=True)
            report.samples.append(take_sample(sess, report, index))
            if index < repeat and interval:
                time.sleep(interval)
    except TransportFailure as failure:
        report.incomplete = f"connection problem: {failure}"
        return
    if any(s["present"] for s in report.samples):
        for key, command in (
            ("mobility history", cmd_mobility_history(report.mac)),
            ("stats mobility", cmd_mobility_stats(report.mac)),
        ):
            result = sess.run(command, key.replace(" ", "_"))
            # (device text, script's own message): only the device text is masked
            report.mobility[key] = (
                (result.output, "")
                if result.ok
                else ("", f"(not available: {result.error})")
            )
    if log_hours is None:
        report.log_error = "the log window could not be read from the capture"
        return
    result = sess.run(cmd_log(report.mac, log_hours), "wireless_log", timeout=600)
    if result.ok:
        report.log = summarise_log(result.output)
    else:
        report.log_error = result.error


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------


@dataclass
class Analysis:
    findings: list = field(default_factory=list)  # (title, detail, threshold, next)
    notes: list = field(default_factory=list)
    unknown: list = field(default_factory=list)  # (metric key, reason)
    values: dict = field(default_factory=dict)
    finding_keys: list = field(default_factory=list)  # NEXT key of each finding
    contrib: list = field(default_factory=list)  # (cause key or None, note text)
    causes: list = field(default_factory=list)  # ranked, see build_verdict
    also: list = field(default_factory=list)  # notes that belong to no cause
    cause_state: str = "none"  # found | undetermined | none

    @property
    def key_unknown(self):
        return [m for m, _ in self.unknown if m in BLOCKING]


def counter_pairs(samples):
    """Counter deltas between consecutive present samples (gaps are bridged).

    A counter that went down means the client reconnected; that interval is
    skipped. Returns (pairs, reset sample indexes, cumulative?). One present
    sample is judged on its cumulative counters.
    """
    present = [s for s in samples if s["present"]]
    if len(present) < 2:
        return (
            [{k: s[k] for k in COUNTERS if s[k] is not None} for s in present],
            [],
            True,
        )
    pairs, resets = [], []
    for prev, cur in itertools.pairwise(present):
        delta, reset = {}, False
        for key in COUNTERS:
            a, b = prev[key], cur[key]
            if a is None or b is None:
                continue
            if b < a:
                reset = True
                break
            delta[key] = b - a
        if reset:
            resets.append(cur["index"])
        else:
            pairs.append(delta)
    return pairs, resets, False


# Likely cause. The grouping and the order are OURS (Cisco publishes neither).
# Rule: root causes before symptoms. The order is connection, coverage, channel,
# roaming, link quality. A cause is listed only when a finding backs it.
CAUSE_ORDER = ("connection", "coverage", "channel", "roaming", "link")
CAUSES = {
    "connection": (
        "Not connected or not in Run",
        "Get the client into Run first: check authentication and read events.txt.",
    ),
    "coverage": (
        "Coverage (weak signal)",
        "Test closer to the AP and check AP placement and coverage.",
    ),
    "channel": (
        "Channel (busy, noisy or shared)",
        "Check how many clients share this AP and the channel plan; look for interference.",
    ),
    "roaming": (
        "Roaming or disconnects",
        "Check coverage overlap, 802.11k/v/r and the client driver; read events.txt.",
    ),
    "link": (
        "Link quality (lost frames or low rate)",
        "Check signal and channel first, then the client's Wi-Fi driver.",
    ),
}
FINDING_CAUSE = {
    "state": "connection", "absent": "connection",
    "rssi": "coverage", "snr": "coverage",
    "util": "channel", "noise": "channel", "interference": "channel",
    "roams": "roaming", "delete": "roaming", "dropped": "roaming",
    "retries": "link", "drops": "link", "rate": "link",
}  # fmt: skip


def build_verdict(an, report):
    """Fill an.causes, an.also and an.cause_state from the findings. No new checks."""
    groups = {}
    for (title, detail, _, _), key in zip(an.findings, an.finding_keys):
        groups.setdefault(FINDING_CAUSE[key], []).append(f"{title}: {detail}")
    an.causes = []
    for cause in CAUSE_ORDER:
        if cause in groups:
            name, step = CAUSES[cause]
            extra = [text for c, text in an.contrib if c == cause]
            an.causes.append(
                {
                    "key": cause,
                    "name": name,
                    "findings": groups[cause],
                    "evidence": groups[cause] + extra,
                    "next": step,
                }
            )
    an.also = [text for c, text in an.contrib if c not in groups]
    stopped = bool(report.incomplete) or len(report.samples) < report.requested
    if an.causes:
        an.cause_state = "found"
    elif stopped or an.key_unknown:
        an.cause_state = "undetermined"
    else:
        an.cause_state = "none"


def verdict_lines(an, report):
    """The likely-cause block. One block, no blank line."""
    done = len(report.samples)
    stopped = bool(report.incomplete) or done < report.requested

    def names(keys):
        return ", ".join(METRIC_NAMES.get(k, k) for k in keys)

    unknown = [k for k, _ in an.unknown]
    lines = []
    if an.cause_state == "found":
        lines.append(
            "LIKELY CAUSE (ranked by our own rule, OURS; the rule is in the README):"
        )
        for n, cause in enumerate(an.causes, 1):
            tag = "MOST LIKELY" if n == 1 else "ALSO"
            lines.append(f"{n}. {tag} - {cause['name']}")
            lines.append("   Evidence: " + "; ".join(cause["evidence"]))
            lines.append("   Next: " + cause["next"])
        if stopped:
            lines.append(f"   Based on the {done} of {report.requested} samples taken.")
        if unknown:
            lines.append(
                f"   Not checked (unknown): {names(unknown)}. Another cause may be hidden."
            )
    elif an.cause_state == "undetermined":
        reasons = []
        if stopped:
            reasons.append(
                f"The run stopped early ({done} of {report.requested} samples)."
            )
        if an.key_unknown:
            reasons.append(f"Key metrics unknown: {names(an.key_unknown)}.")
        lines.append("LIKELY CAUSE: cannot be determined. " + " ".join(reasons))
    else:
        lines.append("LIKELY CAUSE: none found in the metrics that were read.")
        if unknown:
            lines.append(f"   Not checked (unknown): {names(unknown)}.")
    lines.extend(f"   Also noted: {text}" for text in an.also)
    return lines


def sample_reason(s, key):
    """Why sample `s` gave no value for `key` (s is present or unreadable)."""
    if not s["present"]:
        why = "; ".join(f"{k}: {v}" for k, v in s["why"].items() if v)
        return "client could not be read" + (f" ({why})" if why else "")
    return s["why"].get(SAMPLE_GROUP.get(key, "detail")) or "value not in the output"


def unread_samples(samples, key):
    """The per-sample unknown rule: [(index, reason)] for every sample that
    should have given `key` and did not.

    A sample where the client is present, or where it could not be read at all
    (absent == "unreadable"), should give every per-sample metric. A sample
    where the client was confirmed not on the controller (absent ==
    "not_found") gives none; analyse() covers each such sample with a finding.
    """
    return [
        (s["index"], sample_reason(s, key))
        for s in samples
        if s["absent"] != "not_found" and (not s["present"] or s[key] is None)
    ]


def describe_unread(misses, samples):
    """One reason text; samples are named when the run took more than one."""
    if len(samples) == 1:
        return misses[0][1]
    by_reason = {}
    for index, reason in misses:
        by_reason.setdefault(reason, []).append(str(index))
    return "; ".join(
        f"not read at sample{'s' if len(idx) > 1 else ''} {', '.join(idx)}: {reason}"
        for reason, idx in by_reason.items()
    )


SAMPLE_GROUP = {"rssi": "detail", "snr": "detail", "state": "detail", "rate": "detail",
                "util": "rf", "interference": "rf", "noise": "rf"}  # fmt: skip


def analyse(report):
    limits = Limits(report.relaxed)
    an = Analysis()
    samples = report.samples
    present = [s for s in samples if s["present"]]

    def add_unknown(key, reason):
        an.unknown.append((key, reason))

    def judged(key):
        """Values from the samples that read `key`. If any sample that should
        have read it did not, `key` is UNKNOWN for the run (no all-clear), and
        the values that were read still give their findings."""
        vals = [s[key] for s in present if s[key] is not None]
        misses = unread_samples(samples, key)
        if misses:
            add_unknown(key, describe_unread(misses, samples))
        elif not vals:
            add_unknown(
                key,
                "no sample was taken"
                if not samples
                else "client not found on the controller",
            )
        return vals

    def finding(title, detail, key, threshold_key=None, threshold_text=None):
        thr = threshold_text or (limits.text(threshold_key) if threshold_key else "")
        an.findings.append((title, detail, thr, NEXT[key]))
        an.finding_keys.append(key)

    # Every not_found sample is covered by a finding: "not on the controller"
    # (before the client was first seen, or in every sample) or "disappeared".
    before = [s["index"] for s in samples if s["absent"] == "not_found"]
    if present:
        before = [i for i in before if i < present[0]["index"]]
    if before:
        detail = "not in 'show wireless client summary'"
        if present:
            gap = (
                f"sample {before[0]}"
                if len(before) == 1
                else f"samples {before[0]}-{before[-1]}"
            )
            detail = (
                f"not on the controller at {gap}; it appeared at sample "
                f"{present[0]['index']}"
            )
        finding("Client not on the controller", detail, "absent", threshold_text="n/a")
    if len(samples) > 1:
        was = False  # False: not seen yet, True: seen, None: gone
        for s in samples:
            if s["present"]:
                if was is None:
                    an.notes.append(f"Client came back at sample {s['index']}.")
                was = True
            elif s["absent"] == "not_found" and was:
                finding(
                    "Client disappeared from the controller",
                    f"gone at sample {s['index']}",
                    "dropped",
                    threshold_text="n/a",
                )
                was = None
        for prev, cur in itertools.pairwise(present):
            if cur["index"] == prev["index"] + 1 and (
                (prev["ap"] and cur["ap"] and prev["ap"] != cur["ap"])
                or (prev["bssid"] and cur["bssid"] and prev["bssid"] != cur["bssid"])
            ):
                m = report.m  # AP names are free text; BSSIDs are structured
                text = (
                    f"Roam between samples {prev['index']} and {cur['index']}: "
                    f"{m(prev['ap'])} ({prev['bssid']}) -> {m(cur['ap'])} ({cur['bssid']})."
                )
                an.notes.append(text)
                an.contrib.append(("roaming", text))
    # The per-sample metrics, all through judged() (one rule, see unread_samples).
    states = judged("state")
    if states:
        bad = [x for x in states if x.strip().lower() != "run"]
        an.values["state"] = states[-1]
        if bad:
            finding(
                "Client not in Run",
                f"state {bad[-1]}",  # structured value: never masked
                "state",
                threshold_text="must be Run",
            )
    for key, name, lim in (
        ("rssi", "Weak signal", "rssi_warn"),
        ("snr", "Low SNR", "snr_warn"),
    ):
        vals = judged(key)
        if vals:
            an.values[key] = (min(vals), max(vals))
        if vals and min(vals) < limits.v(lim):
            word = ""
            if key == "rssi" and min(vals) < limits.v("rssi_poor"):
                word = f" (poor: below {THRESHOLDS['rssi_poor'].strict} dBm, OURS)"
            finding(
                name,
                f"{key.upper()} {min(vals)} (highest {max(vals)}){word}",
                key,
                lim,
            )
    # A --band conflict is no special case: the sample's RF values are None
    # with a reason, so judged() makes the RF metrics UNKNOWN for the run.
    for key, name, lim in (("util", "Busy channel", "util_warn"),
                           ("noise", "High noise", "noise_warn"),
                           ("interference", "Interference", "interference_warn")):  # fmt: skip
        vals = judged(key)
        if not vals:
            continue
        an.values[key] = (min(vals), max(vals))
        if max(vals) > limits.v(lim):
            finding(name, f"{METRIC_NAMES[key]} {max(vals)}", key, lim)
    if present:
        bands = {s["band"] for s in present if s["band"]}
        if "24ghz" in bands:
            text = "Client is on 2.4 GHz (OURS). " + NEXT["band"]
            an.notes.append(text)
            an.contrib.append((None, text))
        rates = [parse_rate(s["rate"]) for s in present if s["rate"]]
        rates = [r for r in rates if r]
        if not rates:
            add_unknown("rate", "Current Rate missing or not understood")
        else:
            poor = [r for r in rates if (r[0] == "mcs" and r[1] <= limits.v("rate_mcs"))
                    or (r[0] == "legacy" and r[1] <= limits.v("rate_legacy"))]  # fmt: skip
            if poor:
                kind, val = poor[-1]
                shown = f"MCS {val}" if kind == "mcs" else f"{val:g} Mbps"
                thr = f"MCS <= {limits.v('rate_mcs')} or legacy <= {limits.v('rate_legacy')} Mbps (OURS)"
                finding("Very low rate", shown, "rate", threshold_text=thr)
        pairs, resets, cumulative = counter_pairs(samples)
        span = "since the client associated" if cumulative else "between samples"
        for idx in resets:
            an.notes.append(
                f"A counter went down at sample {idx}: the client reconnected. That interval is not judged."
            )
        min_packets = limits.v("min_packets")
        for key, name, lim in (
            ("retries", "Many data retries", "retry_pct"),
            ("drops", "Many Tx drops", "drop_pct"),
        ):
            both = [d for d in pairs if key in d and "sent" in d]
            sent, count = sum(d["sent"] for d in both), sum(d[key] for d in both)
            if sent < min_packets:
                if both:
                    why = f"only {sent} packets sent {span}; at least {min_packets:g} needed"
                elif resets:
                    why = (
                        "counters went down (the client reconnected), so no interval "
                        "could be judged"
                    )
                else:
                    why = "counters not in the detail output"
                add_unknown(key, why)
                continue
            an.values[key] = f"{100 * count / sent:.1f}%"
            if count * 100 > limits.v(lim) * sent:
                finding(
                    name,
                    f"{count} of {sent} packets ({100 * count / sent:.1f}%) {span}",
                    key,
                    lim,
                )
        for key, label in (("decrypt", "Decrypt failures"), ("mic", "MIC failures")):
            total = sum(d.get(key, 0) for d in pairs)
            if total > 0:
                text = f"{label}: {total} {span}. Check the client's key/credentials."
                an.notes.append(text)
                an.contrib.append(("link", text))
    if report.unverified:
        add_unknown("run", report.unverified)
    if report.log is None:
        an.unknown.append(("log", report.log_error or "log not collected"))
    else:
        hours = max(report.hours, 1)
        per_hour = report.log["assoc"] / hours
        an.values["assoc_per_hour"] = per_hour
        if per_hour > limits.v("roams_per_hour"):
            finding(
                "Many associations in the log",
                f"{report.log['assoc']} in {hours} h ({per_hour:.1f} per hour)",
                "roams",
                "roams_per_hour",
            )
        if report.log["deletes"]:
            finding(
                "Client delete events in the log",
                f"{report.log['deletes']} line(s) with 'delete'",
                "delete",
                threshold_text="any (OURS)",
            )
    build_verdict(an, report)
    return an


# --------------------------------------------------------------------------
# Masking and output
# --------------------------------------------------------------------------

USER_LINE = re.compile(r"(?i)(\buser(?:name)?\s*[:=]\s*)(\S+)")
LEARN_USER = re.compile(r"(?i)\buser(?:name)?\s*[:=]\s*(\S+)")


def edge_pattern(value):
    return re.compile(
        r"(?<![A-Za-z0-9_.:-])" + re.escape(value) + r"(?![A-Za-z0-9_:-]|\.[A-Za-z0-9])"
    )


# What is masked where (one rule for every output):
# - Structured or enumerated values are never altered: state, band, channel,
#   protocol, rate, BSSID, IP, MAC, numbers, and the script's own wording.
# - Free device text is masked: log lines, mobility text, AP and SSID names,
#   AP names echoed in commands, and in raw/ everything except the values of
#   STRUCTURED_LABELS lines and the columns after the AP name in summary rows.
# - The username field itself is replaced whole.
# Inside free text, every string from user_identities() is masked, plus the
# value after any `user:` / `username=` text (USER_LINE).
STRUCTURED_FIELDS = ("mac", "ip", "ap_slot", "client_state", "bssid", "protocol",
                     "channel", "rate", "pm_state", "rssi", "snr", "retries", "sent",
                     "drops", "decrypt", "mic")  # fmt: skip
STRUCTURED_LABELS = {lab for f in STRUCTURED_FIELDS for lab in DETAIL_LABELS[f]} | {
    "client ipv6 address", "slot id", "radio type", "channel utilization",
    "attached clients",
}  # fmt: skip
SUMMARY_ROW = re.compile(r"^\s*(?:" + MAC_ANY.pattern + r")\s+\S+\s+(?=\S)")
IDENT_BEFORE = r"(?<![A-Za-z0-9_])"
IDENT_AFTER = r"(?![A-Za-z0-9_])(?:\.[A-Za-z0-9][A-Za-z0-9-]*)*"


def user_identities(values):
    """The one definition of the strings that identify a user.

    Each username as reported, plus the bare part of DOMAIN\\user and
    user@domain (applied until nothing changes, so CORP\\bob@x also gives
    bob). Values meaning "no username" (N/A, none) are ignored. Every output
    matches these case-insensitively as whole words (see identity_regex).
    """
    found = set()
    todo = [str(v).strip() for v in values if v is not None]
    while todo:
        value = todo.pop().strip()
        if not value or value.lower() in NO_VALUE or value in found:
            continue
        found.add(value)
        if "\\" in value:
            todo.append(value.rsplit("\\", 1)[1])
        if "@" in value:
            todo.append(value.split("@", 1)[0])
    return found


def alternation(values):
    return "|".join(re.escape(v) for v in sorted(values, key=lambda v: (-len(v), v)))


def identity_regex(identities, group=""):
    """Whole-word, case-insensitive match of any identity, with a domain suffix."""
    inner = alternation(identities)
    inner = f"(?P<{group}>{inner})" if group else f"(?:{inner})"
    return IDENT_BEFORE + inner + IDENT_AFTER


def users_in_text(text):
    """Usernames in structured command output (labelled lines and user= text)."""
    found = {m.group(1) for m in LEARN_USER.finditer(text)}
    for line in text.splitlines():
        match = LABEL_LINE.match(line)
        if match:
            label = " ".join(match.group(1).lower().split())
            if "username" in label or label == "user name":
                found.add(match.group(2))
    return found


def mask_text(text, identities, placeholder="<user>"):
    """Mask user identities in free device text. Never call it on structured values."""
    if identities:
        text = re.sub(
            identity_regex(identities), placeholder, text, flags=re.IGNORECASE
        )
    return USER_LINE.sub(lambda m: m.group(1) + placeholder, text)


# C0 and C1 controls except tab and newline, DEL, and the bidi controls.
CONTROLS = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]"
)


def no_controls(text):
    """Escape control characters (kept visible as \\xNN or \\uNNNN). Every text the
    script prints or saves goes through this; tabs and newlines are kept."""
    return CONTROLS.sub(
        lambda m: (
            f"\\x{ord(m.group(0)):02x}"
            if ord(m.group(0)) < 0x100
            else f"\\u{ord(m.group(0)):04x}"
        ),
        str(text).replace("\r\n", "\n"),
    )


def safe_cell(value):
    # Prevent Excel formula evaluation for device-supplied strings.
    if isinstance(value, str):
        value = no_controls(value)
        if value.startswith(("=", "+", "-", "@")):
            return "'" + value
    return "" if value is None else value


CSV_COLUMNS = ["sample", "time", "present", "state", "ap", "bssid", "ssid", "band", "channel", "protocol",
               "rate", "rssi_dbm", "snr_db", "data_retries", "packets_sent", "tx_drops", "decrypt_failed",
               "mic_failed", "channel_util_pct", "noise_dbm", "interference_pct", "attached_clients",
               "username", "ip"]  # fmt: skip
CSV_SOURCE = dict(zip(CSV_COLUMNS[3:], ("state", "ap", "bssid", "ssid", "band", "channel", "protocol", "rate",
                                         "rssi", "snr", "retries", "sent", "drops", "decrypt", "mic", "util",
                                         "noise", "interference", "attached", "username", "ip")))  # fmt: skip


FREE_FIELDS = ("ap", "ssid")  # free device text in a sample; all others are structured


def csv_rows(report):
    for s in report.samples:
        row = {
            "sample": s["index"],
            "time": s["time"],
            "present": "yes" if s["present"] else "no",
        }
        for column, source in CSV_SOURCE.items():
            value = s[source]
            if source == "username" and value is not None:
                value = report.user(value)
            elif source in FREE_FIELDS and isinstance(value, str):
                value = report.m(value)
            row[column] = safe_cell(value)
        yield row


def shown(value, unit=""):
    """A value for the summary; a missing one reads 'unknown', never 'None'."""
    return "unknown" if value is None else f"{value}{unit}"


def render(report, an, args):
    limits = Limits(report.relaxed)
    ver = ".".join(map(str, report.version)) if report.version else "unknown"
    seen = [x for x in report.samples if x["present"]]
    last = seen[-1] if seen else {}
    who = (f" ip {last['ip']}" if last.get("ip") else "") + (
        f" user {report.user(last['username'])}" if last.get("username") else ""
    )
    lines = [f"Wireless client check {report.started}"]
    if report.offline:
        lines.append(
            "OFFLINE RE-CHECK of saved capture files. Nothing was read from the "
            "controller, captured data may be old, and names are placeholders."
        )
    lines += [
        f"Controller: {report.host}   Software: {ver}",
        f"Client: {report.mac}{who}   Samples: {len(report.samples)} of {report.requested}"
        + (
            f" every {report.interval}s"
            if len(report.samples) > 1 and report.interval
            else ""
        )
        + f"   Log window: {report.hours} h",
        "Thresholds: "
        + ("relaxed" if report.relaxed else "strict")
        + " (tags: CISCO stated by Cisco, UNVERIFIED seen only as a search"
        + " snippet, OURS our choice)",
        "",
    ]
    done = len(report.samples)
    if report.incomplete or done < report.requested:
        lines.append(
            f"RESULT: INCOMPLETE - {done} of {report.requested} samples done "
            f"({report.incomplete or 'stopped early'}). There is no all-clear."
        )
        if an.findings:
            lines.append(f"Findings so far: {len(an.findings)}")
    elif an.findings:
        lines.append(f"RESULT: {len(an.findings)} FINDING(S)")
    elif an.key_unknown:
        lines.append(
            "RESULT: INCOMPLETE - not all key metrics could be read, so there is no all-clear."
        )
    else:
        lines.append("RESULT: NO PROBLEMS FOUND in the metrics that were read.")
    lines.extend(verdict_lines(an, report))
    for n, (title, detail, threshold, step) in enumerate(an.findings, 1):
        lines.append(f"{n}. {title}: {detail}.")
        if threshold:
            lines.append(f"   Threshold: {threshold}.")
        lines.append(f"   Next: {step}")
    if an.notes or report.notes:
        lines.append("")
        lines.append("Notes:")
        lines.extend(f"- {x}" for x in [*report.notes, *an.notes])
    if an.unknown:
        lines.append("")
        lines.append("UNKNOWN (could not be read):")
        for key, reason in an.unknown:
            lines.append(
                f"- {METRIC_NAMES.get(key, key)}{' [key]' if key in BLOCKING else ''}: {reason}"
            )
    present = [s for s in report.samples if s["present"]]
    if present:
        s = present[-1]
        lines += ["", "Latest sample:"]
        m = report.m  # AP and SSID are free text; the rest are structured values
        lines.append(
            f"  AP {m(shown(s['ap']))}  BSSID {shown(s['bssid'])}  SSID {m(shown(s['ssid']))}  "
            f"band {s['band'] or 'unknown'}  channel {shown(s['channel'])}  "
            f"protocol {shown(s['protocol'])}  rate {shown(s['rate'])}"
        )
        lines.append(
            f"  RSSI {shown(s['rssi'], ' dBm')}  SNR {shown(s['snr'], ' dB')}  "
            f"state {shown(s['state'])}  util {shown(s['util'], '%')}  "
            f"noise {shown(s['noise'], ' dBm')}  interference {shown(s['interference'], '%')}"
        )
        if len(report.samples) > 1:
            for key in ("rssi", "snr"):
                vals = [x[key] for x in present if x[key] is not None]
                if vals:
                    lines.append(
                        f"  {key.upper()} min {min(vals)} max {max(vals)} over {len(vals)} samples"
                    )
    lines += ["", "Thresholds in use:"]
    lines.extend(f"  {t.label}: {limits.text(t.key)}" for t in THRESHOLD_TABLE)
    if report.mobility:
        lines += ["", "Mobility (raw text from the controller, first 30 lines each):"]
        for name, (text, error) in report.mobility.items():
            lines.append(f"[{name}]")
            lines.extend("  " + report.m(x) for x in text.splitlines()[:30])
            if error:
                lines.append("  " + error)
    return lines


# --------------------------------------------------------------------------
# Capture redaction
# --------------------------------------------------------------------------

NAME_LABELS = re.compile(
    r"\bssid\b|network name|wlan (?:profile )?name|\bap name\b|serial number"
    r"|(?:policy|flex|rf|site|join|wlan|ap) (?:profile|tag)(?: name)?$|^profile name$"
)
IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
IPV6 = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])(?:%[\w.-]+)?"
)
BARE_MAC = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")
# Patterns that are safe to read even from free log text (fixed shapes).
LEARN_ANYWHERE = (
    ("ssid", re.compile(r"\bWLAN\s+([^\s,]+),")),
    (
        "ap",
        re.compile(
            r"\bAP\s+(?:[0-9a-f]{4}\.){2}[0-9a-f]{4},\s*([A-Za-z0-9_.:-]+)",
            re.IGNORECASE,
        ),
    ),
)
# Patterns for structured command output only (never free log text).
LEARN_STRUCTURED = (
    ("host", re.compile(r"(?m)^(\S+) uptime is")),
    ("serial", re.compile(r"(?i)processor board id\s+(\w+)")),
    ("serial", re.compile(r"(?i)system serial number\s*:?\s*(\w+)")),
    (
        "host",
        re.compile(
            r"(?m)^([A-Za-z][\w.-]{1,62})(?:\([\w-]+\))?[#>](?:\s*show\b.*)?\s*$"
        ),
    ),
    # a client summary row: MAC, AP name, type, id
    ("ap", re.compile(r"(?m)^\s*(?:" + MAC_ANY.pattern + r")\s+(\S+)\s+\S+\s+\d+\s")),
    # the AP name inside an auto-rf command
    ("ap", re.compile(r"auto-rf dot11 \S+ (\S+)")),
)
FREE_TEXT_LABELS = ("wireless_log", "mobility_history", "stats_mobility")
COMMON_WORDS = {
    "run",
    "local",
    "default",
    "yes",
    "no",
    "enabled",
    "disabled",
    "wlan",
    "ap",
}
KIND_LABEL = {
    "user": "USER",
    "ssid": "SSID",
    "ap": "AP",
    "host": "HOST",
    "serial": "SERIAL",
    "other": "NAME",
}


PLACEHOLDER = re.compile(r"(?:REDACTED|USER|SSID|AP|HOST|SERIAL|NAME)-\d+|<user>")


def structured_start(line):
    """Where the structured value starts in a line of structured output, or None.

    Values of STRUCTURED_LABELS lines (and auto-rf `Channel N :` lines), and
    the columns after the AP name in a client summary row, are never altered
    by name or user masking. MAC and IP redaction still applies to them.
    """
    match = LABEL_LINE.match(line)
    if match:
        label = " ".join(match.group(1).lower().split())
        if label in STRUCTURED_LABELS or re.fullmatch(r"channel \d+", label):
            return match.start(2)
    match = SUMMARY_ROW.match(line)
    return match.end() if match else None


def label_end(line):
    """Where the value starts on a `Label words : value` line, or None.

    Only multi-word labels count (a single word before a colon may be a name,
    for example `alice: ...`). Label text is never masked, so a username that
    equals a label word (Client, Number) cannot change it.
    """
    match = LABEL_LINE.match(line)
    if match and re.fullmatch(
        r"[A-Za-z][A-Za-z0-9()/_-]*(?: [A-Za-z0-9()/_-]+)+", match.group(1)
    ):
        return match.start(2)
    return None


class Redactor:
    def __init__(self, words=(), users=()):
        self.names = {}  # lower-case value -> (value, placeholder)
        self.users = {}  # lower-case identity -> placeholder
        self.words = {}  # --redact, lower-case -> placeholder; removed wherever they occur
        for word in words:
            if word and word.lower() not in self.words:
                self.words[word.lower()] = f"REDACTED-{len(self.words) + 1}"
        self.macs = {}  # 12 hex -> index
        self.v4 = {}
        self.v6 = {}
        self.counts = {}
        self.found = []  # learned values still present in free text after masking
        self._re = None
        for user in users:
            self.add_user(user)

    def add_name(self, kind, value):
        value = (value or "").strip()
        key = value.lower()
        if (
            len(value) < 2
            or key in NO_VALUE
            or key in COMMON_WORDS
            or key in self.names
        ):
            return
        n = self.counts[kind] = self.counts.get(kind, 0) + 1
        self.names[key] = (value, f"{KIND_LABEL[kind]}-{n}")
        self._re = None

    def add_user(self, value):
        """Every identity of a username (user_identities) gets one placeholder.

        No length or common-word filter: a leaked username is worse than
        over-masked free text, and structured values are protected anyway.
        """
        ids = {v.lower() for v in user_identities([value])}
        if not ids:
            return
        known = next((self.users[i] for i in sorted(ids) if i in self.users), None)
        if known is None:
            n = self.counts["user"] = self.counts.get("user", 0) + 1
            known = f"{KIND_LABEL['user']}-{n}"
        for i in ids:
            self.users.setdefault(i, known)
        self._re = None

    def learn(self, text, command="", free=False):
        """Learn sensitive values. `free` text (logs) is only read in fixed shapes."""
        for source in (text, command):
            for match in MAC_ANY.finditer(source):
                self.macs.setdefault(
                    norm_mac(match.group(0)).replace(".", ""), len(self.macs) + 1
                )
        patterns = list(LEARN_ANYWHERE) + ([] if free else list(LEARN_STRUCTURED))
        for kind, pattern in patterns:
            for source in (text, command):
                for match in pattern.finditer(source):
                    self.add_name(kind, match.group(1))
        if free:
            return
        for value in users_in_text(text):
            self.add_user(value)
        for line in text.splitlines():
            match = LABEL_LINE.match(line)
            if match:
                label = " ".join(match.group(1).lower().split())
                if "username" in label or label == "user name":
                    continue
                if NAME_LABELS.search(label):
                    kind = (
                        "ap"
                        if "ap name" in label
                        else "serial"
                        if "serial" in label
                        else "ssid"
                        if "ssid" in label or "network" in label
                        else "other"
                    )
                    self.add_name(kind, match.group(2))

    def add_known_mac(self, value):
        digits = (norm_mac(value) or "").replace(".", "")
        if digits:
            self.macs.setdefault(digits, len(self.macs) + 1)

    def _mac(self, match):
        raw = match.group(0)
        n = self.macs[norm_mac(raw).replace(".", "")]
        digits = f"0200000{n:05x}"
        if "." in raw:
            return f"{digits[0:4]}.{digits[4:8]}.{digits[8:12]}"
        sep = ":" if ":" in raw else "-"
        return sep.join(digits[i : i + 2] for i in range(0, 12, 2))

    def _v4(self, match):
        raw = match.group(0)
        before = match.string[max(0, match.start() - 8) : match.start()].lower()
        try:
            addr = ipaddress.IPv4Address(raw)
        except ValueError:
            return raw
        if before.endswith("version ") or raw.startswith("255.") or int(addr) == 0:
            return raw
        n = self.v4.setdefault(raw, len(self.v4) + 1)
        return f"198.51.100.{n}" if n < 255 else f"203.0.113.{n % 254 + 1}"

    def _v6(self, match):
        raw = match.group(0)
        try:
            addr = ipaddress.IPv6Address(raw.split("%")[0])
        except ValueError:
            return raw  # not an address (for example a time such as 10:22:33)
        if int(addr) == 0:
            return raw
        n = self.v6.setdefault(addr.compressed, len(self.v6) + 1)
        return f"2001:db8:ffff::{n:x}"

    def _patterns(self):
        """(free-text pattern, words-only pattern), each matched in one pass."""
        if self._re is None:
            words = f"(?P<w>{alternation(self.words)})" if self.words else None
            parts = [words] if words else []
            if self.names:
                parts.append(
                    r"(?<![A-Za-z0-9_-])(?P<n>"
                    + alternation(v for v, _ in self.names.values())
                    + r")(?![A-Za-z0-9_-])(?:\.[A-Za-z0-9][A-Za-z0-9-]*)*"
                )
            no_users = list(parts)  # for label text: names and --redact words only
            if self.users:
                parts.append(identity_regex(self.users, "u"))
            self._re = tuple(
                re.compile("|".join(p), re.IGNORECASE) if p else None
                for p in (parts, [words] if words else [], no_users)
            )
        return self._re

    def _sub(self, match):
        kind, value = match.lastgroup, match.group(match.lastgroup).lower()
        if kind == "w":
            return self.words[value]
        return self.names[value][1] if kind == "n" else self.users[value]

    def _free(self, text):
        """Free text: --redact words, learned names and user identities, one pass."""
        pattern = self._patterns()[0]
        if pattern is not None:
            text = pattern.sub(self._sub, text)
        text = USER_LINE.sub(
            lambda m: (
                m.group(0) if PLACEHOLDER.match(m.group(2)) else m.group(1) + "<user>"
            ),
            text,
        )
        low = PLACEHOLDER.sub(" ", text).lower()
        self.found += [v for v, _ in self.names.values() if v.lower() in low]
        self.found += [u for u in self.users if u in low]
        self.found += [w for w in self.words if w in low]
        return text

    def _label(self, text):
        """Device or script wording (label text, the `# show ...` and `# FAILED:`
        lines): a username equal to one of its words must not change it. Names
        and --redact words are still removed from it."""
        pattern = self._patterns()[2]
        return text if pattern is None else pattern.sub(self._sub, text)

    def apply_header(self, text):
        """Redact the `# command` and `# FAILED: error` lines of a capture file."""
        return self._addresses(self._label(text))

    def apply(self, text, structured=True):
        """Redact `text`. In structured output, structured values keep their text."""
        words_only = self._patterns()[1]
        lines = []
        for line in text.split("\n"):
            start = structured_start(line) if structured else None
            if start is None and structured:
                start = label_end(line)
                if start is not None:
                    lines.append(self._label(line[:start]) + self._free(line[start:]))
                    continue
            if start is None:
                lines.append(self._free(line))
                continue
            tail = line[start:]
            if words_only is not None:
                tail = words_only.sub(self._sub, tail)
            label = LABEL_LINE.match(line)
            if label and label.start(2) == start:  # a known structured label
                lines.append(self._label(line[:start]) + tail)
            else:  # a summary row: the MAC and the AP name before the columns
                lines.append(self._free(line[:start]) + tail)
        return self._addresses("\n".join(lines))

    def _addresses(self, text):
        """MAC and IP redaction, applied to every line."""
        text = MAC_ANY.sub(self._mac, text)
        known = self.macs
        text = BARE_MAC.sub(
            lambda m: (
                f"0200000{known[m.group(0).lower()]:05x}"
                if m.group(0).lower() in known
                else m.group(0)
            ),
            text,
        )
        text = IPV6.sub(self._v6, text)
        return IPV4.sub(self._v4, text)


def write_capture(folder, report, args):
    """Write redacted raw output. Returns a list of things that could not be identified."""
    red = Redactor(args.redact, report.identities())  # never --show-usernames
    entries = [(label, cmd, res) for label, cmd, res in report.session.log]
    for label, cmd, res in entries:
        red.learn(res.output, cmd, free=label.startswith(FREE_TEXT_LABELS))
    for value in (args.host, report.prompt.strip().rstrip("#>").split("(")[0]):
        red.add_name("host", value)
    for s in report.samples:
        red.add_name("ap", s["ap"])
        red.add_name("ssid", s["ssid"])
    red.add_known_mac(report.mac)
    raw = folder / "raw"
    raw.mkdir()
    for number, (label, cmd, res) in enumerate(entries, 1):
        status = "" if res.ok else f"\n# FAILED: {res.error}"
        free = label.startswith(FREE_TEXT_LABELS)
        body = red.apply_header(f"# {cmd}{status}") + "\n"
        body += red.apply(res.output, structured=not free)
        (raw / f"{number:02d}_{label}.txt").write_text(
            no_controls(body.rstrip("\n") + "\n"), encoding="utf-8"
        )
    info = [
        f"samples_requested: {report.requested}",
        f"samples_taken: {len(report.samples)}",
    ]
    if report.incomplete:
        info.append("incomplete: " + clean_text(report.incomplete))
    if report.band:
        info.append(f"band_override: {report.band}")
    (raw / "run_info.txt").write_text("\n".join(info) + "\n", encoding="utf-8")
    missing = []
    if not any(s["ssid"] for s in report.samples):
        missing.append("SSID")
    if not any(s["ap"] for s in report.samples):
        missing.append("AP name")
    if not report.users:
        missing.append("client username")
    if red.found:
        missing.append("some learned names still appear in the files")
    return missing


def write_outputs(folder, report, an, args, lines):
    folder.mkdir(parents=True, exist_ok=False)
    mask = report.m  # free device text only; `lines` was masked in render()

    text = no_controls("\n".join(lines) + "\n")
    (folder / "findings.txt").write_text(text, encoding="utf-8")
    with (folder / "samples.csv").open("w", newline="", encoding="utf-8-sig") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_COLUMNS)
        writer.writeheader()
        writer.writerows(csv_rows(report))  # masks per column (see csv_rows)
    events = [
        "Wireless log lines:"
        if report.log
        else f"Wireless log not available: {report.log_error}"
    ]
    events += [mask(x) for x in (report.log or {}).get("lines", [])]
    for name, (text, error) in report.mobility.items():
        events += ["", f"[{name}]", *(mask(x) for x in text.splitlines())]
        events += [error] if error else []
    (folder / "events.txt").write_text(
        no_controls("\n".join(events) + "\n"), encoding="utf-8"
    )
    if args.capture:
        return write_capture(folder, report, args)
    return None


# --------------------------------------------------------------------------
# Offline re-check (--from-capture)
# --------------------------------------------------------------------------
# The raw/ files of an earlier --capture run are read back through the same
# take_sample / analyse / render code as a live run. File content is data: it is
# never run, never used to build a path, and nothing in the folder is changed.

MAX_CAPTURE_BYTES = 4_000_000  # per file
MAX_CAPTURE_ENTRIES = 5000
CAPTURE_FILE = re.compile(r"\d{2,4}_[a-z0-9_]{1,60}\.txt")
REJECTED_TEXT = "controller rejected the command"
SAFE_ERROR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,60}")
SAMPLE_LABEL = re.compile(r"client_(?:summary|detail)_s(\d+)")
COMMAND_MAC = re.compile(r"\bmac(?:-address)?\s+(\S+)")
LOG_HOURS = re.compile(r"\blast\s+(\d{1,3})\s+hours\b")
MAC_COMMAND_LABELS = (
    "client_detail_s",
    "mobility_history",
    "stats_mobility",
    "wireless_log",
)


def clean_text(value, limit=80):
    """Plain printable text only, cut short. For values read from capture files."""
    return re.sub(r"[^A-Za-z0-9 ():_.,-]", "", str(value))[:limit].strip()


def read_capture_file(path):
    """Return (text, problem). Never follows a symbolic link; size and UTF-8 are checked."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return None, "is not a regular file"
            data = handle.read(MAX_CAPTURE_BYTES + 1)
    except OSError:
        return None, "could not be read"
    if len(data) > MAX_CAPTURE_BYTES:
        return None, f"is too large (over {MAX_CAPTURE_BYTES} bytes)"
    if not data.strip():
        return None, "is empty"
    try:
        return data.decode("utf-8"), ""
    except UnicodeDecodeError:
        return None, "is not valid UTF-8"


def parse_capture_text(text):
    """Split a raw/ file into (command, Result): `# command`, `# FAILED: error`, output."""
    lines = text.split("\n")
    command = lines.pop(0)[2:].strip() if lines and lines[0].startswith("# ") else ""
    error = None
    if lines and lines[0].startswith("# FAILED:"):
        error = lines.pop(0)[len("# FAILED:") :].strip()
    output = "\n".join(lines)
    if error is None:
        if REJECTED.search(output):
            return command, Result(False, output, REJECTED_TEXT)
        return command, Result(True, output)
    if error == REJECTED_TEXT:
        return command, Result(False, output, REJECTED_TEXT)
    # any other recorded failure came from a command that raised (transport)
    name = error if SAFE_ERROR.fullmatch(error) else "error text not understood"
    return command, Result(False, output, name, transport=True)


def parse_run_info(text, notes):
    info = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip(), value.strip()
        if key in ("samples_requested", "samples_taken"):
            if re.fullmatch(r"[0-9]{1,4}", value) and int(value) <= 1000:
                info[key] = int(value)
            else:
                notes.append(f"run_info.txt: ignored an unusable value for {key}.")
        elif key == "incomplete" and clean_text(value):
            info[key] = clean_text(value)
        elif key == "band_override":
            if value in BAND_NAME:
                info[key] = value
            else:
                notes.append("run_info.txt: ignored an unusable band_override.")
    return info


def load_capture(folder):
    """Return ({label: (command, Result)}, run info dict, notes). Raises CheckStop."""
    base, notes = Path(folder), []
    raw = base / "raw"
    if raw.is_symlink():
        raise CheckStop(
            "raw/ is a symbolic link and is not followed. Give the real folder."
        )
    if raw.is_dir():
        base = raw
    try:
        with os.scandir(base) as scan:
            entries = []
            for entry in scan:
                entries.append(entry)
                if len(entries) > MAX_CAPTURE_ENTRIES:
                    raise CheckStop(
                        f"more than {MAX_CAPTURE_ENTRIES} entries in the folder"
                    )
    except OSError:
        raise CheckStop("the capture folder could not be listed") from None
    files, info_text, ignored = {}, None, 0
    for entry in sorted(entries, key=lambda e: e.name):
        is_info = entry.name == "run_info.txt"
        if not (is_info or CAPTURE_FILE.fullmatch(entry.name)):
            ignored += 1
            continue
        if entry.is_symlink():
            text, problem = None, "is a symbolic link and was not followed"
        elif not entry.is_file(follow_symlinks=False):
            ignored += 1
            continue
        else:
            text, problem = read_capture_file(entry.path)
        if is_info:
            info_text = text or ""
            continue
        label = entry.name[:-4].split("_", 1)[1]
        if label in files:
            raise CheckStop(f"two capture files have the label {label}")
        if text is None:
            files[label] = ("", Result(False, "", f"capture file {problem}"))
        else:
            files[label] = parse_capture_text(text)
    if not files:
        raise CheckStop(
            "no capture files (NN_name.txt) found. Was the run made with --capture?"
        )
    if ignored:
        notes.append(
            f"Capture folder: ignored {ignored} entries that are not capture files."
        )
    info = parse_run_info(info_text, notes) if info_text is not None else {}
    return files, info, notes


def capture_client(files):
    """The one client MAC the files are about, from their own command lines."""
    macs = set()
    for label, (command, _) in files.items():
        match = COMMAND_MAC.search(command)
        if label.startswith(MAC_COMMAND_LABELS) and match and norm_mac(match.group(1)):
            macs.add(norm_mac(match.group(1)))
    if not macs:
        for label, (_, result) in files.items():
            if label.startswith("client_detail_s") and result.ok:
                macs.add(norm_mac(parse_detail(result.output).get("mac") or ""))
        macs.discard(None)
    if not macs:
        raise CheckStop("the client could not be identified from the capture files")
    if len(macs) > 1:
        raise CheckStop("the capture folder holds more than one client")
    return macs.pop()


class ReplaySession(Session):
    """Answers from the capture files by label. There is no connection to send on."""

    def __init__(self, files, mask):
        super().__init__(None, mask)
        self.files = files

    def run(self, command, label, timeout=120):
        check_command(command)
        result = self.files.get(label, ("", None))[1]
        if result is None:
            result = Result(False, "", "not in the capture folder")
        self.log.append((label, command, result))
        return result


def replay_check(folder, args):
    """Build a Report from a capture folder. Raises CheckStop."""
    files, info, notes = load_capture(folder)
    indexes = [int(m.group(1)) for k in files if (m := SAMPLE_LABEL.fullmatch(k))]
    if not indexes:
        raise CheckStop("the capture has no client_summary or client_detail files")
    taken = max(indexes)
    if taken > 1000:
        raise CheckStop("the capture claims more than 1000 samples")
    missing = sorted(set(range(1, taken + 1)) - set(indexes))
    mac = capture_client(files)
    log = LOG_HOURS.search(files.get("wireless_log", ("", None))[0])
    hours = int(log.group(1)) if log and 1 <= int(log.group(1)) <= 720 else None
    report = Report(mac, "(offline capture)", args.relaxed, hours or 1, 0)
    report.started = datetime.now().isoformat(timespec="seconds")
    report.show_users, report.offline = args.show_usernames, str(folder)
    report.notes.extend(notes)
    band = BAND_WORD[args.band] if args.band else info.get("band_override")
    report.band = band
    report.session = sess = ReplaySession(files, report.m)
    version = files.get("show_version", ("", None))[1]
    report.version = parse_version(version.output) if version and version.ok else None
    try:
        collect(sess, report, taken, 0, hours)
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - keep partial results
        report.incomplete = f"interrupted ({type(error).__name__})"
    # A sample with no files at all was not taken (or was lost): not counted as done.
    report.samples = [s for s in report.samples if s["index"] not in missing]
    report.requested = max(info.get("samples_requested", taken), taken)
    if not report.incomplete and info.get("incomplete"):
        report.incomplete = "the original run stopped: " + info["incomplete"]
    elif not report.incomplete and missing:
        shown = ", ".join(map(str, missing[:10])) + (
            " ..." if len(missing) > 10 else ""
        )
        report.incomplete = f"the capture has no files for sample{'s' if len(missing) > 1 else ''} {shown}"
    elif not report.incomplete and report.requested > len(report.samples):
        report.incomplete = "the original run took fewer samples than requested"
    if "samples_requested" not in info:
        # Without it a run stopped after its last saved sample looks complete.
        report.unverified = (
            "the capture has no run_info.txt with a usable samples_requested, so it "
            "cannot show that the original run took all its samples"
        )
    return report


def offline_main(args):
    try:
        report = replay_check(args.from_capture, args)
    except CheckStop as stop:
        print(f"Stopped: {stop}", file=sys.stderr)
        return EXIT_FAILED
    return publish(report, args)


# --------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------


def build_parser():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    target = p.add_mutually_exclusive_group()
    target.add_argument("--mac", help="Client MAC address (any common format)")
    target.add_argument(
        "--ip",
        help="Client IP address (looked up in the controller's device-tracking table)",
    )
    p.add_argument("--host", help="Controller IP or DNS name")
    p.add_argument("--username", help="SSH login username")
    p.add_argument(
        "--repeat", type=int, default=None, help="Number of samples (default 1)"
    )
    p.add_argument(
        "--interval",
        type=int,
        default=None,
        help="Seconds between samples (default 60, minimum 10)",
    )
    p.add_argument(
        "--log-hours",
        type=int,
        default=None,
        help="Hours of wireless log to read (default 1)",
    )
    p.add_argument(
        "--from-capture",
        type=Path,
        metavar="DIR",
        help="Offline re-check of a saved run (its folder or its raw/ folder). "
        "No connection; cannot be combined with --mac, --ip, --host, --username, "
        "--repeat, --interval, --log-hours, --accept-crash-risk, --capture or --redact",
    )
    p.add_argument(
        "--relaxed",
        action="store_true",
        help="Use relaxed thresholds (default is strict, for voice/video)",
    )
    p.add_argument(
        "--capture",
        action="store_true",
        help="Also save redacted raw command output in raw/",
    )
    p.add_argument(
        "--show-usernames",
        action="store_true",
        help="Show client usernames instead of <user>",
    )
    p.add_argument(
        "--accept-crash-risk",
        action="store_true",
        help="Run the client detail command even on 17.12.x below 17.12.5",
    )
    p.add_argument(
        "--band",
        choices=("24", "5", "6"),
        help="Client band in GHz, if it cannot be told from the detail output",
    )
    p.add_argument(
        "--redact",
        action="append",
        default=[],
        metavar="TEXT",
        help="Extra word to remove from capture files (repeatable)",
    )
    p.add_argument(
        "--output",
        type=Path,
        default=Path("ts_reports"),
        help="Report folder (default ts_reports)",
    )
    return p


def validate(parser, args):
    if args.from_capture is not None:
        validate_offline(parser, args)
        return
    args.repeat = 1 if args.repeat is None else args.repeat
    args.interval = 60 if args.interval is None else args.interval
    args.log_hours = 1 if args.log_hours is None else args.log_hours
    if not 1 <= args.repeat <= 1000:
        parser.error("--repeat must be between 1 and 1000")
    if args.interval < 10:
        parser.error("--interval must be at least 10 seconds")
    if not 1 <= args.log_hours <= 720:
        parser.error("--log-hours must be between 1 and 720")
    if any(len(word.strip()) < 2 for word in args.redact):
        parser.error("--redact needs text of at least 2 characters")
    if args.mac is not None and norm_mac(args.mac) is None:
        parser.error("--mac is not a valid MAC address")
    if args.ip is not None:
        if parse_ip(args.ip) is None:
            parser.error("--ip is not a valid IP address")
        args.ip = str(parse_ip(args.ip))


def validate_offline(parser, args):
    given = [
        name
        for name, used in (
            ("--mac", args.mac is not None),
            ("--ip", args.ip is not None),
            ("--host", args.host is not None),
            ("--username", args.username is not None),
            ("--repeat", args.repeat is not None),
            ("--interval", args.interval is not None),
            ("--log-hours", args.log_hours is not None),
            ("--accept-crash-risk", args.accept_crash_risk),
            ("--capture", args.capture),
            ("--redact", bool(args.redact)),
        )
        if used
    ]
    if given:
        parser.error(
            "--from-capture makes no connection and cannot be combined with "
            + ", ".join(given)
        )
    source = args.from_capture
    if not source.is_dir():
        parser.error("--from-capture must be an existing folder")
    out, src = args.output.resolve(), source.resolve()
    bases = {src, src.parent if src.name == "raw" else src}
    if any(out == b or b in out.parents for b in bases):
        parser.error("--output must not be inside the capture folder")


def open_session(host, username, password):
    from netmiko import ConnectHandler  # imported late so --help works without it

    return ConnectHandler(
        device_type="cisco_ios",
        host=host,
        username=username,
        password=password,
        fast_cli=False,
    )


def publish(report, args):
    """Analyse, write and print. Shared by the live run and the offline re-check."""
    if report.incomplete and not report.samples:
        print(no_controls(f"Stopped: {report.incomplete}"), file=sys.stderr)
        return EXIT_FAILED
    for label, _, result in report.session.log if report.session else ():
        if not label.startswith(FREE_TEXT_LABELS):  # same rule as the capture
            report.users |= {u for u in users_in_text(result.output) if u != "<user>"}
    an = analyse(report)
    lines = render(report, an, args)
    folder = args.output / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    missing = write_outputs(folder, report, an, args, lines)
    print(no_controls("\n".join(lines)))
    print("Output:", no_controls(folder.resolve()))
    if missing is not None:
        print(
            "CAPTURE: redaction is best-effort. Read every file in raw/ before you share it."
        )
        print(
            "Names in layouts the script does not recognise (for example an AP name "
            "in mobility text) are not found. Add them with --redact TEXT."
        )
        if missing:
            print(
                "Could not identify: "
                + ", ".join(missing)
                + ". Check those values by hand."
            )
    if report.incomplete:
        print(no_controls(f"Stopped early: {report.incomplete}"), file=sys.stderr)
        return EXIT_FAILED
    return EXIT_FINDINGS if an.findings or an.key_unknown else EXIT_OK


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    validate(parser, args)
    if args.from_capture is not None:
        return offline_main(args)
    if args.mac is None and args.ip is None:
        typed = input("Client MAC or IP address: ").strip()
        if norm_mac(typed):
            args.mac = typed
        elif parse_ip(typed):
            args.ip = str(parse_ip(typed))
        else:
            parser.error("That is not a valid MAC or IP address")
    mac = norm_mac(args.mac) if args.mac else None
    args.host = args.host or input("9800 IP or hostname: ").strip()
    args.username = args.username or input("SSH username: ").strip()
    password = getpass.getpass("SSH password: ")
    report = Report(mac, args.host, args.relaxed, args.log_hours, args.interval)
    report.started = datetime.now().isoformat(timespec="seconds")
    report.login, report.show_users = args.username, args.show_usernames
    report.requested = args.repeat
    report.band = BAND_WORD[args.band] if args.band else None
    try:
        with open_session(args.host, args.username, password) as ssh:
            run_check(ssh, args, report)
    except CheckStop as stop:
        print(f"Stopped: {stop}", file=sys.stderr)
        return EXIT_FAILED
    except (Exception, KeyboardInterrupt) as error:  # noqa: BLE001 - report, keep partial results
        print(f"Check incomplete: {type(error).__name__}", file=sys.stderr)
        report.incomplete = f"interrupted ({type(error).__name__})"
    return publish(report, args)


if __name__ == "__main__":
    raise SystemExit(main())
