"""Tests for wireless_client_check.py with a fake SSH object. Synthetic data only.

Documentation ranges (192.0.2.0/24, 2001:db8::/32), fake MACs and placeholder names.
"""

import contextlib
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "wireless_client_check.py"
sys.path.insert(0, str(HERE.parent))
import wireless_client_check as wcc

MAC = "aaaa.bbbb.cccc"
USER = "alice.example"
AP = "LAB-AP-01"
SSID = "LabSsid"
HOSTNAME = "labcore01"
SERIAL = "FOCSERIAL0001"
LOGIN = "netadmin"
PASSWORD = "not-a-real-password"


# ----------------------------------------------------------------- fixtures


def version_text(version="17.12.05"):
    return (
        f"Cisco IOS XE Software, Version {version}\n"
        "Cisco IOS Software [Dublin], C9800 Software, RELEASE SOFTWARE\n"
        f"{HOSTNAME} uptime is 1 day, 2 hours\n"
        f"Processor board ID {SERIAL}\n"
        f"Configured from console by {LOGIN}\n"
    )


def summary_text(mac=MAC, present=True, ap=AP):
    row = (
        f"{mac}    {ap}    WLAN 7   Run    11ac      None    Local\n" if present else ""
    )
    return (
        f"Number of Clients: {1 if present else 0}\n\n"
        "MAC Address       AP Name                 Type ID State Protocol Method Role\n"
        + "-" * 70
        + "\n"
        + row
        + "dddd.eeee.ffff    OTHER-AP-02    WLAN 7   Run    11ac      None    Local\n"
    )


def detail_text(
    user=USER,
    ap=AP,
    state="Run",
    rssi="-50 dBm",
    snr="40",
    rate="m9 ss2",
    retries=10,
    sent=1000,
    drops=0,
    decrypt=0,
    mic=0,
    bssid="1111.2222.3333",
    protocol="802.11ac",
    channel="36",
    omit=(),
    slot=None,
    mac=MAC,
):
    lines = [
        f"Client MAC Address : {mac}",
        "Client IPv4 Address : 192.0.2.50",
        "Client IPv6 Address : 2001:db8:1::50",
        f"Client Username : {user}",
        f"AP Name : {ap}",
        *([f"AP slot : {slot}"] if slot is not None else []),
        "Client State : Associated",
        f"Wireless LAN Network Name (SSID) : {SSID}",
        "WLAN Profile Name : LabProfile",
        f"BSSID : {bssid}",
        "Connected For : 300 seconds",
        f"Protocol : {protocol}",
        f"Channel : {channel}",
        f"Current Rate : {rate}",
        f"Policy Manager State : {state}",
        "Policy Profile : lab-policy-profile",
        "Site Tag Name : lab-site-tag",
        "Power Save : OFF",
        "Number of Bytes Received from Client : 123456",
        "Number of Packets Received from Client : 900",
        f"Number of Packets Sent to Client : {sent}",
        f"Number of Data Retries : {retries}",
        "Number of RTS Retries : 0",
        f"Number of Tx Total Dropped Packets : {drops}",
        f"Number of Decrypt Failed Packets : {decrypt}",
        f"Number of Mic Failed Packets : {mic}",
        "Number of Policy Errors : 0",
        f"Radio Signal Strength Indicator : {rssi}",
        f"Signal to Noise Ratio : {snr}",
        "Client Statistics per band",
        "  Number of Data Retries : 99999",
        "  Radio Signal Strength Indicator : -99 dBm",
    ]
    omit = [x.lower() for x in omit]
    keep = [x for x in lines if not any(x.strip().lower().startswith(o) for o in omit)]
    return "  Client Details\n  " + "\n  ".join(keep) + "\n"


def rf_text(channel=36, util=20, noise=-90, busy=3, radio="802.11ac - 5 GHz", slot=1):
    return (
        "###################################################\n"
        f"AP Name                : {AP}\n"
        f"  Slot ID              : {slot}\n"
        f"  Radio Type           : {radio}\n"
        "  Noise Information\n"
        f"    Channel  {channel}        : {noise} dBm\n"
        "    Channel  40                 : -95 dBm\n"
        "  Interference Information\n"
        f"    Channel  {channel}        : -47 dBm @ {busy}% busy\n"
        "    Channel  40                 : -100 dBm @ 99% busy\n"
        "  Rogue Histogram (20)\n"
        f"    Channel  {channel}        : 36\n"
        "  Load Information\n"
        f"    Channel Utilization    : {util}%\n"
        "    Attached Clients       : 2 clients\n"
    )


def log_text(assoc=1, deletes=0, extra=()):
    lines = []
    for i in range(assoc):
        lines.append(
            f"2026/12/24 10:22:{i:02d}.100 {{wncd_x}}: Association received. "
            f"BSSID 1111.2222.3333, WLAN {SSID}, Slot 1 AP 1111.2222.3330, {AP}"
        )
    lines += [
        "2026/12/24 10:22:33 Client IP learn successful. Method: DHCP IP: 192.0.2.50"
    ]
    lines += [f"2026/12/24 10:23:0{i} Client DELETE reason 7" for i in range(deletes)]
    lines += list(extra)
    return "\n".join(lines) + "\n"


def controller(**over):
    base = {
        "version": version_text(),
        "tracking": f"Network Layer Address  MAC  Vlan\n192.0.2.50  {MAC}  10  Local\n",
        "summary": summary_text(),
        "detail": detail_text(),
        "mobility_history": "Mobility history is empty (raw text)\n",
        "mobility_stats": "Mobility stats raw text\n",
        "log": log_text(),
        "rf": rf_text(),
    }
    base.update(over)
    return base


PATTERNS = [
    ("version", r"^show version$"),
    ("tracking", r"device-tracking database ip$"),
    ("summary", r"client summary$"),
    ("detail", r" detail$"),
    ("mobility_history", r"mobility history$"),
    ("mobility_stats", r"stats mobility$"),
    ("log", r"^show logging"),
    ("rf", r"^show ap auto-rf"),
]


class FakeSSH:
    """Stands in for a Netmiko connection. A value may be text, a list (one per
    call, last repeats), or an exception to raise."""

    def __init__(self, responses, prompt=f"{HOSTNAME}#"):
        self.responses = responses
        self.prompt = prompt
        self.sent = []
        self.calls = {}

    def send_command(self, command, read_timeout=None, **kwargs):
        self.sent.append(command)
        for name, pattern in PATTERNS:
            if name in self.responses and re.search(pattern, command):
                value = self.responses[name]
                if callable(value):
                    return value(command)
                if isinstance(value, BaseException):
                    raise value
                if isinstance(value, list):
                    n = self.calls.get(name, 0)
                    self.calls[name] = n + 1
                    value = value[min(n, len(value) - 1)]
                    if isinstance(value, BaseException):
                        raise value
                return value
        return "% Invalid input detected at '^' marker.\n"

    def find_prompt(self):
        return self.prompt

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def assert_show_only(test, commands):
    test.assertTrue(commands, "no commands were sent")
    for command in commands:
        test.assertRegex(command, r"^show [A-Za-z0-9_.: -]+$")
        for bad in ("|", ";", "redirect", "to-file", "tofile", "debug", "internal"):
            test.assertNotIn(bad, command)
        test.assertNotRegex(command, r"^(clear|conf|copy|write|reload|delete|no) ")


class Base(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.out = Path(self._tmp.name) / "ts_reports"

    def run_main(
        self,
        responses=None,
        extra=(),
        target=("--mac", MAC),
        fake=None,
        sleep_effect=None,
    ):
        fake = fake or FakeSSH(responses if responses is not None else controller())
        argv = [
            *target,
            "--host",
            "host.example",
            "--username",
            LOGIN,
            "--output",
            str(self.out),
            *extra,
        ]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(wcc, "open_session", return_value=fake) as opener,
            mock.patch.object(wcc.getpass, "getpass", return_value=PASSWORD),
            mock.patch.object(wcc.time, "sleep", side_effect=sleep_effect) as sleeper,
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            try:
                code = wcc.main(argv)
            except SystemExit as exit_:
                code = exit_.code
        self.opener, self.sleeper = opener, sleeper
        self.fake, self.stdout, self.stderr = fake, stdout.getvalue(), stderr.getvalue()
        if fake.sent:
            assert_show_only(self, fake.sent)
        return code

    def run_dir(self):
        folders = [p for p in self.out.iterdir() if p.is_dir()]
        self.assertEqual(len(folders), 1)
        return folders[0]

    def all_text(self, folder):
        files = [p for p in folder.rglob("*") if p.is_file()]
        self.assertTrue(files)
        return {p: p.read_text(encoding="utf-8-sig") for p in files}


def S(index=1, **kw):
    """A healthy present sample, with overrides."""
    s = wcc.new_sample(index)
    s.update(
        present=True, state="Run", ap=AP, bssid="1111.2222.3333", band="5ghz", channel=36,
        protocol="802.11ac", rate="m9 ss2", rssi=-50, snr=40, retries=0, sent=1000,
        drops=0, decrypt=0, mic=0, util=20, noise=-90, interference=3,
    )  # fmt: skip
    s.update(kw)
    return s


def make_report(samples, relaxed=False, hours=1, assoc=1, deletes=0, log_error=""):
    r = wcc.Report(MAC, "host.example", relaxed, hours, 60)
    r.samples = samples
    r.log = None if log_error else {"lines": [], "assoc": assoc, "deletes": deletes}
    r.log_error = log_error
    return r


def titles(an):
    return [f[0] for f in an.findings]


# -------------------------------------------------------------- command safety


class CommandSafety(Base):
    def test_guard_accepts_the_commands_we_use(self):
        for command in (
            "show version",
            "show wireless client summary",
            wcc.cmd_detail(MAC),
            wcc.cmd_mobility_history(MAC),
            wcc.cmd_mobility_stats(MAC),
            wcc.cmd_log(MAC, 1),
            wcc.cmd_rf("5ghz", AP),
        ):
            self.assertEqual(wcc.check_command(command), command)

    def test_guard_rejects_non_show_commands(self):
        for bad in (
            "show version | redirect flash:x.txt",
            "show tech-support | tee",
            "show running-config ; reload",
            "show x\nreload",
            "configure terminal",
            "clear wireless client all",
            "debug wireless mac aaaa.bbbb.cccc",
            "show platform internal x",
            "show tech to-file flash:x",
            "show logging redirect",
            "copy running-config startup-config",
            "",
        ):
            with self.assertRaises(ValueError, msg=bad):
                wcc.check_command(bad)

    def test_hostile_values_never_become_commands(self):
        hostile = [
            "aaaa.bbbb.cccc; reload",
            "aaaa.bbbb.cccc | redirect flash:x",
            "aaaa.bbbb.cccc\nconfigure terminal",
            "zzzz.bbbb.cccc",
            "",
        ]
        for value in hostile:
            for builder in (
                wcc.cmd_detail,
                wcc.cmd_mobility_history,
                wcc.cmd_mobility_stats,
            ):
                with self.assertRaises(ValueError):
                    builder(value)
            with self.assertRaises(ValueError):
                wcc.cmd_log(value, 1)
        for bad_hours in (0, -1, "1; reload", 100000, True):
            with self.assertRaises(ValueError):
                wcc.cmd_log(MAC, bad_hours)
        for bad_ap in ("AP1; reload", "AP 1", "AP|x", "", "AP\nreload", "AP$(x)"):
            with self.assertRaises(ValueError):
                wcc.cmd_rf("5ghz", bad_ap)
        with self.assertRaises(ValueError):
            wcc.cmd_rf("5ghz;", AP)

    def test_hostile_mac_and_ip_arguments_exit_2_and_connect_nowhere(self):
        for target in (
            ("--mac", "aaaa.bbbb.cccc; reload"),
            ("--mac", "aaaa.bbbb.cccc | redirect flash:x"),
            ("--ip", "192.0.2.1; reload"),
            ("--ip", "192.0.2.1\nreload"),
        ):
            self.assertEqual(self.run_main(target=target), 2, target)
            self.opener.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_hostile_ap_name_from_controller_is_never_sent(self):
        for bad_ap in ("LAB-AP-01; reload", "LAB-AP-01|redirect", "AP$(reload)"):
            responses = controller(detail=detail_text(ap=bad_ap))
            self.run_main(responses)
            self.assertFalse([c for c in self.fake.sent if "auto-rf" in c], bad_ap)
            self.assertFalse([c for c in self.fake.sent if bad_ap in c])
            self.assertIn("unusual characters", self.stdout)
            # the RF metrics are unknown, so there is no all-clear
            self.assertNotIn("NO PROBLEMS", self.stdout)
            self.assertEqual(self.run_main(responses), 3)

    def test_every_sent_command_in_a_full_run_is_a_show_command(self):
        self.assertEqual(self.run_main(extra=("--repeat", "2", "--capture")), 0)
        sent = self.fake.sent
        self.assertTrue(any("detail" in c for c in sent))
        self.assertTrue(
            any(c.startswith("show logging profile wireless") for c in sent)
        )
        self.assertTrue(any(c.startswith("show ap auto-rf dot11 5ghz") for c in sent))
        assert_show_only(self, sent)


# ------------------------------------------------------------------- parsers


class Parsers(unittest.TestCase):
    def test_version_spellings(self):
        self.assertEqual(
            wcc.parse_version("Cisco IOS XE Software, Version 17.12.05"), (17, 12, 5)
        )
        self.assertEqual(
            wcc.parse_version("Cisco IOS XE Software, Version 17.12.5"), (17, 12, 5)
        )
        self.assertEqual(wcc.parse_version("Version 17.9.4a, RELEASE"), (17, 9, 4))
        self.assertEqual(
            wcc.parse_version("Cisco IOS XE Software, Version 17.12"), (17, 12, None)
        )
        self.assertIsNone(wcc.parse_version("nothing here"))
        self.assertIsNone(wcc.parse_version(""))

    def test_crash_gate_both_sides_of_the_boundary(self):
        self.assertEqual(wcc.crash_gate((17, 12, 4))[0], "block")
        self.assertEqual(wcc.crash_gate((17, 12, 1))[0], "block")
        self.assertEqual(wcc.crash_gate((17, 12, 5))[0], "ok")
        self.assertEqual(wcc.crash_gate((17, 12, 10))[0], "ok")
        self.assertEqual(wcc.crash_gate((17, 9, 4))[0], "unchecked")
        self.assertEqual(wcc.crash_gate((17, 13, 1))[0], "unchecked")
        self.assertEqual(wcc.crash_gate(None)[0], "block")
        self.assertEqual(wcc.crash_gate((17, 12, None))[0], "block")
        self.assertEqual(wcc.crash_gate((17, 9, None))[0], "unchecked")
        self.assertNotIn("affected", wcc.crash_gate((17, 9, 4))[1])

    def test_detail_first_occurrence_wins_and_spacing_is_tolerated(self):
        text = (
            "Client MAC Address:aaaa.bbbb.cccc\n"
            "   Radio Signal Strength Indicator   :   -46 dBm  \n"
            "Number of Data Retries : 5\n"
            "Client Statistics per band\n"
            "Number of Data Retries : 700\n"
            "Radio Signal Strength Indicator : -99 dBm\n"
            "Client Username : N/A\n"
        )
        data = wcc.parse_detail(text)
        self.assertEqual(data["rssi"], -46)
        self.assertEqual(data["retries"], 5)
        self.assertEqual(data["mac"], MAC)
        self.assertNotIn("username", data)

    def test_summary_row(self):
        row = wcc.parse_summary_row(summary_text(), MAC)
        self.assertEqual(row, {"ap": AP, "state": "Run"})
        self.assertIsNone(wcc.parse_summary_row(summary_text(present=False), MAC))

    def test_band_never_guesses(self):
        d = wcc.detect_band
        self.assertEqual(d("802.11ax - 5 GHz", "36"), "5ghz")
        self.assertEqual(d("802.11ax - 2.4 GHz", "6"), "24ghz")
        self.assertEqual(d("802.11be - 6 GHz", "37"), "6ghz")
        self.assertEqual(d("802.11ac", "36"), "5ghz")
        self.assertEqual(d("802.11g", "6"), "24ghz")
        self.assertEqual(d("802.11n", "6"), "24ghz")
        self.assertEqual(d("802.11n", "100"), "5ghz")
        self.assertIsNone(d("802.11ax", "36"))  # 5 or 6 GHz
        self.assertIsNone(d("802.11ax", "1"))
        self.assertIsNone(d(None, None))
        self.assertIsNone(d("802.11be", "37"))

    def test_rate(self):
        self.assertEqual(wcc.parse_rate("m12 ss2"), ("mcs", 12))
        self.assertEqual(wcc.parse_rate("M0 SS1"), ("mcs", 0))
        self.assertEqual(wcc.parse_rate("12 Mbps"), ("legacy", 12.0))
        self.assertEqual(wcc.parse_rate("6.0"), ("legacy", 6.0))
        self.assertIsNone(wcc.parse_rate("fast"))
        self.assertIsNone(wcc.parse_rate(None))

    def test_rf_uses_serving_channel_only(self):
        out = wcc.parse_rf(rf_text(channel=36, util=77, noise=-71, busy=12), 36)
        self.assertEqual(
            (out["util"], out["noise"], out["interference"]), (77, -71, 12)
        )
        self.assertEqual(out["attached"], 2)
        other = wcc.parse_rf(rf_text(), 149)
        self.assertNotIn("noise", other)
        self.assertNotIn("interference", other)
        self.assertEqual(other["util"], 20)

    def test_rf_cisco_sample_layout(self):
        text = (
            "Number of Slots : 3\n  Slot ID : 0\n  Noise Information\n"
            "    Channel   1       : -91 dBm\n  Interference Information\n"
            "    Channel   1       : -47 dBm @ 21% busy\n"
            "  Load Information\n    Channel Utilization   : 98%\n"
            "    Attached Clients      : 0 clients\n"
        )
        out = wcc.parse_rf(text, 1)
        self.assertEqual(
            (out["noise"], out["interference"], out["util"]), (-91, 21, 98)
        )

    def test_rf_several_slots_is_not_guessed(self):
        text = rf_text() + rf_text()
        self.assertIn("error", wcc.parse_rf(text, 36))

    def test_ip_lookup_whole_token_only(self):
        text = f"192.0.2.5  {MAC}  10\n192.0.2.50  dddd.eeee.ffff  10\n2001:db8::5  1111.2222.3333  10\n"
        self.assertEqual(wcc.parse_ip_lookup(text, "192.0.2.5"), {MAC})
        self.assertEqual(wcc.parse_ip_lookup(text, "192.0.2.50"), {"dddd.eeee.ffff"})
        self.assertEqual(wcc.parse_ip_lookup(text, "2001:db8:0::5"), {"1111.2222.3333"})
        self.assertEqual(wcc.parse_ip_lookup(text, "192.0.2.6"), set())
        self.assertEqual(wcc.parse_ip_lookup("", "192.0.2.5"), set())

    def test_mac_normalising(self):
        for form in (
            "aaaa.bbbb.cccc",
            "AA:AA:BB:BB:CC:CC",
            "aa-aa-bb-bb-cc-cc",
            "aaaabbbbcccc",
        ):
            self.assertEqual(wcc.norm_mac(form), MAC)
        for bad in (
            "aaaa.bbbb",
            "aaaa.bbbb.cccc.dddd",
            "gggg.bbbb.cccc",
            "",
            None,
            "aaaa.bbbb.cccc;",
        ):
            self.assertIsNone(wcc.norm_mac(bad))


# ---------------------------------------------------------- crash gate, lookup


class GateAndLookup(Base):
    def detail_sent(self):
        return [c for c in self.fake.sent if c.endswith(" detail")]

    def test_old_17_12_stops_before_detail(self):
        for spelling in ("17.12.4", "17.12.04", "17.12.1"):
            self.out = self.out.parent / f"o_{spelling}"
            code = self.run_main(controller(version=version_text(spelling)))
            self.assertEqual(code, 1, spelling)
            self.assertEqual(self.detail_sent(), [])
            self.assertIn("--accept-crash-risk", self.stderr)
            self.assertIn("CSCwj85091", self.stderr)
            self.assertFalse(self.out.exists())

    def test_17_12_5_and_17_12_05_run_detail(self):
        for spelling in ("17.12.5", "17.12.05", "17.12.10"):
            self.out = self.out.parent / f"o_{spelling}"
            self.assertEqual(
                self.run_main(controller(version=version_text(spelling))), 0, spelling
            )
            self.assertEqual(len(self.detail_sent()), 1)

    def test_accept_flag_runs_detail_and_says_so(self):
        code = self.run_main(
            controller(version=version_text("17.12.3")), extra=("--accept-crash-risk",)
        )
        self.assertEqual(code, 0)
        self.assertEqual(len(self.detail_sent()), 1)
        self.assertIn("crash risk accepted", self.stdout)

    def test_other_train_warns_and_continues(self):
        self.run_main(controller(version=version_text("17.9.4")))
        self.assertEqual(len(self.detail_sent()), 1)
        self.assertIn("fix was not checked", self.stdout)

    def test_unreadable_version_fails_closed(self):
        for name, version in (
            ("garbage", "garbage\n"),
            ("empty", ""),
            ("nopatch", "Cisco IOS XE Software, Version 17.12\n"),
            ("raises", RuntimeError("boom")),
            ("rejected", "% Invalid input detected at '^' marker.\n"),
        ):
            self.out = self.out.parent / f"o_{name}"
            code = self.run_main(controller(version=version))
            self.assertEqual(code, 1, name)
            self.assertEqual(self.detail_sent(), [], name)
            self.assertIn("--accept-crash-risk", self.stderr)
            self.assertFalse(self.out.exists())

    def test_unreadable_version_runs_with_the_flag(self):
        for name, version in (("garbage", "garbage\n"), ("raises", RuntimeError("x"))):
            self.out = self.out.parent / f"o_{name}"
            code = self.run_main(
                controller(version=version), extra=("--accept-crash-risk",)
            )
            self.assertEqual(code, 0, name)
            self.assertEqual(len(self.detail_sent()), 1)
            self.assertIn("crash risk accepted", self.stdout)

    def test_ip_lookup_one_mac(self):
        code = self.run_main(target=("--ip", "192.0.2.50"))
        self.assertEqual(code, 0)
        self.assertIn(f"show wireless client mac-address {MAC} detail", self.fake.sent)
        self.assertIn("show wireless device-tracking database ip", self.fake.sent)

    def test_ip_lookup_none(self):
        code = self.run_main(target=("--ip", "192.0.2.99"))
        self.assertEqual(code, 1)
        self.assertIn("No client with address 192.0.2.99", self.stderr)
        self.assertFalse([c for c in self.fake.sent if "mac-address" in c])
        self.assertFalse(self.out.exists())

    def test_ip_lookup_ambiguous(self):
        tracking = f"192.0.2.50 {MAC} 10\n192.0.2.50 dddd.eeee.ffff 10\n"
        code = self.run_main(
            controller(tracking=tracking), target=("--ip", "192.0.2.50")
        )
        self.assertEqual(code, 1)
        self.assertIn("several MACs", self.stderr)
        self.assertFalse([c for c in self.fake.sent if "mac-address" in c])

    def test_ip_lookup_does_not_match_a_longer_address(self):
        tracking = f"192.0.2.500 {MAC}\n192.0.2.5 dddd.eeee.ffff\n"
        code = self.run_main(
            controller(tracking=tracking), target=("--ip", "192.0.2.50")
        )
        self.assertEqual(code, 1)

    def test_ip_lookup_command_rejected(self):
        code = self.run_main(
            controller(tracking="% Invalid input detected\n"),
            target=("--ip", "192.0.2.50"),
        )
        self.assertEqual(code, 1)
        self.assertIn("device-tracking", self.stderr)


# ------------------------------------------------------------------ findings


class Boundaries(unittest.TestCase):
    def check(self, key, ok_value, bad_value, title, relaxed=False, **extra):
        ok = wcc.analyse(make_report([S(**{key: ok_value}, **extra)], relaxed=relaxed))
        bad = wcc.analyse(
            make_report([S(**{key: bad_value}, **extra)], relaxed=relaxed)
        )
        self.assertNotIn(title, titles(ok), f"{key}={ok_value} relaxed={relaxed}")
        self.assertIn(title, titles(bad), f"{key}={bad_value} relaxed={relaxed}")
        return bad

    def test_healthy_sample_has_no_findings(self):
        an = wcc.analyse(make_report([S()]))
        self.assertEqual(an.findings, [])
        self.assertEqual(an.key_unknown, [])

    def test_rssi(self):
        bad = self.check("rssi", -67, -68, "Weak signal")
        self.assertIn("-67", bad.findings[0][2])
        self.assertIn("UNVERIFIED", bad.findings[0][2])
        bad = self.check("rssi", -80, -81, "Weak signal", relaxed=True)
        self.assertIn("relaxed, CISCO", bad.findings[0][2])
        # -70 is a warning only in strict mode
        self.assertIn("Weak signal", titles(wcc.analyse(make_report([S(rssi=-70)]))))
        self.assertNotIn(
            "Weak signal", titles(wcc.analyse(make_report([S(rssi=-70)], relaxed=True)))
        )

    def test_rssi_poor_wording(self):
        an = wcc.analyse(make_report([S(rssi=-76)]))
        self.assertIn("poor", an.findings[0][1])
        an = wcc.analyse(make_report([S(rssi=-70)]))
        self.assertNotIn("poor", an.findings[0][1])

    def test_snr(self):
        self.check("snr", 25, 24, "Low SNR")
        bad = self.check("snr", 20, 19, "Low SNR", relaxed=True)
        self.assertIn("relaxed, OURS", bad.findings[0][2])

    def test_channel_utilisation(self):
        self.check("util", 40, 41, "Busy channel")
        bad = self.check("util", 80, 81, "Busy channel", relaxed=True)
        self.assertIn("relaxed, CISCO", bad.findings[0][2])
        self.assertNotIn(
            "Busy channel", titles(wcc.analyse(make_report([S(util=60)], relaxed=True)))
        )

    def test_noise_and_interference(self):
        self.check("noise", -70, -69, "High noise")
        self.check("interference", 10, 11, "Interference")
        self.check("noise", -70, -69, "High noise", relaxed=True)
        self.check("interference", 10, 11, "Interference", relaxed=True)

    def test_state(self):
        self.check("state", "Run", "Authenticating", "Client not in Run")
        self.check("state", "Run", "Webauth Pending", "Client not in Run", relaxed=True)

    def test_rate(self):
        self.check("rate", "m3 ss2", "m2 ss2", "Very low rate")
        self.check("rate", "m3 ss2", "m0 ss1", "Very low rate", relaxed=True)
        self.check("rate", "13 Mbps", "12 Mbps", "Very low rate")

    def test_retries(self):
        self.check("retries", 10, 11, "Many data retries", sent=100)
        self.check("retries", 100, 101, "Many data retries", sent=1000, relaxed=True)

    def test_retries_not_judged_below_100_packets(self):
        an = wcc.analyse(make_report([S(retries=99, sent=99)]))
        self.assertNotIn("Many data retries", titles(an))
        self.assertIn("retries", [m for m, _ in an.unknown])

    def test_drops(self):
        self.check("drops", 1, 2, "Many Tx drops", sent=100)
        an = wcc.analyse(make_report([S(drops=50, sent=99)]))
        self.assertNotIn("Many Tx drops", titles(an))

    def test_log_association_rate(self):
        ok = wcc.analyse(make_report([S()], assoc=6))
        bad = wcc.analyse(make_report([S()], assoc=7))
        self.assertNotIn("Many associations in the log", titles(ok))
        self.assertIn("Many associations in the log", titles(bad))
        self.assertNotIn(
            "Many associations in the log",
            titles(wcc.analyse(make_report([S()], assoc=12, hours=2))),
        )
        self.assertIn(
            "Many associations in the log",
            titles(wcc.analyse(make_report([S()], assoc=13, hours=2))),
        )

    def test_delete_events(self):
        self.assertNotIn(
            "Client delete events in the log", titles(wcc.analyse(make_report([S()])))
        )
        self.assertIn(
            "Client delete events in the log",
            titles(wcc.analyse(make_report([S()], deletes=1))),
        )

    def test_2_4_ghz_is_a_note_not_a_finding(self):
        an = wcc.analyse(make_report([S(band="24ghz")]))
        self.assertEqual(an.findings, [])
        self.assertTrue([n for n in an.notes if "2.4 GHz" in n])

    def test_decrypt_and_mic_are_notes(self):
        an = wcc.analyse(make_report([S(decrypt=3, mic=1)]))
        self.assertEqual(an.findings, [])
        self.assertTrue([n for n in an.notes if "Decrypt" in n])
        self.assertTrue([n for n in an.notes if "MIC" in n])

    def test_every_finding_has_value_threshold_and_next_step(self):
        bad = S(rssi=-90, snr=5, util=95, noise=-60, interference=50, state="Idle",
                rate="m0 ss1", retries=500, drops=500)  # fmt: skip
        an = wcc.analyse(make_report([bad], assoc=50, deletes=2))
        self.assertGreaterEqual(len(an.findings), 10)
        for title, detail, threshold, step in an.findings:
            self.assertTrue(title and detail and threshold and step, title)

    def test_threshold_table_is_complete(self):
        self.assertGreaterEqual(len(wcc.THRESHOLD_TABLE), 10)
        for t in wcc.THRESHOLD_TABLE:
            self.assertIn(t.strict_tag, {"CISCO", "UNVERIFIED", "OURS"})
            self.assertIn(t.relaxed_tag, {"CISCO", "UNVERIFIED", "OURS"})
        self.assertEqual(
            len({t.key for t in wcc.THRESHOLD_TABLE}), len(wcc.THRESHOLD_TABLE)
        )


class Unknowns(Base):
    def test_each_key_metric_blocks_the_all_clear(self):
        for key in wcc.KEY_METRICS:
            an = wcc.analyse(make_report([S(**{key: None})]))
            self.assertIn(key, an.key_unknown)
            report = make_report([S(**{key: None})])
            text = "\n".join(wcc.render(report, an, None))
            self.assertNotIn("NO PROBLEMS", text, key)
            self.assertIn("UNKNOWN", text)
            self.assertIn("INCOMPLETE", text)

    def test_missing_rssi_line_gives_exit_3(self):
        responses = controller(detail=detail_text(omit=("Radio Signal Strength",)))
        self.assertEqual(self.run_main(responses), 3)
        self.assertIn("RSSI [key]", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_rejected_rf_command_is_unknown_not_healthy(self):
        responses = controller(rf="% Invalid input detected at '^' marker.\n")
        self.assertEqual(self.run_main(responses), 3)
        self.assertIn("Channel utilisation [key]", self.stdout)
        self.assertIn("controller rejected the command", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_rejected_detail_is_unknown(self):
        responses = controller(detail="% Invalid input detected at '^' marker.\n")
        self.assertEqual(self.run_main(responses), 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertIn("RSSI [key]", self.stdout)

    def test_ambiguous_band_skips_rf(self):
        responses = controller(detail=detail_text(protocol="802.11ax", channel="37"))
        self.assertEqual(self.run_main(responses), 3)
        self.assertFalse([c for c in self.fake.sent if "auto-rf" in c])
        self.assertIn("band could not be told", self.stdout)

    def test_log_failure_is_reported_and_run_continues(self):
        for failure in (RuntimeError("read timeout"), "% Invalid input detected\n"):
            self.out = self.out.parent / f"o{type(failure).__name__}"
            code = self.run_main(controller(log=failure))
            self.assertEqual(code, 0)  # the log is not a key metric
            self.assertIn("Wireless log history: ", self.stdout)
            self.assertIn("RESULT: NO PROBLEMS", self.stdout)

    def test_exception_in_every_command_never_crashes(self):
        responses = {name: RuntimeError("x") for name, _ in PATTERNS}
        code = self.run_main(responses, target=("--mac", MAC))
        self.assertIn(code, (1, 3))
        self.assertNotIn("Traceback", self.stderr)

    def test_client_absent(self):
        responses = controller(summary=summary_text(present=False))
        self.assertEqual(self.run_main(responses), 3)
        sent = self.fake.sent
        self.assertFalse([c for c in sent if c.endswith(" detail")])
        self.assertFalse([c for c in sent if "auto-rf" in c])
        self.assertTrue(
            [c for c in sent if c.startswith("show logging profile wireless")]
        )
        self.assertIn("Client not on the controller", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertTrue((self.run_dir() / "events.txt").exists())

    def test_healthy_run_is_exit_0(self):
        self.assertEqual(self.run_main(), 0)
        self.assertIn("RESULT: NO PROBLEMS FOUND", self.stdout)
        folder = self.run_dir()
        self.assertEqual(
            sorted(p.name for p in folder.iterdir()),
            ["events.txt", "findings.txt", "samples.csv"],
        )
        self.assertNotIn(PASSWORD, "\n".join(self.all_text(folder).values()))

    def test_first_occurrence_is_used_end_to_end(self):
        # The per-band block repeats RSSI as -99 dBm; it must not win.
        self.assertEqual(self.run_main(), 0)
        self.assertNotIn("-99", self.stdout)

    def test_findings_run_exit_3_and_print_tag(self):
        responses = controller(detail=detail_text(rssi="-72 dBm"))
        self.assertEqual(self.run_main(responses), 3)
        self.assertIn("Weak signal", self.stdout)
        self.assertIn("-67 dBm (strict, UNVERIFIED)", self.stdout)
        self.assertEqual(self.run_main(responses, extra=("--relaxed",)), 0)


# --------------------------------------------------------------------- repeat


class Repeat(Base):
    def test_sleeps_between_samples_and_writes_one_row_each(self):
        code = self.run_main(extra=("--repeat", "3", "--interval", "15"))
        self.assertEqual(code, 0)
        self.assertEqual([c.args for c in self.sleeper.call_args_list], [(15,), (15,)])
        rows = (
            (self.run_dir() / "samples.csv")
            .read_text(encoding="utf-8-sig")
            .splitlines()
        )
        self.assertEqual(len(rows), 1 + 3)

    def test_judges_the_change_not_the_cumulative_counter(self):
        # Cumulative retries are 0.05%, but 25% of the packets in the interval.
        first = detail_text(retries=0, sent=100000)
        second = detail_text(retries=50, sent=100200)
        code = self.run_main(
            controller(detail=[first, second]), extra=("--repeat", "2")
        )
        self.assertEqual(code, 3)
        self.assertIn("Many data retries", self.stdout)
        self.assertIn("50 of 200", self.stdout)

    def test_cumulative_counter_does_not_fire_when_interval_is_clean(self):
        first = detail_text(retries=5000, sent=10000)
        second = detail_text(retries=5000, sent=10500)
        code = self.run_main(
            controller(detail=[first, second]), extra=("--repeat", "2")
        )
        self.assertEqual(code, 0)

    def test_counter_going_down_is_a_reconnect(self):
        first = detail_text(retries=900, sent=1000)
        second = detail_text(retries=5, sent=300)
        code = self.run_main(
            controller(detail=[first, second]), extra=("--repeat", "2")
        )
        self.assertIn("reconnected", self.stdout)
        self.assertNotIn("Many data retries", self.stdout)
        self.assertEqual(
            code, 0
        )  # the retry rate is not judged; no key metric is unknown

    def test_roam_is_reported(self):
        first = detail_text()
        second = detail_text(ap="LAB-AP-02", bssid="4444.5555.6666")
        self.run_main(controller(detail=[first, second]), extra=("--repeat", "2"))
        self.assertIn("Roam between samples 1 and 2", self.stdout)
        self.assertIn("LAB-AP-01", self.stdout)
        self.assertIn("LAB-AP-02", self.stdout)

    def test_disappearance_is_a_finding(self):
        summaries = [summary_text(), summary_text(present=False)]
        code = self.run_main(controller(summary=summaries), extra=("--repeat", "2"))
        self.assertEqual(code, 3)
        self.assertIn("Client disappeared from the controller", self.stdout)
        self.assertEqual(len([c for c in self.fake.sent if c.endswith(" detail")]), 1)

    def test_min_max_rssi_and_snr(self):
        details = [
            detail_text(rssi="-55 dBm", snr="35"),
            detail_text(rssi="-61 dBm", snr="30"),
        ]
        self.run_main(controller(detail=details), extra=("--repeat", "2"))
        self.assertIn("RSSI min -61 max -55", self.stdout)
        self.assertIn("SNR min 30 max 35", self.stdout)

    def test_decrypt_only_when_rising(self):
        same = [detail_text(decrypt=4), detail_text(decrypt=4)]
        self.run_main(controller(detail=same), extra=("--repeat", "2"))
        self.assertNotIn("Decrypt failures", self.stdout)
        self.out = self.out.parent / "rising"
        rising = [detail_text(decrypt=4), detail_text(decrypt=9)]
        self.run_main(controller(detail=rising), extra=("--repeat", "2"))
        self.assertIn("Decrypt failures: 5", self.stdout)

    def test_returning_client_is_noted(self):
        summaries = [summary_text(), summary_text(present=False), summary_text()]
        self.run_main(controller(summary=summaries), extra=("--repeat", "3"))
        self.assertIn("came back at sample 3", self.stdout)


# ------------------------------------------------------------ masking, capture


class Masking(Base):
    def test_usernames_are_masked_everywhere_by_default(self):
        extra_log = (f"2026/12/24 10:22:40 Client auth Username: {USER} passed",)
        responses = controller(log=log_text(extra=extra_log))
        self.run_main(responses)
        texts = self.all_text(self.run_dir())
        for path, text in texts.items():
            self.assertNotIn(USER, text, path.name)
        self.assertNotIn(USER, self.stdout)
        self.assertIn("<user>", texts[self.run_dir() / "samples.csv"])
        self.assertIn("<user>", texts[self.run_dir() / "events.txt"])

    def test_show_usernames_unmasks_reports_but_not_capture(self):
        self.run_main(extra=("--show-usernames", "--capture"))
        folder = self.run_dir()
        texts = self.all_text(folder)
        self.assertIn(USER, texts[folder / "samples.csv"])
        self.assertIn(USER, self.stdout)
        for path, text in texts.items():
            if path.parent.name == "raw":
                self.assertNotIn(USER, text, path.name)

    def test_csv_cells_cannot_start_a_formula(self):
        responses = controller(detail=detail_text(ap="=cmd"))
        self.run_main(responses)
        csv_text = (self.run_dir() / "samples.csv").read_text(encoding="utf-8-sig")
        self.assertIn("'=cmd", csv_text)


class Capture(Base):
    SEEDS = (
        USER, SSID, "LabProfile", AP, HOSTNAME, SERIAL, LOGIN, "lab-policy-profile",
        "lab-site-tag", "aaaa.bbbb.cccc", "aa:aa:bb:bb:cc:cc", "aa-aa-bb-bb-cc-cc",
        "aaaabbbbcccc", "AAAA.BBBB.CCCC", "1111.2222.3333", "1111.2222.3330",
        "dddd.eeee.ffff", "192.0.2.50", "192.0.2.10", "2001:db8:1::50", "host.example",
    )  # fmt: skip

    def seeded_responses(self):
        extra = (
            "2026/12/24 10:22:40 colon aa:aa:bb:bb:cc:cc dash aa-aa-bb-bb-cc-cc bare aaaabbbbcccc",
            "2026/12/24 10:22:41 upper AAAA.BBBB.CCCC ipv6 2001:db8:1::50 gw 192.0.2.10",
            f"2026/12/24 10:22:42 Username: {USER}",
        )
        return controller(
            log=log_text(extra=extra),
            tracking=f"192.0.2.50 {MAC} 10 {HOSTNAME}\n",
            mobility_history="Roam from 1111.2222.3330 to 1111.2222.3333\n",
        )

    def test_no_seeded_value_survives_in_any_file(self):
        self.assertEqual(
            self.run_main(self.seeded_responses(), extra=("--capture",)), 0
        )
        raw = self.run_dir() / "raw"
        files = sorted(raw.glob("*.txt"))
        self.assertGreaterEqual(len(files), 7)
        for path in files:
            text = path.read_text(encoding="utf-8")
            for seed in self.SEEDS:
                self.assertNotIn(seed.lower(), text.lower(), f"{seed} in {path.name}")
        self.assertNotIn(
            PASSWORD, "\n".join(p.read_text(encoding="utf-8") for p in files)
        )

    def test_filenames_carry_no_sensitive_value(self):
        self.run_main(self.seeded_responses(), extra=("--capture",))
        names = " ".join(p.name for p in (self.run_dir() / "raw").iterdir()).lower()
        for seed in (MAC, AP, USER, "aaaabbbbcccc"):
            self.assertNotIn(seed.lower(), names)

    def test_relationships_survive_and_structure_is_kept(self):
        self.run_main(self.seeded_responses(), extra=("--capture",))
        raw = self.run_dir() / "raw"
        detail = next(raw.glob("*client_detail_s1.txt")).read_text(encoding="utf-8")
        summary = next(raw.glob("*client_summary_s1.txt")).read_text(encoding="utf-8")
        cmd_line = detail.splitlines()[0]
        placeholder = re.search(r"mac-address (\S+) detail", cmd_line).group(1)
        self.assertRegex(placeholder, r"^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$")
        self.assertIn(
            placeholder, detail.split("Client MAC Address :")[1].split("\n")[0]
        )
        self.assertIn(placeholder, summary)
        ap = re.search(r"AP Name : (\S+)", detail).group(1)
        self.assertIn(ap, summary)
        self.assertIn(ap, next(raw.glob("*auto_rf_s1.txt")).read_text(encoding="utf-8"))
        log = next(raw.glob("*wireless_log.txt")).read_text(encoding="utf-8")
        self.assertIn("10:22:33", log)  # a time is not an IPv6 address
        self.assertIn("Association received.", log)
        self.assertIn("Method: DHCP IP:", log)
        self.assertRegex(
            log, r"colon [0-9a-f]{2}(:[0-9a-f]{2}){5} dash [0-9a-f]{2}(-[0-9a-f]{2}){5}"
        )
        version = next(raw.glob("*show_version.txt")).read_text(encoding="utf-8")
        self.assertIn("Version 17.12.05", version)

    def test_best_effort_is_stated_on_screen(self):
        self.run_main(self.seeded_responses(), extra=("--capture",))
        self.assertIn("best-effort", self.stdout)
        self.assertIn("Read every file in raw/", self.stdout)

    def test_unidentified_inputs_are_called_out_but_still_written(self):
        responses = controller(summary=summary_text(present=False))
        self.run_main(responses, extra=("--capture",))
        self.assertIn("Could not identify", self.stdout)
        self.assertIn("SSID", self.stdout)
        raw_files = list((self.run_dir() / "raw").glob("*.txt"))
        self.assertTrue(raw_files)
        for path in raw_files:
            self.assertNotIn("host.example", path.read_text(encoding="utf-8"))

    def test_no_raw_folder_without_capture(self):
        self.run_main()
        self.assertFalse((self.run_dir() / "raw").exists())

    def test_failed_commands_are_recorded_without_the_message(self):
        self.run_main(
            controller(mobility_stats=RuntimeError(f"cannot reach {AP}")),
            extra=("--capture",),
        )
        text = next((self.run_dir() / "raw").glob("*stats_mobility.txt")).read_text(
            encoding="utf-8"
        )
        self.assertIn("# FAILED: RuntimeError", text)
        self.assertNotIn(AP, text)


# ------------------------------------------------------------- command line


class CommandLine(Base):
    def test_help_works_without_netmiko(self):
        code = (
            "import sys, runpy\n"
            "sys.modules['netmiko'] = None\n"  # makes `import netmiko` raise
            f"sys.argv = [{str(SCRIPT)!r}, '--help']\n"
            f"runpy.run_path({str(SCRIPT)!r}, run_name='__main__')\n"
        )
        done = subprocess.run(
            [sys.executable, "-B", "-I", "-c", code],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        for option in ("--mac", "--ip", "--repeat", "--interval", "--log-hours", "--relaxed",
                       "--capture", "--show-usernames", "--accept-crash-risk", "--output"):  # fmt: skip
            self.assertIn(option, done.stdout)

    def test_help_negative_case_netmiko_import_would_fail(self):
        # Proves the guard above bites: importing netmiko with the block in place raises.
        done = subprocess.run(
            [sys.executable, "-B", "-I", "-c", "import sys; sys.modules['netmiko']=None; import netmiko"],
            check=False, capture_output=True, text=True, timeout=60,
        )  # fmt: skip
        self.assertNotEqual(done.returncode, 0)

    def test_bad_arguments_exit_2_and_write_nothing(self):
        bad = [
            ["--mac", "nope"],
            ["--ip", "999.1.1.1"],
            ["--mac", MAC, "--ip", "192.0.2.1"],
            ["--mac", MAC, "--repeat", "0"],
            ["--mac", MAC, "--interval", "9"],
            ["--mac", MAC, "--log-hours", "0"],
            ["--mac", MAC, "--log-hours", "x"],
            ["--mac", MAC, "--unknown-flag"],
        ]
        for argv in bad:
            stdout, stderr = io.StringIO(), io.StringIO()
            with (
                mock.patch.object(wcc, "open_session") as opener,
                contextlib.redirect_stdout(stdout),
                contextlib.redirect_stderr(stderr),
                self.assertRaises(SystemExit) as caught,
            ):
                wcc.main(
                    [
                        *argv,
                        "--host",
                        "host.example",
                        "--username",
                        LOGIN,
                        "--output",
                        str(self.out),
                    ]
                )
            self.assertEqual(caught.exception.code, 2, argv)
            opener.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_interval_boundary(self):
        self.assertEqual(self.run_main(extra=("--repeat", "2", "--interval", "10")), 0)

    def test_prompts_for_target_host_and_username(self):
        fake = FakeSSH(controller())
        answers = iter([MAC, "host.example", LOGIN])
        with (
            mock.patch.object(wcc, "open_session", return_value=fake) as opener,
            mock.patch("builtins.input", side_effect=lambda prompt="": next(answers)),
            mock.patch.object(wcc.getpass, "getpass", return_value=PASSWORD),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            code = wcc.main(["--output", str(self.out)])
        self.assertEqual(code, 0)
        opener.assert_called_once_with("host.example", LOGIN, PASSWORD)

    def test_prompted_target_is_validated(self):
        with (
            mock.patch.object(wcc, "open_session") as opener,
            mock.patch("builtins.input", return_value="aaaa.bbbb.cccc; reload"),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            wcc.main(["--output", str(self.out)])
        self.assertEqual(caught.exception.code, 2)
        opener.assert_not_called()
        self.assertFalse(self.out.exists())

    def test_connection_failure_exits_1_without_traceback(self):
        stderr = io.StringIO()
        with (
            mock.patch.object(wcc, "open_session", side_effect=OSError("no route")),
            mock.patch.object(wcc.getpass, "getpass", return_value=PASSWORD),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            code = wcc.main(
                [
                    "--mac",
                    MAC,
                    "--host",
                    "host.example",
                    "--username",
                    LOGIN,
                    "--output",
                    str(self.out),
                ]
            )
        self.assertEqual(code, 1)
        self.assertNotIn(PASSWORD, stderr.getvalue())
        self.assertFalse(self.out.exists())

    def test_readme_documents_every_threshold_and_option(self):
        readme = (HERE.parent / "README.md").read_text(encoding="utf-8")
        self.assertTrue(wcc.THRESHOLD_TABLE)
        for t in wcc.THRESHOLD_TABLE:
            self.assertIn(t.label, readme, t.key)
        for option in ("--mac", "--ip", "--host", "--username", "--repeat", "--interval", "--log-hours",
                       "--relaxed", "--capture", "--show-usernames", "--accept-crash-risk", "--output"):  # fmt: skip
            self.assertIn(option, readme)

    def test_gitignore_lists_ts_reports(self):
        text = (HERE.parents[1] / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("ts_reports/", text.splitlines())


# ------------------------------------------------------------------ round 2


class ApNamesLikeForbiddenWords(Base):
    def test_ap_named_like_a_forbidden_word_still_runs(self):
        for name in ("Internal", "no", "clear", "copy", "Reload", "write"):
            self.out = self.out.parent / f"o_{name}"
            responses = controller(
                detail=detail_text(ap=name), summary=summary_text(ap=name)
            )
            self.assertEqual(self.run_main(responses), 0, name)
            self.assertIn(f"show ap auto-rf dot11 5ghz {name}", self.fake.sent)

    def test_template_words_are_still_refused(self):
        with self.assertRaises(ValueError):
            wcc.check_command("show ap auto-rf dot11 5ghz x redirect flash:y")
        with self.assertRaises(ValueError):
            wcc.check_command("show logging internal")


class MaskingRound2(Base):
    def test_case_insensitive_and_domain_forms(self):
        responses = controller(
            detail=detail_text(user="CORP\\Alice"),
            log=log_text(
                extra=(
                    "2026/12/24 10:23:10 auth ok for ALICE",
                    "2026/12/24 10:23:11 auth ok for alice@corp.example",
                    "2026/12/24 10:23:12 auth ok for CORP\\alice",
                )
            ),
        )
        self.run_main(responses)
        for path, text in self.all_text(self.run_dir()).items():
            self.assertNotIn("alice", text.lower(), path.name)
        self.assertNotIn("alice", self.stdout.lower())
        self.assertIn(
            "<user>", (self.run_dir() / "events.txt").read_text(encoding="utf-8-sig")
        )

    def test_username_that_is_a_common_word_does_not_corrupt_wording(self):
        responses = controller(
            detail=detail_text(user="Run", state="Idle", rssi="-90 dBm")
        )
        self.run_main(responses)
        folder = self.run_dir()
        for text in (
            self.stdout,
            (folder / "findings.txt").read_text(encoding="utf-8"),
        ):
            self.assertIn("Client not in Run", text)
            self.assertIn("must be Run", text)
            self.assertIn("The client is not in Run.", text)
            self.assertIn("RESULT: ", text)
            self.assertIn("Weak signal", text)

    def test_user_line_fallback_masks_unlearned_names(self):
        responses = controller(
            log=log_text(
                extra=("2026/12/24 10:23:20 radius Username: bobby.unknown ok",)
            )
        )
        self.run_main(responses)
        events = (self.run_dir() / "events.txt").read_text(encoding="utf-8-sig")
        self.assertNotIn("bobby.unknown", events)
        self.assertIn("Username: <user>", events)
        self.assertEqual(
            wcc.USER_LINE.sub(lambda m: m.group(1) + "<user>", "user=zed"),
            "user=<user>",
        )


class TransportFailures(Base):
    def test_ssh_failure_mid_run_ends_sampling_and_is_incomplete(self):
        for where in ("summary", "detail"):
            self.out = self.out.parent / f"o_{where}"
            good = {"summary": summary_text(), "detail": detail_text()}[where]
            responses = controller(
                **{where: [good, RuntimeError("socket closed"), good]}
            )
            code = self.run_main(responses, extra=("--repeat", "3"))
            self.assertEqual(code, 1, where)
            self.assertIn("RESULT: INCOMPLETE", self.stdout)
            self.assertIn("1 of 3", self.stdout)
            self.assertNotIn("NO PROBLEMS", self.stdout)
            self.assertNotIn("disappeared", self.stdout)
            rows = (
                (self.run_dir() / "samples.csv")
                .read_text(encoding="utf-8-sig")
                .splitlines()
            )
            self.assertEqual(len(rows), 2, where)
            self.assertEqual(self.sleeper.call_count, 1)

    def test_failure_on_the_first_sample_writes_nothing(self):
        code = self.run_main(controller(summary=RuntimeError("socket closed")))
        self.assertEqual(code, 1)
        self.assertFalse(self.out.exists())

    def test_rejected_or_garbled_summary_is_unknown_not_absent(self):
        for name, bad in (
            ("rejected", "% Invalid input detected at '^' marker.\n"),
            ("garbled", "something else entirely\n"),
            ("empty", ""),
        ):
            self.out = self.out.parent / f"o_{name}"
            responses = controller(summary=[summary_text(), bad], detail=detail_text())
            code = self.run_main(responses, extra=("--repeat", "2"))
            self.assertNotIn("disappeared", self.stdout, name)
            self.assertNotIn("not on the controller", self.stdout, name)
            self.assertIn(code, (0, 3), name)

    def test_recognisable_empty_summary_is_absent(self):
        responses = controller(summary=[summary_text(), summary_text(present=False)])
        self.run_main(responses, extra=("--repeat", "2"))
        self.assertIn("disappeared", self.stdout)

    def test_ctrl_c_is_incomplete_with_counts(self):
        code = self.run_main(extra=("--repeat", "3"), sleep_effect=KeyboardInterrupt())
        self.assertEqual(code, 1)
        for text in (
            self.stdout,
            (self.run_dir() / "findings.txt").read_text(encoding="utf-8"),
        ):
            self.assertIn("RESULT: INCOMPLETE", text)
            self.assertIn("1 of 3", text)
            self.assertNotIn("NO PROBLEMS", text)


class DifferentClient(Base):
    def test_detail_for_another_client_is_not_used(self):
        responses = controller(detail=detail_text(mac="dddd.eeee.ffff", rssi="-30 dBm"))
        self.assertEqual(self.run_main(responses), 3)
        self.assertIn("different client", self.stdout)
        self.assertIn("RSSI [key]", self.stdout)
        self.assertNotIn("-30", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)


class BandOverrideAndSlot(Base):
    AMBIGUOUS = {"protocol": "802.11ax", "channel": "36"}  # noqa: RUF012 - read-only fixture

    def rf_by_band(self, matches, slot=1):
        def respond(command):
            band = command.split()[4]
            if band in matches:
                return rf_text(channel=36, slot=slot)
            return rf_text(channel=6, radio="802.11n - 2.4 GHz", slot=slot)

        return respond

    def test_manual_band_override(self):
        responses = controller(detail=detail_text(**self.AMBIGUOUS))
        self.assertEqual(self.run_main(responses), 3)
        self.assertFalse([c for c in self.fake.sent if "auto-rf" in c])
        self.assertEqual(self.run_main(responses, extra=("--band", "5")), 0)
        self.assertIn("show ap auto-rf dot11 5ghz " + AP, self.fake.sent)
        for value, word in (("24", "24ghz"), ("6", "6ghz")):
            self.run_main(responses, extra=("--band", value))
            self.assertIn(f"show ap auto-rf dot11 {word} {AP}", self.fake.sent)

    def test_bad_band_value_exits_2(self):
        self.assertEqual(self.run_main(extra=("--band", "7")), 2)

    def test_slot_fallback_accepts_exactly_one_band(self):
        responses = controller(
            detail=detail_text(slot=1, **self.AMBIGUOUS), rf=self.rf_by_band({"5ghz"})
        )
        self.assertEqual(self.run_main(responses), 0)
        asked = [c for c in self.fake.sent if "auto-rf" in c]
        self.assertEqual(len(asked), 3)
        self.assertIn("5ghz", self.stdout)

    def test_slot_fallback_refuses_two_matching_bands(self):
        responses = controller(
            detail=detail_text(slot=1, **self.AMBIGUOUS),
            rf=self.rf_by_band({"5ghz", "6ghz"}),
        )
        self.assertEqual(self.run_main(responses), 3)
        self.assertIn("band could not be told", self.stdout)

    def test_slot_fallback_refuses_other_slot(self):
        responses = controller(
            detail=detail_text(slot=1, **self.AMBIGUOUS),
            rf=self.rf_by_band({"5ghz"}, slot=0),
        )
        self.assertEqual(self.run_main(responses), 3)

    def test_slot_fallback_refuses_when_channel_not_listed(self):
        responses = controller(
            detail=detail_text(slot=1, **self.AMBIGUOUS), rf=self.rf_by_band(set())
        )
        self.assertEqual(self.run_main(responses), 3)

    def test_no_slot_no_fallback(self):
        responses = controller(detail=detail_text(**self.AMBIGUOUS))
        self.run_main(responses)
        self.assertFalse([c for c in self.fake.sent if "auto-rf" in c])

    def test_slot_picks_block_when_several_slots_are_listed(self):
        text = rf_text(slot=0, radio="802.11n - 2.4 GHz", channel=6) + rf_text(slot=1)
        out = wcc.parse_rf(text, 36, slot=1)
        self.assertEqual(out["util"], 20)
        self.assertIn("error", wcc.parse_rf(text, 36))


class RepeatRound2(Base):
    def test_counters_judged_across_a_gap(self):
        summaries = [summary_text(), summary_text(present=False), summary_text()]
        details = [
            detail_text(retries=0, sent=1000),
            detail_text(retries=60, sent=1200),
        ]
        code = self.run_main(
            controller(summary=summaries, detail=details), extra=("--repeat", "3")
        )
        self.assertEqual(code, 3)
        self.assertIn("Many data retries", self.stdout)
        self.assertIn("60 of 200", self.stdout)

    def test_reason_when_every_interval_was_a_reconnect(self):
        details = [
            detail_text(retries=900, sent=1000),
            detail_text(retries=5, sent=300),
        ]
        self.run_main(controller(detail=details), extra=("--repeat", "2"))
        self.assertIn("Data retry rate: counters went down", self.stdout)
        self.assertNotIn("not in the detail output", self.stdout)

    def test_reason_when_counters_are_missing(self):
        responses = controller(detail=detail_text(omit=("Number of Data Retries",)))
        self.run_main(responses, extra=("--repeat", "2"))
        self.assertIn("Data retry rate: counters not in the detail output", self.stdout)

    def test_client_absent_at_first_sample_then_appears(self):
        summaries = [summary_text(present=False), summary_text()]
        self.run_main(controller(summary=summaries), extra=("--repeat", "2"))
        self.assertIn("not on the controller at sample 1", self.stdout)
        self.assertIn("appeared at sample 2", self.stdout)

    def test_no_none_text_in_the_summary(self):
        responses = controller(
            rf="% Invalid input detected at '^' marker.\n",
            detail=detail_text(omit=("Radio Signal Strength", "Signal to Noise")),
        )
        self.run_main(responses)
        text = (self.run_dir() / "findings.txt").read_text(encoding="utf-8")
        self.assertNotRegex(text, r"None\s*(%|dBm|dB)")
        self.assertNotIn("None", text)


class CaptureRound2(Base):
    def free_log(self):
        return (
            "2026/12/24 10:22:00.100 {wncd_x}: Association received. BSSID 1111.2222.3333,"
            f" WLAN {SSID}, Slot 1 AP 1111.2222.3330, {AP}\n"
            f"2026/12/24 10:22:10 name: {AP}: joined; ap {AP.lower()} host {HOSTNAME}.corp.example\n"
            "2026/12/24 10:22:20 Client roam.\n"
            "Policy Profile : roam\n"
            "User : roam\n"
            "2026/12/24 10:22:30 note SitewordHQ-Building seen\n"
        )

    def test_names_followed_by_colon_case_and_domain_forms(self):
        responses = controller(log=self.free_log())
        self.run_main(responses, extra=("--capture", "--redact", "siteword"))
        raw = self.run_dir() / "raw"
        blob = "\n".join(p.read_text(encoding="utf-8") for p in raw.glob("*.txt"))
        for seed in (AP, "OTHER-AP-02", HOSTNAME, "corp.example", "siteword", SSID):
            self.assertNotIn(seed.lower(), blob.lower(), seed)
        log = next(raw.glob("*wireless_log.txt")).read_text(encoding="utf-8")
        self.assertIn("Policy Profile : roam", log)  # free text is not learned from
        # the value after `User :` is masked as in every other output (round 3)
        self.assertIn("User : <user>", log)
        self.assertIn("Client roam.", log)

    def test_ap_name_learned_from_summary_row_alone(self):
        responses = controller(
            detail="% Invalid input detected at '^' marker.\n",
            log="2026/12/24 10:22:10 joined lab-ap-01 ok\n",
        )
        self.run_main(responses, extra=("--capture",))
        raw = self.run_dir() / "raw"
        blob = "\n".join(p.read_text(encoding="utf-8") for p in raw.glob("*.txt"))
        for seed in ("lab-ap-01", "other-ap-02"):
            self.assertNotIn(seed, blob.lower())

    def test_ap_name_learned_from_auto_rf_command_and_label(self):
        red = wcc.Redactor()
        red.learn(f"AP Name : {AP}\n")
        red.learn("", "show ap auto-rf dot11 5ghz AUTO-RF-AP")
        out = red.apply(f"x {AP.lower()}: and auto-rf-ap.example y")
        self.assertNotIn("lab-ap-01", out.lower())
        self.assertNotIn("auto-rf-ap", out.lower())

    def test_redact_option_validation(self):
        self.assertEqual(self.run_main(extra=("--redact", "")), 2)
        self.assertEqual(self.run_main(extra=("--redact", "x")), 2)

    def test_leftover_warning_is_shown(self):
        responses = controller(
            log=log_text(extra=(f"2026/12/24 10:23:30 weird_{SSID}_glued",))
        )
        self.run_main(responses, extra=("--capture",))
        self.assertIn("Could not identify", self.stdout)
        self.assertIn("still appear", self.stdout)
        self.assertIn("best-effort", self.stdout)

    def test_no_leftover_warning_on_a_clean_capture(self):
        self.run_main(extra=("--capture",))
        self.assertNotIn("still appear", self.stdout)


# ------------------------------------------------------------------ round 3


class UserIdentity(unittest.TestCase):
    def test_one_definition_of_the_user_strings(self):
        ids = {x.lower() for x in wcc.user_identities(["CORP\\Bob@corp.example"])}
        self.assertEqual(
            ids, {"corp\\bob@corp.example", "bob@corp.example", "corp\\bob", "bob"}
        )
        self.assertEqual(wcc.user_identities(["N/A", "", None, " none "]), set())

    def test_mask_text_bare_forms_and_boundaries(self):
        ids = wcc.user_identities(["alice@corp.example"])
        out = wcc.mask_text(
            "id:alice ok, ALICE-laptop, malice, alice.corp.example", ids
        )
        self.assertNotIn("alice", out.replace("malice", "").lower())
        self.assertIn("malice", out)  # a longer word is not a match


class MaskingRound3(Base):
    def files(self):
        return self.all_text(self.run_dir())

    def assert_nowhere(self, needle):
        self.assertNotIn(needle, self.stdout.lower())
        self.assertNotIn(needle, self.stderr.lower())
        for path, text in self.files().items():
            self.assertNotIn(needle, text.lower(), path.name)

    def test_capture_masks_bare_part_of_domain_user(self):
        for user in ("DOMAIN\\alice", "alice@corp.example"):
            self.out = self.out.parent / f"o_{len(user)}"
            responses = controller(
                detail=detail_text(user=user),
                log=log_text(extra=("2026/12/24 10:23:10 auth alice ok",)),
            )
            self.run_main(responses, extra=("--capture",))
            log = next((self.run_dir() / "raw").glob("*wireless_log.txt"))
            self.assertNotIn("alice", log.read_text(encoding="utf-8").lower(), user)
            self.assert_nowhere("alice")

    def test_user_at_domain_bare_part_is_masked_on_screen_and_in_files(self):
        responses = controller(
            detail=detail_text(user="alice@corp.example"),
            log=log_text(extra=("2026/12/24 10:23:10 auth alice ok",)),
        )
        self.run_main(responses)
        self.assert_nowhere("alice")
        events = (self.run_dir() / "events.txt").read_text(encoding="utf-8-sig")
        self.assertIn("auth <user> ok", events)

    def test_common_word_username_never_alters_structured_values(self):
        for user in ("Run", "run@corp.example", "CORP\\Run"):
            self.out = self.out.parent / f"o_{len(user)}"
            responses = controller(
                detail=detail_text(user=user, state="Run"),
                log=log_text(extra=("2026/12/24 10:23:10 auth Run ok",)),
            )
            self.assertEqual(self.run_main(responses, extra=("--capture",)), 0, user)
            folder = self.run_dir()
            for text in (
                self.stdout,
                (folder / "findings.txt").read_text(encoding="utf-8"),
            ):
                self.assertIn("state Run ", text, user)
                self.assertIn("RESULT: NO PROBLEMS", text)
                self.assertNotIn("state <user>", text)
            rows = (folder / "samples.csv").read_text(encoding="utf-8-sig").splitlines()
            header, row = rows[0].split(","), rows[1].split(",")
            self.assertEqual(row[header.index("state")], "Run", user)
            self.assertEqual(row[header.index("protocol")], "802.11ac")
            self.assertEqual(row[header.index("username")], "<user>")
            # free text is masked: over-masking beats a leak
            events = (folder / "events.txt").read_text(encoding="utf-8-sig")
            self.assertIn("auth <user> ok", events)
            raw = folder / "raw"
            detail = next(raw.glob("*client_detail_s1.txt")).read_text(encoding="utf-8")
            self.assertIn("Policy Manager State : Run", detail)
            self.assertNotRegex(detail, r"Client Username : \S*[Rr]un")
            summary = next(raw.glob("*client_summary_s1.txt")).read_text(
                encoding="utf-8"
            )
            self.assertRegex(summary, r"WLAN 7\s+Run")
            log = next(raw.glob("*wireless_log.txt")).read_text(encoding="utf-8")
            self.assertNotIn("auth Run ok", log)

    def test_mobility_text_is_masked_on_screen(self):
        responses = controller(
            detail=detail_text(user="CORP\\alice"),
            mobility_history="Roam event for alice from 1111.2222.3330\n",
        )
        self.run_main(responses)
        self.assertIn("Roam event for <user>", self.stdout)
        self.assert_nowhere("alice")

    def test_roam_note_masks_ap_names(self):
        first = detail_text(user="alice@corp.example")
        second = detail_text(
            user="alice@corp.example", ap="alice-ap", bssid="4444.5555.6666"
        )
        summaries = [summary_text(), summary_text(ap="alice-ap")]
        self.run_main(
            controller(detail=[first, second], summary=summaries),
            extra=("--repeat", "2", "--capture"),
        )
        self.assertIn("Roam between samples 1 and 2", self.stdout)
        self.assertIn("-> <user>-ap (4444.5555.6666)", self.stdout)
        self.assert_nowhere("alice")

    def test_every_output_path_masks_the_user(self):
        user = "CORP\\alice@corp.example"
        first = detail_text(user=user)
        second = detail_text(user=user, ap="alice-ap", bssid="4444.5555.6666")
        responses = controller(
            detail=[first, second],
            summary=[summary_text(), summary_text(ap="alice-ap")],
            log=log_text(extra=("2026/12/24 10:23:10 auth CORP\\alice ok for alice",)),
            mobility_history="Roam event for Alice\n",
            mobility_stats="user=alice\n",
        )
        self.run_main(responses, extra=("--repeat", "2", "--capture"))
        self.assert_nowhere("alice")

    def test_unlearned_username_line_is_masked_in_capture(self):
        responses = controller(
            log=log_text(
                extra=("2026/12/24 10:23:20 radius Username: bobby.unknown ok",)
            )
        )
        self.run_main(responses, extra=("--capture",))
        self.assert_nowhere("bobby")


class RfSlot(Base):
    def test_single_block_with_another_slot_is_unknown(self):
        out = wcc.parse_rf(rf_text(slot=0), 36, slot=1)
        self.assertIn("error", out)
        self.assertNotIn("util", out)
        responses = controller(detail=detail_text(slot=1), rf=rf_text(slot=0))
        self.assertEqual(self.run_main(responses), 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertIn("Slot ID 1", self.stdout)

    def test_matching_or_unknown_slot_is_read(self):
        self.assertEqual(wcc.parse_rf(rf_text(slot=1), 36, slot=1)["util"], 20)
        # client slot unknown: the one block of the requested band is used
        self.assertEqual(wcc.parse_rf(rf_text(slot=0), 36)["util"], 20)
        no_ids = rf_text().replace("  Slot ID              : 1\n", "")
        # block slot unknown: used on the normal path, refused by the fallback
        self.assertEqual(wcc.parse_rf(no_ids, 36, slot=1)["util"], 20)
        self.assertIn("error", wcc.parse_rf(no_ids, 36, slot=1, require_slot=True))


class BandConflict(Base):
    def test_band_flag_against_clear_protocol_band_is_reported(self):
        responses = controller(detail=detail_text(protocol="802.11ac", channel="36"))
        code = self.run_main(responses, extra=("--band", "24"))
        self.assertEqual(code, 3)
        self.assertIn("--band", self.stdout)
        self.assertIn("conflicts", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertFalse([c for c in self.fake.sent if "auto-rf dot11 24ghz" in c])

    def test_band_flag_that_agrees_is_fine(self):
        responses = controller(detail=detail_text(protocol="802.11ac", channel="36"))
        self.assertEqual(self.run_main(responses, extra=("--band", "5")), 0)
        self.assertNotIn("conflicts", self.stdout)


class RedactRound3(Base):
    def test_redact_words_are_one_pass(self):
        red = wcc.Redactor(["siteword", "act"])
        out = red.apply("x siteword y act z")
        self.assertEqual(out, "x REDACTED-1 y REDACTED-2 z")
        red = wcc.Redactor(["act", "redacted-1"])
        self.assertEqual(red.apply("act redacted-1"), "REDACTED-1 REDACTED-2")

    def test_unrecognised_ap_layout_is_stated_and_redact_removes_it(self):
        responses = controller(mobility_history="Previous AP: OTHER-AP-77\n")
        self.run_main(responses, extra=("--capture",))
        self.assertIn("--redact", self.stdout)
        self.assertIn("not recognise", self.stdout)
        self.out = self.out.parent / "o_redact"
        self.run_main(responses, extra=("--capture", "--redact", "OTHER-AP-77"))
        blob = "\n".join(
            p.read_text(encoding="utf-8")
            for p in (self.run_dir() / "raw").glob("*.txt")
        )
        self.assertNotIn("other-ap-77", blob.lower())
        readme = (HERE.parent / "README.md").read_text(encoding="utf-8")
        self.assertIn("not recognise", readme)


if __name__ == "__main__":
    unittest.main()
