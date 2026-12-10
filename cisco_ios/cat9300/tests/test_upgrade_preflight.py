# ============================================================
# Tests for upgrade_preflight.py
#
# Netmiko is replaced with a fake, and the script is copied
# into a temporary folder. Nothing connects to a switch.
# ============================================================

import contextlib
import datetime
import io
import runpy
import shutil
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SOURCE = Path(__file__).resolve().parent.parent

# Fake devices are told apart by their documentation address.
GOOD_IP = "192.0.2.11"
BAD_IP = "192.0.2.12"
LAST_IP = "192.0.2.13"

HEADER = "hostname,ip,device_type\n"


class FakeAuthError(Exception):
    """Stands in for netmiko.NetmikoAuthenticationException."""


class FakeConnection:
    def __init__(self, fail_on, host, **kwargs):
        self.host = host
        self.fail_on = fail_on

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def send_command(self, command, **kwargs):
        if self.fail_on and self.host == BAD_IP and command == "show switch":
            raise self.fail_on("read timed out")
        return f"output of {command}"


class CollectorTests(unittest.TestCase):
    def setup_folder(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        shutil.copy(SOURCE / "upgrade_preflight.py", base)
        shutil.copy(SOURCE / "commands.txt", base)
        (base / "devices.csv").write_text(
            "hostname,ip,device_type\n"
            f"SW-GOOD,{GOOD_IP},cisco_ios\n"
            f"SW-BAD,{BAD_IP},cisco_ios\n",
            encoding="utf-8",
        )
        return base

    def collect(self, base, fail_on=OSError, args=(), reject_login=()):
        def connect(**kw):
            if kw["host"] in reject_login:
                raise FakeAuthError("authentication failed")
            return FakeConnection(fail_on, **kw)

        netmiko = types.ModuleType("netmiko")
        netmiko.ConnectHandler = self.connect = mock.Mock(side_effect=connect)
        netmiko.NetmikoAuthenticationException = FakeAuthError
        self.stdout = io.StringIO()
        self.stderr = io.StringIO()
        self.exit_code = 0
        script = str(base / "upgrade_preflight.py")
        with (
            mock.patch.dict(sys.modules, {"netmiko": netmiko}),
            mock.patch.object(sys, "argv", [script, *args]),
            mock.patch("builtins.input", return_value="user") as self.input,
            mock.patch("getpass.getpass", return_value="not-a-secret") as self.getpass,
            contextlib.redirect_stdout(self.stdout),
            contextlib.redirect_stderr(self.stderr),
        ):
            try:
                runpy.run_path(script)
            except KeyboardInterrupt:
                pass
            except SystemExit as stop:
                # sys.exit("message") exits 1 and prints the message.
                if isinstance(stop.code, str):
                    self.stderr.write(stop.code)
                    self.exit_code = 1
                else:
                    self.exit_code = stop.code or 0

    def run_collector(self, fail_on=OSError):
        base = self.setup_folder()
        self.collect(base, fail_on)
        (run,) = (base / "outputs").iterdir()
        return run

    def test_failed_device_leaves_no_file(self):
        run = self.run_collector()
        self.assertEqual([p.name for p in run.iterdir()], ["SW-GOOD.txt"])
        self.assertIn("ERROR on SW-BAD", self.stdout.getvalue())

    def test_interrupted_device_leaves_no_file(self):
        run = self.run_collector(fail_on=KeyboardInterrupt)
        self.assertEqual([p.name for p in run.iterdir()], ["SW-GOOD.txt"])

    def test_runs_in_the_same_second_do_not_share_a_folder(self):
        clock = [datetime.datetime(2026, 12, 1, 8, 0, 0)]

        class FrozenClock(datetime.datetime):
            @classmethod
            def now(cls, tz=None):
                return clock[0]

        def sleep(seconds):
            clock[0] += datetime.timedelta(seconds=seconds)

        base = self.setup_folder()
        with (
            mock.patch("datetime.datetime", FrozenClock),
            mock.patch("time.sleep", sleep),
        ):
            # No device fails in the first run; SW-BAD does in the second.
            self.collect(base, fail_on=None)
            first = sorted((base / "outputs").iterdir())
            self.collect(base)

        runs = sorted((base / "outputs").iterdir())
        self.assertEqual(
            [run.name for run in runs], ["20261201_080000", "20261201_080001"]
        )
        self.assertEqual(first, runs[:1])
        self.assertEqual(
            sorted(p.name for p in runs[0].iterdir()),
            ["SW-BAD.txt", "SW-GOOD.txt"],
        )
        self.assertEqual([p.name for p in runs[1].iterdir()], ["SW-GOOD.txt"])

    def test_successful_device_has_every_command(self):
        run = self.run_collector()
        text = (run / "SW-GOOD.txt").read_text(encoding="utf-8")
        commands = [
            line
            for line in (SOURCE / "commands.txt").read_text().splitlines()
            if line.strip() and not line.startswith("#")
        ]
        self.assertTrue(commands)
        for command in commands:
            self.assertIn(f"COMMAND: {command}\n", text)
            self.assertIn(f"output of {command}\n", text)

    # ---- Helpers for the checks below

    def snapshot(self, base):
        return {
            str(path.relative_to(base)): path.read_bytes() if path.is_file() else None
            for path in sorted(base.rglob("*"))
        }

    def assertRefused(self, base, *words, args=()):
        """Exit 1 with a message, before any prompt, connection or write."""
        before = self.snapshot(base)
        self.collect(base, args=args)
        self.assertEqual(self.exit_code, 1, self.stderr.getvalue())
        for word in words:
            self.assertIn(word, self.stderr.getvalue())
        self.connect.assert_not_called()
        self.input.assert_not_called()
        self.getpass.assert_not_called()
        self.assertEqual(self.snapshot(base), before)

    def with_commands(self, *lines):
        base = self.setup_folder()
        (base / "commands.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
        return base

    def with_devices(self, text, encoding="utf-8"):
        base = self.setup_folder()
        (base / "devices.csv").write_text(text, encoding=encoding)
        return base

    def three_devices(self):
        return self.with_devices(
            HEADER
            + f"SW-GOOD,{GOOD_IP},cisco_ios\n"
            + f"SW-BAD,{BAD_IP},cisco_ios\n"
            + f"SW-LAST,{LAST_IP},cisco_ios\n"
        )

    # ---- commands.txt

    def test_command_that_is_not_a_read_only_show_is_refused(self):
        for command in (
            "reload",
            "configure terminal",
            "write memory",
            "clear counters",
            "sh version",
            "showtech",
            "show",
            "show version ; reload",
            "show version & reload",
            "show version && reload",
            "show version > flash:copy.txt",
            "show version >> flash:copy.txt",
            "show version < flash:input.txt",
            "show version | redirect flash:copy.txt",
            "show version|redirect flash:copy.txt",
            "show version | tee flash:copy.txt",
            "show version | append flash:copy.txt",
            "show version | vsh",
            "show version | format",
            "show version | r flash:copy.txt",
            "show version | include IOS | redirect flash:copy.txt",
            "show version |",
            "show version\x1breload",
        ):
            with self.subTest(command=command):
                base = self.with_commands("show version", command)
                self.assertRefused(base, "commands.txt line 2")

    def test_ordinary_pipe_filters_are_allowed(self):
        commands = [
            "show version | include Version",
            "show interfaces status | exclude notconnect",
            "show running-config | begin interface",
            "show running-config | section router",
            "show ip interface brief | count up",
            "show running-config | section interface | include description",
        ]
        base = self.with_commands(*commands)
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        (run,) = (base / "outputs").iterdir()
        text = (run / "SW-GOOD.txt").read_text(encoding="utf-8")
        for command in commands:
            self.assertIn(f"COMMAND: {command}\n", text)

    def test_indented_comment_and_byte_order_mark_are_not_commands(self):
        base = self.setup_folder()
        (base / "commands.txt").write_text(
            "# heading\n   # indented ; reload\n\n  show version  \n",
            encoding="utf-8-sig",
        )
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        (run,) = (base / "outputs").iterdir()
        text = (run / "SW-GOOD.txt").read_text(encoding="utf-8")
        self.assertEqual(text.count("COMMAND: "), 1)
        self.assertIn("COMMAND: show version\n", text)

    # ---- devices.csv

    def test_bad_devices_csv_is_refused(self):
        row = f"SW-1,{GOOD_IP},cisco_ios\n"
        cases = {
            "empty file": ("", "column"),
            "no rows": (HEADER, "no devices"),
            "missing column": (f"hostname,ip\nSW-1,{GOOD_IP}\n", "device_type"),
            "blank hostname": (HEADER + row + f",{BAD_IP},cisco_ios\n", "line 3"),
            "spaces hostname": (HEADER + f"  ,{BAD_IP},cisco_ios\n", "line 2"),
            "blank ip": (HEADER + "SW-1,,cisco_ios\n", "blank ip"),
            "short row": (HEADER + "SW-1\n", "blank ip"),
            "duplicate": (HEADER + row + row, "duplicate"),
            "duplicate by case": (
                HEADER + row + f"sw-1,{BAD_IP},cisco_ios\n",
                "duplicate",
            ),
        }
        for name in ("../SW-1", "a/b", "a\\b", "C:SW", "..", ".", "SW*", "SW?"):
            cases[f"path {name}"] = (
                HEADER + f"{name},{GOOD_IP},cisco_ios\n",
                "not allowed in a file name",
            )
        for label, (text, word) in cases.items():
            with self.subTest(label=label):
                self.assertRefused(self.with_devices(text), "devices.csv", word)

    def test_missing_input_file_is_refused(self):
        for name in ("devices.csv", "commands.txt"):
            with self.subTest(name=name):
                base = self.setup_folder()
                (base / name).unlink()
                self.assertRefused(base, name)

    def test_devices_csv_with_byte_order_mark_is_read(self):
        base = self.with_devices(
            HEADER + f"SW-GOOD,{GOOD_IP},cisco_ios\n", encoding="utf-8-sig"
        )
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        (run,) = (base / "outputs").iterdir()
        self.assertEqual([p.name for p in run.iterdir()], ["SW-GOOD.txt"])

    # ---- Show forms that write a file

    def assertEachCommandRefused(self, *commands):
        for command in commands:
            with self.subTest(command=command):
                base = self.with_commands("show version", command)
                self.assertRefused(base, "commands.txt line 2")

    def assertCommandsRun(self, *commands):
        base = self.with_commands(*commands)
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        (run,) = (base / "outputs").iterdir()
        text = (run / "SW-GOOD.txt").read_text(encoding="utf-8")
        for command in commands:
            self.assertIn(f"COMMAND: {command}\n", text)

    def test_show_that_writes_a_file_is_refused(self):
        self.assertEachCommandRefused(
            "show tac-pac",
            "show tac-pac pac.tar",
            "show TAC-P",
            "show platform software trace message to-file",
            "show logging TO-FILE trace.txt",
            "show logging to-f trace.txt",
            "show tech-support file bootflash:tech.txt",
            "show tech-support FLASH:tech.txt",
            "show tech-support ftp://host.example/tech.txt",
            "show tech-support crashinfo:tech.txt | include Version",
            "show flash:",
        )

    def test_colons_that_are_not_file_systems_are_allowed(self):
        self.assertCommandsRun(
            "show boot",
            "show install summary",
            "show tacacs",
            "show ipv6 route fe80::1",
            "show ipv6 route FD00:db8::/32",
            "show bgp vpnv4 unicast rd 65000:1",
            "show boot | include flash:",
        )

    # ---- Pipe filters

    def test_regex_alternation_in_a_pattern_is_allowed(self):
        self.assertCommandsRun(
            "show logging | include UPDOWN|ERR",
            "show interfaces status | exclude disabled|notconnect",
            "show running-config | begin interface|router",
            "show running-config | section router|line",
            "show interfaces | include line protocol|Internet address",
            "show interfaces status | include Gi|Te",
            "show logging | include UPDOWN|ERR|DUPLEX",
        )

    def test_pipe_that_could_write_or_is_ambiguous_is_refused(self):
        self.assertEachCommandRefused(
            "show logging | include a|redirect flash:x",
            "show logging | include a|redirect",
            "show logging | include a|tee flash:x",
            "show logging | include a|append flash:x",
            "show logging | include a|vsh",
            "show logging | include a|r flash:x",
            "show logging | include a|te copy.txt",
            "show logging | include a|b|tee copy.txt",
            "show logging | include a |ERR",
            "show logging | include a| ERR",
            "show logging | include a |e",
            "show logging | include a| b",
            "show logging | include a|",
            "show logging | include a||b",
            "show logging | include|ERR",
            "show logging | count a|b",
        )

    def test_abbreviated_filters_are_allowed(self):
        self.assertCommandsRun(
            "show version | i Version",
            "show version | inc Version",
            "show version | e Version",
            "show version | ex Version",
            "show running-config | b interface",
            "show running-config | sec router",
            "show ip interface brief | c up",
            "show logging | inc UPDOWN|ERR",
        )

    def test_question_mark_is_refused(self):
        self.assertEachCommandRefused(
            "show ?",
            "show version ?",
            "show running-config | include colou?r",
        )

    # ---- Reading commands.txt

    def test_commands_txt_without_a_command_is_refused(self):
        for text in ("", "\n\n", "# only a comment\n   # another\n"):
            for args in ([], ["--dry-run"]):
                with self.subTest(text=text, args=args):
                    base = self.setup_folder()
                    (base / "commands.txt").write_text(text, encoding="utf-8")
                    self.assertRefused(base, "commands.txt", "no commands", args=args)

    def test_non_utf8_byte_in_a_comment_does_not_stop_the_run(self):
        base = self.setup_folder()
        (base / "commands.txt").write_bytes(b"# caf\xe9\nshow version\n")
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())

    def test_non_utf8_byte_in_a_command_is_refused(self):
        base = self.setup_folder()
        (base / "commands.txt").write_bytes(b"show caf\xe9\n")
        self.assertRefused(base, "commands.txt line 1")

    # ---- devices.csv rows

    def assertEachInventoryRefused(self, cases):
        for label, (text, word) in cases.items():
            with self.subTest(label=label):
                self.assertRefused(self.with_devices(text), "devices.csv", word)

    def test_rows_with_the_same_ip_are_refused(self):
        def two(first, second):
            return HEADER + f"SW-1,{first},cisco_ios\nSW-2,{second},cisco_ios\n"

        self.assertEachInventoryRefused(
            {
                "same": (two(GOOD_IP, GOOD_IP), "line 3: same ip"),
                "spaces": (two(GOOD_IP, f" {GOOD_IP} "), "same ip"),
                "ipv6": (two("2001:db8::1", "2001:DB8:0::1"), "same ip"),
                "name": (two("host.example", "HOST.example."), "same ip"),
            }
        )

    def test_unclosed_quote_is_refused(self):
        header = "hostname,ip,device_type,note\n"
        first = f"SW-1,{GOOD_IP},cisco_ios,"
        second = f"SW-2,{BAD_IP},cisco_ios,"
        self.assertEachInventoryRefused(
            {
                "never closed": (
                    header + f'{first}"x\n{second}y\n',
                    "unexpected end of data",
                ),
                "closed on a later row": (
                    header + f'{first}"x\n{second}y"\n',
                    "unclosed quote",
                ),
                "in the header": (
                    f'hostname,ip,device_type,"x\n{first}\n',
                    "unexpected end of data",
                ),
                "opened in the header, closed on a row": (
                    f'hostname,ip,device_type,"x\n{first}y"\n{second}z\n',
                    "a column name spans lines",
                ),
                "carriage return in a column name": (
                    f'hostname,ip,device_type,"x\ry"\n{first}z\n',
                    "a column name spans lines",
                ),
            }
        )

    def test_surplus_fields_are_refused(self):
        self.assertEachInventoryRefused(
            {
                "extra value": (
                    HEADER + f"SW-1,{GOOD_IP},cisco_ios,extra\n",
                    "line 2: more fields",
                ),
                "trailing comma": (
                    HEADER + f"SW-1,{GOOD_IP},cisco_ios,\n",
                    "more fields",
                ),
            }
        )

    def test_over_long_and_reserved_hostnames_are_refused(self):
        def one(name):
            return HEADER + f"{name},{GOOD_IP},cisco_ios\n"

        cases = {"long": (one("S" * 64), "longer than 63")}
        for name in (
            "CON",
            "con",
            "PRN",
            "AUX",
            "nul",
            "COM1",
            "com9",
            "LPT1",
            "COM\u00b9",
            "CONIN$",
            "conout$",
            "NUL.example",
            "CON .a",
        ):
            cases[name] = (one(name), "reserved by Windows")
        self.assertEachInventoryRefused(cases)

    def test_names_close_to_the_limits_are_allowed(self):
        names = ["S" * 63, "CONSOLE-1", "SW-CON", "COM10"]
        rows = "".join(
            f"{name},192.0.2.{20 + number},cisco_xe\n"
            for number, name in enumerate(names)
        )
        base = self.with_devices(HEADER + rows)
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        self.assertEqual(self.connect.call_count, len(names))

    def test_other_device_types_are_refused(self):
        self.assertEachInventoryRefused(
            {
                kind: (HEADER + f"SW-1,{GOOD_IP},{kind}\n", "line 2: device_type")
                for kind in (
                    "cisco_nxos",
                    "cisco_ios_telnet",
                    "linux",
                    "CISCO_IOS",
                    " cisco_ios",
                    "autodetect",
                )
            }
        )

    def test_non_printable_hostname_is_refused(self):
        self.assertEachInventoryRefused(
            {
                repr(name): (
                    HEADER + f"{name},{GOOD_IP},cisco_ios\n",
                    "not allowed in a file name",
                )
                for name in ("SW\x1b1", "SW\t1", "SW\u200b1", "SW\x7f")
            }
        )

    # ---- Arguments and dry run

    def test_dry_run_connects_to_nothing_and_writes_nothing(self):
        base = self.setup_folder()
        before = self.snapshot(base)
        self.collect(base, args=["--dry-run"])
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        self.connect.assert_not_called()
        self.input.assert_not_called()
        self.getpass.assert_not_called()
        self.assertEqual(self.snapshot(base), before)
        self.assertFalse((base / "outputs").exists())
        listed = self.stdout.getvalue()
        for word in ("SW-GOOD", GOOD_IP, "SW-BAD", BAD_IP, "show switch"):
            self.assertIn(word, listed)

    def test_dry_run_still_validates(self):
        base = self.with_commands("reload")
        self.assertRefused(base, "commands.txt line 1", args=["--dry-run"])

    def test_unknown_argument_exits_2_with_no_side_effect(self):
        base = self.setup_folder()
        before = self.snapshot(base)
        self.collect(base, args=["--dryrun"])
        self.assertEqual(self.exit_code, 2)
        self.connect.assert_not_called()
        self.getpass.assert_not_called()
        self.assertEqual(self.snapshot(base), before)

    # ---- Failures and the end summary

    def test_authentication_failure_stops_the_run(self):
        base = self.three_devices()
        self.collect(base, fail_on=None, reject_login={BAD_IP})
        self.assertEqual(
            [call.kwargs["host"] for call in self.connect.call_args_list],
            [GOOD_IP, BAD_IP],
        )
        self.assertEqual(self.exit_code, 1)
        out = self.stdout.getvalue()
        self.assertIn("Succeeded (1): SW-GOOD\n", out)
        self.assertIn("Failed (1): SW-BAD\n", out)
        self.assertIn("Not attempted (1): SW-LAST\n", out)
        self.assertNotIn("Collection complete", out)

    def test_authentication_failure_on_the_last_device_exits_1(self):
        base = self.setup_folder()
        self.collect(base, fail_on=None, reject_login={BAD_IP})
        self.assertEqual(self.exit_code, 1)
        self.assertIn("Not attempted (0): none\n", self.stdout.getvalue())

    def test_other_failure_continues_and_exits_1(self):
        base = self.three_devices()
        self.collect(base)
        self.assertEqual(self.connect.call_count, 3)
        self.assertEqual(self.exit_code, 1)
        out = self.stdout.getvalue()
        self.assertIn("Succeeded (2): SW-GOOD, SW-LAST\n", out)
        self.assertIn("Failed (1): SW-BAD\n", out)
        self.assertIn("Not attempted (0): none\n", out)

    def test_every_device_succeeding_exits_0(self):
        base = self.setup_folder()
        self.collect(base, fail_on=None)
        self.assertEqual(self.exit_code, 0, self.stderr.getvalue())
        out = self.stdout.getvalue()
        self.assertIn("Succeeded (2): SW-GOOD, SW-BAD\n", out)
        self.assertIn("Failed (0): none\n", out)
        self.assertIn("Collection complete", out)


if __name__ == "__main__":
    unittest.main()
