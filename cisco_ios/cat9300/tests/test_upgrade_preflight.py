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

    def collect(self, base, fail_on=OSError):
        netmiko = types.ModuleType("netmiko")
        netmiko.ConnectHandler = lambda **kw: FakeConnection(fail_on, **kw)
        self.stdout = io.StringIO()
        with (
            mock.patch.dict(sys.modules, {"netmiko": netmiko}),
            mock.patch("builtins.input", return_value="user"),
            mock.patch("getpass.getpass", return_value="not-a-secret"),
            contextlib.redirect_stdout(self.stdout),
        ):
            try:
                runpy.run_path(str(base / "upgrade_preflight.py"))
            except KeyboardInterrupt:
                pass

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


if __name__ == "__main__":
    unittest.main()
