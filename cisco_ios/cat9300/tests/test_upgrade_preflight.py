# ============================================================
# Tests for upgrade_preflight.py
#
# Netmiko is replaced with a fake, and the script is copied
# into a temporary folder. Nothing connects to a switch.
# ============================================================

import contextlib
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
        if self.host == BAD_IP and command == "show switch":
            raise self.fail_on("read timed out")
        return f"output of {command}"


class CollectorTests(unittest.TestCase):
    def run_collector(self, fail_on=OSError):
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

        (run,) = (base / "outputs").iterdir()
        return run

    def test_failed_device_leaves_no_file(self):
        run = self.run_collector()
        self.assertEqual([p.name for p in run.iterdir()], ["SW-GOOD.txt"])
        self.assertIn("ERROR on SW-BAD", self.stdout.getvalue())

    def test_interrupted_device_leaves_no_file(self):
        run = self.run_collector(fail_on=KeyboardInterrupt)
        self.assertEqual([p.name for p in run.iterdir()], ["SW-GOOD.txt"])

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
