"""Tests for ap_discovery.collect() using a fake SSH object. Synthetic data only."""

import contextlib
import csv
import io
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ap_discovery

REPO = Path(__file__).resolve().parents[3]


def summary_text(count_line=True, n=3):
    lines = []
    if count_line:
        lines.append(f"Number of APs: {n}")
    for i in range(1, n + 1):
        lines.append(f"AP{i} 2 C9117AXI aaaa.bbbb.{i:04x} cccc.dddd.{i:04x} Registered")
    return "\n".join(lines) + "\n"


def tags_text(n=3):
    return "".join(
        f"AP{i} aaaa.bbbb.{i:04x} S1 P1 R1 No Static\n" for i in range(1, n + 1)
    )


def detail_text(i, name=None):
    return (
        f"Cisco AP Name : {name or f'AP{i}'}\n"
        f"AP Serial Number : SER{i}\n"
        "Cisco AP Location : Lab\n"
        "AP Mode : Local\n"
        f"IP Address : 192.0.2.{10 + i}\n"
        "IP Address Configuration : DHCP\n"
    )


class FakeSSH:
    def __init__(self, outputs):
        self.outputs = outputs
        self.commands = []

    def send_command(self, command, **kwargs):
        self.commands.append(command)
        value = self.outputs[command]
        if isinstance(value, BaseException):
            raise value
        return value


def make_outputs(count_line=True, n=3):
    out = {
        "show ap summary": summary_text(count_line, n),
        "show ap tag summary": tags_text(n),
    }
    for i in range(1, n + 1):
        out[f"show ap name AP{i} config general"] = detail_text(i)
    return out


class CollectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.args = Namespace(
            host="host.example", model="C9117AXI", limit=None, raw=False
        )

    def run_collect(self, ssh):
        with contextlib.redirect_stdout(io.StringIO()):
            return ap_discovery.collect(ssh, self.args, self.folder)

    def rows(self):
        with (self.folder / "ap_discovery.csv").open(
            newline="", encoding="utf-8-sig"
        ) as f:
            return list(csv.DictReader(f))

    def test_clean_run_returns_0(self):
        code = self.run_collect(FakeSSH(make_outputs()))
        self.assertEqual(code, 0)
        self.assertEqual(len(self.rows()), 3)
        self.assertNotIn(
            "WARNING", (self.folder / "run.txt").read_text(encoding="utf-8")
        )

    def test_batch_column_follows_new_serial_and_is_blank(self):
        outputs = make_outputs()
        # AP2 fails its detail lookup, so it also gets a Review note.
        outputs["show ap name AP2 config general"] = TimeoutError("read timed out")
        self.run_collect(FakeSSH(outputs))
        path = self.folder / "ap_discovery.csv"
        with path.open(newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
            header = reader.fieldnames
        self.assertEqual(
            header[:5],
            ["AP_Name", "New_Ethernet_MAC", "New_Serial", "Batch", "Review"],
        )
        self.assertEqual(len(rows), 3)
        self.assertTrue(rows[1]["Review"])
        for row in rows:
            self.assertEqual(row["Batch"], "")

    def test_detail_failure_does_not_end_run(self):
        outputs = make_outputs()
        outputs["show ap name AP2 config general"] = TimeoutError("read timed out")
        ssh = FakeSSH(outputs)
        code = self.run_collect(ssh)
        self.assertEqual(code, 2)
        rows = self.rows()
        self.assertEqual([r["AP_Name"] for r in rows], ["AP1", "AP2", "AP3"])
        self.assertIn("TimeoutError", rows[1]["Review"])
        self.assertEqual(rows[1]["Serial"], "")
        self.assertEqual(rows[2]["Serial"], "SER3")
        self.assertEqual(rows[2]["Review"], "")
        self.assertIn("show ap name AP3 config general", ssh.commands)
        self.assertTrue((self.folder / "run.txt").exists())

    def test_stale_output_after_failure_not_assigned_to_next_row(self):
        outputs = make_outputs()
        outputs["show ap name AP2 config general"] = TimeoutError("read timed out")
        # Channel still holds AP2's output when AP3 is read.
        outputs["show ap name AP3 config general"] = detail_text(2)
        code = self.run_collect(FakeSSH(outputs))
        self.assertEqual(code, 2)
        row = self.rows()[2]
        self.assertEqual(row["AP_Name"], "AP3")
        self.assertEqual(row["Serial"], "")
        self.assertEqual(row["IP"], "")
        self.assertIn("mismatched detail name", row["Review"])

    def test_keyboard_interrupt_stops_run(self):
        outputs = make_outputs()
        outputs["show ap name AP2 config general"] = KeyboardInterrupt()
        ssh = FakeSSH(outputs)
        with self.assertRaises(KeyboardInterrupt):
            self.run_collect(ssh)
        self.assertNotIn("show ap name AP3 config general", ssh.commands)

    def test_summary_command_failure_is_fatal(self):
        for command in ("show ap summary", "show ap tag summary"):
            with self.subTest(command=command):
                outputs = make_outputs()
                outputs[command] = TimeoutError("read timed out")
                with self.assertRaises(TimeoutError):
                    self.run_collect(FakeSSH(outputs))

    def test_missing_count_line_warns(self):
        code = self.run_collect(FakeSSH(make_outputs(count_line=False)))
        self.assertEqual(code, 2)
        report = (self.folder / "run.txt").read_text(encoding="utf-8")
        warnings = [x for x in report.splitlines() if x.startswith("WARNING")]
        self.assertEqual(len(warnings), 1)
        self.assertIn("could not be checked", warnings[0])

    def test_count_mismatch_warning_unchanged(self):
        outputs = make_outputs()
        outputs["show ap summary"] = outputs["show ap summary"].replace(
            "Number of APs: 3", "Number of APs: 5"
        )
        code = self.run_collect(FakeSSH(outputs))
        self.assertEqual(code, 2)
        report = (self.folder / "run.txt").read_text(encoding="utf-8")
        self.assertIn("WARNING: Controller reports 5 APs, parsed 3", report)


class GitignoreTests(unittest.TestCase):
    def test_ap_reports_ignored(self):
        paths = ["ap_reports/x.csv", "cisco_ios/AP/ap_reports/x.csv"]
        result = subprocess.run(
            ["git", "-C", str(REPO), "check-ignore", *paths],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), paths)

    def test_guard_bites_for_unrelated_path(self):
        result = subprocess.run(
            ["git", "-C", str(REPO), "check-ignore", "cisco_ios/AP/not_ignored.csv"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 1)


if __name__ == "__main__":
    unittest.main()
