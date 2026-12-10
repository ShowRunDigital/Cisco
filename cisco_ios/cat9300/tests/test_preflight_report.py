# ============================================================
# Tests for preflight_report.py
#
# The script is copied into a temporary folder and run there,
# the same way a user runs it. Nothing connects to a switch.
# Fixture sources are listed in fixtures/NOTICE.
# ============================================================

import contextlib
import csv
import io
import os
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS = Path(__file__).resolve().parent
SOURCE = TESTS.parent
FIXTURES = TESTS / "fixtures"

OLD_RUN = "20261101_080000"
NEW_RUN = "20261201_080000"

CLI_ERROR = "                    ^\n% Invalid input detected at '^' marker.\n"

# Documented "show switch" states other than Ready.
NOT_READY_STATES = [
    "Initializing",
    "HA Sync in Progress",
    "Syncing",
    "V-Mismatch",
    "Provisioned",
    "Unprovisioned",
    "Removed",
    "Sync not started",
    "Lic-Mismatch",
    "Waiting",
]


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def healthy_outputs():
    """A healthy two-member INSTALL stack on the target version."""
    return {
        "show version": fixture("SYNTHETIC_show_version_install_stack.txt"),
        "show inventory": fixture("show_inventory_c9300.txt"),
        "show switch": fixture("show_switch_healthy.txt"),
        "show boot": fixture("show_boot_c9300.txt"),
        "show install summary": fixture("show_install_summary.txt"),
        "show redundancy": fixture("show_redundancy.txt"),
        "show platform": fixture("show_platform.txt"),
        "show ip interface brief": fixture("SYNTHETIC_show_ip_interface_brief.txt"),
    }


def collection(outputs):
    """Lay out command output the way the collector writes it."""
    bar = "=" * 60
    return "".join(
        f"\n{bar}\nCOMMAND: {command}\n{bar}\n{result}\n"
        for command, result in outputs.items()
    )


class ReportCase(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        shutil.copy(SOURCE / "preflight_report.py", self.base)
        shutil.copy(SOURCE / "commands.txt", self.base)

    def inventory(self, *hostnames):
        lines = ["hostname,ip,device_type"]
        lines += [
            f"{name},192.0.2.{10 + number},cisco_ios"
            for number, name in enumerate(hostnames)
        ]
        (self.base / "devices.csv").write_text(
            "\n".join(lines) + "\n", encoding="utf-8"
        )

    def collect(self, hostname, outputs=None, run=NEW_RUN):
        folder = self.base / "outputs" / run
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{hostname}.txt"
        path.write_text(collection(outputs or healthy_outputs()), encoding="utf-8")
        return path

    def run_report(self):
        return subprocess.run(
            [sys.executable, str(self.base / "preflight_report.py")],
            capture_output=True,
            check=False,
            text=True,
            timeout=60,
        )

    def report(self):
        done = self.run_report()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.stdout = done.stdout
        path = self.base / "outputs" / "preflight_summary.csv"
        with path.open(newline="", encoding="utf-8-sig") as f:
            self.rows = list(csv.DictReader(f))
        return {row["Hostname"]: row for row in self.rows}

    def row_for(self, **replaced):
        """Report one host, replacing some of the healthy outputs."""
        outputs = healthy_outputs()
        for key, value in replaced.items():
            outputs[key.replace("_", " ")] = value
        self.inventory("SW-1")
        self.collect("SW-1", outputs)
        return self.report()["SW-1"]

    def assertReview(self, row, *words):
        self.assertEqual(row["Basic Status"], "REVIEW", row)
        for word in words:
            self.assertIn(word, row["Findings"])


class HealthyTests(ReportCase):
    def test_healthy_install_stack_is_on_target(self):
        row = self.row_for()
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Findings"], "")
        self.assertEqual(row["Stack Members"], "2/2 Ready")
        self.assertEqual(row["Boot Mode"], "INSTALL")

    def test_single_switch_can_pass(self):
        row = self.row_for(
            show_version=fixture("SYNTHETIC_show_version_install_single.txt"),
            show_switch=fixture("SYNTHETIC_show_switch_single.txt"),
        )
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Stack Members"], "1/1 Ready")


class RunFolderTests(ReportCase):
    def test_host_missing_from_latest_run_is_not_collected(self):
        self.inventory("SW-1", "SW-2")
        self.collect("SW-1", run=OLD_RUN)
        self.collect("SW-2", run=OLD_RUN)
        self.collect("SW-1", run=NEW_RUN)
        rows = self.report()
        self.assertEqual(rows["SW-1"]["Basic Status"], "ON TARGET")
        self.assertEqual(rows["SW-2"]["Basic Status"], "NOT COLLECTED")
        self.assertIn(NEW_RUN, rows["SW-2"]["Findings"])
        self.assertEqual(rows["SW-2"]["Source File"], "")

    def test_latest_run_is_chosen_by_name_not_mtime(self):
        self.inventory("SW-1")
        old = self.collect("SW-1", run=OLD_RUN)
        new = self.collect("SW-1", run=NEW_RUN)
        os.utime(new, (1_000_000, 1_000_000))
        os.utime(old, (2_000_000, 2_000_000))
        source = Path(self.report()["SW-1"]["Source File"])
        self.assertEqual(source.parent.name, NEW_RUN)

    def test_files_outside_a_run_folder_are_ignored(self):
        self.inventory("SW-1", "SW-2")
        self.collect("SW-1")
        self.collect("SW-2", run="zz_manual_copy")
        loose = self.base / "outputs" / "SW-2.txt"
        loose.write_text(collection(healthy_outputs()), encoding="utf-8")
        self.assertEqual(self.report()["SW-2"]["Basic Status"], "NOT COLLECTED")

    def test_no_run_folder_lists_every_host(self):
        self.inventory("SW-1", "SW-2")
        rows = self.report()
        self.assertEqual(
            [row["Basic Status"] for row in rows.values()],
            ["NOT COLLECTED", "NOT COLLECTED"],
        )

    def test_without_devices_csv_nothing_passes(self):
        self.collect("SW-1")
        self.assertReview(self.report()["SW-1"], "devices.csv not found")
        self.assertIn("devices.csv not found", self.stdout)

    def test_file_not_in_devices_csv_does_not_pass(self):
        self.inventory("SW-1")
        self.collect("SW-1")
        self.collect("SW-9")
        self.assertReview(self.report()["SW-9"], "Not listed in devices.csv")


class SharedFileTests(ReportCase):
    def test_hostname_listed_twice_never_passes(self):
        self.inventory("SW-1", "SW-1", "SW-2")
        self.collect("SW-1")
        self.collect("SW-2")
        self.report()
        self.assertEqual(
            [(row["Hostname"], row["Basic Status"]) for row in self.rows],
            [("SW-1", "REVIEW"), ("SW-1", "REVIEW"), ("SW-2", "ON TARGET")],
        )
        for row in self.rows[:2]:
            self.assertIn("share one output file", row["Findings"])

    def test_hostnames_differing_only_in_case_never_pass(self):
        self.inventory("SW-1", "sw-1")
        self.collect("SW-1")
        rows = self.report()
        self.assertEqual(rows["SW-1"]["Basic Status"], "REVIEW", rows)
        self.assertEqual(rows["sw-1"]["Basic Status"], "NOT COLLECTED", rows)
        for row in rows.values():
            self.assertIn("share one output file: SW-1, sw-1", row["Findings"])


class BlankHostnameTests(ReportCase):
    def test_blank_hostname_row_is_listed_and_does_not_pass(self):
        for blank in ("", "   "):
            with self.subTest(blank=blank):
                self.inventory("SW-1", blank)
                self.collect("SW-1")
                self.report()
                self.assertEqual(
                    [(row["Hostname"], row["Basic Status"]) for row in self.rows],
                    [
                        ("SW-1", "ON TARGET"),
                        ("(blank hostname, line 3)", "NOT COLLECTED"),
                    ],
                )
                self.assertIn("Blank hostname", self.rows[1]["Findings"])
                self.assertIn("(blank hostname, line 3)", self.stdout)
                self.assertIn("Not collected: 1", self.stdout)

    def test_file_named_with_spaces_does_not_pass(self):
        self.inventory("   ")
        self.collect("   ")
        self.report()
        self.assertEqual(len(self.rows), 2, self.rows)
        for row in self.rows:
            self.assertNotIn(row["Basic Status"], ("ON TARGET", "BASIC PASS"))

    def test_indented_comment_in_commands_txt_is_not_a_command(self):
        with (self.base / "commands.txt").open("a", encoding="utf-8") as f:
            f.write("\n   # indented comment\n")
        row = self.row_for()
        self.assertEqual(row["Basic Status"], "ON TARGET", row)


class SharedAddressTests(ReportCase):
    def devices(self, text):
        (self.base / "devices.csv").write_text(
            "hostname,ip,device_type\n" + text, encoding="utf-8"
        )

    def test_rows_with_the_same_ip_never_pass(self):
        for first, second in (
            ("192.0.2.10", " 192.0.2.10 "),
            ("2001:db8::1", "2001:DB8:0::1"),
            ("host.example", "HOST.example."),
        ):
            with self.subTest(first=first):
                self.devices(
                    f"SW-1,{first},cisco_ios\n"
                    f"SW-2,{second},cisco_ios\n"
                    "SW-3,192.0.2.30,cisco_ios\n"
                )
                for name in ("SW-1", "SW-2", "SW-3"):
                    self.collect(name)
                rows = self.report()
                self.assertReview(rows["SW-1"], "share one ip: SW-1, SW-2")
                self.assertReview(rows["SW-2"], "share one ip: SW-1, SW-2")
                self.assertEqual(rows["SW-3"]["Basic Status"], "ON TARGET", rows)

    def test_ip_shared_with_an_uncollected_row_never_passes(self):
        for other in ("SW-2", ""):
            with self.subTest(other=other):
                self.devices(
                    f"SW-1,192.0.2.10,cisco_ios\n{other},192.0.2.10,cisco_ios\n"
                )
                self.collect("SW-1")
                self.assertReview(self.report()["SW-1"], "share one ip")


class UnreadableInputTests(ReportCase):
    def test_unclosed_quote_is_an_error_and_leaves_no_report(self):
        header = "hostname,ip,device_type,note\n"
        first = "SW-1,192.0.2.10,cisco_ios,"
        second = "SW-2,192.0.2.11,cisco_ios,"
        for label, text, word in (
            ("never closed", f'{first}"x\n{second}y\n', "unexpected end of data"),
            ("closed later", f'{first}"x\n{second}y"\n', "unclosed quote"),
        ):
            with self.subTest(label=label):
                self.assertEqual(self.row_for()["Basic Status"], "ON TARGET")
                (self.base / "devices.csv").write_text(header + text, encoding="utf-8")
                done = self.run_report()
                self.assertEqual(done.returncode, 1, done.stdout)
                self.assertIn("ERROR: ", done.stderr)
                self.assertIn(word, done.stderr)
                summary = self.base / "outputs" / "preflight_summary.csv"
                self.assertFalse(summary.exists())

    def test_non_utf8_byte_in_a_comment_does_not_stop_the_report(self):
        with (self.base / "commands.txt").open("ab") as f:
            f.write(b"\n# caf\xe9\n")
        row = self.row_for()
        self.assertEqual(row["Basic Status"], "ON TARGET", row)


class StaleReportTests(ReportCase):
    def passing_report(self):
        self.assertEqual(self.row_for()["Basic Status"], "ON TARGET")
        return self.base / "outputs" / "preflight_summary.csv"

    def test_crash_while_reading_removes_the_old_report(self):
        summary = self.passing_report()
        (self.base / "devices.csv").write_bytes(b"hostname\n\xff\n")
        done = self.run_report()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("UnicodeDecodeError", done.stderr)
        self.assertFalse(summary.exists())

    def test_crash_while_writing_leaves_no_report(self):
        summary = self.passing_report()
        with (
            mock.patch("csv.DictWriter.writerows", side_effect=OSError("disk full")),
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(OSError, "disk full"),
        ):
            runpy.run_path(str(self.base / "preflight_report.py"))
        self.assertEqual([p.name for p in summary.parent.iterdir()], [NEW_RUN])


class StackTests(ReportCase):
    def test_every_documented_state_but_ready_is_review(self):
        healthy = fixture("show_switch_healthy.txt").rstrip()
        self.assertTrue(healthy.endswith("Ready"))
        for state in NOT_READY_STATES:
            with self.subTest(state=state):
                switch = healthy[: -len("Ready")] + state + "\n"
                self.assertReview(self.row_for(show_switch=switch), "not Ready", state)

    def test_state_that_only_ends_in_ready_is_review(self):
        healthy = fixture("show_switch_healthy.txt").rstrip()
        switch = healthy[: -len("Ready")] + "Not Ready\n"
        self.assertReview(self.row_for(show_switch=switch), "not Ready")

    def test_member_row_with_unexpected_role_is_not_dropped(self):
        switch = fixture("show_switch_healthy.txt").rstrip() + (
            "\n 3       Unknown  0000.5e00.5312     1      V02     Waiting\n"
        )
        self.assertReview(self.row_for(show_switch=switch), "not Ready")

    def test_show_switch_without_member_rows_is_review(self):
        healthy = fixture("show_switch_healthy.txt")
        header = healthy[: healthy.index("*1")]
        self.assertReview(self.row_for(show_switch=header), "Stack state unknown")

    def test_unreadable_member_row_is_review(self):
        healthy = fixture("show_switch_healthy.txt")
        switch = healthy.replace("0000.5e00.5305", "0000.5e00")
        self.assertNotEqual(switch, healthy)
        self.assertReview(self.row_for(show_switch=switch), "not Ready: 2 (unreadable)")

    def test_captured_and_synthetic_bad_stacks_are_review(self):
        for name in (
            "show_switch_provisioned.txt",
            "SYNTHETIC_show_switch_v_mismatch.txt",
            "SYNTHETIC_show_switch_removed.txt",
        ):
            with self.subTest(name=name):
                self.assertReview(self.row_for(show_switch=fixture(name)), "not Ready")

    def test_mixed_member_versions_are_review(self):
        row = self.row_for(
            show_version=fixture("SYNTHETIC_show_version_mixed_versions.txt")
        )
        self.assertReview(row, "different versions")

    def test_member_missing_from_version_table_is_review(self):
        row = self.row_for(
            show_version=fixture("SYNTHETIC_show_version_install_single.txt")
        )
        self.assertReview(row, "does not match show switch")

    def test_extra_member_in_version_table_is_review(self):
        row = self.row_for(show_switch=fixture("SYNTHETIC_show_switch_single.txt"))
        self.assertReview(row, "does not match show switch")

    def test_unreadable_version_table_row_is_review(self):
        version = fixture("SYNTHETIC_show_version_install_stack.txt")
        head, _, tail = version.rpartition("INSTALL")
        self.assertReview(self.row_for(show_version=head + tail), "Install mode")

    def test_table_disagreeing_with_header_version_is_review(self):
        version = fixture("SYNTHETIC_show_version_install_stack.txt").replace(
            "17.15.06          CAT9K", "17.12.04          CAT9K"
        )
        self.assertReview(self.row_for(show_version=version), "different versions")

    def test_c3650_two_member_table_is_read(self):
        row = self.row_for(show_version=fixture("show_version_c3650_two_member.txt"))
        self.assertEqual(row["Boot Mode"], "INSTALL", row)
        self.assertNotIn("does not match show switch", row["Findings"])
        self.assertReview(row, "Version unknown")

    def test_captured_bundle_switch_is_review(self):
        row = self.row_for(
            show_version=fixture("show_version_c9300_bundle.txt"),
            show_switch=fixture("SYNTHETIC_show_switch_single.txt"),
        )
        self.assertEqual(row["Boot Mode"], "BUNDLE")
        self.assertReview(row, "Install mode", "Version not readable")


class CommandErrorTests(ReportCase):
    def test_cli_error_in_any_command_is_review(self):
        for command in healthy_outputs():
            with self.subTest(command=command):
                row = self.row_for(**{command.replace(" ", "_"): CLI_ERROR})
                self.assertReview(row, f"CLI error in '{command}'")

    def test_other_cli_error_texts_are_review(self):
        for text in (
            "% Incomplete command.",
            '% Ambiguous command:  "show in"',
            "% Authorization failed.",
            "Command authorization failed.",
            "%Authorization failed.",
            "%Command rejected: not allowed on this interface",
            "%% Non-recognized command",
        ):
            with self.subTest(text=text):
                self.assertReview(
                    self.row_for(show_boot=text), "CLI error in 'show boot'"
                )

    def test_syslog_message_is_not_a_cli_error(self):
        for message in (
            "%SYS-5-CONFIG_I: Configured from console by console",
            "%AUTHMGR-5-START: Starting 'dot1x' for client",
            "%AUTHORIZATION-3-FAILED: synthetic facility",
            "%ERROR-3-SYNTHETIC: synthetic facility",
            "*Dec 10 08:00:00.000: %SYS-5-RESTART: System restarted",
        ):
            with self.subTest(message=message):
                boot = fixture("show_boot_c9300.txt") + f"\n{message}\n"
                row = self.row_for(show_boot=boot)
                self.assertEqual(row["Basic Status"], "ON TARGET", row)

    def test_command_line_in_output_does_not_end_the_section(self):
        boot = fixture("show_boot_c9300.txt") + (
            "\nCommand: synthetic detail line\n% Invalid input detected\n"
        )
        self.assertReview(self.row_for(show_boot=boot), "CLI error in 'show boot'")

    def test_empty_output_from_any_command_is_review(self):
        for command in healthy_outputs():
            for empty in ("", "  \n\n"):
                with self.subTest(command=command, empty=empty):
                    # An empty value would fall back to the healthy output.
                    outputs = healthy_outputs()
                    outputs[command] = empty
                    self.inventory("SW-1")
                    self.collect("SW-1", outputs)
                    self.assertReview(
                        self.report()["SW-1"], f"No output from '{command}'"
                    )

    def test_missing_command_is_review(self):
        for command in healthy_outputs():
            with self.subTest(command=command):
                outputs = healthy_outputs()
                del outputs[command]
                self.inventory("SW-1")
                self.collect("SW-1", outputs)
                self.assertReview(
                    self.report()["SW-1"], f"Command missing: '{command}'"
                )

    def test_without_commands_txt_nothing_passes(self):
        (self.base / "commands.txt").unlink()
        self.assertReview(self.row_for(), "commands.txt not found")


class VersionTests(ReportCase):
    def with_version(self, version):
        text = fixture("SYNTHETIC_show_version_install_stack.txt")
        return self.row_for(show_version=text.replace("17.15.06", version))

    def test_versions_are_compared_numerically(self):
        for version in ("17.15.06", "17.15.6", "017.015.006"):
            with self.subTest(version=version):
                row = self.with_version(version)
                self.assertEqual(row["Basic Status"], "ON TARGET", row)

    def test_other_readable_versions_are_basic_pass(self):
        # Newer than target is treated as before.
        for version in ("17.12.04", "17.18.01", "17.15.06a"):
            with self.subTest(version=version):
                row = self.with_version(version)
                self.assertEqual(row["Basic Status"], "BASIC PASS", row)

    def test_unparseable_version_is_review(self):
        for version in ("BLD_POLARIS_DEV_LATEST", "17.15", "17.15.6:012459"):
            with self.subTest(version=version):
                self.assertReview(self.with_version(version), "Version not readable")


if __name__ == "__main__":
    unittest.main()
