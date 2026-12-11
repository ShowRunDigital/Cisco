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
import re
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_commands_file import ACTIVE

TESTS = Path(__file__).resolve().parent
SOURCE = TESTS.parent
FIXTURES = TESTS / "fixtures"

OLD_RUN = "20261101_080000"
NEW_RUN = "20261201_080000"

CLI_ERROR = "                    ^\n% Invalid input detected at '^' marker.\n"

# Documented "show switch" states other than Ready.
# Keys for row_for, which cannot spell a hyphen.
PORTS = "show switch stack-ports summary"
NEIGHBORS = "show switch neighbors"
RING = "show switch stack-ring speed"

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
    # The report wants output for every command in commands.txt.
    # Those it does not parse get a placeholder line.
    placeholders = {command: f"output of {command}\n" for command in ACTIVE}
    return placeholders | {
        "show version": fixture("SYNTHETIC_show_version_install_stack.txt"),
        "show inventory": fixture("show_inventory_c9300.txt"),
        "show switch": fixture("show_switch_healthy.txt"),
        "show switch stack-ports summary": fixture(
            "SYNTHETIC_show_switch_stack_ports_summary.txt"
        ),
        "show switch neighbors": fixture("SYNTHETIC_show_switch_neighbors.txt"),
        "show switch stack-ring speed": fixture(
            "SYNTHETIC_show_switch_stack_ring_speed.txt"
        ),
        "show boot": fixture("SYNTHETIC_show_boot_stack.txt"),
        "show install summary": fixture("SYNTHETIC_show_install_summary_committed.txt"),
        "show redundancy": fixture("show_redundancy.txt"),
        "show platform": fixture("show_platform.txt"),
        "show ip interface brief": fixture("SYNTHETIC_show_ip_interface_brief.txt"),
        "show file systems": fixture("show_file_systems_9300_stack.txt"),
        "show crypto entropy status": fixture("show_crypto_entropy_status_c9300.txt"),
        "show environment all": fixture("SYNTHETIC_show_environment_all_stack.txt"),
    }


def collection(outputs):
    """Lay out command output the way the collector writes it."""
    bar = "=" * 60
    return "".join(
        f"\n{bar}\nCOMMAND: {command}\n{bar}\n{result}\n"
        for command, result in outputs.items()
    )


class ReportCase(unittest.TestCase):
    # Options given to every run of the report.
    ARGUMENTS = ()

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

    def run_report(self, *arguments):
        script = str(self.base / "preflight_report.py")
        return subprocess.run(
            [sys.executable, script, *self.ARGUMENTS, *arguments],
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
            show_boot=fixture("show_boot_c9300.txt"),
            show_file_systems=fixture("show_file_systems_single.txt"),
            **{PORTS: fixture("SYNTHETIC_show_switch_stack_ports_summary_single.txt")},
        )
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Findings"], "")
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
    def test_line_break_in_a_column_name_is_an_error(self):
        (self.base / "devices.csv").write_text(
            'hostname,ip,device_type,"note\n'
            'SW-1,192.0.2.10,cisco_ios,x"\n'
            "SW-2,192.0.2.11,cisco_ios,y\n",
            encoding="utf-8",
        )
        self.collect("SW-2")
        done = self.run_report()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("a column name spans lines", done.stderr)
        summary = self.base / "outputs" / "preflight_summary.csv"
        self.assertFalse(summary.exists())

    def test_carriage_return_in_a_column_name_is_an_error(self):
        (self.base / "devices.csv").write_bytes(
            b'hostname,ip,device_type,"no\rte"\nSW-1,192.0.2.10,cisco_ios,x\n'
        )
        self.collect("SW-1")
        done = self.run_report()
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("a column name spans lines", done.stderr)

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
            # Not the arguments of the test runner.
            mock.patch("sys.argv", ["preflight_report.py"]),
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
                boot = fixture("SYNTHETIC_show_boot_stack.txt") + f"\n{message}\n"
                row = self.row_for(show_boot=boot)
                self.assertEqual(row["Basic Status"], "ON TARGET", row)

    def test_command_line_in_output_does_not_end_the_section(self):
        boot = fixture("SYNTHETIC_show_boot_stack.txt") + (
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


def changed(text, old, new, count=-1):
    """Replace text that must be there."""
    assert old in text, old
    return text.replace(old, new, count)


# Log stamps that do not start with a month name.
OTHER_STAMPS = (
    "00:12:34: ",
    "*00:12:34.123: ",
    "1w2d: ",
    "3d04h: ",
    "000123: ",
    "000123: 00:12:34: ",
    "2026-12-10T08:00:00.000Z: ",
    "000123: 2026-12-10 08:00:00 UTC: ",
)


class InstallSummaryTests(ReportCase):
    MESSAGE = "%SYS-5-CONFIG_I: Configured from console"

    def summary(self, old, new, count=-1):
        text = fixture("SYNTHETIC_show_install_summary_committed.txt")
        return self.row_for(show_install_summary=changed(text, old, new, count))

    def assertNotOnTarget(self, text, *words):
        self.assertReview(self.row_for(show_install_summary=text), *words)

    def test_captured_uncommitted_switch_is_review(self):
        self.assertNotOnTarget(
            fixture("show_install_summary.txt"),
            "uncommitted",
            "No committed image for switch 3",
        )

    def test_uncommitted_or_deactivated_row_beside_committed_is_review(self):
        for row in ("IMG   U", "SMU   U", "IMG   D", "SMU   D"):
            with self.subTest(row=row):
                got = self.summary(
                    "IMG   C    17.15.06.0.5371",
                    f"IMG   C    17.15.06.0.5371\n{row}    flash:x.bin",
                )
                self.assertReview(got, "uncommitted")

    def test_group_without_a_committed_image_is_review(self):
        for row in ("IMG   I", "SMU   C"):
            with self.subTest(row=row):
                got = self.summary("IMG   C", row)
                self.assertReview(got, "No committed image for switch 1 2")

    def test_member_without_a_group_is_review(self):
        got = self.summary("[ Switch 1 2 ]", "[ Switch 1 ]")
        self.assertReview(got, "No committed image for switch 2")

    def test_inactive_row_beside_committed_is_a_note(self):
        got = self.summary("IMG   C", "IMG   I    17.12.04.0.1\nIMG   C")
        self.assertEqual(got["Basic Status"], "ON TARGET", got)
        self.assertIn("Note: inactive package", got["Findings"])

    def test_auto_abort_timer_must_be_inactive(self):
        for timer in (
            (
                "Auto abort timer: active on install_activate, "
                "time before rollback - 01:49:42"
            ),
            "Auto abort timer: unknown",
            "",
        ):
            with self.subTest(timer=timer):
                got = self.summary("Auto abort timer: inactive", timer)
                self.assertReview(got, "Auto abort timer")

    def test_healthy_image_is_the_running_version(self):
        summary = fixture("SYNTHETIC_show_install_summary_committed.txt")
        images = re.findall(r"(?m)^IMG +C +(\d+)\.(\d+)\.(\d+)\.", summary)
        self.assertTrue(images)
        for name in ("single", "stack"):
            version = re.search(
                r"IOS XE Software, Version (\d+)\.(\d+)\.(\d+)",
                fixture(f"SYNTHETIC_show_version_install_{name}.txt"),
            )
            for image in images:
                self.assertEqual(
                    tuple(map(int, image)), tuple(map(int, version.groups()))
                )

    def test_rows_without_the_column_line_are_review(self):
        healthy = fixture("SYNTHETIC_show_install_summary_committed.txt")
        text = changed(healthy, "Type  St   Filename/Version\n", "")
        self.assertNotOnTarget(text, "install summary layout not recognised")

    def test_active_timer_beside_an_inactive_one_is_review(self):
        active = (
            "Auto abort timer: active on install_activate, "
            "time before rollback - 01:49:42"
        )
        inactive = "Auto abort timer: inactive"
        for lines in (f"{active}\n{inactive}", f"{inactive}\n{active}"):
            with self.subTest(lines=lines):
                self.assertReview(self.summary(inactive, lines), "Auto abort timer")

    def test_row_cut_by_a_log_message_is_still_read(self):
        row = "IMG   C    17.15.06.0.5371"
        for stamp in ("", "*Dec 10 08:00:00.000: ", "000123: Dec  1 08:00:00 UTC: "):
            with self.subTest(stamp=stamp):
                got = self.summary(
                    row, f"{row}\nSMU   U    flash:x.bin{stamp}{self.MESSAGE}"
                )
                self.assertReview(got, "uncommitted or deactivated")
                self.assertNotIn("layout not recognised", got["Findings"])

    def test_text_left_before_a_log_message_must_be_readable(self):
        got = self.summary("IMG   C", f"SMU   {self.MESSAGE}\nIMG   C")
        self.assertReview(got, "install summary layout not recognised")

    def test_other_layouts_are_review(self):
        healthy = fixture("SYNTHETIC_show_install_summary_committed.txt")
        for label, text in (
            ("extra line", changed(healthy, "IMG   C", "Packages:\nIMG   C")),
            ("new state", changed(healthy, "IMG   C", "IMG   X    1.0\nIMG   C")),
            ("route processor", changed(healthy, "Switch 1 2", "R0 R1")),
            ("no group", changed(healthy, "[ Switch 1 2 ] Installed", "Installed")),
            ("no columns", changed(healthy, "Type  St", "Package  State")),
            ("other legend", changed(healthy, "I - Inactive", "A - Added")),
        ):
            with self.subTest(label=label):
                self.assertNotOnTarget(text, "install summary layout not recognised")

    def test_echo_prompt_and_syslog_lines_are_allowed(self):
        healthy = fixture("SYNTHETIC_show_install_summary_committed.txt")
        text = (
            "switch#show install summary\n"
            f"{healthy}\n"
            "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Configured from console\n"
            "switch#\n"
        )
        row = self.row_for(show_install_summary=text)
        self.assertEqual(row["Basic Status"], "ON TARGET", row)

    def test_whole_log_line_with_any_stamp_is_ignored(self):
        healthy = fixture("SYNTHETIC_show_install_summary_committed.txt")
        for stamp in OTHER_STAMPS:
            with self.subTest(stamp=stamp):
                text = f"{healthy}\n{stamp}{self.MESSAGE}\n"
                row = self.row_for(show_install_summary=text)
                self.assertEqual(row["Basic Status"], "ON TARGET", row)


class BootTests(ReportCase):
    CURRENT = "Current Boot Variables:\nBOOT variable = flash:packages.conf;"
    NEXT = "next reload:\nBOOT variable = flash:packages.conf;"

    def boot(self, old, new, count=-1):
        text = fixture("SYNTHETIC_show_boot_stack.txt")
        return self.row_for(show_boot=changed(text, old, new, count))

    def flat(self, boot="bootflash:packages.conf;", manual="= no", standby=True):
        lines = [
            f"BOOT variable = {boot}",
            f"MANUAL_BOOT variable {manual}",
            "BAUD variable = 9600",
        ]
        if standby:
            lines += [f"Standby {line}" for line in lines]
        return "\n".join(lines) + "\n"

    def test_boot_variable_must_be_packages_conf(self):
        for value in (
            "flash:cat9k_iosxe.17.15.06.SPA.bin;",
            "bootflash:/packages.conf;",
            "flash:packages.conf;flash:cat9k_iosxe.bin;",
            "",
        ):
            for part in (self.CURRENT, self.NEXT):
                with self.subTest(value=value, part=part):
                    new = part.replace("flash:packages.conf;", value)
                    # Only the second member is wrong.
                    text = fixture("SYNTHETIC_show_boot_stack.txt")
                    head, found, tail = text.rpartition(part)
                    self.assertTrue(found)
                    got = self.row_for(show_boot=head + new + tail)
                    self.assertReview(got, "BOOT variable", "switch 2")

    def test_trailing_semicolon_and_bootflash_are_accepted(self):
        for value in ("flash:packages.conf", "bootflash:packages.conf;"):
            with self.subTest(value=value):
                got = self.boot("flash:packages.conf;", value)
                self.assertEqual(got["Basic Status"], "ON TARGET", got)

    def test_missing_boot_variable_is_review(self):
        for part in (self.CURRENT, self.NEXT):
            for new in ("BOOT variable does not exist", ""):
                with self.subTest(part=part, new=new):
                    old_line = "BOOT variable = flash:packages.conf;"
                    got = self.boot(part, part.replace(old_line, new), 1)
                    self.assertReview(got, "BOOT variable", "switch 1")

    def test_wrapped_boot_variable_is_review(self):
        got = self.boot(self.NEXT, self.NEXT + "\nflash:other.bin;", 1)
        self.assertReview(got, "show boot not readable")

    def test_manual_boot_must_be_no(self):
        for new in ("Manual Boot = yes", ""):
            with self.subTest(new=new):
                got = self.boot("Manual Boot = no", new, 1)
                self.assertReview(got, "Manual boot", "switch 1")

    def test_every_manual_boot_line_must_be_no(self):
        for lines in (
            "Manual Boot = no\nManual Boot = yes",
            "Manual Boot = yes\nManual Boot = no",
        ):
            with self.subTest(lines=lines):
                got = self.boot("Manual Boot = no", lines, 1)
                self.assertReview(got, "Manual boot", "switch 1")

    def test_boot_line_before_the_first_block_is_review(self):
        text = fixture("SYNTHETIC_show_boot_stack.txt")
        row = self.row_for(show_boot="BOOT variable = flash:x.bin;\n" + text)
        self.assertReview(row, "show boot not readable")

    def test_member_without_a_boot_block_is_review(self):
        row = self.row_for(show_boot=fixture("show_boot_c9300.txt"))
        self.assertReview(row, "show boot has no block for switch 2")

    def single(self, boot):
        return self.row_for(
            show_version=fixture("SYNTHETIC_show_version_install_single.txt"),
            show_switch=fixture("SYNTHETIC_show_switch_single.txt"),
            show_boot=boot,
            show_file_systems=fixture("show_file_systems_single.txt"),
            **{PORTS: fixture("SYNTHETIC_show_switch_stack_ports_summary_single.txt")},
        )

    def test_flat_layout_that_is_ready_passes(self):
        for label, row in (
            ("one switch", self.single(self.flat(standby=False))),
            ("two members", self.row_for(show_boot=self.flat())),
        ):
            with self.subTest(label=label):
                self.assertEqual(row["Basic Status"], "ON TARGET", row)
                self.assertEqual(row["Findings"], "")

    def test_flat_layout_without_standby_lines_on_a_stack_is_review(self):
        row = self.row_for(show_boot=self.flat(standby=False))
        self.assertReview(row, "show boot covers only 1 of 2 stack members")

    def test_flat_layout_cannot_cover_a_third_member(self):
        switch = changed(
            fixture("show_switch_healthy.txt"),
            " 2       Standby",
            " 3       Member   0000.5e00.5303     1      V02     Ready\n"
            " 2       Standby",
        )
        row = self.row_for(show_switch=switch, show_boot=self.flat())
        self.assertReview(row, "show boot covers only 2 of 3 stack members")

    def test_flat_layout_that_is_not_ready_is_review(self):
        for label, text, word in (
            ("image", self.flat(boot="flash:x.bin;"), "BOOT variable"),
            ("manual", self.flat(manual="= yes"), "Manual boot"),
            ("no manual", self.flat(manual="does not exist"), "Manual boot"),
            (
                "standby image",
                changed(
                    self.flat(),
                    "Standby BOOT variable = bootflash:packages.conf;",
                    "Standby BOOT variable = bootflash:x.bin;",
                ),
                "BOOT variable",
            ),
            (
                "standby manual",
                changed(
                    self.flat(),
                    "Standby MANUAL_BOOT variable = no",
                    "Standby MANUAL_BOOT variable = yes",
                ),
                "Manual boot",
            ),
        ):
            with self.subTest(label=label):
                self.assertReview(self.row_for(show_boot=text), word)

    def test_unreadable_show_boot_is_review(self):
        for text in (
            "BOOT path-list      : flash:c2960.bin\nManual Boot         : no\n",
            (
                "Current Boot Variables:\nBOOT variable = flash:packages.conf;\n"
                "Manual Boot = no\n"
            ),
        ):
            with self.subTest(text=text):
                row = self.row_for(show_boot=text)
                self.assertReview(row, "show boot not readable")


class FreeSpaceTests(ReportCase):
    def files(self, old, new):
        text = fixture("show_file_systems_9300_stack.txt")
        return self.row_for(show_file_systems=changed(text, old, new))

    def test_each_flash_needs_1_gb_free(self):
        for free in ("4835155968", "3943694336", "4922015744"):
            with self.subTest(free=free):
                got = self.files(free, " 999999999")
                self.assertReview(got, "Less than 1 GB free", "999999999")

    def test_exactly_1_gb_free_is_enough(self):
        got = self.files("3943694336", "1000000000")
        self.assertEqual(got["Basic Status"], "ON TARGET", got)

    def test_bootflash_alone_is_checked(self):
        text = changed(
            fixture("show_file_systems_single.txt"), "flash:\n", "bootflash:\n"
        )
        text = changed(text, "9936510976", "       100")
        row = self.row_for(show_file_systems=text)
        self.assertReview(row, "Less than 1 GB free on bootflash:")

    def test_low_standby_flash_without_a_number_is_review(self):
        text = fixture("show_file_systems_single.txt")
        text += "   11353980928     999999999      disk     rw   stby-flash:\n"
        row = self.row_for(show_file_systems=text)
        self.assertReview(row, "Less than 1 GB free on stby-flash:")

    def test_log_message_naming_a_flash_is_ignored(self):
        text = fixture("show_file_systems_9300_stack.txt")
        text += "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Saved to flash: ok\n"
        row = self.row_for(show_file_systems=text)
        self.assertEqual(row["Basic Status"], "ON TARGET", row)

    def test_low_row_cut_by_a_log_message_is_still_read(self):
        message = "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Configured"
        old = "3943694336      disk     rw   flash-2: stby-flash:"
        new = f" 999999999      disk     rw   flash-2: stby-fl{message}"
        got = self.files(old, new)
        self.assertReview(got, "Less than 1 GB free on flash-2:", "999999999")

    def test_row_cut_before_its_name_is_review(self):
        message = "%SYS-5-CONFIG_I: Configured"
        text = fixture("show_file_systems_9300_stack.txt")
        text += f"   11353980928     999999999      disk     rw   fla{message}\n"
        row = self.row_for(show_file_systems=text)
        self.assertReview(row, "Free flash space not readable")

    def test_row_cut_before_its_name_by_any_stamp_is_review(self):
        healthy = fixture("show_file_systems_9300_stack.txt")
        for stamp in OTHER_STAMPS:
            with self.subTest(stamp=stamp):
                text = (
                    f"{healthy}   11353980928     999999999      disk     rw"
                    f"   fla{stamp}%SYS-5-CONFIG_I: Configured\n"
                )
                row = self.row_for(show_file_systems=text)
                self.assertReview(row, "Free flash space not readable")

    def test_name_just_before_any_stamp_is_kept(self):
        for stamp in OTHER_STAMPS:
            with self.subTest(stamp=stamp):
                got = self.files(
                    "flash-2: stby-flash:",
                    f"flash-2:{stamp}%SYS-5-CONFIG_I: Configured",
                )
                self.assertEqual(got["Basic Status"], "ON TARGET", got)

    def test_long_lines_do_not_stall_the_log_message_search(self):
        healthy = fixture("show_file_systems_9300_stack.txt")
        for label, line in (
            ("digits", "1" * 100_000),
            ("stamps", "Dec 1 00:00:00 " * 20_000),
        ):
            with self.subTest(label=label):
                start = time.monotonic()
                row = self.row_for(show_file_systems=f"{healthy}{line}\n")
                self.assertLess(time.monotonic() - start, 5)
                self.assertEqual(row["Basic Status"], "ON TARGET", row)

    def test_unreadable_file_systems_are_review(self):
        healthy = fixture("show_file_systems_9300_stack.txt")
        for label, text in (
            ("no free size", changed(healthy, "3943694336", "         -")),
            ("bad row", changed(healthy, "3943694336", "3.9G")),
            ("no header", changed(healthy, "Free(b)", "Avail")),
            ("no flash", "  Size(b)  Free(b)  Type  Flags  Prefixes\n"),
        ):
            with self.subTest(label=label):
                row = self.row_for(show_file_systems=text)
                self.assertReview(row, "Free flash space not readable")

    def test_numbered_listing_missing_a_member_is_review(self):
        got = self.files("flash-2: stby-flash:", "stby-flash:")
        self.assertReview(got, "show file systems has no flash for switch 2")

    def test_unnumbered_listing_on_a_stack_says_what_was_checked(self):
        row = self.row_for(show_file_systems=fixture("show_file_systems_single.txt"))
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertIn(
            "Note: free space checked only on the flash listed (flash:)",
            row["Findings"],
        )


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


ONE_LINE_HEADER = (
    "Sw#/Port# Port Status Neighbor Cable Length Link OK Link Active "
    "Sync OK #Changes to LinkOK In Loopback\n"
)

# Rows from the documentation for one cable end pulled.
PULLED_ROWS = (
    "1/1     OK        2     50 cm     Yes  Yes  Yes   1   No\n"
    "1/2     Absent    None  No cable  No   No   No    2   No\n"
    "2/1     Down      None  50 cm     No   No   No    2   No\n"
    "2/2     OK        1     50 cm     Yes  Yes  Yes   1   No\n"
)


def ports_table():
    return fixture("SYNTHETIC_show_switch_stack_ports_summary.txt")


def with_row(port, row):
    """The healthy port table with the row of one port replaced."""
    lines = ports_table().splitlines()
    found = [i for i, line in enumerate(lines) if line.split()[:1] == [port]]
    assert len(found) == 1, port
    lines[found[0]] = row
    return "\n".join(lines) + "\n"


class StackLinkTests(ReportCase):
    def stack_row(self, command, output):
        return self.row_for(**{command: output})

    def assertPasses(self, row):
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Findings"], "")

    def test_each_bad_port_value_names_member_and_port(self):
        good = ["OK", "1", "50cm", "Yes", "Yes", "Yes", "1", "No"]
        for column, value, word in (
            (0, "Down", "status Down"),
            (0, "Absent", "status Absent"),
            (1, "None", "neighbor None"),
            (3, "No", "Link OK No"),
            (4, "No", "Link Active No"),
            (5, "No", "Sync OK No"),
            (7, "Yes", "In Loopback Yes"),
        ):
            with self.subTest(word=word):
                cells = list(good)
                cells[column] = value
                table = with_row("2/1", "  2/1  " + "  ".join(cells))
                row = self.stack_row(PORTS, table)
                self.assertReview(row, f"Stack port 2/1: {word}")
                self.assertNotIn("Stack port 1/", row["Findings"])

    def test_documented_pulled_cable(self):
        row = self.stack_row(PORTS, ONE_LINE_HEADER + PULLED_ROWS)
        self.assertReview(
            row, "Stack port 1/2: status Absent", "Stack port 2/1: status Down"
        )
        self.assertNotIn("Stack port 1/1", row["Findings"])

    def test_other_header_layout_and_cable_lengths_pass(self):
        for length in ("50cm", "100cm", "3 m", "Unknown"):
            with self.subTest(length=length):
                table = ONE_LINE_HEADER + "".join(
                    f"  {port}   OK   {other}   {length}   Yes  Yes  Yes  1  No\n"
                    for port, other in (("1/1", 2), ("1/2", 2), ("2/1", 1), ("2/2", 1))
                )
                self.assertPasses(self.stack_row(PORTS, table))

    def test_log_message_after_the_table_is_ignored(self):
        message = "*Dec  1 08:00:00.000: %SYS-5-CONFIG_I: Configured from console\n"
        self.assertPasses(self.stack_row(PORTS, ports_table() + message))

    def test_every_member_needs_both_ports(self):
        for port in ("1/1", "2/2"):
            with self.subTest(port=port):
                row = self.stack_row(PORTS, with_row(port, ""))
                self.assertReview(row, f"Stack port {port} not listed")

    def test_unrecognised_port_output_is_review(self):
        healthy = ports_table()
        lines = healthy.splitlines()
        reordered = ONE_LINE_HEADER.replace(
            "Sync OK #Changes to LinkOK In Loopback",
            "In Loopback #Changes to LinkOK Sync OK",
        )
        for label, table in (
            ("reordered one line header", reordered + PULLED_ROWS),
            (
                "reordered two line header",
                healthy.replace("OK    Active  OK", "Active  OK    OK"),
            ),
            ("no header", "\n".join(lines[3:])),
            ("header only", "\n".join(lines[:3])),
            ("half a header", "\n".join(lines[:1] + lines[3:])),
            ("row cut short", healthy.rstrip()[: -len("No")]),
            ("row cut in a word", healthy.rstrip()[:-1]),
            ("unknown status", healthy.replace("OK        2", "Up        2", 1)),
            ("port 3", healthy.replace("2/2", "2/3")),
            ("row twice", healthy + lines[-1] + "\n"),
            ("extra line", healthy + "--More--\n"),
            ("placeholder", "something unexpected\n"),
        ):
            with self.subTest(label=label):
                row = self.stack_row(PORTS, table)
                self.assertReview(row, "show switch stack-ports summary not readable")

    def test_port_of_a_switch_that_show_switch_lacks_is_review(self):
        table = ports_table() + "  3/1  OK  1  50cm  Yes  Yes  Yes  1  No\n"
        self.assertReview(self.stack_row(PORTS, table), "switch 3 not in show switch")

    def test_neighbor_none(self):
        healthy = fixture("SYNTHETIC_show_switch_neighbors.txt")
        table = healthy.replace("2         1             1", "2         1   None")
        self.assertNotEqual(table, healthy)
        row = self.stack_row(NEIGHBORS, table)
        self.assertReview(row, "Stack port 2/2: neighbor None in show switch neighbors")

    def test_unrecognised_neighbors_output_is_review(self):
        healthy = fixture("SYNTHETIC_show_switch_neighbors.txt")
        for label, table, word in (
            (
                "reordered",
                healthy.replace("Port 1       Port 2", "Port 2       Port 1"),
                "not readable",
            ),
            ("cut row", healthy.rstrip()[:-1], "not readable"),
            ("header only", healthy[: healthy.index("      1  ")], "not readable"),
            ("extra line", healthy + "--More--\n", "not readable"),
            (
                "member missing",
                "".join(healthy.splitlines(keepends=True)[:-1]),
                "no row for switch 2",
            ),
            (
                "unknown switch",
                healthy + "      3   1   1\n",
                "switch 3 not in show switch",
            ),
        ):
            with self.subTest(label=label):
                row = self.stack_row(NEIGHBORS, table)
                self.assertReview(row, "show switch neighbors", word)

    def test_ring_that_is_not_full(self):
        healthy = fixture("SYNTHETIC_show_switch_stack_ring_speed.txt")
        for value in ("Half", "Ful"):
            with self.subTest(value=value):
                row = self.stack_row(RING, healthy.replace("Full", value))
                self.assertReview(row, f"Stack ring configuration is {value}")

    def test_unrecognised_ring_output_is_review(self):
        healthy = fixture("SYNTHETIC_show_switch_stack_ring_speed.txt")
        for label, output in (
            ("no configuration", healthy.splitlines()[0]),
            ("empty value", healthy.replace("Full", "")),
            ("twice", healthy + "Stack Ring Configuration: Full\n"),
            ("extra line", healthy + "--More--\n"),
        ):
            with self.subTest(label=label):
                row = self.stack_row(RING, output)
                self.assertReview(row, "show switch stack-ring speed not readable")

    def test_missing_stack_command_is_review(self):
        for command in (PORTS, NEIGHBORS, RING):
            with self.subTest(command=command):
                outputs = healthy_outputs()
                del outputs[command]
                self.inventory("SW-1")
                self.collect("SW-1", outputs)
                self.assertReview(self.report()["SW-1"], f"{command} not readable")


class SingleSwitchLinkTests(ReportCase):
    def single(self, **replaced):
        outputs = {
            "show version": fixture("SYNTHETIC_show_version_install_single.txt"),
            "show switch": fixture("SYNTHETIC_show_switch_single.txt"),
            "show boot": fixture("show_boot_c9300.txt"),
            "show file systems": fixture("show_file_systems_single.txt"),
            PORTS: fixture("SYNTHETIC_show_switch_stack_ports_summary_single.txt"),
            # What a standalone switch prints here is not known.
            NEIGHBORS: "not known\n",
            RING: "not known\n",
        } | replaced
        return self.row_for(**{k.replace("_", " "): v for k, v in outputs.items()})

    def test_absent_cables_and_loopback_are_not_flagged(self):
        row = self.single()
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Findings"], "")

    def test_unrecognised_port_table_is_still_review(self):
        table = fixture("SYNTHETIC_show_switch_stack_ports_summary_single.txt")
        for label, output, word in (
            ("garbled", "something unexpected\n", "summary not readable"),
            ("cut short", table[: table.index("  1/2")], "Stack port 1/2 not listed"),
            ("a second switch", ports_table(), "switch 2 not in show switch"),
        ):
            with self.subTest(label=label):
                self.assertReview(self.single(**{PORTS: output}), word)


RULE = "-" * 100


class TerminalCase(ReportCase):
    """Tests of everything printed for each switch."""

    ARGUMENTS = ("--details",)

    def summary_lines(self):
        """The lines of the summary table, without its headings."""
        table = self.stdout.split("\nSUMMARY", 1)[1].split("\nDETAILS", 1)[0]
        return [line for line in table.splitlines()[3:] if line]

    def block(self, name):
        """The details printed for one switch."""
        details = self.stdout.split("\nDevices analyzed:", 1)[0]
        found = [
            part
            for part in details.split(RULE + "\n")[1:]
            if part[3:].startswith(f"{name}: ")
        ]
        self.assertEqual(len(found), 1, self.stdout)
        return found[0]

    def facts(self, name="SW-1"):
        block = self.block(name)
        self.assertIn("  Facts:\n", block)
        lines = block.split("  Facts:\n", 1)[1].splitlines()
        return [line.strip() for line in lines if line.strip()]

    def assertFits(self):
        """Every line but the report path fits in 100 columns."""
        lines = self.stdout.splitlines()
        self.assertGreater(len(lines), 5, self.stdout)
        for line in lines:
            if not line.startswith("Report saved: "):
                self.assertLessEqual(len(line), 100, line)


class TerminalLayoutTests(TerminalCase):
    def test_parts_are_printed_in_order(self):
        self.row_for()
        places = [
            self.stdout.index(text)
            for text in (
                f"Collection run: {NEW_RUN}",
                "Target version: 17.15.6",
                "\nSUMMARY",
                "\nDETAILS",
                "SW-1: ON TARGET",
                "Devices analyzed: 1",
                "Not collected: 0",
                "Report saved: ",
            )
        ]
        self.assertEqual(places, sorted(places), self.stdout)
        self.assertFits()

    def test_warning_comes_before_the_table(self):
        self.collect("SW-1")
        self.report()
        warning = self.stdout.index("WARNING: devices.csv not found")
        self.assertLess(warning, self.stdout.index("\nSUMMARY"))

    def test_summary_has_one_marked_row_for_each_switch(self):
        review = healthy_outputs()
        review[RING] = review[RING].replace("Full", "Half")
        self.inventory("SW-1", "SW-2", "SW-3", "")
        self.collect("SW-1")
        self.collect("SW-2", review)
        self.report()
        self.assertEqual(
            [" ".join(line.split()) for line in self.summary_lines()],
            [
                "SW-1 17.15.06 2/2 Ready INSTALL Full ON TARGET 0",
                "!! SW-2 17.15.06 2/2 Ready INSTALL Half REVIEW 1",
                "!! SW-3 Unknown Unknown Unknown Unknown NOT COLLECTED 1",
                (
                    "!! (blank hostname, line 5) Unknown Unknown Unknown Unknown "
                    "NOT COLLECTED 1"
                ),
            ],
        )
        self.assertFits()

    def test_ring_of_a_single_switch_is_not_applicable(self):
        self.row_for(
            show_version=fixture("SYNTHETIC_show_version_install_single.txt"),
            show_switch=fixture("SYNTHETIC_show_switch_single.txt"),
        )
        self.assertIn(" n/a ", self.summary_lines()[0])

    def test_unreadable_ring_is_unknown(self):
        self.row_for(**{RING: "something unexpected\n"})
        self.assertIn(" Unknown ", self.summary_lines()[0])

    def test_notes_are_listed_apart_and_not_counted(self):
        row = self.row_for(show_file_systems=fixture("show_file_systems_single.txt"))
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(self.summary_lines()[0].split()[-1], "0")
        block = " ".join(self.block("SW-1").split())
        self.assertIn(f"Findings: none Notes: - {row['Findings']} Facts:", block)

    def test_every_finding_is_listed_in_full(self):
        row = self.row_for(show_switch="", show_boot="x\n", show_file_systems="x\n")
        findings = row["Findings"].split("; ")
        self.assertGreater(len(findings), 3, row)
        block = self.block("SW-1")
        listed = block.split("  Findings:\n", 1)[1].split("  Notes:", 1)[0]
        items = [" ".join(part.split()) for part in listed.split("    - ")[1:]]
        self.assertEqual(items, findings)
        self.assertEqual(self.summary_lines()[0].split()[-1], str(len(findings)))

    def test_long_hostname_and_version_wrap_without_loss(self):
        name = "SW-" + "abcdefghij" * 12
        version = "BLD_" + "0123456789" * 12
        outputs = healthy_outputs()
        outputs["show version"] = outputs["show version"].replace("17.15.06", version)
        self.inventory(name)
        self.collect(name, outputs)
        self.assertEqual(self.report()[name]["IOS-XE Version"], version)
        self.assertFits()
        table = self.summary_lines()
        self.assertEqual("".join(line[3:29].strip() for line in table), name)
        self.assertEqual("".join(line[31:43].strip() for line in table), version)
        # The other columns stay in place on the first line.
        self.assertEqual(table[0][45:56].strip(), "2/2 Ready")
        self.assertEqual(table[0][76:89].strip(), "REVIEW")
        details = self.stdout.split("\nDETAILS", 1)[1]
        self.assertIn(name, "".join(details.split()))

    def test_wrapped_table_lines_are_marked_as_continuations(self):
        # The tail of this name reads like the row of another switch.
        name = "core stack building seven SW-9 ON TARGET"
        passing = "core stack building eight SW-8 ON TARGET"
        self.inventory(passing, name)
        self.collect(passing)
        self.report()
        table = self.summary_lines()
        self.assertEqual(
            [line[:3] for line in table], ["   ", ".. ", "!! ", ".. "], table
        )
        self.assertEqual(table[1], ".. SW-8 ON TARGET")
        self.assertEqual(table[3], ".. SW-9 ON TARGET")
        self.assertIn(".. = line above continued", self.stdout)
        self.assertFits()

    def test_non_ascii_hostnames_stay_distinct(self):
        names = ["SW-\u00e9", "SW-\u00e8", "SW-\U0001f600"]
        self.inventory(*names)
        rows = self.report()
        self.assertEqual(sorted(rows), sorted(names))
        self.assertTrue(self.stdout.isascii(), self.stdout)
        shown = ["SW-<U+00E9>", "SW-<U+00E8>", "SW-<U+1F600>"]
        self.assertEqual([line.split()[1] for line in self.summary_lines()], shown)
        for name in shown:
            self.assertIn("Unknown (not collected)", self.block(name))

    def test_only_plain_ascii_is_printed(self):
        (self.base / "devices.csv").write_text(
            "hostname,ip\nSW-1,192.0.2.10\nSW-é\x1b[31m\t☃,192.0.2.11\n",
            encoding="utf-8",
        )
        outputs = healthy_outputs()
        outputs["show version"] += "Last reload reason: café\x1b[2J\x07 ☃\n"
        outputs["show switch"] = outputs["show switch"].replace("Ready", "Réady\x1b")
        self.collect("SW-1", outputs)
        done = subprocess.run(
            [sys.executable, str(self.base / "preflight_report.py"), "--details"],
            capture_output=True,
            check=False,
            env=os.environ | {"PYTHONIOENCODING": "ascii:strict"},
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(set(done.stdout) - set(range(32, 127)) - {10, 13}, set())
        self.assertIn(b"SW-<U+00E9>?[31m?<U+2603>", done.stdout)
        self.assertIn(b"caf<U+00E9>?[2J? <U+2603>", done.stdout)

    def test_config_content_is_never_printed(self):
        outputs = healthy_outputs()
        secret = "SECRETVALUE"
        config = (
            f"hostname switch\nusername admin secret 9 {secret}\n"
            f"switch uptime is {secret}\nLast reload reason: {secret}\n"
        )
        outputs["show running-config"] = config
        outputs["show startup-config"] = config
        self.inventory("SW-1")
        self.collect("SW-1", outputs)
        self.report()
        self.assertIn("Facts:", self.stdout)
        self.assertNotIn(secret, self.stdout)


class FactTests(TerminalCase):
    def test_member_facts_from_captured_output(self):
        self.row_for()
        facts = self.facts()
        for member, role, serial, free in (
            (1, "Active", "SER00000008", "4.83 GB (4835155968 bytes)"),
            (2, "Standby", "SER00000009", "3.94 GB (3943694336 bytes)"),
        ):
            start = facts.index(f"Member {member}: role {role}, state Ready")
            self.assertEqual(
                facts[start + 1 : start + 3],
                [f"model C9300-48P, serial {serial}", f"free flash {free}"],
            )

    def test_uptime_and_reload_reason_from_captured_output(self):
        for name, uptime, reason in (
            ("show_version_c9300_bundle.txt", "19 minutes", "Reload Command"),
            (
                "show_version_c3650_two_member.txt",
                "1 year, 51 weeks, 2 days, 41 minutes",
                "Reload command",
            ),
        ):
            with self.subTest(name=name):
                self.row_for(show_version=fixture(name))
                self.assertIn(f"Uptime: {uptime}", self.facts())
                self.assertIn(f"Last reload reason: {reason}", self.facts())

    def test_stack_ports_are_listed(self):
        self.row_for(**{PORTS: ONE_LINE_HEADER + PULLED_ROWS})
        self.assertIn(
            "Stack port 1/2: Absent, neighbor None, link OK No, link active No, "
            "sync OK No, loopback No",
            self.facts(),
        )
        self.assertEqual(
            sum(line.startswith("Stack port ") for line in self.facts()), 4
        )

    def test_single_unnumbered_flash_belongs_to_the_single_switch(self):
        self.row_for(
            show_switch=fixture("SYNTHETIC_show_switch_single.txt"),
            show_file_systems=fixture("show_file_systems_single.txt"),
        )
        self.assertIn("free flash 9.93 GB (9936510976 bytes)", self.facts())

    def test_unnumbered_flash_is_not_given_to_a_second_switch(self):
        # show platform lists a switch that show switch does not.
        self.row_for(
            show_switch=fixture("SYNTHETIC_show_switch_single.txt"),
            show_file_systems=fixture("show_file_systems_single.txt"),
        )
        facts = self.facts()
        start = facts.index("Member 2: role Unknown, state Unknown")
        self.assertEqual(facts[start + 2], "free flash Unknown")
        self.assertEqual(facts.count("free flash 9.93 GB (9936510976 bytes)"), 1)

    def test_unnumbered_flash_is_not_given_to_a_stack_member(self):
        self.row_for(show_file_systems=fixture("show_file_systems_single.txt"))
        self.assertEqual(self.facts().count("free flash Unknown"), 2)

    def test_low_free_flash_is_not_rounded_up(self):
        text = changed(
            fixture("show_file_systems_9300_stack.txt"), "3943694336", " 999999999"
        )
        self.row_for(show_file_systems=text)
        self.assertIn("free flash 0.99 GB (999999999 bytes)", self.facts())

    def test_unreadable_sections_give_unknown(self):
        self.row_for(
            show_version="x\n",
            show_platform="x\n",
            show_file_systems="x\n",
            **{PORTS: "x\n"},
        )
        facts = self.facts()
        for line in (
            "Uptime: Unknown",
            "Last reload reason: Unknown",
            "model Unknown, serial Unknown",
            "free flash Unknown",
            "Stack ports: Unknown",
        ):
            self.assertIn(line, facts)

    def test_conflicting_uptime_and_reload_reason_are_unknown(self):
        self.row_for(
            show_version=fixture("SYNTHETIC_show_version_install_stack.txt")
            + "switch uptime is 3 days\n"
            + "Last reload reason: Reload Command\n"
            + "Last reload reason: Power Failure\n"
        )
        self.assertIn("Uptime: Unknown", self.facts())
        self.assertIn("Last reload reason: Unknown", self.facts())

    def test_conflicting_member_role_is_unknown(self):
        row = " 2       Standby  0000.5e00.5305     1      V02     Ready"
        text = changed(
            fixture("show_switch_healthy.txt"),
            row,
            row.replace("Standby", "Member ") + "\n" + row,
        )
        self.row_for(show_switch=text)
        self.assertIn("Member 2: role Unknown, state Ready", self.facts())

    def test_conflicting_member_state_is_unknown(self):
        row = " 2       Standby  0000.5e00.5305     1      V02     Ready"
        text = changed(
            fixture("show_switch_healthy.txt"),
            row,
            row.replace("Ready", "Removed") + "\n" + row,
        )
        self.row_for(show_switch=text)
        self.assertIn("Member 2: role Standby, state Unknown", self.facts())

    def test_conflicting_model_and_serial_are_unknown(self):
        row = (
            " 2       65     C9300-48P             SER00000009  "
            "0000.5e00.5308  V03           16.12.4"
        )
        text = changed(
            fixture("show_platform.txt"),
            row,
            row.replace("SER00000009", "SER00000010") + "\n" + row,
        )
        self.row_for(show_platform=text)
        facts = self.facts()
        start = facts.index("Member 2: role Standby, state Ready")
        self.assertEqual(facts[start + 1], "model Unknown, serial Unknown")

    def test_conflicting_free_flash_is_unknown(self):
        row = "   11353980928    3943694336      disk     rw   flash-2: stby-flash:"
        text = changed(
            fixture("show_file_systems_9300_stack.txt"),
            row,
            row.replace("3943694336", "1111111111") + "\n" + row,
        )
        self.row_for(show_file_systems=text)
        facts = self.facts()
        start = facts.index("Member 2: role Standby, state Ready")
        self.assertEqual(facts[start + 2], "free flash Unknown")

    def test_no_member_rows_gives_unknown_members(self):
        self.row_for(show_switch="x\n", show_platform="x\n")
        self.assertIn("Members: Unknown", self.facts())

    def test_unreadable_facts_do_not_change_status_or_findings(self):
        row = self.row_for(
            show_platform="x\n",
            show_version=changed(
                fixture("SYNTHETIC_show_version_install_stack.txt"),
                "switch uptime is 1 week, 2 days",
                "switch uptime is " + "9" * 5000,
            ),
        )
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Findings"], "")
        self.assertIn("Uptime: Unknown", self.facts())

    def test_switch_not_collected_has_unknown_facts(self):
        self.inventory("SW-1")
        self.report()
        self.assertEqual(self.facts(), ["Unknown (not collected)"])


BRIEF = "show ip interface brief"


def interfaces_up(up, total):
    return f"Interfaces up: {up} of {total} (up = status up and protocol up)"


class InterfaceFactTests(TerminalCase):
    def brief(self):
        return fixture("SYNTHETIC_show_ip_interface_brief.txt").rstrip("\n")

    def interface_lines(self, output):
        """Report one host with this output; return its CSV row and facts."""
        row = self.row_for(**{BRIEF: output})
        facts = self.facts()
        return row, [line for line in facts if line.startswith("Interfaces up:")]

    def assertUnknown(self, output):
        row, lines = self.interface_lines(output)
        self.assertEqual(lines, ["Interfaces up: Unknown"], output)
        return row

    def test_interfaces_up_from_the_sample(self):
        _, lines = self.interface_lines(self.brief())
        self.assertEqual(lines, [interfaces_up(2, 2)])
        self.assertFits()

    def test_up_needs_status_up_and_protocol_up(self):
        more = "".join(
            f"\nGigabitEthernet1/0/{port}   unassigned      YES unset  {state}"
            for port, state in enumerate(
                (
                    "up                    down",
                    "down                  up",
                    "down                  down",
                    "administratively down down",
                ),
                2,
            )
        )
        _, lines = self.interface_lines(self.brief() + more)
        self.assertEqual(lines, [interfaces_up(2, 6)])

    def test_a_log_message_gives_unknown(self):
        message = "*Mar  1 00:00:01.000: %LINK-3-UPDOWN: Interface Vlan1, changed"
        head, first, last = self.brief().split("\n")
        for output in (
            f"{message}\n{head}\n{first}\n{last}",
            f"{head}\n{first}\n{message}\n{last}",
            f"{head}\n{first}\n{last}\n{message}",
            f"{head}\n{first}{message}\n{last}",
        ):
            with self.subTest(output=output):
                self.assertUnknown(output)

    def test_a_truncated_table_gives_unknown_and_changes_nothing_else(self):
        healthy = self.row_for()
        text = self.brief()
        head = text.split("\n")[0]
        down = "\nGigabitEthernet1/0/2   unassigned      YES unset  "
        for output in (
            head,
            head[:40],
            text[: text.rindex("YES")],
            text[: text.rindex("up")].rstrip(),
            text[:-1],
            text + down + "administratively down",
            text + down + "down                  do",
            text + "\n --More-- ",
        ):
            with self.subTest(output=output):
                self.assertEqual(self.assertUnknown(output), healthy)

    def test_unrecognised_or_missing_output_gives_unknown(self):
        text = self.brief()
        for output in (
            "",
            "x",
            "% Invalid input detected at '^' marker.",
            "unexpected line\n" + text,
            text.replace("up                    up", "up                    odd", 1),
            text.replace("up                    up", "odd                   up", 1),
        ):
            with self.subTest(output=output):
                self.assertUnknown(output)

    def test_a_missing_command_gives_unknown(self):
        outputs = healthy_outputs()
        del outputs[BRIEF]
        self.inventory("SW-1")
        self.collect("SW-1", outputs)
        self.report()
        self.assertIn("Interfaces up: Unknown", self.facts())

    def test_conflicting_rows_give_unknown(self):
        text = self.brief()
        row = text.split("\n")[1]
        for repeat in (row, row[: row.rindex("up")] + "down"):
            with self.subTest(repeat=repeat):
                self.assertUnknown(f"{text}\n{repeat}")

    def test_a_command_collected_twice_gives_unknown(self):
        bar = "=" * 60
        second = f"{self.brief()}\n{bar}\nCOMMAND: {BRIEF}\n{bar}\n{self.brief()}"
        self.assertUnknown(second)


ENTROPY = "show crypto entropy status"
ENVIRONMENT = "show environment all"
COUNTERS = "show interfaces counters errors"


class HardwareCase(TerminalCase):
    def with_output(self, command, output):
        """Report the healthy stack with one output replaced, or left out."""
        outputs = healthy_outputs()
        if output is None:
            del outputs[command]
        else:
            outputs[command] = output
        self.inventory("SW-1")
        self.collect("SW-1", outputs)
        return self.report()["SW-1"]

    def assertPasses(self, row):
        self.assertEqual(row["Basic Status"], "ON TARGET", row)
        self.assertEqual(row["Findings"], "")

    def single(self, **replaced):
        """The one real switch, with its transcribed outputs."""
        outputs = {
            "show version": fixture("SYNTHETIC_show_version_install_single.txt"),
            "show switch": fixture("SYNTHETIC_show_switch_single.txt"),
            "show boot": fixture("show_boot_c9300.txt"),
            "show file systems": fixture("show_file_systems_single.txt"),
            PORTS: fixture("SYNTHETIC_show_switch_stack_ports_summary_single.txt"),
            ENVIRONMENT: fixture("show_environment_all_c9300_single.txt"),
        } | replaced
        return self.row_for(**outputs)


class RealSwitchTests(HardwareCase):
    def test_review_is_for_the_empty_slot_only(self):
        row = self.single()
        self.assertReview(row)
        self.assertEqual(row["Findings"], "Power supply 1B: Not Present")
        facts = self.facts()
        for line in (
            "Entropy source 1 CPU jitter: Working (Prim)",
            "Entropy source 2 ACT-2: Working (Phy)",
            "Entropy source 3 randfill: Working (NPhy)",
            "Entropy source 4 getrandombytes: Working (NPhy)",
            (
                "Power supply 1A: Status OK, Sys Pwr Good, PoE Pwr Good, 1100 W, "
                "PWR-C1-1100WAC-P, serial FAKE0000001"
            ),
            "Power supply 1B: Not Present",
            "Fan 1/1: OK, speed 5440, Front to Back",
            "Fan 1/3: OK, speed 5440, Front to Back",
            "Temperature 1 INLET: GREEN, 24 Celsius",
            "Temperature 1 HOTSPOT: GREEN, 45 Celsius",
        ):
            self.assertIn(line, " ".join(" ".join(facts).split()))
        self.assertFits()


class EntropyTests(HardwareCase):
    def healthy(self):
        return fixture("show_crypto_entropy_status_c9300.txt")

    def assertUnreadable(self, output):
        row = self.with_output(ENTROPY, output)
        self.assertReview(row, f"{ENTROPY} not readable")
        self.assertIn("Entropy sources: Unknown", self.facts())

    def test_each_source_that_is_not_working_is_named(self):
        for number, name in enumerate(
            ("CPU jitter", "ACT-2", "randfill", "getrandombytes"), 1
        ):
            for status in ("Failed", "Not Working", "working"):
                with self.subTest(name=name, status=status):
                    lines = self.healthy().splitlines()
                    lines[number] = changed(lines[number], "Working", status)
                    row = self.with_output(ENTROPY, "\n".join(lines))
                    self.assertReview(row)
                    self.assertEqual(
                        row["Findings"], f"Entropy source {name}: status {status}"
                    )
                    kind = ("Prim", "Phy", "NPhy", "NPhy")[number - 1]
                    self.assertIn(
                        f"Entropy source {number} {name}: {status} ({kind})",
                        self.facts(),
                    )

    def test_failed_source_below_an_unreadable_row_is_still_named(self):
        text = changed(self.healthy(), "Phy  Working", "Phy  ???    ")
        text = changed(text, "NPhy Working    410     160", "NPhy Failed 410 160")
        text = changed(text, "    410     384/157440\n2", "\n2")
        row = self.with_output(ENTROPY, text)
        self.assertReview(
            row,
            "Entropy source getrandombytes: status Failed",
            f"{ENTROPY} not readable",
        )

    def test_missing_output_is_review(self):
        self.assertUnreadable(None)

    def test_output_cut_before_the_target_line_is_review(self):
        text = self.healthy()
        end = text.index("768 bits") + len("768 bits")
        # Every cut point, so no truncation can pass.
        for cut in (
            1,
            text.index("2 ACT-2"),
            text.index("3 randfill") + 12,
            text.index("Secure"),
            text.index("Entropy target"),
            end - 1,
        ):
            with self.subTest(cut=cut):
                self.assertUnreadable(text[:cut])

    def test_unrecognised_output_is_review(self):
        text = self.healthy()
        for label, output in (
            ("placeholder", "something unexpected\n"),
            ("empty", ""),
            ("CLI error", CLI_ERROR),
            ("no header", text.split("\n", 1)[1]),
            ("other header", changed(text, "Status  Requests", "State  Requests")),
            ("no rows", text[: text.index("1 CPU")] + text[text.index("Secure") :]),
            ("row missing", changed(text, "2 ACT-2", "5 ACT-2")),
            ("row twice", changed(text, "2 ACT-2", "1 ACT-2")),
            ("row cut", changed(text, "    410     384/157440\n2", "\n2")),
            ("no status", changed(text, "Phy  Working", "Phy         ")),
            ("other type", changed(text, "Phy  Working", "Virt Failed ")),
            ("extra line", changed(text, "Secure", "ACT-2 failed\nSecure")),
            ("pager", text + "--More--\n"),
            (
                "row after the footer",
                text + "5 other  Phy  Failed  1  0/0\n",
            ),
        ):
            with self.subTest(label=label):
                self.assertUnreadable(output)

    def test_log_message_after_the_output_is_ignored(self):
        message = "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Configured from console\n"
        self.assertPasses(self.with_output(ENTROPY, self.healthy() + message))

    def test_each_source_that_is_not_listed_is_named(self):
        for name in ("CPU jitter", "ACT-2", "randfill", "getrandombytes"):
            with self.subTest(name=name):
                lines = self.healthy().splitlines()
                kept = [x for x in lines[1:5] if name not in x]
                self.assertEqual(len(kept), 3)
                # Numbered again, so only the missing source is wrong.
                lines[1:5] = [f"{n}{x[1:]}" for n, x in enumerate(kept, 1)]
                row = self.with_output(ENTROPY, "\n".join(lines))
                self.assertReview(row)
                self.assertEqual(row["Findings"], f"Entropy source {name}: not listed")

    def test_collected_entropy_below_the_target_is_review(self):
        for target, collected in ((256, 255), (256, 0), (1024, 768)):
            with self.subTest(target=target, collected=collected):
                text = changed(self.healthy(), "target = 256", f"target = {target}")
                text = changed(text, "collected = 768", f"collected = {collected}")
                row = self.with_output(ENTROPY, text)
                self.assertReview(row)
                self.assertEqual(
                    row["Findings"],
                    f"Entropy collected {collected} bits is below target {target} bits",
                )

    def test_collected_entropy_equal_to_the_target_passes(self):
        text = changed(self.healthy(), "collected = 768", "collected = 256")
        self.assertPasses(self.with_output(ENTROPY, text))

    def test_elapsed_time_wording_is_not_judged(self):
        for elapsed in (
            "less than 1 minute ago",
            "1 minute ago",
            "2 hours 5 minutes ago",
            "999 minutes ago",
        ):
            with self.subTest(elapsed=elapsed):
                text = changed(self.healthy(), "31 minutes ago", elapsed)
                self.assertPasses(self.with_output(ENTROPY, text))


def environment():
    return fixture("SYNTHETIC_show_environment_all_stack.txt")


def environment_line(start, new):
    """The healthy output with the one line that starts so replaced."""
    lines = environment().splitlines()
    found = [
        i for i, line in enumerate(lines) if " ".join(line.split()).startswith(start)
    ]
    assert len(found) == 1, start
    lines[found[0]] = new
    return "\n".join(lines) + "\n"


class EnvironmentTests(HardwareCase):
    def assertOnly(self, output, finding):
        row = self.with_output(ENVIRONMENT, output)
        self.assertReview(row)
        self.assertEqual(row["Findings"], finding)

    def test_healthy_stack_passes_and_lists_facts(self):
        self.assertPasses(self.with_output(ENVIRONMENT, environment()))
        facts = self.facts()
        self.assertEqual(sum(f.startswith("Power supply ") for f in facts), 4)
        self.assertEqual(sum(f.startswith("Fan ") for f in facts), 6)
        self.assertEqual(sum(f.startswith("Temperature ") for f in facts), 6)

    def test_bad_power_supply_values_name_member_and_slot(self):
        for values, words in (
            ("No Input Power  Bad   Bad   1100", "Status No Input Power, Sys Pwr Bad"),
            ("OK    Bad   Good   1100", "Sys Pwr Bad"),
            ("OK    Good  Bad    1100", "PoE Pwr Bad"),
            ("Bad   Good  Good   1100", "Status Bad"),
        ):
            with self.subTest(values=values):
                output = environment_line(
                    "2B ", f"2B  PWR-C1-350WAC-P FAKE0000004 {values}"
                )
                row = self.with_output(ENVIRONMENT, output)
                self.assertReview(row, f"Power supply 2B: {words}")
                self.assertNotIn("Power supply 2A", row["Findings"])

    def test_empty_slot_is_review(self):
        self.assertOnly(
            environment_line("2A ", "2A  Not Present"),
            "Power supply 2A: Not Present",
        )

    def test_unreadable_power_row_names_the_slot(self):
        for row in ("2B", "2B  PWR-C1-350WAC-P FAKE0000004 OK  Good", "2B  Unknown"):
            with self.subTest(row=row):
                self.assertOnly(
                    environment_line("2B ", row), "Power supply 2B: row not readable"
                )

    def test_member_missing_from_the_power_table(self):
        self.assertOnly(environment_line("2B ", ""), "Power supply 2B: not listed")
        lines = environment().splitlines()
        output = "\n".join(x for x in lines if not x.startswith(("2A", "2B")))
        row = self.with_output(ENVIRONMENT, output)
        self.assertReview(
            row, "Power supply 2A: not listed", "Power supply 2B: not listed"
        )

    def test_fan_that_is_not_ok_is_named(self):
        for state in ("NOT OK", "Faulty", "ok"):
            with self.subTest(state=state):
                self.assertOnly(
                    environment_line("2 2 ", f"  2  2  0  {state}  Front to Back"),
                    f"Fan 2/2: State {state}",
                )

    def test_member_missing_from_the_fan_table(self):
        lines = environment().splitlines()
        output = "\n".join(x for x in lines if not re.match(r"  2 +\d", x))
        self.assertOnly(output, f"{ENVIRONMENT}: no fan listed for switch 2")

    def test_temperature_that_is_not_green_is_named(self):
        for state in ("YELLOW", "RED", "NOT PRESENT"):
            with self.subTest(state=state):
                self.assertOnly(
                    environment_line(
                        "SYSTEM OUTLET 2",
                        f" SYSTEM OUTLET  2  {state}  99 Celsius  0 - 125",
                    ),
                    f"Temperature 2 OUTLET: State {state}",
                )

    def test_member_without_temperature_sensors(self):
        lines = environment().splitlines()
        output = "\n".join(x for x in lines if not re.match(r" SYSTEM \S+ +2 ", x))
        self.assertOnly(
            output,
            f"{ENVIRONMENT}: no SYSTEM INLET, OUTLET, HOTSPOT temperature sensor "
            "for switch 2",
        )

    def test_each_required_temperature_sensor_that_is_missing_is_named(self):
        for number in (1, 2):
            for name in ("INLET", "OUTLET", "HOTSPOT"):
                with self.subTest(number=number, name=name):
                    self.assertOnly(
                        environment_line(f"SYSTEM {name} {number}", ""),
                        f"{ENVIRONMENT}: no SYSTEM {name} temperature sensor "
                        f"for switch {number}",
                    )

    def test_damaged_system_sensor_row_is_review(self):
        message = "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Configured from console"
        row = "SYSTEM OUTLET  2  RED  99 Celsius  0 - 125"
        for label, damaged in (
            ("split by a log message", f" S{message}\n{row[1:]}"),
            ("pager", f" --More-- {row}"),
            ("stray text", f" x {row}"),
        ):
            with self.subTest(label=label):
                found = self.with_output(
                    ENVIRONMENT, environment_line("SYSTEM OUTLET 2", damaged)
                )
                self.assertReview(
                    found,
                    f"{ENVIRONMENT}: temperature sensors not readable",
                    f"{ENVIRONMENT}: no SYSTEM OUTLET temperature sensor for switch 2",
                )
                self.assertIn("Temperatures: Unknown", self.facts())

    def test_unrecognised_line_in_the_sensor_list_is_review(self):
        # Every required sensor is still there, so only the line is wrong.
        for line in (
            " x SYSTEM OUTLET  2  RED  99 Celsius  0 - 125",
            "YSTEM OUTLET  2  RED  99 Celsius  0 - 125",
            " ASIC TEMP      2  RED  99 Celsius  0 - 125",
            " PS1 Vout       2  GOOD",
            " --More--",
        ):
            for before in ("PS1 Vout 1", "SYSTEM HOTSPOT 2"):
                with self.subTest(line=line, before=before):
                    lines = environment().splitlines()
                    place = next(
                        i
                        for i, x in enumerate(lines)
                        if " ".join(x.split()).startswith(before)
                    )
                    lines.insert(place, line)
                    self.assertOnly(
                        "\n".join(lines),
                        f"{ENVIRONMENT}: temperature sensors not readable",
                    )

    def test_known_lines_in_the_sensor_list_pass(self):
        message = "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Configured from console"
        heading = (
            "Sensor List: Environmental Monitoring\n"
            " Sensor  Location  State  Reading  Range(min-max)\n"
        )
        second = (
            f"{message}\n\n{heading}"
            " PS1 Vin        2  GOOD  120125 mV  90 - 264\n"
            " PS2 Vout       2  NOT PRESENT  0 mV  na\n"
            " PS1 Vout       2  GOOD  56000 mV  na"
        )
        self.assertPasses(
            self.with_output(ENVIRONMENT, environment_line("PS1 Vout 2", second))
        )

    def test_bad_power_supply_is_named_when_no_members_are_read(self):
        for values, words in (
            ("2B  Not Present", "Not Present"),
            ("2B  PWR-C1-350WAC-P FAKE0000004 Bad Good n/a 350", "Status Bad"),
            ("2B  Unknown", "row not readable"),
        ):
            with self.subTest(values=values):
                row = self.row_for(
                    show_switch="something unexpected\n",
                    show_environment_all=environment_line("2B ", values),
                )
                self.assertReview(
                    row, "Stack state unknown", f"Power supply 2B: {words}"
                )
                self.assertNotIn("Power supply 2A", row["Findings"])

    def test_ps_sensor_rows_are_not_judged(self):
        output = environment().replace("GOOD ", "NOT PRESENT ")
        self.assertNotEqual(output, environment())
        self.assertPasses(self.with_output(ENVIRONMENT, output))

    def test_unreadable_sections(self):
        text = environment()
        for label, output, section in (
            (
                "sensor header",
                changed(text, "Location        State", "Place  State"),
                "temperature sensors",
            ),
            (
                "fan header",
                changed(text, "Speed   State", "State   Speed"),
                "fan table",
            ),
            (
                "power header",
                changed(text, "Sys Pwr  PoE Pwr", "PoE Pwr  Sys Pwr"),
                "power supply table",
            ),
            (
                "cut temperature row",
                environment_line("SYSTEM HOTSPOT 2", " SYSTEM HOTSPOT  2  GRE"),
                "temperature sensors",
            ),
            (
                "cut fan row",
                environment_line("2 3 ", "  2       3      5440      OK"),
                "fan table",
            ),
            ("stray fan text", environment_line("2 3 ", "  2"), "fan table"),
        ):
            with self.subTest(label=label):
                row = self.with_output(ENVIRONMENT, output)
                self.assertReview(row, f"{ENVIRONMENT}: {section} not readable")

    def test_missing_or_garbled_output_is_review_for_every_section(self):
        for output in (None, "", "something unexpected\n", CLI_ERROR):
            with self.subTest(output=output):
                row = self.with_output(ENVIRONMENT, output)
                self.assertReview(
                    row,
                    f"{ENVIRONMENT}: power supply table not readable",
                    f"{ENVIRONMENT}: fan table not readable",
                    f"{ENVIRONMENT}: temperature sensors not readable",
                )
                for line in (
                    "Power supplies: Unknown",
                    "Fans: Unknown",
                    "Temperatures: Unknown",
                ):
                    self.assertIn(line, self.facts())

    def test_fault_after_a_blank_line_or_log_message_is_still_read(self):
        message = "*Dec 10 08:00:00.000: %SYS-5-CONFIG_I: Configured from console"
        for gap in ("", message):
            with self.subTest(gap=gap):
                output = environment_line(
                    "2 3 ", f"{gap}\n  2  3  0  NOT OK  Front to Back"
                )
                self.assertOnly(output, "Fan 2/3: State NOT OK")


class CounterTests(HardwareCase):
    """Interface error counters are collected but not judged."""

    def test_counter_output_gives_no_finding_or_note(self):
        table = "Port  Align-Err  FCS-Err  Rcv-Err\n"
        for label, output in (
            ("errors counted", f"{table}Gi1/0/2  7  12  3\n"),
            ("cut short", table),
            ("unrecognised", "something unexpected\n"),
        ):
            with self.subTest(label=label):
                self.assertPasses(self.with_output(COUNTERS, output))
                self.assertIn("  Notes: none\n", self.block("SW-1"))

    def test_the_command_still_has_to_be_collected(self):
        row = self.with_output(COUNTERS, None)
        self.assertReview(row)
        self.assertEqual(row["Findings"], f"Command missing: '{COUNTERS}'")


def squeezed(text):
    """Printed lines with single spaces, without blank lines."""
    return [" ".join(line.split()) for line in text.splitlines() if line.strip()]


class DefaultOutputTests(ReportCase):
    HIDDEN = "Notes not shown: {}. Run with --details to see them."

    def top(self):
        """The lines down to the headings of the table."""
        return [
            "CISCO UPGRADE PREFLIGHT SUMMARY",
            "=" * 100,
            f"Collection run: {NEW_RUN}",
            "Target version: 17.15.6",
            "SUMMARY (!! = REVIEW or NOT COLLECTED, .. = line above continued)",
            "Hostname Version Stack Boot Ring Status Findings",
            " ".join("-" * width for width in (26, 12, 11, 7, 7, 13, 8)),
        ]

    def bottom(self, analyzed, missing):
        path = self.base.resolve() / "outputs" / "preflight_summary.csv"
        return [
            f"Devices analyzed: {analyzed}",
            f"Not collected: {missing}",
            f"Report saved: {path}",
        ]

    def test_passing_switches_get_a_table_row_and_nothing_else(self):
        self.inventory("SW-1", "SW-2")
        self.collect("SW-1")
        self.collect("SW-2")
        self.report()
        row = "17.15.06 2/2 Ready INSTALL Full ON TARGET 0"
        self.assertEqual(
            squeezed(self.stdout),
            self.top() + [f"SW-1 {row}", f"SW-2 {row}"] + self.bottom(2, 0),
        )

    def test_only_switches_needing_attention_get_a_block(self):
        review = healthy_outputs()
        review[RING] = review[RING].replace("Full", "Half")
        self.inventory("SW-1", "SW-2", "SW-3")
        self.collect("SW-1")
        self.collect("SW-2", review)
        self.report()
        self.assertEqual(
            squeezed(self.stdout),
            self.top()
            + [
                "SW-1 17.15.06 2/2 Ready INSTALL Full ON TARGET 0",
                "!! SW-2 17.15.06 2/2 Ready INSTALL Half REVIEW 1",
                "!! SW-3 Unknown Unknown Unknown Unknown NOT COLLECTED 1",
                "FINDINGS",
                "!! SW-2: REVIEW",
                "- Stack ring configuration is Half",
                "!! SW-3: NOT COLLECTED",
                f"- No file in run {NEW_RUN}",
            ]
            + self.bottom(2, 1),
        )

    def test_every_finding_is_printed_in_full(self):
        names = [f"SW-{'abcdefghij' * 6}-{number}" for number in range(3)]
        (self.base / "devices.csv").write_text(
            "hostname,ip\n" + "".join(f"{name},192.0.2.10\n" for name in names),
            encoding="utf-8",
        )
        outputs = healthy_outputs() | {"show boot": "x\n", "show switch": "x\n"}
        self.collect(names[0], outputs)
        rows = self.report()
        found = self.stdout.split("\nFINDINGS\n", 1)[1]
        found = found.split("\nDevices analyzed:", 1)[0]
        # Compared without spaces, as a long name is broken to fit.
        expected = "".join(
            f"!!{name}:{rows[name]['Basic Status']}"
            + "".join(f"-{item}" for item in rows[name]["Findings"].split("; "))
            for name in names
        )
        self.assertEqual("".join(found.split()), "".join(expected.split()))
        for line in self.stdout.splitlines():
            if not line.startswith("Report saved: "):
                self.assertLessEqual(len(line), 100, line)

    def test_hidden_notes_are_mentioned_once(self):
        noted = healthy_outputs()
        noted["show file systems"] = fixture("show_file_systems_single.txt")
        review = noted | {RING: noted[RING].replace("Full", "Half")}
        self.inventory("SW-1", "SW-2")
        self.collect("SW-1", noted)
        self.collect("SW-2", review)
        rows = self.report()
        for row in rows.values():
            self.assertIn("Note: free space", row["Findings"])
        self.assertNotIn("Note: ", self.stdout)
        self.assertNotIn("free space checked", self.stdout)
        lines = self.stdout.splitlines()
        self.assertEqual(
            [line for line in lines if "--details" in line], [self.HIDDEN.format(2)]
        )

        done = self.run_report("--details")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.count("- Note: free space"), 2)
        self.assertNotIn("Notes not shown", done.stdout)

    def test_missing_devices_csv_warning_is_still_printed(self):
        self.collect("SW-1")
        self.report()
        warning = self.stdout.index("WARNING: devices.csv not found")
        self.assertLess(warning, self.stdout.index("\nSUMMARY"))
        self.assertIn("- devices.csv not found", self.stdout)

    def test_details_does_not_change_the_csv_or_exit_code(self):
        review = healthy_outputs()
        review["show file systems"] = fixture("show_file_systems_single.txt")
        review[RING] = review[RING].replace("Full", "Half")
        self.inventory("SW-1", "SW-2")
        self.collect("SW-1", review)
        summary = self.base / "outputs" / "preflight_summary.csv"
        written = []
        for arguments in ((), ("--details",)):
            done = self.run_report(*arguments)
            self.assertEqual(done.returncode, 0, done.stderr)
            written.append(summary.read_bytes())
        self.assertEqual(written[0], written[1])


class ArgumentTests(ReportCase):
    def old_report(self):
        self.assertEqual(self.row_for()["Basic Status"], "ON TARGET")
        summary = self.base / "outputs" / "preflight_summary.csv"
        summary.write_bytes(b"old report")
        return summary

    def test_help_describes_details_and_keeps_the_old_report(self):
        summary = self.old_report()
        done = self.run_report("--help")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("usage: ", done.stdout)
        self.assertIn("--details", done.stdout)
        self.assertNotIn("SUMMARY (", done.stdout)
        self.assertEqual(summary.read_bytes(), b"old report")

    def test_unknown_argument_is_an_error_and_keeps_the_old_report(self):
        summary = self.old_report()
        done = self.run_report("--detail-typo")
        self.assertEqual(done.returncode, 2, done.stdout)
        self.assertIn("unrecognized arguments", done.stderr)
        self.assertEqual(done.stdout, "")
        self.assertEqual(summary.read_bytes(), b"old report")


if __name__ == "__main__":
    unittest.main()
