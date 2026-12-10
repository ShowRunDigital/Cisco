import contextlib
import csv
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
SCRIPT = TESTS.parent / "compare_runs.py"

sys.path.insert(0, str(TESTS.parent))

import compare_runs

BEFORE = "20261201_080000"
AFTER = "20261202_080000"
REPORT = "upgrade_comparison.csv"
SWITCH = "SW-EXAMPLE-01"


def fixture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


def healthy():
    return {
        "show version": fixture("SYNTHETIC_show_version_install_stack.txt"),
        "show inventory": fixture("show_inventory_c9300.txt"),
        "show switch": fixture("show_switch_healthy.txt"),
        "show platform": fixture("show_platform.txt"),
        "show ip interface brief": fixture("SYNTHETIC_show_ip_interface_brief.txt"),
    }


def changed(command, old, new):
    """Healthy sections with one piece of one section replaced."""
    sections = healthy()
    assert old in sections[command], f"{old!r} is not in {command}"
    sections[command] = sections[command].replace(old, new)
    return sections


def collected(sections):
    """The same layout upgrade_preflight.py writes."""
    bar = "=" * 60
    return "".join(
        f"\n{bar}\nCOMMAND: {command}\n{bar}\n{output}\n"
        for command, output in sections.items()
    )


def snapshot(folder):
    return {
        str(path.relative_to(folder)): path.read_bytes() if path.is_file() else None
        for path in sorted(folder.rglob("*"))
    }


class CompareCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.before = self.root / "outputs" / BEFORE
        self.after = self.root / "outputs" / AFTER
        self.before.mkdir(parents=True)
        self.after.mkdir()
        self.devices = self.root / "devices.csv"
        self.list_devices(SWITCH)

    def list_devices(self, *names):
        rows = "".join(f"{name},192.0.2.10,cisco_ios\n" for name in names)
        self.devices.write_text("hostname,ip,device_type\n" + rows, encoding="utf-8")

    def save(self, folder, sections, name=SWITCH):
        (folder / f"{name}.txt").write_text(collected(sections), encoding="utf-8")

    def run_main(self, *extra, folders=True):
        arguments = ["--devices", str(self.devices)]
        if folders:
            arguments += ["--before", str(self.before), "--after", str(self.after)]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = compare_runs.main(arguments + list(extra))
            except SystemExit as stop:
                code = stop.code
        return code, out.getvalue(), err.getvalue()

    def rows(self):
        with (self.after / REPORT).open(newline="", encoding="utf-8-sig") as f:
            return {row["Hostname"]: row for row in csv.DictReader(f)}

    def compare(self, before=None, after=None):
        self.save(self.before, before or healthy())
        self.save(self.after, after or healthy())
        code, _, err = self.run_main()
        self.assertEqual(err, "")
        return code, self.rows()[SWITCH]

    def assert_review(self, text, before=None, after=None):
        code, row = self.compare(before, after)
        self.assertEqual(code, 1, row)
        self.assertEqual(row["Result"], "REVIEW")
        self.assertIn(text, row["Findings"])

    def assert_clean(self, before=None, after=None):
        code, row = self.compare(before, after)
        self.assertEqual(row["Findings"], "")
        self.assertEqual(row["Result"], "NOTHING WORSE")
        self.assertEqual(code, 0)
        return row


class CleanRuns(CompareCase):
    def test_identical_runs_are_clean(self):
        row = self.assert_clean()
        self.assertEqual(row["Before Version"], "17.15.6")
        self.assertEqual(row["After Version"], "17.15.6")

    def test_module_state_is_reported_as_not_checked(self):
        row = self.assert_clean()
        self.assertIn("module state not checked", row["Notes"])

    def test_version_change_alone_is_not_worse(self):
        old = healthy()
        old["show version"] = old["show version"].replace("17.15.06", "17.12.04")
        old["show version"] = old["show version"].replace("17.15.6", "17.12.4")
        row = self.assert_clean(before=old)
        self.assertIn("Version changed: 17.12.4 -> 17.15.6", row["Notes"])

    def test_interface_that_comes_up_is_not_worse(self):
        before = changed(
            "show ip interface brief",
            "unset  up                    up",
            "unset  down                  down",
        )
        self.assert_clean(before=before)

    def test_member_not_ready_in_both_runs_is_not_worse(self):
        sections = healthy()
        sections["show switch"] += "\n 3       Member   0000.0000.0000     0      "
        sections["show switch"] += "        Provisioned\n"
        row = self.assert_clean(before=sections, after=sections)
        self.assertIn("3 (Provisioned)", row["Notes"])

    def test_windows_line_endings(self):
        for folder in (self.before, self.after):
            text = collected(healthy()).replace("\n", "\r\n")
            (folder / f"{SWITCH}.txt").write_bytes(text.encode("utf-8"))
        self.assertEqual(self.run_main()[0], 0)


class Regressions(CompareCase):
    def test_stack_member_lost(self):
        after = healthy()
        lines = after["show switch"].splitlines()
        after["show switch"] = "\n".join(
            line for line in lines if not line.startswith(" 2 ")
        )
        after["show version"] = "\n".join(
            line
            for line in after["show version"].splitlines()
            if not line.startswith("     2 ")
        )
        self.assert_review("Stack member lost: 2", after=after)

    def test_stack_member_no_longer_ready(self):
        after = changed("show switch", "V02     Ready  ", "V02     V-Mismatch")
        self.assert_review("Stack member 2: Ready -> V-Mismatch", after=after)

    def test_new_stack_member_that_is_not_ready(self):
        after = healthy()
        after["show switch"] += "\n 3       Member   0000.5e00.5311     1      "
        after["show switch"] += "V02     Removed\n"
        self.assert_review("Stack member 3: absent -> Removed", after=after)

    def test_interface_no_longer_up(self):
        after = changed(
            "show ip interface brief",
            "unset  up                    up",
            "unset  down                  down",
        )
        self.assert_review(
            "Interface GigabitEthernet1/0/1: up/up -> down/down", after=after
        )

    def test_interface_protocol_no_longer_up(self):
        after = changed(
            "show ip interface brief",
            "unset  up                    up",
            "unset  up                    down",
        )
        self.assert_review(
            "Interface GigabitEthernet1/0/1: up/up -> up/down", after=after
        )

    def test_interface_that_was_up_is_gone(self):
        after = changed("show ip interface brief", "GigabitEthernet1/0/1", "Vlan2")
        self.assert_review(
            "Interface GigabitEthernet1/0/1: up/up -> absent", after=after
        )

    def test_platform_row_lost(self):
        after = healthy()
        after["show platform"] = "\n".join(
            line
            for line in after["show platform"].splitlines()
            if not line.startswith(" 2 ")
        )
        self.assert_review("show platform: switch 2 lost", after=after)

    def test_platform_serial_changed(self):
        after = changed("show platform", "SER00000009", "SER00000099")
        self.assert_review("show platform: switch 2", after=after)

    def test_inventory_serial_changed(self):
        after = changed("show inventory", "SN: SER00000013", "SN: SER00000099")
        self.assert_review("SER00000099", after=after)

    def test_inventory_part_changed(self):
        after = changed("show inventory", "PWR-C1-350WAC-P ", "PWR-C1-715WAC-P ")
        self.assert_review("PWR-C1-715WAC-P", after=after)

    def test_inventory_entry_removed(self):
        entry = (
            'NAME: "Switch 2 FRU Uplink Module 1", DESCR: "8x10G Uplink Module"\n'
            "PID: C9300-NM-8X       , VID: V02  , SN: SER00000017\n"
        )
        after = changed("show inventory", entry, "")
        self.assert_review(
            "Inventory removed: Switch 2 FRU Uplink Module 1", after=after
        )

    def test_inventory_entry_added(self):
        after = healthy()
        after["show inventory"] += (
            '\n\nNAME: "Extra", DESCR: "Extra"\nPID: X , VID: V01 , SN: SER00000099\n'
        )
        self.assert_review("Inventory added: Extra", after=after)

    def test_members_on_different_versions_after(self):
        after = healthy()
        after["show version"] = fixture("SYNTHETIC_show_version_mixed_versions.txt")
        self.assert_review("different versions", after=after)


class Unreadable(CompareCase):
    def test_each_section_missing_empty_or_rejected(self):
        for command in healthy():
            for label, output in (
                ("missing", None),
                ("empty", "  \n"),
                ("CLI error", "% Invalid input detected at '^' marker."),
                ("not readable", "something unexpected"),
            ):
                for side in ("before", "after"):
                    with self.subTest(command=command, label=label, side=side):
                        sections = healthy()
                        if output is None:
                            del sections[command]
                        else:
                            sections[command] = output
                        self.assert_review(
                            f"{side}: {command}: {label}", **{side: sections}
                        )

    def test_same_unreadable_output_in_both_runs_is_not_unchanged(self):
        for command in healthy():
            with self.subTest(command=command):
                sections = healthy()
                sections[command] = "something unexpected"
                self.assert_review("not readable", sections, sections)

    def test_extra_line_in_a_table_is_not_readable(self):
        for command in (
            "show inventory",
            "show switch",
            "show platform",
            "show ip interface brief",
        ):
            with self.subTest(command=command):
                after = healthy()
                after[command] += "\n--More--"
                self.assert_review(f"after: {command}: not readable", after=after)

    def test_table_header_without_rows(self):
        for command, keep in (
            ("show switch", 5),
            ("show platform", 2),
            ("show ip interface brief", 1),
        ):
            with self.subTest(command=command):
                after = healthy()
                after[command] = "\n".join(after[command].splitlines()[:keep])
                self.assert_review(f"after: {command}: not readable", after=after)

    def test_unreadable_stack_row(self):
        after = changed("show switch", "0000.5e00.5305", "garbled")
        self.assert_review("after: show switch: not readable", after=after)

    def test_version_table_cut_short(self):
        after = healthy()
        after["show version"] = "\n".join(
            line
            for line in after["show version"].splitlines()
            if not line.startswith("     2 ")
        )
        self.assert_review("does not match show switch", after=after)

    def test_version_that_is_not_a_number(self):
        after = healthy()
        after["show version"] = fixture("show_version_c9300_bundle.txt")
        self.assert_review("after: show version: not readable", after=after)

    def test_section_that_appears_twice(self):
        self.save(self.before, healthy())
        text = collected(healthy())
        text += collected({"show switch": healthy()["show switch"]})
        (self.after / f"{SWITCH}.txt").write_text(text, encoding="utf-8")
        code = self.run_main()[0]
        self.assertEqual(code, 1)
        self.assertIn("show switch: appears twice", self.rows()[SWITCH]["Findings"])

    def test_file_that_is_not_utf8(self):
        self.save(self.before, healthy())
        (self.after / f"{SWITCH}.txt").write_bytes(b"\xff\xfe\x00")
        self.assertEqual(self.run_main()[0], 1)
        self.assertIn("after: file not readable", self.rows()[SWITCH]["Findings"])


class Switches(CompareCase):
    def test_switch_missing_from_one_run(self):
        for side, folder in (("before", self.after), ("after", self.before)):
            with self.subTest(missing=side):
                self.list_devices(SWITCH, "SW-EXAMPLE-02")
                self.save(self.before, healthy())
                self.save(self.after, healthy())
                self.save(folder, healthy(), "SW-EXAMPLE-02")
                self.assertEqual(self.run_main()[0], 1)
                row = self.rows()["SW-EXAMPLE-02"]
                self.assertEqual(row["Result"], "REVIEW")
                self.assertIn(f"Not in the {side} run", row["Findings"])
                (folder / "SW-EXAMPLE-02.txt").unlink()

    def test_switch_missing_from_both_runs(self):
        self.list_devices(SWITCH, "SW-EXAMPLE-02")
        self.save(self.before, healthy())
        self.save(self.after, healthy())
        self.assertEqual(self.run_main()[0], 1)
        findings = self.rows()["SW-EXAMPLE-02"]["Findings"]
        self.assertIn("Not in the before run", findings)
        self.assertIn("Not in the after run", findings)

    def test_without_devices_csv_nothing_passes(self):
        self.devices.unlink()
        self.assert_review("devices.csv not found or has no hostnames")

    def test_switch_not_listed(self):
        self.list_devices("SW-EXAMPLE-02")
        self.assert_review("Not listed in devices.csv")

    def test_names_that_share_one_file(self):
        self.list_devices(SWITCH, SWITCH.lower())
        self.assert_review("share one output file")


class Arguments(CompareCase):
    def setUp(self):
        super().setUp()
        self.save(self.before, healthy())
        self.save(self.after, healthy())

    def assert_usage_error(self, *arguments):
        state = snapshot(self.root)
        code, out, err = self.run_main(*arguments, folders=False)
        self.assertEqual(code, 2, out + err)
        self.assertIn("error", err)
        self.assertEqual(snapshot(self.root), state)

    def test_only_one_folder(self):
        self.assert_usage_error("--before", str(self.before))
        self.assert_usage_error("--after", str(self.after))

    def test_folder_that_does_not_exist(self):
        self.assert_usage_error(
            "--before", str(self.root / "none"), "--after", str(self.after)
        )

    def test_same_folder_twice(self):
        self.assert_usage_error("--before", str(self.after), "--after", str(self.after))

    def test_unknown_option(self):
        self.assert_usage_error("--nope")

    def test_dry_run_writes_nothing(self):
        (self.after / REPORT).write_text("old", encoding="utf-8")
        state = snapshot(self.root)
        code, out, _ = self.run_main("--dry-run")
        self.assertEqual(code, 0)
        self.assertIn("Dry run: would write", out)
        self.assertEqual(snapshot(self.root), state)

    def test_second_run_gives_the_same_files(self):
        self.run_main()
        state = snapshot(self.root)
        self.assertEqual(self.run_main()[0], 0)
        self.assertEqual(snapshot(self.root), state)

    def test_report_that_cannot_be_written(self):
        (self.after / REPORT).mkdir()
        code, _, err = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("ERROR", err)


class DefaultFolders(CompareCase):
    """Runs a copy of the script, so its own outputs/ is a temp folder."""

    def run_copy(self):
        script = self.root / "compare_runs.py"
        shutil.copyfile(SCRIPT, script)
        return subprocess.run(
            [sys.executable, "-B", str(script)],
            capture_output=True,
            check=False,
            text=True,
            timeout=60,
        )

    def test_two_latest_run_folders_by_name(self):
        older = self.root / "outputs" / "20261101_080000"
        older.mkdir()
        (self.root / "outputs" / "zzz_not_a_run").mkdir()
        self.save(self.before, healthy())
        self.save(self.after, healthy())
        result = self.run_copy()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(f"Before: {BEFORE}", result.stdout)
        self.assertIn(f"After:  {AFTER}", result.stdout)
        self.assertTrue((self.after / REPORT).is_file())

    def test_fewer_than_two_runs(self):
        self.after.rmdir()
        result = self.run_copy()
        self.assertEqual(result.returncode, 2)
        self.assertIn("two run folders", result.stderr)


if __name__ == "__main__":
    unittest.main()
