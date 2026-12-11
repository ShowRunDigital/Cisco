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
        "show switch stack-ports summary": fixture(
            "SYNTHETIC_show_switch_stack_ports_summary.txt"
        ),
        "show switch neighbors": fixture("SYNTHETIC_show_switch_neighbors.txt"),
        "show switch stack-ring speed": fixture(
            "SYNTHETIC_show_switch_stack_ring_speed.txt"
        ),
        # The capture is from another release, so its Sw Ver is
        # changed to agree with show version.
        "show platform": fixture("show_platform.txt").replace("16.12.4", "17.15.6"),
        "show ip interface brief": fixture("SYNTHETIC_show_ip_interface_brief.txt"),
    }


def previous():
    """The same switch on the release it ran before the upgrade."""
    sections = healthy()
    for command in ("show version", "show platform"):
        for new, old in (("17.15.06", "17.12.04"), ("17.15.6", "17.12.4")):
            sections[command] = sections[command].replace(new, old)
    return sections


def changed(command, old, new, sections=None):
    """Healthy sections with one piece of one section replaced."""
    sections = sections or healthy()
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
        rows = "".join(
            f"{name},192.0.2.{number},cisco_ios\n"
            for number, name in enumerate(names, 10)
        )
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
        self.save(self.before, before or previous())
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
    def test_identical_runs_need_review(self):
        self.assert_review("Version not higher", healthy(), healthy())
        row = self.rows()[SWITCH]
        self.assertEqual(row["Before Version"], "17.15.6")
        self.assertEqual(row["After Version"], "17.15.6")

    def test_module_state_is_reported_as_not_checked(self):
        row = self.assert_clean()
        self.assertIn("module state not checked", row["Notes"])

    def test_version_change_alone_is_not_worse(self):
        row = self.assert_clean()
        self.assertIn("Version changed: 17.12.4 -> 17.15.6", row["Notes"])

    def test_interface_that_comes_up_is_not_worse(self):
        before = changed(
            "show ip interface brief",
            "unset  up                    up",
            "unset  down                  down",
            previous(),
        )
        self.assert_clean(before=before)

    def test_member_not_ready_in_both_runs_is_not_worse(self):
        runs = previous(), healthy()
        for sections in runs:
            sections["show switch"] += "\n 3       Member   0000.0000.0000     0      "
            sections["show switch"] += "        Provisioned\n"
        row = self.assert_clean(*runs)
        self.assertIn("3 (Provisioned)", row["Notes"])

    def test_windows_line_endings(self):
        for folder, sections in ((self.before, previous()), (self.after, healthy())):
            text = collected(sections).replace("\n", "\r\n")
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

    def test_platform_model_changed(self):
        after = changed(
            "show platform",
            "C9300-48P             SER00000009",
            "C9300-48T             SER00000009",
        )
        self.assert_review(
            "show platform: switch 2: C9300-48P SER00000009 -> C9300-48T SER00000009",
            after=after,
        )

    def test_interface_half_up_gets_worse(self):
        for old in ("up                    down", "down                  up"):
            with self.subTest(before=old):
                before = changed(
                    "show ip interface brief",
                    "unset  up                    up",
                    "unset  " + old,
                    previous(),
                )
                after = changed(
                    "show ip interface brief",
                    "unset  up                    up",
                    "unset  down                  down",
                )
                was = "/".join(old.split())
                self.assert_review(
                    f"Interface GigabitEthernet1/0/1: {was} -> down/down", before, after
                )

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
                        sections = previous() if side == "before" else healthy()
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


def without(sections, command, start):
    """Drops the lines of one section that begin with start."""
    sections[command] = "\n".join(
        line for line in sections[command].splitlines() if not line.startswith(start)
    )
    return sections


def with_state(sections, state):
    """show platform with the capture that has a state table."""
    output = fixture("show_platform_c9300_state.txt")
    version = "17.12.4" if "17.12.4" in sections["show platform"] else "17.15.6"
    output = output.replace("2021-03-03_18.", version)
    sections["show platform"] = output.replace("Initializing", state)
    return sections


class RunOrder(CompareCase):
    def setUp(self):
        super().setUp()
        self.save(self.before, previous())
        self.save(self.after, healthy())

    def assert_refused(self, before, after, text):
        state = snapshot(self.root)
        code, out, err = self.run_main(
            "--before", str(before), "--after", str(after), folders=False
        )
        self.assertEqual(code, 2, out + err)
        self.assertIn(text, err)
        self.assertEqual(snapshot(self.root), state)

    def test_swapped_folders(self):
        self.assert_refused(self.after, self.before, "must be older")

    def test_folder_name_that_gives_no_time(self):
        other = self.root / "outputs" / "post"
        other.mkdir()
        self.assert_refused(self.before, other, "must be older")
        self.assert_refused(other, self.after, "must be older")

    def test_same_run_name_in_two_places(self):
        other = self.root / "copy" / BEFORE
        other.mkdir(parents=True)
        self.assert_refused(self.before, other, "must be older")

    def test_link_name_does_not_set_the_order(self):
        # The link's own name is older than both runs; the folder
        # it points to is the after run.
        link = self.root / "outputs" / "20261130_080000"
        try:
            link.symlink_to(self.after, target_is_directory=True)
        except (OSError, NotImplementedError) as problem:
            # Windows needs a privilege or Developer Mode for links.
            self.skipTest(f"cannot create a link here: {problem}")
        self.assert_refused(link, self.before, "must be older")

    def test_same_folder_in_another_letter_case(self):
        other = self.root / "OUTPUTS" / BEFORE
        # Only a file system that ignores case finds this folder.
        text = "same folder" if other.is_dir() else "not a folder"
        self.assert_refused(self.before, other, text)


class NoUpgrade(CompareCase):
    def test_version_lower_after(self):
        self.assert_review(
            "Version not higher after: 17.15.6 -> 17.12.4", healthy(), previous()
        )

    def test_one_member_already_on_the_new_version_before(self):
        before = previous()
        before["show version"] = before["show version"].replace(
            "41    C9300-24P          17.12.04", "41    C9300-24P          17.15.06", 1
        )
        self.assert_review("Version not higher", before=before)

    def test_lowest_member_after_counts(self):
        after = healthy()
        after["show version"] = fixture("SYNTHETIC_show_version_mixed_versions.txt")
        self.assert_review(
            "Version not higher after: 17.12.4 -> 17.12.4 and 17.15.6", after=after
        )


def release(padded, plain):
    """Healthy sections on another release, as 17.09.04 and 17.9.4."""
    sections = healthy()
    for command in ("show version", "show platform"):
        for new, old in (("17.15.06", padded), ("17.15.6", plain)):
            sections[command] = sections[command].replace(new, old)
    return sections


class VersionOrder(CompareCase):
    def test_numbers_compare_as_numbers(self):
        row = self.assert_clean(
            release("17.09.04", "17.9.4"), release("17.12.04", "17.12.4")
        )
        self.assertIn("Version changed: 17.9.4 -> 17.12.4", row["Notes"])

    def test_downgrade_with_fewer_digits(self):
        self.assert_review(
            "Version not higher after: 17.12.4 -> 17.9.4",
            release("17.12.04", "17.12.4"),
            release("17.09.04", "17.9.4"),
        )

    def test_rebuild_letter_is_higher(self):
        self.assert_clean(healthy(), release("17.15.06a", "17.15.6a"))

    def test_rebuild_letter_removed_is_not_higher(self):
        self.assert_review(
            "Version not higher after: 17.15.6a -> 17.15.6",
            release("17.15.06a", "17.15.6a"),
            healthy(),
        )

    def test_later_rebuild_letter_is_higher(self):
        row = self.assert_clean(
            release("17.12.06a", "17.12.6a"), release("17.12.06b", "17.12.6b")
        )
        self.assertIn("Version changed: 17.12.6a -> 17.12.6b", row["Notes"])

    def test_earlier_rebuild_letter_is_not_higher(self):
        self.assert_review(
            "Version not higher after: 17.12.6b -> 17.12.6a",
            release("17.12.06b", "17.12.6b"),
            release("17.12.06a", "17.12.6a"),
        )


class BootMode(CompareCase):
    def test_install_to_bundle(self):
        after = changed("show version", "INSTALL", "BUNDLE")
        self.assert_review("Boot mode switch 2: INSTALL -> BUNDLE", after=after)

    def test_new_member_in_bundle(self):
        after = changed(
            "show version",
            "     2 41    C9300-24P          17.15.06          CAT9K_IOSXE           INSTALL",
            "     2 41    C9300-24P          17.15.06          CAT9K_IOSXE           INSTALL\n"
            "     3 41    C9300-24P          17.15.06          CAT9K_IOSXE           BUNDLE",
        )
        after["show switch"] += (
            "\n 3       Member   0000.5e00.5311     1      V02     Ready\n"
        )
        self.assert_review("Boot mode switch 3: absent -> BUNDLE", after=after)

    def test_bundle_in_both_runs_is_noted(self):
        before = changed("show version", "INSTALL", "BUNDLE", previous())
        row = self.assert_clean(before, changed("show version", "INSTALL", "BUNDLE"))
        self.assertIn("BUNDLE mode in both runs", row["Notes"])


class UnknownWords(CompareCase):
    def test_stack_state_in_both_runs(self):
        runs = [
            changed("show switch", "V02     Ready  ", "V02     Rea", sections)
            for sections in (previous(), healthy())
        ]
        self.assert_review("state not recognized: Rea", *runs)

    def test_interface_words_in_both_runs(self):
        for new in ("u                     up", "up                    u"):
            with self.subTest(words=new):
                runs = [
                    changed(
                        "show ip interface brief",
                        "unset  up                    up",
                        "unset  " + new,
                        sections,
                    )
                    for sections in (previous(), healthy())
                ]
                self.assert_review("status not recognized", *runs)

    def test_administratively_down_is_known(self):
        runs = [
            changed(
                "show ip interface brief",
                "unset  up                    up",
                "unset  administratively down down",
                sections,
            )
            for sections in (previous(), healthy())
        ]
        self.assert_clean(*runs)

    def test_platform_state(self):
        runs = [with_state(s, "Rea") for s in (previous(), healthy())]
        self.assert_review("state not recognized: Rea", *runs)


class CutShortBefore(CompareCase):
    def test_interface_list(self):
        before = without(previous(), "show ip interface brief", "GigabitEthernet")
        after = changed(
            "show ip interface brief",
            "unset  up                    up",
            "unset  down                  down",
        )
        self.assert_review(
            "Interface GigabitEthernet1/0/1: absent -> down/down", before, after
        )

    def test_platform_table(self):
        before = without(previous(), "show platform", " 2 ")
        self.assert_review("show platform: switch 2 added", before=before)

    def test_stack_table(self):
        before = without(previous(), "show switch", " 2 ")
        self.assert_review("Stack member 2: absent -> Ready", before=before)


class PlatformVersion(CompareCase):
    def test_sw_ver_that_disagrees_with_show_version(self):
        for side, sections in (("before", previous()), ("after", healthy())):
            with self.subTest(side=side):
                row = sections["show platform"].splitlines()[-1]
                other = row.rsplit(None, 1)[0] + "  16.12.4"
                sections["show platform"] = sections["show platform"].replace(
                    row, other
                )
                self.assert_review(
                    f"{side}: show platform: switch 2 Sw Ver 16.12.4 does not match",
                    **{side: sections},
                )

    def test_sw_ver_is_checked_against_its_own_member(self):
        after = healthy()
        after["show version"] = fixture("SYNTHETIC_show_version_mixed_versions.txt")
        # Switch 1 runs 17.15.6 and switch 2 17.12.4; show platform
        # swaps them, so each Sw Ver is in the stack but not its own.
        after = changed(
            "show platform",
            "V03           17.15.6\n 2",
            "V03           17.12.4\n 2",
            after,
        )
        _, row = self.compare(after=after)
        for number, shown in (("1", "17.12.4"), ("2", "17.15.6")):
            self.assertIn(
                f"after: show platform: switch {number} Sw Ver {shown} does not match",
                row["Findings"],
            )


class PlatformState(CompareCase):
    def runs(self, old, new):
        return with_state(previous(), old), with_state(healthy(), new)

    def test_ready_in_both_runs(self):
        row = self.assert_clean(*self.runs("Ready", "Ready"))
        self.assertIn("module state not checked", row["Notes"])

    def test_ready_then_not_ready(self):
        self.assert_review(
            "show platform: switch 1 state: Ready -> Initializing",
            *self.runs("Ready", "Initializing"),
        )

    def test_state_table_gone_after(self):
        after = healthy()
        after["show platform"] = "\n".join(
            with_state(healthy(), "Ready")["show platform"].splitlines()[:3]
        )
        self.assert_review(
            "show platform: switch 1 state: Ready -> not shown",
            with_state(previous(), "Ready"),
            after,
        )

    def test_state_table_gone_after_a_state_that_was_not_ready(self):
        after = healthy()
        after["show platform"] = "\n".join(
            with_state(healthy(), "Ready")["show platform"].splitlines()[:3]
        )
        self.assert_review(
            "show platform: switch 1 state: Initializing -> not shown",
            with_state(previous(), "Initializing"),
            after,
        )

    def test_not_ready_in_both_runs_is_noted(self):
        row = self.assert_clean(*self.runs("Initializing", "Initializing"))
        self.assertIn("1 (Initializing)", row["Notes"])

    def test_capture_as_collected_is_readable(self):
        after = healthy()
        after["show platform"] = fixture("show_platform_c9300_state.txt")
        code, row = self.compare(after=after)
        self.assertEqual(code, 1)
        self.assertNotIn("not readable", row["Findings"])
        self.assertIn("Sw Ver 2021-03-03_18. does not match", row["Findings"])

    def test_state_table_that_is_cut_short_or_does_not_fit(self):
        complete = with_state(healthy(), "Ready")["show platform"].rstrip("\n")
        lines = complete.splitlines()
        for label, output in (
            ("no state rows", "\n".join(lines[:-1])),
            ("no state header", "\n".join(lines[:4])),
            ("no rows in either table", "\n".join(lines[:2] + lines[3:8])),
            ("another switch", complete.replace("*1 ", "*2 ")),
            ("extra line", complete + "\n--More--"),
            ("other columns", complete.replace("Priority      State", "State")),
        ):
            with self.subTest(label):
                after = healthy()
                after["show platform"] = output
                self.assert_review("after: show platform: not readable", after=after)


class OtherRules(CompareCase):
    def test_row_that_appears_twice(self):
        after = healthy()
        after["show switch"] += "\n" + after["show switch"].splitlines()[-1]
        self.assert_review("after: show switch: not readable", after=after)

    def test_version_table_without_rows(self):
        after = healthy()
        for start in ("*    1 ", "     2 "):
            without(after, "show version", start)
        self.assert_review("after: show version: not readable", after=after)

    def test_text_above_a_table_header(self):
        for command in ("show platform", "show ip interface brief"):
            with self.subTest(command=command):
                after = healthy()
                after[command] = "something unexpected\n" + after[command]
                self.assert_review(f"after: {command}: not readable", after=after)

    def test_inventory_name_that_appears_twice(self):
        after = healthy()
        after["show inventory"] += (
            '\n\nNAME: "Switch 1", DESCR: "C9300-24T"\n'
            "PID: C9300-24T         , VID: V03  , SN: SER00000010\n"
        )
        self.assert_review("after: show inventory: not readable", after=after)

    def test_parser_given_no_output(self):
        # get_section never passes empty output on; each parser
        # still refuses it on its own.
        for command, parser in compare_runs.PARSERS.items():
            with (
                self.subTest(command=command),
                self.assertRaises(compare_runs.Unreadable),
            ):
                parser(" \n")

    def test_byte_order_mark(self):
        for folder, sections in ((self.before, previous()), (self.after, healthy())):
            text = collected(sections).lstrip("\n")
            (folder / f"{SWITCH}.txt").write_text(text, encoding="utf-8-sig")
        self.assertEqual(self.run_main()[0], 0, self.rows()[SWITCH])

    def test_version_table_row_that_is_not_a_member(self):
        after = without(healthy(), "show switch", " 2 ")
        self.assert_review("after: version table does not match", after=after)

    def test_interface_status_alone_no_longer_up(self):
        after = changed(
            "show ip interface brief",
            "unset  up                    up",
            "unset  down                  up",
        )
        self.assert_review(
            "Interface GigabitEthernet1/0/1: up/up -> down/up", after=after
        )

    def test_interface_that_was_not_up_is_gone(self):
        before = previous()
        before["show ip interface brief"] = (
            before["show ip interface brief"].rstrip("\n")
            + "\nGigabitEthernet1/0/2   unassigned      YES unset  down  down\n"
        )
        self.assert_clean(before=before)

    def test_failed_run_leaves_no_old_report(self):
        self.save(self.before, previous())
        self.save(self.after, healthy())
        (self.after / REPORT).write_text("old", encoding="utf-8")
        self.devices.write_bytes(b"\xff\xfe\x00")
        code, _, err = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("ERROR", err)
        self.assertFalse((self.after / REPORT).exists())

    def test_no_switches_at_all(self):
        self.list_devices()
        code, out, _ = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("Switches compared: 0", out)

    def test_summary_says_what_a_clean_result_covers(self):
        self.save(self.before, previous())
        self.save(self.after, healthy())
        code, out, _ = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn("nothing worse only in what was checked", out)


OTHER = "SW-EXAMPLE-02"
HEADER = "hostname,ip,device_type\n"
FIRST = f"{SWITCH},192.0.2.10,cisco_ios\n"


class InventoryRules(CompareCase):
    """Both switches are collected and healthy, so only devices.csv
    can keep a run from exit 0."""

    def setUp(self):
        super().setUp()
        for name in (SWITCH, OTHER):
            self.save(self.before, previous(), name)
            self.save(self.after, healthy(), name)

    def inventory(self, text):
        self.devices.write_text(text, encoding="utf-8", newline="")

    def only_first(self):
        for folder in (self.before, self.after):
            (folder / f"{OTHER}.txt").unlink()

    def assert_rejected(self, text, message):
        self.inventory(text)
        (self.after / REPORT).write_text("old", encoding="utf-8")
        state = snapshot(self.root)
        code, _, err = self.run_main("--dry-run")
        self.assertEqual(code, 1)
        self.assertIn(message, err)
        self.assertEqual(snapshot(self.root), state)
        code, _, err = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn(message, err)
        self.assertFalse((self.after / REPORT).exists())

    def findings(self, text):
        self.inventory(text)
        code, out, err = self.run_main()
        self.assertEqual(err, "")
        self.assertEqual(code, 1, out)
        return {name: row["Findings"] for name, row in self.rows().items()}

    def test_valid_inventory(self):
        text = (
            "\ufeffhostname,ip,device_type,site\r\n"
            f'{SWITCH},192.0.2.10,cisco_ios,"Floor 1, rack 2"\r\n'
            f"{OTHER},192.0.2.11,cisco_xe,\r\n"
            "\r\n"
        )
        self.inventory(text)
        code, out, err = self.run_main()
        self.assertEqual((code, err), (0, ""), out)
        self.assertEqual(list(self.rows()), [SWITCH, OTHER])
        self.assertEqual({row["Findings"] for row in self.rows().values()}, {""})

    def test_blank_hostname_row(self):
        self.only_first()
        for name in ("", "   "):
            with self.subTest(name=name):
                found = self.findings(HEADER + FIRST + f"{name},192.0.2.20,x\n")
                self.assertEqual(list(found), [SWITCH, "(blank hostname, line 3)"])
                self.assertEqual(found[SWITCH], "")
                self.assertEqual(
                    found["(blank hostname, line 3)"],
                    "Blank hostname in devices.csv line 3",
                )
                self.assertEqual(
                    self.rows()["(blank hostname, line 3)"]["Result"], "REVIEW"
                )

    def test_quote_never_closed_on_the_last_line(self):
        self.only_first()
        self.assert_rejected(
            HEADER + f'{SWITCH},192.0.2.10,"cisco_ios', "cannot read devices.csv"
        )

    def test_quote_that_hides_later_rows(self):
        self.only_first()
        for end in ("\n", "\r"):
            with self.subTest(end=end):
                self.assert_rejected(
                    HEADER
                    + f'{SWITCH},192.0.2.10,"cisco_ios{end}'
                    + f'{OTHER},192.0.2.11,cisco_ios"{end}',
                    "a value spans lines",
                )

    def test_surplus_value_that_spans_lines(self):
        self.only_first()
        self.assert_rejected(
            HEADER + f'{SWITCH},192.0.2.10,cisco_ios,"a\nb"\n', "a value spans lines"
        )

    def test_line_break_under_a_repeated_column_name(self):
        # A dict keeps only the last value of a repeated name.
        self.only_first()
        hidden = f'"a\n{OTHER},192.0.2.11,x"'
        for header, row in (
            ("hostname,ip,notes,notes\n", f"{SWITCH},192.0.2.10,{hidden},b\n"),
            ("hostname,ip,device_type,,\n", f"{SWITCH},192.0.2.10,x,{hidden},\n"),
            ("hostname,ip,hostname\n", f"{hidden},192.0.2.10,{SWITCH}\n"),
        ):
            with self.subTest(header=header):
                self.assert_rejected(header + row, "a value spans lines")

    def test_line_break_in_free_text_says_why_it_is_refused(self):
        self.only_first()
        self.assert_rejected(
            "hostname,ip,device_type,notes\n"
            f'{SWITCH},192.0.2.10,cisco_ios,"Floor 1\nrack 2"\n',
            "line 3: a value spans lines. This is refused in every column, free "
            "text too, although the collector accepts it, because it can hide "
            "rows. Put the value on one line.",
        )

    def test_line_break_in_a_column_name(self):
        self.only_first()
        for end in ("\n", "\r"):
            with self.subTest(end=end):
                self.assert_rejected(
                    f'hostname,ip,"device_type{end}{OTHER},192.0.2.11,x"{end}' + FIRST,
                    "a column name spans lines",
                )

    def test_more_fields_than_columns(self):
        self.only_first()
        for extra in (",extra", ","):
            with self.subTest(extra=extra):
                self.assert_rejected(
                    HEADER + FIRST.rstrip("\n") + extra + "\n",
                    "more fields than the header has columns",
                )

    def test_column_needed_for_the_rules_is_missing(self):
        for header in ("hostname, ip,device_type\n", "name,ip,device_type\n"):
            with self.subTest(header=header):
                self.assert_rejected(
                    header + FIRST + f"{OTHER},192.0.2.10,cisco_ios\n",
                    "missing column",
                )

    def test_duplicate_hostname(self):
        self.only_first()
        found = self.findings(HEADER + FIRST + f"{SWITCH},192.0.2.11,cisco_ios\n")
        self.assertIn("share one output file", found[SWITCH])

    def test_hostname_repeated_with_spaces_around_it(self):
        padded = f" {OTHER}"
        for folder, sections in ((self.before, previous()), (self.after, healthy())):
            self.save(folder, sections, padded)
        found = self.findings(
            HEADER
            + FIRST
            + f"{OTHER},192.0.2.11,cisco_ios\n"
            + f"{padded},192.0.2.12,cisco_ios\n"
        )
        self.assertEqual(found[SWITCH], "")
        self.assertIn("share one output file", found[OTHER])
        self.assertIn("share one output file", found[padded])

    def test_duplicate_ip(self):
        for first, second in (
            ("192.0.2.10", "192.0.2.10"),
            ("192.0.2.10", " 192.0.2.10 "),
            ("2001:db8::1", "2001:DB8:0:0:0:0:0:1"),
            ("host.example", "HOST.example."),
            ("192.0.2.10", "192.0.002.10"),
            ("192.0.2.10", "192.000.002.010."),
            ("192.0.2.10", "::ffff:192.0.2.10"),
            ("192.0.2.10", "::FFFF:c000:20a"),
            ("192.0.2.10", "[::ffff:192.0.002.10]"),
            ("2001:db8::1", "[2001:db8::1]"),
        ):
            with self.subTest(second=second):
                found = self.findings(
                    HEADER
                    + f"{SWITCH},{first},cisco_ios\n"
                    + f"{OTHER},{second},cisco_ios\n"
                )
                shared = f"devices.csv rows share one ip: {SWITCH}, {OTHER}"
                self.assertEqual(found, {SWITCH: shared, OTHER: shared})

    def test_blank_hostname_row_that_shares_an_ip(self):
        self.only_first()
        found = self.findings(HEADER + FIRST + ",192.0.2.10,cisco_ios\n")
        shared = f"rows share one ip: {SWITCH}, (blank hostname, line 3)"
        self.assertIn(shared, found[SWITCH])
        self.assertIn(shared, found["(blank hostname, line 3)"])

    def test_different_addresses_are_not_one_shared_ip(self):
        for first, second in (
            ("192.0.2.10", "192.0.2.100"),
            ("192.0.2.1", "::192.0.2.1"),
            ("sw010.example", "sw10.example"),
            ("sw-010.0.0.1", "sw-10.0.0.1"),
        ):
            with self.subTest(second=second):
                self.inventory(
                    HEADER
                    + f"{SWITCH},{first},cisco_ios\n"
                    + f"{OTHER},{second},cisco_ios\n"
                )
                code, out, err = self.run_main()
                self.assertEqual((code, err), (0, ""), out)

    def test_blank_ips_are_not_one_shared_ip(self):
        self.inventory(HEADER + f"{SWITCH},,cisco_ios\n{OTHER},,cisco_ios\n")
        self.run_main()
        for row in self.rows().values():
            self.assertNotIn("share one ip", row["Findings"])


class Arguments(CompareCase):
    def setUp(self):
        super().setUp()
        self.save(self.before, previous())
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
        self.save(self.before, previous())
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


PORTS = "show switch stack-ports summary"
NEIGHBORS = "show switch neighbors"
RING = "show switch stack-ring speed"

GOOD_PORT = "  2/1     OK        1     50 cm     Yes  Yes  Yes   1   No"
DOWN_PORT = "  2/1     Down      None  50 cm     No   No   No    2   No"


def both(command, old, new):
    """The same change in the before run and the after run."""
    return [changed(command, old, new, run) for run in (previous(), healthy())]


class StackLinks(CompareCase):
    def test_port_worse_after(self):
        after = changed(PORTS, GOOD_PORT, DOWN_PORT)
        self.assert_review(f"{PORTS}: port 2/1: OK -> status Down", after=after)

    def test_each_port_value_worse_after(self):
        for old, new, word in (
            ("OK        1   ", "OK        None", "neighbor None"),
            ("Yes  Yes  Yes   1   No", "No   Yes  Yes   1   No", "Link OK No"),
            ("Yes  Yes  Yes   1   No", "Yes  No   Yes   1   No", "Link Active No"),
            ("Yes  Yes  Yes   1   No", "Yes  Yes  No    1   No", "Sync OK No"),
            ("Yes  Yes  Yes   1   No", "Yes  Yes  Yes   1   Yes", "In Loopback Yes"),
        ):
            with self.subTest(word=word):
                row = GOOD_PORT.replace(old, new)
                self.assertNotEqual(row, GOOD_PORT)
                after = changed(PORTS, GOOD_PORT, row)
                self.assert_review(f"port 2/1: OK -> {word}", after=after)

    def test_port_bad_in_both_runs_is_noted(self):
        row = self.assert_clean(*both(PORTS, GOOD_PORT, DOWN_PORT))
        self.assertIn(f"{PORTS}: port 2/1 bad in both runs: status Down", row["Notes"])

    def test_port_bad_in_a_new_way_is_worse(self):
        before = changed(PORTS, GOOD_PORT, DOWN_PORT, previous())
        after = changed(PORTS, GOOD_PORT, DOWN_PORT.replace("Down  ", "Absent"))
        self.assert_review("-> status Absent", before, after)

    def test_port_that_recovers_is_not_worse(self):
        self.assert_clean(before=changed(PORTS, GOOD_PORT, DOWN_PORT, previous()))

    def test_neighbor_lost_after(self):
        after = changed(NEIGHBORS, "2         1             1", "2    1    None")
        self.assert_review(f"{NEIGHBORS}: port 2/2: OK -> neighbor None", after=after)

    def test_neighbor_none_in_both_runs_is_noted(self):
        runs = both(NEIGHBORS, "2         1             1", "2    1    None")
        row = self.assert_clean(*runs)
        self.assertIn(f"{NEIGHBORS}: port 2/2 bad in both runs", row["Notes"])

    def test_ring_worse_after(self):
        after = changed(RING, "Full", "Half")
        self.assert_review("Stack ring configuration: Full -> Half", after=after)

    def test_ring_half_in_both_runs_is_noted(self):
        row = self.assert_clean(*both(RING, "Full", "Half"))
        self.assertIn("Stack ring configuration Half in both runs", row["Notes"])

    def test_unknown_ring_word_in_both_runs(self):
        self.assert_review(f"{RING}: not readable", *both(RING, "Full", "Ful"))

    def test_extra_line_in_ring_output(self):
        runs = previous(), healthy()
        runs[1][RING] += "something unexpected\n"
        self.assert_review(f"after: {RING}: not readable", *runs)

    def test_port_no_longer_listed(self):
        # A member that is not Ready need not list its ports, so
        # only the comparison of the two runs can see this.
        for command, row in (
            (PORTS, "  3/1  Down  None  50cm  No  No  No  1  No\n"),
            (NEIGHBORS, "      3       None          None\n"),
        ):
            with self.subTest(command=command):
                runs = previous(), healthy()
                for sections in runs:
                    sections["show switch"] += (
                        "\n 3       Member   0000.0000.0000     0      "
                        "        Provisioned\n"
                    )
                runs[0][command] += row
                self.assert_review(f"{command}: port 3/1 no longer listed", *runs)

    def test_port_not_listed(self):
        for side, sections in (("before", previous()), ("after", healthy())):
            with self.subTest(side=side):
                sections = without(sections, PORTS, "  2/2")
                self.assert_review(
                    f"{side}: {PORTS}: port 2/2 not listed", **{side: sections}
                )

    def test_neighbor_row_not_listed(self):
        after = without(healthy(), NEIGHBORS, "      2 ")
        self.assert_review(f"after: {NEIGHBORS}: port 2/1 not listed", after=after)

    def test_port_of_an_unknown_switch(self):
        after = healthy()
        after[PORTS] += "  3/1  OK  1  50cm  Yes  Yes  Yes  1  No\n"
        self.assert_review(f"after: {PORTS}: switch 3 not in show switch", after=after)

    def test_reordered_or_truncated_table(self):
        for command, old, new in (
            (PORTS, "OK    Active  OK", "Active  OK    OK"),
            (PORTS, GOOD_PORT, GOOD_PORT[:-2]),
            (NEIGHBORS, "Port 1       Port 2", "Port 2       Port 1"),
            (NEIGHBORS, "2         1             1", "2         1"),
        ):
            with self.subTest(command=command, new=new):
                runs = both(command, old, new)
                self.assert_review(f"after: {command}: not readable", *runs)


LOG = "%SYS-5-CONFIG_I: Configured from console by console"
STAMPED_LOG = f"*Dec 11 08:00:00.000: {LOG}"


class StackLogMessages(CompareCase):
    def test_message_after_healthy_output(self):
        for message in (LOG, STAMPED_LOG, f"000123: {STAMPED_LOG}"):
            with self.subTest(message=message):
                runs = previous(), healthy()
                for sections in runs:
                    for command in (PORTS, NEIGHBORS, RING):
                        sections[command] += f"{message}\n"
                self.assert_clean(*runs)

    def test_message_on_the_end_of_a_faulty_row(self):
        after = changed(PORTS, GOOD_PORT, DOWN_PORT + STAMPED_LOG)
        self.assert_review(f"{PORTS}: port 2/1: OK -> status Down", after=after)

    def test_message_after_a_half_ring(self):
        after = changed(RING, "Full", f"Half{LOG}")
        self.assert_review("Stack ring configuration: Full -> Half", after=after)

    def test_message_in_front_of_a_faulty_row(self):
        after = changed(PORTS, GOOD_PORT, f"{LOG} {DOWN_PORT}")
        self.assert_review(f"after: {PORTS}: port 2/1 not listed", after=after)

    def test_message_in_front_of_a_neighbor_row(self):
        row = "      2         1             1"
        after = changed(NEIGHBORS, row, f"{LOG} 2    1    None")
        self.assert_review(f"after: {NEIGHBORS}: port 2/1 not listed", after=after)

    def test_message_that_cuts_a_row(self):
        after = changed(PORTS, GOOD_PORT, GOOD_PORT[:-2] + LOG)
        self.assert_review(f"after: {PORTS}: not readable", after=after)

    def test_message_in_front_of_the_ring_configuration(self):
        line = "Stack Ring Configuration: Full"
        after = changed(RING, line, f"{LOG} {line.replace('Full', 'Half')}")
        self.assert_review(f"after: {RING}: not readable", after=after)

    def test_cli_error_beside_a_message(self):
        for command in (PORTS, NEIGHBORS, RING):
            with self.subTest(command=command):
                after = healthy()
                after[command] += f"{LOG}\n% Invalid input detected\n"
                self.assert_review(f"after: {command}: CLI error", after=after)


def standalone(sections):
    """One switch, with the documented standalone port table."""
    for command in ("show switch", "show platform"):
        sections = without(sections, command, " 2 ")
    sections = without(sections, "show version", "     2 ")
    sections[PORTS] = fixture("SYNTHETIC_show_switch_stack_ports_summary_single.txt")
    # What a standalone switch prints here is not known.
    sections[NEIGHBORS] = "not known"
    sections[RING] = "not known"
    return sections


class StandaloneLinks(CompareCase):
    def test_absent_cables_and_loopback_are_not_flagged(self):
        row = self.assert_clean(standalone(previous()), standalone(healthy()))
        self.assertNotIn("Stack", row["Notes"])
        self.assertNotIn(PORTS, row["Notes"])

    def test_unrecognised_port_table_is_review(self):
        after = standalone(healthy())
        after[PORTS] = "something unexpected"
        self.assert_review(
            f"after: {PORTS}: not readable", standalone(previous()), after
        )


if __name__ == "__main__":
    unittest.main()
