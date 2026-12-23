"""Tests for ap_lifecycle using a fake controller. Synthetic data only."""

import contextlib
import csv
import io
import subprocess
import sys
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import ap_discovery
import ap_lifecycle

SCRIPT = Path(ap_lifecycle.__file__)
REPO = Path(__file__).resolve().parents[3]

OLD_MAC = "0010.2030.4050"
NEW_MAC = "0010.2030.4060"
OTHER_MAC = "0010.2030.4070"
NEW_RADIO = "0010.2030.4061"
OLD_RADIO = "0010.2030.4051"
TEMP = "STG-001020304060"
PROD = ("SITE-A", "POLICY-A", "RF-A")
STAGING = ("default-site-tag", "AP-STAGING", "default-rf-tag")
IMAGE = "17.9.4.27"
STATIC_CMD = (
    "ap name AP-OLD static-ip ip-address 192.0.2.10 "
    "netmask 255.255.255.0 gateway 192.0.2.1"
)
HEADERS = ap_lifecycle.REQUIRED


def old_ap():
    return {
        "name": "AP-OLD",
        "model": "C9117AXI-B",
        "radio": OLD_RADIO,
        "serial": "FCW0001AAAA",
        "ip": "192.0.2.10",
        "method": "Static",
        "mask": "255.255.255.0",
        "gw": "192.0.2.1",
    }


class FakeController:
    """Minimal 9800 stand-in. Reads are recorded apart from changes."""

    def __init__(self):
        self.cfg = {OLD_MAC: dict(zip(ap_lifecycle.KEYS, PROD))}
        self.aps = {OLD_MAC: old_ap()}
        self.live_tags = {}
        self.reads = []
        self.changes = []

    def join_new(self, ip):
        self.aps[NEW_MAC] = {
            "name": "AP-LAB",
            "model": "CW9166I-B",
            "radio": NEW_RADIO,
            "serial": "FCW0002BBBB",
            "ip": ip,
            "method": "DHCP",
            "mask": "255.255.255.0",
            "gw": "192.0.2.1" if ip.startswith("192.0.2.") else "198.51.100.1",
        }

    def unplug(self, addr):
        del self.aps[addr]

    def find_prompt(self):
        return "wlc#"

    def block_tags(self, addr):
        if addr in self.live_tags:
            return list(self.live_tags[addr])
        tags = dict(zip(ap_lifecycle.KEYS, ap_lifecycle.DEFAULT))
        tags.update(self.cfg.get(addr, {}))
        return [tags[k] for k in ap_lifecycle.KEYS]

    def send_command(self, cmd, read_timeout=None):
        if cmd.startswith("show "):
            self.reads.append(cmd)
            return self.show(cmd)
        self.changes.append(cmd)
        parts = cmd.split()
        if parts[:2] == ["ap", "name"] and parts[3] == "name":
            for ap in self.aps.values():
                if ap["name"] == parts[2]:
                    ap["name"] = parts[4]
        elif parts[:2] == ["ap", "name"] and parts[3] == "static-ip":
            for ap in self.aps.values():
                if ap["name"] == parts[2]:
                    ap.update(
                        method="Static",
                        ip=parts[5],
                        mask=parts[7],
                        gw=parts[9],
                    )
        return ""

    def send_config_set(self, cmds, **kwargs):
        self.changes.append(list(cmds))
        current = None
        for line in cmds:
            parts = line.split()
            if parts[:2] == ["no", "ap"]:
                self.cfg.pop(parts[2], None)
            elif parts[0] == "ap":
                current = self.cfg.setdefault(parts[1], {})
            elif parts[0] in ap_lifecycle.KEYS:
                current[parts[0]] = parts[1]
        return ""

    def show(self, cmd):
        if cmd == "show ap summary":
            lines = [f"Number of APs: {len(self.aps)}"]
            for addr, ap in self.aps.items():
                lines.append(
                    f"{ap['name']} 2 {ap['model']} {addr} {ap['radio']} "
                    f"default {ap['ip']} Registered"
                )
            return "\n".join(lines) + "\n"
        if cmd.startswith("show running-config | section ^ap"):
            out = []
            for addr, tags in self.cfg.items():
                out.append(f"ap {addr}")
                out.extend(f" {k} {v}" for k, v in tags.items())
                out.append("!")
            return "\n".join(out) + "\n"
        if cmd == "show wireless tag policy detailed AP-STAGING":
            return "Policy Tag Name : AP-STAGING\nNumber of WLAN-POLICY maps: 0\n"
        if cmd == "show ap tag summary":
            return "".join(
                f"{ap['name']} {addr} {' '.join(self.block_tags(addr))} No Static\n"
                for addr, ap in self.aps.items()
            )
        if cmd.startswith("show ap name ") and cmd.endswith(" config general"):
            name = cmd.split()[3]
            for ap in self.aps.values():
                if ap["name"] == name:
                    return (
                        f"Cisco AP Name : {name}\n"
                        f"AP Serial Number : {ap['serial']}\n"
                        f"Software Version : {IMAGE}\n"
                        "AP Mode : Local\n"
                        f"IP Address : {ap['ip']}\n"
                        f"IP Address Configuration : {ap['method']}\n"
                        f"IP Netmask : {ap['mask']}\n"
                        f"Gateway IP Address : {ap['gw']}\n"
                    )
        raise AssertionError(f"Unexpected command {cmd!r}")


def write_csv(path, new_serial="", review="Static IP - plan address handoff"):
    row = dict.fromkeys(HEADERS, "")
    row.update(
        AP_Name="AP-OLD",
        Model="C9117AXI-B",
        Ethernet_MAC=OLD_MAC,
        New_Ethernet_MAC=NEW_MAC,
        New_Serial=new_serial,
        Serial="FCW0001AAAA",
        Site_Tag=PROD[0],
        Policy_Tag=PROD[1],
        RF_Tag=PROD[2],
        Mode="Local",
        IP="192.0.2.10",
        IP_Method="Static",
        Mask="255.255.255.0",
        Gateway="192.0.2.1",
        Tag_Source="Static",
        Review=review,
    )
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=HEADERS)
        writer.writeheader()
        writer.writerow(row)


class LifecycleBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.csv = self.dir / "ap_discovery.csv"
        write_csv(self.csv)
        self.wlc = FakeController()

    def run_mode(self, mode, apply=False, answer=None, only=None, image=None):
        args = Namespace(
            csv=self.csv,
            mode=mode,
            host="host.example",
            apply=apply,
            only=only or [],
            image=image,
        )
        replies = [answer] if answer is not None else []
        with (
            mock.patch("builtins.input", side_effect=replies) as ask,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            try:
                ap_lifecycle.run(args, self.wlc)
            finally:
                self.prompted = ask.call_count
                self.output = out.getvalue()
        return out.getvalue()

    def apply_step(self, mode, phrase, image=None):
        before = len(self.wlc.changes)
        self.run_mode(mode, apply=True, answer=phrase, image=image)
        return self.wlc.changes[before:]


class FullLifecycle(LifecycleBase):
    def test_stage_to_cleanup_sends_exact_commands(self):
        w = self.wlc
        self.assertEqual(
            self.apply_step("stage", "STAGE 1"),
            [
                [
                    f"ap {NEW_MAC}",
                    "site-tag default-site-tag",
                    "policy-tag AP-STAGING",
                    "rf-tag default-rf-tag",
                    "exit",
                ]
            ],
        )

        w.join_new("198.51.100.20")
        self.assertEqual(
            self.apply_step("verify", "VERIFY 1", image=IMAGE),
            [f"ap name AP-LAB name {TEMP}"],
        )
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            self.assertEqual(next(csv.DictReader(f))["New_Serial"], "FCW0002BBBB")
        backups = list((self.dir / "ap_logs").glob("*_before_verify.csv"))
        self.assertEqual(len(backups), 1)

        w.unplug(NEW_MAC)
        self.assertEqual(
            self.apply_step("provision", "PROVISION 1"),
            [
                [
                    f"ap {NEW_MAC}",
                    "site-tag SITE-A",
                    "policy-tag POLICY-A",
                    "rf-tag RF-A",
                    "exit",
                ]
            ],
        )

        w.unplug(OLD_MAC)
        w.join_new("192.0.2.50")
        w.aps[NEW_MAC]["name"] = TEMP
        self.assertEqual(
            self.apply_step("cutover", "CUTOVER 1"),
            [
                f"ap name {TEMP} name AP-OLD",
                STATIC_CMD,
            ],
        )

        self.run_mode("validate")
        self.assertIn(OLD_MAC, w.cfg)
        self.assertEqual(
            self.apply_step("cleanup", "CLEANUP 1"), [[f"no ap {OLD_MAC}"]]
        )
        self.assertNotIn(OLD_MAC, w.cfg)

        before = len(w.changes)
        self.run_mode("validate")
        self.assertEqual(len(w.changes), before)

    def to_cleaned(self):
        w = self.wlc
        w.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, PROD))
        w.unplug(OLD_MAC)
        w.join_new("192.0.2.50")
        w.aps[NEW_MAC].update(
            name="AP-OLD", method="Static", ip="192.0.2.10", gw="192.0.2.1"
        )
        w.cfg.pop(OLD_MAC)
        write_csv(self.csv, new_serial="FCW0002BBBB")

    def test_validate_passes_after_cleanup(self):
        self.to_cleaned()
        self.assertIn("Read-only run complete", self.run_mode("validate"))

    def test_validate_fails_if_original_block_changed(self):
        self.to_cleaned()
        self.wlc.cfg[OLD_MAC] = {"site-tag": "OTHER"}
        with self.assertRaises(ValueError):
            self.run_mode("validate")

    def test_validate_fails_on_missing_or_wrong_replacement(self):
        self.to_cleaned()
        self.wlc.cfg[NEW_MAC]["rf-tag"] = "WRONG"
        with self.assertRaises(ValueError):
            self.run_mode("validate")
        del self.wlc.cfg[NEW_MAC]
        self.wlc.cfg[OLD_MAC] = dict(zip(ap_lifecycle.KEYS, PROD))
        with self.assertRaises(ValueError):
            self.run_mode("validate")

    def absent_original(self, mode):
        """Everything valid for MODE except the original AP's tag block."""
        w = self.wlc
        w.cfg.pop(OLD_MAC)
        w.cfg[OTHER_MAC] = {"site-tag": "SITE-B"}
        if mode in ("stage", "verify", "provision"):
            w.live_tags[OLD_MAC] = PROD
        if mode == "stage":
            return
        w.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, STAGING))
        write_csv(self.csv, new_serial="FCW0002BBBB")
        if mode == "verify":
            w.join_new("198.51.100.20")
        elif mode == "provision":
            return
        else:
            w.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, PROD))
            w.unplug(OLD_MAC)
            w.join_new("192.0.2.50")
            w.aps[NEW_MAC]["name"] = TEMP

    def test_original_block_required_outside_cleanup_and_validate(self):
        for mode in ("stage", "verify", "provision", "cutover"):
            with self.subTest(mode=mode):
                self.setUp()
                self.absent_original(mode)
                with self.assertRaises(ValueError):
                    self.run_mode(mode, apply=True, answer="X", image=IMAGE)
                self.assertIn("Original static tags absent or changed", self.output)
                self.assertEqual(self.wlc.changes, [])
                self.assertEqual(self.prompted, 0)


class NothingSent(LifecycleBase):
    def test_preview_sends_nothing(self):
        out = self.run_mode("stage")
        self.assertIn("PREVIEW", out)
        self.assertIn("config: ap " + NEW_MAC, out)
        self.assertEqual(self.wlc.changes, [])
        self.assertEqual(self.prompted, 0)

    def test_wrong_phrase_sends_nothing(self):
        with self.assertRaises(ValueError) as ctx:
            self.run_mode("stage", apply=True, answer="stage 1 please")
        self.assertIn("Cancelled", str(ctx.exception))
        self.assertEqual(self.prompted, 1)
        self.assertEqual(self.wlc.changes, [])

    def test_blocked_row_sends_nothing(self):
        self.wlc.cfg[OLD_MAC]["rf-tag"] = "CHANGED"
        with self.assertRaises(ValueError) as ctx:
            self.run_mode("stage", apply=True, answer="STAGE 1")
        self.assertIn("blocked", str(ctx.exception))
        self.assertEqual(self.prompted, 0)
        self.assertEqual(self.wlc.changes, [])


class MissingLocationReview(LifecycleBase):
    def set_review(self, review):
        write_csv(self.csv, review=review)

    def test_accepted_notes_plan_normally(self):
        for review in (
            "Missing Location",
            "Missing Location | Static IP - plan address handoff",
        ):
            with self.subTest(review=review):
                self.set_review(review)
                out = self.run_mode("stage")
                self.assertIn("PREVIEW", out)
                self.assertEqual(self.wlc.changes, [])

    def test_other_notes_refused_with_nothing_sent(self):
        for review in (
            "Missing IP, Location",
            "Missing Location, IP",
            "Missing Location | Registration unverified",
            "Detail lookup failed: OSError | Missing Location",
        ):
            with self.subTest(review=review):
                self.set_review(review)
                with self.assertRaises(ValueError):
                    self.run_mode("stage", apply=True, answer="STAGE 1")
                self.assertEqual(self.prompted, 0)
                self.assertEqual(self.wlc.changes, [])

    def test_discovery_wording_for_ap_without_location_is_accepted(self):
        class FakeSsh:
            def send_command(self, command, read_timeout=None):
                if command == "show ap summary":
                    return (
                        "Number of APs: 1\n"
                        f"AP-OLD 2 C9117AXI-B {OLD_MAC} {OLD_RADIO} "
                        "default 192.0.2.10 Registered\n"
                    )
                if command == "show ap tag summary":
                    return f"AP-OLD {OLD_MAC} {' '.join(PROD)} No Static\n"
                if command == "show ap name AP-OLD config general":
                    return (
                        "Cisco AP Name : AP-OLD\n"
                        "AP Serial Number : FCW0001AAAA\n"
                        "AP Mode : Local\n"
                        "IP Address : 192.0.2.10\n"
                        "IP Address Configuration : Static\n"
                    )
                raise AssertionError(f"Unexpected command {command!r}")

        folder = self.dir / "discovery"
        folder.mkdir()
        args = Namespace(model="C9117AXI", limit=None, raw=False, host="host.example")
        with contextlib.redirect_stdout(io.StringIO()):
            ap_discovery.collect(FakeSsh(), args, folder)
        with (folder / "ap_discovery.csv").open(encoding="utf-8-sig", newline="") as f:
            row = next(csv.DictReader(f))
        self.assertEqual(
            row["Review"], "Missing Location | Static IP - plan address handoff"
        )
        row["New_Ethernet_MAC"] = NEW_MAC
        mapped = folder / "mapped.csv"
        with mapped.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)
        _, _, chosen = ap_lifecycle.read_csv(mapped, [])
        self.assertEqual([r["AP_Name"] for r in chosen], ["AP-OLD"])


class IgnoreRules(unittest.TestCase):
    def ignored(self, path):
        done = subprocess.run(
            ["git", "-C", str(REPO), "check-ignore", "-q", path],
            check=False,
            capture_output=True,
            timeout=60,
        )
        self.assertIn(done.returncode, (0, 1), done.stderr)
        return done.returncode == 0

    def test_run_output_ignored_and_tracked_csv_not(self):
        stamp = "20260101_120000_000000"
        for path in (
            "cisco_ios/AP/ap_discovery.csv",
            "cisco_ios/AP/ap_logs/x_before_verify.csv",
            f"cisco_ios/AP/.{stamp}.tmp",
            f"elsewhere/deep/.{stamp}.tmp",
        ):
            with self.subTest(path=path):
                self.assertTrue(self.ignored(path))
        for path in (
            "cisco_ios/cat9300/devices.example.csv",
            "nxos/devices_nxos.csv",
            "cisco_ios/AP/.notes.tmp",
            f"cisco_ios/AP/{stamp}.tmp",
            f"cisco_ios/AP/.{stamp}.tmp.keep",
        ):
            with self.subTest(path=path):
                self.assertFalse(self.ignored(path))


class HelpWithoutNetmiko(unittest.TestCase):
    def test_help_exits_zero(self):
        done = subprocess.run(
            [sys.executable, str(SCRIPT), "--help"],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("--validate", done.stdout)


if __name__ == "__main__":
    unittest.main()
