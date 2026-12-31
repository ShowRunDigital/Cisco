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
        self.policy_out = {PROD[1]: f"Policy Tag Name : {PROD[1]}\nNumber of WLAN-POLICY maps: 2\n"}
        self.site_out = {PROD[0]: f"Site Tag Name : {PROD[0]}\nLocal Site : Yes\n"}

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
        if cmd.startswith("show wireless tag policy detailed "):
            return self.policy_out.get(cmd.split()[-1], "Policy tag not found\n")
        if cmd.startswith("show wireless tag site detailed "):
            return self.site_out.get(cmd.split()[-1], "Site tag not found\n")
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

    def set_csv(self, **values):
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        rows[0].update({"IP_Method": "DHCP", **values})
        with self.csv.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=HEADERS)
            writer.writeheader()
            writer.writerows(rows)

    def run_mode(
        self, mode, apply=False, answer=None, only=None, image=None, batch=None
    ):
        args = Namespace(
            csv=self.csv,
            mode=mode,
            host="host.example",
            apply=apply,
            only=only or [],
            image=image,
            batch=batch or [],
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


class DhcpRows(LifecycleBase):
    """DHCP rows: the replacement is checked against the CSV subnet."""

    def at_destination(self, mode, ip="192.0.2.50", live=None, **csv_values):
        """Old AP gone, replacement joined with live overrides, CSV overrides."""
        w = self.wlc
        w.aps[OLD_MAC]["method"] = "DHCP"
        w.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, PROD))
        w.unplug(OLD_MAC)
        w.join_new(ip)
        w.aps[NEW_MAC]["name"] = TEMP if mode == "cutover" else "AP-OLD"
        w.aps[NEW_MAC].update(live or {})
        write_csv(self.csv, new_serial="FCW0002BBBB")
        self.set_csv(**csv_values)

    def expected(self, mode):
        return {
            "cutover": [f"ap name {TEMP} name AP-OLD"],
            "validate": [],
            "cleanup": [[f"no ap {OLD_MAC}"]],
        }[mode]

    def run_applied(self, mode):
        phrase = {"cutover": "CUTOVER 1", "cleanup": "CLEANUP 1"}.get(mode)
        if mode == "validate":
            self.run_mode(mode)
        else:
            self.run_mode(mode, apply=True, answer=phrase)

    def test_different_host_ip_in_subnet_passes(self):
        for mode in ("cutover", "validate", "cleanup"):
            with self.subTest(mode=mode):
                self.setUp()
                self.at_destination(mode, ip="192.0.2.77")
                self.run_applied(mode)
                self.assertEqual(self.wlc.changes, self.expected(mode))
                self.assertNotIn("BLOCKED", self.output)

    def assert_refused(self, live=None, ip="192.0.2.50", **csv_values):
        for mode in ("cutover", "validate", "cleanup"):
            with self.subTest(mode=mode, live=live, csv=csv_values, ip=ip):
                self.setUp()
                self.at_destination(mode, ip=ip, live=live, **csv_values)
                with self.assertRaises(ValueError):
                    self.run_applied(mode)
                self.assertEqual(self.wlc.changes, [])
                self.assertEqual(self.prompted, 0)
                self.assertIn("BLOCKED", self.output)

    def test_wrong_subnet_refused(self):
        self.assert_refused(ip="198.51.100.20")
        self.assert_refused(
            ip="198.51.100.20", live={"mask": "255.255.255.0", "gw": "192.0.2.1"}
        )

    def test_wrong_mask_refused(self):
        self.assert_refused(live={"mask": "255.255.0.0"})

    def test_wrong_gateway_refused(self):
        self.assert_refused(live={"gw": "192.0.2.2"})

    def test_live_ip_not_usable_host_refused(self):
        for ip in ("192.0.2.1", "192.0.2.0", "192.0.2.255", "0.0.0.0"):
            self.assert_refused(ip=ip)

    def test_missing_or_invalid_live_values_refused(self):
        for key in ("ip", "mask", "gw"):
            for bad in ("", "not-an-ip"):
                self.assert_refused(live={key: bad})

    def test_missing_or_invalid_csv_values_refused(self):
        for key in ("IP", "Mask", "Gateway"):
            for bad in ("", "not-an-ip"):
                self.assert_refused(**{key: bad})

    def test_csv_values_get_the_static_sanity_rules(self):
        self.assert_refused(Mask="255.0.255.0")
        self.assert_refused(Mask="24")
        self.assert_refused(Mask="255.255.255.252", Gateway="192.0.2.9")
        self.assert_refused(Mask="255.255.255.254")
        self.assert_refused(Gateway="192.0.2.10")
        self.assert_refused(Gateway="198.51.100.1")
        self.assert_refused(Gateway="192.0.2.255")
        self.assert_refused(IP="192.0.2.0")

    def test_live_ip_equal_to_gateway_refused_even_if_csv_differs(self):
        self.assert_refused(ip="192.0.2.1")

    def test_verify_and_provision_keep_todays_original_ap_checks(self):
        for blank in (False, True):
            with self.subTest(blank=blank):
                self.setUp()
                w = self.wlc
                w.aps[OLD_MAC]["method"] = "DHCP"
                w.aps[OLD_MAC]["ip"] = "203.0.113.9"
                w.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, STAGING))
                self.set_csv(**({"Mask": "", "Gateway": ""} if blank else {}))
                w.join_new("198.51.100.20")
                self.assertEqual(
                    self.apply_step("verify", "VERIFY 1", image=IMAGE),
                    [f"ap name AP-LAB name {TEMP}"],
                )
                w.unplug(NEW_MAC)
                self.assertEqual(
                    self.apply_step("provision", "PROVISION 1")[0][1],
                    "site-tag SITE-A",
                )

    def test_original_dhcp_ap_still_needs_dhcp_and_an_address(self):
        for mode in ("verify", "provision"):
            for live in ({"method": "Static"}, {"ip": "0.0.0.0"}):
                with self.subTest(mode=mode, live=live):
                    self.setUp()
                    self.wlc.aps[OLD_MAC].update(method="DHCP")
                    self.wlc.aps[OLD_MAC].update(live)
                    self.wlc.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, STAGING))
                    self.set_csv()
                    with self.assertRaises(ValueError):
                        self.run_mode(mode, apply=True)
                    self.assertEqual(self.wlc.changes, [])
                    self.assertIn("BLOCKED", self.output)


class StagingConfirmation(LifecycleBase):
    def setUp(self):
        super().setUp()
        write_csv(self.csv, new_serial="FCW0002BBBB")
        self.wlc.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, STAGING))

    def test_serial_and_preview_are_insufficient(self):
        before = self.csv.read_bytes()
        self.wlc.join_new("198.51.100.20")
        self.run_mode("verify", image=IMAGE)
        self.assertEqual(self.csv.read_bytes(), before)
        self.wlc.unplug(NEW_MAC)
        for apply in (False, True):
            with self.assertRaisesRegex(ValueError, "1 row"):
                self.run_mode("provision", apply=apply)
            self.assertIn("staging confirmation", self.output)
            self.assertEqual(self.prompted, 0)
        self.assertEqual(self.wlc.changes, [])

    def test_already_named_and_stale_records(self):
        self.wlc.join_new("198.51.100.20")
        self.wlc.aps[NEW_MAC]["name"] = TEMP
        self.assertEqual(self.apply_step("verify", "VERIFY 1", IMAGE), [])
        self.wlc.unplug(NEW_MAC)
        saved = self.csv.read_text(encoding="utf-8-sig")
        record = TEMP + "/FCW0002BBBB"
        self.assertIn(record, saved)
        for wrong in ("", "AP0010.2030.4060/FCW0002BBBB", TEMP + "/WRONG", "STG-001020304070/FCW0002BBBB"):
            self.csv.write_text(saved.replace(record, wrong), encoding="utf-8-sig")
            with self.assertRaises(ValueError):
                self.run_mode("provision", apply=True)
            self.assertIn("staging confirmation", self.output)
        self.assertEqual(self.wlc.changes, [])

    def test_failed_retry_invalidates_old_record(self):
        self.wlc.join_new("198.51.100.20")
        self.apply_step("verify", "VERIFY 1", IMAGE)
        self.wlc.aps[NEW_MAC]["name"] = "AP-LAB"
        send = self.wlc.send_command

        def ignore_rename(cmd, **kwargs):
            return "" if cmd.startswith("ap name ") else send(cmd, **kwargs)

        with mock.patch.object(self.wlc, "send_command", side_effect=ignore_rename):
            with self.assertRaisesRegex(ValueError, "Rename unconfirmed"):
                self.apply_step("verify", "VERIFY 1", IMAGE)
        self.wlc.unplug(NEW_MAC)
        with self.assertRaises(ValueError):
            self.run_mode("provision")
        self.assertIn("staging confirmation", self.output)

    def test_legacy_production_tags_are_read_only(self):
        self.wlc.cfg[NEW_MAC] = dict(zip(ap_lifecycle.KEYS, PROD))
        result = self.run_mode("provision", apply=True)
        self.assertIn("staging rename unverified", result)
        self.assertEqual(self.wlc.changes, [])


class StageClearsStaleRecord(LifecycleBase):
    def test_stage_apply_clears_old_confirmation_and_backs_up_csv(self):
        write_csv(self.csv, new_serial="FCW0002BBBB")
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            row = next(csv.DictReader(f))
        row["Verified_Staging"] = TEMP + "/FCW0002BBBB"
        with self.csv.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=list(row))
            writer.writeheader()
            writer.writerow(row)
        changes = self.apply_step("stage", "STAGE 1")
        self.assertEqual(len(changes), 1)
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            self.assertEqual(next(csv.DictReader(f))["Verified_Staging"], "")
        backups = list((self.dir / "ap_logs").glob("*_before_stage.csv"))
        self.assertEqual(len(backups), 1)
        self.assertIn(TEMP + "/FCW0002BBBB", backups[0].read_text(encoding="utf-8-sig"))


class StageChecks(LifecycleBase):
    """--stage checks the CSV addressing and mode against the old AP only."""

    STAGE_CMD = (
        f"ap {NEW_MAC}",
        "site-tag default-site-tag",
        "policy-tag AP-STAGING",
        "rf-tag default-rf-tag",
        "exit",
    )

    def stage_setup(self, dhcp, live=None, **csv_values):
        if dhcp:
            self.wlc.aps[OLD_MAC]["method"] = "DHCP"
            self.wlc.aps[OLD_MAC].update(live or {})
            self.set_csv(**csv_values)
        else:
            self.wlc.aps[OLD_MAC].update(live or {})
            with self.csv.open(encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
            rows[0].update(csv_values)
            with self.csv.open("w", newline="", encoding="utf-8-sig") as f:
                writer = csv.DictWriter(f, fieldnames=HEADERS)
                writer.writeheader()
                writer.writerows(rows)

    def stage_refused(self, dhcp, text=None, live=None, **csv_values):
        self.setUp()
        self.stage_setup(dhcp, live, **csv_values)
        with self.assertRaises(ValueError):
            self.run_mode("stage", apply=True)
        self.assertEqual(self.wlc.changes, [])
        self.assertEqual(self.prompted, 0)
        self.assertIn("BLOCKED", self.output)
        if text:
            self.assertIn(text, self.output)

    def stage_passes(self, dhcp, live=None, **csv_values):
        self.setUp()
        self.stage_setup(dhcp, live, **csv_values)
        self.assertEqual(self.apply_step("stage", "STAGE 1"), [list(self.STAGE_CMD)])

    def test_good_rows_pass(self):
        self.stage_passes(False)
        self.stage_passes(True)
        self.stage_passes(True, live={"ip": "192.0.2.77"})
        self.stage_passes(True, Mode="LOCAL")

    def test_bad_csv_values_refused_for_dhcp_and_static(self):
        for dhcp in (True, False):
            for key in ("IP", "Mask", "Gateway"):
                for bad in ("", "not-an-ip"):
                    with self.subTest(dhcp=dhcp, key=key, bad=bad):
                        self.stage_refused(dhcp, f"CSV {key}", **{key: bad})
            cases = [
                ("CSV Mask", {"Mask": "255.0.255.0"}),
                ("CSV Mask", {"Mask": "24"}),
                ("CSV Mask", {"Mask": "255.255.255.254"}),
                ("CSV Gateway", {"Gateway": "198.51.100.1"}),
                ("CSV Gateway", {"Gateway": "192.0.2.255"}),
                ("CSV IP", {"IP": "192.0.2.0"}),
                ("equals Gateway", {"Gateway": "192.0.2.10"}),
            ]
            for text, values in cases:
                with self.subTest(dhcp=dhcp, values=values):
                    self.stage_refused(dhcp, text, **values)

    def test_static_ip_in_use_by_another_joined_ap_refused(self):
        self.setUp()
        self.wlc.aps[OTHER_MAC] = dict(
            old_ap(), name="AP-OTHER", radio="0010.2030.4071", ip="192.0.2.10"
        )
        with self.assertRaises(ValueError):
            self.run_mode("stage", apply=True)
        self.assertEqual(self.wlc.changes, [])
        self.assertEqual(self.prompted, 0)
        self.assertIn("BLOCKED", self.output)

    def test_static_old_ap_holding_its_own_ip_passes_with_neighbours(self):
        self.setUp()
        self.wlc.aps[OTHER_MAC] = dict(
            old_ap(), name="AP-OTHER", radio="0010.2030.4071", ip="192.0.2.11"
        )
        self.assertEqual(self.apply_step("stage", "STAGE 1"), [list(self.STAGE_CMD)])

    def test_absurdly_short_prefix_refused(self):
        for dhcp in (True, False):
            self.stage_refused(
                dhcp, "prefix", Mask="254.0.0.0", Gateway="1.0.0.1", IP="1.0.0.10"
            )
            self.stage_refused(
                dhcp, "prefix", Mask="0.0.0.0", Gateway="1.0.0.1", IP="1.0.0.10"
            )

    def test_unknown_ip_method_refused(self):
        for method in ("", "bootp"):
            with self.subTest(method=method):
                self.stage_refused(False, "IP_Method", IP_Method=method)

    def test_dhcp_old_ap_must_agree_with_csv(self):
        self.stage_refused(True, live={"ip": "198.51.100.20"})
        self.stage_refused(True, live={"mask": "255.255.0.0"})
        self.stage_refused(True, live={"gw": "192.0.2.2"})
        self.stage_refused(True, live={"ip": "192.0.2.1"})
        self.stage_refused(True, live={"ip": "192.0.2.255"})
        self.stage_refused(True, live={"method": "Static"})
        self.stage_refused(True, live={"ip": "0.0.0.0"})

    def test_static_old_ap_comparison_kept(self):
        self.stage_refused(False, live={"gw": "192.0.2.2"})

    def test_mode_must_be_present_and_match(self):
        for mode in ("", "FlexConnect"):
            with self.subTest(mode=mode):
                self.stage_refused(True, "Mode", Mode=mode)
                self.stage_refused(False, "Mode", Mode=mode)

    def test_lab_network_not_required_to_match_production(self):
        self.stage_passes(True)
        self.wlc.join_new("198.51.100.20")
        self.assertEqual(
            self.apply_step("verify", "VERIFY 1", image=IMAGE),
            [f"ap name AP-LAB name {TEMP}"],
        )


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


class BatchColumn(LifecycleBase):
    """Batch is a hand-filled column that lifecycle must accept and keep."""

    BATCHES = ("1", "HQ-01", "Hartford-01")
    WITH_BATCH = (
        *HEADERS[: HEADERS.index("New_Serial") + 1],
        "Batch",
        *HEADERS[HEADERS.index("New_Serial") + 1 :],
    )

    def write_rows(self, headers, batches):
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            base = next(csv.DictReader(f))
        rows = []
        for i, batch in enumerate(batches):
            row = dict(base)
            if i:  # extra rows are not mapped to a new AP; lifecycle skips them
                row.update(
                    AP_Name=f"AP-OTHER{i}",
                    Ethernet_MAC=f"0010.2030.40{i}0",
                    New_Ethernet_MAC="",
                    IP=f"192.0.2.{10 + i}",
                )
            if batch is not None:
                row["Batch"] = batch
            rows.append(row)
        with self.csv.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=headers)
            writer.writeheader()
            writer.writerows(rows)

    def read_back(self):
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            return reader.fieldnames, list(reader)

    def test_required_does_not_include_batch(self):
        self.assertNotIn("Batch", ap_lifecycle.REQUIRED)

    def test_verify_apply_keeps_batch_values_and_position(self):
        self.write_rows(self.WITH_BATCH, self.BATCHES)
        self.apply_step("stage", "STAGE 1")
        self.wlc.join_new("198.51.100.20")
        self.apply_step("verify", "VERIFY 1", image=IMAGE)
        header, rows = self.read_back()
        self.assertEqual(header, [*self.WITH_BATCH, "Verified_Staging"])
        self.assertEqual(header.index("Batch"), header.index("New_Serial") + 1)
        self.assertEqual([r["Batch"] for r in rows], list(self.BATCHES))
        self.assertEqual(rows[0]["New_Serial"], "FCW0002BBBB")

    def test_csv_without_batch_still_works(self):
        header, rows = self.read_back()
        self.assertNotIn("Batch", header)
        self.apply_step("stage", "STAGE 1")
        self.wlc.join_new("198.51.100.20")
        self.apply_step("verify", "VERIFY 1", image=IMAGE)
        header, rows = self.read_back()
        self.assertNotIn("Batch", header)
        self.assertEqual(rows[0]["New_Serial"], "FCW0002BBBB")


class BatchHelpers(LifecycleBase):
    """Multi-AP CSV and fake controller builders for the --batch tests."""

    HEAD = (
        *HEADERS[: HEADERS.index("New_Serial") + 1],
        "Batch",
        *HEADERS[HEADERS.index("New_Serial") + 1 :],
    )
    # (name, batch, has New_Ethernet_MAC)
    SPECS = (
        ("AP-A1", "1", True),
        ("AP-A2", "1", True),
        ("AP-B1", "2", True),
        ("AP-C1", "HQ-01", True),
        ("AP-D1", "hq-01", True),
        ("AP-E1", "01", True),
        ("AP-U1", "1", False),
        ("AP-U2", "2", False),
        ("AP-N1", "", True),
    )

    def old(self, i):
        return f"0010.2030.50{i}0"

    def new(self, i):
        return f"0010.2030.60{i}0"

    def build(self, specs=None, headers=None):
        specs = self.SPECS if specs is None else specs
        headers = headers or self.HEAD
        self.specs = specs
        self.wlc.cfg, self.wlc.aps = {}, {}
        rows = []
        for i, (name, batch, mapped) in enumerate(specs):
            row = dict.fromkeys(headers, "")
            row.update(
                AP_Name=name,
                Model="C9117AXI-B",
                Ethernet_MAC=self.old(i),
                New_Ethernet_MAC=self.new(i) if mapped else "",
                Serial=f"FCW1{i:03d}AAAA",
                Site_Tag=PROD[0],
                Policy_Tag=PROD[1],
                RF_Tag=PROD[2],
                Mode="Local",
                IP=f"192.0.2.{10 + i}",
                IP_Method="Static",
                Mask="255.255.255.0",
                Gateway="192.0.2.1",
                Tag_Source="Static",
                Review="Static IP - plan address handoff",
            )
            if "Batch" in headers:
                row["Batch"] = batch
            rows.append(row)
            self.wlc.cfg[self.old(i)] = dict(zip(ap_lifecycle.KEYS, PROD))
            self.wlc.aps[self.old(i)] = {
                "name": name,
                "model": "C9117AXI-B",
                "radio": f"0010.2030.51{i}0",
                "serial": f"FCW1{i:03d}AAAA",
                "ip": f"192.0.2.{10 + i}",
                "method": "Static",
                "mask": "255.255.255.0",
                "gw": "192.0.2.1",
            }
        with self.csv.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.DictWriter(f, fieldnames=headers)
            writer.writeheader()
            writer.writerows(rows)

    def names(self, batch, only=None):
        _, _, chosen = ap_lifecycle.read_csv(self.csv, only or [], batch)
        return [r["AP_Name"] for r in chosen]

    def changed_macs(self):
        text = " ".join(str(c) for c in self.wlc.changes)
        return {i for i in range(len(self.specs)) if self.new(i) in text}

    def join(self, i):
        self.wlc.aps[self.new(i)] = {
            "name": "AP-LAB",
            "model": "CW9166I-B",
            "radio": f"0010.2030.62{i}0",
            "serial": f"FCW2{i:03d}BBBB",
            "ip": "198.51.100.20",
            "method": "DHCP",
            "mask": "255.255.255.0",
            "gw": "198.51.100.1",
        }


class BatchFilter(BatchHelpers):
    """--batch LABEL selects rows by the Batch cell. Fake controller only."""

    def test_missing_confirmation_blocks_entire_batch(self):
        self.build()
        self.run_mode("stage", apply=True, answer="STAGE 2", batch=["1"])
        self.join(0)
        self.run_mode("verify", apply=True, answer="VERIFY 1", image=IMAGE, only=["AP-A1"])
        self.wlc.unplug(self.new(0))
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        rows[1]["New_Serial"] = "FCW2001BBBB"
        with self.csv.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        self.wlc.changes.clear()
        with self.assertRaisesRegex(ValueError, "1 row"):
            self.run_mode("provision", apply=True, batch=["1"])
        self.assertIn("staging confirmation", self.output)
        self.assertEqual(self.prompted, 0)
        self.assertEqual(self.wlc.changes, [])

    def test_no_batch_selects_every_mapped_row(self):
        self.build()
        self.assertEqual(
            self.names(None),
            ["AP-A1", "AP-A2", "AP-B1", "AP-C1", "AP-D1", "AP-E1", "AP-N1"],
        )
        self.assertEqual(self.names([]), self.names(None))

    def test_one_label_selects_only_mapped_rows_of_that_batch(self):
        self.build()
        self.assertEqual(self.names(["1"]), ["AP-A1", "AP-A2"])

    def test_several_labels(self):
        self.build()
        self.assertEqual(self.names(["2", "1"]), ["AP-A1", "AP-A2", "AP-B1"])

    def test_match_is_exact_case_sensitive_and_not_numeric(self):
        self.build()
        self.assertEqual(self.names(["HQ-01"]), ["AP-C1"])
        self.assertEqual(self.names(["hq-01"]), ["AP-D1"])
        self.assertEqual(self.names(["01"]), ["AP-E1"])
        self.assertEqual(self.names(["1"]), ["AP-A1", "AP-A2"])
        with self.assertRaises(ValueError):
            self.names(["HQ"])

    def test_labels_and_cells_are_stripped(self):
        self.build()
        self.assertEqual(self.names(["  2 "]), ["AP-B1"])

    def test_only_intersects_with_batch(self):
        self.build()
        self.assertEqual(self.names(["1"], ["AP-A2"]), ["AP-A2"])
        with self.assertRaisesRegex(ValueError, "--only"):
            self.names(["1"], ["AP-B1"])
        with self.assertRaises(ValueError):
            self.names(["1"], ["AP-A1", "AP-B1"])

    def test_stop_conditions(self):
        self.build()
        for label, batch, text in (
            ("empty", [""], "empty"),
            ("blank", ["   "], "empty"),
            ("empty beside good", ["1", ""], "empty"),
            ("unknown", ["9"], "'9'"),
            ("unknown beside good", ["1", "9"], "'9'"),
            ("only unmapped rows", ["3"], "'3'"),
        ):
            with self.subTest(label), self.assertRaisesRegex(ValueError, text):
                self.names(batch)
        self.build(specs=(("AP-A1", "1", True), ("AP-U1", "7", False)))
        with self.assertRaisesRegex(ValueError, "'7'"):
            self.names(["7"])

    def test_missing_batch_column_stops(self):
        self.build(headers=HEADERS)
        self.assertEqual(len(self.names(None)), 7)
        with self.assertRaisesRegex(ValueError, "Batch column"):
            self.names(["1"])

    def test_missing_column_and_stops_make_no_controller_calls(self):
        self.build()
        for batch in ([""], ["9"], ["1", "9"]):
            with self.subTest(batch):
                with self.assertRaises(ValueError):
                    self.run_mode("stage", batch=batch)
                self.assertEqual(self.wlc.reads, [])
                self.assertEqual(self.wlc.changes, [])

    def test_only_outside_batch_makes_no_controller_calls(self):
        self.build()
        with self.assertRaises(ValueError):
            self.run_mode("stage", batch=["1"], only=["AP-B1"])
        self.assertEqual(self.wlc.reads, [])

    def test_other_rows_csv_errors_still_stop_a_batch_run(self):
        self.build()
        for column, value in (("Ethernet_MAC", "nonsense"), ("IP", "")):
            with self.subTest(column):
                self.build()
                with self.csv.open(encoding="utf-8-sig", newline="") as f:
                    rows = list(csv.DictReader(f))
                if column == "IP":
                    rows[2]["IP"] = rows[0]["IP"]  # repeated static IP, outside batch 1
                else:
                    rows[2][column] = value
                with self.csv.open("w", newline="", encoding="utf-8-sig") as f:
                    writer = csv.DictWriter(f, fieldnames=self.HEAD)
                    writer.writeheader()
                    writer.writerows(rows)
                with self.assertRaises(ValueError):
                    self.names(["1"])

    def test_unmapped_rows_warned_in_preview_apply_and_log(self):
        self.build()
        out = self.run_mode("stage", batch=["1"])
        self.assertIn("AP-U1", out)
        self.assertNotIn("AP-U2", out)
        self.assertIn("Batch filter: 1", out)
        self.assertIn("not processed", out)
        self.assertNotIn("0010.2030.60", out.split("[1/")[0])
        log_file = next((self.dir / "ap_logs").glob("*_stage.log"))
        log_text = log_file.read_text(encoding="utf-8")
        self.assertIn("AP-U1", log_text)
        self.assertEqual(self.wlc.changes, [])

    def test_unmapped_warning_comes_before_the_confirmation_prompt(self):
        self.build()
        args = Namespace(
            csv=self.csv, mode="stage", host="host.example", apply=True,
            only=[], image=None, batch=["1"],
        )  # fmt: skip
        seen = []

        def ask(prompt):
            seen.append(out.getvalue())
            return "STAGE 2"

        with (
            mock.patch("builtins.input", side_effect=ask),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            ap_lifecycle.run(args, self.wlc)
        self.assertIn("AP-U1", seen[0])

    def test_no_warning_without_unmapped_rows_in_batch(self):
        self.build()
        out = self.run_mode("stage", batch=["2", "HQ-01"])
        self.assertIn("AP-U2", out)
        out = self.run_mode("stage", batch=["HQ-01"])
        self.assertNotIn("not processed", out)

    def test_no_batch_run_prints_no_filter_and_no_warning(self):
        self.build()
        out = self.run_mode("stage")
        self.assertNotIn("Batch filter", out)
        self.assertNotIn("not processed", out)
        self.assertEqual(out.count("] AP-"), 7)

    def test_apply_changes_only_batch_aps(self):
        self.build()
        self.run_mode("stage", apply=True, answer="STAGE 2", batch=["1"])
        self.assertEqual(self.changed_macs(), {0, 1})
        self.assertEqual(self.prompted, 1)

    def test_apply_with_only_and_batch(self):
        self.build()
        self.run_mode(
            "stage", apply=True, answer="STAGE 1", batch=["1"], only=["AP-A2"]
        )
        self.assertEqual(self.changed_macs(), {1})

    def test_verify_apply_rewrites_whole_csv_but_only_touches_batch_row(self):
        self.build()
        self.run_mode("stage", apply=True, answer="STAGE 1", batch=["2"])
        self.join(2)
        before = self.csv.read_text(encoding="utf-8-sig")
        self.run_mode("verify", apply=True, answer="VERIFY 1", image=IMAGE, batch=["2"])
        with self.csv.open(encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            header, rows = reader.fieldnames, list(reader)
        self.assertEqual(header, [*self.HEAD, "Verified_Staging"])
        self.assertEqual(len(rows), len(self.SPECS))
        self.assertEqual(rows[2]["New_Serial"], "FCW2002BBBB")
        self.assertEqual([r["Batch"] for r in rows], [s[1] for s in self.SPECS])
        self.assertEqual([r["AP_Name"] for r in rows], [s[0] for s in self.SPECS])
        for i, r in enumerate(rows):
            if i != 2:
                self.assertEqual(r["New_Serial"], "")
        self.assertNotEqual(before, self.csv.read_text(encoding="utf-8-sig"))


class BatchMain(BatchHelpers):
    """main() end to end with a fake netmiko module."""

    def call_main(self, *argv):
        wlc, calls = self.wlc, []

        class Session:
            def __enter__(self):
                return wlc

            def __exit__(self, *exc):
                return False

        def connect(**kwargs):
            calls.append(kwargs)
            return Session()

        fake = mock.Mock(ConnectHandler=connect)
        with (
            mock.patch.dict(sys.modules, {"netmiko": fake}),
            mock.patch.object(sys, "argv", ["ap_lifecycle.py", *argv]),
            mock.patch("builtins.input", return_value="x"),
            mock.patch("getpass.getpass", return_value="pw"),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            try:
                ap_lifecycle.main()
            finally:
                self.output = out.getvalue()
                self.calls = calls

    def test_audit_cli_read_only_and_scoped(self):
        self.build()
        args = ["--audit", "--csv", str(self.csv), "--host", "a.example", "--peer", "b.example",
                "--username", "user", "--batch", "2"]
        with self.assertRaisesRegex(ValueError, "cannot be combined"):
            self.call_main(*args, "--apply")
        self.assertFalse(self.calls)
        self.call_main(*args)
        self.assertEqual([call["host"] for call in self.calls], ["a.example", "b.example"])
        self.assertIn("audit of 1 replacements", self.output)
        self.assertFalse(self.wlc.changes)

    def test_batch_flag_is_wired_and_repeatable(self):
        self.build()
        self.call_main(
            "--stage", "--csv", str(self.csv), "--host", "host.example",
            "--username", "user", "--batch", "2", "--batch", "HQ-01",
        )  # fmt: skip
        self.assertEqual(len(self.calls), 1)
        self.assertIn("Batch filter: 2, HQ-01", self.output)
        self.assertIn("AP-B1", self.output)
        self.assertIn("AP-C1", self.output)
        self.assertNotIn("AP-A1 ->", self.output)
        self.assertEqual(self.wlc.changes, [])

    def test_unknown_label_stops_before_connect(self):
        self.build()
        with self.assertRaisesRegex(ValueError, "'9'"):
            self.call_main(
                "--stage", "--csv", str(self.csv), "--host", "host.example",
                "--username", "user", "--batch", "9",
            )  # fmt: skip
        self.assertEqual(self.calls, [])

    def test_missing_batch_column_stops_before_connect(self):
        self.build(headers=HEADERS)
        with self.assertRaisesRegex(ValueError, "Batch column"):
            self.call_main("--stage", "--csv", str(self.csv), "--batch", "1")
        self.assertEqual(self.calls, [])


class CutoverTagCheck(LifecycleBase):
    """Cutover stops unless the target policy and site tags exist."""

    at_destination = DhcpRows.at_destination
    TAG_CMDS = (
        f"show wireless tag policy detailed {PROD[1]}",
        f"show wireless tag site detailed {PROD[0]}",
    )

    def blocked(self, apply):
        self.at_destination("cutover")
        with self.assertRaises(ValueError):
            if apply:
                self.run_mode("cutover", apply=True, answer="CUTOVER 1")
            else:
                self.run_mode("cutover")
        self.assertEqual(self.wlc.changes, [])
        self.assertEqual(self.prompted, 0)

    def test_missing_policy_tag_stops(self):
        for apply in (False, True):
            with self.subTest(apply=apply):
                self.setUp()
                self.wlc.policy_out = {}
                self.blocked(apply)
                self.assertIn(f"Policy tag {PROD[1]} not found", self.output)

    def test_zero_wlan_maps_stops(self):
        for apply in (False, True):
            with self.subTest(apply=apply):
                self.setUp()
                self.wlc.policy_out[PROD[1]] = f"Policy Tag Name : {PROD[1]}\nNumber of WLAN-POLICY maps: 0\n"
                self.blocked(apply)
                self.assertIn(f"Policy tag {PROD[1]} has no WLAN-POLICY maps", self.output)

    def test_missing_site_tag_stops(self):
        for apply in (False, True):
            with self.subTest(apply=apply):
                self.setUp()
                self.wlc.site_out = {}
                self.blocked(apply)
                self.assertIn(f"Site tag {PROD[0]} not found", self.output)

    def test_local_mode_site_tag_passes(self):
        self.at_destination("cutover")
        self.run_mode("cutover", apply=True, answer="CUTOVER 1")
        self.assertEqual(self.wlc.changes, [f"ap name {TEMP} name AP-OLD"])
        for cmd in self.TAG_CMDS:
            self.assertIn(cmd, self.wlc.reads)

    def test_other_modes_do_not_query_production_tags(self):
        for mode in ("stage", "verify", "provision", "validate", "cleanup"):
            with self.subTest(mode=mode):
                self.setUp()
                try:
                    if mode in ("validate", "cleanup"):
                        self.at_destination(mode)
                    self.run_mode(mode)
                except ValueError:
                    pass
                self.assertTrue(self.wlc.reads)
                for cmd in self.TAG_CMDS:
                    self.assertNotIn(cmd, self.wlc.reads)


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
