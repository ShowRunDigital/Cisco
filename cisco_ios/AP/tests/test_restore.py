import csv
from unittest import mock

import test_ap_lifecycle as t

import ap_lifecycle as m


class TestRestore(t.LifecycleBase):
    def setUp(self):
        super().setUp()
        self.w = self.wlc
        w = self.w
        w.cfg[t.NEW_MAC] = dict(zip(m.KEYS, t.PROD))
        w.unplug(t.OLD_MAC)
        w.join_new("192.0.2.50")
        w.aps[t.NEW_MAC]["name"] = t.TEMP
        t.write_csv(self.csv, new_serial="FCW0002BBBB")
        with self.csv.open(encoding="utf-8-sig") as f:
            self.r = next(csv.DictReader(f))
        self.r.update(
            Location="East Wing 123",
            Primary_WLC="A",
            Primary_IP="192.0.2.2",
            Secondary_WLC="B",
            Secondary_IP="192.0.2.3",
            Tertiary_WLC="C",
            Tertiary_IP="192.0.2.4",
        )
        self.save()
        self.state = {}
        self.fail = False
        old = w.send_command

        def send(cmd, **kw):
            value = old(cmd, **kw)
            if " config general" in cmd:
                return value + "".join(f"{k} : {v}\n" for k, v in self.state.items())
            if cmd.startswith("ap name ") and not self.fail:
                if cmd.split()[3] == "location":
                    self.state["Cisco AP Location"] = cmd.split('"')[1]
                if cmd.split()[3] == "controller":
                    role, name, ip = cmd.split()[4:]
                    self.state[role.title() + " Cisco Controller Name"] = name
                    self.state[role.title() + " Cisco Controller IP Address"] = ip
            return value

        w.send_command = send

    def save(self):
        with self.csv.open("w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(self.r))
            writer.writeheader()
            writer.writerow(self.r)

    def test_cycle(self):
        self.run_mode("cutover")
        self.assertFalse(self.w.changes)
        self.apply_step("cutover", "CUTOVER 1")
        self.assertEqual(self.w.changes[-1], t.STATIC_CMD)
        self.assertEqual(len(self.state), 7)
        self.run_mode("validate")
        self.assertIn("no change", self.run_mode("cutover"))
        self.state["Primary Cisco Controller Name"] = "OTHER"
        for op in ["validate", "cleanup"]:
            with self.assertRaises(ValueError):
                self.run_mode(op)

    def test_failed_readback(self):
        self.fail = True
        with self.assertRaises(ValueError):
            self.apply_step("cutover", "CUTOVER 1")
        self.assertNotIn(t.STATIC_CMD, self.w.changes)

    def test_invalid(self):
        for k, v in [
            ("Primary_IP", ""),
            ("Secondary_WLC", ""),
            ("Location", 'room "test"'),
            ("Primary_IP", "0.0.0.0"),
        ]:
            with self.assertRaises(ValueError):
                m.preference_changes(dict(self.r, **{k: v}), m.general(""))

    def test_blank(self):
        self.assertEqual(
            m.preference_changes(
                {
                    "Location": "default location",
                    "Primary_IP": "0.0.0.0",
                    "Primary_WLC": "Not Configured",
                },
                m.general(""),
            ),
            [],
        )


class BatchRestore(t.BatchHelpers):
    def setUp(self):
        super().setUp()
        self.build(specs=t.BatchHelpers.SPECS[:3])
        for i in range(3):
            self.wlc.cfg[self.new(i)] = dict(zip(m.KEYS, t.PROD))

    def restore(self, count=2, **kwargs):
        return self.run_mode("restore", batch=["1"], apply=True, answer=f"RESTORE {count}", **kwargs)

    def test_scope_required(self):
        for batch in ([], ["1", "2"], [" "]):
            with self.assertRaises(ValueError):
                self.run_mode("restore", batch=batch, apply=True)
        self.assertFalse(self.wlc.reads)

    def test_preview_apply_repeat_and_recovery(self):
        before = self.csv.read_bytes()
        preview = self.run_mode("restore", batch=["1"])
        self.assertIn("Manual recovery", preview)
        self.assertIn("policy-tag POLICY-A", preview)
        self.assertFalse(self.wlc.changes)
        self.restore()
        self.assertEqual(self.changed_macs(), {0, 1})
        self.assertEqual(self.wlc.changes, [m.tag_commands(self.new(i), t.STAGING) for i in (0, 1)])
        self.assertEqual(self.csv.read_bytes(), before)
        self.assertIn("Nothing to apply", self.restore())
        self.assertEqual(self.prompted, 0)

    def test_only_and_fresh_verification(self):
        pick = dict(batch=["1"], only=["AP-A1"])
        self.restore(1, only=pick["only"])
        self.assertEqual(self.changed_macs(), {0})
        self.join(0)
        self.run_mode("verify", apply=True, answer="VERIFY 1", image=t.IMAGE, **pick)
        self.wlc.unplug(self.new(0))
        self.run_mode("provision", apply=True, answer="PROVISION 1", **pick)
        self.restore(1, only=pick["only"])
        with self.csv.open(encoding="utf-8-sig") as f:
            row = next(csv.DictReader(f))
        self.assertEqual(row["Verified_Staging"], "")
        self.assertEqual(row["New_Serial"], "FCW2000BBBB")
        self.assertEqual(len(list((self.dir / "ap_logs").glob("*_before_restore.csv"))), 1)
        with self.assertRaises(ValueError):
            self.run_mode("provision", **pick)
        self.assertIn("staging confirmation", self.output)

    def test_already_staged_clears_confirmation_without_wlc_write(self):
        self.restore()
        self.join(0)
        self.run_mode("verify", apply=True, answer="VERIFY 1", image=t.IMAGE, batch=["1"], only=["AP-A1"])
        self.wlc.unplug(self.new(0))
        self.wlc.changes.clear()
        self.restore(1)
        self.assertFalse(self.wlc.changes)
        self.assertIn("Nothing to apply", self.restore())

    def test_joined_replacement_blocks_whole_batch(self):
        self.join(1)
        self.assert_blocked("Replacement is joined")

    def test_original_offline_blocks_whole_batch(self):
        self.wlc.unplug(self.old(1))
        self.assert_blocked("Check original AP identity")

    def test_unexpected_or_missing_mapping(self):
        self.wlc.cfg[self.new(1)]["policy-tag"] = "OTHER"
        self.assert_blocked("unexpected replacement tags")
        del self.wlc.cfg[self.new(1)]
        self.assert_blocked("unexpected replacement tags")

    def test_nonempty_policy(self):
        show = self.wlc.show
        self.wlc.show = lambda cmd: show(cmd).replace("maps: 0", "maps: 1")
        self.assert_blocked("zero WLAN mappings")

    def test_readback_failure_stops_remaining_rows(self):
        self.wlc.send_config_set = mock.Mock()
        with self.assertRaisesRegex(ValueError, "tag readback failed"):
            self.restore()
        self.wlc.send_config_set.assert_called_once()

    def assert_blocked(self, reason):
        with self.assertRaises(ValueError):
            self.restore()
        self.assertIn(reason, self.output)
        self.assertFalse(self.wlc.changes)
        self.assertEqual(self.prompted, 0)
