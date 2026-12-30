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

    def prepare_cutover(self, name=t.TEMP, **row):
        self.r.update(row)
        self.save()
        self.w.aps[t.NEW_MAC]["name"] = name

    def swap_before_execute(self, **changes):
        """Change the live AP after planning, just before commands are sent."""
        real = m.execute

        def swapped(c, action):
            self.w.aps[t.NEW_MAC].update(changes)
            return real(c, action)

        patcher = mock.patch.object(m, "execute", swapped)
        patcher.start()
        self.addCleanup(patcher.stop)

    def settings_sent(self):
        return [c for c in self.w.changes if isinstance(c, str) and c.split()[3:4] in (["location"], ["controller"])]

    def test_discovery_excel_prefix_is_not_written_to_the_ap(self):
        self.prepare_cutover(Location="'-Lab 1")
        self.apply_step("cutover", "CUTOVER 1")
        self.assertIn('ap name AP-OLD location "-Lab 1"', self.w.changes)
        self.assertEqual(self.state["Cisco AP Location"], "-Lab 1")
        self.run_mode("validate")
        self.assertIn("no change", self.run_mode("cutover"))

    def test_only_the_discovery_prefix_is_stripped(self):
        def change(location):
            return m.preference_changes({"Location": location}, m.general(""))

        self.assertEqual(change("'-Lab 1"), ['location "-Lab 1"'])
        self.assertEqual(change("O'Brien Lab"), ['location "O\'Brien Lab"'])
        self.assertEqual(change("'Lab 1"), ['location "\'Lab 1"'])
        self.assertEqual(change("''-Lab 1"), ["location \"''-Lab 1\""])
        self.assertEqual(change("-Lab 1"), ['location "-Lab 1"'])
        self.assertEqual(change("'"), ['location "\'"'])
        with self.assertRaises(ValueError):
            change("'=Lab 1")

    def test_location_readback_checked_on_its_own(self):
        send = self.w.send_command

        def wrong_location(cmd, **kw):
            value = send(cmd, **kw)
            if cmd.split()[3:4] == ["location"]:
                self.state["Cisco AP Location"] = "Somewhere else"
            return value

        self.prepare_cutover()
        with mock.patch.object(self.w, "send_command", wrong_location):
            with self.assertRaisesRegex(ValueError, "Location readback failed"):
                self.apply_step("cutover", "CUTOVER 1")
        self.assertNotIn(t.STATIC_CMD, self.w.changes)

    def test_controller_readback_checked_on_its_own(self):
        send = self.w.send_command

        def wrong_controller(cmd, **kw):
            value = send(cmd, **kw)
            if cmd.split()[3:4] == ["controller"]:
                self.state["Primary Cisco Controller Name"] = "OTHER"
            return value

        self.prepare_cutover()
        with mock.patch.object(self.w, "send_command", wrong_controller):
            with self.assertRaisesRegex(ValueError, "Controller readback failed"):
                self.apply_step("cutover", "CUTOVER 1")
        self.assertNotIn(t.STATIC_CMD, self.w.changes)

    def test_identity_checked_before_settings(self):
        self.prepare_cutover(name="AP-OLD")
        self.swap_before_execute(name="AP-OTHER")
        with self.assertRaisesRegex(ValueError, "Check AP identity before settings"):
            self.apply_step("cutover", "CUTOVER 1")
        self.assertEqual(self.settings_sent(), [])

    def test_serial_checked_before_settings(self):
        self.prepare_cutover(name="AP-OLD")
        self.swap_before_execute(serial="FCW9999ZZZZ")
        with self.assertRaisesRegex(ValueError, "Serial mismatch before settings"):
            self.apply_step("cutover", "CUTOVER 1")
        self.assertEqual(self.settings_sent(), [])

    def add_conflict(self):
        self.w.aps[t.OTHER_MAC] = dict(t.old_ap(), name="OTHER", radio="0010.2030.4071")

    def test_conflict_arriving_during_preferences_blocks_handoff(self):
        send = self.w.send_command

        def add_after_settings(cmd, **kwargs):
            value = send(cmd, **kwargs)
            if " controller primary " in cmd:
                self.add_conflict()
            return value

        with mock.patch.object(self.w, "send_command", add_after_settings):
            with self.assertRaisesRegex(ValueError, "Another joined AP"):
                self.apply_step("cutover", "CUTOVER 1")
        self.assertNotIn(t.STATIC_CMD, self.w.changes)
        self.assertIn("Inspect current AP (possibly partial): AP-OLD", self.output)
        self.assertIn(t.OLD_MAC, self.w.cfg)

    def test_duplicate_after_static_handoff_blocks_noop_validate_and_cleanup(self):
        self.apply_step("cutover", "CUTOVER 1")
        self.add_conflict()
        self.w.changes.clear()
        for mode in ("cutover", "validate", "cleanup"):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.run_mode(mode, apply=mode != "validate")
            self.assertIn("Another joined AP uses destination address", self.output)
        self.assertFalse(self.w.changes)
        self.assertIn(t.OLD_MAC, self.w.cfg)

    def test_unexpected_controller_blocks_all_roles_and_partial_live_pairs(self):
        self.apply_step("cutover", "CUTOVER 1")
        self.w.changes.clear()
        for role in m.ROLES:
            for suffix in ("Name", "IP Address"):
                with self.subTest(role=role, suffix=suffix):
                    original = self.r.copy()
                    self.r.update({role + "_WLC": "", role + "_IP": ""})
                    self.save()
                    key = role + " Cisco Controller " + suffix
                    value = self.state.pop(key)
                    for mode in ("cutover", "validate", "cleanup"):
                        with self.assertRaises(ValueError):
                            self.run_mode(mode, apply=mode != "validate")
                        self.assertIn(f"Unexpected {role} controller", self.output)
                    self.state[key] = value
                    self.r = original
        self.assertFalse(self.w.changes)

    def test_unexpected_full_primary_pair(self):
        self.prepare_cutover(Primary_IP="0.0.0.0", Primary_WLC="Not Configured")
        self.state["Primary Cisco Controller Name"] = "UNEXPECTED"
        self.state["Primary Cisco Controller IP Address"] = "192.0.2.47"
        with self.assertRaises(ValueError):
            self.run_mode("cutover", apply=True)
        self.assertIn("Unexpected Primary controller", self.output)
        self.assertFalse(self.w.changes)
        self.state["Primary Cisco Controller Name"] = "Not Configured"
        self.state["Primary Cisco Controller IP Address"] = "0.0.0.0"
        self.run_mode("cutover")

    def test_balanced_location_quotes_round_trip(self):
        self.prepare_cutover(Location='"East Wing 123"')
        self.apply_step("cutover", "CUTOVER 1")
        self.assertIn('ap name AP-OLD location "East Wing 123"', self.w.changes)
        self.state["Cisco AP Location"] = '"East Wing 123"'
        self.run_mode("validate")

    def test_unsafe_location_still_blocks_before_rename(self):
        for value in ('"Room', 'Room"', '""Room""', 'Room\nOffice', 'Room "A"'):
            with self.subTest(location=value), self.assertRaises(ValueError):
                self.prepare_cutover(Location=value)
                self.run_mode("cutover", apply=True)
            self.assertIn("Unsupported characters", self.output)
            self.assertFalse(self.w.changes)

    def stage_for_primary(self):
        self.w.aps[t.OLD_MAC] = t.old_ap()
        self.w.cfg[t.NEW_MAC] = dict(zip(m.KEYS, t.STAGING))
        self.w.aps[t.NEW_MAC]["name"] = "AP-LAB"

    def prefer(self, apply=True, primary=("wlc", "192.0.2.9"), host="192.0.2.9"):
        args = t.Namespace(mode="verify", csv=self.csv, only=[], batch=[], host=host, primary=primary,
                           image=t.IMAGE, apply=apply)
        with mock.patch("builtins.input", return_value="VERIFY 1"), t.contextlib.redirect_stdout(t.io.StringIO()):
            m.run(args, self.w)

    def test_preference_through_cutover(self):
        self.stage_for_primary()
        before = self.csv.read_bytes()
        self.prefer(apply=False)
        self.assertEqual(self.csv.read_bytes(), before)
        self.assertFalse(self.w.changes)
        self.prefer()
        self.assertEqual(self.w.changes, [
            f"ap name AP-LAB name {t.TEMP}", f"ap name {t.TEMP} controller primary wlc 192.0.2.9"
        ])
        with self.csv.open(encoding="utf-8-sig") as f:
            record = next(csv.DictReader(f))
        self.assertEqual(record["Primary_WLC"], "A")
        self.assertEqual(record["Replacement_Primary_WLC"], "wlc")
        self.assertEqual(record["Replacement_Primary_IP"], "192.0.2.9")
        self.assertEqual(record["Secondary_WLC"], "B")
        self.w.changes.clear()
        self.prefer(primary=None)
        self.assertFalse(self.w.changes)
        self.w.unplug(t.NEW_MAC)
        self.apply_step("provision", "PROVISION 1")
        self.w.unplug(t.OLD_MAC)
        self.w.join_new("192.0.2.50")
        self.w.aps[t.NEW_MAC]["name"] = t.TEMP
        self.apply_step("cutover", "CUTOVER 1")
        self.assertEqual(self.state["Primary Cisco Controller Name"], "wlc")
        self.assertEqual(self.state["Secondary Cisco Controller Name"], "B")
        self.assertEqual(self.state["Tertiary Cisco Controller Name"], "C")
        self.run_mode("validate")
        self.state["Primary Cisco Controller Name"] = "A"
        for mode in ("validate", "cleanup"):
            with self.assertRaises(ValueError):
                self.run_mode(mode)

    def test_preference_wrong_controller_or_duplicate_role(self):
        self.stage_for_primary()
        for pair in [("other", "192.0.2.9"), ("wlc", "192.0.2.8"), ("wlc", "bad")]:
            with self.assertRaises(ValueError):
                self.prefer(primary=pair)
        with self.assertRaisesRegex(ValueError, "Secondary"):
            self.prefer(primary=("wlc", "192.0.2.3"), host="192.0.2.3")
        self.state["Tertiary Cisco Controller Name"] = "WLC"
        with self.assertRaisesRegex(ValueError, "blocked"):
            self.prefer()
        self.assertFalse(self.w.changes)

    def test_failed_preference_readback_does_not_certify(self):
        self.stage_for_primary()
        self.fail = True
        before = self.csv.read_bytes()
        with self.assertRaisesRegex(ValueError, "Controller readback failed"):
            self.prefer()
        self.assertEqual(self.csv.read_bytes(), before)
        self.fail = False
        self.prefer()
        self.w.unplug(t.NEW_MAC)
        data = self.csv.read_text(encoding="utf-8-sig")
        self.csv.write_text(data.replace(",wlc,192.0.2.9", ",other,192.0.2.9"), encoding="utf-8-sig")
        with self.assertRaises(ValueError):
            self.run_mode("provision")
        self.assertIn("staging confirmation", self.output)

    def test_read_only_audit_distinguishes_live_and_offline(self):
        self.state["Primary Cisco Controller Name"] = "wlc"
        self.state["Primary Cisco Controller IP Address"] = "192.0.2.9"
        offline = t.FakeController()
        offline.cfg[t.NEW_MAC] = dict(zip(m.KEYS, t.STAGING))
        before = self.csv.read_bytes()
        selected = [self.r]
        snapshots = {"a": m.audit_snapshot(offline, selected), "b": m.audit_snapshot(self.w, selected)}
        with t.contextlib.redirect_stdout(t.io.StringIO()):
            report = m.write_audit(self.csv, selected, snapshots)
        with report.open(encoding="utf-8-sig") as f:
            row = next(csv.DictReader(f))
        self.assertEqual(row["Listed_on"], "b")
        self.assertEqual(row["a_Mapping"], "Staging")
        self.assertEqual(row["b_Mapping"], "Production")
        self.assertEqual(row["b_State"], "Registered")
        self.assertEqual(row["a_Primary"], "Unknown")
        self.assertEqual(row["b_Primary"], "wlc 192.0.2.9")
        self.assertEqual(row["Verified_Primary"], "Unknown")
        self.assertEqual(self.csv.read_bytes(), before)
        self.assertFalse(offline.changes or self.w.changes)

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
        self.assertNotEqual(self.staged_cell(), "")
        self.restore(1)
        self.assertFalse(self.wlc.changes)
        self.assertEqual(self.staged_cell(), "")
        self.assertEqual(len(list((self.dir / "ap_logs").glob("*_before_restore.csv"))), 1)
        self.assertIn("Nothing to apply", self.restore())

    def staged_cell(self):
        with self.csv.open(encoding="utf-8-sig") as f:
            return next(csv.DictReader(f))["Verified_Staging"]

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


class RetrySafety(t.LifecycleBase):
    def setUp(self):
        super().setUp()
        self.apply_step("stage", "STAGE 1")
        self.wlc.join_new("198.51.100.45")
        self.apply_step("verify", "VERIFY 1", t.IMAGE)
        self.wlc.aps[t.NEW_MAC]["name"] = "AP0010.2030.4060"
        self.wlc.changes.clear()

    def test_failed_apply_preflight_invalidates_old_confirmation(self):
        before = self.csv.read_bytes()
        with self.assertRaises(ValueError):
            self.run_mode("verify", apply=True, image="99.1.1")
        self.assertEqual(self.prompted, 0)
        self.assertFalse(self.wlc.changes)
        self.assertTrue(any(p.read_bytes() == before for p in self.dir.glob("ap_logs/*_before_verify.csv")))
        self.wlc.unplug(t.NEW_MAC)
        with self.assertRaises(ValueError):
            self.run_mode("provision", apply=True)
        self.assertIn("staging confirmation", self.output)
        self.assertFalse(self.wlc.changes)

    def test_failed_preview_does_not_edit_csv(self):
        before = self.csv.read_bytes()
        with self.assertRaises(ValueError):
            self.run_mode("verify", image="99.1.1")
        self.assertEqual(self.csv.read_bytes(), before)

    def test_production_evidence_survives_mistaken_verify(self):
        self.wlc.cfg[t.NEW_MAC] = dict(zip(m.KEYS, t.PROD))
        before = self.csv.read_bytes()
        with self.assertRaises(ValueError):
            self.run_mode("verify", apply=True, image=t.IMAGE)
        self.assertEqual(self.csv.read_bytes(), before)

    def test_interrupted_detail_read_invalidates_staged_evidence(self):
        send = self.wlc.send_command

        def interrupted(cmd, **kwargs):
            if cmd == "show ap name AP0010.2030.4060 config general":
                raise TimeoutError("detail read interrupted")
            return send(cmd, **kwargs)

        with mock.patch.object(self.wlc, "send_command", interrupted), self.assertRaises(TimeoutError):
            self.run_mode("verify", apply=True, image=t.IMAGE)
        self.wlc.unplug(t.NEW_MAC)
        with self.assertRaises(ValueError):
            self.run_mode("provision", apply=True)
        self.assertIn("staging confirmation", self.output)

    def test_successful_retry_restores_evidence(self):
        with self.assertRaises(ValueError):
            self.run_mode("verify", apply=True, image="99.1.1")
        self.apply_step("verify", "VERIFY 1", t.IMAGE)
        self.wlc.unplug(t.NEW_MAC)
        self.apply_step("provision", "PROVISION 1")


class BatchRecovery(t.BatchHelpers):
    def setUp(self):
        super().setUp()
        self.build(specs=t.BatchHelpers.SPECS[:3])

    def test_late_drift_in_last_row_blocks_first_write(self):
        snapshot = m.Controller.snapshot
        calls = 0

        def drift(c):
            nonlocal calls
            calls += 1
            if calls == 2:
                self.wlc.unplug(self.old(2))
            snapshot(c)

        with mock.patch.object(m.Controller, "snapshot", drift), self.assertRaises(ValueError):
            self.apply_step("stage", "STAGE 3")
        self.assertEqual(self.prompted, 1)
        self.assertFalse(self.wlc.changes)

    def test_mid_batch_stop_records_progress_and_replans_only_remaining(self):
        send = self.wlc.send_config_set

        def fail_second(cmds, **kwargs):
            if self.new(1) in cmds[0]:
                raise TimeoutError("simulated disconnect")
            return send(cmds, **kwargs)

        with mock.patch.object(self.wlc, "send_config_set", fail_second), self.assertRaises(TimeoutError):
            self.apply_step("stage", "STAGE 3")
        log = next(self.dir.glob("ap_logs/*_stage.log")).read_text(encoding="utf-8")
        self.assertIn("Completed sequences: AP-A1", log)
        self.assertIn("Inspect current AP (possibly partial): AP-A2", log)
        self.assertIn("Not started: AP-B1", log)
        self.assertEqual(self.changed_macs(), {0})
        self.wlc.changes.clear()
        self.apply_step("stage", "STAGE 2")
        self.assertEqual(self.changed_macs(), {1, 2})
