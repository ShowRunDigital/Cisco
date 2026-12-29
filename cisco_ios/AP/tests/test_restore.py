import csv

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
