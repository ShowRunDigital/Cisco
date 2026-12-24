"""Round 5 tests: one rule for per-sample unknowns, label text, run_info, gaps,
control characters, and guards that must survive mutation.

Fixtures and placeholders only. Shares the fixtures of the earlier test files.
"""

import unittest
from pathlib import Path
from unittest import mock

from test_round4 import OfflineBase
from test_wireless_client_check import (
    MAC,
    Base,
    S,
    controller,
    detail_text,
    log_text,
    make_report,
    rf_text,
    summary_text,
    wcc,
)

REJECT = "% Invalid input detected at '^' marker.\n"


def unreadable(index):
    s = wcc.new_sample(index)
    s.update(absent="unreadable")
    s["why"].update(summary=REJECT.strip(), detail="controller rejected the command")
    return s


def not_found(index):
    s = wcc.new_sample(index)
    s["absent"] = "not_found"
    return s


# ------------------------------------------------- 1. one rule for unknowns


class PerSampleUnknowns(unittest.TestCase):
    def test_each_key_metric_missing_in_a_later_sample_blocks_the_all_clear(self):
        seen = []
        for key in wcc.KEY_METRICS:
            with self.subTest(key=key):
                an = wcc.analyse(make_report([S(1), S(2, **{key: None})]))
                self.assertIn(key, an.key_unknown)
                self.assertEqual(an.findings, [])
                self.assertEqual(an.cause_state, "undetermined")
                seen.append(key)
        self.assertEqual(seen, list(wcc.KEY_METRICS))  # collected all five

    def test_each_key_metric_missing_in_an_earlier_sample_blocks_too(self):
        for key in wcc.KEY_METRICS:
            with self.subTest(key=key):
                an = wcc.analyse(make_report([S(1, **{key: None}), S(2)]))
                self.assertIn(key, an.key_unknown)

    def test_negative_every_sample_read_keeps_the_all_clear(self):
        an = wcc.analyse(make_report([S(1), S(2), S(3)]))
        self.assertEqual(an.key_unknown, [])
        self.assertEqual(an.findings, [])
        self.assertEqual(an.cause_state, "none")

    def test_reason_names_the_unreadable_samples_and_why(self):
        bad = S(2, util=None, interference=None, noise=None)
        bad["why"]["rf"] = "controller rejected the command"
        third = S(3, rssi=None)
        an = wcc.analyse(make_report([S(1), bad, third]))
        reasons = dict(an.unknown)
        self.assertIn("sample 2", reasons["util"])
        self.assertIn("controller rejected the command", reasons["util"])
        self.assertIn("sample 3", reasons["rssi"])
        self.assertNotIn("sample 1", reasons["util"])

    def test_single_sample_reason_is_unchanged(self):
        s = S(1, rssi=None)
        s["why"]["detail"] = "controller rejected the command"
        reasons = dict(wcc.analyse(make_report([s])).unknown)
        self.assertEqual(reasons["rssi"], "controller rejected the command")

    def test_real_findings_from_readable_samples_are_still_reported(self):
        an = wcc.analyse(make_report([S(1, rssi=-80), S(2, rssi=None)]))
        self.assertIn("Weak signal", [f[0] for f in an.findings])
        self.assertIn("rssi", an.key_unknown)
        an = wcc.analyse(make_report([S(1, util=95), S(2, util=None)]))
        self.assertIn("Busy channel", [f[0] for f in an.findings])
        self.assertIn("util", an.key_unknown)

    def test_band_conflict_is_an_instance_of_the_rule(self):
        bad = S(2, util=None, noise=None, interference=None, band=None)
        bad["band_conflict"] = True
        bad["why"]["rf"] = "--band conflicts with the Protocol band; RF check skipped"
        an = wcc.analyse(make_report([S(1), bad]))
        reasons = dict(an.unknown)
        self.assertIn("sample 2", reasons["util"])
        self.assertIn("--band conflicts", reasons["util"])

    def test_unreadable_sample_cannot_launder_an_all_clear(self):
        an = wcc.analyse(make_report([S(1), unreadable(2)]))
        self.assertEqual(sorted(an.key_unknown), sorted(wcc.KEY_METRICS))
        self.assertIn("sample 2", dict(an.unknown)["state"])

    def test_absent_before_appearing_is_a_finding_not_an_all_clear(self):
        an = wcc.analyse(make_report([not_found(1), S(2)]))
        self.assertTrue(an.findings)
        self.assertIn("absent", an.finding_keys)

    def test_every_not_found_sample_is_covered_by_a_finding(self):
        for samples in (
            [not_found(1)],
            [not_found(1), S(2)],
            [S(1), not_found(2)],
            [S(1), not_found(2), S(3)],
            [S(1), not_found(2), not_found(3)],
            [not_found(1), not_found(2), S(3), not_found(4)],
        ):
            with self.subTest(n=len(samples)):
                self.assertTrue(wcc.analyse(make_report(samples)).findings)

    def test_no_samples_is_never_clear(self):
        an = wcc.analyse(make_report([]))
        self.assertEqual(sorted(an.key_unknown), sorted(wcc.KEY_METRICS))


class PerSampleUnknownsEndToEnd(Base):
    def assert_no_all_clear(self, responses, *metrics, extra=("--repeat", "2")):
        code = self.run_main(responses, extra=extra)
        self.assertEqual(code, 3, self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        for metric in metrics:
            self.assertIn(f"{metric} [key]", self.stdout)
        return code

    def test_rejected_auto_rf_in_sample_2(self):
        self.assert_no_all_clear(
            controller(rf=[rf_text(), REJECT]),
            "Channel utilisation",
            "Interference on the serving channel",
        )
        self.assertIn("sample 2", self.stdout)

    def test_unusual_ap_name_in_sample_2(self):
        details = [detail_text(), detail_text(ap="bad;name")]
        self.assert_no_all_clear(controller(detail=details), "Channel utilisation")
        self.assertIn("unusual characters", self.stdout)

    def test_roam_to_an_ap_whose_band_cannot_be_told(self):
        later = detail_text(ap="OTHER-AP-02", protocol="802.11ax", channel="36")
        self.assert_no_all_clear(
            controller(detail=[detail_text(), later]), "Channel utilisation"
        )

    def test_rssi_or_snr_missing_in_sample_2(self):
        for label, metric in (
            ("Radio Signal Strength", "RSSI"),
            ("Signal to Noise", "SNR"),
        ):
            self.out = self.out.parent / f"o_{metric}"
            details = [detail_text(), detail_text(omit=(label,))]
            self.assert_no_all_clear(controller(detail=details), metric)

    def test_sample_2_unreadable_entirely(self):
        responses = controller(
            summary=[summary_text(), REJECT], detail=[detail_text(), REJECT]
        )
        self.assert_no_all_clear(responses, "Client state", "RSSI")

    def test_client_absent_at_sample_1_then_present_is_not_clear(self):
        responses = controller(summary=[summary_text(present=False), summary_text()])
        self.assertEqual(self.run_main(responses, extra=("--repeat", "2")), 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertIn("appeared at sample 2", self.stdout)

    def test_negative_healthy_repeat_is_still_exit_0(self):
        self.assertEqual(self.run_main(extra=("--repeat", "3")), 0)
        self.assertIn("NO PROBLEMS FOUND", self.stdout)


class PerSampleUnknownsOffline(OfflineBase):
    def test_repro_round_trip_is_not_clear(self):
        code, live_dir = self.live(
            controller(rf=[rf_text(), REJECT]), ("--repeat", "2")
        )
        self.assertEqual(code, 3)
        off = self.offline(live_dir)
        self.assert_same_outcome(live_dir, self.run_dir(), code, off)
        self.assertNotIn("NO PROBLEMS", self.stdout)


# ------------------------------------------------- 2. label text on structured lines


class StructuredLabelText(Base):
    LABELS = (
        "Client State : Associated",
        "Number of Packets Sent to Client : 1000",
        "Signal to Noise Ratio : 40",
        "Policy Manager State : Run",
    )

    def test_redactor_keeps_structured_labels_and_the_command_line(self):
        for user in ("Client", "Number", "Sent", "State", "Signal", "Noise", "show",
                     "wireless", "mac-address", "detail", "controller"):  # fmt: skip
            with self.subTest(user=user):
                red = wcc.Redactor(users=[user])
                red.add_known_mac(MAC)
                for line in self.LABELS:
                    self.assertEqual(red.apply("  " + line), "  " + line)
                header = red.apply_header(
                    f"# show wireless client mac-address {MAC} detail\n"
                    "# FAILED: controller rejected the command"
                )
                self.assertIn("# show wireless client mac-address ", header)
                self.assertIn(
                    " detail\n# FAILED: controller rejected the command", header
                )
                self.assertNotIn(MAC, header)  # MAC redaction still applies

    def test_negative_user_in_a_free_value_is_still_masked(self):
        red = wcc.Redactor(users=["Client"])
        self.assertEqual(
            red.apply("Previous Owner : client"), "Previous Owner : USER-1"
        )
        self.assertEqual(red.apply("client joined", structured=False), "USER-1 joined")

    def test_names_are_still_removed_from_the_command_line(self):
        red = wcc.Redactor(users=["show"])
        red.add_name("ap", "LAB-AP-07")
        self.assertEqual(
            red.apply_header("# show ap auto-rf dot11 5ghz LAB-AP-07"),
            "# show ap auto-rf dot11 5ghz AP-1",
        )

    def test_end_to_end_capture_and_offline_with_a_label_word_username(self):
        responses = controller(detail=detail_text(user="client"), rf=REJECT)
        self.run_main(responses, extra=("--capture",))
        raw = self.run_dir() / "raw"
        detail = next(raw.glob("*client_detail_s1.txt")).read_text(encoding="utf-8")
        for line in self.LABELS:
            self.assertIn(line, detail)
        self.assertTrue(detail.startswith("# show wireless client mac-address "))
        rf = next(raw.glob("*auto_rf_s1.txt")).read_text(encoding="utf-8")
        self.assertIn("# FAILED: controller rejected the command", rf)


# ------------------------------------------------- 3. run_info digits


class RunInfoDigits(OfflineBase):
    def test_unicode_digits_are_ignored_not_a_crash(self):
        for value in ("²", "①", "٣", "1²", " ", "-1"):
            with self.subTest(value=value):
                notes = []
                info = wcc.parse_run_info(
                    f"samples_requested: {value}\nsamples_taken: {value}\n", notes
                )
                self.assertEqual(info, {})
                self.assertEqual(len(notes), 2)
        notes = []
        self.assertEqual(
            wcc.parse_run_info("samples_requested: 3\n", notes),
            {"samples_requested": 3},
        )

    def test_end_to_end_no_traceback(self):
        _, live_dir = self.live()
        copy = self.copy_of(live_dir)
        (copy / "raw" / "run_info.txt").write_text(
            "samples_requested: ²\nsamples_taken: ①\n", encoding="utf-8"
        )
        self.assertIn(self.offline(copy), (1, 3))
        self.assertNotIn("NO PROBLEMS", self.stdout)


# ------------------------------------------------- 4. missing samples, no run_info


class CaptureGaps(OfflineBase):
    def three_samples(self):
        code, live_dir = self.live(extra=("--repeat", "3"))
        self.assertEqual(code, 0)
        return self.copy_of(live_dir)

    def test_missing_middle_sample_is_not_counted_as_done(self):
        copy = self.three_samples()
        removed = 0
        for p in (copy / "raw").glob("*_s2.txt"):
            p.unlink()
            removed += 1
        self.assertGreaterEqual(removed, 2)
        self.assertEqual(self.offline(copy), 1)
        self.assertIn("Samples: 2 of 3", self.stdout)
        self.assertIn("RESULT: INCOMPLETE", self.stdout)
        self.assertIn("sample 2", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_missing_last_sample_with_run_info_is_incomplete(self):
        copy = self.three_samples()
        for p in (copy / "raw").glob("*_s3.txt"):
            p.unlink()
        self.assertEqual(self.offline(copy), 1)
        self.assertIn("Samples: 2 of 3", self.stdout)

    def test_no_run_info_gives_no_all_clear(self):
        copy = self.three_samples()
        (copy / "raw" / "run_info.txt").unlink()
        self.assertEqual(self.offline(copy), 3)
        self.assertIn("RESULT: INCOMPLETE", self.stdout)
        self.assertIn("run_info.txt", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_no_run_info_still_reports_findings(self):
        responses = controller(detail=detail_text(rssi="-80 dBm"))
        _, live_dir = self.live(responses)
        copy = self.copy_of(live_dir)
        (copy / "raw" / "run_info.txt").unlink()
        self.assertEqual(self.offline(copy), 3)
        self.assertIn("Weak signal", self.stdout)

    def test_unusable_samples_requested_is_the_same_as_no_run_info(self):
        copy = self.three_samples()
        (copy / "raw" / "run_info.txt").write_text(
            "samples_requested: lots\nsamples_taken: 3\n", encoding="utf-8"
        )
        self.assertEqual(self.offline(copy), 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_negative_complete_capture_is_still_clear(self):
        copy = self.three_samples()
        self.assertEqual(self.offline(copy), 0)
        self.assertIn("NO PROBLEMS FOUND", self.stdout)


# ------------------------------------------------- 5. control characters


class ControlCharacters(Base):
    BAD = ("\x1b", "\x07", "\x00", "\x9b", "\x08", "\u202e")

    def test_control_characters_never_reach_screen_or_files(self):
        responses = controller(
            log=log_text(extra=("2026/12/24 10:23:10 bad\x1b[31m text\x07\tend",)),
            mobility_history="Roam\x1b]0;title\x07 done\x00\x9b\u202e\n",
            detail=detail_text(ap="AP\x08\x1bX"),
        )
        self.run_main(responses, extra=("--capture",))
        texts = {"stdout": self.stdout, **self.all_text(self.run_dir())}
        for name, text in texts.items():
            for ch in self.BAD:
                self.assertNotIn(ch, text, f"{name} {ch!r}")
        events = (self.run_dir() / "events.txt").read_text(encoding="utf-8")
        self.assertIn("\\x1b[31m", events)  # escaped, so the reader can see it
        self.assertIn("\tend", events)  # tabs are kept
        self.assertGreater(events.count("\n"), 3)  # newlines are kept

    def test_helper_keeps_newlines_and_tabs(self):
        self.assertEqual(wcc.no_controls("a\tb\nc\r\nd"), "a\tb\nc\nd")
        self.assertEqual(wcc.no_controls("x\x1by\rz"), "x\\x1by\\x0dz")
        self.assertEqual(wcc.no_controls("plain"), "plain")


# ------------------------------------------------- 6. guards that survive mutation


class GuardsRound5(OfflineBase):
    def setUp(self):
        super().setUp()
        _, live_dir = self.live()
        self.copy = self.copy_of(live_dir)
        self.raw = self.copy / "raw"

    def test_entry_cap_bites_just_above_and_not_at_the_limit(self):
        count = len(list(self.raw.iterdir()))
        self.assertGreater(count, 3)
        with mock.patch.object(wcc, "MAX_CAPTURE_ENTRIES", count):
            self.assertEqual(self.offline(self.copy), 0)
        self.out = Path(self._tmp.name) / "offline_cap"
        with mock.patch.object(wcc, "MAX_CAPTURE_ENTRIES", count - 1):
            self.assertEqual(self.offline(self.copy), 1)
        self.assertIn(f"more than {count - 1} entries", self.stderr)
        self.assertEqual(wcc.MAX_CAPTURE_ENTRIES, 5000)

    def test_sample_guard_bites_above_1000_only(self):
        detail = next(self.raw.glob("*_client_detail_s1.txt"))
        (self.raw / "999_client_summary_s1001.txt").write_text(
            "# show wireless client summary\nNumber of Clients: 0\n", encoding="utf-8"
        )
        self.assertEqual(self.offline(self.copy), 1)
        self.assertIn("more than 1000 samples", self.stderr)
        (self.raw / "999_client_summary_s1001.txt").unlink()
        (self.raw / "998_client_detail_s1000.txt").write_text(
            detail.read_text(encoding="utf-8"), encoding="utf-8"
        )
        self.out = Path(self._tmp.name) / "offline_1000"
        self.offline(self.copy)
        self.assertNotIn("more than 1000 samples", self.stderr)
        self.assertIn("Samples: 2 of 1000", self.stdout)

    def test_failed_file_maps_to_transport_or_rejection(self):
        _, ok = wcc.parse_capture_text("# show x\n# FAILED: OSError\n")
        self.assertTrue(ok.transport)
        self.assertEqual(ok.error, "OSError")
        _, rej = wcc.parse_capture_text(
            "# show x\n# FAILED: controller rejected the command\n% Invalid input\n"
        )
        self.assertFalse(rej.transport)
        _, odd = wcc.parse_capture_text("# show x\n# FAILED: two words!\n")
        self.assertTrue(odd.transport)
        self.assertEqual(odd.error, "error text not understood")
        _, fine = wcc.parse_capture_text("# show x\nall good\n")
        self.assertTrue(fine.ok)

    def test_failed_file_ends_the_offline_run_as_a_transport_failure(self):
        rf = next(self.raw.glob("*_auto_rf_s1.txt"))
        rf.write_text("# show ap auto-rf\n# FAILED: OSError\n", encoding="utf-8")
        self.assertEqual(self.offline(self.copy), 1)
        self.assertIn("connection problem", self.stdout + self.stderr)
        self.out = Path(self._tmp.name) / "offline_rej"
        rf.write_text(
            "# show ap auto-rf\n# FAILED: controller rejected the command\n% Invalid\n",
            encoding="utf-8",
        )
        self.assertEqual(self.offline(self.copy), 3)

    def test_log_without_a_window_is_not_judged(self):
        log = next(self.raw.glob("*_wireless_log.txt"))
        body = log.read_text(encoding="utf-8").split("\n", 1)[1]
        many = "".join(f"x Association received y {i}\n" for i in range(50))
        log.write_text(
            "# show logging profile wireless\n" + body + many, encoding="utf-8"
        )
        self.offline(self.copy)
        self.assertIn("log window could not be read", self.stdout)
        self.assertNotIn("Many associations", self.stdout)

    def test_collect_never_reads_the_log_when_hours_is_none(self):
        report = make_report([])
        report.log = None
        sess = mock.Mock()
        sess.run.return_value = wcc.Result(True, summary_text(present=False))
        wcc.collect(sess, report, 1, 0, None)
        labels = [c.args[1] for c in sess.run.call_args_list]
        self.assertNotIn("wireless_log", labels)
        self.assertIn("log window", report.log_error)

    def test_placeholder_user_is_never_learned_as_a_username(self):
        report = make_report([S(1)])
        report.session = wcc.Session(None)
        report.session.log.append(
            (
                "client_detail_s1",
                "show x",
                wcc.Result(True, "user: <user>\nuser: dave\n"),
            )
        )
        args = mock.Mock(output=Path(self._tmp.name) / "p", capture=False)
        with mock.patch("builtins.print"):
            wcc.publish(report, args)
        self.assertIn("dave", report.users)
        self.assertNotIn("<user>", report.users)

    def test_incomplete_line_is_written_to_run_info(self):
        info = (self.raw / "run_info.txt").read_text(encoding="utf-8")
        self.assertNotIn("incomplete:", info)  # negative: a complete run
        responses = controller(detail=[detail_text(), OSError("gone")])
        self.out = Path(self._tmp.name) / "live_stopped"
        self.assertEqual(
            self.run_main(responses, extra=("--capture", "--repeat", "2")), 1
        )
        info = (self.run_dir() / "raw" / "run_info.txt").read_text(encoding="utf-8")
        self.assertRegex(info, r"(?m)^incomplete: connection problem: .*OSError")
        self.assertIn("samples_requested: 2", info)


if __name__ == "__main__":
    unittest.main()
