"""Round 4 tests: likely-cause verdict, offline re-check, and the open minor findings.

Fixtures and placeholders only. Shares the fixtures of test_wireless_client_check.
"""

import contextlib
import io
import os
import shutil
import sys
import unittest
from pathlib import Path
from unittest import mock

from test_wireless_client_check import (
    AP,
    HERE,
    LOGIN,
    MAC,
    USER,
    Base,
    S,
    controller,
    detail_text,
    log_text,
    make_report,
    rf_text,
    wcc,
)

README = HERE.parent / "README.md"


def section(text, prefix):
    """Lines from the first line starting with `prefix` to the next blank line."""
    out, on = [], False
    for line in text.splitlines():
        if line.startswith(prefix):
            on = True
        elif on and not line.strip():
            break
        if on:
            out.append(line)
    return out


def snapshot(folder):
    return {
        str(p.relative_to(folder)): p.read_bytes()
        for p in sorted(folder.rglob("*"))
        if p.is_file()
    }


# ------------------------------------------------------------------ A. verdict


class Verdict(unittest.TestCase):
    def run_verdict(self, samples, **kw):
        report = make_report(samples, **kw)
        an = wcc.analyse(report)
        return report, an, "\n".join(wcc.render(report, an, None))

    def keys(self, an):
        return [c["key"] for c in an.causes]

    def test_one_finding_gives_one_cause_with_values_and_a_next_step(self):
        _, an, text = self.run_verdict([S(rssi=-80, snr=15)])
        self.assertEqual(self.keys(an), ["coverage"])
        cause = an.causes[0]
        self.assertIn("-80", " ".join(cause["evidence"]))
        self.assertTrue(cause["next"])
        self.assertIn("LIKELY CAUSE", text)
        # above the finding list
        self.assertLess(text.index("LIKELY CAUSE"), text.index("1. Weak signal"))

    def test_ranking_rule_connection_coverage_channel_roaming_link(self):
        samples = [S(state="Webauth", rssi=-80, util=90, retries=300)]
        _, an, text = self.run_verdict(samples, assoc=20)
        self.assertEqual(
            self.keys(an), ["connection", "coverage", "channel", "roaming", "link"]
        )
        self.assertIn("MOST LIKELY", text)
        for cause in an.causes:
            self.assertTrue(cause["evidence"], cause["key"])
            self.assertTrue(cause["next"], cause["key"])

    def test_ranking_is_not_the_order_findings_were_found_in(self):
        _, an, _ = self.run_verdict([S(retries=300, drops=50, util=90)])
        self.assertEqual(self.keys(an), ["channel", "link"])

    def test_every_finding_belongs_to_exactly_one_cause(self):
        samples = [S(state="Webauth", rssi=-80, util=90, retries=300, drops=50)]
        _, an, _ = self.run_verdict(samples, assoc=20, deletes=1)
        self.assertEqual(len(an.finding_keys), len(an.findings))
        for key in an.finding_keys:
            self.assertIn(key, wcc.FINDING_CAUSE)
        shown = sum(len(c["findings"]) for c in an.causes)
        self.assertEqual(shown, len(an.findings))

    def test_no_cause_without_a_finding(self):
        # decrypt failures and a roam are notes; with nothing else they are no cause
        first = S(1, decrypt=0)
        second = S(2, ap="OTHER-AP", bssid="4444.5555.6666", decrypt=5)
        _, an, text = self.run_verdict([first, second])
        self.assertEqual(an.causes, [])
        self.assertEqual(an.cause_state, "none")
        self.assertIn("none found", text)
        self.assertIn("Also noted", text)
        self.assertIn("Decrypt failures", text)

    def test_notes_become_evidence_only_under_a_cause_that_has_a_finding(self):
        first = S(1, rssi=-80)
        second = S(2, rssi=-80, ap="OTHER-AP", bssid="4444.5555.6666")
        _, an, _ = self.run_verdict([first, second])
        self.assertEqual(self.keys(an), ["coverage"])  # a roam alone is not a cause
        self.assertFalse(any("Roam" in e for e in an.causes[0]["evidence"]))
        self.assertTrue(any("Roam between" in e for e in an.also))
        _, an, _ = self.run_verdict([first, second], assoc=20)
        self.assertEqual(self.keys(an), ["coverage", "roaming"])
        roaming = an.causes[1]
        self.assertTrue(any("Roam between" in e for e in roaming["evidence"]))

    def test_decrypt_and_2_4_ghz_are_contributing_notes(self):
        _, an, text = self.run_verdict([S(retries=300, decrypt=5, band="24ghz")])
        self.assertEqual(self.keys(an), ["link"])
        self.assertTrue(any("Decrypt" in e for e in an.causes[0]["evidence"]))
        self.assertIn("2.4 GHz", text)

    def test_clean_run_says_none_found_not_undetermined(self):
        _, an, text = self.run_verdict([S()])
        self.assertEqual(an.cause_state, "none")
        self.assertIn("LIKELY CAUSE: none found", text)
        self.assertNotIn("cannot be determined", text)

    def test_unknown_key_metric_without_findings_cannot_be_determined(self):
        _, an, text = self.run_verdict([S(rssi=None)])
        self.assertEqual(an.cause_state, "undetermined")
        self.assertIn("LIKELY CAUSE: cannot be determined", text)
        self.assertIn("RSSI", section(text, "LIKELY CAUSE")[0])
        self.assertNotIn("NO PROBLEMS", text)
        self.assertNotIn("none found", text)

    def test_stopped_run_without_findings_cannot_be_determined(self):
        report = make_report([S()])
        report.requested, report.incomplete = 3, "connection problem: x"
        an = wcc.analyse(report)
        text = "\n".join(wcc.render(report, an, None))
        self.assertEqual(an.cause_state, "undetermined")
        self.assertIn("cannot be determined", text)
        self.assertIn("stopped early", section(text, "LIKELY CAUSE")[0])
        self.assertNotIn("NO PROBLEMS", text)

    def test_findings_with_an_unknown_key_metric_say_what_was_not_checked(self):
        _, an, text = self.run_verdict([S(rssi=-80, snr=None)])
        self.assertEqual(self.keys(an), ["coverage"])
        block = "\n".join(section(text, "LIKELY CAUSE"))
        self.assertIn("Not checked", block)
        self.assertIn("SNR", block)

    def test_client_not_on_controller_is_a_connection_cause(self):
        gone = wcc.new_sample(1)
        gone["absent"] = "not_found"
        _, an, text = self.run_verdict([gone])
        self.assertEqual(self.keys(an), ["connection"])
        self.assertIn("MOST LIKELY", text)

    def test_unknown_non_key_metrics_are_named_when_nothing_was_found(self):
        _, an, text = self.run_verdict([S(rate=None)])
        self.assertEqual(an.cause_state, "none")
        self.assertIn("Not checked", "\n".join(section(text, "LIKELY CAUSE")))

    def test_ranking_is_labelled_ours_and_documented(self):
        _, _, text = self.run_verdict([S(rssi=-80)])
        self.assertIn("OURS", "\n".join(section(text, "LIKELY CAUSE")))
        readme = README.read_text(encoding="utf-8")
        for word in ("LIKELY CAUSE", "OURS", "connection", "coverage", "channel",
                     "roaming", "link quality"):  # fmt: skip
            self.assertIn(word, readme)


class VerdictEndToEnd(Base):
    def test_exit_codes_are_unchanged_and_files_carry_the_verdict(self):
        self.assertEqual(self.run_main(), 0)
        self.assertIn("LIKELY CAUSE: none found", self.stdout)
        self.out = self.out.parent / "o2"
        weak = controller(detail=detail_text(rssi="-80 dBm"))
        self.assertEqual(self.run_main(weak), 3)
        self.assertIn("MOST LIKELY", self.stdout)
        text = (self.run_dir() / "findings.txt").read_text(encoding="utf-8")
        self.assertIn("MOST LIKELY", text)


# ------------------------------------------------------------------ B. offline


class OfflineBase(Base):
    def live(self, responses=None, extra=()):
        self.out = Path(self._tmp.name) / "live"
        code = self.run_main(responses, extra=("--capture", *extra))
        self.live_stdout = self.stdout
        return code, self.run_dir()

    def offline(self, path, extra=()):
        self.out = Path(self._tmp.name) / "offline"
        argv = ["--from-capture", str(path), "--output", str(self.out), *extra]
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(wcc, "open_session") as opener,
            mock.patch.object(wcc.getpass, "getpass") as password,
            mock.patch("builtins.input") as asked,
            mock.patch.object(wcc.time, "sleep") as sleeper,
            mock.patch.dict(sys.modules, {"netmiko": None}),
            contextlib.redirect_stdout(stdout),
            contextlib.redirect_stderr(stderr),
        ):
            try:
                code = wcc.main(argv)
            except SystemExit as exit_:
                code = exit_.code
        for mocked in (opener, password, asked, sleeper):
            mocked.assert_not_called()
        self.stdout, self.stderr = stdout.getvalue(), stderr.getvalue()
        self.assertNotIn("Traceback", self.stderr)
        return code

    def copy_of(self, folder, name="copy"):
        target = Path(self._tmp.name) / name
        shutil.copytree(folder, target)
        return target

    def read_csv(self, folder):
        import csv

        with (folder / "samples.csv").open(encoding="utf-8-sig", newline="") as h:
            return list(csv.DictReader(h))

    def assert_same_outcome(self, live_dir, off_dir, live_code, off_code):
        self.assertEqual(live_code, off_code)
        live = (live_dir / "findings.txt").read_text(encoding="utf-8")
        off = (off_dir / "findings.txt").read_text(encoding="utf-8")
        self.assertTrue(section(live, "RESULT"))
        for prefix in ("RESULT", "UNKNOWN"):  # UNKNOWN may be absent from both
            self.assertEqual(section(live, prefix), section(off, prefix), prefix)
        cols = ("present", "state", "band", "channel", "protocol", "rate", "rssi_dbm",
                "snr_db", "data_retries", "packets_sent", "tx_drops", "decrypt_failed",
                "mic_failed", "channel_util_pct", "noise_dbm", "interference_pct",
                "attached_clients", "username")  # fmt: skip
        rows_a, rows_b = self.read_csv(live_dir), self.read_csv(off_dir)
        self.assertEqual(len(rows_a), len(rows_b))
        for a, b in zip(rows_a, rows_b):
            self.assertEqual({c: a[c] for c in cols}, {c: b[c] for c in cols})


class OfflineRoundTrip(OfflineBase):
    def test_healthy_round_trip(self):
        code, live_dir = self.live()
        off_code = self.offline(live_dir)
        self.assertEqual(code, 0)
        self.assert_same_outcome(live_dir, self.run_dir(), code, off_code)
        self.assertIn("LIKELY CAUSE: none found", self.stdout)

    def test_findings_round_trip_with_verdict(self):
        responses = controller(
            detail=detail_text(rssi="-80 dBm", retries=300, state="Run"),
            log=log_text(deletes=2),
        )
        code, live_dir = self.live(responses)
        self.assertEqual(code, 3)
        off_code = self.offline(live_dir)
        self.assert_same_outcome(live_dir, self.run_dir(), code, off_code)
        live = (live_dir / "findings.txt").read_text(encoding="utf-8")
        off = (self.run_dir() / "findings.txt").read_text(encoding="utf-8")
        self.assertIn("MOST LIKELY", live)
        self.assertEqual(section(live, "LIKELY CAUSE"), section(off, "LIKELY CAUSE"))

    def test_repeat_samples_round_trip(self):
        details = [
            detail_text(retries=10, sent=1000),
            detail_text(retries=200, sent=1100),
            detail_text(retries=400, sent=1200),
        ]
        code, live_dir = self.live(controller(detail=details), ("--repeat", "3"))
        self.assertEqual(code, 3)
        off_code = self.offline(live_dir)
        self.assertEqual(len(self.read_csv(self.run_dir())), 3)
        self.assert_same_outcome(live_dir, self.run_dir(), code, off_code)
        self.assertIn("Many data retries", self.stdout)

    def test_accepts_the_run_folder_or_its_raw_folder(self):
        _, live_dir = self.live()
        self.assertEqual(self.offline(live_dir), 0)
        self.out = Path(self._tmp.name) / "offline2"
        self.assertEqual(self.offline(live_dir / "raw"), 0)

    def test_manual_band_round_trip(self):
        responses = controller(detail=detail_text(protocol="802.11ax", channel="36"))
        code, live_dir = self.live(responses, ("--band", "5"))
        self.assertEqual(code, 0)
        off_code = self.offline(live_dir)  # the band override comes from run_info
        self.assert_same_outcome(live_dir, self.run_dir(), code, off_code)
        self.out = Path(self._tmp.name) / "offline_b"
        self.assertEqual(self.offline(live_dir, ("--band", "5")), 0)

    def test_stopped_run_round_trip_is_incomplete_not_clear(self):
        responses = controller(detail=[detail_text(), OSError("gone")])
        code, live_dir = self.live(responses, ("--repeat", "2"))
        self.assertEqual(code, 1)
        off_code = self.offline(live_dir)
        self.assertEqual(off_code, 1)
        self.assertIn("INCOMPLETE", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_interrupted_run_is_known_from_run_info(self):
        _, live_dir = self.live()
        copy = self.copy_of(live_dir)
        info = copy / "raw" / "run_info.txt"
        info.write_text(
            "samples_requested: 3\nsamples_taken: 1\n"
            "incomplete: interrupted (KeyboardInterrupt)\n",
            encoding="utf-8",
        )
        self.assertEqual(self.offline(copy), 1)
        self.assertIn("RESULT: INCOMPLETE", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_samples_requested_in_run_info_is_honoured(self):
        _, live_dir = self.live()
        copy = self.copy_of(live_dir)
        (copy / "raw" / "run_info.txt").write_text(
            "samples_requested: 3\nsamples_taken: 1\n", encoding="utf-8"
        )
        self.assertEqual(self.offline(copy), 1)
        self.assertIn("Samples: 1 of 3", self.stdout)
        self.assertIn("RESULT: INCOMPLETE", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_capture_without_run_info_is_read_but_gives_no_all_clear(self):
        # round 5: without run_info a stopped run cannot be told from a complete one
        _, live_dir = self.live()
        copy = self.copy_of(live_dir)
        (copy / "raw" / "run_info.txt").unlink()
        self.assertEqual(self.offline(copy), 3)
        self.assertIn("run_info", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_hostile_run_info_is_sanitised(self):
        _, live_dir = self.live()
        copy = self.copy_of(live_dir)
        (copy / "raw" / "run_info.txt").write_text(
            "samples_requested: 99999999\nincomplete: \x1b[31mred ../../x\x07\n"
            "band_override: ; reload\nunknown: 1\n",
            encoding="utf-8",
        )
        code = self.offline(copy)
        self.assertIn(code, (1, 3))
        self.assertNotIn("\x1b", self.stdout)
        self.assertNotIn("\x07", self.stdout)

    def test_placeholders_parse_and_client_comes_from_the_files(self):
        _, live_dir = self.live(extra=("--repeat", "2"))
        self.offline(live_dir)
        folder = self.run_dir()
        row = self.read_csv(folder)[0]
        self.assertRegex(row["ap"], r"^AP-\d+$")
        self.assertRegex(row["bssid"], r"^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$")
        self.assertRegex(row["ip"], r"^198\.51\.100\.\d+$")
        self.assertRegex(self.stdout, r"Client: 0200\.0000\.[0-9a-f]{4}")
        self.assertNotIn(MAC, self.stdout)
        self.assertNotIn(AP, self.stdout)
        self.assertEqual(row["username"], "<user>")

    def test_output_says_offline_and_that_data_may_be_old(self):
        _, live_dir = self.live()
        self.offline(live_dir)
        for text in (
            self.stdout,
            (self.run_dir() / "findings.txt").read_text(encoding="utf-8"),
        ):
            self.assertIn("OFFLINE RE-CHECK", text)
            self.assertIn("may be old", text)
        self.assertNotIn("OFFLINE", self.live_stdout)

    def test_relaxed_and_show_usernames_are_allowed_offline(self):
        _, live_dir = self.live()
        self.assertEqual(self.offline(live_dir, ("--relaxed", "--show-usernames")), 0)
        self.assertIn("relaxed", self.stdout)

    def test_log_window_comes_from_the_capture(self):
        responses = controller(log=log_text(assoc=14))
        code, live_dir = self.live(responses, ("--log-hours", "2"))
        self.assertEqual(code, 3)  # 7 per hour, above 6
        self.assertEqual(self.offline(live_dir), 3)
        self.assertIn("14 in 2 h", self.stdout)


class OfflineArguments(OfflineBase):
    def setUp(self):
        super().setUp()
        _, self.live_dir = self.live()

    def test_connection_options_are_refused_with_exit_2_and_nothing_written(self):
        bad = [
            ["--mac", MAC],
            ["--ip", "192.0.2.50"],
            ["--host", "host.example"],
            ["--username", LOGIN],
            ["--repeat", "2"],
            ["--interval", "20"],
            ["--log-hours", "2"],
            ["--accept-crash-risk"],
            ["--capture"],
            ["--redact", "secretword"],
        ]
        before = snapshot(self.live_dir)
        for extra in bad:
            self.assertEqual(self.offline(self.live_dir, extra), 2, extra)
            self.assertFalse(self.out.exists(), extra)
        self.assertEqual(snapshot(self.live_dir), before)

    def test_not_a_folder_is_exit_2(self):
        missing = Path(self._tmp.name) / "nope"
        self.assertEqual(self.offline(missing), 2)
        a_file = Path(self._tmp.name) / "file.txt"
        a_file.write_text("x", encoding="utf-8")
        self.assertEqual(self.offline(a_file), 2)
        self.assertFalse(self.out.exists())

    def test_output_inside_the_capture_is_refused(self):
        argv = [
            "--from-capture",
            str(self.live_dir),
            "--output",
            str(self.live_dir / "x"),
        ]
        before = snapshot(self.live_dir)
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            wcc.main(argv)
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(snapshot(self.live_dir), before)

    def test_input_folder_is_never_modified(self):
        before = snapshot(self.live_dir)
        self.assertEqual(self.offline(self.live_dir), 0)
        self.assertEqual(snapshot(self.live_dir), before)
        self.assertEqual(
            self.offline_listing(), {"findings.txt", "samples.csv", "events.txt"}
        )

    def offline_listing(self):
        return {p.name for p in self.run_dir().iterdir()}


class OfflineBadInput(OfflineBase):
    def setUp(self):
        super().setUp()
        _, live_dir = self.live()
        self.copy = self.copy_of(live_dir)
        self.raw = self.copy / "raw"

    def file(self, label):
        return next(self.raw.glob(f"*_{label}.txt"))

    def test_missing_detail_is_unknown_never_all_clear(self):
        self.file("client_detail_s1").unlink()
        self.assertEqual(self.offline(self.copy), 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertIn("not in the capture folder", self.stdout)
        self.assertIn("cannot be determined", self.stdout)

    def test_missing_rf_is_incomplete(self):
        self.file("auto_rf_s1").unlink()
        self.assertEqual(self.offline(self.copy), 3)
        self.assertIn("RESULT: INCOMPLETE", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_missing_log_is_unknown(self):
        self.file("wireless_log").unlink()
        self.offline(self.copy)
        self.assertIn("Wireless log history", self.stdout)

    def test_no_capture_files_is_a_clear_error(self):
        for p in self.raw.glob("[0-9][0-9]_*.txt"):
            p.unlink()
        self.assertEqual(self.offline(self.copy), 1)
        self.assertIn("no capture files", self.stderr)
        self.assertFalse(self.out.exists())

    def test_run_folder_without_raw_is_a_clear_error(self):
        empty = Path(self._tmp.name) / "no_raw"
        empty.mkdir()
        (empty / "findings.txt").write_text("x\n", encoding="utf-8")
        self.assertEqual(self.offline(empty), 1)
        self.assertIn("--capture", self.stderr)

    def test_empty_file_is_unknown(self):
        self.file("client_detail_s1").write_bytes(b"")
        self.assertEqual(self.offline(self.copy), 3)
        self.assertIn("empty", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_non_utf8_file_is_unknown(self):
        self.file("client_detail_s1").write_bytes(b"\xff\xfe\x00bad\x80")
        self.assertEqual(self.offline(self.copy), 3)
        self.assertIn("UTF-8", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_huge_file_is_refused_not_read(self):
        self.assertGreater(wcc.MAX_CAPTURE_BYTES, 0)
        self.file("client_detail_s1").write_bytes(b"x" * 3000)
        with mock.patch.object(wcc, "MAX_CAPTURE_BYTES", 1000):
            self.assertEqual(self.offline(self.copy), 3)
        self.assertIn("too large", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_extra_files_and_folders_are_ignored_and_counted(self):
        (self.raw / "notes.txt").write_text("hello\n", encoding="utf-8")
        (self.raw / "sub").mkdir()
        (self.raw / "99_Weird Name.txt").write_text("x\n", encoding="utf-8")
        self.assertEqual(self.offline(self.copy), 0)
        self.assertIn("ignored 3", self.stdout)

    def test_symlinked_file_is_not_followed(self):
        outside = Path(self._tmp.name) / "outside.txt"
        outside.write_text(
            self.file("client_detail_s1").read_text(encoding="utf-8"), encoding="utf-8"
        )
        target = self.file("client_detail_s1")
        target.unlink()
        try:
            target.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available here")
        self.assertEqual(self.offline(self.copy), 3)
        self.assertIn("symbolic link", self.stdout)
        self.assertNotIn("NO PROBLEMS", self.stdout)

    def test_symlinked_raw_folder_is_not_followed(self):
        run = Path(self._tmp.name) / "run_with_link"
        run.mkdir()
        try:
            (run / "raw").symlink_to(self.raw, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are not available here")
        self.assertEqual(self.offline(run), 1)
        self.assertIn("symbolic link", self.stderr)

    def test_two_clients_in_one_folder_is_an_error(self):
        log = self.file("wireless_log")
        log.write_text(
            log.read_text(encoding="utf-8").replace("0200.0000.0001", "0200.0000.0009"),
            encoding="utf-8",
        )
        self.assertEqual(self.offline(self.copy), 1)
        self.assertIn("more than one client", self.stderr)

    def test_client_that_cannot_be_identified_is_an_error(self):
        for p in self.raw.glob("*.txt"):
            if p.name.startswith("00"):
                continue
            lines = p.read_text(encoding="utf-8").splitlines()
            lines[0] = "# show something"
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.file("client_detail_s1").write_text(
            "# x\nnothing useful\n", encoding="utf-8"
        )
        self.assertEqual(self.offline(self.copy), 1)
        self.assertIn("client", self.stderr)

    def test_hostile_content_is_data_only(self):
        detail = self.file("client_detail_s1")
        text = detail.read_text(encoding="utf-8")
        text = text.replace("AP Name : AP-1", "AP Name : x; reload ../../etc/passwd")
        text += "Client Username : ../../escape\n# show version | redirect flash:x\n"
        detail.write_text(text, encoding="utf-8")
        before = snapshot(self.copy)
        code = self.offline(self.copy)
        self.assertIn(code, (0, 3))
        self.assertEqual(snapshot(self.copy), before)
        self.assertIn("unusual characters", self.stdout)
        created = {p.name for p in Path(self._tmp.name).iterdir()}
        self.assertNotIn("escape", created)

    def test_binary_garbage_in_every_file_never_crashes(self):
        for p in self.raw.glob("*.txt"):
            p.write_bytes(os.urandom(64) + b"\n# FAILED: x\n")
        self.assertIn(self.offline(self.copy), (1, 3))
        self.assertNotIn("NO PROBLEMS", self.stdout)


# ------------------------------------------------------------------ C. minor findings


class LabelText(Base):
    LABELS = (
        "Client Username :",
        "Number of Bytes Received from Client :",
        "Number of Packets Received from Client :",
        "Number of Policy Errors :",
        "Connected For :",
        "Policy Profile :",
        "Site Tag Name :",
    )

    def test_username_equal_to_a_label_word_leaves_label_text_alone(self):
        for n, user in enumerate(("Client", "Number", "Name", "Policy", "Of")):
            self.out = self.out.parent / f"o_{n}"
            self.run_main(
                controller(detail=detail_text(user=user)), extra=("--capture",)
            )
            detail = next((self.run_dir() / "raw").glob("*client_detail_s1.txt"))
            text = detail.read_text(encoding="utf-8")
            for label in self.LABELS:
                self.assertIn(label, text, user)
            self.assertRegex(text, r"(?m)^\s*Client Username : USER-\d+$")

    def test_value_masking_still_works_on_unstructured_label_lines(self):
        detail = (
            detail_text(user="alice.example") + "  Previous Owner : alice.example\n"
        )
        self.run_main(controller(detail=detail), extra=("--capture",))
        text = next((self.run_dir() / "raw").glob("*client_detail_s1.txt")).read_text(
            encoding="utf-8"
        )
        self.assertRegex(text, r"Previous Owner : USER-\d+\n")
        self.assertNotIn("alice", text.lower())


class BandConflictRepeat(Base):
    def test_conflict_in_a_later_sample_blocks_the_all_clear(self):
        first = detail_text(protocol="802.11ac", channel="36")
        second = detail_text(protocol="802.11n", channel="6")
        responses = controller(detail=[first, second])
        code = self.run_main(responses, extra=("--band", "5", "--repeat", "2"))
        self.assertEqual(code, 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)
        self.assertIn("RESULT: INCOMPLETE", self.stdout)
        self.assertIn("Channel utilisation [key]", self.stdout)
        self.assertEqual(self.stdout.count("conflicts with the band"), 1)

    def test_analysis_marks_rf_unknown_for_a_conflicting_sample(self):
        bad = S(2, util=None, noise=None, interference=None, band=None)
        bad["band_conflict"] = True
        bad["why"]["rf"] = "--band conflicts with the Protocol band; RF check skipped"
        an = wcc.analyse(make_report([S(1), bad]))
        self.assertIn("util", an.key_unknown)
        self.assertIn("interference", an.key_unknown)
        self.assertEqual(an.findings, [])

    def test_no_conflict_keeps_the_all_clear(self):
        an = wcc.analyse(make_report([S(1), S(2)]))
        self.assertEqual(an.key_unknown, [])


class RfSlotRound4(Base):
    def test_known_slot_with_no_readable_slot_id_is_unknown(self):
        no_ids = rf_text().replace("  Slot ID              : 1\n", "")
        self.assertIn("error", wcc.parse_rf(no_ids, 36, slot=1))
        unreadable = rf_text().replace(
            "Slot ID              : 1", "Slot ID              : x"
        )
        self.assertIn("error", wcc.parse_rf(unreadable, 36, slot=1))
        self.assertEqual(
            wcc.parse_rf(no_ids, 36)["util"], 20
        )  # slot unknown: as before

    def test_end_to_end_no_all_clear(self):
        no_ids = rf_text().replace("  Slot ID              : 1\n", "")
        responses = controller(detail=detail_text(slot=1), rf=no_ids)
        self.assertEqual(self.run_main(responses), 3)
        self.assertNotIn("NO PROBLEMS", self.stdout)


class GuardsThatSurviveMutation(Base):
    def test_show_usernames_shows_and_default_masks(self):
        responses = controller(
            log=log_text(extra=(f"2026/12/24 10:23:10 auth {USER} ok",)),
            mobility_history=f"Roam for {USER}\n",
        )
        self.run_main(responses, extra=("--show-usernames",))
        folder = self.run_dir()
        texts = [self.stdout] + list(self.all_text(folder).values())
        self.assertEqual(sum(USER in t for t in texts), len(texts))
        self.out = self.out.parent / "masked"
        self.run_main(responses)
        self.assertNotIn(USER, self.stdout)
        for text in self.all_text(self.run_dir()).values():
            self.assertNotIn(USER, text)

    def test_domain_suffix_after_an_identity_is_masked(self):
        self.assertEqual(
            wcc.mask_text("login alice.corp.example ok", {"alice"}), "login <user> ok"
        )
        red = wcc.Redactor(users=["alice"])
        self.assertEqual(
            red.apply("see alice.corp.example here", structured=False),
            "see USER-1 here",
        )
        self.assertIn("malice", wcc.mask_text("malice", {"alice"}))  # negative case

    def test_protocol_is_never_masked(self):
        responses = controller(detail=detail_text(user="802.11ac"))
        self.run_main(responses, extra=("--capture",))
        self.assertIn("protocol 802.11ac", self.stdout)
        folder = self.run_dir()
        rows = (folder / "samples.csv").read_text(encoding="utf-8-sig").splitlines()
        header, row = rows[0].split(","), rows[1].split(",")
        self.assertEqual(row[header.index("protocol")], "802.11ac")
        raw = next((folder / "raw").glob("*client_detail_s1.txt"))
        self.assertIn("Protocol : 802.11ac", raw.read_text(encoding="utf-8"))

    def test_placeholder_in_a_user_line_is_not_rewritten(self):
        red = wcc.Redactor(users=["alice"])
        out = red.apply("note username=alice ok", structured=False)
        self.assertEqual(out, "note username=USER-1 ok")
        self.assertEqual(red.apply("user: bobby", structured=False), "user: <user>")

    def test_missing_username_is_called_out_on_screen(self):
        detail = detail_text(omit=("client username",))
        self.run_main(controller(detail=detail), extra=("--capture",))
        self.assertIn("Could not identify", self.stdout)
        self.assertIn("client username", self.stdout)
        self.out = self.out.parent / "with_user"
        self.run_main(extra=("--capture",))
        self.assertNotIn("client username", self.stdout)

    def test_users_found_only_by_the_main_merge_are_masked(self):
        detail = detail_text(omit=("client username",)) + "  User Name : dave.example\n"
        responses = controller(
            detail=detail,
            log=log_text(extra=("2026/12/24 10:23:10 auth dave.example ok",)),
        )
        self.run_main(responses, extra=("--capture",))
        events = (self.run_dir() / "events.txt").read_text(encoding="utf-8-sig")
        self.assertIn("auth <user> ok", events)
        self.assertNotIn("dave", self.stdout)

    def test_identity_variants_share_one_placeholder(self):
        red = wcc.Redactor(users=["CORP\\bob"])
        red.add_user("bob@example.org")
        out = red.apply("CORP\\bob and bob and bob@example.org", structured=False)
        self.assertEqual(out, "USER-1 and USER-1 and USER-1")

    def test_redact_words_apply_to_structured_lines(self):
        red = wcc.Redactor(["802.11ac"])
        self.assertEqual(red.apply("Protocol : 802.11ac"), "Protocol : REDACTED-1")
        self.run_main(extra=("--capture", "--redact", "802.11ac"))
        raw = next((self.run_dir() / "raw").glob("*client_detail_s1.txt"))
        self.assertIn("Protocol : REDACTED-1", raw.read_text(encoding="utf-8"))

    def test_band_conflict_note_is_printed_once_for_many_samples(self):
        responses = controller(detail=detail_text(protocol="802.11ac", channel="36"))
        self.run_main(responses, extra=("--band", "24", "--repeat", "3"))
        self.assertEqual(self.stdout.count("WARNING: --band 2.4 GHz conflicts"), 1)


if __name__ == "__main__":
    unittest.main()
