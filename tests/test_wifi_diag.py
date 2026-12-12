"""Tests for wifi_diag. Standard library only: `python3 -m unittest discover -s tests`.

The log lines follow the format of `log show --style compact` on macOS 26. Values are
synthetic; SSIDs and BSSIDs are <redacted> exactly as macOS writes them.
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import wifi_diag as wd  # noqa: E402


def lqm(ts, rssi=-35, txf=500, txr=10, ch=36, bw=160, pid=434, fallback=6.0, rxrate=2402.0):
    return (
        f"{ts} Df airportd[{pid}:bd094] [com.apple.WiFiManager:] [corewifi] LQM: rssi={rssi}dBm "
        f"per_ant_rssi=({rssi}dBm, {rssi}dBm) noise=-97dBm snr=40 cca=10.0% ccaSelfTotal=5 ccaOtherTotal=5 "
        f"interferenceTotal=0 txRate=1201.0Mbps txFrames={txf} txFail=0 txRetrans={txr} "
        f"txFallbackRate={fallback}Mbps rxRate={rxrate}Mbps rxFrames=400 rxRetryFrames=0 rxToss=0 "
        f"beaconRecv=49 beaconSched=49 txFwFrames=10 txFwFail=0 txFwRetrans=0 network = <redacted> "
        f"bssid = <redacted> channel = {ch} BW = {bw} band = 2"
    )


def assoc(ts, ch="5g36/160", rssi=-50, pid=434, ssid_hash="2960763899"):
    return (
        f"{ts} Df airportd[{pid}:bf27f] [com.apple.WiFiManager:] [corewifi] AUTO-JOIN: Updated associated "
        f"network (<redacted> - ssid=<redacted> ({ssid_hash}), bssid=<redacted>, security=wpa2-personal, "
        f"rsn=[mcast=aes_ccm], channel={ch}, cc=JP, phy=n/ac/ax, rssi={rssi}, wasConnectedDuringSleep=0)"
    )


def configd(ts, msg, pid=343):
    return f"{ts} Df configd[{pid}:bd70b] [com.apple.IPConfiguration:Server] {msg}"


def five_second_samples(minute, n=12, **kw):
    """n LQM samples in one minute, like airportd writes every 5 seconds."""
    return [lqm(f"{minute}:{s * 5:02d}.000", **kw) for s in range(n)]


class ParseTest(unittest.TestCase):
    def setUp(self):
        wd.set_lang("en")

    def test_sums_lqm_samples_per_minute(self):
        text = "\n".join(five_second_samples("2026-12-12 23:00", n=2, txf=400, txr=300))
        mi = wd.parse(text).minutes["2026-12-12 23:00"]
        self.assertEqual(mi.txf, 800)
        self.assertEqual(mi.txr, 600)
        self.assertAlmostEqual(mi.ratio, 0.75)
        self.assertTrue(mi.bad)

    def test_too_few_frames_is_not_judged(self):
        text = lqm("2026-12-12 23:00:00.000", txf=10, txr=10)
        mi = wd.parse(text).minutes["2026-12-12 23:00"]
        self.assertIsNone(mi.ratio)
        self.assertFalse(mi.bad)

    def test_changing_channel_within_a_minute_is_switching(self):
        text = "\n".join([
            lqm("2026-12-12 23:51:00.000", ch=36, bw=160, txf=100, txr=90),
            lqm("2026-12-12 23:51:30.000", ch=136, bw=80, txf=100, txr=90),
        ])
        mi = wd.parse(text).minutes["2026-12-12 23:51"]
        self.assertTrue(mi.switching)
        self.assertFalse(mi.bad, "a switching minute sums two networks and must not be judged")

    def test_same_channel_different_width_is_not_switching(self):
        text = "\n".join([
            lqm("2026-12-12 23:00:00.000", ch=36, bw=160, txf=400, txr=300),
            lqm("2026-12-12 23:00:30.000", ch=36, bw=20, txf=400, txr=300),
        ])
        mi = wd.parse(text).minutes["2026-12-12 23:00"]
        self.assertFalse(mi.switching)
        self.assertTrue(mi.bad)

    def test_association_event(self):
        parsed = wd.parse(assoc("2026-12-12 22:59:55.426", ch="5g36/160", rssi=-50))
        self.assertEqual(parsed.events, [
            ("2026-12-12 22:59:55.426", "associated: network#2960763899 5g36/160 wpa2-personal rssi=-50"),
        ])

    def test_dhcp_duration_from_init_to_bound(self):
        text = "\n".join([
            configd("2026-12-12 21:48:36.165", "DHCP en0: INIT"),
            configd("2026-12-12 21:48:36.166", "DHCP en0: INIT waiting at 0 for 1.534129"),
            configd("2026-12-12 21:48:38.129", "DHCP en0: BOUND"),
        ])
        self.assertEqual(wd.parse(text).events, [("2026-12-12 21:48:38.129", "DHCP en0 bound in 2.0s")])

    def test_slow_dhcp_is_flagged(self):
        text = "\n".join([
            configd("2026-12-12 15:03:34.000", "DHCP en0: INIT"),
            configd("2026-12-12 15:24:24.000", "DHCP en0: BOUND"),
        ])
        self.assertIn("(slow)", wd.parse(text).events[0][1])

    def test_bound_without_init_is_a_renewal(self):
        text = configd("2026-12-12 23:17:12.686", "DHCP en0: BOUND")
        self.assertEqual(wd.parse(text).events[0][1], "DHCP en0 renewed")

    def test_airportd_pid_change_is_a_restart(self):
        text = "\n".join([
            lqm("2026-12-12 23:01:25.522", pid=434),
            lqm("2026-12-12 23:02:11.713", pid=443),
        ])
        parsed = wd.parse(text)
        self.assertEqual(parsed.restarts, ["2026-12-12 23:02:11.713"])
        self.assertIn("PID 434->443", parsed.events[0][1])

    def test_wired_link_events(self):
        text = configd("2026-12-12 23:02:08.720",
                       "Process interface link status inactive: en7").replace("IPConfiguration:Server",
                                                                               "SystemConfiguration:KernelEventMonitor")
        self.assertEqual(wd.parse(text).events[0][1], "en7 link inactive (wired etc.)")

    def test_identical_events_in_same_second_are_collapsed(self):
        text = "\n".join([
            configd("2026-12-12 21:48:36.053", "en0 link ACTIVE"),  # not an event
            configd("2026-12-12 21:48:36.053", "Process interface link status active: en0"),
            configd("2026-12-12 21:48:36.124", "Process interface link status active: en0"),
        ])
        self.assertEqual(len(wd.parse(text).events), 1)

    def test_ignores_unrelated_lines(self):
        text = "Timestamp               Ty Process[PID:TID]\nsome continuation line\n"
        parsed = wd.parse(text)
        self.assertEqual(parsed.minutes, {})
        self.assertEqual(parsed.events, [])


class VerdictTest(unittest.TestCase):
    def setUp(self):
        wd.set_lang("en")

    def verdict(self, lines):
        return "\n".join(wd.render_verdict(wd.parse("\n".join(lines))))

    def test_strong_signal_with_high_retrans_is_the_symptom(self):
        lines = (
            [assoc("2026-12-12 22:59:55.000", rssi=-50)]
            + five_second_samples("2026-12-12 23:00", rssi=-32, txf=700, txr=500)
            + five_second_samples("2026-12-12 23:01", rssi=-32, txf=700, txr=350)
        )
        out = self.verdict(lines)
        self.assertIn("broken: 2026-12-12 23:00 to 23:01", out)
        self.assertIn("before: 22:59:55 associated", out)
        self.assertIn("Strong signal", out)

    def test_weak_signal_only_is_not_the_symptom(self):
        lines = five_second_samples("2026-12-12 21:33", rssi=-78, txf=150, txr=80)
        out = self.verdict(lines)
        self.assertIn("weak-signal minutes: 21:33", out)
        self.assertIn("No minute had strong signal with high retransmissions", out)
        self.assertNotIn("broken:", out)

    def test_healthy_link(self):
        out = self.verdict(five_second_samples("2026-12-12 04:40", rssi=-33, txf=200, txr=1))
        self.assertIn("0 of 1 judged minutes", out)
        self.assertIn("No minute had strong signal", out)

    def test_no_traffic(self):
        out = self.verdict([lqm("2026-12-12 23:30:00.000", txf=2, txr=0)])
        self.assertIn("No minute had enough traffic", out)

    def test_recovery_after_restart_with_few_minutes_has_a_caveat(self):
        lines = (
            five_second_samples("2026-12-12 23:00", rssi=-32, txf=700, txr=500, pid=434)
            + five_second_samples("2026-12-12 23:02", rssi=-36, txf=20, txr=0, pid=443)
        )
        lines[-1] = lqm("2026-12-12 23:02:55.000", rssi=-36, txf=200, txr=2, pid=443)
        out = self.verdict(lines)
        self.assertIn("After the restart at 2026-12-12 23:02, 1 judged minute(s) were normal", out)
        self.assertIn("confirm with --live", out)

    def test_retrans_by_channel_when_several_channels(self):
        lines = (
            five_second_samples("2026-12-12 15:30", ch=6, bw=20, rssi=-30, txf=100, txr=40)
            + five_second_samples("2026-12-12 23:00", ch=36, bw=160, rssi=-32, txf=100, txr=70)
        )
        out = self.verdict(lines)
        self.assertIn("ch6/20: 480/1200 = 40%", out)
        self.assertIn("ch36/160: 840/1200 = 70%", out)

    def test_bad_spans_join_minutes_up_to_two_minutes_apart(self):
        m = wd.Minute()
        spans = wd.bad_spans([("2026-12-12 23:00", m), ("2026-12-12 23:02", m), ("2026-12-12 23:10", m)])
        self.assertEqual(spans, [["2026-12-12 23:00", "2026-12-12 23:02"], ["2026-12-12 23:10", "2026-12-12 23:10"]])


class HelpersTest(unittest.TestCase):
    def test_with_seconds(self):
        self.assertEqual(wd.with_seconds("2026-12-12 21:30"), "2026-12-12 21:30:00")
        self.assertEqual(wd.with_seconds("2026-12-12 21:30:15"), "2026-12-12 21:30:15")

    def test_clip_keeps_only_lines_in_range(self):
        text = "\n".join([
            "Timestamp               Ty Process[PID:TID]",
            lqm("2026-12-12 21:29:59.999"),
            lqm("2026-12-12 21:30:00.000"),
            lqm("2026-12-12 23:10:00.500"),
            lqm("2026-12-12 23:57:00.000"),  # after a reboot, log show --end let this through
        ])
        kept = wd.clip(text, "2026-12-12 21:30", "2026-12-12 23:10")
        self.assertEqual([l[:23] for l in kept.splitlines()],
                         ["2026-12-12 21:30:00.000", "2026-12-12 23:10:00.500"])

    def test_clip_without_range_is_a_no_op(self):
        self.assertEqual(wd.clip("anything", None, None), "anything")

    def test_language_from_environment(self):
        with mock.patch.dict(os.environ, {"LANG": "ja_JP.UTF-8", "LC_ALL": "", "LC_MESSAGES": ""}):
            wd.set_lang(None)
            self.assertEqual(wd.t("verdict_header"), "## 判定")
        with mock.patch.dict(os.environ, {"LANG": "en_US.UTF-8", "LC_ALL": "", "LC_MESSAGES": ""}):
            wd.set_lang(None)
            self.assertEqual(wd.t("verdict_header"), "## Verdict")

    def test_every_message_has_both_languages(self):
        for key, pair in wd.MESSAGES.items():
            self.assertEqual(len(pair), 2, key)
            self.assertTrue(all(pair), key)


class MainTest(unittest.TestCase):
    def run_main(self, lines, *extra):
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
            f.write("\n".join(lines))
            path = f.name
        self.addCleanup(os.unlink, path)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            wd.main(["--input", path, *extra])
        return buf.getvalue()

    def test_reads_a_saved_log_end_to_end(self):
        lines = five_second_samples("2026-12-12 23:00", rssi=-32, txf=700, txr=500)
        out = self.run_main(lines, "--lang", "en")
        self.assertIn("# Wi-Fi diagnosis (", out)
        self.assertIn("2026-12-12 23:00  ch36/160", out)
        self.assertIn(" *", out)
        self.assertIn("## Verdict", out)
        self.assertNotIn("Raw log:", out, "--input must not save a copy of the log")

    def test_japanese_output_and_bad_only(self):
        lines = (
            five_second_samples("2026-12-12 22:00", rssi=-33, txf=200, txr=2)
            + five_second_samples("2026-12-12 23:00", rssi=-32, txf=700, txr=500)
        )
        out = self.run_main(lines, "--lang", "ja", "--bad-only", "--no-events")
        self.assertIn("## 判定", out)
        self.assertIn("★", out)
        self.assertNotIn("2026-12-12 22:00  ch36", out)
        self.assertNotIn("## イベント", out)

    def test_log_show_failure_exits_with_hint(self):
        failed = mock.Mock(returncode=64, stderr="log: Cannot run while sandboxed", stdout="")
        wd.set_lang("en")
        with mock.patch("subprocess.run", return_value=failed):
            with self.assertRaises(SystemExit) as ctx:
                wd.run_log(wd.build_parser().parse_args(["--last", "1h"]))
        self.assertIn("Cannot run while sandboxed", str(ctx.exception.code))
        self.assertIn("terminal", str(ctx.exception.code))


if __name__ == "__main__":
    unittest.main()
