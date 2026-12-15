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


def stall_dns(ts, pid=443):
    return (
        f"{ts} Df airportd[{pid}:84a566] (IO80211) DNSFailureSymptom detected on 'en0', "
        f"notifying WiFiUsageMonitor w/fault:'kWiFiUsageFaultReasonSlowWiFiDnsFailure'"
    )


def stall_datapath(ts, pid=443):
    return (
        f"{ts} Df airportd[{pid}:847a3a] (WiFiPolicy) -[WiFiUsageLQMWindowAnalysis initWithRollingWindow:"
        f"andReason:andContext:andTimestamp:onQueue:] - Won't Create Analysis (downsampling) for reason DatapathStall"
    )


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
        self.assertEqual(parsed.stalls, [])

    def test_dns_failures_and_datapath_stalls_are_counted_per_second(self):
        text = "\n".join([
            stall_dns("2026-12-15 09:09:34.901"),
            stall_dns("2026-12-15 09:09:34.901").replace("(IO80211)", "[com.apple.WiFiManager:] <airport[443]>"),
            stall_datapath("2026-12-15 09:09:34.927"),
            stall_dns("2026-12-15 09:09:36.078"),
            # the periodic usage summary mentions the counter name, but is not a stall by itself
            "2026-12-15 09:09:40.000 Sd airportd[443:0] (X) -[WiFiUsageSession _generateState] Device "
            "FaultReasonL2DatapathStallCount = 3;",
        ])
        parsed = wd.parse(text)
        self.assertEqual(parsed.stalls, ["2026-12-15 09:09:34", "2026-12-15 09:09:36"])
        self.assertEqual(parsed.events, [], "stalls are counted, not listed as events")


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


def probe_result(state):
    return {
        "ok": wd.Probe("200", 9.0, 500, 10, -32.0),
        "broken": wd.Probe("200", 0.4, 700, 500, -32.0),
        "weak": wd.Probe(None, 0.0, 300, 200, -78.0),
        "no_wifi": wd.Probe(None, 0.0, 0, 0, None),
        # 2026-12-15: upload failed at -49 dBm with 86/1014 = 8% retransmissions, DNS failing
        "stalled": wd.Probe(None, 0.0, 1014, 86, -49.0, 12),
    }[state]


class ProbeTest(unittest.TestCase):
    def test_states(self):
        for state in ("ok", "broken", "weak", "no_wifi", "stalled"):
            self.assertEqual(probe_result(state).state, state)

    def test_failed_upload_with_high_retrans_is_broken(self):
        self.assertEqual(wd.Probe(None, 0.0, 700, 500, -35.0).state, "broken")

    def test_failed_upload_with_few_retrans_is_stalled_not_broken(self):
        self.assertEqual(wd.Probe(None, 0.0, 1014, 86, -49.0).state, "stalled")

    def test_failed_upload_with_too_few_frames_is_stalled(self):
        self.assertEqual(wd.Probe(None, 0.0, 20, 18, -35.0).state, "stalled")

    def test_describe_shows_stalls_only_when_there_are_some(self):
        wd.set_lang("en")
        self.assertIn("DNS or datapath stalls in 12 s", wd.describe(probe_result("stalled")))
        self.assertIn("STALLED", wd.describe(probe_result("stalled")))
        self.assertNotIn("stalls", wd.describe(probe_result("ok")))

    def test_probe_counts_stalls_written_during_the_upload(self):
        lines = "\n".join([
            lqm("2026-12-15 09:12:00.000", rssi=-49, txf=1014, txr=86, ch=56, bw=40),
            stall_dns("2026-12-15 09:12:01.000"),
            stall_datapath("2026-12-15 09:12:01.010"),
            stall_dns("2026-12-15 09:12:04.000"),
        ])
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=28, stdout=b"000 0")), \
                mock.patch.object(wd, "log_show", return_value=lines), mock.patch("time.sleep"):
            p = wd.probe()
        self.assertEqual((p.code, p.stalls, p.state), (None, 2, "stalled"))

    def test_upload_ok_with_too_few_frames_is_ok(self):
        self.assertEqual(wd.Probe("200", 9.0, 10, 9, -35.0).state, "ok")

    def test_probe_sums_lqm_lines_written_during_the_upload(self):
        lines = "\n".join([
            lqm("2026-12-12 23:00:00.000", rssi=-31, txf=744, txr=2068),
            lqm("2026-12-12 23:00:05.000", rssi=-33, txf=1030, txr=651),
        ])
        curl = mock.Mock(returncode=0, stdout=b"200 50000")
        with mock.patch("subprocess.run", return_value=curl), \
                mock.patch.object(wd, "log_show", return_value=lines) as log_show, \
                mock.patch("time.sleep"):
            p = wd.probe()
        self.assertEqual((p.code, p.txf, p.txr, p.rssi), ("200", 1774, 2719, -32.0))
        self.assertAlmostEqual(p.mbps, 0.4)
        self.assertEqual(log_show.call_args[0][0][0], "--start")
        self.assertEqual(p.state, "broken")

    def test_failed_curl_is_no_upload(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=28, stdout=b"000 0")):
            self.assertEqual(wd.upload(), (None, 0.0))


class FixTest(unittest.TestCase):
    def setUp(self):
        wd.set_lang("en")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        patcher = mock.patch.object(wd, "LOG_DIR", self.tmp.name)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_fix(self, probes, ssids=(), force=False, power=(True, ""), joins=None):
        joins = joins or {}
        with mock.patch.object(wd, "probe", side_effect=[probe_result(s) for s in probes]) as probe, \
                mock.patch.object(wd, "power_cycle", return_value=power) as power_cycle, \
                mock.patch.object(wd, "join", side_effect=lambda s: joins.get(s, (True, ""))) as join:
            out = "\n".join(wd.run_fix(list(ssids), force))
        return out, probe, power_cycle, join

    def fix_log(self):
        with open(os.path.join(self.tmp.name, "fix.log")) as f:
            return f.read().splitlines()

    def test_does_nothing_when_the_uplink_works(self):
        out, probe, power_cycle, join = self.run_fix(["ok"])
        self.assertIn("Nothing to fix", out)
        power_cycle.assert_not_called()
        join.assert_not_called()

    def test_does_nothing_on_weak_signal(self):
        out, _, power_cycle, _ = self.run_fix(["weak"])
        self.assertIn("Move closer", out)
        power_cycle.assert_not_called()

    def test_stops_after_the_first_remedy_that_works(self):
        out, probe, power_cycle, join = self.run_fix(["broken", "ok"], ssids=["Home-2G"])
        self.assertIn("Fixed by: Wi-Fi off/on", out)
        power_cycle.assert_called_once()
        join.assert_not_called()
        self.assertEqual(probe.call_count, 2)

    def test_tries_ssids_in_order_after_power_cycle(self):
        out, _, _, join = self.run_fix(["broken", "broken", "broken", "ok"], ssids=["Home-WPA3", "Home-2G"])
        self.assertEqual([c.args[0] for c in join.call_args_list], ["Home-WPA3", "Home-2G"])
        self.assertIn("Fixed by: join Home-2G", out)

    def test_skips_a_step_that_cannot_run(self):
        out, probe, _, _ = self.run_fix(["broken", "ok"], ssids=["Gone", "Home-2G"],
                                        power=(False, "no IP address on en0 within 30 seconds"),
                                        joins={"Gone": (False, "Could not find network Gone.")})
        self.assertIn("could not run it: no IP address", out)
        self.assertIn("could not run it: Could not find network Gone.", out)
        self.assertIn("Fixed by: join Home-2G", out)
        self.assertEqual(probe.call_count, 2)

    def test_gives_up_with_reboot_advice(self):
        out, _, _, _ = self.run_fix(["broken", "broken"])
        self.assertIn("Reboot the Mac", out)
        self.assertIn("sudo killall airportd", out)
        self.assertIn("--try-ssid", out, "without SSIDs, suggest adding one")
        self.assertIn("iPhone tethering", out)

    def test_stalled_is_repaired_too(self):
        out, _, power_cycle, _ = self.run_fix(["stalled", "ok"])
        self.assertIn("STALLED", out)
        power_cycle.assert_called_once()
        self.assertIn("Fixed by: Wi-Fi off/on", out)

    def test_stalled_that_off_on_does_not_fix_suggests_another_network(self):
        out, _, _, _ = self.run_fix(["stalled", "stalled"])
        self.assertIn("iPhone tethering", out)
        self.assertEqual([line.split("\t")[1:3] for line in self.fix_log()],
                         [["before", "stalled"], ["power-cycle", "trying"], ["power-cycle", "stalled"]])
        self.assertIn("stalls=12", self.fix_log()[0])

    def test_interrupt_during_a_step_is_recorded(self):
        with mock.patch.object(wd, "probe", side_effect=[probe_result("stalled"), KeyboardInterrupt]), \
                mock.patch.object(wd, "power_cycle", return_value=(True, "")):
            out = "\n".join(wd.run_fix([], False))
        self.assertIn("Interrupted during: Wi-Fi off/on", out)
        self.assertIn("iPhone tethering", out)
        self.assertEqual([line.split("\t")[1:3] for line in self.fix_log()],
                         [["before", "stalled"], ["power-cycle", "trying"], ["power-cycle", "interrupted"]])

    def test_interrupt_during_the_first_check_is_recorded(self):
        with mock.patch.object(wd, "probe", side_effect=KeyboardInterrupt):
            out = "\n".join(wd.run_fix([], False))
        self.assertIn("Interrupted during: checking the current state", out)
        self.assertEqual([line.split("\t")[1:3] for line in self.fix_log()], [["before", "interrupted"]])

    def test_force_runs_even_when_ok(self):
        out, _, power_cycle, _ = self.run_fix(["ok", "ok"], force=True)
        power_cycle.assert_called_once()
        self.assertIn("Fixed by: Wi-Fi off/on", out)

    def test_records_every_attempt(self):
        self.run_fix(["broken", "broken", "ok"], ssids=["Home-2G"])
        log = self.fix_log()
        self.assertEqual([line.split("\t")[1:3] for line in log],
                         [["before", "broken"], ["power-cycle", "trying"], ["power-cycle", "broken"],
                          ["join:Home-2G", "trying"], ["join:Home-2G", "ok"]])
        self.assertIn("txRetrans=500", log[0])

    def test_record_does_not_depend_on_language(self):
        wd.set_lang("ja")
        out, _, _, _ = self.run_fix(["broken", "ok"])
        self.assertIn("直った方法: Wi-Fi のオフ/オン", out)
        self.assertEqual([line.split("\t")[1] for line in self.fix_log()[1:]], ["power-cycle", "power-cycle"])
        self.assertEqual(self.fix_log()[1].split("\t")[2], "trying")

    def test_japanese_fix_output(self):
        wd.set_lang("ja")
        out, _, _, _ = self.run_fix(["broken", "broken", "broken"], ssids=["Home-2G"])
        self.assertIn("異常（電波は強いのに上りが壊れている）", out)
        self.assertIn("試す: Home-2G に接続", out)
        self.assertIn("Mac を再起動してください", out)
        self.assertIn("iPhone のテザリング", out)
        self.assertNotIn("--try-ssid で", out, "the SSID hint is only for runs without --try-ssid")

    def test_join_treats_networksetup_output_as_failure(self):
        res = mock.Mock(returncode=0, stdout="Failed to join network Home. Error: -3900\n", stderr="")
        with mock.patch("subprocess.run", return_value=res), mock.patch.object(wd, "wait_for_ip") as wait:
            ok, detail = wd.join("Home")
        self.assertFalse(ok)
        self.assertIn("-3900", detail)
        wait.assert_not_called()

    def test_join_success_waits_for_an_address(self):
        res = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch("subprocess.run", return_value=res), \
                mock.patch.object(wd, "wait_for_ip", return_value=True):
            self.assertEqual(wd.join("Home"), (True, ""))

    def test_power_cycle_turns_wifi_off_then_on(self):
        with mock.patch("subprocess.run") as run, mock.patch("time.sleep"), \
                mock.patch.object(wd, "wait_for_ip", return_value=True):
            self.assertEqual(wd.power_cycle(), (True, ""))
        self.assertEqual([c.args[0][-1] for c in run.call_args_list], ["off", "on"])

    def test_wait_for_ip_gives_up(self):
        with mock.patch("subprocess.run", return_value=mock.Mock(returncode=1, stdout="")), \
                mock.patch("time.sleep"):
            self.assertFalse(wd.wait_for_ip(timeout=3))

    def test_cli_rejects_try_ssid_without_fix(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            wd.main(["--try-ssid", "Home"])

    def cli_stderr(self, argv, env_lang="en_US.UTF-8"):
        buf = io.StringIO()
        with mock.patch.dict(os.environ, {"LANG": env_lang, "LC_ALL": "", "LC_MESSAGES": ""}), \
                contextlib.redirect_stderr(buf), contextlib.redirect_stdout(buf), self.assertRaises(SystemExit):
            wd.main(argv)
        return buf.getvalue()

    def test_cli_errors_and_help_follow_the_language(self):
        self.assertIn("--try-ssid and --force need --fix", self.cli_stderr(["--try-ssid", "Home"]))
        self.assertIn("--fix と一緒に使ってください", self.cli_stderr(["--try-ssid", "Home", "--lang", "ja"]))
        self.assertIn("--fix と一緒に使ってください", self.cli_stderr(["--try-ssid", "Home"], env_lang="ja_JP.UTF-8"))
        self.assertIn("--input とは一緒に使えません", self.cli_stderr(["--fix", "--input", "x.log", "--lang=ja"]))
        ja_help = self.cli_stderr(["--help", "--lang", "ja"])
        self.assertIn("統合ログから調べる", ja_help)
        self.assertIn("このヘルプを表示して終了する", ja_help)
        self.assertNotIn("show this help message", ja_help)
        en_help = self.cli_stderr(["--help", "--lang", "en"])
        self.assertIn("connected but not working", en_help)
        self.assertIn("show this help message and exit", en_help)

    def test_cli_rejects_fix_with_input(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            wd.main(["--fix", "--input", "x.log"])


class SkillTest(unittest.TestCase):
    SKILL_DIR = os.path.join(os.path.dirname(__file__), "..", "skills", "wifi-diag")

    def test_frontmatter_has_name_and_description(self):
        with open(os.path.join(self.SKILL_DIR, "SKILL.md")) as f:
            text = f.read()
        self.assertTrue(text.startswith("---\n"))
        front = text.split("---\n")[1]
        fields = dict(line.split(": ", 1) for line in front.strip().splitlines())
        self.assertEqual(fields["name"], "wifi-diag")
        self.assertGreater(len(fields["description"]), 50)
        self.assertLessEqual(len(fields["description"]), 1024)

    def test_bundled_script_is_the_main_script(self):
        bundled = os.path.join(self.SKILL_DIR, "scripts", "wifi_diag.py")
        main = os.path.join(os.path.dirname(__file__), "..", "wifi_diag.py")
        self.assertTrue(os.path.samefile(bundled, main))


if __name__ == "__main__":
    unittest.main()
