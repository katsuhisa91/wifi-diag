#!/usr/bin/env python3
"""wifi-diag: find out why a Mac's Wi-Fi is "connected but not working".

Reads the macOS unified log and summarizes, minute by minute, the link quality
that airportd records every 5 seconds (LQM: RSSI, transmitted frames,
retransmissions), plus association changes, link up/down and DHCP timing.

The symptom it was built for: the signal is strong, DHCP succeeds, receive rate
looks fine, but uplink retransmissions are 50-100%+ of transmitted frames, so
almost nothing gets out. This points at the radio link between the Mac and the
access point, not at DHCP, DNS, VPN or "weak signal".

Only uses the Python standard library. macOS only (it reads `/usr/bin/log`).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from dataclasses import dataclass, field

__version__ = "0.1.0"

LOG = "/usr/bin/log"  # zsh has a builtin called `log`; always use the full path

PREDICATE = (
    '(process == "airportd" AND ('
    'eventMessage CONTAINS "LQM: rssi" '
    'OR eventMessage CONTAINS "Updated associated network" '
    'OR eventMessage CONTAINS "event=link_off" '
    'OR eventMessage CONTAINS "event=link_on" '
    'OR eventMessage CONTAINS "Auto-join aborted"'
    ')) OR (process == "configd" AND ('
    'eventMessage CONTAINS "link status" '
    'OR eventMessage CONTAINS "DHCP en0: BOUND" '
    'OR eventMessage CONTAINS "DHCP en0: INIT" '
    'OR eventMessage CONTAINS "DHCP en0: NAK" '
    'OR eventMessage CONTAINS "media inactive"'
    '))'
)

TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{3}) \S+ (\w+)\[(\d+):")
LQM_RE = re.compile(
    r"LQM: rssi=(?P<rssi>-?\d+)dBm .*?noise=(?P<noise>-?\d+)dBm .*?cca=(?P<cca>[\d.]+)% .*?"
    r"txRate=(?P<txrate>[\d.]+)Mbps txFrames=(?P<txf>\d+) txFail=(?P<txfail>\d+) "
    r"txRetrans=(?P<txr>\d+) txFallbackRate=(?P<txfb>[\d.]+)Mbps "
    r"rxRate=(?P<rxrate>[\d.]+)Mbps rxFrames=(?P<rxf>\d+).*?"
    r"channel = (?P<ch>\d+) BW = (?P<bw>\d+)"
)
ASSOC_RE = re.compile(
    r"Updated associated network .*?ssid=\S+ \((?P<ssidhash>\d+)\).*?security=(?P<sec>[\w-]+).*?"
    r"channel=(?P<ch>\w+/\d+).*?rssi=(?P<rssi>-?\d+)"
)
OTHER_LINK_RE = re.compile(r"link status (inactive|active): (en\d+)")

# Thresholds. Rules of thumb, not standards: tune them for your environment.
MIN_FRAMES = 50      # minutes with fewer transmitted frames are not judged
BAD_RETRANS = 0.30   # retransmissions / transmitted frames at or above this = broken uplink
GOOD_RSSI = -67      # stronger than this, weak signal cannot explain retransmissions

# ---------------------------------------------------------------------------
# Messages (English / Japanese). Picked from --lang or the LANG environment.
# ---------------------------------------------------------------------------
MESSAGES = {
    "title": ("# Wi-Fi diagnosis ({rng})", "# Wi-Fi 診断（{rng}）"),
    "range_last": ("last {last}", "直近 {last}"),
    "range_span": ("{start} to {end}", "{start} 〜 {end}"),
    "now": ("now", "今"),
    "minutes_header": ("## Link quality per minute (airportd LQM)", "## 分ごとの電波品質（airportd LQM）"),
    "minutes_note": (
        "retrans% = txRetrans / txFrames. '-' when fewer than {n} frames were sent. * = retrans >= {pct}%",
        "再送率 = txRetrans / txFrames。送信が {n} フレーム未満の分は「-」。★ = 再送率 {pct}% 以上",
    ),
    "col_time": ("time", "時刻"),
    "col_retrans": ("retrans%", "再送率"),
    "mark_bad": (" *", " ★"),
    "mark_switching": (" (switching networks, not judged)", " （乗り換え中・判定外）"),
    "events_header": ("## Events", "## イベント"),
    "none": ("(none)", "（なし）"),
    "ev_restart": (
        "airportd restarted (PID {old}->{new}): Mac reboot or process restart",
        "airportd が再起動（PID {old}→{new}）。Mac の再起動かプロセス再起動",
    ),
    "ev_assoc": (
        "associated: network#{h} {ch} {sec} rssi={rssi}",
        "接続先を更新: ネットワーク#{h} {ch} {sec} rssi={rssi}",
    ),
    "ev_link_off": ("Wi-Fi link off", "Wi-Fi リンク断（link_off）"),
    "ev_link_on": ("Wi-Fi link on", "Wi-Fi リンク回復（link_on）"),
    "ev_sleep": ("system sleeping (dark wake)", "スリープ中（dark wake）"),
    "ev_en0_inactive": ("en0 link inactive", "en0 リンク inactive"),
    "ev_en0_active": ("en0 link active", "en0 リンク active"),
    "ev_other_link": ("{ifname} link {state} (wired etc.)", "{ifname} リンク {state}（有線など）"),
    "ev_dhcp": ("DHCP en0 bound in {secs:.1f}s{slow}", "DHCP en0 取得 {secs:.1f} 秒{slow}"),
    "ev_dhcp_slow": (" (slow)", "（遅い）"),
    "ev_dhcp_renew": ("DHCP en0 renewed", "DHCP en0 更新"),
    "ev_dhcp_nak": ("DHCP en0 NAK (rejected by the router)", "DHCP en0 NAK（ルーターに拒否された）"),
    "verdict_header": ("## Verdict", "## 判定"),
    "v_no_data": (
        "- No minute had enough traffic to judge. Use --live to put load on Wi-Fi.",
        "- 送信量のある分がないので、再送率では判定できません。--live で負荷をかけて確かめてください。",
    ),
    "v_counts": (
        "- {bad} of {total} judged minutes had retrans >= {pct}% ({weak} of them explained by weak signal <= {rssi}dBm)",
        "- 判定できた {total} 分のうち、再送率 {pct}% 以上が {bad} 分（うち電波が弱い {rssi}dBm 以下で説明がつくもの {weak} 分）",
    ),
    "v_weak": (
        "  - weak-signal minutes: {times} (far from the AP, asleep, etc. Not the symptom)",
        "  - 電波が弱い時間帯: {times}（AP から遠い・スリープ中など。症状ではない）",
    ),
    "v_ok": (
        "- No minute had strong signal with high retransmissions. If it still felt broken, suspect something "
        "other than the radio (DHCP, DNS, routing, VPN) or weak signal.",
        "- 電波が強いのに再送が多い分はありません。症状が出ていたなら、無線以外（DHCP・DNS・経路・VPN）か、"
        "電波の弱さを疑います。",
    ),
    "v_span": ("  - broken: {start} to {end}", "  - 異常区間: {start} 〜 {end}"),
    "v_before": ("      before: {time} {msg}", "      直前: {time} {msg}"),
    "v_detail": (
        "- channels while broken: {chans} / RSSI {lo:.0f} to {hi:.0f} dBm / lowest tx fallback rate {fb:.1f} Mbps",
        "- 異常時のチャンネル: {chans} / RSSI {lo:.0f}〜{hi:.0f} dBm / 送信のフォールバックレート最低 {fb:.1f} Mbps",
    ),
    "v_symptom": (
        "- Strong signal (> {rssi}dBm) but high uplink retransmissions. Weak signal, DHCP and DNS do not explain "
        "this: the uplink of the radio link between this Mac and the AP is failing.",
        "- 電波は十分強い（{rssi}dBm より強い）のに上りの再送が多い。電波の弱さ・DHCP・DNS では説明できない。"
        "無線リンク（Mac と AP の間）の上りの不良。",
    ),
    "v_after_restart": (
        "- After the restart at {ts}, {n} judged minute(s) were normal{caveat}",
        "- {ts} の再起動の後、判定できた {n} 分は再送が正常{caveat}",
    ),
    "v_after_caveat": (
        ". Few minutes to judge (Wi-Fi may not carry traffic, e.g. wired is preferred); confirm with --live",
        "。ただし判定できた分が少ない（有線が優先で Wi-Fi に通信が流れていない等）ので、--live で負荷をかけて確かめる",
    ),
    "v_by_chan": ("- retransmissions by channel:", "- チャンネル別の再送率:"),
    "v_chan_row": ("  - {c}: {tr}/{tf} = {pct:.0f}% ({n} min)", "  - {c}: {tr}/{tf} = {pct:.0f}%（{n} 分）"),
    "live_header": ("## Live check (forced over en0 = Wi-Fi)", "## 今の疎通確認（en0 = Wi-Fi に限定）"),
    "live_ip": ("- en0 IPv4: {ip} / router: {gw}", "- en0 の IPv4: {ip} / ルーター: {gw}"),
    "live_route": (
        "- default route interface: {ifname} (if not en0, normal traffic is not using Wi-Fi)",
        "- 既定経路のインターフェース: {ifname}（en0 以外なら、普段の通信は Wi-Fi を通っていない）",
    ),
    "live_ping": ("- ping router over en0: {res}", "- ルーターへの ping（en0）: {res}"),
    "live_http": ("- HTTP over en0 (captive.apple.com): {res}", "- HTTP（en0, captive.apple.com）: {res}"),
    "live_upload": ("- 2MB upload over en0: HTTP {code} / {mbps:.1f} Mbps", "- 上り 2MB 送信（en0）: HTTP {code} / {mbps:.1f} Mbps"),
    "live_upload_fail": (
        "- 2MB upload over en0: failed (a timeout strongly suggests a broken uplink)",
        "- 上り 2MB 送信（en0）: 失敗（タイムアウトなら上りが壊れている可能性が高い）",
    ),
    "live_hint": (
        "  -> to see LQM right after the load: `wifi-diag --last 2m`",
        "  → 負荷をかけた直後の LQM を見るには `wifi-diag --last 2m`",
    ),
    "na": ("none", "なし"),
    "unknown": ("unknown", "不明"),
    "failed": ("failed", "失敗"),
    "raw_saved": ("Raw log: {path}", "生ログ: {path}"),
    "err_no_log": ("/usr/bin/log not found (not macOS?)", "/usr/bin/log が見つかりません（macOS 以外？）"),
    "err_log": (
        "log show failed: {err}\n(It does not work inside a sandbox. Run it directly in a terminal.)",
        "log show に失敗しました: {err}\n（サンドボックス内では動きません。ターミナルで直接実行してください）",
    ),
}

_LANG = 0  # 0 = en, 1 = ja


def t(key: str, **kw) -> str:
    return MESSAGES[key][_LANG].format(**kw)


def set_lang(lang: str | None) -> None:
    global _LANG
    if lang is None:
        env = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
        lang = "ja" if env.lower().startswith("ja") else "en"
    _LANG = 1 if lang == "ja" else 0


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------
@dataclass
class Minute:
    rssi: list[int] = field(default_factory=list)
    txf: int = 0
    txr: int = 0
    txfail: int = 0
    rxf: int = 0
    rxrate: list[float] = field(default_factory=list)
    fallback: list[float] = field(default_factory=list)
    chans: set[str] = field(default_factory=set)

    @property
    def ratio(self) -> float | None:
        if self.txf < MIN_FRAMES:
            return None
        return self.txr / self.txf

    @property
    def avg_rssi(self) -> float:
        return sum(self.rssi) / len(self.rssi)

    @property
    def switching(self) -> bool:
        # Different channel numbers in one minute = the Mac changed networks, and the counters of
        # both are summed, so the minute is not judged. ch36/160 vs ch36/20 is the same AP changing
        # width and is not treated as switching.
        return len({c.split("/")[0] for c in self.chans}) > 1

    @property
    def bad(self) -> bool:
        r = self.ratio
        return r is not None and r >= BAD_RETRANS and not self.switching


Event = tuple[str, str]


def parse_ts(ts: str) -> dt.datetime:
    return dt.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S.%f")


@dataclass
class Parsed:
    minutes: dict[str, Minute]
    events: list[Event]
    restarts: list[str]  # timestamps where airportd's PID changed (reboot or restart)


def parse(text: str) -> Parsed:
    minutes: dict[str, Minute] = defaultdict(Minute)
    events: list[Event] = []
    restarts: list[str] = []
    last_pid: str | None = None
    dhcp_init: str | None = None

    for line in text.splitlines():
        m = TS_RE.match(line)
        if not m:
            continue
        ts, proc, pid = m.groups()
        if proc == "airportd":
            if last_pid is not None and last_pid != pid:
                events.append((ts, t("ev_restart", old=last_pid, new=pid)))
                restarts.append(ts)
            last_pid = pid

        if "LQM: rssi" in line:
            lm = LQM_RE.search(line)
            if not lm:
                continue
            mi = minutes[ts[:16]]
            mi.rssi.append(int(lm["rssi"]))
            mi.txf += int(lm["txf"])
            mi.txr += int(lm["txr"])
            mi.txfail += int(lm["txfail"])
            mi.rxf += int(lm["rxf"])
            mi.rxrate.append(float(lm["rxrate"]))
            mi.fallback.append(float(lm["txfb"]))
            mi.chans.add(f"ch{lm['ch']}/{lm['bw']}")
        elif "Updated associated network" in line:
            am = ASSOC_RE.search(line)
            if am:
                events.append((ts, t("ev_assoc", h=am["ssidhash"], ch=am["ch"], sec=am["sec"], rssi=am["rssi"])))
        elif "event=link_off" in line:
            events.append((ts, t("ev_link_off")))
        elif "event=link_on" in line:
            events.append((ts, t("ev_link_on")))
        elif "Auto-join aborted" in line and "System is sleeping" in line:
            events.append((ts, t("ev_sleep")))
        elif proc == "configd":
            if "link status inactive: en0" in line:
                events.append((ts, t("ev_en0_inactive")))
            elif "link status active: en0" in line:
                events.append((ts, t("ev_en0_active")))
            elif (om := OTHER_LINK_RE.search(line)):
                events.append((ts, t("ev_other_link", ifname=om[2], state=om[1])))
            elif "DHCP en0: INIT" in line and "waiting" not in line and "gathering" not in line:
                dhcp_init = dhcp_init or ts
            elif "DHCP en0: BOUND" in line:
                if dhcp_init:
                    secs = (parse_ts(ts) - parse_ts(dhcp_init)).total_seconds()
                    slow = t("ev_dhcp_slow") if secs > 10 else ""
                    events.append((ts, t("ev_dhcp", secs=secs, slow=slow)))
                else:
                    events.append((ts, t("ev_dhcp_renew")))
                dhcp_init = None
            elif "DHCP en0: NAK" in line:
                events.append((ts, t("ev_dhcp_nak")))

    # collapse identical events within the same second
    dedup: list[Event] = []
    for ts, msg in events:
        if dedup and dedup[-1][1] == msg and ts[:19] == dedup[-1][0][:19]:
            continue
        dedup.append((ts, msg))
    return Parsed(dict(minutes), dedup, restarts)


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------
def render_minutes(minutes: dict[str, Minute], bad_only: bool) -> list[str]:
    out = ["", t("minutes_header"), t("minutes_note", n=MIN_FRAMES, pct=int(BAD_RETRANS * 100))]
    out.append(f"{t('col_time'):16}  {'chan':10} {'RSSI':>6} {'txFrames':>8} {'txRetrans':>9} "
               f"{t('col_retrans'):>8} {'txFail':>6} {'fallback':>8} {'rxRate':>7}")
    for key in sorted(minutes):
        mi = minutes[key]
        if bad_only and not mi.bad:
            continue
        r = mi.ratio
        rs = "-" if r is None else f"{r * 100:.0f}%"
        if mi.bad:
            mark = t("mark_bad")
        elif mi.switching and r is not None:
            mark = t("mark_switching")
        else:
            mark = ""
        fb = min(mi.fallback) if mi.fallback else 0
        rx = max(mi.rxrate) if mi.rxrate else 0
        out.append(f"{key:16}  {','.join(sorted(mi.chans)):10} {mi.avg_rssi:6.0f} {mi.txf:8} {mi.txr:9} "
                   f"{rs:>8} {mi.txfail:6} {fb:8.1f} {rx:7.0f}{mark}")
    return out


def render_events(events: list[Event]) -> list[str]:
    out = ["", t("events_header")]
    if not events:
        out.append(t("none"))
    out += [f"{ts[:19]}  {msg}" for ts, msg in events]
    return out


def bad_spans(bad: list[tuple[str, Minute]]) -> list[list[str]]:
    """Group broken minutes that are at most 2 minutes apart."""
    spans: list[list[str]] = []
    prev = None
    for k, _ in bad:
        cur = dt.datetime.strptime(k, "%Y-%m-%d %H:%M")
        if prev and (cur - prev).total_seconds() <= 120:
            spans[-1][1] = k
        else:
            spans.append([k, k])
        prev = cur
    return spans


def render_verdict(parsed: Parsed) -> list[str]:
    minutes, events = parsed.minutes, parsed.events
    out = ["", t("verdict_header")]
    judged = [(k, m) for k, m in sorted(minutes.items()) if m.ratio is not None and not m.switching]
    if not judged:
        return out + [t("v_no_data")]

    all_bad = [(k, m) for k, m in judged if m.bad]
    weak_bad = [(k, m) for k, m in all_bad if m.avg_rssi <= GOOD_RSSI]
    # high retransmissions on a weak signal are expected; only strong-signal minutes are the symptom
    bad = [(k, m) for k, m in all_bad if m.avg_rssi > GOOD_RSSI]
    out.append(t("v_counts", bad=len(all_bad), total=len(judged), pct=int(BAD_RETRANS * 100),
                 weak=len(weak_bad), rssi=GOOD_RSSI))
    if weak_bad:
        out.append(t("v_weak", times=", ".join(k[11:] for k, _ in weak_bad)))
    if not bad:
        return out + [t("v_ok")]

    spans = bad_spans(bad)
    for s, e in spans:
        out.append(t("v_span", start=s, end=e[11:]))
        # show what happened in the 5 minutes before, to find the trigger
        start = dt.datetime.strptime(s, "%Y-%m-%d %H:%M")
        before = [
            (ts, msg) for ts, msg in events
            if dt.timedelta(0) <= start + dt.timedelta(minutes=1) - parse_ts(ts) <= dt.timedelta(minutes=5)
        ]
        out += [t("v_before", time=ts[11:19], msg=msg) for ts, msg in before[-8:]]

    rssis = [m.avg_rssi for _, m in bad]
    fbs = [min(m.fallback) for _, m in bad if m.fallback]
    out.append(t("v_detail", chans=", ".join(sorted({c for _, m in bad for c in m.chans})),
                 lo=min(rssis), hi=max(rssis), fb=min(fbs) if fbs else 0.0))
    out.append(t("v_symptom", rssi=GOOD_RSSI))

    good_after = [(k, m) for k, m in judged if not m.bad and k > spans[-1][1]]
    restarts = parsed.restarts
    if restarts and good_after:
        caveat = "" if len(good_after) >= 5 else t("v_after_caveat")
        out.append(t("v_after_restart", ts=restarts[-1][:16], n=len(good_after), caveat=caveat))

    by_chan: dict[str, list[Minute]] = defaultdict(list)
    for _, m in judged:
        for c in m.chans:
            by_chan[c].append(m)
    if len(by_chan) > 1:
        out.append(t("v_by_chan"))
        for c, ms in sorted(by_chan.items()):
            tf = sum(m.txf for m in ms)
            tr = sum(m.txr for m in ms)
            out.append(t("v_chan_row", c=c, tr=tr, tf=tf, pct=tr / tf * 100, n=len(ms)))
    return out


# ---------------------------------------------------------------------------
# Running
# ---------------------------------------------------------------------------
def with_seconds(value: str) -> str:
    """`log show` needs seconds: append ':00' to 'YYYY-MM-DD HH:MM'."""
    return value + ":00" if re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", value) else value


def clip(text: str, start: str | None, end: str | None) -> str:
    """Drop lines outside [start, end].

    `log show --end` is not reliable across a reboot (lines after the reboot slip through), so the
    range is enforced here as well. Lines without a timestamp are dropped when clipping.
    """
    if not start and not end:
        return text
    lo = with_seconds(start) if start else None
    hi = with_seconds(end) if end else None
    kept = []
    for line in text.splitlines():
        m = TS_RE.match(line)
        if not m:
            continue
        ts = m[1][:19]
        if (lo and ts < lo) or (hi and ts > hi):
            continue
        kept.append(line)
    return "\n".join(kept)


def run_log(args: argparse.Namespace) -> str:
    cmd = [LOG, "show", "--style", "compact", "--predicate", PREDICATE]
    if args.start:
        cmd += ["--start", with_seconds(args.start)]
        if args.end:
            cmd += ["--end", with_seconds(args.end)]
    else:
        cmd += ["--last", args.last]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        sys.exit(t("err_no_log"))
    if res.returncode != 0:
        sys.exit(t("err_log", err=res.stderr.strip()))
    return res.stdout


def live_check() -> list[str]:
    out = ["", t("live_header")]
    gw = None
    summary = subprocess.run(["ipconfig", "getsummary", "en0"], capture_output=True, text=True).stdout
    m = re.search(r"Router : (\S+)", summary)
    gw = m[1] if m else None
    ip = re.search(r"Addresses : <array> \{\s+0 : (\S+)", summary)
    out.append(t("live_ip", ip=ip[1] if ip else t("na"), gw=gw or t("na")))

    route = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True).stdout
    m = re.search(r"interface: (\S+)", route)
    out.append(t("live_route", ifname=m[1] if m else t("unknown")))

    if gw:
        res = subprocess.run(["ping", "-b", "en0", "-c", "20", "-i", "0.2", "-t", "10", gw],
                             capture_output=True, text=True)
        tail = [l for l in res.stdout.splitlines() if "packet loss" in l or "round-trip" in l]
        out.append(t("live_ping", res=" / ".join(tail) or res.stderr.strip()))

    if shutil.which("curl"):
        res = subprocess.run(
            ["curl", "--interface", "en0", "-s", "-o", "/dev/null", "-m", "10",
             "-w", "%{http_code} %{time_total}s", "http://captive.apple.com/hotspot-detect.html"],
            capture_output=True, text=True,
        )
        out.append(t("live_http", res=res.stdout or t("failed")))
        # Put load on the uplink: 2 MB of zeros, so LQM shows whether retransmissions climb.
        res = subprocess.run(
            ["curl", "--interface", "en0", "-s", "-o", "/dev/null", "-m", "20",
             "-w", "%{http_code} %{speed_upload}", "--data-binary", "@-", "https://speed.cloudflare.com/__up"],
            input=b"\0" * 2_000_000, capture_output=True,
        )
        parts = res.stdout.decode().split()
        if len(parts) == 2:
            out.append(t("live_upload", code=parts[0], mbps=float(parts[1]) * 8 / 1e6))
        else:
            out.append(t("live_upload_fail"))
    out.append(t("live_hint"))
    return out


def save_raw(text: str) -> str:
    d = os.path.expanduser("~/Library/Logs/wifi-diag")
    os.makedirs(d, exist_ok=True)
    path = os.path.join(d, dt.datetime.now().strftime("%Y%m%d-%H%M%S") + ".log")
    with open(path, "w") as f:
        f.write(text)
    return path


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wifi-diag",
        description="Diagnose a Mac's Wi-Fi that is connected but not working, from the unified log.",
    )
    p.add_argument("--last", default="1h", help="how far back to look (e.g. 30m, 2h, 2d). Default: 1h")
    p.add_argument("--start", help='start time "YYYY-MM-DD HH:MM[:SS]"')
    p.add_argument("--end", help='end time "YYYY-MM-DD HH:MM[:SS]"')
    p.add_argument("--input", metavar="FILE", help="read a saved log (log show --style compact) instead of the system log")
    p.add_argument("--bad-only", action="store_true", help="only show broken minutes in the table")
    p.add_argument("--no-events", action="store_true", help="omit the event list (the verdict still shows events before each broken span)")
    p.add_argument("--live", action="store_true", help="check reachability and upload over en0 now (sends 2 MB of zeros to speed.cloudflare.com)")
    p.add_argument("--no-save", action="store_true", help="do not save the raw log to ~/Library/Logs/wifi-diag")
    p.add_argument("--lang", choices=["en", "ja"], help="output language (default: from LANG)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    set_lang(args.lang)

    if args.input:
        with open(args.input) as f:
            text = f.read()
        rng = args.input
    else:
        text = clip(run_log(args), args.start, args.end)
        rng = (t("range_span", start=args.start, end=args.end or t("now")) if args.start
               else t("range_last", last=args.last))

    parsed = parse(text)
    lines = [t("title", rng=rng)]
    lines += render_minutes(parsed.minutes, args.bad_only)
    if not args.no_events:
        lines += render_events(parsed.events)
    lines += render_verdict(parsed)
    if args.live:
        lines += live_check()
    if not args.input and not args.no_save:
        lines += ["", t("raw_saved", path=save_raw(text))]
    print("\n".join(lines))


if __name__ == "__main__":
    main()
