---
name: wifi-diag
description: Diagnose a Mac whose Wi-Fi is connected but not working (pages don't load, very slow, broke after waking from sleep or after moving between networks, fixed only by rebooting). Reads the macOS unified log with the wifi-diag script and tells whether the radio link itself is failing, when it started and what preceded it. Use it before guessing at DNS, DHCP, VPN or "weak signal", and before the user reboots, because the evidence lives in a log that keeps only about two days.
---

# wifi-diag

Find out whether a Mac's Wi-Fi problem is the radio link itself, using the per-minute link quality that macOS's `airportd` logs every 5 seconds.

## When to use

- "Wi-Fi is connected but nothing loads", "Wi-Fi is extremely slow", "it broke when Wi-Fi switched", "only a reboot fixes it".
- macOS only. On other systems, say so and stop.

## Run it

1. Find the script. Use the first that exists:
   - `wifi-diag` on the PATH
   - `scripts/wifi_diag.py` in this skill's directory (run it with `python3`)
2. **Run it outside any sandbox.** `log show` refuses to run sandboxed and fails with "Cannot run while sandboxed". If your environment sandboxes commands, request the unsandboxed run and tell the user why.
3. Pick the time range from what the user says:
   - "just now" / "in the last hour": `wifi-diag --last 1h`
   - a known time: `wifi-diag --start "YYYY-MM-DD HH:MM" --end "YYYY-MM-DD HH:MM"` (cover a few minutes before it started)
   - unsure or longer ago: `wifi-diag --last 2d --bad-only --no-events` first, then zoom in on the spans it reports
4. Add `--lang ja` when the user writes in Japanese, otherwise `--lang en`.
5. If the Mac is on Wi-Fi right now and the user agrees, add `--live`. It pings the router over `en0` and uploads 2 MB of zeros to speed.cloudflare.com, forced over Wi-Fi. Mention the upload before running it.

The script saves the raw log to `~/Library/Logs/wifi-diag/` unless `--no-save` is given.

## Read the output

The verdict section does the judging; check it against the table before you repeat it.

- **The symptom**: RSSI stronger than -67 dBm, yet `txRetrans` is 30% or more of `txFrames` (often 50-100%+), with `fallback` stuck around 6-8.6 Mbps while `rxRate` stays high. That is a failing uplink between the Mac and the access point. DHCP, DNS, VPN or weak signal do not explain it, so don't suggest them.
- **Weak-signal minutes** (RSSI -67 dBm or weaker) are listed separately. High retransmissions there are expected (the Mac was far away, asleep in a bag, etc.) and are not the symptom.
- **"switching networks" minutes** add up two networks and are not judged. Ignore their numbers.
- **"No minute had enough traffic"** usually means Wi-Fi carried almost nothing, typically because a wired connection is preferred. Check the `--live` line "default route interface"; if it isn't `en0`, normal traffic isn't using Wi-Fi. Use `--live` to put load on Wi-Fi.
- **"before:" lines** under each broken span show the 5 minutes before it. Use them to name the trigger: waking from sleep, joining a different network, roaming, a reboot.
- SSIDs and BSSIDs are `<redacted>` by macOS. Networks show as `network#<hash>` with channel and width (`5g36/160`); tell them apart that way and ask the user which network is which if it matters.
- Lines in the first seconds after boot are timestamped in UTC (a 23:01 local reboot can show as 14:01).
- An `airportd restarted` event means a reboot (or a crash of the Wi-Fi daemon). Compare minutes before and after it.
- The thresholds are rules of thumb from one Mac. Report the numbers, not just the label.

## Report back

Give the user, briefly:

1. Whether the radio link was failing, with the minutes, RSSI and retransmission rate that show it.
2. When it started and what preceded it.
3. What is unknown, for example too little traffic to judge, or logs that no longer reach back far enough.

## Trying a fix (`--fix`)

If the verdict says the uplink is failing **right now**, offer `wifi-diag --fix`. Run it only after the user agrees: it turns Wi-Fi off and on, and with `--try-ssid` it joins other networks, which interrupts the connection for a few seconds.

- Ask which other known networks are fine to try, and pass them as `--try-ssid` in order. Another SSID or band of the same router is a good first choice; a different router (a phone hotspot, another access point) gets the user online but only avoids the problem.
- It checks first and does nothing unless the signal is strong and Wi-Fi is either **broken** (high uplink retransmissions) or **stalled** (the upload fails with low retransmissions, usually with `DNSFailureSymptom` / `DatapathStall` from airportd). Tell the user which of the two it was: they are different failures. Don't add `--force` unless the user wants to test the steps on a healthy connection.
- Report which step fixed it, or that nothing did. Every attempt is recorded in `~/Library/Logs/wifi-diag/fix.log`; read it when the user asks what has worked before.
- If nothing worked, the script prints reset commands that need `sudo`. Show them; don't run them yourself.

## What can help (only suggest; don't do these without asking)

- Rebooting clears the state. Turning Wi-Fi off and on did not in the case this tool was built from.
- Joining a different network or access point, if one is available.
- Updating macOS, since Wi-Fi firmware ships with it.
- On the access point: lowering 5 GHz channel width from 160 MHz to 80 MHz and pinning a non-DFS channel (36-48). This changes the network for everyone on it, so it is the user's decision.
- Reporting to Apple with Feedback Assistant and a sysdiagnose.

Never reboot the Mac, change router settings, run `--fix` or switch the user's network on your own.
