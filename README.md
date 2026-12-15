# wifi-diag

Find out why your Mac's Wi-Fi is **connected but not working**.

The Wi-Fi icon is full, DHCP gave you an address, but pages don't load. Turning Wi-Fi off and on doesn't help; rebooting does. If that sounds familiar, `wifi-diag` reads the macOS unified log and tells you whether the radio link itself is failing, and when it started.

## What it looks at

macOS's `airportd` writes a link-quality line (LQM) every 5 seconds: signal strength (RSSI), frames sent, and how many had to be retransmitted. `wifi-diag` adds these up per minute and puts them next to association changes, link up/down, DHCP timing, sleep/wake and reboots.

The symptom it was built for:

| | broken | healthy |
|---|---|---|
| RSSI | -30 to -50 dBm (strong) | same |
| uplink retransmissions / frames sent | 50-100%+ | 0-5% |
| tx fallback rate | stuck at 6-8.6 Mbps | — |
| receive rate, DHCP | normal | normal |

Strong signal plus a huge share of retransmitted uplink frames means the problem is the radio link between the Mac and the access point. DHCP, DNS, VPN or a weak signal can't explain it.

## Requirements

- macOS (tested on macOS 26.6 / Apple silicon only)
- Python 3.9+ (standard library only)
- Run it **in a terminal directly**. `log show` refuses to run inside a sandbox.

## Install

```sh
git clone <this repository> ~/wifi-diag
ln -s ~/wifi-diag/wifi_diag.py ~/.local/bin/wifi-diag   # any directory on your PATH
```

## Usage

```sh
wifi-diag                     # last hour
wifi-diag --last 3h
wifi-diag --start "2026-12-12 22:50" --end "2026-12-12 23:05"
wifi-diag --bad-only          # only minutes that look broken
wifi-diag --live              # also test Wi-Fi (en0) right now, including a 2 MB upload
wifi-diag --fix               # if it's broken or stalled now, try remedies short of a reboot (see below)
wifi-diag --input saved.log   # analyse a saved log (e.g. from someone else)
wifi-diag --lang ja           # Japanese output (default follows LANG)
```

Run it **before you reboot**: the evidence is in the log, but the unified log only keeps these lines for about two days.

Each run saves the raw log lines to `~/Library/Logs/wifi-diag/` (skip with `--no-save`). To share one, check it first: SSIDs and BSSIDs are already `<redacted>` by macOS, but it contains your local IP addresses and timestamps.

### Reading the output

- `*` marks a minute with retransmissions at or above 30% of frames sent.
- Minutes with RSSI at or below -67 dBm are listed separately: retransmissions on a weak signal are expected and are not the symptom.
- A minute where the channel number changes is shown as "switching networks" and not judged, because the counters of two networks are added together.
- For each broken span, the events of the preceding 5 minutes are shown, so you can see what triggered it (waking from sleep, roaming, a different network...).
- SSIDs are hidden by macOS. Networks appear as `network#<hash>`, and you can tell them apart by hash, channel and width.

### Things to know

- **The thresholds are rules of thumb** (`BAD_RETRANS = 0.30`, `GOOD_RSSI = -67`, `MIN_FRAMES = 50` at the top of `wifi_diag.py`). They come from one Mac and one network. Tune them for yours.
- It parses log messages, not a documented API. A future macOS release can change the wording, and then nothing will be found.
- `--live` sends 2 MB of zeros to `speed.cloudflare.com` and a request to `captive.apple.com`, both forced over `en0`.
- If a wired connection is preferred, normal traffic doesn't use Wi-Fi and most minutes have too few frames to judge. Use `--live` to put load on Wi-Fi.
- Lines written in the first seconds after boot are timestamped in UTC.

## Try to fix it without rebooting (`--fix`)

```sh
wifi-diag --fix
wifi-diag --fix --try-ssid "MyHome-2G" --try-ssid "MyHome-WPA3"
```

`--fix` first uploads 2 MB over Wi-Fi and reads the log lines written meanwhile. It tells two failures apart when the signal is strong:

- **broken**: the upload fails or crawls and 30% or more of the frames sent are retransmitted. The uplink of the radio link is failing.
- **stalled**: the upload fails, but retransmissions are low. The radio carries frames, yet traffic does not get through; airportd usually reports `DNSFailureSymptom` and `DatapathStall` at the same time, and the number of seconds with such reports is shown.

Only in one of these two states does it try, in order:

1. Turning Wi-Fi off and on.
2. Joining each `--try-ssid` network (it must already be known to the Mac; the password comes from the keychain). Another SSID or band on the same router is a good first choice.

After each step it uploads 2 MB again and stops at the first step that makes Wi-Fi work. If nothing works, it tells you to reboot, prints the deeper resets that need an administrator (`ifconfig en0 down/up`, `killall airportd`) without running them, and suggests switching to another network such as iPhone tethering to get back online meanwhile.

Every attempt is appended to `~/Library/Logs/wifi-diag/fix.log`: a `trying` line before each step and a line with the result after it, so a run that is cut short (Ctrl-C, or you switch networks by hand) still shows what was tried; Ctrl-C also writes an `interrupted` line. Over time you learn which remedy works on your Mac. **None of these is known to work yet**: in the cases this tool was built from, Wi-Fi off/on did not help and only a reboot or another network did. `--force` runs the steps even when Wi-Fi looks fine, to check that they work on your Mac.

## Use it from an AI agent

`skills/wifi-diag/` is an [Agent Skill](https://agentskills.io): a `SKILL.md` that tells an agent when to run `wifi-diag`, how to pick the time range and how to read the output, plus the script itself (`scripts/wifi_diag.py`, a link to `wifi_diag.py`).

For Claude Code, link it into your skills directory:

```sh
ln -s ~/wifi-diag/skills/wifi-diag ~/.claude/skills/wifi-diag
```

Then ask something like "my Wi-Fi is connected but nothing loads, what happened?". The agent needs to run the script outside its sandbox, because `log show` refuses to run sandboxed.

Copy the folder with `cp -RL` rather than `cp -R` if you don't keep the repository, so the script is copied instead of the link.

## What to try when it says the radio link is failing

These are things that worked or that we were testing, not guaranteed fixes:

1. Reboot. It clears the state (turning Wi-Fi off and on did not).
2. Update macOS. Wi-Fi firmware ships with macOS updates.
3. Lower the access point's 5 GHz channel width from 160 MHz to 80 MHz, and pin a non-DFS channel (36-48) so the AP doesn't hop.
4. Report it to Apple with Feedback Assistant and attach a sysdiagnose.

## Development

```sh
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).
