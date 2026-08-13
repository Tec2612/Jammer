# Deauth Monitor — Web Dashboard

A local web page that visualizes `deauth_monitor.py` and `channel_scan.py`
live in a browser instead of a terminal. Same rules as the CLI tools:
**receive-only** — it never transmits, injects, or jams anything, and
should only be pointed at networks you own or are authorized to monitor.

## Quick start (no hardware required)

```bash
cd tools/wifi-deauth-monitor
pip install -r requirements.txt
python3 dashboard/server.py
```

Open **http://127.0.0.1:5000/**. With no interfaces given, both panels run
in **DEMO** mode — synthetic traffic with an occasional simulated deauth
burst, so you can see the UI and alerting behavior work end-to-end before
touching real hardware. Demo panels are clearly labeled in the UI.

## With real hardware

```bash
# deauth detection needs a monitor-mode interface
sudo airmon-ng start wlan0        # creates wlan0mon

sudo python3 dashboard/server.py \
  --monitor-iface wlan0mon \
  --scan-iface wlan0 \
  --window 10 --threshold 6 --scan-interval 15
```

- `--monitor-iface` — a monitor-mode interface; enables **LIVE** deauth/disassoc
  detection. Omit to keep that panel in demo mode.
- `--scan-iface` — a normal managed-mode interface; enables **LIVE** channel
  scanning. Omit to keep that panel in demo mode.
- Each panel is independent — you can run one live and the other in demo,
  e.g. if you only have one adapter and it's busy in monitor mode.
- If a live capture/scan fails (e.g. permissions, interface not found), the
  server logs why and automatically falls back to demo mode for that panel
  rather than crashing.

Run as root/sudo when using `--monitor-iface`, since raw 802.11 sniffing
requires it.

## What it shows

- **Deauth / Disassoc Activity** — live per-(source → destination) frame
  counts within the current sliding window.
- **Alerts** — a feed of threshold-crossing events (possible deauth-flood
  activity), newest first.
- **Channel Congestion** — access-point count per Wi-Fi channel.
- **Strongest Access Points** — top APs by signal strength, with SSID and
  channel.

The page polls `/api/status` (a small JSON endpoint) every 2 seconds — no
external JS libraries or CDN dependencies, so it also works fully offline.
