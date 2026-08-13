# Wi-Fi Deauth Monitor

Two small, **receive-only** command-line tools for defensively monitoring
your own Wi-Fi network. Neither tool transmits, injects, or jams anything —
they only read frames already present in the air (exactly like a Wi-Fi
analyzer app), which is legal everywhere ordinary Wi-Fi scanning is.

**Use only on networks you own or are explicitly authorized to monitor.**

## What's here

- **`deauth_monitor.py`** — sniffs 802.11 management frames on an interface
  already in monitor mode and alerts when deauthentication/disassociation
  frames spike within a sliding time window, the typical signature of a
  deauth-flood attack against a client or access point.
- **`channel_scan.py`** — runs a normal Wi-Fi scan and summarizes how many
  nearby access points are on each channel, so you can spot congestion and
  pick a cleaner channel for your router. Works in ordinary managed mode —
  no special adapter needed.
- **`dashboard/`** — a local live web dashboard that visualizes both tools in
  a browser instead of a terminal (live alert feed, per-pair frame-rate
  bars, channel congestion chart, top APs). See
  [`dashboard/README.md`](dashboard/README.md).

## Setup

```bash
pip install -r requirements.txt
```

`channel_scan.py` only needs the `iw` command (`apt install iw` on
Debian/Ubuntu) and a normal Wi-Fi adapter in managed mode.

`deauth_monitor.py` needs a wireless adapter that supports **monitor mode**
(most built-in laptop Wi-Fi chips don't; an external adapter such as an
Alfa AWUS036ACH does). Put the interface into monitor mode first, e.g.:

```bash
sudo airmon-ng start wlan0      # creates wlan0mon, or
sudo ip link set wlan0 down && sudo iw wlan0 set monitor control && sudo ip link set wlan0 up
```

Both scripts read raw 802.11 frames and need to run as root/sudo.

## Usage

Channel congestion snapshot:

```bash
sudo python3 channel_scan.py wlan0
```

Deauth-flood detection (interface already in monitor mode):

```bash
sudo python3 deauth_monitor.py wlan0mon --window 10 --threshold 6
```

`--window` is the sliding time window in seconds; `--threshold` is how many
deauth/disassoc frames within that window trigger an alert. Tune these up if
you get false positives on a busy network.

## How it works

- `deauth_monitor.py` keeps a per-(source, destination, BSSID) timestamp
  queue. Every deauth/disassoc frame appends a timestamp; timestamps older
  than `--window` are dropped. When the queue length reaches `--threshold`,
  it prints an alert and rate-limits further alerts for that same triple to
  once per window.
- `channel_scan.py` shells out to `iw dev <iface> scan`, parses the BSS
  list, maps each AP's frequency to a Wi-Fi channel number, and prints a
  simple bar count per channel plus the strongest APs by signal.

## What this is not

- Not a spectrum analyzer — it sees Wi-Fi beacon/management frames, not raw
  RF energy across the band. For that, a receive-only SDR (e.g. an RTL-SDR
  dongle with GQRX) is the right tool and is separately legal since it also
  only receives.
- Not a jammer, deauther, or packet injector — there is no transmit or
  injection code path in either script.
