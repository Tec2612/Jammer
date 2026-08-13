#!/usr/bin/env python3
"""
Passive Wi-Fi channel congestion snapshot.

Runs a standard Wi-Fi scan (the same kind any phone or laptop does to
list nearby networks) via the `iw` command and summarizes how many
access points are using each channel, so you can spot congestion for
your own network. This reads beacon frames only -- it is not an SDR
spectrum analyzer and it does not transmit anything.
"""

import argparse
import re
import subprocess
import sys
from collections import Counter

FREQ_TO_2GHZ_CHANNEL = {2412 + 5 * i: i + 1 for i in range(13)}
FREQ_TO_2GHZ_CHANNEL[2484] = 14


def freq_to_channel(freq: int) -> str:
    if freq in FREQ_TO_2GHZ_CHANNEL:
        return str(FREQ_TO_2GHZ_CHANNEL[freq])
    if 5000 <= freq < 5900:
        return str((freq - 5000) // 5)
    if freq >= 5955:
        return str((freq - 5950) // 5)
    return f"{freq}MHz"


def scan(iface: str) -> list[dict]:
    try:
        out = subprocess.run(
            ["iw", "dev", iface, "scan"],
            capture_output=True, text=True, check=True, timeout=30,
        ).stdout
    except FileNotFoundError:
        sys.exit("The 'iw' command was not found. Install it (e.g. `apt install iw`).")
    except subprocess.CalledProcessError as exc:
        sys.exit(f"Scan failed (try running as root): {exc.stderr.strip()}")
    except subprocess.TimeoutExpired:
        sys.exit("Scan timed out.")

    aps = []
    current: dict = {}
    for raw_line in out.splitlines():
        line = raw_line.strip()
        if line.startswith("BSS "):
            if current:
                aps.append(current)
            current = {"bssid": line.split()[1].split("(")[0]}
        elif line.startswith("SSID:"):
            current["ssid"] = line.split("SSID:", 1)[1].strip() or "<hidden>"
        elif line.startswith("freq:"):
            current["freq"] = int(line.split(":", 1)[1].strip())
        elif line.startswith("signal:"):
            match = re.search(r"(-?\d+(\.\d+)?)", line)
            if match:
                current["signal_dbm"] = float(match.group(1))
    if current:
        aps.append(current)
    return aps


def main():
    parser = argparse.ArgumentParser(description="Passive Wi-Fi channel congestion snapshot.")
    parser.add_argument("iface", help="Wireless interface (normal managed mode is fine)")
    args = parser.parse_args()

    aps = scan(args.iface)
    if not aps:
        print("No access points found.")
        return

    channels = Counter(freq_to_channel(ap["freq"]) for ap in aps if "freq" in ap)

    print(f"{len(aps)} access points seen on {args.iface}\n")
    print(f"{'Channel':<10}{'APs':<6}Bar")
    for ch, count in sorted(channels.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"{ch:<10}{count:<6}{'#' * count}")

    print("\nStrongest APs:")
    for ap in sorted(aps, key=lambda a: a.get("signal_dbm", -999), reverse=True)[:10]:
        print(
            f"  {ap.get('ssid', '<unknown>'):<24} "
            f"ch={freq_to_channel(ap.get('freq', 0)):<4} "
            f"{ap.get('signal_dbm', 0):>6.1f} dBm  {ap.get('bssid', '')}"
        )


if __name__ == "__main__":
    main()
