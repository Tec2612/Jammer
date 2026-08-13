#!/usr/bin/env python3
"""
Passive Wi-Fi deauthentication/disassociation flood detector.

RECEIVE-ONLY. This tool sniffs 802.11 management frames on a wireless
interface that is already in monitor mode and raises an alert when the
rate of deauth/disassoc frames involving a given source/destination/BSSID
exceeds a threshold within a sliding time window -- the typical signature
of a deauth-flood attack. It never transmits, injects, or jams anything;
it only reads frames already present in the air.

Use only on networks you own or are explicitly authorized to monitor.
"""

import argparse
import sys
import time
from collections import defaultdict, deque

try:
    from scapy.all import Dot11, Dot11Deauth, Dot11Disas, sniff
except ImportError:
    sys.exit("scapy is required: pip install -r requirements.txt")


def _dot11_key(pkt):
    dot11 = pkt[Dot11]
    return (dot11.addr2, dot11.addr1, dot11.addr3)  # src, dst, bssid


class DeauthMonitor:
    def __init__(self, window_seconds: float, threshold: int, on_alert=None, key_fn=None):
        self.window_seconds = window_seconds
        self.threshold = threshold
        self.events = defaultdict(deque)
        self.last_alert = {}
        # Optional callback(src, dst, bssid, kind, count) invoked instead of
        # printing -- lets other tools (e.g. the dashboard) reuse this same
        # detection logic.
        self.on_alert = on_alert
        # Optional pkt -> (src, dst, bssid) extractor, so callers can feed in
        # synthetic packets (e.g. for a demo mode) without a real Dot11 layer.
        self.key_fn = key_fn or _dot11_key

    def handle(self, pkt):
        if not pkt.haslayer(Dot11):
            return
        is_deauth = pkt.haslayer(Dot11Deauth)
        is_disas = pkt.haslayer(Dot11Disas)
        if not (is_deauth or is_disas):
            return

        now = time.time()
        key = self.key_fn(pkt)
        q = self.events[key]
        q.append(now)
        while q and now - q[0] > self.window_seconds:
            q.popleft()

        if len(q) >= self.threshold and now - self.last_alert.get(key, 0) > self.window_seconds:
            self.last_alert[key] = now
            src, dst, bssid = key
            kind = "deauth" if is_deauth else "disassoc"
            if self.on_alert:
                self.on_alert(src, dst, bssid, kind, len(q))
            else:
                print(
                    f"[ALERT] {len(q)} {kind} frames in {self.window_seconds:.0f}s "
                    f"-- src={src} dst={dst} bssid={bssid} (possible deauth attack)"
                )


def main():
    parser = argparse.ArgumentParser(
        description="Passive deauth/disassoc flood detector (receive-only, monitor mode required)."
    )
    parser.add_argument("iface", help="Wireless interface already in monitor mode")
    parser.add_argument(
        "--window", type=float, default=10.0,
        help="Sliding time window in seconds (default: 10)",
    )
    parser.add_argument(
        "--threshold", type=int, default=6,
        help="Deauth/disassoc frames within the window that trigger an alert (default: 6)",
    )
    args = parser.parse_args()

    print(
        f"Listening on {args.iface} (interface must already be in monitor mode).\n"
        f"Receive-only -- this tool never transmits or jams. Ctrl+C to stop.\n"
    )

    monitor = DeauthMonitor(args.window, args.threshold)
    try:
        sniff(iface=args.iface, prn=monitor.handle, store=False)
    except PermissionError:
        sys.exit("Permission denied -- run as root/sudo to sniff on a monitor-mode interface.")
    except OSError as exc:
        sys.exit(f"Could not sniff on {args.iface}: {exc}")


if __name__ == "__main__":
    main()
