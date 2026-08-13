#!/usr/bin/env python3
"""
Local web dashboard for the Wi-Fi deauth monitor and channel scanner.

RECEIVE-ONLY, same as the underlying CLI tools -- this only visualizes
frames/scans your adapter already captures. It never transmits, injects,
or jams anything.

Two independent panels, each either LIVE (reading real interfaces) or
DEMO (synthetic data, clearly labeled) if no interface was given:

  --monitor-iface  a monitor-mode interface for real deauth/disassoc
                    detection (reuses deauth_monitor.DeauthMonitor)
  --scan-iface     a normal managed-mode interface for real channel
                    scanning (reuses channel_scan.scan)

Run without either flag to try the dashboard immediately in demo mode.
"""

import argparse
import os
import random
import sys
import threading
import time
from collections import Counter, deque

from flask import Flask, jsonify, render_template

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from channel_scan import freq_to_channel, scan as iw_scan  # noqa: E402
from deauth_monitor import DeauthMonitor  # noqa: E402

app = Flask(__name__)


class DashboardState:
    def __init__(self):
        self.lock = threading.Lock()
        self.alerts = deque(maxlen=50)
        self.live_counts = {}
        self.deauth_mode = "demo"
        self.channels = []
        self.top_aps = []
        self.scan_mode = "demo"
        self.started_at = time.time()

    def add_alert(self, src, dst, bssid, kind, count):
        with self.lock:
            self.alerts.appendleft({
                "time": time.time(),
                "src": src, "dst": dst, "bssid": bssid,
                "kind": kind, "count": count,
            })

    def set_live_counts(self, counts: dict):
        with self.lock:
            self.live_counts = counts

    def set_channels(self, channels, top_aps):
        with self.lock:
            self.channels = channels
            self.top_aps = top_aps

    def snapshot(self):
        with self.lock:
            return {
                "deauth_mode": self.deauth_mode,
                "scan_mode": self.scan_mode,
                "alerts": list(self.alerts),
                "live_counts": self.live_counts,
                "channels": self.channels,
                "top_aps": self.top_aps,
                "uptime": time.time() - self.started_at,
            }


state = DashboardState()


# ---------------------------------------------------------------- deauth ---

def run_live_deauth(iface: str, window: float, threshold: int):
    from scapy.all import sniff  # imported here so demo-only runs don't need scapy privileges

    monitor = DeauthMonitor(window, threshold, on_alert=state.add_alert)

    def track_counts(pkt):
        monitor.handle(pkt)
        counts = {"|".join(k): len(v) for k, v in monitor.events.items() if v}
        state.set_live_counts(counts)

    try:
        sniff(iface=iface, prn=track_counts, store=False)
    except (PermissionError, OSError) as exc:
        print(f"[deauth] live capture failed on {iface}: {exc} -- falling back to demo mode")
        run_demo_deauth(window, threshold)


class _FakePkt:
    """Stand-in for a scapy packet, carrying only what DeauthMonitor.handle needs."""

    def __init__(self, key):
        self.key = key

    def haslayer(self, _layer):
        return True


def run_demo_deauth(window: float, threshold: int):
    """Synthetic deauth traffic: a light steady background plus periodic bursts."""
    monitor = DeauthMonitor(window, threshold, on_alert=state.add_alert, key_fn=lambda pkt: pkt.key)
    fake_pairs = [
        ("aa:bb:cc:11:22:33", "de:ad:be:ef:00:01", "de:ad:be:ef:00:01"),
        ("aa:bb:cc:44:55:66", "de:ad:be:ef:00:01", "de:ad:be:ef:00:01"),
    ]

    burst_at = time.time() + random.uniform(8, 15)
    while True:
        now = time.time()
        key = random.choice(fake_pairs)
        in_burst = burst_at <= now < burst_at + 3
        monitor.handle(_FakePkt(key))
        counts = {"|".join(k): len(v) for k, v in monitor.events.items() if v}
        state.set_live_counts(counts)

        if now >= burst_at + 3:
            burst_at = now + random.uniform(15, 30)

        time.sleep(0.15 if in_burst else random.uniform(1.5, 4.0))


# ------------------------------------------------------------------ scan ---

def run_live_scan(iface: str, interval: float):
    while True:
        try:
            aps = iw_scan(iface)
        except SystemExit as exc:
            print(f"[scan] live scan failed on {iface}: {exc} -- falling back to demo mode")
            run_demo_scan(interval)
            return
        _publish_scan(aps)
        time.sleep(interval)


def run_demo_scan(interval: float):
    demo_ssids = ["HomeNet", "HomeNet-Guest", "Neighbor_5G", "CoffeeShopWiFi", "IoT-Cameras"]
    while True:
        aps = [
            {
                "ssid": ssid,
                "bssid": f"02:00:00:00:00:{i:02x}",
                "freq": random.choice([2412, 2437, 2462, 5180, 5220, 5745]),
                "signal_dbm": round(random.uniform(-80, -35), 1),
            }
            for i, ssid in enumerate(demo_ssids)
        ]
        _publish_scan(aps)
        time.sleep(interval)


def _publish_scan(aps):
    channel_counts = Counter(freq_to_channel(ap["freq"]) for ap in aps if "freq" in ap)
    channels = [{"channel": ch, "count": n} for ch, n in
                sorted(channel_counts.items(), key=lambda kv: (-kv[1], kv[0]))]
    top_aps = sorted(aps, key=lambda a: a.get("signal_dbm", -999), reverse=True)[:10]
    top_aps = [
        {
            "ssid": ap.get("ssid", "<unknown>"),
            "channel": freq_to_channel(ap.get("freq", 0)),
            "signal_dbm": ap.get("signal_dbm", 0),
            "bssid": ap.get("bssid", ""),
        }
        for ap in top_aps
    ]
    state.set_channels(channels, top_aps)


# ----------------------------------------------------------------- flask ---

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/status")
def api_status():
    return jsonify(state.snapshot())


def main():
    parser = argparse.ArgumentParser(description="Live dashboard for the Wi-Fi deauth monitor / channel scanner.")
    parser.add_argument("--monitor-iface", help="Monitor-mode interface for real deauth detection (omit for demo data)")
    parser.add_argument("--scan-iface", help="Managed-mode interface for real channel scans (omit for demo data)")
    parser.add_argument("--window", type=float, default=10.0, help="Deauth sliding window seconds (default: 10)")
    parser.add_argument("--threshold", type=int, default=6, help="Deauth alert threshold (default: 6)")
    parser.add_argument("--scan-interval", type=float, default=15.0, help="Seconds between channel scans (default: 15)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()

    state.deauth_mode = "live" if args.monitor_iface else "demo"
    state.scan_mode = "live" if args.scan_iface else "demo"

    if args.monitor_iface:
        target, iargs = run_live_deauth, (args.monitor_iface, args.window, args.threshold)
    else:
        target, iargs = run_demo_deauth, (args.window, args.threshold)
    threading.Thread(target=target, args=iargs, daemon=True).start()

    if args.scan_iface:
        target, sargs = run_live_scan, (args.scan_iface, args.scan_interval)
    else:
        target, sargs = run_demo_scan, (args.scan_interval,)
    threading.Thread(target=target, args=sargs, daemon=True).start()

    print(
        f"Dashboard at http://{args.host}:{args.port}/  "
        f"(deauth: {state.deauth_mode}, scan: {state.scan_mode})\n"
        f"Receive-only -- never transmits, injects, or jams."
    )
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
