# Home Network Hardening Checklist

A practical checklist for securing your own Wi-Fi, router, and connected
devices. Nothing here requires special tools beyond your router's admin
panel — most items are a toggle or a settings change.

## Router / access point

- [ ] Change the default admin username/password (the label on the router is
      not a secret — anyone can look it up).
- [ ] Update router firmware; enable automatic updates if offered.
- [ ] Use **WPA3** if all your devices support it, otherwise **WPA2 with
      AES/CCMP** (never WEP or WPA-TKIP).
- [ ] Enable **802.11w / Protected Management Frames (PMF)** if available —
      this blocks basic deauthentication attacks by requiring management
      frames to be authenticated. WPA3 requires it; many WPA2 routers offer
      it as an optional toggle.
- [ ] Set a long, unique Wi-Fi passphrase (a random passphrase, not a
      dictionary word or your address/phone number).
- [ ] Disable **WPS** (Wi-Fi Protected Setup) — its PIN method is
      brute-forceable.
- [ ] Disable remote/WAN administration unless you specifically need it; if
      you do, restrict it to a VPN.
- [ ] Disable **UPnP** unless a specific device needs it — it lets software
      on your network open ports on the router without asking.
- [ ] Set a custom DNS resolver if you want ad/tracker filtering or malware
      domain blocking (e.g. a filtering DNS provider), otherwise leave your
      ISP's default.

## Network segmentation

- [ ] Put IoT devices (cameras, smart plugs, TVs) on a **separate guest
      network or VLAN**, isolated from your phones/laptops — a compromised
      lightbulb shouldn't have a path to your files.
- [ ] Enable **client/AP isolation** on the guest network so guest devices
      can't see each other.
- [ ] Turn off any network storage/file sharing on interfaces exposed to the
      guest network.

## Device hygiene

- [ ] Keep phones, laptops, and IoT device firmware updated.
- [ ] Turn off **Bluetooth discoverability** when not actively pairing a new
      device.
- [ ] Review the router's connected-device list periodically for anything
      you don't recognize.
- [ ] Remove/forget old Wi-Fi networks and paired Bluetooth devices you no
      longer use.

## Monitoring (see `tools/wifi-deauth-monitor/`)

- [ ] Watch router logs for repeated authentication failures or unexplained
      client disconnects/reconnects — an early sign of deauth activity.
- [ ] Run `channel_scan.py` occasionally to check for channel congestion
      from neighboring networks and pick a cleaner channel.
- [ ] If you have monitor-mode-capable hardware, run `deauth_monitor.py`
      during a suspected incident to confirm and characterize a deauth
      flood.

## What this checklist won't cover

This is network-layer hardening only. It doesn't replace device-level
security (OS updates, antivirus/EDR, browser hardening) or account security
(unique passwords, MFA) — both still matter even on a well-hardened network.
