# NetScan 🔍
**Network Scanner Web App for Raspberry Pi Zero W 2**

A beautiful web dashboard that scans your local network and shows all connected devices with their hostname, IP, MAC address, manufacturer, and active/inactive status.

---

## Quick Start

### 1. Copy files to your Pi

```bash
# From your computer:
scp network-scanner.zip pi@raspberrypi.local:~/
ssh pi@raspberrypi.local
unzip network-scanner.zip
```

### 2. Run setup — that's it!

```bash
cd ~/network-scanner
chmod +x setup.sh start.sh
./setup.sh
```

`setup.sh` does **everything** in one go:
- Installs `nmap`, `arp-scan`, Python packages
- Creates a Python virtual environment
- Registers NetScan as a **systemd service**
- **Enables auto-start on boot**
- Starts the app immediately

Open your browser to: **`http://<pi-ip>:5000`**

---

## Auto-start on Boot

Auto-start is configured automatically by `setup.sh` — no extra steps needed.

```bash
# Useful commands after setup:
sudo systemctl status netscan     # Check if running
sudo systemctl stop netscan       # Stop the app
sudo systemctl start netscan      # Start the app
sudo systemctl disable netscan    # Disable auto-start
sudo journalctl -u netscan -f     # View live logs
```

> **Moved the folder?** Just re-run `./setup.sh` to update the service paths automatically.

---

## How it Works

The scanner tries these methods in order (fastest → slowest):

1. **`arp-scan --localnet`** — Fastest, most reliable (recommended)
2. **`nmap -sn`** — Fallback if arp-scan unavailable
3. **Ping sweep + ARP table** — Last resort if neither tool found

**Manufacturer lookup** tries:
1. `/usr/share/misc/oui.txt` (local, no internet needed)
2. `macvendors.com` API (requires internet)
3. Built-in table of common vendors

---

## Requirements

- Raspberry Pi Zero W 2 (or any Pi) running Raspberry Pi OS
- Python 3.7+
- `nmap` or `arp-scan` (installed by setup.sh)
- Must run as **root** (needed for raw socket access by arp-scan/nmap)

---

## Troubleshooting

**"Permission denied" error:**
```bash
sudo python3 app.py
```

**No devices found:**
- Make sure Pi is connected to the same network as other devices
- Try installing arp-scan: `sudo apt install arp-scan`
- Test manually: `sudo arp-scan --localnet`

**Slow scans:**
- arp-scan is fast (~5 sec). nmap ping scan takes ~30 sec on /24
- Normal for the first scan after boot

---

## Features
- 🟢 Active / Inactive status per device
- 🖥️ Hostname resolution (reverse DNS)
- 📡 MAC address display
- 🏭 Manufacturer lookup
- 📊 Live stats: active / total counts
- 📱 Mobile-friendly
- 🔄 Manual scan trigger (click Scan button)
