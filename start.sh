#!/bin/bash
# Start NetScan
# NOTE: Needs sudo for arp-scan/nmap raw socket access

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Check if venv exists
if [ -d "venv" ]; then
  source venv/bin/activate
fi

echo ""
echo "  NetScan starting on http://$(hostname -I | awk '{print $1}'):5000"
echo "  Press Ctrl+C to stop"
echo ""

# Run with sudo for network scanning privileges
sudo $(which python3) app.py
