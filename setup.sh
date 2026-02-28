#!/bin/bash
# NetScan Setup Script for Raspberry Pi Zero W 2
# Run this once to install everything and enable auto-start on boot

set -e

echo "=========================================="
echo "  NetScan - Network Scanner Setup"
echo "=========================================="
echo ""

# Resolve absolute path of this script's directory
INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CURRENT_USER="$(logname 2>/dev/null || whoami)"
PYTHON_BIN="$(which python3)"

# Update packages
echo "[1/6] Updating package list..."
sudo apt-get update -qq

# Install system tools
echo "[2/6] Installing network tools (nmap, arp-scan)..."
sudo apt-get install -y -qq nmap arp-scan netcat-openbsd python3-pip python3-venv

# Create virtual environment
echo "[3/6] Setting up Python environment..."
python3 -m venv "$INSTALL_DIR/venv"
source "$INSTALL_DIR/venv/bin/activate"

# Install Python packages
echo "[4/6] Installing Python packages..."
pip install -q -r "$INSTALL_DIR/requirements.txt"
deactivate

VENV_PYTHON="$INSTALL_DIR/venv/bin/python3"

# Generate systemd service file dynamically with correct paths
echo "[5/6] Configuring systemd service for auto-start on boot..."

sudo tee /etc/systemd/system/netscan.service > /dev/null <<EOF
[Unit]
Description=NetScan - Network Monitor Web App
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=$INSTALL_DIR
ExecStart=$VENV_PYTHON $INSTALL_DIR/app.py
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

# Enable and start the service
sudo systemctl daemon-reload
sudo systemctl enable netscan
sudo systemctl restart netscan

echo "[6/6] Done!"
echo ""
echo "=========================================="
echo "  Setup Complete! Auto-start ENABLED."
echo "=========================================="
echo ""

# Get IP for display
PI_IP=$(hostname -I | awk '{print $1}')

echo "  NetScan is running NOW at:"
echo "  --> http://$PI_IP:5000"
echo ""
echo "  It will also start automatically after every reboot."
echo ""
echo "  Useful commands:"
echo "    sudo systemctl status netscan    # Check status"
echo "    sudo systemctl stop netscan      # Stop the app"
echo "    sudo systemctl start netscan     # Start the app"
echo "    sudo systemctl disable netscan   # Disable auto-start"
echo "    sudo journalctl -u netscan -f    # View live logs"
echo ""
