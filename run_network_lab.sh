#!/bin/bash
set -e

mkdir -p captures reports

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
PCAP="captures/network_${TIMESTAMP}.pcap"

echo "===== NETWORK DIAGNOSTICS LAB ====="

echo "[1/4] Starting packet capture..."
sudo timeout 20 tcpdump -i eth0 -nn -s0 -w "$PCAP" &
CAPTURE_PID=$!

sleep 3

echo "[2/4] Generating network traffic..."
ping -c 4 1.1.1.1 || true
curl -I --max-time 10 https://example.com || true

echo "[3/4] Waiting for packet capture..."
wait "$CAPTURE_PID" || true

if [ ! -s "$PCAP" ]; then
    echo "ERROR: Capture file is empty."
    exit 1
fi

echo "[4/4] Analyzing packets and generating dashboard..."
python3 packet_analysis/tcp_analysis.py "$PCAP"
python3 packet_analysis/network_dashboard.py "$PCAP"

echo "===== LAB COMPLETE ====="
echo "PCAP: $PCAP"
echo "Dashboard: reports/dashboard.html"
