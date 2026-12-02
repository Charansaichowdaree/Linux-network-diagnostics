#!/bin/bash
set -e

mkdir -p captures/v2 reports/history

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
PCAP="captures/v2/network_${TIMESTAMP}.pcap"

echo "===================================="
echo " ADVANCED NETWORK MONITORING V2"
echo "===================================="

echo "[1/5] Authorizing packet capture..."
sudo -v

echo "[2/5] Starting packet capture..."
sudo timeout 20 tcpdump -i eth0 -nn -s0 -w "$PCAP" &
CAPTURE_PID=$!

sleep 3

echo "[3/5] Generating network traffic..."
ping -c 5 1.1.1.1 || true
curl -I --max-time 10 https://example.com || true

echo "Waiting for capture to finish..."
wait "$CAPTURE_PID" || true

if [ ! -s "$PCAP" ]; then
    echo "ERROR: Empty capture file."
    exit 1
fi

echo "[4/5] Running network performance monitor..."
python3 v2/monitoring/network_monitor.py

echo "Running advanced TCP analyzer..."
python3 v2/analyzers/tcp_analyzer.py "$PCAP"

echo "[5/5] Generating advanced dashboard..."
python3 v2/dashboard/dashboard.py "$PCAP"

echo "===================================="
echo " V2 EXECUTION COMPLETED"
echo "===================================="
echo "Capture: $PCAP"
echo "Dashboard: reports/v2_dashboard.html"
