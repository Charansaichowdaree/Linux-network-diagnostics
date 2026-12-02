import subprocess
import re
import json
from datetime import datetime

TARGET = "1.1.1.1"
COUNT = 5

result = subprocess.run(
    ["ping", "-c", str(COUNT), TARGET],
    capture_output=True,
    text=True
)

output = result.stdout + result.stderr

transmitted = received = 0
loss = None
avg_latency = None

match = re.search(
    r"(\d+) packets transmitted, (\d+) (?:packets )?received, ([\d.]+)% packet loss",
    output
)

if match:
    transmitted = int(match.group(1))
    received = int(match.group(2))
    loss = float(match.group(3))

rtt = re.search(
    r"rtt min/avg/max/(?:mdev|stddev) = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)",
    output
)

if rtt:
    avg_latency = float(rtt.group(2))

report = {
    "timestamp": datetime.now().isoformat(timespec="seconds"),
    "target": TARGET,
    "packets_transmitted": transmitted,
    "packets_received": received,
    "packet_loss_percent": loss,
    "average_latency_ms": avg_latency,
    "status": "Online" if received > 0 else "Offline"
}

print("\n===== NETWORK PERFORMANCE REPORT =====")
for key, value in report.items():
    print(f"{key}: {value}")

import os
os.makedirs("reports/history", exist_ok=True)

filename = datetime.now().strftime("reports/history/network_%Y%m%d_%H%M%S.json")

with open(filename, "w") as file:
    json.dump(report, file, indent=4)

print(f"\nReport saved: {filename}")
