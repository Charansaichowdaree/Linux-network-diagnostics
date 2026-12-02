import os
import sys
import json
import glob
from collections import Counter
from datetime import datetime
from html import escape
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR

if len(sys.argv) != 2:
    print("Usage: python3 v2/dashboard/dashboard.py captures/file.pcap")
    sys.exit(1)

pcap = sys.argv[1]
if not os.path.isfile(pcap):
    sys.exit("Capture file not found.")

packets = rdpcap(pcap)
protocols = Counter()
flags = Counter()
connections = set()
endpoints = Counter()
dns_names = Counter()

for pkt in packets:
    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        protocols["Other"] += 1
        continue

    if TCP in pkt:
        protocols["TCP"] += 1
        tcp = pkt[TCP]
        flags["SYN"] += bool(tcp.flags & 0x02 and not tcp.flags & 0x10)
        flags["SYN-ACK"] += bool(tcp.flags & 0x12 == 0x12)
        flags["ACK"] += bool(tcp.flags & 0x10)
        flags["FIN"] += bool(tcp.flags & 0x01)
        flags["RST"] += bool(tcp.flags & 0x04)

        a = (src, tcp.sport)
        b = (dst, tcp.dport)
        connections.add(tuple(sorted((a, b))))
        endpoints[f"{src}:{tcp.sport} → {dst}:{tcp.dport}"] += 1

    elif UDP in pkt:
        protocols["UDP"] += 1
        endpoints[f"{src} → {dst}"] += 1
        if DNS in pkt and DNSQR in pkt:
            dns_names[pkt[DNSQR].qname.decode(errors="replace")] += 1

    elif ICMP in pkt:
        protocols["ICMP"] += 1
        endpoints[f"{src} → {dst}"] += 1
    else:
        protocols["Other"] += 1

history = sorted(glob.glob("reports/history/network_*.json"))
monitor = {}
if history:
    with open(history[-1], encoding="utf-8") as f:
        monitor = json.load(f)

def table(counter):
    if not counter:
        return "<tr><td colspan='2'>No data captured</td></tr>"
    return "".join(
        f"<tr><td>{escape(str(k))}</td><td>{v}</td></tr>"
        for k, v in counter.most_common(10)
    )

def metric(value):
    return "Not available" if value is None else value

total = len(packets)
latency = monitor.get("average_latency_ms")
loss = monitor.get("packet_loss_percent")
status = monitor.get("status", "Not tested")

html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Advanced Network Monitoring Dashboard</title>
<style>
body{{margin:0;padding:28px;background:#101827;color:#e5e7eb;font-family:Arial,sans-serif}}
h1{{margin-bottom:6px}}.muted{{color:#9ca3af}}
.cards,.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:15px;margin:22px 0}}
.card,section{{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:18px}}
.card strong{{display:block;font-size:27px;color:#60a5fa;margin-top:10px}}
table{{width:100%;border-collapse:collapse;table-layout:fixed}}
td,th{{text-align:left;padding:10px;border-bottom:1px solid #374151;overflow-wrap:anywhere}}
th{{color:#93c5fd}}
.good{{color:#4ade80}}.bad{{color:#f87171}}
footer{{margin-top:25px;color:#9ca3af;font-size:13px}}
</style>
</head>
<body>
<h1>Advanced Network Monitoring Dashboard</h1>
<p class="muted">Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
<p class="muted">PCAP: {escape(pcap)}</p>

<div class="cards">
<div class="card">Network status<strong class="{'good' if status == 'Online' else 'bad'}">{escape(str(status))}</strong></div>
<div class="card">Average latency<strong>{metric(latency)} ms</strong></div>
<div class="card">Packet loss<strong>{metric(loss)}%</strong></div>
<div class="card">Packets captured<strong>{total}</strong></div>
<div class="card">TCP connections<strong>{len(connections)}</strong></div>
</div>

<div class="grid">
<section><h2>Protocol distribution</h2><table><tr><th>Protocol</th><th>Packets</th></tr>{table(protocols)}</table></section>
<section><h2>TCP flags</h2><table><tr><th>Flag</th><th>Count</th></tr>{table(flags)}</table></section>
<section><h2>Network endpoints</h2><table><tr><th>Endpoint</th><th>Packets</th></tr>{table(endpoints)}</table></section>
<section><h2>DNS queries observed</h2><table><tr><th>Query name</th><th>Count</th></tr>{table(dns_names)}</table></section>
</div>
<footer>Packet data comes from the selected PCAP. Performance metrics come from the latest saved network-monitor report. DNS metrics include only visible DNS queries.</footer>
</body>
</html>"""

os.makedirs("reports", exist_ok=True)
output = "reports/v2_dashboard.html"

with open(output, "w", encoding="utf-8") as f:
    f.write(html)

print("===== V2 DASHBOARD GENERATED =====")
print(f"Packets: {total}")
print(f"TCP connections: {len(connections)}")
print(f"Network status: {status}")
print(f"Dashboard: {output}")
