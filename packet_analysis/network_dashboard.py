import sys
import os
from collections import Counter
from datetime import datetime
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR

if len(sys.argv) != 2:
    print("Usage: python3 packet_analysis/network_dashboard.py captures/dns-test.pcap")
    sys.exit(1)

pcap_file = sys.argv[1]

if not os.path.exists(pcap_file):
    print(f"Capture file not found: {pcap_file}")
    sys.exit(1)

packets = rdpcap(pcap_file)

protocols = Counter()
tcp_flags = Counter()
endpoints = Counter()
dns_names = Counter()
tcp_flows = set()

for pkt in packets:
    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        protocols["Other"] += 1
        continue

    endpoints[f"{src} → {dst}"] += 1

    if TCP in pkt:
        protocols["TCP"] += 1
        flags = pkt[TCP].flags
        for flag, name in [
            ("S", "SYN"), ("A", "ACK"), ("F", "FIN"),
            ("R", "RST"), ("P", "PSH")
        ]:
            if flags & flag:
                tcp_flags[name] += 1

        tcp_flows.add(
            f"{src}:{pkt[TCP].sport} → {dst}:{pkt[TCP].dport}"
        )

    elif UDP in pkt:
        protocols["UDP"] += 1
        if DNS in pkt and DNSQR in pkt:
            dns_names[pkt[DNSQR].qname.decode(errors="replace")] += 1

    elif ICMP in pkt:
        protocols["ICMP"] += 1
    else:
        protocols["Other"] += 1

total = len(packets)
tcp_count = protocols["TCP"]
udp_count = protocols["UDP"]
icmp_count = protocols["ICMP"]

def rows(counter):
    if not counter:
        return "<tr><td colspan='2'>No data captured</td></tr>"
    return "".join(
        f"<tr><td>{key}</td><td>{value}</td></tr>"
        for key, value in counter.most_common(15)
    )

def bars(counter):
    if not counter:
        return "<p>No protocol data available.</p>"
    maximum = max(counter.values()) or 1
    return "".join(
        f"<div class='barrow'><span>{name}</span>"
        f"<div class='track'><div class='fill' style='width:{value/maximum*100:.1f}%'></div></div>"
        f"<b>{value}</b></div>"
        for name, value in counter.most_common()
    )

html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Network Diagnostics Dashboard</title>
<style>
body{{font-family:Arial,sans-serif;background:#101827;color:#e5e7eb;margin:0;padding:28px}}
h1{{margin-bottom:5px}} .muted{{color:#9ca3af}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:14px;margin:25px 0}}
.card,section{{background:#1f2937;border:1px solid #374151;border-radius:12px;padding:18px}}
.card strong{{display:block;font-size:30px;margin-top:8px;color:#60a5fa}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:16px}}
table{{width:100%;border-collapse:collapse}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #374151;overflow-wrap:anywhere}}
th{{color:#93c5fd}} .barrow{{display:flex;align-items:center;gap:10px;margin:13px 0}}
.barrow span{{width:65px}} .barrow b{{width:35px;text-align:right}}
.track{{height:10px;background:#374151;flex:1;border-radius:8px;overflow:hidden}}
.fill{{height:100%;background:#38bdf8}}
footer{{margin-top:25px;color:#9ca3af;font-size:13px}}
</style>
</head>
<body>
<h1>Network Diagnostics Dashboard</h1>
<p class="muted">Automated PCAP analysis | Generated {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
<p class="muted">Capture: {pcap_file}</p>

<div class="cards">
<div class="card">Total packets<strong>{total}</strong></div>
<div class="card">TCP packets<strong>{tcp_count}</strong></div>
<div class="card">UDP packets<strong>{udp_count}</strong></div>
<div class="card">ICMP packets<strong>{icmp_count}</strong></div>
<div class="card">TCP connections<strong>{len(tcp_flows)}</strong></div>
</div>

<div class="grid">
<section><h2>Protocol distribution</h2>{bars(protocols)}</section>
<section><h2>TCP flags</h2><table><tr><th>Flag</th><th>Count</th></tr>{rows(tcp_flags)}</table></section>
<section><h2>Top network endpoints</h2><table><tr><th>Source → Destination</th><th>Packets</th></tr>{rows(endpoints)}</table></section>
<section><h2>DNS query names observed</h2><table><tr><th>Domain / Query</th><th>Count</th></tr>{rows(dns_names)}</table></section>
</div>
<footer>Generated locally using Python and Scapy. DNS results include only DNS queries visible in this capture.</footer>
</body>
</html>"""

os.makedirs("reports", exist_ok=True)
output = "reports/dashboard.html"

with open(output, "w", encoding="utf-8") as f:
    f.write(html)

print("\n===== NETWORK DASHBOARD GENERATED =====")
print(f"Packets analyzed: {total}")
print(f"TCP: {tcp_count} | UDP: {udp_count} | ICMP: {icmp_count}")
print(f"TCP connection flows: {len(tcp_flows)}")
print(f"Dashboard saved: {output}")
