#!/usr/bin/env python3
"""Summarize protocols, DNS, TCP flags and repeated TCP flow segments in a PCAP."""
import argparse, collections, datetime
from pathlib import Path

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pcap", help="input .pcap/.pcapng file")
    parser.add_argument("--output", default="", help="optional Markdown report path")
    args = parser.parse_args()
    try:
        from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR
    except ImportError:
        parser.error("Scapy missing. Install dependencies with: pip install -r requirements.txt")
    path = Path(args.pcap)
    if not path.is_file(): parser.error(f"Capture not found: {path}")
    packets = rdpcap(str(path))
    counts = collections.Counter()
    tcp_flags = collections.Counter()
    dns_names = collections.Counter()
    endpoints = collections.Counter()
    tcp_signatures = collections.Counter()
    total_bytes = 0
    for pkt in packets:
        total_bytes += len(pkt)
        if IP in pkt:
            src, dst = pkt[IP].src, pkt[IP].dst
        elif IPv6 in pkt:
            src, dst = pkt[IPv6].src, pkt[IPv6].dst
        else:
            src = dst = "non-IP"
        endpoints[(src, dst)] += 1
        if TCP in pkt:
            counts["TCP"] += 1
            flags = str(pkt[TCP].flags)
            for flag, label in [("S","SYN"),("A","ACK"),("F","FIN"),("R","RST"),("P","PSH")]:
                if flag in flags: tcp_flags[label] += 1
            payload_len = len(bytes(pkt[TCP].payload))
            tcp_signatures[(src, dst, pkt[TCP].sport, pkt[TCP].dport,
                            pkt[TCP].seq, pkt[TCP].ack, payload_len)] += 1
        elif UDP in pkt:
            counts["UDP"] += 1
        elif ICMP in pkt:
            counts["ICMP"] += 1
        else:
            counts["Other"] += 1
        if DNS in pkt and pkt[DNS].qd:
            qname = pkt[DNS].qd.qname
            if isinstance(qname, bytes): qname = qname.decode(errors="replace")
            dns_names[str(qname)] += 1
    repeated = [(sig, n) for sig, n in tcp_signatures.items() if n > 1 and sig[-1] > 0]
    lines = ["# Packet Analysis Report", "", f"- Capture: `{path}`",
             f"- Generated: {datetime.datetime.now().astimezone().isoformat()}",
             f"- Packets: **{len(packets)}**", f"- Total bytes: **{total_bytes}**", "",
             "## Protocol counts"]
    lines += [f"- {k}: {v}" for k, v in counts.most_common()] or ["- No packets decoded"]
    lines += ["", "## TCP flag observations"]
    lines += [f"- {k}: {v}" for k, v in tcp_flags.most_common()] or ["- No TCP packets"]
    lines += ["", "## DNS query names"]
    lines += [f"- `{k}`: {v}" for k, v in dns_names.most_common(20)] or ["- No DNS questions observed"]
    lines += ["", "## Top source → destination pairs"]
    lines += [f"- `{a} → {b}`: {n} packets" for (a,b),n in endpoints.most_common(15)]
    lines += ["", "## Repeated TCP segment heuristic",
              f"- Repeated payload-bearing TCP signatures: **{len(repeated)}**",
              "- This is a basic heuristic, not a definitive retransmission detector. Confirm in Wireshark using `tcp.analysis.retransmission`."]
    report = "\n".join(lines) + "\n"
    print(report)
    if args.output:
        out = Path(args.output); out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(report, encoding="utf-8")
        print(f"Saved report: {out}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
