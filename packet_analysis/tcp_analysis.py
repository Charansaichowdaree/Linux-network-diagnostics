
#!/usr/bin/env python3
"""Analyze TCP connection attempts from a PCAP file."""

import argparse
from collections import Counter
from scapy.all import rdpcap, IP, IPv6, TCP


def analyze(path):
    packets = rdpcap(path)
    counts = Counter()
    connections = Counter()

    for packet in packets:
        if TCP not in packet:
            continue

        tcp = packet[TCP]

        if IP in packet:
            src, dst = packet[IP].src, packet[IP].dst
        elif IPv6 in packet:
            src, dst = packet[IPv6].src, packet[IPv6].dst
        else:
            continue

        key = (src, dst, tcp.sport, tcp.dport)
        flags = int(tcp.flags)

        if flags & 0x02 and not flags & 0x10:
            counts["SYN"] += 1
            connections[key] += 1

        if (flags & 0x12) == 0x12:
            counts["SYN-ACK"] += 1

        if flags & 0x04:
            counts["RST"] += 1

        if flags & 0x01:
            counts["FIN"] += 1

        if flags & 0x10:
            counts["ACK"] += 1

    print("\n===== TCP ANALYSIS REPORT =====")
    print(f"Total packets in capture: {len(packets)}")

    for name in ["SYN", "SYN-ACK", "ACK", "FIN", "RST"]:
        print(f"{name}: {counts[name]}")

    print("\nConnection attempts:")
    for key, count in connections.items():
        src, dst, sport, dport = key
        print(f"{src}:{sport} -> {dst}:{dport} | SYN count: {count}")

        if count > 1:
            print("  Multiple SYN attempts observed")

    print("\nNote: Multiple SYN attempts are not definitive proof")
    print("of retransmission. Verify using Wireshark.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap", help="Input PCAP file")
    args = parser.parse_args()
    analyze(args.pcap)
