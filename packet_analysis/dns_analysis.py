
#!/usr/bin/env python3
"""DNS query and response analysis from PCAP files."""

import argparse
from collections import Counter
from scapy.all import rdpcap, DNS, DNSQR, DNSRR, UDP, IP, IPv6


def analyze(path):
    packets = rdpcap(path)
    queries = Counter()
    responses = 0
    response_times = []
    pending = {}

    for packet in packets:
        if DNS not in packet or UDP not in packet:
            continue

        dns = packet[DNS]
        timestamp = float(packet.time)

        if dns.qr == 0 and dns.qd:
            name = dns.qd.qname.decode(errors="replace")
            queries[name] += 1
            pending[(packet[IP].src if IP in packet else packet[IPv6].src,
                     dns.id)] = timestamp

        elif dns.qr == 1:
            responses += 1

            src = packet[IP].dst if IP in packet else (
                packet[IPv6].dst if IPv6 in packet else ""
            )
            key = (src, dns.id)

            if key in pending:
                response_times.append(timestamp - pending.pop(key))

    print("\n===== DNS ANALYSIS REPORT =====")
    print(f"Total packets: {len(packets)}")
    print(f"DNS queries: {sum(queries.values())}")
    print(f"DNS responses: {responses}")

    print("\nMost requested DNS names:")
    for name, count in queries.most_common(10):
        print(f"{name}: {count}")

    if response_times:
        avg = sum(response_times) / len(response_times)
        print(f"\nMatched responses: {len(response_times)}")
        print(f"Average DNS response time: {avg * 1000:.2f} ms")
    else:
        print("\nNo matching DNS query-response pairs found.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("pcap", help="Input PCAP file")
    args = parser.parse_args()
    analyze(args.pcap)
