import sys
from collections import defaultdict
from scapy.all import rdpcap, IP, IPv6, TCP

if len(sys.argv) != 2:
    print("Usage: python3 v2/analyzers/tcp_analyzer.py file.pcap")
    sys.exit(1)

packets = rdpcap(sys.argv[1])

connections = defaultdict(lambda: {
    "syn": 0,
    "syn_ack": 0,
    "ack": 0,
    "fin": 0,
    "rst": 0,
    "packets": 0,
    "syn_times": []
})

for pkt in packets:
    if TCP not in pkt:
        continue

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    else:
        continue

    tcp = pkt[TCP]

    endpoint_a = (src, tcp.sport)
    endpoint_b = (dst, tcp.dport)
    key = tuple(sorted([endpoint_a, endpoint_b]))

    data = connections[key]
    data["packets"] += 1

    flags = tcp.flags

    if flags & 0x02 and not flags & 0x10:
        data["syn"] += 1
        data["syn_times"].append(float(pkt.time))

    if flags & 0x12 == 0x12:
        data["syn_ack"] += 1

    if flags & 0x10:
        data["ack"] += 1

    if flags & 0x01:
        data["fin"] += 1

    if flags & 0x04:
        data["rst"] += 1

print("\n===== ADVANCED TCP ANALYSIS =====")
print(f"Total packets: {len(packets)}")
print(f"Unique bidirectional TCP connections: {len(connections)}")

for index, (key, data) in enumerate(connections.items(), 1):
    first, second = key
    handshake = "Observed" if data["syn"] and data["syn_ack"] else "Incomplete or not fully captured"

    retransmissions = max(0, data["syn"] - 1)

    print(f"\nConnection {index}")
    print(f"{first[0]}:{first[1]} <-> {second[0]}:{second[1]}")
    print(f"Packets: {data['packets']}")
    print(f"SYN: {data['syn']}")
    print(f"SYN-ACK: {data['syn_ack']}")
    print(f"ACK: {data['ack']}")
    print(f"FIN: {data['fin']}")
    print(f"RST: {data['rst']}")
    print(f"Handshake: {handshake}")
    print(f"Additional SYN attempts: {retransmissions}")

    if retransmissions:
        print("Note: Additional SYN attempts are candidates, not confirmed retransmissions.")
