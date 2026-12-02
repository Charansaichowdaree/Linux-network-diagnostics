#!/usr/bin/env python3
"""Check ICMP reachability and report packet loss/latency."""
import argparse, platform, re, subprocess, sys

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    p.add_argument("--count", type=int, default=5)
    args = p.parse_args()
    if args.count < 1 or args.count > 100:
        p.error("--count must be between 1 and 100")
    flag = "-n" if platform.system().lower() == "windows" else "-c"
    cmd = ["ping", flag, str(args.count), args.host]
    print("$", " ".join(cmd))
    try:
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=args.count * 3 + 10)
    except FileNotFoundError:
        print("ERROR: ping command not found", file=sys.stderr); return 2
    except subprocess.TimeoutExpired:
        print("ERROR: ping timed out", file=sys.stderr); return 2
    output = result.stdout + result.stderr
    print(output)
    loss = re.search(r"(\d+(?:\.\d+)?)%\s*packet loss", output, re.I)
    if loss: print(f"SUMMARY: packet_loss={loss.group(1)}%")
    rtt = re.search(r"(?:rtt|round-trip).*?=\s*([\d.]+)/([\d.]+)/([\d.]+)", output, re.I)
    if rtt: print(f"SUMMARY: rtt_min/avg/max_ms={rtt.group(1)}/{rtt.group(2)}/{rtt.group(3)}")
    return 0 if result.returncode == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
