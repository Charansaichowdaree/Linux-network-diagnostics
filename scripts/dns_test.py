#!/usr/bin/env python3
"""Resolve A and AAAA records and measure lookup time."""
import argparse, socket, time, json

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("domain")
    args = p.parse_args()
    started = time.perf_counter()
    result = {"domain": args.domain, "addresses": [], "error": None}
    try:
        for item in socket.getaddrinfo(args.domain, None, type=socket.SOCK_STREAM):
            address = item[4][0]
            if address not in result["addresses"]:
                result["addresses"].append(address)
    except socket.gaierror as exc:
        result["error"] = str(exc)
    result["lookup_ms"] = round((time.perf_counter() - started) * 1000, 2)
    print(json.dumps(result, indent=2))
    return 1 if result["error"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
