#!/usr/bin/env bash
set -euo pipefail
IFACE="${1:-any}"
OUT="${2:-captures/lab_capture.pcap}"
DURATION="${3:-30}"
mkdir -p "$(dirname "$OUT")"
if ! command -v tcpdump >/dev/null 2>&1; then
  echo "ERROR: tcpdump is not installed" >&2; exit 1
fi
if [[ ! "$DURATION" =~ ^[0-9]+$ ]] || (( DURATION < 1 || DURATION > 3600 )); then
  echo "Usage: $0 [interface] [output.pcap] [duration_seconds<=3600]" >&2; exit 2
fi
echo "Capturing on '$IFACE' for ${DURATION}s into '$OUT'"
echo "Use only on networks/devices you are authorized to monitor."
timeout --signal=INT "$DURATION" tcpdump -i "$IFACE" -nn -s 0 -w "$OUT" || STATUS=$?
if [[ -s "$OUT" ]]; then
  echo "Capture saved: $OUT"
else
  echo "No capture file created. Check interface and permissions." >&2; exit 1
fi
