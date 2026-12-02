#!/usr/bin/env python3
"""Collect local Linux network state and basic host diagnostics."""
import argparse, datetime, json, os, platform, shutil, subprocess
from pathlib import Path

def run(cmd, timeout=15):
    if not shutil.which(cmd[0]):
        return {"command": " ".join(cmd), "returncode": 127, "output": f"{cmd[0]} not installed"}
    try:
        r = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        return {"command": " ".join(cmd), "returncode": r.returncode,
                "output": (r.stdout + r.stderr).strip()}
    except subprocess.TimeoutExpired:
        return {"command": " ".join(cmd), "returncode": 124, "output": "Timed out"}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="example.com", help="host for ping and DNS tests")
    p.add_argument("--output", default="reports", help="report directory")
    args = p.parse_args()
    sections = {
        "interfaces": run(["ip", "-brief", "addr"]),
        "routes": run(["ip", "route"]),
        "sockets": run(["ss", "-tuln"]),
        "dns": run(["getent", "ahosts", args.host]),
        "ping": run(["ping", "-c", "4", "-W", "2", args.host], timeout=15),
        "traceroute": run(["traceroute", "-m", "12", "-w", "1", args.host], timeout=20),
    }
    report = {"generated_at": datetime.datetime.now().astimezone().isoformat(),
              "hostname": platform.node(), "platform": platform.platform(),
              "target": args.host, "checks": sections}
    out = Path(args.output); out.mkdir(parents=True, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = out / f"network_report_{stamp}.json"
    md_path = out / f"network_report_{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    lines = ["# Network Diagnostics Report", "", f"- Generated: {report['generated_at']}",
             f"- Host: {report['hostname']}", f"- Target: {args.host}", ""]
    for name, data in sections.items():
        lines += [f"## {name.title()}", f"Command: `{data['command']}`",
                  f"Exit code: `{data['returncode']}`", "```text", data["output"] or "(no output)", "```", ""]
    md_path.write_text("\n".join(lines), encoding="utf-8")
    print(f"JSON report: {json_path}\nMarkdown report: {md_path}")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
