"""CLI entrypoint for Aegis Threat Mesh."""

from __future__ import annotations

import argparse
import asyncio
import json
import time

from aegis.engine import AegisEngine


async def _run_simulation(count: int) -> dict:
    engine = AegisEngine()
    base_ts = time.time()

    # Normal baseline + simulated multi-stage attack
    for i in range(count):
        ts = base_ts + i * 0.5
        if i < 10:
            await engine.ingest(
                {"type": "net_flow", "source_ip": "10.0.1.5", "dest_ip": "10.0.2.10", "dest_port": 443, "bytes_out": 1200 + (i % 3) * 50, "timestamp": ts}
            )
        elif i < 25:
            await engine.ingest(
                {"type": "net_flow", "source_ip": "192.168.50.77", "dest_ip": "10.0.2.10", "dest_port": 20 + i, "timestamp": ts}
            )
        elif i == 25:
            await engine.ingest(
                {"type": "dns_query", "source_ip": "10.0.1.99", "qname": "a8f9c2d1e4b7a90f123456789abcdef012345678.exfil.bad.tld", "rcode": "NOERROR", "timestamp": ts}
            )
        else:
            await engine.ingest(
                {"type": "process_start", "host": "wkst-042", "user": "svc_backup", "command_line": "vssadmin delete shadows /all /quiet", "timestamp": ts}
            )

    processed = await engine.run_worker(max_events=count)
    return {
        "processed_events": processed,
        "audit_log_size": engine.audit_log.size,
        "merkle_root": engine.audit_log.root,
        "alerts_triggered": len(engine.alerts),
        "quarantined_hosts": sorted(engine.soar.quarantined_hosts),
        "blocked_ips": sorted(engine.soar.blocked_ips),
    }


def main() -> None:
    parser = argparse.ArgumentParser(prog="aegis", description="Aegis Threat Mesh CLI")
    sub = parser.add_subparsers(dest="command", required=True)
    sim = sub.add_parser("simulate", help="Run a simulated multi-stage attack telemetry stream")
    sim.add_argument("--events", type=int, default=30, help="Number of events to simulate")

    args = parser.parse_args()
    if args.command == "simulate":
        summary = asyncio.run(_run_simulation(args.events))
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
