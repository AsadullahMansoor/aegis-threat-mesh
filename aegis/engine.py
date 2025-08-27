"""Async telemetry ingestion engine uniting forensics, detection, Merkle audit, and SOAR."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from aegis.crypto import MerkleAuditLog, NodeAttestor
from aegis.detector import EWMABaselineDetector, RuleEngine
from aegis.forensics import BeaconingDetector, DNSTunnelDetector, PortScanDetector
from aegis.soar import IncidentGraph, SOAROrchestrator


@dataclass
class ThreatAlert:
    source: str
    severity: str
    mitre_id: str
    title: str
    entity: str
    details: Dict[str, Any] = field(default_factory=dict)


class AegisEngine:
    """Central async threat-mesh pipeline."""

    def __init__(
        self,
        cluster_secret: bytes = b"aegis-zero-trust-mesh-secret-2025",
        dry_run_soar: bool = False,
        queue_maxsize: int = 1024,
    ) -> None:
        self.attestor = NodeAttestor(cluster_secret=cluster_secret)
        self.audit_log = MerkleAuditLog()
        self.dns_detector = DNSTunnelDetector()
        self.scan_detector = PortScanDetector()
        self.beacon_detector = BeaconingDetector()
        self.rule_engine = RuleEngine()
        self.ewma_detector = EWMABaselineDetector()
        self.graph = IncidentGraph()
        self.soar = SOAROrchestrator(dry_run=dry_run_soar)
        self.queue: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=queue_maxsize)
        self.alerts: List[ThreatAlert] = []

    def process_event(self, event: Dict[str, Any]) -> List[ThreatAlert]:
        ts = float(event.get("timestamp", time.time()))
        src_ip = str(event.get("source_ip", ""))
        dest_ip = str(event.get("dest_ip", ""))
        host = str(event.get("host", ""))
        user = str(event.get("user", ""))

        # Correlate entities in lateral-movement graph
        if src_ip and host:
            self.graph.link(src_ip, host)
        if host and user:
            self.graph.link(host, user)
        if src_ip and dest_ip:
            self.graph.link(src_ip, dest_ip)

        # Record in tamper-evident Merkle audit log
        self.audit_log.append(event, timestamp=ts)
        new_alerts: List[ThreatAlert] = []

        # 1. Sigma-style rule matching
        for rule in self.rule_engine.evaluate(event):
            alert = ThreatAlert(
                source=rule.rule_id,
                severity=rule.severity,
                mitre_id=rule.mitre_id,
                title=rule.title,
                entity=host or src_ip or "unknown",
                details={"event_type": event.get("type")},
            )
            new_alerts.append(alert)
            if rule.severity == "critical" and host:
                self.soar.execute("quarantine_host", host, timestamp=ts)

        # 2. Protocol forensics
        etype = event.get("type")
        if etype == "dns_query" and src_ip:
            finding = self.dns_detector.inspect(
                src_ip, str(event.get("qname", "")), str(event.get("rcode", "NOERROR"))
            )
            if finding:
                new_alerts.append(
                    ThreatAlert(
                        source="forensics.dns",
                        severity=finding.severity,
                        mitre_id=finding.mitre_id,
                        title="DNS Tunneling / DGA",
                        entity=src_ip,
                        details=finding.details,
                    )
                )
        elif etype == "net_flow" and src_ip and dest_ip:
            scan = self.scan_detector.inspect(src_ip, dest_ip, int(event.get("dest_port", 0)), ts)
            if scan:
                new_alerts.append(
                    ThreatAlert(
                        source="forensics.portscan",
                        severity=scan.severity,
                        mitre_id=scan.mitre_id,
                        title="Port Scan Detected",
                        entity=src_ip,
                        details=scan.details,
                    )
                )
                self.soar.execute("block_cidr", src_ip, timestamp=ts)

            beacon = self.beacon_detector.inspect(src_ip, dest_ip, ts)
            if beacon:
                new_alerts.append(
                    ThreatAlert(
                        source="forensics.beacon",
                        severity=beacon.severity,
                        mitre_id=beacon.mitre_id,
                        title="Periodic C2 Beaconing",
                        entity=src_ip,
                        details=beacon.details,
                    )
                )

        # 3. EWMA behavioral anomaly on bytes_out
        if "bytes_out" in event and (src_ip or host):
            entity = src_ip or host
            anom = self.ewma_detector.observe(entity, float(event["bytes_out"]), ts)
            if anom:
                new_alerts.append(
                    ThreatAlert(
                        source="detector.ewma",
                        severity="high",
                        mitre_id="T1048",
                        title="Anomalous Outbound Data Volume",
                        entity=entity,
                        details=anom,
                    )
                )

        self.alerts.extend(new_alerts)
        return new_alerts

    async def ingest(self, event: Dict[str, Any]) -> None:
        await self.queue.put(event)

    async def run_worker(self, max_events: Optional[int] = None) -> int:
        processed = 0
        while max_events is None or processed < max_events:
            event = await self.queue.get()
            try:
                self.process_event(event)
                processed += 1
            finally:
                self.queue.task_done()
        return processed
