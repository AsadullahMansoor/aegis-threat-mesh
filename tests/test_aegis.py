"""Comprehensive test suite for Aegis Threat Mesh."""

import asyncio
import unittest

from aegis.crypto import MerkleAuditLog, NodeAttestor
from aegis.detector import EWMABaselineDetector, RuleEngine
from aegis.engine import AegisEngine
from aegis.forensics import BeaconingDetector, DNSTunnelDetector, PortScanDetector, shannon_entropy
from aegis.soar import IncidentGraph, SOAROrchestrator


class TestCryptoAndMerkle(unittest.TestCase):
    def test_node_attestation_valid_and_skew(self):
        attestor = NodeAttestor(cluster_secret=b"super-secret-key", max_skew_seconds=10.0)
        token = attestor.sign("node-1", b"hello", timestamp=1000.0)
        self.assertTrue(attestor.verify("node-1", b"hello", token, now=1005.0))
        self.assertFalse(attestor.verify("node-1", b"tampered", token, now=1005.0))
        self.assertFalse(attestor.verify("node-1", b"hello", token, now=1025.0))

    def test_merkle_audit_log_inclusion_proof(self):
        log = MerkleAuditLog()
        entries = [log.append({"seq": i, "msg": f"event-{i}"}, timestamp=100.0 + i) for i in range(5)]
        root = log.root
        self.assertIsNotNone(root)
        for idx, entry in enumerate(entries):
            proof = log.get_proof(idx)
            self.assertTrue(MerkleAuditLog.verify_proof(entry.leaf_hash.hex(), proof, root))
            self.assertFalse(MerkleAuditLog.verify_proof("00" * 32, proof, root))


class TestForensics(unittest.TestCase):
    def test_dns_tunnel_detection(self):
        det = DNSTunnelDetector()
        self.assertIsNone(det.inspect("10.0.0.2", "www.example.com"))
        finding = det.inspect("10.0.0.2", "x9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0.c2.evil.io")
        self.assertIsNotNone(finding)
        self.assertEqual(finding.mitre_id, "T1071.004")

    def test_port_scan_detection(self):
        det = PortScanDetector(window_seconds=5.0, port_threshold=5)
        for p in range(1, 5):
            self.assertIsNone(det.inspect("192.168.1.50", "10.0.0.1", p, 100.0 + p * 0.2))
        finding = det.inspect("192.168.1.50", "10.0.0.1", 5, 101.0)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.mitre_id, "T1046")

    def test_c2_beaconing_detection(self):
        det = BeaconingDetector(min_samples=5, max_cv=0.1)
        for i in range(4):
            self.assertIsNone(det.inspect("10.0.0.8", "198.51.100.9", 1000.0 + i * 30.0))
        finding = det.inspect("10.0.0.8", "198.51.100.9", 1000.0 + 4 * 30.0)
        self.assertIsNotNone(finding)
        self.assertEqual(finding.severity, "critical")

    def test_shannon_entropy(self):
        self.assertEqual(shannon_entropy(""), 0.0)
        self.assertGreater(shannon_entropy("a8f9c2d1e4b7a90f1234"), shannon_entropy("aaaaaaaaaa"))


class TestDetectorAndSOAR(unittest.TestCase):
    def test_sigma_rules(self):
        engine = RuleEngine()
        hits = engine.evaluate(
            {"type": "process_start", "command_line": "powershell.exe -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA"}
        )
        self.assertTrue(any(r.rule_id == "AEGIS-101" for r in hits))

    def test_ewma_anomaly(self):
        det = EWMABaselineDetector(alpha=0.25, z_threshold=3.0)
        for i in range(10):
            det.observe("10.0.0.5", 1000.0 + (i % 2) * 10.0, 100.0 + i)
        anom = det.observe("10.0.0.5", 50000.0, 111.0)
        self.assertIsNotNone(anom)
        self.assertGreater(anom["z_score"], 3.0)

    def test_incident_graph_and_soar_rollback(self):
        graph = IncidentGraph()
        graph.link("10.0.0.9", "srv-web")
        graph.link("srv-web", "admin_user")
        graph.link("admin_user", "srv-db")
        self.assertEqual(graph.blast_radius("10.0.0.9", max_hops=3), {"srv-web", "admin_user", "srv-db"})

        soar = SOAROrchestrator(cooldown_seconds=60.0)
        act = soar.execute("quarantine_host", "srv-web", timestamp=500.0)
        self.assertIsNotNone(act)
        self.assertIn("srv-web", soar.quarantined_hosts)
        # Cooldown blocks immediate re-execution
        self.assertIsNone(soar.execute("quarantine_host", "srv-web", timestamp=510.0))
        self.assertTrue(soar.rollback(act.action_id))
        self.assertNotIn("srv-web", soar.quarantined_hosts)


class TestAsyncEngine(unittest.TestCase):
    def test_async_pipeline(self):
        async def _run():
            engine = AegisEngine()
            await engine.ingest({"type": "process_start", "host": "db-01", "command_line": "vssadmin delete shadows /all"})
            processed = await engine.run_worker(max_events=1)
            self.assertEqual(processed, 1)
            self.assertIn("db-01", engine.soar.quarantined_hosts)
            self.assertEqual(engine.audit_log.size, 1)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
