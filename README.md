# Aegis Threat Mesh

Distributed Zero-Trust Threat Detection, Packet/Flow Forensics, and Automated SOAR Engine.

## Architecture

- **Zero-Trust Crypto & Tamper-Evident Audit (`aegis/crypto.py`)**:
  - HMAC-SHA256 node attestation with constant-time verification.
  - Append-only `MerkleAuditLog` with SHA-256 inclusion proofs and root verification.
- **Protocol & Flow Forensics (`aegis/forensics.py`)**:
  - Shannon entropy analyzer for DGA / encrypted C2 / exfiltration detection.
  - DNS tunneling detector (subdomain length, label entropy, NXDOMAIN ratio).
  - Sliding-window port-scan & SYN-flood detector.
  - C2 beaconing periodicity detector via inter-arrival time coefficient of variation (CV).
- **Behavioral Anomaly & Rule Engine (`aegis/detector.py`)**:
  - Sigma-inspired `RuleEngine` with regex, CIDR matching, and MITRE ATT&CK technique tagging.
  - Per-entity EWMA + Z-score baseline anomaly detector with temporal risk decay.
- **SOAR & Lateral Movement Graph (`aegis/soar.py`)**:
  - `IncidentGraph` correlating IPs, hosts, users, and file hashes to surface multi-hop lateral movement.
  - Automated playbook orchestrator (`quarantine_host`, `block_cidr`, `revoke_session`, `snapshot_forensics`) with cooldowns, dry-run mode, and rollback.
- **Async Telemetry Engine & CLI (`aegis/engine.py`, `aegis/cli.py`)**:
  - `asyncio.Queue`-backed ingestion pipeline with backpressure and built-in attack simulation.

## Quick Start

```bash
python3 -m unittest discover -s tests -v
python3 -m aegis.cli simulate --events 50
```

![aegis-threat-mesh preview](preview.svg)
