"""Behavioral anomaly detection (EWMA + Z-score) and Sigma-inspired rule engine."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Pattern


@dataclass
class DetectionRule:
    rule_id: str
    title: str
    severity: str
    mitre_id: str
    event_type: Optional[str] = None
    field_patterns: Dict[str, str] = field(default_factory=dict)
    cidr_blocklist: List[str] = field(default_factory=list)
    _compiled: Dict[str, Pattern[str]] = field(init=False, repr=False)
    _networks: List[ipaddress._BaseNetwork] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._compiled = {k: re.compile(v, re.IGNORECASE) for k, v in self.field_patterns.items()}
        self._networks = [ipaddress.ip_network(c, strict=False) for c in self.cidr_blocklist]

    def matches(self, event: Dict[str, Any]) -> bool:
        if self.event_type and event.get("type") != self.event_type:
            return False

        for field_name, pattern in self._compiled.items():
            val = str(event.get(field_name, ""))
            if not pattern.search(val):
                return False

        if self._networks:
            src = event.get("source_ip")
            if not src:
                return False
            try:
                ip_obj = ipaddress.ip_address(src)
            except ValueError:
                return False
            if not any(ip_obj in net for net in self._networks):
                return False

        return True


class RuleEngine:
    """Evaluates telemetry events against Sigma-style detection rules."""

    def __init__(self, rules: Optional[List[DetectionRule]] = None) -> None:
        self.rules: List[DetectionRule] = rules or self.default_rules()

    def evaluate(self, event: Dict[str, Any]) -> List[DetectionRule]:
        return [rule for rule in self.rules if rule.matches(event)]

    @staticmethod
    def default_rules() -> List[DetectionRule]:
        return [
            DetectionRule(
                rule_id="AEGIS-101",
                title="Encoded PowerShell Execution",
                severity="high",
                mitre_id="T1059.001",
                event_type="process_start",
                field_patterns={"command_line": r"powershell.*(-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{16,}"},
            ),
            DetectionRule(
                rule_id="AEGIS-102",
                title="Shadow Copy Deletion (Ransomware Indicator)",
                severity="critical",
                mitre_id="T1490",
                event_type="process_start",
                field_patterns={"command_line": r"(vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog)"},
            ),
            DetectionRule(
                rule_id="AEGIS-103",
                title="Credential Dumping via LSASS Access",
                severity="critical",
                mitre_id="T1003.001",
                event_type="process_access",
                field_patterns={"target_image": r"lsass\.exe$"},
            ),
            DetectionRule(
                rule_id="AEGIS-104",
                title="SSH Brute Force / Invalid User Burst",
                severity="medium",
                mitre_id="T1110.001",
                event_type="auth_failure",
                field_patterns={"service": r"^sshd$"},
            ),
        ]


@dataclass
class _EntityStats:
    mean: float = 0.0
    var: float = 1.0
    count: int = 0
    risk_score: float = 0.0
    last_ts: float = 0.0


class EWMABaselineDetector:
    """Per-entity EWMA + Z-score anomaly detector with temporal risk decay."""

    def __init__(self, alpha: float = 0.25, z_threshold: float = 3.0, half_life_s: float = 300.0) -> None:
        self.alpha = alpha
        self.z_threshold = z_threshold
        self.half_life_s = half_life_s
        self._entities: Dict[str, _EntityStats] = {}

    def observe(self, entity_id: str, value: float, timestamp: float) -> Optional[dict]:
        stats = self._entities.get(entity_id)
        if stats is None:
            self._entities[entity_id] = _EntityStats(mean=value, var=1.0, count=1, last_ts=timestamp)
            return None

        # Decay existing risk score
        dt = max(0.0, timestamp - stats.last_ts)
        if dt > 0:
            stats.risk_score *= math.pow(0.5, dt / self.half_life_s)
        stats.last_ts = timestamp

        std = math.sqrt(max(stats.var, 1e-6))
        z_score = (value - stats.mean) / std if stats.count >= 5 else 0.0

        # Update EWMA mean and variance
        diff = value - stats.mean
        stats.mean += self.alpha * diff
        stats.var = (1.0 - self.alpha) * stats.var + self.alpha * (diff ** 2)
        stats.count += 1

        if abs(z_score) >= self.z_threshold:
            stats.risk_score = min(100.0, stats.risk_score + abs(z_score) * 10.0)
            return {
                "entity_id": entity_id,
                "z_score": round(z_score, 3),
                "value": value,
                "baseline_mean": round(stats.mean, 3),
                "risk_score": round(stats.risk_score, 2),
            }
        return None
