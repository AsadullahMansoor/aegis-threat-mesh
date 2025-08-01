"""Protocol & packet/flow forensics: entropy, DNS tunneling, port scans, C2 beaconing."""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, Iterable, List, Optional, Tuple


def shannon_entropy(data: str | bytes) -> float:
    """Compute Shannon entropy in bits per symbol."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


@dataclass(frozen=True)
class ForensicFinding:
    kind: str
    severity: str
    mitre_id: str
    source_ip: str
    confidence: float
    details: dict


class DNSTunnelDetector:
    """Detects DNS tunneling & DGA activity via label length, entropy, and NXDOMAIN ratio."""

    def __init__(
        self,
        entropy_threshold: float = 3.7,
        max_label_len: int = 36,
        nxdomain_window: int = 20,
        nxdomain_ratio_threshold: float = 0.6,
    ) -> None:
        self.entropy_threshold = entropy_threshold
        self.max_label_len = max_label_len
        self.nxdomain_window = nxdomain_window
        self.nxdomain_ratio_threshold = nxdomain_ratio_threshold
        self._nx_history: Dict[str, Deque[bool]] = defaultdict(
            lambda: deque(maxlen=self.nxdomain_window)
        )

    def inspect(self, source_ip: str, qname: str, rcode: str = "NOERROR") -> Optional[ForensicFinding]:
        labels = [lbl for lbl in qname.rstrip(".").split(".") if lbl]
        if not labels:
            return None

        subdomain = ".".join(labels[:-2]) if len(labels) > 2 else labels[0]
        entropy = shannon_entropy(subdomain)
        longest_label = max(len(lbl) for lbl in labels)

        hist = self._nx_history[source_ip]
        hist.append(rcode.upper() == "NXDOMAIN")
        nx_ratio = sum(hist) / len(hist) if len(hist) >= 5 else 0.0

        reasons: List[str] = []
        if entropy >= self.entropy_threshold and len(subdomain) >= 12:
            reasons.append(f"high_entropy={entropy:.2f}")
        if longest_label >= self.max_label_len:
            reasons.append(f"long_label={longest_label}")
        if nx_ratio >= self.nxdomain_ratio_threshold:
            reasons.append(f"nxdomain_ratio={nx_ratio:.2f}")

        if not reasons:
            return None

        confidence = min(1.0, 0.45 + 0.2 * len(reasons))
        return ForensicFinding(
            kind="dns_tunneling_or_dga",
            severity="high" if confidence >= 0.75 else "medium",
            mitre_id="T1071.004",
            source_ip=source_ip,
            confidence=round(confidence, 3),
            details={"qname": qname, "reasons": reasons, "entropy": round(entropy, 3)},
        )


class PortScanDetector:
    """Sliding-window detector for horizontal/vertical port scans."""

    def __init__(self, window_seconds: float = 10.0, port_threshold: int = 12) -> None:
        self.window_seconds = window_seconds
        self.port_threshold = port_threshold
        self._events: Dict[str, Deque[Tuple[float, str, int]]] = defaultdict(deque)

    def inspect(
        self, source_ip: str, dest_ip: str, dest_port: int, timestamp: float
    ) -> Optional[ForensicFinding]:
        q = self._events[source_ip]
        q.append((timestamp, dest_ip, dest_port))
        cutoff = timestamp - self.window_seconds
        while q and q[0][0] < cutoff:
            q.popleft()

        unique_targets = {(ip, port) for _, ip, port in q}
        if len(unique_targets) < self.port_threshold:
            return None

        return ForensicFinding(
            kind="port_scan",
            severity="high",
            mitre_id="T1046",
            source_ip=source_ip,
            confidence=min(1.0, len(unique_targets) / (self.port_threshold * 1.5)),
            details={
                "unique_target_ports": len(unique_targets),
                "window_seconds": self.window_seconds,
            },
        )


class BeaconingDetector:
    """Detects periodic C2 beaconing using inter-arrival time coefficient of variation (CV)."""

    def __init__(self, min_samples: int = 6, max_cv: float = 0.18) -> None:
        self.min_samples = min_samples
        self.max_cv = max_cv
        self._timestamps: Dict[Tuple[str, str], Deque[float]] = defaultdict(
            lambda: deque(maxlen=32)
        )

    def inspect(self, source_ip: str, dest_ip: str, timestamp: float) -> Optional[ForensicFinding]:
        key = (source_ip, dest_ip)
        ts_list = self._timestamps[key]
        ts_list.append(timestamp)

        if len(ts_list) < self.min_samples:
            return None

        intervals = [ts_list[i] - ts_list[i - 1] for i in range(1, len(ts_list))]
        mean_iat = sum(intervals) / len(intervals)
        if mean_iat <= 0:
            return None

        variance = sum((x - mean_iat) ** 2 for x in intervals) / len(intervals)
        cv = math.sqrt(variance) / mean_iat

        if cv > self.max_cv:
            return None

        return ForensicFinding(
            kind="c2_beaconing",
            severity="critical" if cv < 0.08 else "high",
            mitre_id="T1071.001",
            source_ip=source_ip,
            confidence=round(max(0.5, 1.0 - cv), 3),
            details={
                "dest_ip": dest_ip,
                "mean_interval_s": round(mean_iat, 3),
                "cv": round(cv, 4),
                "samples": len(ts_list),
            },
        )
