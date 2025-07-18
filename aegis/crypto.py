"""Zero-trust node attestation and Merkle-tree tamper-evident audit log."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Any, List, Optional, Tuple


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _hash_pair(left: bytes, right: bytes) -> bytes:
    return _sha256(b"\x01" + left + right)


def _hash_leaf(payload: bytes) -> bytes:
    return _sha256(b"\x00" + payload)


@dataclass
class NodeAttestor:
    """HMAC-SHA256 zero-trust node identity & message attestation."""

    cluster_secret: bytes
    max_skew_seconds: float = 30.0

    def sign(self, node_id: str, payload: bytes, timestamp: Optional[float] = None) -> str:
        ts = timestamp if timestamp is not None else time.time()
        msg = f"{node_id}:{ts:.6f}:".encode("utf-8") + payload
        mac = hmac.new(self.cluster_secret, msg, hashlib.sha256).hexdigest()
        return f"{ts:.6f}.{mac}"

    def verify(
        self,
        node_id: str,
        payload: bytes,
        token: str,
        now: Optional[float] = None,
    ) -> bool:
        try:
            ts_str, mac_hex = token.rsplit(".", 1)
            ts = float(ts_str)
        except (ValueError, AttributeError):
            return False

        current = now if now is not None else time.time()
        if abs(current - ts) > self.max_skew_seconds:
            return False

        msg = f"{node_id}:{ts:.6f}:".encode("utf-8") + payload
        expected = hmac.new(self.cluster_secret, msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(mac_hex, expected)


@dataclass
class AuditEntry:
    index: int
    timestamp: float
    event: dict[str, Any]
    leaf_hash: bytes


class MerkleAuditLog:
    """Append-only tamper-evident audit log with Merkle inclusion proofs."""

    def __init__(self) -> None:
        self._entries: List[AuditEntry] = []
        self._leaves: List[bytes] = []

    @property
    def size(self) -> int:
        return len(self._entries)

    @property
    def root(self) -> Optional[str]:
        if not self._leaves:
            return None
        return self._compute_root(self._leaves).hex()

    def append(self, event: dict[str, Any], timestamp: Optional[float] = None) -> AuditEntry:
        ts = timestamp if timestamp is not None else time.time()
        canonical = json.dumps(
            {"index": len(self._entries), "ts": ts, "event": event},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        leaf = _hash_leaf(canonical)
        entry = AuditEntry(index=len(self._entries), timestamp=ts, event=event, leaf_hash=leaf)
        self._entries.append(entry)
        self._leaves.append(leaf)
        return entry

    def get_proof(self, index: int) -> List[Tuple[str, str]]:
        """Return Merkle inclusion proof as list of (direction, sibling_hex)."""
        if index < 0 or index >= len(self._leaves):
            raise IndexError(f"Audit index {index} out of range")

        proof: List[Tuple[str, str]] = []
        level = list(self._leaves)
        idx = index

        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            next_level: List[bytes] = []
            for i in range(0, len(level), 2):
                left, right = level[i], level[i + 1]
                if i == idx or i + 1 == idx:
                    if idx % 2 == 0:
                        proof.append(("right", right.hex()))
                    else:
                        proof.append(("left", left.hex()))
                next_level.append(_hash_pair(left, right))
            idx //= 2
            level = next_level

        return proof

    @staticmethod
    def verify_proof(leaf_hash_hex: str, proof: List[Tuple[str, str]], expected_root_hex: str) -> bool:
        current = bytes.fromhex(leaf_hash_hex)
        for direction, sibling_hex in proof:
            sibling = bytes.fromhex(sibling_hex)
            if direction == "right":
                current = _hash_pair(current, sibling)
            elif direction == "left":
                current = _hash_pair(sibling, current)
            else:
                return False
        return hmac.compare_digest(current.hex(), expected_root_hex)

    @staticmethod
    def _compute_root(leaves: List[bytes]) -> bytes:
        level = list(leaves)
        while len(level) > 1:
            if len(level) % 2 == 1:
                level.append(level[-1])
            level = [_hash_pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        return level[0]
