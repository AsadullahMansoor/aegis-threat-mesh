"""Lateral movement correlation graph and automated SOAR playbook orchestrator."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable, Deque, Dict, List, Optional, Set, Tuple


class IncidentGraph:
    """Entity correlation graph (IPs, hosts, users, hashes) for lateral movement detection."""

    def __init__(self) -> None:
        self._adj: Dict[str, Set[str]] = defaultdict(set)

    def link(self, entity_a: str, entity_b: str) -> None:
        if entity_a and entity_b and entity_a != entity_b:
            self._adj[entity_a].add(entity_b)
            self._adj[entity_b].add(entity_a)

    def blast_radius(self, start_entity: str, max_hops: int = 3) -> Set[str]:
        if start_entity not in self._adj:
            return set()
        visited: Set[str] = {start_entity}
        queue: Deque[Tuple[str, int]] = deque([(start_entity, 0)])
        while queue:
            node, depth = queue.popleft()
            if depth >= max_hops:
                continue
            for neighbor in self._adj.get(node, ()):
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append((neighbor, depth + 1))
        visited.discard(start_entity)
        return visited


@dataclass
class PlaybookAction:
    action_id: str
    target: str
    playbook: str
    timestamp: float
    dry_run: bool
    status: str = "executed"


class SOAROrchestrator:
    """Automated incident response with cooldowns, dry-run mode, and rollback."""

    def __init__(self, cooldown_seconds: float = 60.0, dry_run: bool = False) -> None:
        self.cooldown_seconds = cooldown_seconds
        self.dry_run = dry_run
        self._last_executed: Dict[Tuple[str, str], float] = {}
        self.quarantined_hosts: Set[str] = set()
        self.blocked_ips: Set[str] = set()
        self.revoked_sessions: Set[str] = set()
        self.history: List[PlaybookAction] = []

    def execute(
        self,
        playbook: str,
        target: str,
        timestamp: Optional[float] = None,
    ) -> Optional[PlaybookAction]:
        now = timestamp if timestamp is not None else time.time()
        key = (playbook, target)
        last = self._last_executed.get(key)
        if last is not None and (now - last) < self.cooldown_seconds:
            return None

        self._last_executed[key] = now
        if not self.dry_run:
            if playbook == "quarantine_host":
                self.quarantined_hosts.add(target)
            elif playbook == "block_cidr":
                self.blocked_ips.add(target)
            elif playbook == "revoke_session":
                self.revoked_sessions.add(target)

        action = PlaybookAction(
            action_id=f"act-{len(self.history) + 1:04d}",
            target=target,
            playbook=playbook,
            timestamp=now,
            dry_run=self.dry_run,
            status="simulated" if self.dry_run else "executed",
        )
        self.history.append(action)
        return action

    def rollback(self, action_id: str) -> bool:
        for action in self.history:
            if action.action_id == action_id and action.status == "executed":
                if action.playbook == "quarantine_host":
                    self.quarantined_hosts.discard(action.target)
                elif action.playbook == "block_cidr":
                    self.blocked_ips.discard(action.target)
                elif action.playbook == "revoke_session":
                    self.revoked_sessions.discard(action.target)
                action.status = "rolled_back"
                return True
        return False
