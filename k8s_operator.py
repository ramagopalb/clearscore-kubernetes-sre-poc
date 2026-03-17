"""
Kubernetes Operator Module

Simulates a Go-style Kubernetes controller-runtime operator in Python:
certificate rotation controller with reconciliation loops, leader election,
and event-driven triggers for TLS cert management across microservices.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Callable, Dict, List, Optional
import hashlib


class ReconcileResult(Enum):
    SUCCESS = "success"
    REQUEUE = "requeue"
    ERROR = "error"


class CertStatus(Enum):
    VALID = "valid"
    EXPIRING_SOON = "expiring_soon"
    EXPIRED = "expired"
    ROTATING = "rotating"
    ROTATED = "rotated"


@dataclass
class Certificate:
    name: str
    namespace: str
    common_name: str
    dns_sans: List[str]
    expiry_days: int  # days until expiry (negative = already expired)
    secret_name: str
    status: CertStatus = CertStatus.VALID

    def __post_init__(self):
        if self.expiry_days < 0:
            self.status = CertStatus.EXPIRED
        elif self.expiry_days <= 30:
            self.status = CertStatus.EXPIRING_SOON

    def fingerprint(self) -> str:
        data = f"{self.name}{self.namespace}{self.common_name}{self.expiry_days}"
        return hashlib.md5(data.encode()).hexdigest()[:8]


@dataclass
class ReconcileEvent:
    object_name: str
    namespace: str
    event_type: str  # "ADDED", "MODIFIED", "DELETED"
    generation: int = 1


class LeaderElection:
    """Simulates leader election for HA operator deployments."""

    def __init__(self, lease_name: str, holder_identity: str):
        self.lease_name = lease_name
        self.holder_identity = holder_identity
        self._is_leader = False
        self._acquire_count = 0
        self._release_count = 0

    def acquire(self) -> bool:
        self._is_leader = True
        self._acquire_count += 1
        return True

    def release(self) -> None:
        self._is_leader = False
        self._release_count += 1

    @property
    def is_leader(self) -> bool:
        return self._is_leader

    @property
    def acquire_count(self) -> int:
        return self._acquire_count


class CertRotationController:
    """
    Certificate rotation controller — reconciliation loop with event-driven triggers.
    Mirrors the controller-runtime Reconciler interface pattern from Go.
    """

    def __init__(self, rotation_threshold_days: int = 30):
        self.rotation_threshold_days = rotation_threshold_days
        self._certs: Dict[str, Certificate] = {}
        self._rotation_history: List[Dict] = []
        self._reconcile_count = 0
        self._error_count = 0
        self._event_queue: List[ReconcileEvent] = []

    def watch(self, cert: Certificate) -> None:
        self._certs[f"{cert.namespace}/{cert.name}"] = cert

    def enqueue(self, event: ReconcileEvent) -> None:
        self._event_queue.append(event)

    def reconcile(self, event: ReconcileEvent) -> ReconcileResult:
        """Core reconciliation logic — called for every watched resource event."""
        self._reconcile_count += 1
        key = f"{event.namespace}/{event.object_name}"
        cert = self._certs.get(key)

        if cert is None:
            return ReconcileResult.ERROR

        if event.event_type == "DELETED":
            del self._certs[key]
            return ReconcileResult.SUCCESS

        if cert.status in (CertStatus.EXPIRED, CertStatus.EXPIRING_SOON):
            return self._rotate_cert(cert)

        return ReconcileResult.SUCCESS

    def _rotate_cert(self, cert: Certificate) -> ReconcileResult:
        old_fingerprint = cert.fingerprint()
        cert.status = CertStatus.ROTATING
        # Simulate rotation: reset expiry to 365 days
        cert.expiry_days = 365
        cert.status = CertStatus.ROTATED
        self._rotation_history.append({
            "cert": cert.name,
            "namespace": cert.namespace,
            "old_fingerprint": old_fingerprint,
            "new_fingerprint": cert.fingerprint(),
            "rotated_at": datetime.now(timezone.utc).isoformat(),
        })
        return ReconcileResult.SUCCESS

    def process_queue(self) -> Dict[str, int]:
        results = {"success": 0, "requeue": 0, "error": 0}
        while self._event_queue:
            event = self._event_queue.pop(0)
            result = self.reconcile(event)
            results[result.value] += 1
        return results

    def certs_needing_rotation(self) -> List[Certificate]:
        return [
            c for c in self._certs.values()
            if c.status in (CertStatus.EXPIRED, CertStatus.EXPIRING_SOON)
        ]

    @property
    def reconcile_count(self) -> int:
        return self._reconcile_count

    @property
    def rotation_history(self) -> List[Dict]:
        return list(self._rotation_history)

    def manual_hours_saved(self, minutes_per_rotation: int = 16) -> float:
        """Calculate hours of manual work eliminated by automation."""
        return (len(self._rotation_history) * minutes_per_rotation) / 60
