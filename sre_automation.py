"""
SRE Automation Module

Python/Bash SRE tooling: automated incident runbooks, capacity forecasting,
post-mortem report generation, and runbook execution with approval gates.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class IncidentSeverity(Enum):
    P1 = "p1"  # production down
    P2 = "p2"  # degraded
    P3 = "p3"  # minor
    P4 = "p4"  # informational


class RunbookStatus(Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"
    AWAITING_APPROVAL = "awaiting_approval"


@dataclass
class RunbookStep:
    step_id: int
    description: str
    command: str  # simulated shell command
    requires_approval: bool = False
    status: RunbookStatus = RunbookStatus.PENDING
    output: Optional[str] = None

    def execute(self, approve: bool = True) -> bool:
        if self.requires_approval and not approve:
            self.status = RunbookStatus.AWAITING_APPROVAL
            return False
        self.status = RunbookStatus.IN_PROGRESS
        # Simulate command execution
        self.output = f"Executed: {self.command}"
        self.status = RunbookStatus.COMPLETED
        return True


@dataclass
class Incident:
    id: str
    title: str
    severity: IncidentSeverity
    affected_services: List[str]
    runbook_name: str
    resolved: bool = False
    ttd_minutes: Optional[float] = None   # time-to-detect
    ttm_minutes: Optional[float] = None   # time-to-mitigate
    ttr_minutes: Optional[float] = None   # time-to-resolve
    action_items: List[str] = field(default_factory=list)


class RunbookEngine:
    """Executes SRE runbooks with approval gates and audit trail."""

    def __init__(self):
        self._runbooks: Dict[str, List[RunbookStep]] = {}
        self._execution_log: List[str] = []
        self._completed_runbooks: int = 0

    def register_runbook(self, name: str, steps: List[RunbookStep]) -> None:
        self._runbooks[name] = steps

    def execute_runbook(self, name: str, auto_approve: bool = True) -> Dict:
        steps = self._runbooks.get(name, [])
        if not steps:
            return {"status": "not_found", "steps_completed": 0}

        completed = 0
        blocked = 0
        failed = 0

        for step in steps:
            success = step.execute(approve=auto_approve)
            if step.status == RunbookStatus.COMPLETED:
                completed += 1
                self._execution_log.append(f"[{name}] Step {step.step_id}: {step.description} - OK")
            elif step.status == RunbookStatus.AWAITING_APPROVAL:
                blocked += 1
                self._execution_log.append(f"[{name}] Step {step.step_id}: AWAITING_APPROVAL")
                break
            else:
                failed += 1

        if completed == len(steps):
            self._completed_runbooks += 1

        return {
            "runbook": name,
            "total_steps": len(steps),
            "completed": completed,
            "blocked": blocked,
            "failed": failed,
        }

    @property
    def execution_log(self) -> List[str]:
        return list(self._execution_log)

    @property
    def completed_runbooks(self) -> int:
        return self._completed_runbooks


class CapacityForecaster:
    """Forecasts cluster capacity requirements from historical usage."""

    def __init__(self, cluster_name: str):
        self.cluster_name = cluster_name
        self._cpu_samples: List[float] = []
        self._memory_samples: List[float] = []

    def record_cpu(self, usage_pct: float) -> None:
        self._cpu_samples.append(usage_pct)

    def record_memory(self, usage_pct: float) -> None:
        self._memory_samples.append(usage_pct)

    def average(self, samples: List[float]) -> float:
        return sum(samples) / len(samples) if samples else 0.0

    def p95(self, samples: List[float]) -> float:
        if not samples:
            return 0.0
        sorted_s = sorted(samples)
        idx = int(len(sorted_s) * 0.95)
        return sorted_s[min(idx, len(sorted_s) - 1)]

    def forecast_nodes_needed(self, cpu_per_node_pct: float = 80.0,
                               growth_factor: float = 1.2) -> int:
        """Estimate node count needed to maintain headroom under projected growth."""
        if not self._cpu_samples:
            return 1
        p95_cpu = self.p95(self._cpu_samples)
        projected = p95_cpu * growth_factor
        nodes = max(1, int(projected / cpu_per_node_pct) + 1)
        return nodes

    def headroom_pct(self) -> float:
        avg = self.average(self._cpu_samples)
        return max(0.0, 100.0 - avg)


class PostMortemGenerator:
    """Generates structured post-mortem reports from incident data."""

    SEVERITY_TEMPLATES = {
        IncidentSeverity.P1: "Critical incident requiring executive summary",
        IncidentSeverity.P2: "Major degradation requiring detailed RCA",
        IncidentSeverity.P3: "Minor issue requiring brief RCA",
        IncidentSeverity.P4: "Informational — no RCA required",
    }

    def generate(self, incident: Incident) -> Dict:
        return {
            "incident_id": incident.id,
            "title": incident.title,
            "severity": incident.severity.value,
            "affected_services": incident.affected_services,
            "timeline": {
                "time_to_detect_min": incident.ttd_minutes,
                "time_to_mitigate_min": incident.ttm_minutes,
                "time_to_resolve_min": incident.ttr_minutes,
            },
            "template": self.SEVERITY_TEMPLATES[incident.severity],
            "action_items": incident.action_items,
            "runbook_used": incident.runbook_name,
        }

    def total_downtime_minutes(self, incidents: List[Incident]) -> float:
        return sum(i.ttr_minutes or 0.0 for i in incidents)

    def incidents_by_severity(self, incidents: List[Incident]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for inc in incidents:
            key = inc.severity.value
            counts[key] = counts.get(key, 0) + 1
        return counts
