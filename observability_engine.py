"""
Observability Engine Module

Prometheus federation topology, SLO error budget tracking,
Alertmanager routing rules, and automated Grafana dashboard generation
for a ClearScore-scale Kubernetes SRE observability stack.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class AlertSeverity(Enum):
    CRITICAL = "critical"
    WARNING = "warning"
    INFO = "info"


class AlertState(Enum):
    FIRING = "firing"
    RESOLVED = "resolved"
    PENDING = "pending"


@dataclass
class MetricSample:
    name: str
    labels: Dict[str, str]
    value: float
    timestamp: float = 0.0


@dataclass
class FederationShard:
    shard_id: str
    region: str
    scrape_targets: int
    metrics_per_minute: int
    remote_write_enabled: bool = True

    def utilisation_pct(self, max_mpm: int = 1_000_000) -> float:
        return min(100.0, self.metrics_per_minute / max_mpm * 100)


@dataclass
class SloDefinition:
    service: str
    slo_name: str
    target_pct: float  # e.g. 99.9
    window_days: int = 30

    @property
    def error_budget_minutes(self) -> float:
        downtime_pct = 100.0 - self.target_pct
        return self.window_days * 24 * 60 * downtime_pct / 100


@dataclass
class SloStatus:
    slo: SloDefinition
    consumed_minutes: float

    @property
    def remaining_budget_minutes(self) -> float:
        return max(0.0, self.slo.error_budget_minutes - self.consumed_minutes)

    @property
    def budget_consumed_pct(self) -> float:
        if self.slo.error_budget_minutes == 0:
            return 100.0
        return min(100.0, self.consumed_minutes / self.slo.error_budget_minutes * 100)

    @property
    def is_breached(self) -> bool:
        return self.consumed_minutes >= self.slo.error_budget_minutes


@dataclass
class AlertRule:
    name: str
    expr: str  # PromQL expression (simulated)
    severity: AlertSeverity
    for_duration_minutes: int = 5
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    state: AlertState = AlertState.PENDING

    def evaluate(self, current_value: float, threshold: float) -> AlertState:
        if current_value >= threshold:
            self.state = AlertState.FIRING
        else:
            self.state = AlertState.RESOLVED
        return self.state


class PrometheusRegistry:
    """Simulates a sharded Prometheus federation registry."""

    def __init__(self):
        self._shards: Dict[str, FederationShard] = {}
        self._metrics: List[MetricSample] = []
        self._total_mpm_before: int = 0
        self._total_mpm_after: int = 0

    def add_shard(self, shard: FederationShard) -> None:
        self._shards[shard.shard_id] = shard

    def record(self, sample: MetricSample) -> None:
        self._metrics.append(sample)

    def total_metrics_per_minute(self) -> int:
        return sum(s.metrics_per_minute for s in self._shards.values())

    def set_scale_baseline(self, before_mpm: int, after_mpm: int) -> None:
        self._total_mpm_before = before_mpm
        self._total_mpm_after = after_mpm

    def scale_factor(self) -> float:
        if self._total_mpm_before == 0:
            return 1.0
        return self._total_mpm_after / self._total_mpm_before

    def overloaded_shards(self, threshold_pct: float = 80.0) -> List[FederationShard]:
        return [s for s in self._shards.values() if s.utilisation_pct() >= threshold_pct]


class SloTracker:
    """Tracks SLO error budgets and burn rates."""

    def __init__(self):
        self._statuses: Dict[str, SloStatus] = {}

    def register(self, slo: SloDefinition) -> None:
        self._statuses[f"{slo.service}/{slo.slo_name}"] = SloStatus(slo=slo, consumed_minutes=0.0)

    def record_downtime(self, service: str, slo_name: str, minutes: float) -> None:
        key = f"{service}/{slo_name}"
        if key in self._statuses:
            self._statuses[key].consumed_minutes += minutes

    def get_status(self, service: str, slo_name: str) -> Optional[SloStatus]:
        return self._statuses.get(f"{service}/{slo_name}")

    def breached_slos(self) -> List[SloStatus]:
        return [s for s in self._statuses.values() if s.is_breached]

    def all_statuses(self) -> List[SloStatus]:
        return list(self._statuses.values())


class AlertRouter:
    """Alertmanager-style routing rules with severity-based routing."""

    def __init__(self):
        self._rules: List[AlertRule] = []
        self._fired: List[AlertRule] = []
        self._routing_tree: Dict[str, List[str]] = {}  # severity -> [channels]

    def add_rule(self, rule: AlertRule) -> None:
        self._rules.append(rule)

    def configure_routing(self, severity: str, channels: List[str]) -> None:
        self._routing_tree[severity] = channels

    def evaluate_all(self, metric_values: Dict[str, Tuple[float, float]]) -> Dict[str, AlertState]:
        """Evaluate rules given {rule_name: (current_value, threshold)}."""
        results = {}
        for rule in self._rules:
            if rule.name in metric_values:
                val, threshold = metric_values[rule.name]
                state = rule.evaluate(val, threshold)
                results[rule.name] = state
                if state == AlertState.FIRING:
                    self._fired.append(rule)
        return results

    def get_channels_for_severity(self, severity: AlertSeverity) -> List[str]:
        return self._routing_tree.get(severity.value, [])

    @property
    def firing_alerts(self) -> List[AlertRule]:
        return [r for r in self._rules if r.state == AlertState.FIRING]


class GrafanaDashboardGenerator:
    """Generates Grafana dashboard JSON configurations."""

    def __init__(self, dashboard_title: str, uid: str):
        self.title = dashboard_title
        self.uid = uid
        self._panels: List[Dict] = []

    def add_panel(self, title: str, panel_type: str, targets: List[str]) -> None:
        self._panels.append({
            "title": title,
            "type": panel_type,
            "targets": [{"expr": t} for t in targets],
            "id": len(self._panels) + 1,
        })

    def generate(self) -> Dict:
        return {
            "uid": self.uid,
            "title": self.title,
            "panels": self._panels,
            "schemaVersion": 36,
            "version": 1,
        }

    @property
    def panel_count(self) -> int:
        return len(self._panels)
