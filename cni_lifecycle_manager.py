"""
CNI Lifecycle Manager Module

Simulates Kubernetes CNI migration lifecycle: validates current CNI state,
plans migration steps (Flannel -> Cilium), executes rollback on failure,
and validates eBPF policy enforcement post-migration.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional


class CniType(Enum):
    FLANNEL = "flannel"
    CILIUM = "cilium"
    CALICO = "calico"
    WEAVE = "weave"
    UNKNOWN = "unknown"


class MigrationPhase(Enum):
    NOT_STARTED = "not_started"
    PRE_FLIGHT = "pre_flight"
    DRAIN_NODES = "drain_nodes"
    INSTALL_NEW = "install_new"
    VALIDATE = "validate"
    COMPLETE = "complete"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"


@dataclass
class NodeCniStatus:
    node_name: str
    current_cni: CniType
    pod_cidr: str
    is_ready: bool = True
    ebpf_enabled: bool = False


@dataclass
class NetworkPolicy:
    name: str
    namespace: str
    pod_selector: Dict[str, str]
    ingress_ports: List[int] = field(default_factory=list)
    egress_ports: List[int] = field(default_factory=list)
    ebpf_enforced: bool = False


@dataclass
class MigrationPlan:
    source_cni: CniType
    target_cni: CniType
    nodes: List[str]
    phases: List[MigrationPhase] = field(default_factory=list)
    rollback_available: bool = True

    def __post_init__(self):
        self.phases = [
            MigrationPhase.PRE_FLIGHT,
            MigrationPhase.DRAIN_NODES,
            MigrationPhase.INSTALL_NEW,
            MigrationPhase.VALIDATE,
        ]


class CniLifecycleManager:
    """Manages CNI migration lifecycle with health checks and rollback support."""

    def __init__(self, cluster_name: str):
        self.cluster_name = cluster_name
        self._nodes: Dict[str, NodeCniStatus] = {}
        self._policies: List[NetworkPolicy] = []
        self._current_phase = MigrationPhase.NOT_STARTED
        self._migration_log: List[str] = []
        self._rollback_snapshot: Optional[Dict[str, CniType]] = None

    def register_node(self, node: NodeCniStatus) -> None:
        self._nodes[node.node_name] = node

    def add_policy(self, policy: NetworkPolicy) -> None:
        self._policies.append(policy)

    def pre_flight_check(self) -> Dict[str, bool]:
        checks = {}
        checks["nodes_registered"] = len(self._nodes) > 0
        checks["all_nodes_ready"] = all(n.is_ready for n in self._nodes.values())
        checks["consistent_cni"] = len(set(n.current_cni for n in self._nodes.values())) == 1
        checks["no_conflicts"] = True  # simplified
        self._current_phase = MigrationPhase.PRE_FLIGHT
        self._migration_log.append(f"Pre-flight: {checks}")
        return checks

    def snapshot_state(self) -> None:
        """Save current CNI state for rollback."""
        self._rollback_snapshot = {
            name: node.current_cni for name, node in self._nodes.items()
        }

    def migrate_node(self, node_name: str, target_cni: CniType) -> bool:
        node = self._nodes.get(node_name)
        if node is None:
            return False
        node.current_cni = target_cni
        node.ebpf_enabled = (target_cni == CniType.CILIUM)
        self._migration_log.append(f"Migrated {node_name}: {target_cni.value}")
        return True

    def rollback(self) -> bool:
        if self._rollback_snapshot is None:
            return False
        for node_name, original_cni in self._rollback_snapshot.items():
            if node_name in self._nodes:
                self._nodes[node_name].current_cni = original_cni
                self._nodes[node_name].ebpf_enabled = False
        self._current_phase = MigrationPhase.ROLLED_BACK
        self._migration_log.append("Rollback completed")
        return True

    def validate_ebpf_policies(self) -> Dict[str, bool]:
        results = {}
        cilium_nodes = [n for n in self._nodes.values() if n.current_cni == CniType.CILIUM]
        for policy in self._policies:
            # eBPF enforcement only available on Cilium nodes
            policy.ebpf_enforced = len(cilium_nodes) > 0
            results[policy.name] = policy.ebpf_enforced
        return results

    def network_throughput_delta(self, baseline_mbps: float, after_mbps: float) -> float:
        if baseline_mbps == 0:
            return 0.0
        return (after_mbps - baseline_mbps) / baseline_mbps * 100

    @property
    def current_phase(self) -> MigrationPhase:
        return self._current_phase

    @property
    def migration_log(self) -> List[str]:
        return list(self._migration_log)

    def current_cni_distribution(self) -> Dict[str, int]:
        dist: Dict[str, int] = {}
        for node in self._nodes.values():
            key = node.current_cni.value
            dist[key] = dist.get(key, 0) + 1
        return dist
