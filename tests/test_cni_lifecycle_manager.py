import pytest
from cni_lifecycle_manager import (
    CniType, MigrationPhase, NodeCniStatus, NetworkPolicy,
    CniLifecycleManager,
)


def make_manager():
    m = CniLifecycleManager("test-cluster")
    for i in range(3):
        m.register_node(NodeCniStatus(
            node_name=f"node-{i}",
            current_cni=CniType.FLANNEL,
            pod_cidr=f"10.{i}.0.0/24",
        ))
    return m


def test_pre_flight_all_ready():
    m = make_manager()
    checks = m.pre_flight_check()
    assert checks["nodes_registered"] is True
    assert checks["all_nodes_ready"] is True
    assert checks["consistent_cni"] is True


def test_pre_flight_fails_no_nodes():
    m = CniLifecycleManager("empty")
    checks = m.pre_flight_check()
    assert checks["nodes_registered"] is False


def test_pre_flight_fails_inconsistent_cni():
    m = CniLifecycleManager("mixed")
    m.register_node(NodeCniStatus("n0", CniType.FLANNEL, "10.0.0.0/24"))
    m.register_node(NodeCniStatus("n1", CniType.CILIUM, "10.1.0.0/24"))
    checks = m.pre_flight_check()
    assert checks["consistent_cni"] is False


def test_migrate_node_success():
    m = make_manager()
    result = m.migrate_node("node-0", CniType.CILIUM)
    assert result is True
    assert m._nodes["node-0"].current_cni == CniType.CILIUM
    assert m._nodes["node-0"].ebpf_enabled is True


def test_migrate_node_unknown_fails():
    m = make_manager()
    result = m.migrate_node("ghost-node", CniType.CILIUM)
    assert result is False


def test_snapshot_and_rollback():
    m = make_manager()
    m.snapshot_state()
    m.migrate_node("node-0", CniType.CILIUM)
    assert m._nodes["node-0"].current_cni == CniType.CILIUM
    success = m.rollback()
    assert success is True
    assert m._nodes["node-0"].current_cni == CniType.FLANNEL
    assert m._nodes["node-0"].ebpf_enabled is False


def test_rollback_without_snapshot_fails():
    m = make_manager()
    assert m.rollback() is False


def test_rollback_phase_set():
    m = make_manager()
    m.snapshot_state()
    m.rollback()
    assert m.current_phase == MigrationPhase.ROLLED_BACK


def test_ebpf_policy_validation_after_migration():
    m = make_manager()
    m.add_policy(NetworkPolicy("allow-ingress", "default", {"app": "api"}, ingress_ports=[8080]))
    m.migrate_node("node-0", CniType.CILIUM)
    results = m.validate_ebpf_policies()
    assert results["allow-ingress"] is True


def test_ebpf_policy_not_enforced_on_flannel_only():
    m = CniLifecycleManager("flannel-only")
    m.register_node(NodeCniStatus("n0", CniType.FLANNEL, "10.0.0.0/24"))
    m.add_policy(NetworkPolicy("deny-egress", "prod", {"app": "db"}))
    results = m.validate_ebpf_policies()
    assert results["deny-egress"] is False


def test_network_throughput_delta():
    m = make_manager()
    delta = m.network_throughput_delta(1000.0, 1400.0)
    assert abs(delta - 40.0) < 0.01


def test_throughput_delta_zero_baseline():
    m = make_manager()
    assert m.network_throughput_delta(0.0, 500.0) == 0.0


def test_cni_distribution_after_partial_migration():
    m = make_manager()
    m.migrate_node("node-0", CniType.CILIUM)
    dist = m.current_cni_distribution()
    assert dist["cilium"] == 1
    assert dist["flannel"] == 2


def test_migration_log_populated():
    m = make_manager()
    m.pre_flight_check()
    m.migrate_node("node-0", CniType.CILIUM)
    assert len(m.migration_log) >= 2
