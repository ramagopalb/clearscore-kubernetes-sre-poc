import pytest
from k8s_operator import (
    Certificate, CertStatus, ReconcileEvent, ReconcileResult,
    LeaderElection, CertRotationController,
)


def make_controller():
    return CertRotationController(rotation_threshold_days=30)


def make_cert(name, expiry_days, ns="default"):
    return Certificate(
        name=name, namespace=ns, common_name=f"{name}.svc",
        dns_sans=[f"{name}.svc.cluster.local"], expiry_days=expiry_days,
        secret_name=f"{name}-tls",
    )


def test_cert_status_valid():
    c = make_cert("api", 90)
    assert c.status == CertStatus.VALID


def test_cert_status_expiring_soon():
    c = make_cert("api", 15)
    assert c.status == CertStatus.EXPIRING_SOON


def test_cert_status_expired():
    c = make_cert("db", -5)
    assert c.status == CertStatus.EXPIRED


def test_reconcile_valid_cert_no_rotation():
    ctrl = make_controller()
    cert = make_cert("api", 90)
    ctrl.watch(cert)
    event = ReconcileEvent("api", "default", "MODIFIED")
    result = ctrl.reconcile(event)
    assert result == ReconcileResult.SUCCESS
    assert len(ctrl.rotation_history) == 0


def test_reconcile_expiring_cert_triggers_rotation():
    ctrl = make_controller()
    cert = make_cert("api", 20)
    ctrl.watch(cert)
    event = ReconcileEvent("api", "default", "MODIFIED")
    result = ctrl.reconcile(event)
    assert result == ReconcileResult.SUCCESS
    assert len(ctrl.rotation_history) == 1
    assert ctrl._certs["default/api"].status == CertStatus.ROTATED


def test_reconcile_expired_cert_triggers_rotation():
    ctrl = make_controller()
    cert = make_cert("db", -1)
    ctrl.watch(cert)
    event = ReconcileEvent("db", "default", "ADDED")
    result = ctrl.reconcile(event)
    assert result == ReconcileResult.SUCCESS
    assert ctrl._certs["default/db"].expiry_days == 365


def test_reconcile_missing_resource_returns_error():
    ctrl = make_controller()
    event = ReconcileEvent("ghost", "default", "MODIFIED")
    result = ctrl.reconcile(event)
    assert result == ReconcileResult.ERROR


def test_reconcile_deleted_removes_cert():
    ctrl = make_controller()
    cert = make_cert("api", 90)
    ctrl.watch(cert)
    event = ReconcileEvent("api", "default", "DELETED")
    ctrl.reconcile(event)
    assert "default/api" not in ctrl._certs


def test_process_queue():
    ctrl = make_controller()
    for name, days in [("a", 10), ("b", 90), ("c", -3)]:
        ctrl.watch(make_cert(name, days))
        ctrl.enqueue(ReconcileEvent(name, "default", "MODIFIED"))
    results = ctrl.process_queue()
    assert results["success"] == 3
    assert results["error"] == 0


def test_certs_needing_rotation():
    ctrl = make_controller()
    ctrl.watch(make_cert("fresh", 100))
    ctrl.watch(make_cert("soon", 20))
    ctrl.watch(make_cert("expired", -1))
    needing = ctrl.certs_needing_rotation()
    names = {c.name for c in needing}
    assert "soon" in names
    assert "expired" in names
    assert "fresh" not in names


def test_reconcile_count_increments():
    ctrl = make_controller()
    ctrl.watch(make_cert("api", 90))
    for _ in range(5):
        ctrl.reconcile(ReconcileEvent("api", "default", "MODIFIED"))
    assert ctrl.reconcile_count == 5


def test_manual_hours_saved():
    ctrl = make_controller()
    # Force 30 rotations
    for i in range(30):
        cert = make_cert(f"svc-{i}", -1, ns="prod")
        ctrl.watch(cert)
        ctrl.reconcile(ReconcileEvent(f"svc-{i}", "prod", "ADDED"))
    # 30 rotations * 16 min / 60 = 8 hours
    assert ctrl.manual_hours_saved(minutes_per_rotation=16) == 8.0


def test_leader_election_acquire():
    le = LeaderElection("cert-rotation", "pod-abc")
    assert le.is_leader is False
    le.acquire()
    assert le.is_leader is True
    assert le.acquire_count == 1


def test_leader_election_release():
    le = LeaderElection("cert-rotation", "pod-abc")
    le.acquire()
    le.release()
    assert le.is_leader is False


def test_cert_fingerprint_changes_after_rotation():
    ctrl = make_controller()
    cert = make_cert("api", 15)
    ctrl.watch(cert)
    old_fp = cert.fingerprint()
    ctrl.reconcile(ReconcileEvent("api", "default", "MODIFIED"))
    new_fp = cert.fingerprint()
    assert old_fp != new_fp
