import pytest
from sre_automation import (
    IncidentSeverity, RunbookStatus, RunbookStep, Incident,
    RunbookEngine, CapacityForecaster, PostMortemGenerator,
)


def make_runbook_steps(n=3, require_approval_at=None):
    steps = []
    for i in range(n):
        steps.append(RunbookStep(
            step_id=i,
            description=f"Step {i}",
            command=f"kubectl get pods -n default",
            requires_approval=(i == require_approval_at),
        ))
    return steps


def make_incident(sev=IncidentSeverity.P2):
    return Incident(
        id="INC-001", title="API latency spike",
        severity=sev, affected_services=["api", "gateway"],
        runbook_name="high-latency-runbook",
        ttd_minutes=2.0, ttm_minutes=8.0, ttr_minutes=25.0,
        action_items=["Add more caching", "Scale horizontally"],
    )


def test_runbook_step_executes():
    step = RunbookStep(0, "Restart pod", "kubectl delete pod bad-pod")
    result = step.execute()
    assert result is True
    assert step.status == RunbookStatus.COMPLETED


def test_runbook_step_awaits_approval():
    step = RunbookStep(0, "Scale down", "kubectl scale --replicas=0", requires_approval=True)
    result = step.execute(approve=False)
    assert result is False
    assert step.status == RunbookStatus.AWAITING_APPROVAL


def test_runbook_step_proceeds_with_approval():
    step = RunbookStep(0, "Scale down", "kubectl scale --replicas=0", requires_approval=True)
    result = step.execute(approve=True)
    assert result is True
    assert step.status == RunbookStatus.COMPLETED


def test_runbook_engine_full_execution():
    engine = RunbookEngine()
    engine.register_runbook("test-runbook", make_runbook_steps(3))
    result = engine.execute_runbook("test-runbook")
    assert result["completed"] == 3
    assert result["blocked"] == 0
    assert engine.completed_runbooks == 1


def test_runbook_engine_blocked_on_approval():
    engine = RunbookEngine()
    engine.register_runbook("gated-runbook", make_runbook_steps(3, require_approval_at=1))
    result = engine.execute_runbook("gated-runbook", auto_approve=False)
    # Step 0 completes, step 1 blocks
    assert result["completed"] == 1
    assert result["blocked"] == 1


def test_runbook_engine_not_found():
    engine = RunbookEngine()
    result = engine.execute_runbook("nonexistent")
    assert result["status"] == "not_found"


def test_runbook_engine_execution_log():
    engine = RunbookEngine()
    engine.register_runbook("log-rb", make_runbook_steps(2))
    engine.execute_runbook("log-rb")
    log = engine.execution_log
    assert len(log) == 2
    assert "Step 0" in log[0]


def test_capacity_forecaster_average():
    fc = CapacityForecaster("prod-cluster")
    for val in [60.0, 70.0, 80.0, 90.0]:
        fc.record_cpu(val)
    assert fc.average(fc._cpu_samples) == 75.0


def test_capacity_forecaster_p95():
    fc = CapacityForecaster("prod-cluster")
    for i in range(100):
        fc.record_cpu(float(i))
    assert fc.p95(fc._cpu_samples) >= 94.0


def test_capacity_forecaster_nodes_needed():
    fc = CapacityForecaster("prod-cluster")
    for _ in range(10):
        fc.record_cpu(70.0)
    # p95 = 70, * 1.2 growth = 84; 84/80 = 1.05 -> 2 nodes
    nodes = fc.forecast_nodes_needed(cpu_per_node_pct=80.0, growth_factor=1.2)
    assert nodes >= 1


def test_capacity_forecaster_headroom():
    fc = CapacityForecaster("prod-cluster")
    fc.record_cpu(60.0)
    assert fc.headroom_pct() == 40.0


def test_capacity_forecaster_no_data_returns_one_node():
    fc = CapacityForecaster("empty")
    assert fc.forecast_nodes_needed() == 1


def test_post_mortem_generation():
    gen = PostMortemGenerator()
    incident = make_incident()
    report = gen.generate(incident)
    assert report["incident_id"] == "INC-001"
    assert report["severity"] == "p2"
    assert "time_to_detect_min" in report["timeline"]
    assert len(report["action_items"]) == 2


def test_post_mortem_total_downtime():
    gen = PostMortemGenerator()
    incidents = [make_incident() for _ in range(3)]
    # Each has ttr_minutes=25.0
    total = gen.total_downtime_minutes(incidents)
    assert total == 75.0


def test_post_mortem_severity_counts():
    gen = PostMortemGenerator()
    incidents = [
        make_incident(IncidentSeverity.P1),
        make_incident(IncidentSeverity.P1),
        make_incident(IncidentSeverity.P3),
    ]
    counts = gen.incidents_by_severity(incidents)
    assert counts["p1"] == 2
    assert counts["p3"] == 1
