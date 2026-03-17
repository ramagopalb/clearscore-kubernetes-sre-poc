import pytest
from observability_engine import (
    MetricSample, FederationShard, SloDefinition, SloStatus,
    AlertRule, AlertSeverity, AlertState, PrometheusRegistry,
    SloTracker, AlertRouter, GrafanaDashboardGenerator,
)


def test_federation_shard_utilisation():
    shard = FederationShard("shard-1", "eu-west-1", 200, 800_000)
    assert shard.utilisation_pct() == 80.0


def test_federation_shard_max_capped():
    shard = FederationShard("shard-2", "us-east-1", 100, 2_000_000)
    assert shard.utilisation_pct() == 100.0


def test_registry_total_mpm():
    reg = PrometheusRegistry()
    reg.add_shard(FederationShard("s1", "eu-west-1", 100, 500_000))
    reg.add_shard(FederationShard("s2", "eu-west-2", 100, 3_500_000))
    assert reg.total_metrics_per_minute() == 4_000_000


def test_registry_scale_factor():
    reg = PrometheusRegistry()
    reg.set_scale_baseline(500_000, 4_000_000)
    assert reg.scale_factor() == 8.0


def test_registry_overloaded_shards():
    reg = PrometheusRegistry()
    reg.add_shard(FederationShard("s1", "eu-west-1", 100, 900_000))
    reg.add_shard(FederationShard("s2", "eu-west-2", 100, 500_000))
    overloaded = reg.overloaded_shards(threshold_pct=80.0)
    assert len(overloaded) == 1
    assert overloaded[0].shard_id == "s1"


def test_slo_error_budget_calculation():
    slo = SloDefinition("payments", "availability", target_pct=99.9, window_days=30)
    # 30 * 24 * 60 * 0.1% = 43.2 minutes
    assert abs(slo.error_budget_minutes - 43.2) < 0.01


def test_slo_status_not_breached():
    slo = SloDefinition("api", "latency", target_pct=99.9, window_days=30)
    status = SloStatus(slo=slo, consumed_minutes=10.0)
    assert status.is_breached is False
    assert status.remaining_budget_minutes > 0


def test_slo_status_breached():
    slo = SloDefinition("db", "availability", target_pct=99.9, window_days=30)
    status = SloStatus(slo=slo, consumed_minutes=50.0)
    assert status.is_breached is True
    assert status.remaining_budget_minutes == 0.0


def test_slo_tracker_record_and_retrieve():
    tracker = SloTracker()
    slo = SloDefinition("payments", "availability", target_pct=99.9, window_days=30)
    tracker.register(slo)
    tracker.record_downtime("payments", "availability", 20.0)
    status = tracker.get_status("payments", "availability")
    assert status is not None
    assert status.consumed_minutes == 20.0


def test_slo_tracker_breached_slos():
    tracker = SloTracker()
    slo1 = SloDefinition("svc-a", "avail", target_pct=99.9, window_days=30)
    slo2 = SloDefinition("svc-b", "avail", target_pct=99.9, window_days=30)
    tracker.register(slo1)
    tracker.register(slo2)
    tracker.record_downtime("svc-a", "avail", 100.0)
    breached = tracker.breached_slos()
    assert len(breached) == 1
    assert breached[0].slo.service == "svc-a"


def test_alert_rule_fires():
    rule = AlertRule("high_cpu", "node_cpu > 0.9", AlertSeverity.WARNING)
    state = rule.evaluate(0.95, 0.9)
    assert state == AlertState.FIRING


def test_alert_rule_resolves():
    rule = AlertRule("high_cpu", "node_cpu > 0.9", AlertSeverity.WARNING)
    rule.evaluate(0.95, 0.9)
    state = rule.evaluate(0.5, 0.9)
    assert state == AlertState.RESOLVED


def test_alert_router_evaluate():
    router = AlertRouter()
    router.add_rule(AlertRule("disk_full", "disk > 0.95", AlertSeverity.CRITICAL))
    router.add_rule(AlertRule("mem_high", "mem > 0.8", AlertSeverity.WARNING))
    results = router.evaluate_all({
        "disk_full": (0.98, 0.95),
        "mem_high": (0.75, 0.8),
    })
    assert results["disk_full"] == AlertState.FIRING
    assert results["mem_high"] == AlertState.RESOLVED


def test_alert_router_firing_alerts():
    router = AlertRouter()
    router.add_rule(AlertRule("disk_full", "disk > 0.95", AlertSeverity.CRITICAL))
    router.evaluate_all({"disk_full": (0.99, 0.95)})
    assert len(router.firing_alerts) == 1


def test_alert_router_channel_routing():
    router = AlertRouter()
    router.configure_routing("critical", ["pagerduty", "slack-oncall"])
    channels = router.get_channels_for_severity(AlertSeverity.CRITICAL)
    assert "pagerduty" in channels


def test_grafana_dashboard_generation():
    gen = GrafanaDashboardGenerator("SRE Overview", "sre-overview-01")
    gen.add_panel("CPU Usage", "timeseries", ["node_cpu_usage_pct"])
    gen.add_panel("Error Rate", "stat", ["http_error_rate_5m"])
    dashboard = gen.generate()
    assert dashboard["title"] == "SRE Overview"
    assert len(dashboard["panels"]) == 2
    assert gen.panel_count == 2
