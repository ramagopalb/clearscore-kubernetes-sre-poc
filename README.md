# ClearScore Kubernetes SRE Platform POC

Proof-of-concept demonstrating Senior SRE engineering skills aligned with ClearScore requirements: Kubernetes CNI lifecycle management, Go-style operator patterns, Prometheus observability at scale, Linux performance instrumentation, and SRE automation tooling.

## Architecture

```
+----------------------------------------------------------+
|          ClearScore Kubernetes SRE Platform              |
+----------------+------------+------------+--------------+
|  CNI Lifecycle |  K8s       | Observ-    | SRE          |
|  Manager       |  Operator  | ability    | Automation   |
|(Flannel/Cilium)|(Cert Rotat)|(Prometheus | (Runbooks/   |
|                |            | /SLO/Alert)| Forecasting) |
+------+---------+------+-----+------+-----+------+-------+
       |                |            |            |
       +----------------+-----+------+------------+
                              |
                    +---------+----------+
                    | Linux Performance  |
                    | (/proc + eBPF      |
                    |  Profiler)         |
                    +--------------------+
```

## Modules

| Module | Description | Key Technologies |
|--------|-------------|------------------|
| `cni_lifecycle_manager.py` | CNI migration (Flannel->Cilium) with preflight checks, rollback, eBPF policy validation | Kubernetes CNI, eBPF |
| `k8s_operator.py` | Certificate rotation controller: reconciliation loops, leader election, event-driven triggers | controller-runtime patterns |
| `observability_engine.py` | Prometheus federation sharding, SLO error budget tracking, Alertmanager routing, Grafana dashboards | Prometheus, Grafana |
| `sre_automation.py` | Incident runbooks with approval gates, capacity forecasting, post-mortem generation | SRE automation |
| `linux_performance.py` | /proc-based kernel metrics, eBPF syscall profiling, kernel parameter tuning | Linux internals, eBPF |

## Quick Start

```bash
pip install -r requirements.txt
pytest -q
```

## Test Coverage

- `tests/test_cni_lifecycle_manager.py` — CNI migration, preflight checks, rollback, eBPF policy enforcement
- `tests/test_k8s_operator.py` — certificate rotation controller, reconciliation, leader election
- `tests/test_observability_engine.py` — Prometheus federation, SLO tracking, alert routing, Grafana generation
- `tests/test_sre_automation.py` — runbook execution, approval gates, capacity forecasting, post-mortem reports
- `tests/test_linux_performance.py` — scheduler latency, memory pressure, network drops, eBPF profiling, kernel tuning
