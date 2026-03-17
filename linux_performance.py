"""
Linux Performance Module

Python toolkit for Linux kernel metric collection: CPU scheduler latency,
memory pressure events, network packet drop analysis, and cgroup resource
limit enforcement. Simulates /proc-based instrumentation and eBPF profiling.
"""
from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple


class PressureLevel(Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class CpuSchedulerSample:
    pid: int
    comm: str  # process name
    run_delay_us: float   # scheduler latency in microseconds
    cpu_id: int = 0


@dataclass
class MemoryPressureEvent:
    cgroup: str
    oom_kill_count: int
    reclaim_stall_ms: float
    anon_kb: int
    file_kb: int

    @property
    def total_kb(self) -> int:
        return self.anon_kb + self.file_kb

    @property
    def pressure_level(self) -> PressureLevel:
        if self.oom_kill_count > 0:
            return PressureLevel.CRITICAL
        if self.reclaim_stall_ms > 500:
            return PressureLevel.HIGH
        if self.reclaim_stall_ms > 100:
            return PressureLevel.MEDIUM
        if self.reclaim_stall_ms > 10:
            return PressureLevel.LOW
        return PressureLevel.NONE


@dataclass
class NetworkInterface:
    name: str
    rx_packets: int
    tx_packets: int
    rx_dropped: int
    tx_dropped: int
    rx_errors: int
    tx_errors: int

    @property
    def drop_rate_pct(self) -> float:
        total = self.rx_packets + self.tx_packets
        if total == 0:
            return 0.0
        return (self.rx_dropped + self.tx_dropped) / total * 100

    @property
    def error_rate_pct(self) -> float:
        total = self.rx_packets + self.tx_packets
        if total == 0:
            return 0.0
        return (self.rx_errors + self.tx_errors) / total * 100


@dataclass
class CgroupLimits:
    cgroup_path: str
    cpu_quota_us: int      # -1 = unlimited
    cpu_period_us: int = 100_000
    memory_limit_bytes: int = -1   # -1 = unlimited

    @property
    def cpu_limit_cores(self) -> Optional[float]:
        if self.cpu_quota_us < 0:
            return None
        return self.cpu_quota_us / self.cpu_period_us


class ProcCollector:
    """Simulates /proc-based metric collection for Linux performance analysis."""

    def __init__(self):
        self._cpu_samples: List[CpuSchedulerSample] = []
        self._mem_events: List[MemoryPressureEvent] = []
        self._net_interfaces: Dict[str, NetworkInterface] = {}

    def record_scheduler_sample(self, sample: CpuSchedulerSample) -> None:
        self._cpu_samples.append(sample)

    def record_memory_event(self, event: MemoryPressureEvent) -> None:
        self._mem_events.append(event)

    def update_network_stats(self, iface: NetworkInterface) -> None:
        self._net_interfaces[iface.name] = iface

    def p99_scheduler_latency_us(self) -> float:
        if not self._cpu_samples:
            return 0.0
        delays = sorted(s.run_delay_us for s in self._cpu_samples)
        idx = int(len(delays) * 0.99)
        return delays[min(idx, len(delays) - 1)]

    def high_latency_processes(self, threshold_us: float = 1000.0) -> List[str]:
        return list({s.comm for s in self._cpu_samples if s.run_delay_us > threshold_us})

    def critical_memory_cgroups(self) -> List[str]:
        return [
            e.cgroup for e in self._mem_events
            if e.pressure_level in (PressureLevel.HIGH, PressureLevel.CRITICAL)
        ]

    def interfaces_with_drops(self, threshold_pct: float = 0.1) -> List[str]:
        return [
            name for name, iface in self._net_interfaces.items()
            if iface.drop_rate_pct > threshold_pct
        ]

    def total_oom_kills(self) -> int:
        return sum(e.oom_kill_count for e in self._mem_events)


class EbpfProfiler:
    """Simulates eBPF-based container syscall profiling for production bottleneck analysis."""

    def __init__(self, container_id: str):
        self.container_id = container_id
        self._syscall_counts: Dict[str, int] = {}
        self._latency_samples: Dict[str, List[float]] = {}  # syscall -> [latency_us]
        self._flamegraph_frames: List[Tuple[str, int]] = []

    def record_syscall(self, syscall: str, latency_us: float) -> None:
        self._syscall_counts[syscall] = self._syscall_counts.get(syscall, 0) + 1
        if syscall not in self._latency_samples:
            self._latency_samples[syscall] = []
        self._latency_samples[syscall].append(latency_us)

    def add_flamegraph_frame(self, function_name: str, samples: int) -> None:
        self._flamegraph_frames.append((function_name, samples))

    def top_syscalls(self, n: int = 5) -> List[Tuple[str, int]]:
        sorted_calls = sorted(self._syscall_counts.items(), key=lambda x: x[1], reverse=True)
        return sorted_calls[:n]

    def p99_latency_us(self, syscall: str) -> float:
        samples = self._latency_samples.get(syscall, [])
        if not samples:
            return 0.0
        sorted_s = sorted(samples)
        idx = int(len(sorted_s) * 0.99)
        return sorted_s[min(idx, len(sorted_s) - 1)]

    def generate_flamegraph_data(self) -> List[Dict]:
        total = sum(s for _, s in self._flamegraph_frames)
        return [
            {"function": fn, "samples": s, "pct": round(s / total * 100, 1) if total > 0 else 0.0}
            for fn, s in sorted(self._flamegraph_frames, key=lambda x: x[1], reverse=True)
        ]

    @property
    def total_syscalls(self) -> int:
        return sum(self._syscall_counts.values())


class KernelTuner:
    """Simulates Linux kernel parameter tuning recommendations."""

    TUNABLE_PARAMS = {
        "net.core.somaxconn": (128, 65535),
        "net.ipv4.tcp_keepalive_time": (7200, 300),
        "net.ipv4.tcp_fin_timeout": (60, 15),
        "vm.swappiness": (60, 10),
        "fs.file-max": (100000, 1000000),
        "kernel.pid_max": (32768, 4194304),
    }

    def __init__(self):
        self._current: Dict[str, int] = {k: v[0] for k, v in self.TUNABLE_PARAMS.items()}
        self._applied_changes: List[Dict] = []

    def apply_sre_defaults(self) -> Dict[str, Dict]:
        changes = {}
        for param, (current_val, recommended) in self.TUNABLE_PARAMS.items():
            old = self._current[param]
            self._current[param] = recommended
            changes[param] = {"from": old, "to": recommended}
            self._applied_changes.append({"param": param, "from": old, "to": recommended})
        return changes

    def get_param(self, name: str) -> Optional[int]:
        return self._current.get(name)

    @property
    def changes_applied(self) -> int:
        return len(self._applied_changes)
