import pytest
from linux_performance import (
    PressureLevel, CpuSchedulerSample, MemoryPressureEvent,
    NetworkInterface, CgroupLimits, ProcCollector, EbpfProfiler, KernelTuner,
)


def test_memory_pressure_none():
    evt = MemoryPressureEvent("cg-a", 0, 5.0, 1000, 500)
    assert evt.pressure_level == PressureLevel.NONE


def test_memory_pressure_low():
    evt = MemoryPressureEvent("cg-a", 0, 50.0, 1000, 500)
    assert evt.pressure_level == PressureLevel.LOW


def test_memory_pressure_medium():
    evt = MemoryPressureEvent("cg-a", 0, 200.0, 1000, 500)
    assert evt.pressure_level == PressureLevel.MEDIUM


def test_memory_pressure_high():
    evt = MemoryPressureEvent("cg-a", 0, 600.0, 1000, 500)
    assert evt.pressure_level == PressureLevel.HIGH


def test_memory_pressure_critical_oom():
    evt = MemoryPressureEvent("cg-a", 3, 0.0, 1000, 500)
    assert evt.pressure_level == PressureLevel.CRITICAL


def test_memory_event_total_kb():
    evt = MemoryPressureEvent("cg-a", 0, 0.0, 1024, 512)
    assert evt.total_kb == 1536


def test_network_interface_drop_rate():
    iface = NetworkInterface("eth0", rx_packets=1000, tx_packets=1000,
                              rx_dropped=5, tx_dropped=5, rx_errors=0, tx_errors=0)
    assert abs(iface.drop_rate_pct - 0.5) < 0.01


def test_network_interface_no_drops():
    iface = NetworkInterface("eth0", 1000, 1000, 0, 0, 0, 0)
    assert iface.drop_rate_pct == 0.0


def test_cgroup_cpu_limit():
    cg = CgroupLimits("/sys/fs/cgroup/app", cpu_quota_us=200_000)
    assert cg.cpu_limit_cores == 2.0


def test_cgroup_unlimited():
    cg = CgroupLimits("/sys/fs/cgroup/app", cpu_quota_us=-1)
    assert cg.cpu_limit_cores is None


def test_proc_collector_p99_latency():
    col = ProcCollector()
    for i in range(100):
        col.record_scheduler_sample(CpuSchedulerSample(pid=i, comm="app", run_delay_us=float(i * 10)))
    p99 = col.p99_scheduler_latency_us()
    assert p99 >= 980.0


def test_proc_collector_high_latency_processes():
    col = ProcCollector()
    col.record_scheduler_sample(CpuSchedulerSample(1, "slowapp", 2000.0))
    col.record_scheduler_sample(CpuSchedulerSample(2, "fastapp", 100.0))
    high = col.high_latency_processes(threshold_us=1000.0)
    assert "slowapp" in high
    assert "fastapp" not in high


def test_proc_collector_critical_memory_cgroups():
    col = ProcCollector()
    col.record_memory_event(MemoryPressureEvent("cg-bad", 1, 0.0, 1000, 0))
    col.record_memory_event(MemoryPressureEvent("cg-ok", 0, 1.0, 100, 0))
    critical = col.critical_memory_cgroups()
    assert "cg-bad" in critical
    assert "cg-ok" not in critical


def test_proc_collector_interfaces_with_drops():
    col = ProcCollector()
    col.update_network_stats(NetworkInterface("eth0", 10000, 10000, 50, 50, 0, 0))
    col.update_network_stats(NetworkInterface("eth1", 10000, 10000, 0, 0, 0, 0))
    dropping = col.interfaces_with_drops(threshold_pct=0.1)
    assert "eth0" in dropping
    assert "eth1" not in dropping


def test_proc_collector_total_oom_kills():
    col = ProcCollector()
    col.record_memory_event(MemoryPressureEvent("cg-a", 2, 0.0, 100, 0))
    col.record_memory_event(MemoryPressureEvent("cg-b", 3, 0.0, 100, 0))
    assert col.total_oom_kills() == 5


def test_ebpf_profiler_records_syscalls():
    profiler = EbpfProfiler("container-xyz")
    profiler.record_syscall("read", 50.0)
    profiler.record_syscall("read", 100.0)
    profiler.record_syscall("write", 30.0)
    assert profiler.total_syscalls == 3


def test_ebpf_profiler_top_syscalls():
    profiler = EbpfProfiler("container-xyz")
    for _ in range(10):
        profiler.record_syscall("read", 10.0)
    for _ in range(3):
        profiler.record_syscall("write", 20.0)
    top = profiler.top_syscalls(1)
    assert top[0][0] == "read"


def test_ebpf_profiler_p99_latency():
    profiler = EbpfProfiler("c1")
    for i in range(100):
        profiler.record_syscall("read", float(i))
    p99 = profiler.p99_latency_us("read")
    assert p99 >= 98.0


def test_ebpf_profiler_flamegraph():
    profiler = EbpfProfiler("c1")
    profiler.add_flamegraph_frame("kernel_function_A", 80)
    profiler.add_flamegraph_frame("kernel_function_B", 20)
    frames = profiler.generate_flamegraph_data()
    assert frames[0]["function"] == "kernel_function_A"
    assert abs(frames[0]["pct"] - 80.0) < 0.1


def test_kernel_tuner_apply_defaults():
    tuner = KernelTuner()
    changes = tuner.apply_sre_defaults()
    assert "net.core.somaxconn" in changes
    assert changes["net.core.somaxconn"]["to"] == 65535
    assert tuner.changes_applied == len(KernelTuner.TUNABLE_PARAMS)


def test_kernel_tuner_get_param():
    tuner = KernelTuner()
    tuner.apply_sre_defaults()
    assert tuner.get_param("vm.swappiness") == 10
