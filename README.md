# cells-agent

Planned Rust host supervisor. Report allocatable capacity and capabilities,
accept only authenticated assignments for this host, and reconcile local
workloads through cells-runtime. Keep interactive coding sessions outside the
Cell lifecycle.

First test: reconnect after a simulated outage, inventory existing workloads,
and reconcile them without double-starting a guest or accepting a stale command.
