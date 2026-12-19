#!/usr/bin/env python3
"""Local latency/throughput benchmark for Agentic IoT Command's core.

Measures two in-process operations on the currently checked-out source tree:

1. Policy decisions: ``ControlPlane.local().authorize(request(...))``
2. Evidence-ledger appends: ``EvidenceLedger().record(...)`` (SHA-256 hash chain)

Usage:
    PYTHONPATH=src python3 scripts/benchmark_local.py [iterations]

Results are single-process wall-clock numbers on the machine that runs the
script; they are not production SLOs and will vary with hardware.
"""

from __future__ import annotations

import sys
import time

from control_plane_core.evidence import EvidenceLedger
from control_plane_core.service import ControlPlane, request


def main() -> int:
    iterations = int(sys.argv[1]) if len(sys.argv) > 1 else 20000

    control_plane = ControlPlane.local()
    decision_request = request(
        actor_id="operator-1",
        action="vm.resize",
        target="lab-vm",
        mode="mutate",
        approvals=("approval-1",),
    )

    started = time.perf_counter()
    for _ in range(iterations):
        control_plane.authorize(decision_request)
    elapsed = time.perf_counter() - started
    print(
        f"policy decisions: {iterations / elapsed:,.0f}/s "
        f"({elapsed / iterations * 1e6:.1f} us each, {iterations} calls)"
    )

    ledger = EvidenceLedger()
    started = time.perf_counter()
    for index in range(iterations):
        ledger.record(
            tenant_id="bench-tenant",
            event_type="benchmark",
            collector="benchmark-local",
            payload={"index": index},
        )
    elapsed = time.perf_counter() - started
    print(
        f"ledger appends:   {iterations / elapsed:,.0f}/s "
        f"({elapsed / iterations * 1e6:.1f} us each, {iterations} records)"
    )

    verification = ledger.verify(tenant_id="bench-tenant")
    print(f"ledger verify:    records={verification['records']} ok={bool(verification['records'] == iterations)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
