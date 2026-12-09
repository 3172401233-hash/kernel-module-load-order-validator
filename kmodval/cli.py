"""Command line interface: validate, show-order, simulate-boot."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile

from .boot import BootLoader, Fault
from .metadata import ModuleMetadataDB
from .state import ModuleStateStore
from .trust import PolicyMode, Taint, TrustPolicy


def _build_policy(args) -> TrustPolicy:
    mode = PolicyMode(args.policy)
    expected = Taint.NONE
    if mode is PolicyMode.DISTRO:
        expected = Taint.UNSIGNED_MODULE
    return TrustPolicy(mode=mode, expected_taint=expected)


def cmd_validate(args) -> int:
    db = ModuleMetadataDB.for_running_kernel()
    targets = args.targets or sorted(
        name for name, info in db.modules.items() if not info.builtin
    )[: args.limit]
    loader = BootLoader(db, targets, policy=_build_policy(args))
    report = loader.boot()
    print(json.dumps({
        "kernel": db.release,
        "targets": len(targets),
        "loaded": len(report.loaded),
        "blocked": len(report.blocked),
        "erroneous_loads": report.erroneous_loads,
        "unexpected_taints": report.unexpected_taints,
        "taint_mask": report.taint_mask,
        "resolve_ms": round(report.resolve_ms, 3),
        "total_ms": round(report.total_ms, 3),
        "ok": report.ok,
    }, indent=1))
    return 0 if report.ok else 1


def cmd_show_order(args) -> int:
    db = ModuleMetadataDB.for_running_kernel()
    loader = BootLoader(db, args.targets, policy=_build_policy(args))
    for name in loader.graph.order:
        print(f"{name:40s} {loader.graph.explain(name)}")
    return 0


def cmd_simulate_boot(args) -> int:
    db = ModuleMetadataDB.for_running_kernel()
    targets = args.targets or sorted(
        name for name, info in db.modules.items() if not info.builtin
    )[: args.limit]
    with tempfile.TemporaryDirectory() as tmp:
        faults = []
        if args.fault_module:
            faults.append(Fault(kind=args.fault_kind,
                                module=args.fault_module,
                                at_boot=args.fault_boot))
        ok = True
        for index in range(args.boots):
            # Each boot is a fresh loader: memory is rebuilt from the
            # persisted state, then verified loading resumes.
            store = ModuleStateStore(f"{tmp}/state.json")
            loader = BootLoader(db, targets, policy=_build_policy(args),
                                state_store=store)
            recovery = loader.recover(boot_index=index)
            report = loader.boot(boot_index=index, faults=faults)
            ok = ok and report.ok and recovery.ok
            print(f"boot {index}: loaded={len(report.loaded)} "
                  f"blocked={len(report.blocked)} "
                  f"recover_ms={recovery.recover_ms:.2f} ok={report.ok}")
    return 0 if ok else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="kmodval")
    parser.add_argument("--policy", default="distro",
                        choices=[m.value for m in PolicyMode])
    sub = parser.add_subparsers(dest="command", required=True)

    p_validate = sub.add_parser("validate")
    p_validate.add_argument("targets", nargs="*")
    p_validate.add_argument("--limit", type=int, default=50)
    p_validate.set_defaults(func=cmd_validate)

    p_order = sub.add_parser("show-order")
    p_order.add_argument("targets", nargs="+")
    p_order.set_defaults(func=cmd_show_order)

    p_sim = sub.add_parser("simulate-boot")
    p_sim.add_argument("targets", nargs="*")
    p_sim.add_argument("--limit", type=int, default=50)
    p_sim.add_argument("--boots", type=int, default=5)
    p_sim.add_argument("--fault-kind", default="signature",
                       choices=["signature", "crash"])
    p_sim.add_argument("--fault-module", default="")
    p_sim.add_argument("--fault-boot", type=int, default=1)
    p_sim.set_defaults(func=cmd_simulate_boot)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
