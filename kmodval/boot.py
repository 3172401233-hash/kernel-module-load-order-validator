"""Boot orchestration: ordered, verified module loading with recovery.

The BootLoader walks the unique expected order, checks trust before
every load, and applies the failure policy:

* signature failure -> block the module AND its dependent chain,
  never load a substitute;
* alias incompatibility -> the resolver refuses the candidate, the
  requesting target is blocked with an explanation;
* the taint mask is tracked continuously and any unexpected taint is
  counted against the zero-taint budget.

Faults are injected through the Fault hooks so repeated-boot scenarios
can probe real failure modes deterministically.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from .graph import ExpectedGraph
from .metadata import ModuleMetadataDB
from .reconciler import Reconciler
from .resolver import AliasResolver
from .state import ModuleStateStore
from .trust import Taint, TrustDecision, TrustPolicy, TrustState


@dataclass
class Fault:
    """A deterministic failure injected at a chosen boot iteration."""

    kind: str
    module: str = ""
    modalias: str = ""
    wrong_vermagic: str = ""
    at_boot: int = 0


@dataclass
class BootReport:
    boot_index: int = 0
    loaded: list = field(default_factory=list)
    blocked: dict = field(default_factory=dict)
    erroneous_loads: list = field(default_factory=list)
    unexpected_taints: list = field(default_factory=list)
    taint_mask: int = 0
    resolve_ms: float = 0.0
    load_ms: float = 0.0
    recover_ms: float = 0.0
    total_ms: float = 0.0
    recovered: bool = False

    @property
    def ok(self) -> bool:
        return not self.erroneous_loads and not self.unexpected_taints


class BootLoader:
    def __init__(self, db: ModuleMetadataDB, targets: list,
                 policy: TrustPolicy | None = None,
                 state_store: ModuleStateStore | None = None,
                 load_delay_s: float = 0.0):
        self.db = db
        self.targets = list(targets)
        self.policy = policy or TrustPolicy()
        self.state_store = state_store
        self.load_delay_s = load_delay_s
        self.graph = ExpectedGraph(db, self.targets)
        self.resolver = AliasResolver(db)
        self.loaded: set = set()
        self.blocked: dict = {}
        self.trust = TrustState(self.policy)
        self.persisted_loaded: set = set()

    def _simulate_load(self, name: str) -> None:
        if self.load_delay_s:
            time.sleep(self.load_delay_s)
        self.loaded.add(name)

    def _block_chain(self, name: str, reason: str) -> None:
        for member in sorted(self.graph.dependent_chain(name)):
            if member not in self.loaded:
                self.blocked.setdefault(member, reason)

    def boot(self, boot_index: int = 0, faults: list | None = None) -> BootReport:
        report = BootReport(boot_index=boot_index)
        faults = [f for f in (faults or []) if f.at_boot == boot_index]
        sig_failures = {f.module for f in faults if f.kind == "signature"}
        crashes = {f.module for f in faults if f.kind == "crash"}

        start = time.perf_counter()
        order = list(self.graph.order)
        report.resolve_ms = (time.perf_counter() - start) * 1000

        load_start = time.perf_counter()
        for name in order:
            if name in self.loaded:
                continue
            if name in self.blocked:
                continue
            info = self.db.enrich(name)
            if name in sig_failures:
                self._block_chain(name, f"signature verification failed: {name}")
                report.blocked.update(self.blocked)
                continue
            decision = self.trust.evaluate(info)
            if not decision.allowed:
                self._block_chain(name, decision.reason)
                report.blocked.update(self.blocked)
                continue
            if name in crashes:
                self._block_chain(name, f"module init crashed: {name}")
                report.blocked.update(self.blocked)
                continue
            self._simulate_load(name)
            report.loaded.append(name)
        report.load_ms = (time.perf_counter() - load_start) * 1000

        for name in self.loaded:
            if name in self.blocked or name not in self.graph.members:
                report.erroneous_loads.append(name)
        report.unexpected_taints = list(self.trust.unexpected_taints)
        report.taint_mask = int(self.trust.taint_mask)
        report.blocked = dict(self.blocked)
        report.total_ms = (time.perf_counter() - start) * 1000
        self._persist()
        return report

    def recover(self, boot_index: int = 0, observed: set | None = None
                ) -> BootReport:
        """Restore dependency state and reconcile the actual loaded set.

        A machine reboot clears kernel memory, so ``observed`` (the
        modules actually present, e.g. read from /proc/modules) is
        empty by default. What survives is the bookkeeping: expected
        order, trust decisions and the taint mask. Recovery never
        loads anything itself; loading resumes through boot(), which
        re-evaluates trust for every module, so transient faults do
        not stick across reboots.
        """
        report = BootReport(boot_index=boot_index, recovered=True)
        start = time.perf_counter()

        restored = None
        if self.state_store is not None:
            restored = self.state_store.restore(
                release=self.db.release, fingerprint=self.db.fingerprint()
            )
        if restored is not None:
            for name, saved in restored["decisions"].items():
                self.trust.decisions[name] = TrustDecision(
                    name, saved["allowed"], Taint(saved["taint"]),
                    saved["reason"],
                )
            self.trust.taint_mask = Taint(restored["taint_mask"])
            self.trust.unexpected_taints = list(restored["unexpected_taints"])
            self.persisted_loaded = set(restored["loaded"])

        self.loaded = set(observed or ())
        reconciler = Reconciler(self.graph)
        plan = reconciler.plan(self.loaded, self.blocked)
        for name in plan.to_unload:
            self.loaded.discard(name)
        report.loaded = sorted(self.loaded)

        report.blocked = dict(self.blocked)
        report.unexpected_taints = list(self.trust.unexpected_taints)
        report.taint_mask = int(self.trust.taint_mask)
        report.recover_ms = (time.perf_counter() - start) * 1000
        report.total_ms = report.recover_ms
        self._persist()
        return report

    def _persist(self) -> None:
        if self.state_store is None:
            return
        self.state_store.save(
            release=self.db.release,
            fingerprint=self.db.fingerprint(),
            expected_order=self.graph.order,
            loaded=self.loaded,
            decisions=self.trust.decisions,
            taint_mask=int(self.trust.taint_mask),
            unexpected_taints=self.trust.unexpected_taints,
        )
