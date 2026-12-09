"""Kernel module load-order validator.

Maintains three views of the world and keeps them consistent:

* the expected module graph (declared targets + dependency closure),
* the actual loaded set (observed from /proc/modules or a simulator),
* the trust state (signature decisions + kernel taint mask).

After any failure the system can reconcile back to the unique,
explainable module combination defined by the expected graph.
"""

from .metadata import ModuleInfo, ModuleMetadataDB
from .graph import ExpectedGraph
from .trust import TrustPolicy, TrustState, Taint
from .resolver import AliasResolver
from .reconciler import Reconciler, RecoveryPlan
from .state import ModuleStateStore
from .boot import BootLoader, BootReport, Fault

__all__ = [
    "ModuleInfo",
    "ModuleMetadataDB",
    "ExpectedGraph",
    "TrustPolicy",
    "TrustState",
    "Taint",
    "AliasResolver",
    "Reconciler",
    "RecoveryPlan",
    "ModuleStateStore",
    "BootLoader",
    "BootReport",
    "Fault",
]
