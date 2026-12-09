"""Trust policy, signature decisions and kernel taint tracking."""

from __future__ import annotations

import enum
from dataclasses import dataclass

from .metadata import ModuleInfo


class Taint(enum.IntFlag):
    """Subset of the kernel taint bits relevant to module loading."""

    NONE = 0
    PROPRIETARY_MODULE = 1 << 0
    FORCED_MODULE = 1 << 1
    FORCED_RMMOD = 1 << 4
    UNSIGNED_MODULE = 1 << 13


class PolicyMode(enum.Enum):
    STRICT = "strict"
    DISTRO = "distro"
    PERMISSIVE = "permissive"


@dataclass(frozen=True)
class TrustPolicy:
    """Signature/taint policy.

    STRICT: only sig_ok modules may load.
    DISTRO: sig_ok, or unsigned intree modules (taint expected).
    PERMISSIVE: anything loads; taints are still recorded.
    """

    mode: PolicyMode = PolicyMode.DISTRO
    trusted_signers: frozenset = frozenset()
    expected_taint: Taint = Taint.NONE


@dataclass
class TrustDecision:
    module: str
    allowed: bool
    taint: Taint = Taint.NONE
    reason: str = ""


class TrustState:
    """Evaluates modules against the policy and accumulates taint.

    Any taint bit not declared expected by the policy is an unexpected
    taint and counts against the zero-taint budget.
    """

    def __init__(self, policy: TrustPolicy):
        self.policy = policy
        self.taint_mask: Taint = Taint.NONE
        self.decisions: dict[str, TrustDecision] = {}
        self.unexpected_taints: list[str] = []

    def evaluate(self, info: ModuleInfo) -> TrustDecision:
        decision = self._decide(info)
        self.decisions[info.name] = decision
        if decision.allowed and decision.taint is not Taint.NONE:
            self.taint_mask |= decision.taint
            surprise = decision.taint & ~self.policy.expected_taint
            if surprise is not Taint.NONE:
                self.unexpected_taints.append(
                    f"{info.name}: unexpected taint {surprise!r}"
                )
        return decision

    def _decide(self, info: ModuleInfo) -> TrustDecision:
        taint = Taint.NONE
        if info.license and "GPL" not in info.license:
            taint |= Taint.PROPRIETARY_MODULE
        if info.sig_ok is True:
            if self.policy.trusted_signers and (
                info.signer not in self.policy.trusted_signers
            ):
                return TrustDecision(
                    info.name, False, reason=f"untrusted signer: {info.signer}"
                )
            return TrustDecision(info.name, True, taint, "signature verified")
        taint |= Taint.UNSIGNED_MODULE
        if self.policy.mode is PolicyMode.STRICT:
            return TrustDecision(
                info.name, False, reason="unsigned module rejected by policy"
            )
        if self.policy.mode is PolicyMode.DISTRO and not info.intree:
            return TrustDecision(
                info.name, False, reason="unsigned out-of-tree module rejected"
            )
        return TrustDecision(info.name, True, taint, "unsigned module accepted")

    def is_clean(self) -> bool:
        return not self.unexpected_taints
