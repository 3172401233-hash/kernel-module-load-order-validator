"""Alias resolution with version/vermagic compatibility checks.

The resolver never invents substitutes: it only picks among modules
that genuinely declare a matching modalias pattern, and it refuses
candidates whose vermagic does not match the running kernel release.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .metadata import ModuleMetadataDB


@dataclass
class AliasResolution:
    modalias: str
    chosen: str | None = None
    rejected: list = field(default_factory=list)
    reason: str = ""


class AliasResolver:
    def __init__(self, db: ModuleMetadataDB):
        self.db = db

    def _compatible(self, name: str) -> tuple:
        info = self.db.enrich(name)
        if info.builtin:
            return False, "built into kernel, nothing to load"
        release = info.vermagic_release()
        if info.vermagic and release != self.db.release:
            return False, (
                f"vermagic mismatch: module {release} != kernel {self.db.release}"
            )
        return True, ""

    def resolve(self, modalias: str) -> AliasResolution:
        """Pick the unique compatible module for a modalias, if any."""
        candidates = sorted(
            {m for m in self.db.match_alias(modalias) if m in self.db.modules}
        )
        result = AliasResolution(modalias=modalias)
        if not candidates:
            result.reason = "no module declares a matching alias"
            return result
        compatible = []
        for name in candidates:
            ok, why = self._compatible(name)
            if ok:
                compatible.append(name)
            else:
                result.rejected.append((name, why))
        if not compatible:
            result.reason = "all candidates are incompatible"
            return result
        # Deterministic choice: shortest name first, then lexical order,
        # so repeated boots always select the same module.
        compatible.sort(key=lambda n: (len(n), n))
        result.chosen = compatible[0]
        for other in compatible[1:]:
            result.rejected.append((other, "lower priority candidate"))
        result.reason = f"selected {result.chosen} for {modalias}"
        return result
