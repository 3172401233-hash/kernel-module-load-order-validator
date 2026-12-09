"""Persistent module dependency state across reboots.

The in-memory view (expected order, loaded set, trust decisions,
taint mask) is serialized atomically and validated on restore against
the current kernel release and metadata fingerprint. A mismatch means
the metadata changed underneath us, so the caller rebuilds from
scratch instead of trusting stale state.
"""

from __future__ import annotations

import json
import os
import tempfile
import time

SCHEMA_VERSION = 1


class ModuleStateStore:
    def __init__(self, path: str):
        self.path = path

    def save(self, *, release: str, fingerprint: str, expected_order: list,
             loaded: set, decisions: dict, taint_mask: int,
             unexpected_taints: list) -> None:
        payload = {
            "schema": SCHEMA_VERSION,
            "saved_at": time.time(),
            "kernel_release": release,
            "fingerprint": fingerprint,
            "expected_order": list(expected_order),
            "loaded": sorted(loaded),
            "decisions": {
                name: {
                    "allowed": d.allowed,
                    "taint": int(d.taint),
                    "reason": d.reason,
                }
                for name, d in decisions.items()
            },
            "taint_mask": int(taint_mask),
            "unexpected_taints": list(unexpected_taints),
        }
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".state-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=1, sort_keys=True)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def restore(self, *, release: str, fingerprint: str) -> dict | None:
        """Return the persisted state, or None if it is stale/missing."""
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, json.JSONDecodeError):
            return None
        if payload.get("schema") != SCHEMA_VERSION:
            return None
        if payload.get("kernel_release") != release:
            return None
        if payload.get("fingerprint") != fingerprint:
            return None
        return payload
