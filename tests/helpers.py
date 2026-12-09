"""Shared fixtures: synthetic module trees and real-metadata access."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kmodval.metadata import ModuleInfo, ModuleMetadataDB  # noqa: E402

RELEASE = os.uname().release
REAL_MODULE_ROOT = os.path.join("/lib/modules", RELEASE)
HAS_REAL_METADATA = os.path.exists(os.path.join(REAL_MODULE_ROOT, "modules.dep"))

requires_real_metadata = unittest.skipUnless(
    HAS_REAL_METADATA, "no real kernel module metadata available"
)


def real_db() -> ModuleMetadataDB:
    return ModuleMetadataDB(REAL_MODULE_ROOT, RELEASE)


def make_synth_db(spec: dict, release: str = RELEASE) -> tuple:
    """Build a ModuleMetadataDB from an in-memory spec.

    spec maps module name -> dict with keys:
      deps (list), aliases (list), vermagic, sig_ok, intree, license
    Returns (db, tmpdir) -- the caller keeps tmpdir alive.
    """
    tmpdir = tempfile.mkdtemp(prefix="kmodval-synth-")
    dep_lines = []
    alias_lines = []
    for name, info in spec.items():
        path = f"kernel/synth/{name}.ko"
        deps = " ".join(f"kernel/synth/{d}.ko" for d in info.get("deps", []))
        dep_lines.append(f"{path}: {deps}".rstrip() + "\n")
        for alias in info.get("aliases", []):
            alias_lines.append(f"alias {alias} {name}\n")
    with open(os.path.join(tmpdir, "modules.dep"), "w") as handle:
        handle.writelines(dep_lines)
    with open(os.path.join(tmpdir, "modules.alias"), "w") as handle:
        handle.writelines(alias_lines)

    db = ModuleMetadataDB(tmpdir, release)
    for name, info in spec.items():
        current = db.modules[name]
        db.modules[name] = ModuleInfo(
            **{
                **current.__dict__,
                "vermagic": info.get("vermagic", f"{release} SMP preempt"),
                "sig_ok": info.get("sig_ok", True),
                "signer": info.get("signer", ""),
                "intree": info.get("intree", True),
                "license": info.get("license", "GPL"),
            }
        )
    return db, tmpdir
