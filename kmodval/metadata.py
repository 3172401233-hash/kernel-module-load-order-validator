"""Parsing of real kernel module metadata.

Reads the same files modprobe relies on:

* ``modules.dep``      - hard dependency edges
* ``modules.alias``    - modalias patterns -> module names
* ``modules.builtin``  - modules built into the kernel image
* ``modinfo`` output   - vermagic, signer, sig_ok, intree, license

modinfo is invoked lazily per module and cached, so building the
database from the dep/alias files stays cheap on the normal boot path.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import subprocess
from dataclasses import dataclass, field


def normalize_name(name: str) -> str:
    """Kernel module names use '_' where file names use '-'."""
    return name.replace("-", "_")


def module_name_from_path(path: str) -> str:
    base = os.path.basename(path)
    for suffix in (".ko.xz", ".ko.gz", ".ko.zst", ".ko"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    return normalize_name(base)


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    path: str = ""                      # relative to the module root
    deps: tuple = ()
    softdeps: tuple = ()
    aliases: tuple = ()                 # modalias patterns this module serves
    vermagic: str = ""
    signer: str = ""
    sig_ok: bool | None = None          # None = unknown (modinfo not read)
    intree: bool = True
    license: str = ""
    builtin: bool = False

    def vermagic_release(self) -> str:
        return self.vermagic.split(" ", 1)[0] if self.vermagic else ""


class ModuleMetadataDB:
    """Metadata for every module of one kernel release."""

    def __init__(self, root: str, release: str):
        self.root = root
        self.release = release
        self.modules: dict[str, ModuleInfo] = {}
        self.alias_patterns: list[tuple[str, str]] = []  # (pattern, module)
        self._load_dep_file()
        self._load_alias_file()
        self._load_builtin_file()

    # ---- constructors -------------------------------------------------

    @classmethod
    def for_running_kernel(cls) -> "ModuleMetadataDB":
        release = os.uname().release
        return cls(os.path.join("/lib/modules", release), release)

    # ---- file parsing ---------------------------------------------------

    def _load_dep_file(self) -> None:
        path = os.path.join(self.root, "modules.dep")
        if not os.path.exists(path):
            return
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or ":" not in line:
                    continue
                target, _, dep_paths = line.partition(":")
                name = module_name_from_path(target.strip())
                deps = tuple(
                    module_name_from_path(p)
                    for p in dep_paths.split()
                    if p.strip()
                )
                self.modules[name] = ModuleInfo(
                    name=name, path=target.strip(), deps=deps
                )

    def _load_alias_file(self) -> None:
        path = os.path.join(self.root, "modules.alias")
        if not os.path.exists(path):
            return
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) != 3 or parts[0] != "alias":
                    continue
                pattern, module = parts[1], normalize_name(parts[2])
                self.alias_patterns.append((pattern, module))
                info = self.modules.get(module)
                if info is not None:
                    self.modules[module] = ModuleInfo(
                        **{**info.__dict__, "aliases": info.aliases + (pattern,)}
                    )

    def _load_builtin_file(self) -> None:
        path = os.path.join(self.root, "modules.builtin")
        if not os.path.exists(path):
            return
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                name = module_name_from_path(line)
                self.modules[name] = ModuleInfo(
                    name=name, path=line, builtin=True
                )

    # ---- modinfo enrichment --------------------------------------------

    def enrich(self, name: str) -> ModuleInfo:
        """Fill vermagic/signature fields for one module via modinfo."""
        info = self.modules[name]
        if info.sig_ok is not None or info.builtin or not info.path:
            return info
        full = os.path.join(self.root, info.path)
        fields: dict[str, str] = {}
        try:
            out = subprocess.run(
                ["modinfo", full],
                capture_output=True, text=True, timeout=10,
            )
            for line in out.stdout.splitlines():
                key, _, value = line.partition(":")
                fields[key.strip()] = value.strip()
        except (OSError, subprocess.SubprocessError):
            pass
        sig_ok: bool | None = None
        if "sig_ok" in fields:
            sig_ok = fields["sig_ok"].lower() in ("yes", "y", "true", "1")
        elif "signature" in fields or "signer" in fields:
            sig_ok = True
        info = ModuleInfo(
            **{
                **info.__dict__,
                "vermagic": fields.get("vermagic", ""),
                "signer": fields.get("signer", ""),
                "sig_ok": sig_ok,
                "intree": fields.get("intree", "Y").upper() == "Y",
                "license": fields.get("license", ""),
                "softdeps": tuple(
                    normalize_name(d)
                    for d in fields.get("softdep", "").replace("pre:", "")
                    .replace("post:", "").split()
                    if d
                ),
            }
        )
        self.modules[name] = info
        return info

    # ---- queries ---------------------------------------------------------

    def fingerprint(self) -> str:
        """Stable hash of the inputs that define the expected graph."""
        digest = hashlib.sha256()
        digest.update(self.release.encode())
        for name in sorted(self.modules):
            info = self.modules[name]
            digest.update(name.encode())
            digest.update(info.path.encode())
            for dep in info.deps:
                digest.update(dep.encode())
        for pattern, module in self.alias_patterns:
            digest.update(pattern.encode())
            digest.update(module.encode())
        return digest.hexdigest()

    def match_alias(self, modalias: str) -> list[str]:
        """All modules whose alias patterns match the given modalias."""
        return [
            module
            for pattern, module in self.alias_patterns
            if fnmatch.fnmatchcase(modalias, pattern)
        ]
