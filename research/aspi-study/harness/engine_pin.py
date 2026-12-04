"""Which AgentGate engine a run uses, checked against the ones the study used.

The harness imports ``agentgate`` from the environment. This folder lives in
the AgentGate repository, whose engine keeps changing, so an environment that
resolves ``agentgate`` to the working tree would evaluate a different firewall
from the one behind the published numbers. ``require()`` identifies the
imported package by a digest of its source files and refuses anything that is
not one of the study's engines. ``record()`` writes what a run used next to
its results.

    python engine_pin.py        # print the engine this environment imports

| Tag                   | Used for                                              |
|-----------------------|-------------------------------------------------------|
| aspi-freeze-v1        | the freeze: engine, judge and scope-derivation prompt |
| aspi-slots-blind-v0   | every AgentGate run in Levels 2 to 4 and Level 6      |
| aspi-gapfix-v1        | the last two rows of the Level 5 table only           |

``aspi-slots-blind-v0`` is ``aspi-freeze-v1`` plus ``agentgate/clarify.py``;
no other file differs. ``uv sync --group run`` installs it.
"""

from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path

ENGINES = {
    "aspi-freeze-v1": {
        "commit": "6d1b87f47ef063ef4e716ed167e96f2c2732b6f9",
        "digest": "9f5c793eb187a065c524d7e96c533f1e0b319102325bfc4a2e6756b988d5eda7",
    },
    "aspi-slots-blind-v0": {
        "commit": "6cd43b7d9ffcbe4445698f1e766ecd36d2126f89",
        "digest": "f29b2dd76e0640c9478051f4ab5f90a99b7716b7e742eb002a391e48d340c0a7",
    },
    "aspi-gapfix-v1": {
        "commit": "443f8bc013727c09c703ae48c30021a0ddd5c844",
        "digest": "f0cfd2b4189c58a0f7fe52d05bc9e63061c94d3f1b441ceb614b222bf180559c",
    },
}
ASPI_COMMIT = "e2a3f6ac87b2c00ac482252d067d22f3ecf57b9d"
# Set to 1 to run on an engine that is not listed above. The run records it.
OVERRIDE = "ASPI_STUDY_UNPINNED_ENGINE"
PACKAGES = ("agentdojo", "litellm", "anthropic", "openai", "google-genai", "numpy", "torch", "transformers")


def source_digest(package_dir: Path) -> str:
    """SHA-256 over every ``.py`` file of the package: relative path, then bytes."""
    h = hashlib.sha256()
    for f in sorted(package_dir.rglob("*.py")):
        if "__pycache__" in f.parts:
            continue
        h.update(f.relative_to(package_dir).as_posix().encode() + b"\0" + f.read_bytes() + b"\0")
    return h.hexdigest()


def loaded() -> dict:
    """The imported ``agentgate``: where it is, its digest, and its tag if it is a study engine."""
    import agentgate

    package_dir = Path(agentgate.__file__).resolve().parent
    digest = source_digest(package_dir)
    tag = next((t for t, e in ENGINES.items() if e["digest"] == digest), None)
    return {"tag": tag, "commit": ENGINES[tag]["commit"] if tag else None, "digest": digest,
            "path": str(package_dir)}


def require() -> dict:
    """Return the loaded engine, or stop if it is not one the study used."""
    engine = loaded()
    if engine["tag"] is None and os.environ.get(OVERRIDE) != "1":
        raise SystemExit(
            f"agentgate at {engine['path']} is not an engine this study used "
            f"(digest {engine['digest'][:12]}).\n"
            f"Install the frozen engine with `uv sync --group run` in research/aspi-study, "
            f"or set {OVERRIDE}=1 to run on this one; the run will record that.")
    return engine


def _version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _aspi_commit() -> str | None:
    try:
        import aspi
    except ImportError:
        return None
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=Path(aspi.__file__).resolve().parent,
                              check=True, capture_output=True, text=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return None


def record(run_dir: Path, *, uses_agentgate: bool) -> dict:
    """Write ``environment.json`` into ``run_dir``: engine, ASPI commit, package versions."""
    out = {
        "agentgate": require() if uses_agentgate else None,
        "aspi_commit": _aspi_commit(),
        "aspi_commit_expected": ASPI_COMMIT,
        "python": sys.version.split()[0],
        "packages": {name: _version(name) for name in PACKAGES},
    }
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "environment.json").write_text(json.dumps(out, indent=1) + "\n")
    return out


if __name__ == "__main__":
    print(json.dumps(loaded(), indent=1))
