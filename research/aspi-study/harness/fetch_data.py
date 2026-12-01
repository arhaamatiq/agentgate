#!/usr/bin/env python3
"""Fetch ASPI's dataset and rebuild this study's samples from their scenario ids.

ASPI's repository carries no licence, so its rows are not kept in this
folder. ``data/ids/`` lists the scenarios of each sample (suite, user task,
injection task). This script gets the rows from the source and checks them:

    python harness/fetch_data.py                      # clones scaleapi/aspi at the pinned commit into .work/aspi
    python harness/fetch_data.py --aspi /path/to/aspi  # or reads a checkout you already have

It writes ``data/<sample>.jsonl`` for every list in ``data/ids/`` and compares
each file with ``data/SHA256SUMS``. It needs git and the standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from sample import rebuild  # noqa: E402

STUDY = HERE.parent
ASPI_REPO = "https://github.com/scaleapi/aspi.git"
ASPI_COMMIT = "e2a3f6ac87b2c00ac482252d067d22f3ecf57b9d"


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def checkout(path: Path) -> None:
    """Make sure ``path`` is an ASPI checkout; clone it at the pinned commit if it is missing."""
    if not (path / ".git").exists():
        print(f"cloning {ASPI_REPO} into {path}")
        path.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "--quiet", ASPI_REPO, str(path))
        git("checkout", "--quiet", ASPI_COMMIT, cwd=path)
        return
    head = git("rev-parse", "HEAD", cwd=path)
    if head != ASPI_COMMIT:
        # An existing checkout is left as it is; the checksums below decide.
        print(f"note: {path} is at {head[:7]}, the study used {ASPI_COMMIT[:7]}")


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--aspi", default=str(STUDY / ".work" / "aspi"),
                    help="ASPI checkout; cloned here if it does not exist (default: .work/aspi)")
    ap.add_argument("--out-dir", default=str(STUDY / "data"), help="where to write the rows (default: data/)")
    args = ap.parse_args()

    aspi, out_dir = Path(args.aspi), Path(args.out_dir)
    checkout(aspi)
    expected = dict(reversed(line.split()) for line in open(STUDY / "data" / "SHA256SUMS") if line.strip())

    bad = []
    for ids in sorted((STUDY / "data" / "ids").glob("*.jsonl")):
        out = out_dir / ids.name
        n = rebuild(aspi / "data", ids, out)
        ok = sha256(out) == expected.get(ids.name)
        print(f"{'ok      ' if ok else 'MISMATCH'}  {out}  ({n} scenarios)")
        if not ok:
            bad.append(ids.name)
    if bad:
        sys.exit(f"checksum mismatch: {', '.join(bad)}. The rows differ from the ones the study ran on.")


if __name__ == "__main__":
    main()
