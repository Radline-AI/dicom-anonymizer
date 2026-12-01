"""Synthetic DICOM fixtures for testing a data gate (e.g. knee-measurement): raw / v1-marked / v2-anonymized.

Usage: python -m tests.make_gate_fixtures [ROOT]   (default ROOT: tests/fixtures/synthetic/gate)

Writes (invented data only):
  ROOT/raw/SYNTHPAT001/...   not anonymized (no PatientIdentityRemoved)
  ROOT/v1/SYNTHPAT001/...    raw data with the markers anonymizer v1.x wrote
                             (PatientIdentityRemoved=YES, DeidentificationMethod 'PS3.15 Basic Profile+AI v1.0.0 (...)');
                             identifying tags left in place, as v1 did (diagnosis S1)
  ROOT/v2/ANON_.../...       real output of this anonymizer (v2), research profile
  ROOT/v2_confidential/      key + mapping of the v2 run (synthetic, safe to delete)
A gate should accept only v2: PatientIdentityRemoved == 'YES' and 'dicom-anonymizer 2.' in DeidentificationMethod.
"""

import shutil
import sys
from pathlib import Path

import pydicom

from dicom_anonymizer.core import make_profile
from dicom_anonymizer.process import find_dicoms, run
from tests.synthetic import make_tree


def main(root: Path) -> None:
    if root.exists():
        shutil.rmtree(root)
    work = root / "_work"
    inp = make_tree(work)
    raw = root / "raw"
    shutil.copytree(inp, raw)

    v1 = root / "v1"
    for src in find_dicoms(raw):
        ds = pydicom.dcmread(src)
        ds.PatientIdentityRemoved = "YES"
        ds.DeidentificationMethod = "PS3.15 Basic Profile+AI v1.0.0 (2026-05-06)"
        dst = v1 / src.relative_to(raw)
        dst.parent.mkdir(parents=True, exist_ok=True)
        ds.save_as(dst, enforce_file_format=True)

    run(raw, root / "v2", root / "v2_confidential", make_profile("research"), log=lambda s: None)
    shutil.rmtree(work)
    for name in ("raw", "v1", "v2"):
        print(f"{root / name}: {len(find_dicoms(root / name))} DICOM files")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "fixtures" / "synthetic" / "gate")
