"""Batch run and command line (diagnosis S6, S8, S11, S12, S13)."""

import csv
import os
import subprocess
import sys
from pathlib import Path

import pydicom
import pytest
from pydicom.uid import MRImageStorage

from dicom_anonymizer.cli import build_parser, main
from dicom_anonymizer.core import make_profile
from dicom_anonymizer.process import KEY_FILE_NAME, UsageError, run

from .synthetic import make_tree

REPO = Path(__file__).resolve().parents[1]


def read_csv(path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def run_tree(tmp_path, **kw):
    inp = make_tree(tmp_path)
    out, maps = tmp_path / "out", tmp_path / "maps"
    summary = run(inp, out, maps, make_profile("research"), log=lambda s: None, **kw)
    return inp, out, maps, summary


def output_files(out: Path) -> list[Path]:
    return sorted(p for p in out.rglob("*") if p.is_file())


def test_s8_no_input_names_in_output_paths(tmp_path):
    _, out, _, summary = run_tree(tmp_path)
    files = output_files(out)
    assert summary.saved == 4 and len(files) == 4
    for f in files:
        rel = str(f.relative_to(out))
        assert "SYNTH" not in rel and "2024" not in rel, rel
        assert f.suffix == ".dcm"


def test_s8_root_level_file_uses_patient_id_tag(tmp_path):
    _, out, maps, _ = run_tree(tmp_path)
    mapping = read_csv(next(maps.glob("_mapping_CONFIDENTIAL_*.csv")))
    assert {r["OriginalPatientID"] for r in mapping} == {"SYNTHPAT001", "SYNTHLOOSE7"}
    assert len({p.relative_to(out).parts[0] for p in output_files(out)}) == 2


def test_outputs_are_valid_and_consistent(tmp_path):
    _, out, maps, _ = run_tree(tmp_path)
    datasets = [pydicom.dcmread(p) for p in output_files(out)]
    for ds in datasets:
        assert ds.SOPClassUID == MRImageStorage
        assert ds.file_meta.MediaStorageSOPInstanceUID == ds.SOPInstanceUID
        assert ds.PatientIdentityRemoved == "YES"
        assert not any("SYNTH" in str(e.value) for e in ds.iterall() if e.VR not in ("OB", "OW", "SQ"))
    mapping = {r["OriginalPatientID"]: r for r in read_csv(next(maps.glob("_mapping_*.csv")))}
    pat = [d for d in datasets if d.PatientID == mapping["SYNTHPAT001"]["AnonymizedID"]]
    assert len(pat) == 3
    assert len({d.StudyInstanceUID for d in pat}) == 1 and len({d.SOPInstanceUID for d in pat}) == 3


def test_s10_quarantined_files_not_written_and_listed(tmp_path):
    _, out, maps, summary = run_tree(tmp_path)
    assert summary.quarantined == 2
    assert summary.quarantine_reasons == {"burned_in_annotation": 1, "secondary_capture": 1}
    rows = read_csv(summary.quarantine_file)
    assert {r["reason"] for r in rows} == {"burned_in_annotation", "secondary_capture"}
    assert all(pydicom.dcmread(p).InstanceNumber < 9 for p in output_files(out))


def test_s11_s12_same_key_same_output_across_runs(tmp_path):
    inp = make_tree(tmp_path)
    maps = tmp_path / "maps"
    prof = make_profile("research")
    run(inp, tmp_path / "o1", maps, prof, log=lambda s: None)
    run(inp, tmp_path / "o2", maps, prof, log=lambda s: None)  # reuses the key file in maps
    assert (maps / KEY_FILE_NAME).exists()
    r1 = [p.relative_to(tmp_path / "o1") for p in output_files(tmp_path / "o1")]
    r2 = [p.relative_to(tmp_path / "o2") for p in output_files(tmp_path / "o2")]
    assert r1 == r2
    run(inp, tmp_path / "o3", tmp_path / "maps_other", prof, log=lambda s: None)  # new key -> new pseudonyms
    r3 = [p.relative_to(tmp_path / "o3") for p in output_files(tmp_path / "o3")]
    assert {p.parts[0] for p in r3}.isdisjoint({p.parts[0] for p in r1})


def test_legacy_ids_reproduce_v1_folder_names(tmp_path):
    import hashlib

    _, out, _, _ = run_tree(tmp_path, legacy_ids=True)
    expected = "ANON_" + hashlib.sha256(b"SYNTHPAT001").hexdigest()[:8].upper()
    assert expected in {p.relative_to(out).parts[0] for p in output_files(out)}


def test_mapping_inside_output_refused(tmp_path):
    inp = make_tree(tmp_path)
    with pytest.raises(UsageError):
        run(inp, tmp_path / "out", tmp_path / "out" / "maps", make_profile("research"), log=lambda s: None)
    with pytest.raises(UsageError):
        run(inp, inp / "out", tmp_path / "maps", make_profile("research"), log=lambda s: None)


def test_no_mapping_option(tmp_path):
    _, _, maps, summary = run_tree(tmp_path, write_mapping=False)
    assert summary.mapping_file is None and not list(maps.glob("_mapping_*"))


def test_corrupt_file_is_reported_not_written(tmp_path):
    inp = make_tree(tmp_path)
    bad = inp / "SYNTHPAT001" / "broken"
    bad.write_bytes(b"\x00" * 128 + b"DICM" + b"\xff" * 20)
    out = tmp_path / "out"
    summary = run(inp, out, tmp_path / "maps", make_profile("research"), log=lambda s: None)
    assert summary.saved == 4 and len(output_files(out)) == 4  # never written
    rows = {r["source"]: r for r in read_csv(summary.audit_file)}
    assert rows[str(Path("SYNTHPAT001") / "broken")]["status"] in ("ERROR", "QUARANTINED")


def test_s6_cli_profile_choice_is_effective():
    args = build_parser().parse_args(["i", "o"])
    assert args.profile == "research"
    assert build_parser().parse_args(["i", "o", "--profile", "basic"]).profile == "basic"


def test_cli_exit_codes(tmp_path):
    inp = make_tree(tmp_path)
    assert main([str(inp), str(tmp_path / "out"), "-m", str(tmp_path / "maps"), "--ignore-gooey"]) == 0
    assert main([str(inp), str(tmp_path / "out2"), "-m", str(tmp_path / "out2" / "m")]) == 2


def test_entry_script_runs_as_cli_without_gui_dependencies(tmp_path):
    inp = make_tree(tmp_path)
    env = dict(os.environ, PYTHONPATH=str(REPO))
    res = subprocess.run(
        [sys.executable, str(REPO / "anonymize_dicom.py"), str(inp), str(tmp_path / "out"), "-m", str(tmp_path / "m")],
        capture_output=True, text=True, env=env, cwd=tmp_path,
    )
    assert res.returncode == 0, res.stderr
    assert "Done: 4/6 files saved" in res.stdout
    assert "gooey" not in res.stderr.lower()


def test_files_without_patient_id_are_quarantined_not_merged(tmp_path):
    from .synthetic import mr_dataset, write

    inp = tmp_path / "in"
    for i in (1, 2):
        ds = mr_dataset(patient_id="", study_uid=f"1.2.826.0.1.3680043.10.998.{i}", series_uid=f"1.2.826.0.1.3680043.10.998.{i}.1")
        write(ds, inp / f"loose{i}")
    summary = run(inp, tmp_path / "out", tmp_path / "maps", make_profile("research"), log=lambda s: None)
    assert summary.saved == 0 and summary.quarantine_reasons == {"no_patient_id": 2}


def test_bad_key_file_is_a_usage_error(tmp_path):
    inp = make_tree(tmp_path)
    key = tmp_path / "key.txt"
    key.write_text("not-hex")
    assert main([str(inp), str(tmp_path / "out"), "-m", str(tmp_path / "maps"), "--key-file", str(key)]) == 2


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_new_key_file_is_owner_only(tmp_path):
    run_tree(tmp_path)
    assert ((tmp_path / "maps" / KEY_FILE_NAME).stat().st_mode & 0o077) == 0
