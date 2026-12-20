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
from dicom_anonymizer.core import Pseudonymizer, make_profile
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
        assert "SYNTH" not in rel and "20240115" not in rel, rel  # "2024" alone can occur in a hash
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


# ── D-009 pkt 1: the anonymizer writes only to a new folder, never into existing data ────────────────────────────

RESEARCH = make_profile("research")


def quiet(*a, **kw):
    return run(*a, log=lambda s: None, **kw)


def tree_state(root: Path) -> dict:
    import hashlib

    return {
        str(p.relative_to(root)): (p.is_dir(), *(() if p.is_dir() else
                                                  (p.stat().st_size, p.stat().st_mtime_ns,
                                                   hashlib.sha256(p.read_bytes()).hexdigest())))
        for p in sorted(root.rglob("*"))
    }


def test_d009_nonempty_output_refused_nothing_written(tmp_path):
    inp = make_tree(tmp_path)
    out, maps = tmp_path / "out", tmp_path / "maps"
    out.mkdir()
    (out / ".DS_Store").write_bytes(b"x")  # a hidden file is enough to make it non-empty
    with pytest.raises(UsageError):
        quiet(inp, out, maps, RESEARCH)
    assert [p.name for p in out.iterdir()] == [".DS_Store"]
    assert not maps.exists()  # no key, no mapping
    empty = tmp_path / "empty"
    empty.mkdir()
    assert quiet(inp, empty, maps, RESEARCH).saved == 4  # an existing empty folder is fine


def test_d009_output_is_a_file_refused(tmp_path):
    inp = make_tree(tmp_path)
    target = tmp_path / "out.txt"
    target.write_text("x")
    with pytest.raises(UsageError):
        quiet(inp, target, tmp_path / "maps", RESEARCH)
    assert target.read_text() == "x"


def test_d009_mapping_or_key_inside_input_refused(tmp_path):
    inp = make_tree(tmp_path)
    before = tree_state(inp)
    cases = [(inp / "maps", None), (inp, None), (tmp_path / "maps", inp / "key.txt")]
    for i, (maps, key) in enumerate(cases):
        with pytest.raises(UsageError):
            quiet(inp, tmp_path / f"out{i}", maps, RESEARCH, key_file=key)
        assert not (tmp_path / f"out{i}").exists()  # refused before anything is created
    assert tree_state(inp) == before


def test_d009_input_tree_unchanged_after_run(tmp_path):
    # regression pin: already true before D-009, must stay true
    inp = make_tree(tmp_path)
    before = tree_state(inp)
    summary = quiet(inp, tmp_path / "out", tmp_path / "maps", RESEARCH)
    assert summary.saved == 4
    assert tree_state(inp) == before


def test_d009_cli_nonempty_output_exit_code_2(tmp_path):
    inp = make_tree(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.txt").write_text("x")
    assert main([str(inp), str(out), "-m", str(tmp_path / "maps")]) == 2
    assert [p.name for p in out.iterdir()] == ["old.txt"]


# ── D-009 pkt 2: source pseudonyms and their confidential mapping ────────────────────────────────────────────────


def test_d009_sources_mapping_file(tmp_path):
    from .synthetic import mr_dataset, write

    inp = make_tree(tmp_path)
    # a quarantined file from another hospital must not appear in the mapping
    write(mr_dataset(instance_number=20, BurnedInAnnotation="YES", InstitutionName="SYNTH QUARANTINED HOSPITAL"),
          inp / "SYNTHPAT001" / "q" / "IMGQ")
    out, maps = tmp_path / "out", tmp_path / "maps"
    quiet(inp, out, maps, RESEARCH)
    files = list(maps.glob("_sources_CONFIDENTIAL_*.csv"))
    assert len(files) == 1 and not list(out.rglob("_sources_*"))
    rows = read_csv(files[0])
    assert list(rows[0]) == ["Kind", "Scope", "Original", "Pseudonym"]
    keys = [(r["Kind"], r["Scope"], r["Original"]) for r in rows]
    assert len(keys) == len(set(keys)) == len({r["Pseudonym"] for r in rows})
    got = {(r["Kind"], r["Original"]): r for r in rows}
    assert set(got) == {("institution", "SYNTH HOSPITAL"), ("station", "SYNTHSTATION"), ("device", "SN-SYNTH-42")}
    assert got[("station", "SYNTHSTATION")]["Scope"] == "SYNTH HOSPITAL"
    assert got[("device", "SN-SYNTH-42")]["Scope"] == "ACMEVENDOR"
    inst = got[("institution", "SYNTH HOSPITAL")]["Pseudonym"]
    datasets = [pydicom.dcmread(p) for p in output_files(out)]
    assert {d.InstitutionName for d in datasets} == {inst}
    assert {d.StationName for d in datasets} == {got[("station", "SYNTHSTATION")]["Pseudonym"]}

    quiet(inp, tmp_path / "out2", maps, RESEARCH)  # second run, same key -> same pseudonyms
    assert {pydicom.dcmread(p).InstitutionName for p in output_files(tmp_path / "out2")} == {inst}
    quiet(inp, tmp_path / "out3", tmp_path / "maps3", RESEARCH, write_mapping=False)
    assert not list((tmp_path / "maps3").glob("_sources_*"))


# ── Review d009-zrodla (2026-12-08), D1–D4 and test gaps ─────────────────────────────────────────────────────────


def test_key_file_inside_output_refused(tmp_path):
    # D1: the key must never land in the folder that is handed over
    inp = make_tree(tmp_path)
    out = tmp_path / "out"
    for key in (out / "key.txt", out):
        with pytest.raises(UsageError):
            quiet(inp, out, tmp_path / "maps", RESEARCH, key_file=key)
        assert not out.exists()


def test_same_second_runs_keep_both_confidential_sets(tmp_path, monkeypatch):
    # D2: a second run finishing in the same second must not overwrite the first run's confidential files
    import dicom_anonymizer.process as process
    from datetime import datetime as real_datetime

    from .synthetic import mr_dataset, write

    class FrozenDatetime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            return real_datetime(2026, 12, 8, 12, 0, 0)

    monkeypatch.setattr(process, "datetime", FrozenDatetime)
    maps = tmp_path / "maps"
    a, b, c = (tmp_path / x / "in" for x in "abc")
    write(mr_dataset(InstitutionName="SYNTH HOSPITAL A"), a / "SYNTHPAT001" / "img1")
    write(mr_dataset(InstitutionName="SYNTH HOSPITAL B", patient_id="SYNTHPID002"), b / "SYNTHPAT002" / "img1")
    write(mr_dataset(InstitutionName="SYNTH HOSPITAL C", patient_id="SYNTHPID003"), c / "SYNTHPAT003" / "img1")
    summaries = [quiet(x, tmp_path / f"out_{x.parent.name}", maps, RESEARCH) for x in (a, b, c)]
    stamps = [s.mapping_file.name.removeprefix("_mapping_CONFIDENTIAL_").removesuffix(".csv") for s in summaries]
    assert stamps == ["20261208_120000", "20261208_120000_2", "20261208_120000_3"]
    for s, stamp in zip(summaries, stamps):  # one stamp for every confidential file of a run
        assert s.sources_file.name == f"_sources_CONFIDENTIAL_{stamp}.csv"
        assert s.audit_file.name == f"_audit_log_CONFIDENTIAL_{stamp}.csv"
    originals = {r["Original"] for f in maps.glob("_sources_CONFIDENTIAL_*.csv") for r in read_csv(f)}
    patients = {r["OriginalPatientID"] for f in maps.glob("_mapping_CONFIDENTIAL_*.csv") for r in read_csv(f)}
    assert originals >= {"SYNTH HOSPITAL A", "SYNTH HOSPITAL B", "SYNTH HOSPITAL C"}, originals
    assert patients == {"SYNTHPAT001", "SYNTHPAT002", "SYNTHPAT003"}, patients
    assert len(list(maps.glob("_audit_log_CONFIDENTIAL_*.csv"))) == 3


def test_cli_help_describes_d009_rules():
    # D3: the GUI shows only these texts
    helps = {a.dest: a.help or "" for a in build_parser()._actions}
    assert "input" in helps["mapping_dir"] and "output" in helps["mapping_dir"]
    assert "source" in helps["no_mapping"].lower()
    assert "outside the output and input" in helps["key_file"]
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    key_row = next(line for line in readme.splitlines() if line.startswith("| `--key-file"))
    assert "poza output i input" in key_row
    no_mapping_row = next(line for line in readme.splitlines() if line.startswith("| `--no-mapping`"))
    assert "źródeł" in no_mapping_row
    assert "napis producenta" in readme  # D4: a changed manufacturer/hospital string gives a new pseudonym


def test_error_file_adds_no_source_rows(tmp_path):
    # rows only from saved files, not from files that end with ERROR (here: output path collision)
    from .synthetic import mr_dataset, write

    inp = tmp_path / "in"
    same = dict(SOPInstanceUID="1.2.826.0.1.3680043.10.999.77")
    write(mr_dataset(InstitutionName="SYNTH HOSPITAL A", **same), inp / "SYNTHPAT001" / "a")
    write(mr_dataset(InstitutionName="SYNTH HOSPITAL B", **same), inp / "SYNTHPAT001" / "b")  # same target path
    summary = quiet(inp, tmp_path / "out", tmp_path / "maps", RESEARCH)
    assert summary.saved == 1 and summary.errors == 1
    got = {(r["Kind"], r["Original"]) for r in read_csv(summary.sources_file)}
    assert ("institution", "SYNTH HOSPITAL A") in got and ("institution", "SYNTH HOSPITAL B") not in got


def test_polish_mapping_dir_and_utf8_sources(tmp_path):
    from .synthetic import mr_dataset, write

    inp = tmp_path / "in"
    write(mr_dataset(SpecificCharacterSet="ISO_IR 192", InstitutionName="Synth Szpital Św. Łukasza",
                     InstitutionalDepartmentName="Pracownia Żółta"), inp / "SYNTHPAT001" / "img1")
    summary = quiet(inp, tmp_path / "out", tmp_path / "poufne_źródła_ąęłńóśżź", RESEARCH)
    got = {(r["Kind"], r["Scope"], r["Original"]) for r in read_csv(summary.sources_file)}
    assert ("institution", "", "SYNTH SZPITAL ŚW. ŁUKASZA") in got
    assert ("department", "SYNTH SZPITAL ŚW. ŁUKASZA", "PRACOWNIA ŻÓŁTA") in got


# -- review d009-uwagi: the key file is checked before anything is created; exclusive mode pinned --------------------


@pytest.mark.parametrize("content", ["OriginalPatientID,AnonymizedID\nSYNTHPAT001,ANON_1\n", "abcd\n", "", "zażółć\n"])
@pytest.mark.parametrize("default_place", [False, True])
def test_bad_key_file_refused_before_any_folder_is_created(tmp_path, capsys, content, default_place):
    # e.g. the mapping CSV picked by mistake in the GUI file chooser
    inp, out, maps = make_tree(tmp_path), tmp_path / "out", tmp_path / "maps"
    key = maps / KEY_FILE_NAME if default_place else tmp_path / "wrong_file.csv"
    key.parent.mkdir(exist_ok=True)
    key.write_text(content, encoding="utf-8")
    before = tree_state(tmp_path)
    args = [str(inp), str(out), "-m", str(maps)] + ([] if default_place else ["--key-file", str(key)])
    assert main(args) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: ") and len(err.splitlines()) == 1
    assert "SYNTHPAT001" not in err and "OriginalPatientID" not in err  # never echo the content
    assert not out.exists() and maps.exists() == default_place
    assert tree_state(tmp_path) == before


def test_key_file_that_is_a_folder_is_a_usage_error(tmp_path):
    inp, out, maps = make_tree(tmp_path), tmp_path / "out", tmp_path / "maps"
    folder = tmp_path / "keys"
    folder.mkdir()
    assert main([str(inp), str(out), "-m", str(maps), "--key-file", str(folder)]) == 2
    assert not out.exists() and not maps.exists() and not any(folder.iterdir())


def test_unreadable_key_file_is_a_usage_error(tmp_path, monkeypatch):
    inp, out, maps = make_tree(tmp_path), tmp_path / "out", tmp_path / "maps"
    key = tmp_path / "key.txt"
    key.write_text("ab" * 32 + "\n", encoding="ascii")
    real_read_text = Path.read_text

    def read_text(self, *a, **kw):
        if self.name == "key.txt":
            raise PermissionError(13, "Permission denied")
        return real_read_text(self, *a, **kw)

    monkeypatch.setattr(Path, "read_text", read_text)
    with pytest.raises(UsageError):
        quiet(inp, out, maps, RESEARCH, key_file=key)
    assert not out.exists() and not maps.exists()


def test_exclusive_open_never_overwrites_confidential_files(tmp_path, monkeypatch):
    # race: another run takes the same stamp after run_stamp() checked it -> an error, never an overwrite
    import dicom_anonymizer.process as process

    inp, maps = make_tree(tmp_path), tmp_path / "maps"
    maps.mkdir()
    monkeypatch.setattr(process, "run_stamp", lambda mdir: "20261208_120000")
    for i, kind in enumerate(process.CONFIDENTIAL_KINDS):
        old = maps / f"_{kind}_CONFIDENTIAL_20261208_120000.csv"
        old.write_text("OLD RUN\n", encoding="utf-8")
        with pytest.raises(FileExistsError):
            quiet(inp, tmp_path / f"out{i}", maps, RESEARCH)
        assert old.read_text(encoding="utf-8") == "OLD RUN\n", kind
        for f in maps.glob("_*_CONFIDENTIAL_*.csv"):
            f.unlink()


def test_same_second_no_mapping_runs_keep_both_audit_logs(tmp_path, monkeypatch):
    # with --no-mapping only the audit log carries the stamp
    import dicom_anonymizer.process as process
    from datetime import datetime as real_datetime

    from .synthetic import mr_dataset, write

    class FrozenDatetime(real_datetime):
        @classmethod
        def now(cls, tz=None):
            return real_datetime(2026, 12, 8, 12, 0, 0)

    monkeypatch.setattr(process, "datetime", FrozenDatetime)
    maps = tmp_path / "maps"
    a, b = tmp_path / "a" / "in", tmp_path / "b" / "in"
    write(mr_dataset(), a / "SYNTHPAT001" / "img1")
    write(mr_dataset(patient_id="SYNTHPID002"), b / "SYNTHPAT002" / "img1")
    s1 = quiet(a, tmp_path / "out_a", maps, RESEARCH, write_mapping=False)
    s2 = quiet(b, tmp_path / "out_b", maps, RESEARCH, write_mapping=False)
    assert s1.audit_file.name == "_audit_log_CONFIDENTIAL_20261208_120000.csv"
    assert s2.audit_file.name == "_audit_log_CONFIDENTIAL_20261208_120000_2.csv"
    assert "SYNTHPAT001" in s1.audit_file.read_text(encoding="utf-8")
    assert "SYNTHPAT002" in s2.audit_file.read_text(encoding="utf-8")


# -- review plik-klucza: a file where a folder is needed; valid explicit key and non-ASCII wrong key pinned ----------


@pytest.mark.parametrize("out_arg, maps_arg, key_arg", [
    ("out", "file.txt", None),
    ("out", "file.txt/sub", None),
    ("out", "file.txt", "keys/key.txt"),  # only the mapping folder check refuses this one
    ("out", "maps", "file.txt/key.txt"),
    ("out", "maps", "file.txt/sub/key.txt"),
    ("file.txt/sub", "maps", None),
    ("file.txt", "maps", None),  # refused before this change as well
])
def test_file_in_the_way_of_a_folder_refused_before_anything_is_created(tmp_path, capsys, out_arg, maps_arg, key_arg):
    # e.g. -m completed by the shell to a file name
    inp, blocker = make_tree(tmp_path), tmp_path / "file.txt"
    blocker.write_text("x", encoding="utf-8")
    before = tree_state(tmp_path)
    args = [str(inp), str(tmp_path / out_arg), "-m", str(tmp_path / maps_arg)]
    assert main(args + (["--key-file", str(tmp_path / key_arg)] if key_arg else [])) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: ") and len(err.splitlines()) == 1
    assert err.rstrip().endswith(str(blocker.resolve()))  # names the file in the way, not only the path the user gave
    assert tree_state(tmp_path) == before


@pytest.mark.skipif(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="POSIX permissions")
@pytest.mark.parametrize("maps_arg, key_arg", [
    ("locked/sub", None),  # a default key exists there
    ("locked/new", None),
    ("maps", "locked/sub/key.txt"),
])
def test_folder_without_access_is_a_usage_error(tmp_path, capsys, maps_arg, key_arg):
    inp, locked = make_tree(tmp_path), tmp_path / "locked"
    (locked / "sub").mkdir(parents=True)
    for name in (KEY_FILE_NAME, "key.txt"):
        (locked / "sub" / name).write_text("ab" * 32 + "\n", encoding="ascii")
    before = tree_state(tmp_path)
    args = [str(inp), str(tmp_path / "out"), "-m", str(tmp_path / maps_arg)]
    locked.chmod(0)
    try:
        code = main(args + (["--key-file", str(tmp_path / key_arg)] if key_arg else []))
    finally:
        locked.chmod(0o700)
    err = capsys.readouterr().err
    assert code == 2 and err.startswith("ERROR: ") and len(err.splitlines()) == 1
    assert tree_state(tmp_path) == before


@pytest.mark.parametrize("out_arg, maps_arg, key_arg", [
    ("out", "maps", "maps"),
    ("out", "new/maps", "new"),
    ("new/out", "maps", "new"),
    ("out", "maps", "out"),  # refused before this change as well
])
def test_key_file_path_that_is_to_become_a_folder_refused(tmp_path, capsys, out_arg, maps_arg, key_arg):
    # --key-file taken for a folder: the run would create that folder itself and then fail to create the key
    inp = make_tree(tmp_path)
    before = tree_state(tmp_path)
    args = [str(inp), str(tmp_path / out_arg), "-m", str(tmp_path / maps_arg), "--key-file", str(tmp_path / key_arg)]
    assert main(args) == 2
    err = capsys.readouterr().err
    assert err.startswith("ERROR: ") and len(err.splitlines()) == 1
    assert tree_state(tmp_path) == before


def test_missing_nested_folders_are_created(tmp_path):
    inp, out, maps = make_tree(tmp_path), tmp_path / "a" / "b" / "out", tmp_path / "c" / "d" / "maps"
    key = tmp_path / "e" / "f" / "key.txt"
    assert main([str(inp), str(out), "-m", str(maps), "--key-file", str(key)]) == 0
    assert len(output_files(out)) == 4 and key.is_file() and not (maps / KEY_FILE_NAME).exists()


def test_non_ascii_mapping_as_key_never_echoed(tmp_path, capsys):
    # repr(UnicodeDecodeError) quotes the whole file, so the message may carry only the exception type
    key = tmp_path / "wrong.csv"
    key.write_text("OriginalPatientID,AnonymizedID\nSYNTHPAT001 ŻÓŁĆ,ANON_1\n", encoding="utf-8")
    args = [str(make_tree(tmp_path)), str(tmp_path / "out"), "-m", str(tmp_path / "maps"), "--key-file", str(key)]
    assert main(args) == 2
    streams = capsys.readouterr()
    for text in (streams.out, streams.err):
        assert "SYNTHPAT001" not in text and "OriginalPatientID" not in text


def test_explicit_key_file_is_used_and_unchanged(tmp_path):
    inp, maps, key = make_tree(tmp_path), tmp_path / "maps", tmp_path / "keys" / "key.txt"
    key.parent.mkdir()
    key.write_text("ab" * 32 + "\n", encoding="ascii")
    before = tree_state(key.parent)
    assert main([str(inp), str(tmp_path / "out"), "-m", str(maps), "--key-file", str(key)]) == 0
    assert tree_state(key.parent) == before and not (maps / KEY_FILE_NAME).exists()
    got = {r["OriginalPatientID"]: r["AnonymizedID"] for r in read_csv(next(maps.glob("_mapping_CONFIDENTIAL_*.csv")))}
    assert got["SYNTHPAT001"] == Pseudonymizer(bytes.fromhex("ab" * 32), prefix="ANON").patient_id("SYNTHPAT001")


# -- review folder-plik-poprawki: no write access is found before the run, not after every file is saved -------------

NO_POSIX_RIGHTS = os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0)


@pytest.mark.skipif(NO_POSIX_RIGHTS, reason="POSIX permissions")
@pytest.mark.parametrize("mode", [0o555, 0o000], ids=oct)  # read only; no rights at all
@pytest.mark.parametrize("locked_arg, with_key", [("maps", True), ("maps", False), ("out", True), ("keys", False)])
def test_folder_without_write_access_refused_before_the_run(tmp_path, capsys, locked_arg, with_key, mode):
    inp, key, locked = make_tree(tmp_path), tmp_path / "keys" / "key.txt", tmp_path / locked_arg
    key.parent.mkdir()
    if with_key:
        key.write_text("ab" * 32 + "\n", encoding="ascii")
    locked.mkdir(exist_ok=True)
    before = tree_state(tmp_path)
    locked.chmod(mode)
    try:
        code = main([str(inp), str(tmp_path / "out"), "-m", str(tmp_path / "maps"), "--key-file", str(key)])
    finally:
        locked.chmod(0o700)
    err = capsys.readouterr().err
    assert code == 2 and err.startswith("ERROR: ") and len(err.splitlines()) == 1
    assert str(locked) in err
    assert tree_state(tmp_path) == before


def test_write_test_failure_is_a_usage_error(tmp_path, monkeypatch):
    # the same on every system: creating a file in the mapping folder fails
    inp, out, maps = make_tree(tmp_path), tmp_path / "out", tmp_path / "maps"
    maps.mkdir()
    (maps / KEY_FILE_NAME).write_text("ab" * 32 + "\n", encoding="ascii")
    before, real_open = tree_state(tmp_path), os.open

    def os_open(path, *a, **kw):
        if Path(path).parent == maps.resolve():
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **kw)

    monkeypatch.setattr(os, "open", os_open)
    with pytest.raises(UsageError):
        quiet(inp, out, maps, RESEARCH)
    assert tree_state(tmp_path) == before


def test_unreadable_output_folder_is_a_usage_error(tmp_path, monkeypatch):
    # the same on every system: listing the existing output folder fails
    inp, out = make_tree(tmp_path), tmp_path / "out"
    out.mkdir()
    before, real_iterdir = tree_state(tmp_path), Path.iterdir

    def iterdir(self):
        if self == out.resolve():
            raise PermissionError(13, "Permission denied")
        return real_iterdir(self)

    with monkeypatch.context() as m:
        m.setattr(Path, "iterdir", iterdir)
        with pytest.raises(UsageError):
            quiet(inp, out, tmp_path / "maps", RESEARCH)
    assert tree_state(tmp_path) == before


@pytest.mark.parametrize("locked_arg", ["out", "maps", "keys"])
def test_folder_without_delete_right_still_works(tmp_path, monkeypatch, locked_arg):
    # e.g. NTFS "Write" without "Modify": the program itself never deletes anything, so the run must go on
    inp, locked, messages = make_tree(tmp_path), (tmp_path / locked_arg).resolve(), []
    locked.mkdir()
    deny_delete(monkeypatch, locked)
    summary = run(inp, tmp_path / "out", tmp_path / "maps", RESEARCH, key_file=tmp_path / "keys" / "key.txt",
                  log=messages.append)
    assert summary.saved == 4 and summary.mapping_file.exists()
    left = [p for p in locked.iterdir() if p.name.startswith("_write_test_")]
    assert len(left) == 1 and left[0].stat().st_size == 0
    assert any(str(left[0]) in m for m in messages)  # the user is told which file to remove


def deny_delete(monkeypatch, folder: Path) -> None:
    real_unlink = Path.unlink

    def unlink(self, *a, **kw):
        if self.parent == folder:
            raise PermissionError(13, "Permission denied")
        return real_unlink(self, *a, **kw)

    monkeypatch.setattr(Path, "unlink", unlink)


def test_default_key_place_is_write_tested_once(tmp_path, monkeypatch):
    inp, maps = make_tree(tmp_path), (tmp_path / "maps").resolve()
    maps.mkdir()
    deny_delete(monkeypatch, maps)
    assert main([str(inp), str(tmp_path / "out"), "-m", str(maps)]) == 0
    assert len([p for p in maps.iterdir() if p.name.startswith("_write_test_")]) == 1


@pytest.mark.parametrize("locked_arg", ["maps", "keys"])
def test_refusal_leaves_no_write_test_file_in_the_output_folder(tmp_path, monkeypatch, locked_arg):
    # a file left there would make the corrected second run fail with "output folder must be new or empty"
    inp, out, locked = make_tree(tmp_path), (tmp_path / "out").resolve(), (tmp_path / locked_arg).resolve()
    out.mkdir()
    locked.mkdir()
    deny_delete(monkeypatch, out)
    real_open = os.open

    def os_open(path, *a, **kw):
        if Path(path).parent == locked:
            raise PermissionError(13, "Permission denied")
        return real_open(path, *a, **kw)

    args = [str(inp), str(out), "-m", str(tmp_path / "maps"), "--key-file", str(tmp_path / "keys" / "key.txt")]
    with monkeypatch.context() as m:
        m.setattr(os, "open", os_open)
        assert main(args) == 2
    assert not any(out.iterdir())
    assert main(args) == 0  # rights fixed, same command


@pytest.mark.parametrize("out_arg, maps_arg, key_arg", [
    ("out", "in/maps", "key.txt"),
    ("out", "in", "key.txt"),
    ("out", "maps", "in/key.txt"),
    ("in/out", "maps", "key.txt"),
])
def test_write_test_never_touches_the_input_folder(tmp_path, monkeypatch, out_arg, maps_arg, key_arg):
    inp = make_tree(tmp_path)
    for folder in (out_arg, maps_arg):
        (tmp_path / folder).mkdir(exist_ok=True)
    opened, real_open = [], os.open
    monkeypatch.setattr(os, "open", lambda path, *a, **kw: opened.append(Path(path)) or real_open(path, *a, **kw))
    with pytest.raises(UsageError):
        quiet(inp, tmp_path / out_arg, tmp_path / maps_arg, RESEARCH, key_file=tmp_path / key_arg)
    assert not [p for p in opened if p.name.startswith("_write_test_")]  # refused before any write test


def test_write_test_leaves_no_file(tmp_path):
    inp, out, maps, keys = make_tree(tmp_path), tmp_path / "out", tmp_path / "maps", tmp_path / "keys"
    for folder in (out, maps, keys):
        folder.mkdir()
    summary = quiet(inp, out, maps, RESEARCH, key_file=keys / "key.txt")
    assert [p.name for p in keys.iterdir()] == ["key.txt"]
    assert all("_CONFIDENTIAL_" in p.name for p in maps.iterdir())
    assert len(output_files(out)) == summary.saved == 4


@pytest.mark.skipif(NO_POSIX_RIGHTS, reason="POSIX permissions")
def test_existing_key_in_read_only_folder_still_works(tmp_path):
    inp, key = make_tree(tmp_path), tmp_path / "keys" / "key.txt"
    key.parent.mkdir()
    key.write_text("ab" * 32 + "\n", encoding="ascii")
    key.parent.chmod(0o555)
    try:
        code = main([str(inp), str(tmp_path / "out"), "-m", str(tmp_path / "maps"), "--key-file", str(key)])
    finally:
        key.parent.chmod(0o700)
    assert code == 0 and len(output_files(tmp_path / "out")) == 4
