"""Batch processing: walk an input folder, de-identify every DICOM file, write outputs and confidential logs."""

from __future__ import annotations

import csv
import hashlib
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable

import pydicom

from .core import Pseudonymizer, Profile, anonymize_dataset, quarantine_reason, rebuild_file_meta

KEY_FILE_NAME = "_anonymizer_KEY_CONFIDENTIAL.txt"


class UsageError(Exception):
    """Invalid arguments or folder layout; nothing was written."""


@dataclass
class Summary:
    found: int = 0
    saved: int = 0
    quarantined: int = 0
    errors: int = 0
    patients: int = 0
    mapping_file: Path | None = None
    sources_file: Path | None = None
    audit_file: Path | None = None
    quarantine_file: Path | None = None
    quarantine_reasons: dict[str, int] = field(default_factory=dict)


def is_dicom_file(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            f.seek(128)
            return f.read(4) == b"DICM"
    except OSError:
        return False


def find_dicoms(root: Path) -> list[Path]:
    """All files under ``root`` with the DICM preamble, sorted for a deterministic order."""
    return sorted(p for p in root.rglob("*") if p.is_file() and is_dicom_file(p))


def load_key(key_file: Path) -> bytes | None:
    """Key from an existing file, or None if there is no such file yet. Writes nothing. Errors never quote the
    content: the user may have picked a patient mapping by mistake."""
    try:
        if not key_file.exists():
            return None
        if not key_file.is_file():
            raise UsageError(f"key file path is not a file: {key_file}")
        key = bytes.fromhex(key_file.read_text(encoding="ascii").strip())
    except OSError as e:
        raise UsageError(f"key file {key_file} cannot be read: {type(e).__name__}") from None
    except ValueError as e:  # includes UnicodeDecodeError
        raise UsageError(f"key file {key_file} is not a hex key: {type(e).__name__}") from None
    if len(key) < 16:
        raise UsageError(f"key file {key_file} is too short")
    return key


def create_key(key_file: Path, log: Callable[[str], None]) -> bytes:
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # owner-only where the OS supports it
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
    log(f"Created new key: {key_file}  (CONFIDENTIAL — keep it to get the same pseudonyms next time)")
    return key


CONFIDENTIAL_KINDS = ("mapping", "sources", "audit_log", "quarantine_review")


def run_stamp(mdir: Path) -> str:
    """Stamp shared by all confidential files of one run: date and time, then _2, _3 ... if a run that finished
    in the same second already used it. The files are also opened in exclusive mode, so nothing is overwritten."""
    base = datetime.now().strftime("%Y%m%d_%H%M%S")
    stamp, n = base, 1
    while any((mdir / f"_{kind}_CONFIDENTIAL_{stamp}.csv").exists() for kind in CONFIDENTIAL_KINDS):
        n += 1
        stamp = f"{base}_{n}"
    return stamp


def _inside(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _check_folder(folder: Path, what: str) -> None:
    """Refuse a folder that cannot be created because a file stands in its place or in place of a parent folder.
    Looks at the nearest existing path: the OS error for creating ``file/sub`` differs between Windows and Linux."""
    try:
        nearest = next((p for p in (folder, *folder.parents) if p.exists()), None)
    except OSError as e:
        raise UsageError(f"{what} {folder} cannot be accessed: {type(e).__name__}") from None
    if nearest is not None and not nearest.is_dir():
        raise UsageError(f"{what} cannot be created or used, a file is in the way: {nearest}")


def _check_writable(folder: Path, what: str, log: Callable[[str], None]) -> None:
    """Create and remove an empty file in an existing folder, so that missing rights are found before the run and
    not after it, when the mapping can no longer be saved. No ``tempfile``: on Windows it may retry instead of failing.
    A folder where files can be created but not deleted is good enough: the run itself deletes nothing."""
    if not folder.exists():
        return
    probe = folder / f"_write_test_{secrets.token_hex(8)}"
    try:
        os.close(os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError as e:
        raise UsageError(f"{what} {folder} is not writable: {type(e).__name__}") from None
    try:
        probe.unlink()
    except OSError as e:
        log(f"Empty write test file could not be removed ({type(e).__name__}), you can delete it: {probe}")


def _short(uid: str, n: int) -> str:
    return hashlib.sha256(str(uid).encode()).hexdigest()[:n]


def _int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def output_relpath(ds: pydicom.Dataset, anon_id: str) -> Path:
    """Output path built only from de-identified values — no input file or folder names survive."""
    study = _short(ds.get("StudyInstanceUID", "none"), 8)
    series = f"{_int(ds.get('SeriesNumber')):04d}_{_short(ds.get('SeriesInstanceUID', 'none'), 6)}"
    inst = f"{_int(ds.get('InstanceNumber')):05d}_{_short(ds.get('SOPInstanceUID', 'none'), 8)}.dcm"
    return Path(anon_id) / f"study_{study}" / f"series_{series}" / inst


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(
    input_dir: str | Path,
    output_dir: str | Path,
    mapping_dir: str | Path | None,
    profile: Profile,
    prefix: str = "ANON",
    key_file: str | Path | None = None,
    legacy_ids: bool = False,
    patient_id_source: str = "folder",
    allow_secondary: bool = False,
    write_mapping: bool = True,
    log: Callable[[str], None] = print,
) -> Summary:
    """De-identify every DICOM file under ``input_dir`` into ``output_dir``.

    Confidential files (key, mapping CSVs, audit log, quarantine list) go to ``mapping_dir``
    (default: parent of ``output_dir``), which must not be inside ``output_dir``.

    Existing data is never written to (D-009): ``output_dir`` must be new or empty, and neither the mapping
    folder nor the key file may lie inside ``input_dir``. All checks, including reading an existing key file, run
    before anything is written, except for an empty write test file, removed at once.
    """
    inp = Path(input_dir).resolve()
    out = Path(output_dir).resolve()
    mdir = Path(mapping_dir).resolve() if mapping_dir else out.parent
    kfile = Path(key_file).resolve() if key_file else mdir / KEY_FILE_NAME
    if not inp.is_dir():
        raise UsageError(f"input folder does not exist: {inp}")
    if _inside(out, inp) or _inside(inp, out):
        raise UsageError("input and output folders must not contain each other")
    _check_folder(out, "output folder")
    _check_folder(mdir, "mapping folder")
    _check_folder(kfile.parent, "folder of the key file")
    try:
        out_in_use = out.exists() and any(out.iterdir())
    except OSError as e:
        raise UsageError(f"output folder {out} cannot be accessed: {type(e).__name__}") from None
    if out_in_use:
        raise UsageError(f"output folder must be new or empty (existing files are never overwritten): {out}")
    if _inside(mdir, out) or _inside(kfile, out):
        raise UsageError("mapping folder and key file must be outside the output folder (re-identification key)")
    if _inside(mdir, kfile) or _inside(out, kfile):
        raise UsageError(f"key file must be a file, not the mapping or output folder or a folder above them: {kfile}")
    if _inside(mdir, inp) or _inside(kfile, inp):
        raise UsageError("mapping folder and key file must be outside the input folder (input is never written to)")
    if patient_id_source not in ("folder", "tag"):
        raise UsageError(f"unknown patient id source: {patient_id_source}")
    if not prefix or not prefix.replace("_", "").replace("-", "").isalnum():
        raise UsageError("prefix must be alphanumeric (with _ or -)")
    key = load_key(kfile)
    _check_writable(mdir, "mapping folder", log)
    if key is None and kfile.parent != mdir:  # an existing key may be on a read-only medium
        _check_writable(kfile.parent, "folder of the key file", log)
    _check_writable(out, "output folder", log)  # last: a test file that stays there would block the next run

    out.mkdir(parents=True, exist_ok=True)
    mdir.mkdir(parents=True, exist_ok=True)
    if key is None:
        key = create_key(kfile, log)
    pseudo = Pseudonymizer(key, prefix=prefix, legacy_ids=legacy_ids)

    log(f"Input:   {inp}")
    log(f"Output:  {out}")
    log(f"Mapping: {mdir}")
    log(f"Profile: {profile.method_text()}")
    log(f"IDs:     {'legacy SHA-256 (v1-compatible)' if legacy_ids else 'keyed HMAC-SHA256'}")
    log("Searching for DICOM files...")
    files = find_dicoms(inp)
    summary = Summary(found=len(files))
    if not files:
        log("No DICOM files found.")
        return summary
    log(f"Found {len(files)} files.")

    patients: dict[str, dict] = {}
    sources: set[tuple[str, str, str, str]] = set()  # from saved files only
    audit: list[dict] = []
    quarantine: list[dict] = []
    written: dict[Path, str] = {}

    for i, path in enumerate(files, 1):
        rel = path.relative_to(inp)
        row = {"source": str(rel), "anon_id": "", "output": "", "hash_in": "", "hash_out": "", "status": "", "detail": ""}
        try:
            row["hash_in"] = sha256_file(path)
            ds = pydicom.dcmread(path)
            if patient_id_source == "folder" and len(rel.parts) > 1:
                pid = rel.parts[0]
            else:
                pid = str(ds.get("PatientID", "") or "").strip()
            anon_id = pseudo.patient_id(pid) if pid else ""
            row["anon_id"] = anon_id
            reason = quarantine_reason(ds, allow_secondary=allow_secondary) or ("" if pid else "no_patient_id")
            if reason:
                row.update(status="QUARANTINED", detail=reason)
                quarantine.append({"source": str(rel), "reason": reason})
                summary.quarantined += 1
                summary.quarantine_reasons[reason] = summary.quarantine_reasons.get(reason, 0) + 1
            else:
                if pid not in patients:
                    patients[pid] = {"anon_id": anon_id, "shift": pseudo.date_shift(pid) if profile.shift_dates else ""}
                file_sources: set[tuple[str, str, str, str]] = set()
                anonymize_dataset(ds, pid, pseudo, profile, sources=file_sources)
                rebuild_file_meta(ds)
                target_rel = output_relpath(ds, anon_id)
                if target_rel in written and written[target_rel] != row["hash_in"]:
                    raise RuntimeError(f"output collision with {written[target_rel]}")
                target = out / target_rel
                target.parent.mkdir(parents=True, exist_ok=True)
                ds.save_as(target, enforce_file_format=True)
                written[target_rel] = row["hash_in"]
                row.update(output=str(target_rel), hash_out=sha256_file(target), status="OK")
                summary.saved += 1
                sources |= file_sources
        except Exception as e:  # one bad file must not stop the batch; it is reported, never written
            row.update(status="ERROR", detail=f"{type(e).__name__}: {e}")
            summary.errors += 1
            log(f"ERROR: file {i}: {type(e).__name__}")
        audit.append(row)
        log(f"Processing file {i}/{len(files)} ({int(i / len(files) * 100)}%)")

    summary.patients = len(patients)
    ts = run_stamp(mdir)
    if write_mapping:
        summary.mapping_file = mdir / f"_mapping_CONFIDENTIAL_{ts}.csv"
        with open(summary.mapping_file, "x", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["OriginalPatientID", "AnonymizedID", "DateShiftDays", "IdScheme"])
            for pid, d in patients.items():
                w.writerow([pid, d["anon_id"], d["shift"], "legacy-sha256" if legacy_ids else "hmac-sha256"])
        # D-009: which pseudonym is which hospital / department / station / device (normalized originals)
        summary.sources_file = mdir / f"_sources_CONFIDENTIAL_{ts}.csv"
        with open(summary.sources_file, "x", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["Kind", "Scope", "Original", "Pseudonym"])
            w.writerows(sorted(sources))
    summary.audit_file = mdir / f"_audit_log_CONFIDENTIAL_{ts}.csv"
    with open(summary.audit_file, "x", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(audit[0].keys()))
        w.writeheader()
        w.writerows(audit)
    if quarantine:
        summary.quarantine_file = mdir / f"_quarantine_review_CONFIDENTIAL_{ts}.csv"
        with open(summary.quarantine_file, "x", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["source", "reason"])
            w.writeheader()
            w.writerows(quarantine)

    log("")
    log(f"Done: {summary.saved}/{summary.found} files saved, {summary.patients} patients.")
    if summary.quarantined:
        log(f"Not saved, manual review needed: {summary.quarantined} files {summary.quarantine_reasons}")
    if summary.errors:
        log(f"Errors: {summary.errors} files (see audit log)")
    if summary.mapping_file:
        log(f"Patient mapping: {summary.mapping_file}")
    if summary.sources_file:
        log(f"Source mapping:  {summary.sources_file}")
    log(f"Audit log:       {summary.audit_file}")
    log("CONFIDENTIAL files above (and the key) — never share them together with the anonymized data.")
    return summary
