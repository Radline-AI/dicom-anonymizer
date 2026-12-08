"""PS3.15 Table E.1-1 coverage: every listed attribute is handled as the profile requires (diagnosis S1, S5, S7)."""

import copy
import re

import pytest
from pydicom.dataset import Dataset

from dicom_anonymizer.core import Pseudonymizer, anonymize_dataset, make_profile
from dicom_anonymizer.ps315_table import TABLE

from .synthetic import e11_dataset

KEY = b"k" * 32
SEX_AGE = {(0x0010, 0x0040), (0x0010, 0x1010)}
# D-009: source identifiers get a stable keyed pseudonym instead of being removed.
SOURCE_PSEUDONYMS = {
    (0x0008, 0x0080): "INST", (0x0008, 0x1040): "DEPT", (0x0008, 0x1010): "STN", (0x0018, 0x1000): "DEV",
}
# Rows whose Table E.1-1 action does not allow a dummy value (D): the pseudonym there is a deliberate deviation.
EXPECTED_DEVIATIONS = {(0x0008, 0x1040)}  # Institutional Department Name: X only (D-009, owner's word 2026-12-08)


def _has_synth(value) -> bool:
    if isinstance(value, Dataset):
        return any(_has_synth(e.value) for e in value.iterall())
    if isinstance(value, (list, tuple)) or hasattr(value, "__iter__") and not isinstance(value, (str, bytes)):
        return any(_has_synth(v) for v in value)
    if isinstance(value, bytes):
        return b"SYNTH" in value
    return "SYNTH" in str(value) or "12345678901" in str(value)


def outcome(orig, new) -> str:
    if new is None:
        return "removed"
    if orig.VR == "SQ":
        if len(new.value) == 0:
            return "empty"
        return "sq-dirty" if any(_has_synth(item) for item in new.value) else "sq-clean"
    if new.value in (None, "", b"") or new.VM == 0:
        return "empty"
    if new.value == orig.value:
        return "unchanged"
    return "changed-dirty" if _has_synth(new.value) else "changed"


ATOMIC = {"X": {"removed"}, "Z": {"empty"}, "D": {"changed", "sq-clean"}, "U": {"changed", "sq-clean", "empty"}}


def allowed(tag, profile) -> set[str]:
    _, basic, opts = TABLE[tag]
    ok = set()
    for letter in basic.replace("*", "").split("/"):
        ok |= ATOMIC[letter]
    if profile.keep_patient_chars and tag in SEX_AGE:
        ok |= {"unchanged", "changed", "removed"}  # invalid sex/age values are removed
    if profile.shift_dates and opts.get("modified_dates") == "C":
        ok |= {"changed", "empty", "sq-clean"}
    if profile.clean_descriptors and opts.get("clean_desc") == "C":
        ok |= {"changed", "empty", "removed", "sq-clean"}
    return ok


def coverage(profile_name: str):
    profile = make_profile(profile_name)
    ds, tags = e11_dataset()
    orig = copy.deepcopy(ds)
    anonymize_dataset(ds, "SYNTHPID001", Pseudonymizer(KEY), profile)
    failures, deviations = [], set()
    for tag in tags:
        got = outcome(orig[tag], ds.get(tag))
        if tag in ((0x0010, 0x0010), (0x0010, 0x0020)):  # Z/D: replaced by the pseudonym
            ok = got == "changed" and str(ds[tag].value).startswith("ANON_")
        elif tag in SOURCE_PSEUDONYMS:
            ok = got == "changed" and re.fullmatch(rf"{SOURCE_PSEUDONYMS[tag]}_[0-9A-F]{{10}}", str(ds[tag].value))
            if "D" not in TABLE[tag][1].split("/"):
                deviations.add(tag)
        else:
            ok = got in allowed(tag, profile)
        if not ok:
            failures.append((f"({tag[0]:04X},{tag[1]:04X})", TABLE[tag][0], TABLE[tag][1], got))
    return len(tags) - len(failures), len(tags), failures, deviations


@pytest.mark.parametrize("profile_name", ["basic", "research"])
def test_every_table_e11_attribute_is_handled(profile_name, record_property):
    ok, total, failures, deviations = coverage(profile_name)
    pct = 100.0 * ok / total
    record_property("ps315_coverage_pct", pct)
    print(f"\nPS3.15 E.1-1 coverage [{profile_name}]: {ok}/{total} = {pct:.1f}%")
    print("  deviations (D-009, keyed pseudonym where the table says X): "
          + ", ".join(f"({g:04X},{e:04X}) {TABLE[(g, e)][0]}" for g, e in sorted(deviations)))
    assert total > 550, "synthetic dataset should hold most Table E.1-1 attributes"
    assert not failures, failures[:20]
    assert deviations == EXPECTED_DEVIATIONS


def test_no_synthetic_identifier_survives_anywhere():
    ds, _ = e11_dataset()
    anonymize_dataset(ds, "SYNTHPID001", Pseudonymizer(KEY), make_profile("research"))
    leaks = sorted({f"{e.tag} {e.keyword}" for e in ds.iterall() if e.VR != "SQ" and _has_synth(e.value)})
    assert not leaks, leaks
