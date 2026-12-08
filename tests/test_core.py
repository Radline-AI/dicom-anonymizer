"""Single-dataset behaviour. Each test names the diagnosis item it guards (praca/diagnoza/dicom-anonymizer.md)."""

import copy
import re
import unicodedata

import pytest
from pydicom.tag import Tag
from pydicom.uid import MRImageStorage

from dicom_anonymizer.core import (
    Pseudonymizer,
    anonymize_dataset,
    best_age,
    make_profile,
    quarantine_reason,
    rebuild_file_meta,
)
from dicom_anonymizer.text import scrub_text

from .synthetic import mr_dataset, secondary_capture

KEY = bytes(range(32))
RESEARCH = make_profile("research")
BASIC = make_profile("basic")


def anon(ds, profile=RESEARCH, pid="SYNTHPID001", key=KEY, **kw):
    return anonymize_dataset(ds, pid, Pseudonymizer(key, **kw), profile)


def test_s1_listed_tags_are_actually_removed():
    ds = anon(mr_dataset())
    # Institution Name, Station Name, Device Serial Number: keyed pseudonyms since D-009 (test_d009_*)
    for kw in ("InstitutionAddress", "OperatorsName",
               "ReferringPhysicianName", "PatientBirthDate", "PatientAddress", "OtherPatientIDs"):
        assert ds.get(kw) in (None, ""), kw  # X (removed) or Z (zero length)
    assert ds.AccessionNumber in ("", None) and ds.StudyID in ("", None)


def test_s1_dates_shifted_by_the_mapped_offset_and_times_zeroed():
    pseudo = Pseudonymizer(KEY)
    shift = pseudo.date_shift("SYNTHPID001")
    ds = anonymize_dataset(mr_dataset(), "SYNTHPID001", pseudo, RESEARCH)
    from datetime import datetime, timedelta

    expected = (datetime(2024, 1, 15) + timedelta(days=shift)).strftime("%Y%m%d")
    assert shift != 0
    assert ds.StudyDate == expected and ds.SeriesDate == expected
    assert ds.AcquisitionDateTime == expected  # DT: date shifted, time dropped
    assert ds.StudyTime == "000000" and ds.InstanceCreationTime == "000000"
    assert ds.LongitudinalTemporalInformationModified == "MODIFIED"


def test_dates_removed_mode():
    ds = anon(mr_dataset(), make_profile("research", dates="remove"))
    assert ds.StudyDate in ("", None)
    assert ds.get("InstanceCreationDate") in (None, "", "19000101")  # X/D: removed or dummy
    assert ds.LongitudinalTemporalInformationModified == "REMOVED"


def test_s2_sop_class_and_class_uids_preserved():
    from pydicom.dataset import Dataset

    ds = mr_dataset()
    ref = Dataset()
    ref.ReferencedSOPClassUID = MRImageStorage
    ref.ReferencedSOPInstanceUID = "1.2.826.0.1.3680043.10.999.7"
    ds.ReferencedImageSequence = [ref]  # X/Z/U*: kept, instance UIDs replaced
    anon(ds)
    assert ds.SOPClassUID == MRImageStorage
    assert ds.ReferencedImageSequence[0].ReferencedSOPClassUID == MRImageStorage
    assert ds.ReferencedImageSequence[0].ReferencedSOPInstanceUID != "1.2.826.0.1.3680043.10.999.7"


def test_s3_file_meta_rebuilt_without_original_uid_or_ae():
    ds = mr_dataset()
    original_sop = ds.SOPInstanceUID
    anon(ds)
    rebuild_file_meta(ds)
    assert ds.file_meta.MediaStorageSOPInstanceUID == ds.SOPInstanceUID != original_sop
    assert ds.file_meta.MediaStorageSOPClassUID == MRImageStorage
    assert "SourceApplicationEntityTitle" not in ds.file_meta


def test_s4_s12_uids_remapped_consistently_and_deterministically():
    a = anon(mr_dataset(instance_number=1))
    b = anon(mr_dataset(instance_number=2))
    orig = mr_dataset()
    assert a.StudyInstanceUID == b.StudyInstanceUID != orig.StudyInstanceUID
    assert a.FrameOfReferenceUID == b.FrameOfReferenceUID != orig.FrameOfReferenceUID
    assert a.SOPInstanceUID != b.SOPInstanceUID
    assert a.StudyInstanceUID.startswith("2.25.")
    other_key = anon(mr_dataset(), key=b"z" * 32)
    assert other_key.StudyInstanceUID != a.StudyInstanceUID


def test_s5_listed_sequences_removed_and_nested_private_tags_gone():
    ds = anon(mr_dataset(), BASIC)
    assert "RequestAttributesSequence" not in ds
    assert not any(e.tag.is_private for e in ds.iterall())
    assert not any(0x6000 <= e.tag.group <= 0x60FF for e in ds.iterall())


def test_s7_descriptions_cleaned_in_research_and_removed_in_basic():
    r = anon(mr_dataset())
    assert r.SeriesDescription == "PD SAG FS"
    assert r.ProtocolName == "T1 COR 3D"
    assert "SYNTH" not in str(r.StudyDescription) and "12345678901" not in str(r.StudyDescription)
    assert "ImageComments" not in r or "SYNTH" not in str(r.ImageComments)
    b = anon(mr_dataset(), BASIC)
    assert "SeriesDescription" not in b and "StudyDescription" not in b


@pytest.mark.parametrize(
    "text,expected",
    [
        ("PD SAG FS DR KOWALSKI", "PD SAG FS"),
        ("t2_tse_cor 3mm", "T2 TSE COR 3MM"),
        ("knee 85010112345", "KNEE"),  # PESEL-like number dropped
        ("MARIAN", ""),
        ("", ""),
    ],
)
def test_s7_scrub_text_whitelist(text, expected):
    assert scrub_text(text) == expected


def test_s9_deidentification_method_declared():
    ds = anon(mr_dataset())
    assert ds.PatientIdentityRemoved == "YES"
    assert len(ds.DeidentificationMethod) <= 64
    codes = {item.CodeValue for item in ds.DeidentificationMethodCodeSequence}
    assert codes == {"113100", "113105", "113107", "113108"}
    assert {i.CodeValue for i in anon(mr_dataset(), BASIC).DeidentificationMethodCodeSequence} == {"113100"}


def test_s10_burned_in_flag_is_not_invented():
    ds = anon(mr_dataset())
    assert "BurnedInAnnotation" not in ds


def test_s10_quarantine_rules():
    assert quarantine_reason(mr_dataset()) is None
    assert quarantine_reason(mr_dataset(BurnedInAnnotation="YES")) == "burned_in_annotation"
    assert quarantine_reason(secondary_capture()) == "secondary_capture"
    assert quarantine_reason(secondary_capture(), allow_secondary=True) is None
    sr = mr_dataset()
    sr.Modality = "SR"
    assert quarantine_reason(sr) == "non_image_object"
    nopix = mr_dataset()
    del nopix.PixelData
    assert quarantine_reason(nopix) == "no_pixel_data"


def test_s11_pseudonyms_are_keyed():
    a = Pseudonymizer(KEY).patient_id("SYNTHPID001")
    b = Pseudonymizer(b"y" * 32).patient_id("SYNTHPID001")
    assert a != b and a.startswith("ANON_") and len(a) == len("ANON_") + 10
    assert Pseudonymizer(KEY).date_shift("SYNTHPID001") == Pseudonymizer(KEY).date_shift("SYNTHPID001")


def test_s11_legacy_ids_match_v1():
    import hashlib

    p = Pseudonymizer(KEY, legacy_ids=True)
    h = hashlib.sha256(b"PAT001").hexdigest()
    assert p.patient_id("PAT001") == f"ANON_{h[:8].upper()}"
    assert p.date_shift("PAT001") == (int(h[:8], 16) % 7300) - 3650


def test_patient_name_id_sex_age():
    ds = anon(mr_dataset())
    assert ds.PatientName == ds.PatientID and str(ds.PatientID).startswith("ANON_")
    assert ds.PatientSex == "F" and ds.PatientAge == "043Y"
    b = anon(mr_dataset(), BASIC)
    assert b.get("PatientSex") in ("", None) and b.get("PatientAge") in ("", None)


def test_age_clamped_at_90():
    assert best_age(mr_dataset(PatientBirthDate="19200101")) == "090Y"
    assert best_age(mr_dataset(PatientAge="095Y")) == "090Y"


def test_unlisted_acquisition_parameters_kept():
    orig = mr_dataset()
    ds = anon(copy.deepcopy(orig))
    for kw in ("Manufacturer", "ManufacturerModelName", "MagneticFieldStrength", "RepetitionTime", "EchoTime",
               "PixelSpacing", "SliceThickness", "ImageOrientationPatient", "ImagePositionPatient", "SeriesNumber",
               "InstanceNumber", "ScanningSequence", "Rows", "Columns"):
        assert ds[kw].value == orig[kw].value, kw
    assert ds.PixelData == orig.PixelData


def test_tag_lookup_uses_tag_objects():
    # regression for S1: pydicom Tag objects must match the table (dict keyed by tuples)
    from dicom_anonymizer.ps315_table import TABLE

    t = Tag(0x0008, 0x0080)
    assert (t.group, t.element) in TABLE


# ── regressions from the independent review (2026-12-01) ──


def test_unlisted_instance_uids_remapped_well_known_kept():
    ds = mr_dataset()
    own = ds.SOPInstanceUID
    ds.add_new(0x00081167, "UI", own)  # Multi-frame Source SOP Instance UID (not in Table E.1-1)
    ds.add_new(0x00209312, "UI", "1.2.826.0.1.3680043.10.999.77")  # Volume Frame of Reference UID
    anon(ds)
    assert ds[0x00081167].value == ds.SOPInstanceUID != own
    assert ds[0x00209312].value != "1.2.826.0.1.3680043.10.999.77"
    assert ds.SOPClassUID == MRImageStorage


def test_nested_patient_age_and_sex_not_kept():
    from pydicom.dataset import Dataset

    ds = mr_dataset()
    item = Dataset()
    item.PatientAge = "099Y"
    item.PatientSex = "X"
    ds.ReferencedImageSequence = [item]
    anon(ds)
    nested = ds.ReferencedImageSequence[0]
    assert nested.get("PatientAge") in (None, "") and nested.get("PatientSex") in (None, "")


def test_unknown_vr_elements_removed():
    ds = mr_dataset()
    ds.add_new(0x00230010, "UN", b"SYNTHSURNAME")  # even group, unknown to the dictionary
    anon(ds)
    assert 0x00230010 not in ds


def test_preamble_cleared():
    ds = mr_dataset()
    ds.preamble = b"SYNTHSURNAME".ljust(128, b"\x00")
    rebuild_file_meta(anon(ds))
    assert ds.preamble == b"\x00" * 128


@pytest.mark.parametrize("profile_name,dates", [("research", None), ("basic", None), ("research", "remove")])
def test_gate_contract_with_knee_measurement(profile_name, dates):
    # knee-measurement's data gate accepts a file only if both hold (see its tests/test_data_gate.py)
    ds = anon(mr_dataset(), make_profile(profile_name, dates))
    assert ds.PatientIdentityRemoved == "YES"
    assert "dicom-anonymizer 2." in ds.DeidentificationMethod


# ── D-009: hospital, department, station and device under a stable keyed pseudonym ──────────────────────────────

SOURCE_FORMAT = {
    "InstitutionName": r"INST_[0-9A-F]{10}",
    "InstitutionalDepartmentName": r"DEPT_[0-9A-F]{10}",
    "StationName": r"STN_[0-9A-F]{10}",
    "DeviceSerialNumber": r"DEV_[0-9A-F]{10}",
}


def with_dept(**kw):
    return mr_dataset(InstitutionalDepartmentName="SYNTH RTG", **kw)


def test_d009_source_pseudonyms_consistent_and_keyed():
    a = anon(with_dept())
    b = anon(with_dept(patient_id="SYNTHPID002", instance_number=2), pid="SYNTHPID002")  # other patient, same site
    other_key = anon(with_dept(), key=b"y" * 32)
    for kw, fmt in SOURCE_FORMAT.items():
        assert re.fullmatch(fmt, str(a.get(kw))), (kw, a.get(kw))
        assert a.get(kw) == b.get(kw), kw
        assert a.get(kw) != other_key.get(kw), kw
    assert anon(with_dept(InstitutionName="SYNTH OTHER HOSPITAL")).InstitutionName != a.InstitutionName


def test_d009_source_pseudonym_scope():
    h1 = anon(with_dept(InstitutionName="SYNTH HOSPITAL A", StationName="SYNTHMR1"))
    h2 = anon(with_dept(InstitutionName="SYNTH HOSPITAL B", StationName="SYNTHMR1"))
    assert h1.InstitutionalDepartmentName != h2.InstitutionalDepartmentName  # same department name, other hospital
    assert h1.StationName != h2.StationName
    m1 = anon(mr_dataset(Manufacturer="ACMEVENDOR", DeviceSerialNumber="SN-SYNTH-1"))
    m2 = anon(mr_dataset(Manufacturer="OTHERVENDOR", DeviceSerialNumber="SN-SYNTH-1"))
    assert m1.DeviceSerialNumber != m2.DeviceSerialNumber  # same serial, other manufacturer
    assert m1.Manufacturer == "ACMEVENDOR"  # not in Table E.1-1: kept


def test_d009_source_pseudonym_normalization():
    nfc = "SYNTH SZPITAL ŚW. ŁUKASZA"
    nfd = unicodedata.normalize("NFD", nfc)
    assert nfd != nfc
    ref = anon(with_dept(InstitutionName=nfc))
    for variant in (nfd, "  synth szpital  św. łukasza ", "Synth Szpital Św. Łukasza"):
        got = anon(with_dept(InstitutionName=variant))
        assert got.InstitutionName == ref.InstitutionName, variant
        assert got.InstitutionalDepartmentName == ref.InstitutionalDepartmentName, variant  # scope normalized too


@pytest.mark.parametrize("profile,legacy", [(RESEARCH, False), (BASIC, False), (RESEARCH, True)])
def test_d009_source_pseudonyms_nested_both_profiles_and_legacy(profile, legacy):
    from pydicom.dataset import Dataset

    ref = anon(with_dept())
    ds = with_dept()
    item = Dataset()
    item.ReferencedSOPClassUID = MRImageStorage
    item.ReferencedSOPInstanceUID = "1.2.826.0.1.3680043.10.999.8"
    item.InstitutionName = "SYNTH HOSPITAL"
    item.StationName = "SYNTHSTATION"
    ds.ReferencedImageSequence = [item]  # X/Z/U*: kept, items de-identified
    out = anon(ds, profile, legacy_ids=legacy)
    for kw, fmt in SOURCE_FORMAT.items():
        assert re.fullmatch(fmt, str(out.get(kw))), (kw, out.get(kw))
        assert out.get(kw) == ref.get(kw), kw  # independent of profile and of --legacy-ids (always keyed)
    nested = out.ReferencedImageSequence[0]
    assert nested.InstitutionName == ref.InstitutionName and nested.StationName == ref.StationName


def test_d009_missing_or_empty_source_unchanged():
    ds = mr_dataset(InstitutionName="")
    del ds.StationName
    out = anon(ds)
    assert "StationName" not in out and "InstitutionalDepartmentName" not in out
    assert out.InstitutionName in ("", None)
    a, b = with_dept(), with_dept()  # department without an institution: empty scope, pseudonym still stable
    del a.InstitutionName, b.InstitutionName
    a, b = anon(a), anon(b)
    assert re.fullmatch(SOURCE_FORMAT["InstitutionalDepartmentName"], str(a.get("InstitutionalDepartmentName")))
    assert a.InstitutionalDepartmentName == b.InstitutionalDepartmentName


def test_d009_method_text_declares_source_pseudonyms():
    from dicom_anonymizer import __version__

    assert tuple(int(x) for x in __version__.split(".")[:2]) >= (2, 1)
    for prof in (RESEARCH, BASIC, make_profile("research", "remove")):
        text = anon(mr_dataset(), prof).DeidentificationMethod
        assert "+SP" in text.split(";")[0] and len(text) <= 64, text
        assert text.endswith(f"dicom-anonymizer {__version__}"), text


@pytest.mark.parametrize("kw", ["InstitutionalDepartmentName", "DeviceSerialNumber"])
def test_d009_nested_department_and_device(kw):
    from pydicom.dataset import Dataset

    ds = with_dept()
    item = Dataset()
    item.ReferencedSOPClassUID = MRImageStorage
    item.ReferencedSOPInstanceUID = "1.2.826.0.1.3680043.10.999.8"
    setattr(item, kw, ds.get(kw))
    ds.ReferencedImageSequence = [item]
    out = anon(ds)
    assert re.fullmatch(SOURCE_FORMAT[kw], str(out.get(kw))), out.get(kw)
    assert out.ReferencedImageSequence[0].get(kw) == out.get(kw)
