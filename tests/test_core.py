"""Single-dataset behaviour. Each test names the diagnosis item it guards (praca/diagnoza/dicom-anonymizer.md)."""

import copy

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
    for kw in ("InstitutionName", "InstitutionAddress", "StationName", "DeviceSerialNumber", "OperatorsName",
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
