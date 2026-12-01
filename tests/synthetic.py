"""Synthetic DICOM builders for tests. All names and identifiers are invented (marker: SYNTH)."""

from __future__ import annotations

from pathlib import Path

from pydicom.datadict import dictionary_VR
from pydicom.dataset import Dataset, FileMetaDataset
from pydicom.uid import ExplicitVRLittleEndian, MRImageStorage, SecondaryCaptureImageStorage, generate_uid

from dicom_anonymizer.ps315_table import TABLE

PHI_TEXT = "SYNTHSURNAME DR SYNTHDOCTOR 12345678901"


def mr_dataset(
    patient_name: str = "SYNTHSURNAME^ANNA",
    patient_id: str = "SYNTHPID001",
    study_uid: str = "1.2.826.0.1.3680043.10.999.1",
    series_uid: str = "1.2.826.0.1.3680043.10.999.1.1",
    series_number: int = 3,
    instance_number: int = 1,
    **extra,
) -> Dataset:
    ds = Dataset()
    ds.SOPClassUID = MRImageStorage
    ds.SOPInstanceUID = generate_uid()
    ds.Modality = "MR"
    ds.PatientName = patient_name
    ds.PatientID = patient_id
    ds.PatientBirthDate = "19800310"
    ds.PatientSex = "F"
    ds.PatientAddress = "SYNTH STREET 1"
    ds.OtherPatientIDs = "SYNTHOTHER"
    ds.StudyDate = "20240115"
    ds.SeriesDate = "20240115"
    ds.AcquisitionDateTime = "20240115101530.123"
    ds.StudyTime = "101530"
    ds.InstanceCreationDate = "20240116"
    ds.InstanceCreationTime = "080000"
    ds.InstitutionName = "SYNTH HOSPITAL"
    ds.InstitutionAddress = "SYNTH CITY"
    ds.StationName = "SYNTHSTATION"
    ds.DeviceSerialNumber = "SN-SYNTH-42"
    ds.AccessionNumber = "ACC-SYNTH-77"
    ds.StudyID = "SYNTHSTUDY9"
    ds.ReferringPhysicianName = "SYNTHREF^DOC"
    ds.OperatorsName = "SYNTHOP^TECH"
    ds.StudyDescription = "MR KNEE " + PHI_TEXT
    ds.SeriesDescription = "PD SAG FS SYNTHSURNAME"
    ds.ProtocolName = "T1 COR 3D DR SYNTHDOCTOR"
    ds.ImageComments = "patient SYNTHSURNAME called"
    ds.Manufacturer = "ACMEVENDOR"
    ds.ManufacturerModelName = "Acme 3T"
    ds.MagneticFieldStrength = 3
    ds.StudyInstanceUID = study_uid
    ds.SeriesInstanceUID = series_uid
    ds.FrameOfReferenceUID = study_uid + ".9"
    ds.SeriesNumber = series_number
    ds.InstanceNumber = instance_number
    ds.ScanningSequence = "SE"
    ds.RepetitionTime = 3000
    ds.EchoTime = 30
    ds.SliceThickness = 3
    ds.SpacingBetweenSlices = 3.3
    ds.PixelSpacing = [0.5, 0.5]
    ds.ImageOrientationPatient = [0, 1, 0, 0, 0, -1]
    ds.ImagePositionPatient = [float(instance_number) * 3.3, -100.0, 100.0]
    ds.SliceLocation = float(instance_number) * 3.3
    ds.Rows = ds.Columns = 8
    ds.BitsAllocated = 16
    ds.BitsStored = 12
    ds.HighBit = 11
    ds.PixelRepresentation = 0
    ds.SamplesPerPixel = 1
    ds.PhotometricInterpretation = "MONOCHROME2"
    ds.PixelData = b"".join(((i * instance_number) % 4096).to_bytes(2, "little") for i in range(64))

    ref = Dataset()
    ref.ReferencedSOPClassUID = MRImageStorage
    ref.ReferencedSOPInstanceUID = study_uid + ".555"
    ds.ReferencedStudySequence = [ref]
    req = Dataset()
    req.RequestedProcedureDescription = "SYNTH REQUEST " + PHI_TEXT
    req.RequestedProcedureID = "SYNTHREQ1"
    req.ScheduledProcedureStepID = "SYNTHSPS1"
    ds.RequestAttributesSequence = [req]
    blk = ds.private_block(0x0029, "SYNTH VENDOR", create=True)
    blk.add_new(0x10, "LO", "PRIVATE SYNTHSURNAME")
    blk_nested = ref.private_block(0x0029, "SYNTH VENDOR", create=True)
    blk_nested.add_new(0x10, "LO", "NESTED SYNTHSURNAME")
    ds.add_new(0x60000010, "US", 8)  # overlay group
    ds.add_new(0x60003000, "OW", b"\x00" * 8)

    for k, v in extra.items():
        setattr(ds, k, v)
    meta = FileMetaDataset()
    meta.MediaStorageSOPClassUID = ds.SOPClassUID
    meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
    meta.TransferSyntaxUID = ExplicitVRLittleEndian
    meta.SourceApplicationEntityTitle = "SYNTHHOSPAE"
    ds.file_meta = meta
    return ds


def secondary_capture(**kw) -> Dataset:
    ds = mr_dataset(**kw)
    ds.SOPClassUID = SecondaryCaptureImageStorage
    ds.file_meta.MediaStorageSOPClassUID = SecondaryCaptureImageStorage
    ds.Modality = "OT"
    return ds


def write(ds: Dataset, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    ds.save_as(path, enforce_file_format=True)
    return path


_VALUES = {
    "PN": "SYNTHSURNAME^GIVEN", "LO": "SYNTH LO " + PHI_TEXT[:40], "SH": "SYNTHSH", "LT": "SYNTH LT " + PHI_TEXT,
    "ST": "SYNTH ST " + PHI_TEXT, "UT": "SYNTH UT " + PHI_TEXT, "UC": "SYNTHUC", "UR": "http://synth.example/x",
    "DA": "20200115", "TM": "101530", "DT": "20200115101530", "AS": "045Y", "CS": "SYNTHCS", "AE": "SYNTHAE",
    "US": 7, "SS": 7, "UL": 7, "SL": 7, "UV": 7, "SV": 7, "FD": 1.5, "FL": 1.5, "DS": "1.5", "IS": "7",
    "OB": b"SYNTHOB\x00", "OW": b"SY\x00\x00", "UN": b"SYNTHUN\x00", "OF": b"\x00" * 4, "OD": b"\x00" * 8,
    "OL": b"\x00" * 4, "OV": b"\x00" * 8, "AT": 0x00100010,
}


def e11_dataset() -> tuple[Dataset, dict[tuple[int, int], str]]:
    """One dataset holding every Table E.1-1 attribute pydicom knows (except group 0002). Returns (ds, tag->VR)."""
    ds = mr_dataset()
    tags = {}
    for tag in TABLE:
        if tag[0] in (0x0000, 0x0002):
            continue
        try:
            vr = dictionary_VR(tag).split(" or ")[0]
        except KeyError:
            continue
        if vr == "SQ":
            item = Dataset()
            item.PatientName = "SYNTHINNER^X"
            item.CodeMeaning = "SYNTH INNER " + PHI_TEXT
            item.ReferencedSOPInstanceUID = generate_uid()
            ds.add_new(tag, "SQ", [item])
        elif vr in _VALUES:
            value = _VALUES[vr]
            if vr == "UI":
                value = generate_uid()
            ds.add_new(tag, vr, value)
        elif vr == "UI":
            ds.add_new(tag, vr, generate_uid())
        else:
            continue
        tags[tag] = vr
    return ds, tags


def make_tree(root: Path) -> Path:
    """Hospital-like export under root/in: patient folder, study folder and file names carrying a name and a date.

    6 DICOM files (4 anonymizable, 1 burned-in, 1 secondary capture) for 2 patients + 1 non-DICOM file.
    """
    inp = Path(root) / "in"
    study = inp / "SYNTHPAT001" / "SYNTHSURNAME_20240115" / "series1"
    for i in (1, 2, 3):
        write(mr_dataset(instance_number=i), study / f"SYNTHSURNAME_IMG{i}.dcm")
    write(mr_dataset(instance_number=9, BurnedInAnnotation="YES"), study / "IMG9")
    write(secondary_capture(instance_number=10), study / "SCREEN")
    write(
        mr_dataset(patient_id="SYNTHLOOSE7", study_uid="1.2.826.0.1.3680043.10.999.2",
                   series_uid="1.2.826.0.1.3680043.10.999.2.1"),
        inp / "LOOSE_SYNTHNOWAK.dcm",
    )
    (inp / "notes_SYNTHSURNAME.txt").write_text("not dicom")
    return inp
