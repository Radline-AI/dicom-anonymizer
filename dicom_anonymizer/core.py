"""De-identification of a single DICOM dataset per DICOM PS3.15 Annex E (Table E.1-1).

No GUI imports here: this module is importable and testable on any platform.

Profiles
--------
basic     Basic Application Level Confidentiality Profile only.
research  Basic Profile + Retain Patient Characteristics (sex and age only)
          + Retain Longitudinal Temporal Information with Modified Dates (per-patient date shift)
          + Clean Descriptors (whitelist scrub of free-text descriptions).

Action resolution for an attribute listed in Table E.1-1: an enabled option's action (K / C) wins
over the Basic Profile action. Compound Basic Profile actions are resolved conservatively:
X/Z -> Z, X/D -> D, X/Z/D -> Z, Z/D -> Z, X/Z/U* -> U (UI) or Z (other VRs).

Source pseudonyms (D-009, both profiles): Institution Name, Institutional Department Name, Station Name and
Device Serial Number are replaced by a stable keyed pseudonym (INST_/DEPT_/STN_/DEV_ + 10 hex of HMAC-SHA256 with
the pseudonymization key), so data from the same hospital or device can be grouped without revealing its name.
Department and station are scoped by the hospital, the serial number by the manufacturer. Table E.1-1 allows a
dummy value (D) for three of them; Institutional Department Name is X only, so its pseudonym is a deliberate,
documented deviation (owner's word 2026-12-08). DeidentificationMethod carries "+SP".

Safety nets for attributes NOT listed in Table E.1-1:
  - all private (odd group) attributes, curves (50xx) and overlays (60xx) removed;
  - every remaining attribute of group 0010 removed;
  - every remaining PN removed, and every element of unknown VR (UN: not in the data dictionary);
  - every remaining UI remapped, except standard-defined UIDs (SOP classes, transfer syntaxes, coding schemes);
  - every remaining DA/DT shifted (or removed) and TM zeroed, like listed dates;
  - inside a listed sequence (any action other than K/X/Z) unlisted free text (LO/LT/SH/ST/UC/UT) is scrubbed
    with the Clean Descriptors whitelist — items of e.g. Content or Graphic Annotation sequences carry free text.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timedelta

import pydicom
from pydicom.dataset import Dataset
from pydicom.sequence import Sequence
from pydicom.tag import Tag

from . import __version__
from .ps315_table import TABLE
from .text import scrub_text

PATIENT_NAME = Tag(0x0010, 0x0010)
PATIENT_ID = Tag(0x0010, 0x0020)
PATIENT_SEX = Tag(0x0010, 0x0040)
PATIENT_AGE = Tag(0x0010, 0x1010)
PATIENT_CHARS_KEPT = {PATIENT_SEX, PATIENT_AGE}

# D-009: tag -> (pseudonym prefix, kind). Kind names the scope and the row in _sources_CONFIDENTIAL_*.csv.
SOURCE_PSEUDONYMS = {
    Tag(0x0008, 0x0080): ("INST", "institution"),  # Institution Name, Table E.1-1: X/Z/D
    Tag(0x0008, 0x1040): ("DEPT", "department"),  # Institutional Department Name, X: deviation (D-009)
    Tag(0x0008, 0x1010): ("STN", "station"),  # Station Name, X/Z/D
    Tag(0x0018, 0x1000): ("DEV", "device"),  # Device Serial Number, X/Z/D
}
_SOURCE_SCOPE = {"institution": None, "department": "InstitutionName", "station": "InstitutionName",
                 "device": "Manufacturer"}

STRING_VRS = {"AE", "AS", "CS", "DA", "DS", "DT", "IS", "LO", "LT", "PN", "SH", "ST", "TM", "UC", "UI", "UR", "UT"}
TEXT_VRS = {"LO", "LT", "SH", "ST", "UC", "UT"}

_COMPOUND = {"X/Z": "Z", "X/D": "D", "X/Z/D": "Z", "Z/D": "Z", "X/Z/U*": "U"}

_DUMMY = {
    "PN": "ANONYMIZED", "LO": "ANONYMIZED", "LT": "ANONYMIZED", "ST": "ANONYMIZED", "UT": "ANONYMIZED",
    "UC": "ANONYMIZED", "SH": "ANON", "CS": "ANON", "AE": "ANON", "DA": "19000101", "TM": "000000",
    "DT": "19000101000000", "AS": "000Y", "DS": "0", "IS": "0",
    "US": 0, "SS": 0, "UL": 0, "SL": 0, "UV": 0, "SV": 0, "FL": 0.0, "FD": 0.0, "AT": 0,
    "UR": "ANONYMIZED", "OB": b"\x00\x00", "OW": b"\x00\x00", "UN": b"\x00\x00",
    "OF": b"\x00" * 4, "OL": b"\x00" * 4, "OD": b"\x00" * 8, "OV": b"\x00" * 8,
}

# CID 7050 De-identification Method codes.
CODE_BASIC = ("113100", "Basic Application Confidentiality Profile")
CODE_CLEAN_DESC = ("113105", "Clean Descriptors Option")
CODE_MOD_DATES = ("113107", "Retain Longitudinal Temporal Information Modified Dates Option")
CODE_PAT_CHARS = ("113108", "Retain Patient Characteristics Option")

DATE_SHIFT_RANGE_DAYS = 3650  # shift in [-3650, +3650] days (about +/- 10 years)
_DATE_MIN = datetime(1900, 1, 1)


@dataclass(frozen=True)
class Profile:
    name: str
    keep_patient_chars: bool
    shift_dates: bool
    clean_descriptors: bool

    def codes(self) -> list[tuple[str, str]]:
        codes = [CODE_BASIC]
        if self.clean_descriptors:
            codes.append(CODE_CLEAN_DESC)
        if self.shift_dates:
            codes.append(CODE_MOD_DATES)
        if self.keep_patient_chars:
            codes.append(CODE_PAT_CHARS)
        return codes

    def method_text(self) -> str:
        opts = [s for s, on in (("CD", self.clean_descriptors), ("MD", self.shift_dates), ("PC", self.keep_patient_chars)) if on]
        opts.append("SP")  # source pseudonyms (D-009), every profile
        text = "PS3.15 Basic Profile" + ("+" + "+".join(opts) if opts else "") + f"; dicom-anonymizer {__version__}"
        return text[:64]  # VR LO limit


def make_profile(name: str, dates: str | None = None) -> Profile:
    """Build a profile by name; ``dates`` ('shift' | 'remove') overrides the profile default."""
    if name == "research":
        shift = True
        chars, clean = True, True
    elif name == "basic":
        shift = False
        chars, clean = False, False
    else:
        raise ValueError(f"unknown profile: {name}")
    if dates is not None:
        if dates not in ("shift", "remove"):
            raise ValueError(f"unknown dates mode: {dates}")
        shift = dates == "shift"
    return Profile(name, chars, shift, clean)


class Pseudonymizer:
    """Keyed, deterministic pseudonyms: patient IDs, date shifts and UIDs.

    With the same key the same input always gives the same output, across runs and machines,
    so batches anonymized separately stay consistent. Without the key the pseudonyms cannot be
    linked back to the original IDs (HMAC-SHA256).

    ``legacy_ids=True`` reproduces the v1 scheme (unkeyed SHA-256 of the original ID) for patient IDs
    and date shifts, so re-anonymized data matches folders created by v1. UIDs are always keyed.
    """

    def __init__(self, key: bytes, prefix: str = "ANON", legacy_ids: bool = False):
        if len(key) < 16:
            raise ValueError("key must be at least 16 bytes")
        self.key = key
        self.prefix = prefix
        self.legacy_ids = legacy_ids
        self._uid_cache: dict[str, str] = {}

    def _mac(self, purpose: str, value: str) -> str:
        return hmac.new(self.key, f"{purpose}:{value}".encode(), hashlib.sha256).hexdigest()

    def patient_id(self, original_id: str) -> str:
        if self.legacy_ids:
            h = hashlib.sha256(str(original_id).encode()).hexdigest()[:8].upper()
        else:
            h = self._mac("patient", str(original_id))[:10].upper()
        return f"{self.prefix}_{h}"

    def date_shift(self, original_id: str) -> int:
        span = 2 * DATE_SHIFT_RANGE_DAYS
        if self.legacy_ids:  # exactly as v1 (may be 0 for ~1/7300 patients — kept for compatibility)
            seed = int(hashlib.sha256(str(original_id).encode()).hexdigest()[:8], 16)
            return (seed % span) - DATE_SHIFT_RANGE_DAYS
        seed = int(self._mac("dateshift", str(original_id))[:12], 16)
        shift = (seed % (span + 1)) - DATE_SHIFT_RANGE_DAYS
        return shift or 1  # never a zero shift

    def uid(self, original_uid: str) -> str:
        original_uid = str(original_uid).strip()
        if original_uid not in self._uid_cache:
            # '2.25.<128-bit integer>' (UUID-derived UID form, PS3.5 B.2), integer taken from the keyed MAC:
            # deterministic for the key, unlinkable to the original without it.
            self._uid_cache[original_uid] = "2.25." + str(int(self._mac("uid", original_uid)[:32], 16))
        return self._uid_cache[original_uid]

    def source(self, prefix: str, kind: str, value: str, scope: str = "") -> str:
        """Stable keyed pseudonym of a source identifier (D-009); ``value`` and ``scope`` already normalized.

        Always keyed, also with ``legacy_ids`` (v1 had no equivalent). The scope is length-prefixed so that
        (scope, value) pairs cannot collide by shifting a separator.
        """
        return f"{prefix}_{self._mac('source:' + kind, f'{len(scope)}:{scope}|{value}')[:10].upper()}"


def normalize_source(value) -> str:
    """Unicode NFC, outer spaces stripped, inner runs of spaces collapsed, upper case ('' for None)."""
    if value is None:
        return ""
    return " ".join(unicodedata.normalize("NFC", str(value)).split()).upper()


# ── date / age helpers ───────────────────────────────────────────────────────


def parse_da(value) -> datetime | None:
    try:
        return datetime.strptime(str(value).strip().replace("-", "")[:8], "%Y%m%d")
    except (ValueError, TypeError):
        return None


def shift_da(value, days: int) -> str:
    """Shift a DA value; returns '' when it cannot be parsed (fail closed)."""
    dt = parse_da(value)
    if dt is None:
        return ""
    return max(dt + timedelta(days=days), _DATE_MIN).strftime("%Y%m%d")


def shift_dt(value, days: int) -> str:
    """Shift the date part of a DT value and drop the time part."""
    return shift_da(str(value)[:8], days)


def calculate_age(birth_val, study_val) -> str | None:
    birth, study = parse_da(birth_val), parse_da(study_val)
    if not birth or not study or study < birth:
        return None
    years = study.year - birth.year - (1 if (study.month, study.day) < (birth.month, birth.day) else 0)
    if years >= 90:
        return "090Y"
    if years >= 1:
        return f"{years:03d}Y"
    months = (study.year - birth.year) * 12 + (study.month - birth.month) - (1 if study.day < birth.day else 0)
    if months >= 1:
        return f"{months:03d}M"
    return f"{(study - birth).days:03d}D"


_AS = re.compile(r"^(\d{3})([DWMY])$")


def best_age(ds: Dataset) -> str | None:
    """PatientAge if valid (clamped to 090Y for >= 90 years), else computed from birth and study dates."""
    existing = str(ds.get("PatientAge", "") or "").strip().upper()
    m = _AS.match(existing)
    if m:
        if m.group(2) == "Y" and int(m.group(1)) >= 90:
            return "090Y"
        return existing
    return calculate_age(ds.get("PatientBirthDate", ""), ds.get("StudyDate", "") or ds.get("SeriesDate", ""))


def best_sex(ds: Dataset) -> str | None:
    val = str(ds.get("PatientSex", "") or "").strip().upper()
    return val if val in ("M", "F", "O") else None


# ── de-identification ─────────────────────────────────────────────────────────


def _is_repeating_graphics(group: int) -> bool:
    return group % 2 == 0 and (0x5000 <= group <= 0x50FF or 0x6000 <= group <= 0x60FF)


class _Walker:
    def __init__(self, pseudo: Pseudonymizer, profile: Profile, date_shift: int, scopes: dict[str, str] | None = None):
        self.pseudo = pseudo
        self.profile = profile
        self.date_shift = date_shift
        self.scopes = scopes or {}  # kind -> normalized top-level scope value (hospital / manufacturer)
        self.sources: set[tuple[str, str, str, str]] = set()  # (kind, scope, original, pseudonym) used here

    def resolve(self, tag: Tag, top_level: bool = True) -> str | None:
        if tag in SOURCE_PSEUDONYMS:
            return "P_SOURCE"
        entry = TABLE.get((tag.group, tag.element))
        if entry is None:
            return None
        _, basic, options = entry
        if self.profile.keep_patient_chars and tag in PATIENT_CHARS_KEPT and top_level:
            return "K"  # top-level values are re-validated in anonymize_dataset; nested copies follow the Basic Profile
        if self.profile.shift_dates and options.get("modified_dates") == "C":
            return "C_DATES"
        if self.profile.clean_descriptors and options.get("clean_desc") == "C":
            return "C_DESC"
        return _COMPOUND.get(basic, basic)

    def walk(self, ds: Dataset, in_listed_sq: bool = False, depth: int = 0) -> None:
        to_delete = []
        for elem in list(ds):
            tag = elem.tag
            if tag.is_private or _is_repeating_graphics(tag.group):
                to_delete.append(tag)
                continue
            action = self.resolve(tag, top_level=depth == 0)
            if action is None:
                action = self.safety_net(elem, in_listed_sq)
            if self.apply(ds, elem, action, in_listed_sq, depth):
                to_delete.append(tag)
        for tag in to_delete:
            del ds[tag]

    def safety_net(self, elem, in_listed_sq: bool) -> str:
        if elem.tag.group == 0x0010 or elem.VR in ("PN", "UN"):
            return "X"  # UN: not in the data dictionary, content unknown -> remove
        if elem.VR in ("DA", "DT", "TM"):
            return "C_DATES" if self.profile.shift_dates else "Z"
        if elem.VR == "UI":
            return "U_UNLISTED"  # instance-like UIDs remapped, standard-defined ones kept (see _remap_uid)
        if in_listed_sq and elem.VR in TEXT_VRS:
            return "C_DESC"
        return "K"

    def _remap_uid(self, elem, listed: bool = True) -> None:
        """Listed (Table E.1-1 U/D) UIDs are always replaced; unlisted ones only if not standard-defined."""
        if not elem.value:
            return
        vals = list(elem.value) if elem.VM > 1 else [elem.value]
        keep_all = not listed and elem.keyword.endswith(("ClassUID", "SyntaxUID", "SchemeUID", "CreatorUID"))
        new = [str(v) if keep_all or (not listed and is_well_known_uid(v)) else self.pseudo.uid(str(v)) for v in vals]
        elem.value = new if elem.VM > 1 else new[0]

    def apply(self, ds: Dataset, elem, action: str, in_listed_sq: bool = False, depth: int = 0) -> bool:
        """Apply an action in place. Returns True if the element must be deleted."""
        vr = elem.VR
        if action == "X":
            return True
        if vr == "SQ":
            if action == "Z":
                elem.value = Sequence([])
            else:  # K, D, U, C_*: keep the sequence, de-identify its items with the same rules
                listed = in_listed_sq or action != "K"
                for item in elem.value:
                    self.walk(item, listed, depth + 1)
            return False
        if action == "K":
            return False
        if action == "Z":
            elem.value = None
        elif action in ("D", "U") and vr == "UI":
            self._remap_uid(elem)
        elif action == "U_UNLISTED":
            self._remap_uid(elem, listed=False)
        elif action == "D":
            elem.value = _DUMMY.get(vr)
        elif action == "U":
            elem.value = None
        elif action == "C_DATES":
            elem.value = self._date_value(elem)
        elif action == "C_DESC":
            if vr in TEXT_VRS:
                vals = elem.value if elem.VM > 1 else [elem.value]
                cleaned = [scrub_text(str(v)) for v in vals if v is not None]
                elem.value = "\\".join(c for c in cleaned if c) or None
            else:
                return True  # non-text attribute under Clean Descriptors: remove
        elif action == "P_SOURCE":
            if vr not in ("LO", "SH"):
                return True  # unexpected VR (e.g. UN): content unknown -> remove (fail closed)
            elem.value = self._source_value(elem)
        else:
            raise ValueError(f"unknown action {action!r} for {elem.tag}")
        return False

    def _source_value(self, elem):
        """Keyed pseudonym per value; empty stays empty (no source is invented)."""
        prefix, kind = SOURCE_PSEUDONYMS[elem.tag]
        scope = self.scopes.get(kind, "")
        vals = elem.value if elem.VM > 1 else [elem.value]
        new = []
        for v in vals:
            original = normalize_source(v)
            if original:
                pseudonym = self.pseudo.source(prefix, kind, original, scope)
                self.sources.add((kind, scope, original, pseudonym))
                new.append(pseudonym)
        return "\\".join(new) or None

    def _date_value(self, elem):
        if elem.value in (None, ""):
            return None
        vals = elem.value if elem.VM > 1 else [elem.value]
        if elem.VR == "DA":
            new = [shift_da(v, self.date_shift) for v in vals]
        elif elem.VR == "DT":
            new = [shift_dt(v, self.date_shift) for v in vals]
        elif elem.VR == "TM":
            new = ["000000" for _ in vals]
        else:
            return None  # e.g. OB/SH entries in the date column: not a date we can shift -> empty
        new = [v for v in new if v]
        return "\\".join(new) if new else None


def anonymize_dataset(
    ds: Dataset,
    original_pid: str,
    pseudo: Pseudonymizer,
    profile: Profile,
    sources: set[tuple[str, str, str, str]] | None = None,
) -> Dataset:
    """De-identify ``ds`` in place (file meta excluded — see :func:`rebuild_file_meta`) and return it.

    If ``sources`` is given, the (kind, scope, original, pseudonym) rows of the source pseudonyms used in this
    dataset are added to it (normalized originals; confidential, for _sources_CONFIDENTIAL_*.csv).
    """
    age = best_age(ds)
    sex = best_sex(ds)
    shift = pseudo.date_shift(original_pid) if profile.shift_dates else 0
    scopes = {kind: normalize_source(ds.get(kw, "")) if kw else "" for kind, kw in _SOURCE_SCOPE.items()}

    walker = _Walker(pseudo, profile, shift, scopes)
    walker.walk(ds)
    if sources is not None:
        sources |= walker.sources

    anon_id = pseudo.patient_id(original_pid)
    ds.PatientName = anon_id
    ds.PatientID = anon_id
    if profile.keep_patient_chars:
        for kw, val in (("PatientSex", sex), ("PatientAge", age)):
            if val is not None:
                setattr(ds, kw, val)
            elif kw in ds:
                del ds[kw]

    ds.PatientIdentityRemoved = "YES"
    ds.DeidentificationMethod = profile.method_text()
    codes = []
    for value, meaning in profile.codes():
        item = Dataset()
        item.CodeValue = value
        item.CodingSchemeDesignator = "DCM"
        item.CodeMeaning = meaning
        codes.append(item)
    ds.DeidentificationMethodCodeSequence = codes
    ds.LongitudinalTemporalInformationModified = "MODIFIED" if profile.shift_dates else "REMOVED"
    return ds


def is_well_known_uid(value) -> bool:
    """True for UIDs defined by the DICOM standard (SOP classes, transfer syntaxes, coding schemes, ...)."""
    uid = pydicom.uid.UID(str(value).strip())
    return uid.name != str(uid)


def rebuild_file_meta(ds: Dataset) -> None:
    """Replace file meta information (and the 128-byte preamble) so they carry no original UIDs, AE titles or text."""
    ds.preamble = b"\x00" * 128
    old = getattr(ds, "file_meta", None)
    ts = old.get("TransferSyntaxUID") if old is not None else None
    meta = pydicom.dataset.FileMetaDataset()
    meta.MediaStorageSOPClassUID = ds.SOPClassUID
    meta.MediaStorageSOPInstanceUID = ds.SOPInstanceUID
    meta.TransferSyntaxUID = ts or pydicom.uid.ExplicitVRLittleEndian
    ds.file_meta = meta


# ── quarantine (pixel data that may carry burned-in identifiers, non-image objects) ──

DICOMDIR_CLASS = "1.2.840.10008.1.3.10"
_SECONDARY_CAPTURE_PREFIX = "1.2.840.10008.5.1.4.1.1.7"
_NON_IMAGE_PREFIXES = (
    "1.2.840.10008.5.1.4.1.1.88.",  # structured reports
    "1.2.840.10008.5.1.4.1.1.104.",  # encapsulated PDF / CDA / STL / OBJ / MTL
    "1.2.840.10008.5.1.4.1.1.11.",  # presentation states (may carry text annotations)
    "1.2.840.10008.5.1.4.1.1.66",  # raw data, spatial registration, segmentation-like
)
_NON_IMAGE_MODALITIES = {"SR", "DOC", "KO", "PR", "REG", "RWV"}
_SECONDARY_MODALITIES = {"SC", "OT"}


def quarantine_reason(ds: Dataset, allow_secondary: bool = False) -> str | None:
    """Return why the file must not be written (manual review), or None if it may be anonymized."""
    meta = getattr(ds, "file_meta", None)
    sop_class = str(ds.get("SOPClassUID", "") or (meta.get("MediaStorageSOPClassUID", "") if meta else ""))
    modality = str(ds.get("Modality", "") or "").upper()
    if sop_class == DICOMDIR_CLASS or "DirectoryRecordSequence" in ds:
        return "dicomdir"
    if str(ds.get("BurnedInAnnotation", "") or "").strip().upper() == "YES":
        return "burned_in_annotation"
    if sop_class.startswith(_NON_IMAGE_PREFIXES) or modality in _NON_IMAGE_MODALITIES:
        return "non_image_object"
    if not allow_secondary and (sop_class.startswith(_SECONDARY_CAPTURE_PREFIX) or modality in _SECONDARY_MODALITIES):
        return "secondary_capture"
    if not any(k in ds for k in ("PixelData", "FloatPixelData", "DoubleFloatPixelData")):
        return "no_pixel_data"
    return None
