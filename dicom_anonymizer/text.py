"""Clean Descriptors: whitelist scrubbing of free-text DICOM fields."""

import re

_TOKEN = re.compile(r"[A-Za-z0-9\-.*]+")  # "_" splits tokens (t2_tse_cor -> T2 TSE COR)

SAFE_TOKENS = frozenset(
    {
        # Modalities
        "MR", "MRI", "CT", "CTDI", "ANGIO", "ANGIOGRAPHY", "TOF", "MRA", "CTA", "BOLUS", "PERFUSION",
        # Anatomy (orthopaedic focus)
        "KNEE", "HIP", "SHOULDER", "ANKLE", "FOOT", "HAND", "WRIST", "ELBOW", "SPINE", "CERVICAL", "THORACIC",
        "LUMBAR", "SACRAL", "HEAD", "BRAIN", "SKULL", "ABDOMEN", "PELVIS", "CHEST", "EXTREMITY", "LEFT", "RIGHT",
        "L", "R", "LT", "RT",
        # Orientations
        "SAG", "SAGITTAL", "COR", "CORONAL", "AX", "AXIAL", "TRA", "TRANSVERSAL", "OBL", "OBLIQUE", "LOC",
        "LOCALIZER", "SCOUT", "SURVEY",
        # MRI sequences / weighting
        "T1", "T2", "T2STAR", "T2*", "PD", "DP", "FLAIR", "STIR", "TIRM", "DWI", "ADC", "MEDIC", "DESS", "MERGE",
        "W", "WI", "WEIGHTED",
        # Fat suppression
        "FS", "FATSAT", "FAT", "SAT", "FAT-SAT", "SPIR", "SPAIR", "CHESS", "DIXON", "WATER",
        # Pulse sequences
        "SE", "FSE", "TSE", "GRE", "EPI", "SPGR", "FFE", "TFE", "VIEW",
        # Dimensionality / resolution descriptors
        "3D", "2D", "FAST", "HIGHRES", "LOWRES", "HR", "ISO", "ISOTROPIC", "MPR", "RECON", "THIN",
        # Vendor sequence names
        "VIBE", "SPACE", "CUBE", "BRAVO", "PROPELLER", "BLADE", "VISTA",
        # Contrast timing
        "PRE", "POST", "POSTCONTRAST", "PRECONTRAST", "GD", "CONTRAST",
    }
)

_NUM_UNIT = re.compile(r"^\d{1,4}([.,]\d{1,3})?(MM|T|MS|S)$")
_NUM = re.compile(r"^\d{1,4}([.,]\d{1,3})?$")  # TR/TE-like values; long digit runs (IDs, PESEL) are dropped
_SHORT_CODE = re.compile(r"^[A-Z]{1,3}\d{1,2}[A-Z0-9]?$")  # e.g. C1, T12, L5S1


def scrub_text(value: str) -> str:
    """Keep only whitelisted clinical tokens of a free-text value; drop everything else.

    Returns an empty string when nothing safe remains.
    """
    if not value:
        return ""
    kept = []
    for token in _TOKEN.findall(str(value)):
        up = token.upper()
        if up in SAFE_TOKENS or _NUM_UNIT.match(up) or _NUM.match(up) or _SHORT_CODE.match(up):
            kept.append(up)
    return " ".join(kept)
