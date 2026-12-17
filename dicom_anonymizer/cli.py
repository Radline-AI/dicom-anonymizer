"""Command line interface. The GUI (gui.py) builds the same arguments with Gooey widgets."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .core import make_profile
from .process import UsageError, run

DESCRIPTION = (
    "De-identify DICOM files (DICOM PS3.15 Basic Profile). "
    "Profile 'research' (default) keeps sex and age, shifts dates per patient and cleans series descriptions."
)


def build_parser(parser: argparse.ArgumentParser | None = None, gui: bool = False) -> argparse.ArgumentParser:
    p = parser or argparse.ArgumentParser(prog="dicom-anonymizer", description=DESCRIPTION)

    def add(*args, widget=None, **kwargs):
        if gui and widget:
            kwargs["widget"] = widget
        p.add_argument(*args, **kwargs)

    add("input", help="Folder with original DICOM files (one subfolder per patient)", widget="DirChooser")
    add("output", help="New or empty folder for de-identified files (a non-empty folder is refused)", widget="DirChooser")
    add(
        "--mapping-dir", "-m", default="", widget="DirChooser",
        help="Folder for CONFIDENTIAL files: key, patient and source mapping, audit log (default: parent of output folder). "
        "Must be outside the output and input folders.",
    )
    add("--prefix", "-p", default="ANON", help="Prefix of pseudonymous patient IDs (default: ANON)")
    add(
        "--profile", choices=["research", "basic"], default="research",
        help="research: Basic Profile + keep sex/age + shifted dates + cleaned descriptions (default). "
        "basic: Basic Profile only.",
    )
    add(
        "--dates", choices=["shift", "remove"], default=None,
        help="Dates: shift per patient (offset stored in the mapping CSV) or remove. Default: by profile.",
    )
    add(
        "--key-file", default="", widget="FileChooser",
        help="Key file for pseudonyms (default: <mapping-dir>/_anonymizer_KEY_CONFIDENTIAL.txt, created if missing). "
        "Same key = same pseudonyms across runs. Must be outside the output and input folders.",
    )
    add(
        "--legacy-ids", action="store_true",
        help="Use v1 patient IDs and date shifts (unkeyed SHA-256) to match data anonymized with v1.x.",
    )
    add(
        "--patient-id-source", choices=["folder", "tag"], default="folder",
        help="Original patient ID: first-level folder name (default; files directly in the input folder use the "
        "PatientID tag) or always the PatientID tag.",
    )
    add(
        "--allow-secondary", action="store_true",
        help="Also anonymize secondary captures (SC/OT: screenshots may contain burned-in names). Default: quarantine.",
    )
    add(
        "--no-mapping", action="store_true",
        help="Do not write the patient and source mapping CSVs (pseudonyms and date shifts become irreversible "
        "without the key).",
    )
    if not gui:
        add("--version", action="version", version=f"dicom-anonymizer {__version__}")
    return p


def run_from_args(args: argparse.Namespace) -> int:
    try:
        summary = run(
            args.input,
            args.output,
            args.mapping_dir or None,
            make_profile(args.profile, args.dates),
            prefix=args.prefix,
            key_file=args.key_file or None,
            legacy_ids=args.legacy_ids,
            patient_id_source=args.patient_id_source,
            allow_secondary=args.allow_secondary,
            write_mapping=not args.no_mapping,
        )
    except UsageError as e:
        print(f"ERROR: {e}", file=sys.stderr, flush=True)
        return 2
    return 1 if summary.errors else 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv = [a for a in argv if a != "--ignore-gooey"]  # added by Gooey when the GUI starts the run
    return run_from_args(build_parser().parse_args(argv))
