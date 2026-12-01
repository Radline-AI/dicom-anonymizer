"""Gooey GUI (Windows exe). Requires the optional 'gui' dependency group (gooey, wxPython)."""

from gooey import Gooey, GooeyParser

from .cli import DESCRIPTION, build_parser, run_from_args


@Gooey(
    program_name="DICOM Anonymizer",
    language="english",
    default_size=(760, 720),
    progress_regex=r"^Processing file (\d+)/(\d+)",
    progress_expr="x[0] / x[1] * 100",
    header_bg_color="#2c7be5",
    body_bg_color="#f8f9fa",
    footer_bg_color="#e9ecef",
    terminal_font_color="#212529",
    terminal_panel_color="#ffffff",
    header_height=80,
    richtext_controls=False,
)
def main() -> int:
    args = build_parser(GooeyParser(description=DESCRIPTION), gui=True).parse_args()
    return run_from_args(args)
