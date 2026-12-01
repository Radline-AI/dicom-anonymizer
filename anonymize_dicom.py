"""Entry point for the Windows exe and for `python anonymize_dicom.py`.

No arguments -> GUI (Gooey). Any arguments -> command line (see `--help`).
Gooey itself re-runs this file with arguments (+ --ignore-gooey) when the user presses Start.
"""

import sys


def _utf8_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if stream is not None:
            try:
                stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
            except (AttributeError, ValueError):
                pass


if __name__ == "__main__":
    _utf8_stdio()
    if len(sys.argv) > 1:
        from dicom_anonymizer.cli import main

        sys.exit(main())
    from dicom_anonymizer.gui import main as gui_main

    sys.exit(gui_main() or 0)
