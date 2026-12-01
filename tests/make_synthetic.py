"""Write the synthetic test tree (invented data only) for smoke tests of the exe.

Usage: python -m tests.make_synthetic [ROOT]   (default ROOT: tests/fixtures/synthetic) -> ROOT/in
"""

import sys
from pathlib import Path

from tests.synthetic import make_tree

if __name__ == "__main__":
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "fixtures" / "synthetic"
    print(make_tree(root))
