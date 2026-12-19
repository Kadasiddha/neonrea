"""Run the unittest suite; report each failure or error as a GitHub Actions annotation.

Annotations are readable through the public API, so CI failures can be diagnosed
without log access. Exit code 1 if any test failed or errored.
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main() -> int:
    sys.path.insert(0, str(ROOT / "src"))
    suite = unittest.defaultTestLoader.discover(str(ROOT / "tests"), top_level_dir=str(ROOT / "tests"))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    for kind, items in (("failure", result.failures), ("error", result.errors)):
        for test, trace in items:
            tail = "\n".join(trace.strip().splitlines()[-12:])
            print(f"::error title={kind}: {test.id()}::{_escape(tail[:1800])}")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
