"""Print the CI runtime as a GitHub Actions notice so it is visible without log access."""

import platform
import sys

info = (
    f"{platform.system()} {platform.release()} {platform.machine()} | "
    f"{platform.python_implementation()} {platform.python_version()} | {sys.platform}"
)
print(f"::notice title=runtime::{info}")
