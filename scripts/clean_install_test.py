"""Install a NeonREA wheel into a fresh virtual environment and exercise the CLI.

Usage:
    python scripts/clean_install_test.py [--wheel PATH] [--keep]

Without --wheel, the newest neonrea-*.whl in dist/ is used; if there is none, a wheel
is built with `python -m build --wheel` (needs the `build` package). The wheel is
installed with `pip install --no-index --no-deps`, so no network access is used.
The installed package is run from a temporary directory outside the source tree with
the bundled fixtures copied in, so the source checkout cannot leak onto sys.path.
Exit code 1 on any failure.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import venv
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NOW = "2026-12-19T12:00:00Z"
FORBIDDEN_WHEEL_PREFIXES = ("docs/", "private/", "samples/", "tests/", "fixtures/", "targets/", "scripts/")


def _source_version() -> str:
    text = (ROOT / "src" / "neonrea" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__\s*=\s*"([^"]+)"', text, re.M)
    if not match:
        raise SystemExit("cannot find __version__ in src/neonrea/__init__.py")
    return match.group(1)


def _find_or_build_wheel(explicit: Path | None, workdir: Path) -> Path:
    if explicit:
        return explicit.resolve()
    wheels = sorted((ROOT / "dist").glob("neonrea-*.whl"), key=lambda p: p.stat().st_mtime)
    if wheels:
        return wheels[-1]
    out = workdir / "dist"
    subprocess.run([sys.executable, "-m", "build", "--wheel", "--outdir", str(out), str(ROOT)], check=True)
    return next(out.glob("neonrea-*.whl"))


def _check_wheel_contents(wheel: Path) -> list[str]:
    problems = []
    with zipfile.ZipFile(wheel) as zf:
        names = zf.namelist()
    for name in names:
        hidden = any(part.startswith(".") for part in name.split("/"))  # local tool state, dotfiles
        if name.startswith(FORBIDDEN_WHEEL_PREFIXES) or hidden or "__pycache__" in name:
            problems.append(f"wheel contains unexpected file: {name}")
    for lic in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES.md"):
        if not any(n.endswith(f".dist-info/licenses/{lic}") for n in names):
            problems.append(f"wheel is missing dist-info/licenses/{lic}")
    return problems


class Runner:
    def __init__(self, cwd: Path, env: dict[str, str]):
        self.cwd, self.env, self.failures = cwd, env, []

    def run(self, label: str, cmd: list[str], expect: int = 0) -> subprocess.CompletedProcess:
        proc = subprocess.run(cmd, cwd=self.cwd, env=self.env, capture_output=True, text=True, encoding="utf-8")
        ok = proc.returncode == expect
        print(f"[{'ok' if ok else 'FAIL'}] {label} (exit {proc.returncode})")
        out = (proc.stdout + proc.stderr).strip()
        if out:
            print("    " + "\n    ".join(out.splitlines()[-6:]))
        if not ok:
            self.failures.append(label)
        return proc

    def check(self, label: str, condition: bool) -> None:
        print(f"[{'ok' if condition else 'FAIL'}] {label}")
        if not condition:
            self.failures.append(label)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--wheel", type=Path, help="Wheel to install (default: newest in dist/, else build one).")
    ap.add_argument("--keep", action="store_true", help="Keep the temporary directory for inspection.")
    args = ap.parse_args()

    expected_version = _source_version()
    tmp = Path(tempfile.mkdtemp(prefix="neonrea-clean-install-"))
    try:
        wheel = _find_or_build_wheel(args.wheel, tmp)
        print(f"wheel: {wheel.name}")
        problems = _check_wheel_contents(wheel)
        for p in problems:
            print(f"[FAIL] {p}")

        env_dir = tmp / "venv"
        venv.EnvBuilder(with_pip=True, clear=True).create(env_dir)
        bindir = env_dir / ("Scripts" if os.name == "nt" else "bin")
        py = bindir / ("python.exe" if os.name == "nt" else "python")
        cli = bindir / ("neonrea.exe" if os.name == "nt" else "neonrea")

        work = tmp / "work"
        work.mkdir()
        shutil.copytree(ROOT / "fixtures", work / "fixtures")

        env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV")}
        env.update({"PYTHONUTF8": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1"})
        r = Runner(work, env)

        r.run("pip install --no-index --no-deps", [str(py), "-m", "pip", "install", "--no-index", "--no-deps", str(wheel)])
        probe = r.run(
            "import neonrea from site-packages",
            [str(py), "-I", "-c", "import json, neonrea; print(json.dumps([neonrea.__version__, neonrea.__file__]))"],
        )
        if probe.returncode == 0:
            version, location = json.loads(probe.stdout.strip().splitlines()[-1])
            r.check(f"installed __version__ {version!r} == source {expected_version!r}", version == expected_version)
            r.check("package imported from the venv, not the source tree",
                    Path(location).resolve().is_relative_to(env_dir.resolve()))
        meta = r.run("importlib.metadata version",
                     [str(py), "-I", "-c", "import importlib.metadata as m; print(m.version('neonrea'))"])
        if meta.returncode == 0:
            r.check("distribution metadata version matches", meta.stdout.strip() == expected_version)
        r.run("User-Agent derives from __version__",
                   [str(py), "-I", "-c", "from neonrea import http_client as h, __version__ as v; assert v in h.USER_AGENT"])

        r.run("neonrea --help", [str(cli), "--help"])
        r.run("python -m neonrea --help", [str(py), "-I", "-m", "neonrea", "--help"])
        out = work / "out"
        r.run("neonrea analyze (fixture)",
              [str(cli), "analyze", "--auth", "fixtures/authorization.json", "--out", str(out / "app"), "--now", NOW])
        r.run("neonrea analyze (sample repo)",
              [str(cli), "analyze", "--auth", "fixtures/repo_authorization.json", "--out", str(out / "repo"), "--now", NOW])
        for name in ("app", "repo"):
            r.check(f"{name}: report.json and report.md written",
                    (out / name / "report.json").is_file() and (out / name / "report.md").is_file())
            r.run(f"neonrea validate ({name})", [str(cli), "validate", str(out / name / "report.json")])
        for fmt in ("html", "csv", "sarif"):
            target = out / f"report.{fmt}"
            r.run(f"neonrea export --format {fmt}",
                  [str(cli), "export", str(out / "app" / "report.json"), "--format", fmt, "--out", str(target)])
            r.check(f"{fmt} export is non-empty", target.is_file() and target.stat().st_size > 0)
        r.run("analyze without authorization is refused (exit 2)",
              [str(cli), "analyze", "--auth", "fixtures/missing.json", "--out", str(out / "none"), "--now", NOW],
              expect=2)

        failures = problems + r.failures
        print(f"\n{len(failures)} failure(s)" if failures else "\nclean install OK")
        return 1 if failures else 0
    finally:
        if args.keep:
            print(f"kept {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
