#!/usr/bin/env python3
"""Run local engineering checks on Linux/WSL and write a separate report per run."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import zipfile

from project_version import VERSION

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "work/engineering"

PYTHON = sys.executable


class Checks:
    def __init__(self, output):
        self.output = output
        self.results = {}

    def run(self, name, command, *, cwd=ROOT, env=None, timeout=1200):
        log = self.output / (name + ".log")
        try:
            with log.open("w", encoding="utf-8") as out:
                out.write(shlex.join(map(str, command)) + "\n")
                out.flush()
                code = subprocess.run(command, cwd=cwd, env=env, stdout=out,
                                      stderr=subprocess.STDOUT, timeout=timeout).returncode
            state = "pass" if code == 0 else f"exit {code}"
        except (OSError, subprocess.TimeoutExpired) as error:
            with log.open("a", encoding="utf-8") as out:
                print(error, file=out)
            state = type(error).__name__
        self.results[name] = state
        print(f"{name}: {state}", flush=True)
        return state == "pass"

    def record(self, name, state):
        self.results[name] = state
        print(f"{name}: {state}", flush=True)


def syntax(checks):
    checks.run("panel-save", ["node", "scripts/test-panel-save.js"])
    checks.run("syntax-online-installer", ["sh", "-n", ROOT / "install.sh"])
    checks.run("online-installer", [PYTHON, "scripts/test-online-installer.py"])
    for path in sorted((ROOT / "manager/web").glob("*.js")):
        checks.run("syntax-" + path.stem, ["node", "--check", path])
    for path in shell_files():
        checks.run("syntax-" + "-".join(path.relative_to(ROOT).parts), ["sh", "-n", path])


def shell_files():
    packaging = ROOT / "packaging"
    return sorted(path for path in packaging.rglob("*")
                  if path.is_file() and (path.suffix == ".sh" or path.name in {"smartdns-dns", "smartdns-manager"}))


def native_analysis(checks, prefix):
    build = checks.output / "native"
    pkg_config = os.pathsep.join(str(prefix / directory / "pkgconfig") for directory in ("lib", "lib64"))
    env = dict(os.environ, PKG_CONFIG_LIBDIR=pkg_config, PKG_CONFIG_PATH=pkg_config)
    flags = "-fsanitize=address,undefined -fno-omit-frame-pointer"
    if not checks.run("native-configure", [
        "cmake", "-S", ROOT / "core", "-B", build, "-G", "Ninja",
        "-DCMAKE_C_COMPILER=clang", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON",
        "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_C_FLAGS={flags}",
        f"-DOPENSSL_ROOT_DIR={prefix}", "-DOPENSSL_USE_STATIC_LIBS=TRUE",
    ], env=env):
        return
    if not checks.run("native-sanitized-build", ["cmake", "--build", build, "-j", "4"]):
        return
    env.update(UBSAN_OPTIONS="halt_on_error=1", ASAN_OPTIONS="detect_leaks=1")
    checks.run("native-sanitized-ctest", ["ctest", "--test-dir", build, "--output-on-failure"], env=env)
    checks.run("native-sanitized-panel", [PYTHON, "scripts/test-native-manager.py", "--binary",
                                        build / "smartdns-core"], env=env)
    compiled = json.loads((build / "compile_commands.json").read_text(encoding="utf-8"))
    analyzed = set()
    for entry in compiled:
        path = Path(entry["file"])
        if path in analyzed or path.parent not in (ROOT / "core/src", ROOT / "manager/src"):
            continue
        analyzed.add(path)
        compiler, *args = shlex.split(entry["command"])
        output_index = args.index("-o")
        del args[output_index:output_index + 2]
        args.remove("-c")
        args.remove("-Werror")
        checks.run("analyze-" + path.stem,
                   [compiler, "--analyze", "-Xanalyzer", "-analyzer-output=text", *args],
                   cwd=entry["directory"])
    warnings = sum(
        line.count(" warning:") for path in checks.output.glob("analyze-*.log")
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
    )
    checks.record("clang-advisories", f"advisory: {warnings} warnings")


def full(checks, args, release_build_ok):
    if shutil.which("shellcheck"):
        if not checks.run("shellcheck", ["shellcheck", "-s", "sh", *shell_files()]):
            checks.record("shellcheck", "advisory: inspect shellcheck.log")
    else:
        checks.record("shellcheck", "advisory: unavailable")
    native_analysis(checks, args.native_prefix.resolve())
    if not release_build_ok:
        checks.record("cross-and-package", "skipped: build failed")
        return
    for arch in ("amd64", "arm64", "armv7", "mipsle", "mips"):
        name = "static-elf-" + arch
        if checks.run(name, ["readelf", "-l", "-d", ROOT / f"work/build/{arch}/smartdns-core"]):
            headers = (checks.output / (name + ".log")).read_text(encoding="utf-8")
            if re.search(r"\b(?:INTERP|NEEDED)\b", headers):
                checks.record(name, "failed: dynamic loader or shared library in release ELF")
    checks.run("qemu-smoke", [PYTHON, "scripts/test-qemu.py"])
    harness = args.protocol_harness
    if harness:
        harness = harness.resolve()
    else:
        harness = checks.output / "protocol.test"
        if not checks.run("build-protocol-harness", ["go", "test", "-c", "-o", harness],
                          cwd=ROOT / "core/integration"):
            harness = None
    if harness:
        checks.run("protocol-and-memory-matrix", [PYTHON, "scripts/test-core-architectures.py",
                                                 "--harness", harness, "--jobs", str(args.matrix_jobs),
                                                 "--log-dir", checks.output / "protocol"])
    baseline = None if args.without_baseline else args.baseline_dir.resolve()
    if baseline is None:
        checks.record("performance", "advisory: historical baseline comparison disabled")
    else:
        checks.run("performance", [PYTHON, "scripts/bench-regression.py", "--enforce", "--json",
                                   checks.output / "performance.json", "--baseline",
                                   baseline / "smartdns-manager-v0.6.9-openwrt-amd64.tar.gz"])
    dist = checks.output / f"dist-v{VERSION}"
    if checks.run("package", [PYTHON, "scripts/build-local.py", "package", "--dist", dist]):
        if checks.run("verify-packages", [PYTHON, "scripts/build-local.py", "verify", "--dist", dist]):
            kit = checks.output / f"SmartDNS-Manager-v{VERSION}-offline"
            if checks.run("offline-kit", [PYTHON, "scripts/build-offline.py", "--dist", dist,
                                          "--output-dir", kit]):
                try:
                    verify_distribution(checks, dist, kit.parent / (kit.name + ".zip"), baseline)
                except (ValueError, OSError, zipfile.BadZipFile) as error:
                    checks.record("distribution", f"failed: {error}")


def verify_distribution(checks, dist, kit, baseline):
    prefix = f"smartdns-manager-v{VERSION}-"
    packages = sorted(path for path in dist.glob(prefix + "*.tar.gz")
                      if not path.name.endswith("-source.tar.gz"))
    baseline_hashes = {name: digest for digest, name in
                       (line.split() for line in (ROOT / "scripts/baselines/v0.6.9.sha256").read_text().splitlines())}
    comparisons = {}
    with zipfile.ZipFile(kit) as archive:
        if archive.testzip():
            raise ValueError("offline ZIP has a corrupt entry")
        expected = {f"packages/{path.name}" for path in packages}
        actual = {name for name in archive.namelist() if name.startswith("packages/")}
        if len(packages) != 8 or actual != expected:
            raise ValueError("offline ZIP does not match the eight platform packages")
        for path in packages:
            if archive.read(f"packages/{path.name}") != path.read_bytes():
                raise ValueError(f"offline package differs: {path.name}")
            if baseline is None:
                comparisons[path.name] = {"candidate_bytes": path.stat().st_size}
                continue
            reference = baseline / ("smartdns-manager-v0.6.9-" + path.name.removeprefix(prefix))
            reference_bytes = reference.read_bytes()
            if hashlib.sha256(reference_bytes).hexdigest() != baseline_hashes.get(reference.name):
                raise ValueError(f"baseline package digest differs: {reference.name}")
            size = path.stat().st_size
            limit = len(reference_bytes) + max(65536, round(len(reference_bytes) * 0.05))
            comparisons[path.name] = {"baseline_bytes": len(reference_bytes), "candidate_bytes": size,
                                      "limit_bytes": limit, "within_budget": size <= limit}
    (checks.output / "package-sizes.json").write_text(json.dumps(comparisons, indent=2) + "\n")
    assets = [*packages, kit]
    (checks.output / "SHA256SUMS").write_text(
        "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in assets),
        encoding="utf-8",
    )
    checks.record("distribution", "pass" if all(item.get("within_budget", True) for item in comparisons.values())
                  else "failed: platform package exceeds size budget")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=("fast", "full"))
    parser.add_argument("--dependency-root", type=Path, default=Path.home() / "smartdns-c11-build")
    parser.add_argument("--native-prefix", type=Path, help="OpenSSL/ngtcp2/json-c host development prefix")
    parser.add_argument("--protocol-harness", type=Path, help="Fresh Linux Go fixture built outside WSL")
    parser.add_argument("--matrix-jobs", type=int, default=2, help="Parallel architecture fixture runs")
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--baseline-dir", type=Path, default=ROOT / "dist-v0.6.9",
                          help="Directory with the eight pinned 0.6.9 archives")
    baseline.add_argument("--without-baseline", action="store_true",
                          help="Run all full checks except comparisons with historical builds")
    args = parser.parse_args()
    if args.matrix_jobs < 1:
        parser.error("--matrix-jobs must be positive")
    args.native_prefix = args.native_prefix or args.dependency_root / "native/prefix"
    WORK.mkdir(parents=True, exist_ok=True)
    with (WORK / ".lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.exit(2, "Another engineering run owns the project build outputs.\n")
        output = Path(tempfile.mkdtemp(prefix=args.profile + "-", dir=WORK))
        print(f"Report directory: {output.relative_to(ROOT)}", flush=True)
        checks = Checks(output)
        syntax(checks)
        checks.run("dns-catalog", [PYTHON, "scripts/test-dns-catalog.py"])
        built = checks.run("release-build", [PYTHON, "scripts/build-core.py", "--dependency-root",
                                             args.dependency_root.resolve(), "--arch",
                                             "all" if args.profile == "full" else "amd64"])
        if built:
            checks.run("release-ctest", ["ctest", "--test-dir", ROOT / "work/build/amd64/cmake",
                                         "--output-on-failure"])
            checks.run("native-panel", [PYTHON, "scripts/test-native-manager.py"])
        if args.profile == "full":
            full(checks, args, built)
        report = {"version": VERSION, "profile": args.profile, "checks": checks.results}
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        return int(any(state != "pass" and not state.startswith("advisory:") for state in checks.results.values()))


if __name__ == "__main__":
    sys.exit(main())
