#!/usr/bin/env python3
"""Build the C11 core with pinned static musl dependencies."""
import argparse
import os
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGETS = ["amd64", "arm64", "armv7", "mipsle", "mips"]

def build(architecture, dependency_root):
    if sys.platform == "win32":
        linux_root = subprocess.check_output(
            ["wsl", "-d", "Ubuntu-24.04", "--exec", "wslpath", "-a", str(ROOT).replace("\\", "/")],
            text=True).strip()
        command = ["wsl", "-d", "Ubuntu-24.04", "--exec", "python3",
                   linux_root + "/scripts/build-core.py", "--arch", architecture]
        if dependency_root is not None:
            linux_dependencies = subprocess.check_output(
                ["wsl", "-d", "Ubuntu-24.04", "--exec", "wslpath", "-a", str(dependency_root.as_posix())],
                text=True).strip()
            command += ["--dependency-root", linux_dependencies]
        subprocess.run(command, check=True)
        return
    dependency_root = dependency_root or pathlib.Path.home() / "smartdns-c11-build"
    subprocess.run([sys.executable, str(ROOT / "scripts/build-core-deps.py"),
                    "--root", str(dependency_root), "--arch", architecture], check=True)
    target = dependency_root / ("armv7-vfpv3d16" if architecture == "armv7" else architecture + "-baseline" if architecture in ('mipsle','mips') else architecture)
    prefix = target / "prefix"
    output = ROOT / "work/build" / architecture
    build_dir = output / "cmake"
    env = os.environ.copy()
    env["PKG_CONFIG_LIBDIR"] = str(prefix / "lib/pkgconfig")
    env["PKG_CONFIG_PATH"] = str(prefix / "lib/pkgconfig")
    subprocess.run([
        "cmake", "-S", str(ROOT / "core"), "-B", str(build_dir), "-G", "Ninja",
        "-DCMAKE_TOOLCHAIN_FILE=" + str(target / "toolchain.cmake"),
        "-DCMAKE_BUILD_TYPE=MinSizeRel", "-DOPENSSL_ROOT_DIR=" + str(prefix),
        "-DOPENSSL_USE_STATIC_LIBS=TRUE", "-DCMAKE_C_FLAGS=-Os -ffunction-sections -fdata-sections",
        "-DCMAKE_EXE_LINKER_FLAGS=-static -Wl,--gc-sections -s",
    ], env=env, check=True)
    subprocess.run(["cmake", "--build", str(build_dir), "-j", "8"], env=env, check=True)
    binary = output / "smartdns-core"
    temporary = output / "smartdns-core.tmp"
    shutil.copyfile(build_dir / "smartdns-core", temporary)
    temporary.chmod(0o755)
    temporary.replace(binary)
    shutil.copyfile(build_dir / "test_telemetry_memory", output / "test_telemetry_memory")
    (output / "test_telemetry_memory").chmod(0o755)
    for check in ("test_dns_restore","test_install_flow","test_ai_dns","test_manager_http","test_source_cache","test_hosts_selection",
                  "test_dot_relay"):
        shutil.copyfile(build_dir / check,output / check)
        (output / check).chmod(0o755)
    print(f"{architecture}: static C11 core ready", flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--arch", choices=TARGETS + ["all"], default="all")
    parser.add_argument("--dependency-root", type=pathlib.Path)
    args = parser.parse_args()
    for target in TARGETS if args.arch == "all" else [args.arch]:
        build(target, args.dependency_root.resolve() if args.dependency_root else None)
