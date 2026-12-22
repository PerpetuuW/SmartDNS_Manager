#!/usr/bin/env python3
"""Exercise the same local fixtures against each cross-built C11 binary."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {
    "amd64": [],
    "arm64": ["qemu-aarch64"],
    "armv7": ["qemu-arm"],
    "mipsle": ["qemu-mipsel", "-cpu", "4Kc"],
    "mips": ["qemu-mips", "-cpu", "4Kc"],
}


def test_architecture(arch, harness, log_dir):
    binaries = ROOT / "work/build" / arch
    emulator = TARGETS[arch]
    log = log_dir / f"c11-{arch}.log"
    with log.open("w", encoding="utf-8") as output:
        for case, timeout in (("test_dns_restore", 30), ("test_install_flow", 30), ("test_ai_dns", 30),
                            ("test_manager_http", 30), ("test_source_cache", 30), ("test_hosts_selection", 30), ("test_dot_relay", 30),
                            ("test_telemetry_memory", 120)):
            subprocess.run([*emulator, binaries / case], stdout=output,
                           stderr=subprocess.STDOUT, check=True, timeout=timeout)
        with tempfile.TemporaryDirectory(prefix=f"smartdns-cross-{arch}-") as directory:
            wrapper = Path(directory) / "core"
            command = shlex.join([*emulator, str(binaries / "smartdns-core")])
            wrapper.write_text(f'#!/bin/sh\nexec {command} "$@"\n', encoding="utf-8")
            wrapper.chmod(0o755)
            env = dict(os.environ, SMARTDNS_C11_BINARY=str(wrapper))
            if emulator:
                env['SDM_TEST_QEMU_USER_MODE'] = '1'
            else:
                env.pop('SDM_TEST_QEMU_USER_MODE', None)
            subprocess.run([harness, "-test.v"], env=env, stdout=output,
                           stderr=subprocess.STDOUT, timeout=240, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness", type=Path, default=ROOT / "work/native-core-test")
    parser.add_argument("--log-dir", type=Path, default=ROOT / "work/test-results")
    parser.add_argument("--jobs", type=int, default=1)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    log_dir = args.log_dir.resolve()
    log_dir.mkdir(parents=True, exist_ok=True)
    success = True
    with ThreadPoolExecutor(max_workers=min(args.jobs, len(TARGETS))) as pool:
        jobs = {arch: pool.submit(test_architecture, arch, args.harness.resolve(), log_dir)
                for arch in TARGETS}
        for arch, job in jobs.items():
            try:
                job.result()
                state = "passed protocol, memory and installation fixtures"
            except (OSError, subprocess.SubprocessError) as error:
                success = False
                state = f"failed ({error})"
            print(f"{arch}: {state}. Log: {log_dir / f'c11-{arch}.log'}", flush=True)
    return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
