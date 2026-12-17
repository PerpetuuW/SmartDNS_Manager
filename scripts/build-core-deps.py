#!/usr/bin/env python3
"""Build pinned, static musl dependencies for the C11 DNS process on Linux."""
import argparse
import fcntl
import hashlib
import os
import pathlib
import shlex
import shutil
import subprocess
import tarfile
import urllib.request

SOURCES = {
    "openssl": ("3.5.10", "https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz",
                "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"),
    "ngtcp2": ("1.26.0", "https://github.com/ngtcp2/ngtcp2/releases/download/v1.26.0/ngtcp2-1.26.0.tar.gz",
               "85174d674e7f8fd911a827c6e483fd417b21b1f54d7853dac464cee446c8d35f"),
    "nghttp2": ("1.71.0", "https://github.com/nghttp2/nghttp2/releases/download/v1.71.0/nghttp2-1.71.0.tar.gz",
                "0cdd35ecec77919b4b7b245f87fe8d2216e3d62da854eb0838c594ff058042fc"),
    "nghttp3": ("1.19.0", "https://github.com/ngtcp2/nghttp3/releases/download/v1.19.0/nghttp3-1.19.0.tar.gz",
               "0dc9a55d38ca04c282524bfecdc5e31d393a4bb430200263dd06a87801a150af"),
    "json-c": ("0.19", "https://github.com/json-c/json-c/releases/download/json-c-0.19-20260627/json-c-0.19.tar.gz",
               "37ad0249902e301bd9052bf712e511fcc6acff4ecaad4b5900aad9ce564e26de"),
    "zig": ("0.12.1", "https://ziglang.org/download/0.12.1/zig-linux-x86_64-0.12.1.tar.xz",
            "8860fc9725c2d9297a63008f853e9b11e3c5a2441217f99c1e3104cc6fa4a443"),
}
TARGETS = {
    "amd64": ("x86_64-linux-musl", "linux-generic64", []),
    "arm64": ("aarch64-linux-musl", "linux-generic64", []),
    "armv7": ("arm-linux-musleabihf", "linux-generic32", ["-mcpu=generic+v7a+vfp3d16-neon-d32"]),
    "mipsle": ("mipsel-linux-musl", "linux-generic32", ["-mcpu=mips32", "-msoft-float"]),
    "mips": ("mips-linux-musl", "linux-generic32", ["-mcpu=mips32", "-msoft-float"]),
}

def run(command, cwd=None, env=None, log=None):
    print(" ".join(map(str, command)), flush=True)
    if log:
        with log.open("w") as output:
            subprocess.run(command, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT, check=True)
    else:
        subprocess.run(command, cwd=cwd, env=env, check=True)

def source(root, name):
    version, url, expected = SOURCES[name]
    downloads = root / "downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    archive = downloads / url.rsplit("/", 1)[1]
    if not archive.exists():
        temporary = archive.with_suffix(".download")
        urllib.request.urlretrieve(url, temporary)
        temporary.replace(archive)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"Dependency checksum mismatch: {archive}")
    directory = root / (f"zig-linux-x86_64-{version}" if name == "zig" else f"{name}-{version}")
    if not directory.exists():
        with tarfile.open(archive) as tar:
            tar.extractall(root, filter="data")
    if name == "json-c":
        patch = pathlib.Path(__file__).resolve().parents[1] / "third_party/patches/json-c-0.19-free-containers.patch"
        if hashlib.sha256(patch.read_bytes()).hexdigest() != "42836633fce7fa4755ae7245fb302bc040d824be5f9ceaa8ed4510ce4fa2e46b":
            raise RuntimeError("json-c upstream fix checksum mismatch")
        with (root / "json-c-patch.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            text = (directory / "json_object.c").read_text()
            if "rc = _json_object_put_maybe_free(jso, 1);" not in text:
                run(["patch", "-p1", "-i", str(patch)], cwd=directory)
    return directory

def build(root, architecture, jobs):
    native = architecture == "native"
    triple, openssl_target, flags = (None, "linux-x86_64", []) if native else TARGETS[architecture]
    target = root / ("armv7-vfpv3d16" if architecture == "armv7" else architecture + "-baseline" if architecture in ('mipsle','mips') else architecture)
    prefix = target / "prefix"
    target.mkdir(parents=True, exist_ok=True)
    cc = target / "cc"
    ar = target / "ar"
    ranlib = target / "ranlib"
    if native:
        if os.uname().machine != "x86_64":
            raise RuntimeError("The native sanitizer prefix requires Linux x86_64")
        tools = tuple(shutil.which(name) for name in ("cc", "ar", "ranlib"))
        if not all(tools):
            raise RuntimeError("Native dependency builds require cc, ar and ranlib")
        commands = [[tool] for tool in tools]
    else:
        zig = str(source(root, "zig") / "zig")
        commands = [[zig, "cc", "-target", triple, *flags], [zig, "ar"], [zig, "ranlib"]]
    for wrapper, command in zip((cc, ar, ranlib), commands):
        wrapper.write_text("#!/bin/sh\nexec " + shlex.join(command) + ' "$@"\n')
        wrapper.chmod(0o755)
    toolchain = target / "toolchain.cmake"
    toolchain.write_text(
        ('' if native else 'set(CMAKE_SYSTEM_NAME Linux)\n') + f'set(CMAKE_C_COMPILER "{cc}")\n'
        f'set(CMAKE_AR "{ar}")\nset(CMAKE_RANLIB "{ranlib}")\n'
        'set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)\n'
        f'set(CMAKE_FIND_ROOT_PATH "{prefix}")\n'
        'set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)\nset(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)\n'
        'set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)\nset(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)\n')
    env = os.environ.copy()
    env.update(CC=str(cc), AR=str(ar), RANLIB=str(ranlib), CFLAGS="-Os -ffunction-sections -fdata-sections",
               LDFLAGS="-static", PKG_CONFIG_LIBDIR=str(prefix / "lib/pkgconfig"),
               PKG_CONFIG_PATH=str(prefix / "lib/pkgconfig"))
    openssl = source(root, "openssl")
    build_ssl = target / openssl.name
    thread_stamp=prefix / ("openssl-threads-locks-v2.stamp" if architecture in ('mips','mipsle') else "openssl-threads-v1.stamp")
    thread_stamp = prefix / (openssl.name + "-" + thread_stamp.name)
    if not all((prefix / "lib" / lib).exists() for lib in ("libssl.a", "libcrypto.a")) or not thread_stamp.exists():
        build_ssl.mkdir(exist_ok=True)
        ssl_env=env.copy()
        # Configure treats LDFLAGS=-static as an instruction to disable threads.
        # no-shared builds static libraries; the final executable supplies -static.
        ssl_env['LDFLAGS']=''
        if architecture in ('mips','mipsle'):
            # Zig does not provide libatomic's runtime lock-free query on MIPS32.
            # OpenSSL supplies pthread-backed atomic fallbacks for this toolchain.
            ssl_env['CPPFLAGS']='-DBROKEN_CLANG_ATOMICS'
        run(["perl", str(openssl / "Configure"), openssl_target, "--prefix=" + str(prefix),
             "--libdir=lib", "--openssldir=/etc/ssl", "no-shared", "no-tests", "no-docs",
             "no-module", "no-dso", "no-asm", "no-legacy", "no-engine", "threads"],
            cwd=build_ssl, env=ssl_env, log=target / "openssl-config.log")
        run(["make", f"-j{jobs}", "build_libs"], cwd=build_ssl, env=ssl_env, log=target / "openssl-build.log")
        run(["make", "install_dev"], cwd=build_ssl, env=ssl_env, log=target / "openssl-install.log")
        if '#  define OPENSSL_THREADS' not in (prefix / 'include/openssl/configuration.h').read_text():
            raise RuntimeError('OpenSSL threading support missing')
        thread_stamp.write_text('OpenSSL threads enabled\n')
    for name in ("ngtcp2", "nghttp2", "nghttp3", "json-c"):
        src = source(root, name)
        directory = target / name
        archive_name = {"ngtcp2": "libngtcp2_crypto_ossl.a", "nghttp2": "libnghttp2.a", "nghttp3": "libnghttp3.a", "json-c": "libjson-c.a"}
        marker = prefix / "lib" / archive_name[name]
        fixed = prefix / "json-c-f291fa8.stamp"
        if marker.exists() and (name != "json-c" or fixed.exists()):
            continue
        args = ["cmake", "-S", str(src), "-B", str(directory), "-G", "Ninja",
                "-DCMAKE_TOOLCHAIN_FILE=" + str(toolchain), "-DCMAKE_BUILD_TYPE=MinSizeRel",
                "-DCMAKE_INSTALL_PREFIX=" + str(prefix), "-DCMAKE_INSTALL_LIBDIR=lib",
                "-DBUILD_SHARED_LIBS=OFF", "-DBUILD_TESTING=OFF"]
        if name == "ngtcp2":
            args += ["-DENABLE_LIB_ONLY=ON", "-DENABLE_STATIC_LIB=ON", "-DENABLE_SHARED_LIB=OFF",
                     "-DENABLE_OPENSSL=ON", "-DENABLE_GNUTLS=OFF", "-DENABLE_BORINGSSL=OFF",
                     "-DENABLE_PICOTLS=OFF", "-DOPENSSL_ROOT_DIR=" + str(prefix),
                     "-DOPENSSL_USE_STATIC_LIBS=TRUE"]
        elif name == "nghttp2":
            args += ["-DENABLE_LIB_ONLY=ON", "-DBUILD_STATIC_LIBS=ON"]
        elif name == "nghttp3":
            args += ["-DENABLE_LIB_ONLY=ON", "-DENABLE_STATIC_LIB=ON", "-DENABLE_SHARED_LIB=OFF"]
        else:
            args += ["-DDISABLE_WERROR=ON", "-DENABLE_THREADING=ON", "-DBUILD_APPS=OFF"]
        run(args, env=env, log=target / f"{name}-config.log")
        run(["cmake", "--build", str(directory), "-j", str(jobs)], env=env, log=target / f"{name}-build.log")
        run(["cmake", "--install", str(directory)], env=env, log=target / f"{name}-install.log")
        if name == "json-c":
            fixed.write_text("json-c 0.19 + upstream f291fa8: release container free\n")
    print(f"{architecture}: dependencies ready at {prefix}", flush=True)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path.home() / "smartdns-c11-build")
    parser.add_argument("--arch", choices=[*TARGETS, "native"], required=True)
    parser.add_argument("--jobs", type=int, default=8)
    args = parser.parse_args()
    build(args.root.resolve(), args.arch, args.jobs)
