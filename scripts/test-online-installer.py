#!/usr/bin/env python3
"""Exercise the online installer in a temporary OpenWrt filesystem fixture."""

import hashlib
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / 'install.sh').read_text(encoding='utf-8')
VERSION = re.search(r'^VERSION=(\S+)$', SOURCE, re.M)[1]


def executable(path, text):
    path.write_text(text, encoding='utf-8')
    path.chmod(0o755)


with tempfile.TemporaryDirectory(prefix='sdm-online-test-') as name:
    root = Path(name)
    tools = root / 'bin'
    tools.mkdir()
    for tool in ('awk', 'sha256sum', 'tar', 'gzip', 'mktemp', 'df', 'cat', 'mkdir', 'rm', 'cp', 'dirname', 'sh'):
        (tools / tool).symlink_to(shutil.which(tool))
    executable(tools / 'uname', '#!/bin/sh\necho x86_64\n')
    executable(tools / 'id', '#!/bin/sh\necho 0\n')
    (root / 'openwrt_release').touch()
    runtime = root / 'smartdns-manager'
    owner = root / 'owner.json'
    settings = root / 'settings.json'
    package_dir = root / 'package'
    (package_dir / 'bin').mkdir(parents=True)
    executable(package_dir / 'bin/smartdns-manager', f'#!/bin/sh\necho SmartDNS Manager {VERSION}\n')
    (package_dir / 'platform.txt').write_text('openwrt amd64\n')
    executable(package_dir / 'install.sh', '''#!/bin/sh
set -eu
printf '%s\\n' "${1:-install}" >> "$TEST_ACTIONS"
if [ "${1:-}" != --update ]; then
  printf '{}' > "$TEST_OWNER"
  printf 'initial' > "$TEST_SETTINGS"
fi
cp "$(dirname "$0")/bin/smartdns-manager" "$TEST_RUNTIME"
''')
    files = ('bin/smartdns-manager', 'platform.txt', 'install.sh')
    (package_dir / 'SHA256SUMS').write_text(''.join(
        hashlib.sha256((package_dir / file).read_bytes()).hexdigest() + f'  {file}\n' for file in files))
    package = root / 'package.tar.gz'
    with tarfile.open(package, 'w:gz') as archive:
        for file in (*files, 'SHA256SUMS'):
            archive.add(package_dir / file, arcname=file)
    digest = hashlib.sha256(package.read_bytes()).hexdigest()
    # Redirect only the fixture filesystem and package digest. All installer branches are unchanged.
    wrapper = re.sub(r'^PATH=.*$', 'PATH=' + shlex.quote(str(tools)), SOURCE, count=1, flags=re.M)
    wrapper = wrapper.replace('/etc/openwrt_release', str(root / 'openwrt_release'))
    wrapper = wrapper.replace('/usr/sbin/smartdns-manager', str(runtime))
    wrapper = wrapper.replace('/etc/smartdns-manager-install/owner.json', str(owner))
    wrapper = re.sub(r"(openwrt-amd64\) echo ')[0-9a-f]{64}(';;)",
                     lambda match: match[1] + digest + match[2], wrapper, count=1)
    script = root / 'install.sh'
    script.write_text(wrapper, encoding='utf-8')
    downloads = root / 'downloads'
    actions = root / 'actions'
    env = dict(os.environ, TEST_RUNTIME=str(runtime), TEST_OWNER=str(owner),
               TEST_SETTINGS=str(settings), TEST_DOWNLOADS=str(downloads), TEST_ACTIONS=str(actions),
               TEST_PACKAGE=str(package))

    def run(label, *args, success=True, message=None, **extra):
        result = subprocess.run(['/bin/sh', str(script), *args], env=dict(env, **extra),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        assert (result.returncode == 0) == success, (label, result.stdout)
        if message:
            assert message in result.stdout, (label, result.stdout)
        print(label, 'passed')

    downloader = '''#!/bin/sh
if [ "${1:-}" = --help ]; then echo "${TEST_HELP:---ca-certificate=FILE}"; exit 1; fi
printf '%s %s\\n' "${0##*/}" "$*" >> "$TEST_DOWNLOADS"
[ "${TEST_FAIL:-0}" = 0 ] || exit 5
while [ "$#" -gt 0 ]; do
  case "$1" in -O|-o) shift; output=$1;; esac
  shift
done
cp "$TEST_PACKAGE" "$output"
'''
    run('neither downloader installed', '--check', success=False, message='curl или wget')
    executable(tools / 'wget', downloader)
    run('wget package verification', '--check')
    assert downloads.read_text().splitlines()[-1].startswith('wget ') and not runtime.exists()
    bad = root / 'bad.tar.gz'
    bad.write_bytes(package.read_bytes() + b'corrupt')
    run('wget checksum rejection', '--check', success=False, message='контрольная сумма не совпала',
        TEST_PACKAGE=str(bad))
    run('wget download failure', success=False, message='пакет не скачан', TEST_FAIL='1')
    assert not runtime.exists() and not owner.exists()
    run('wget clean install')
    settings.write_text('user configuration')
    run('wget update', '--update')
    assert actions.read_text().splitlines() == ['install', '--update']
    assert settings.read_text() == 'user configuration'
    executable(tools / 'curl', downloader)
    run('curl preferred', '--check')
    assert downloads.read_text().splitlines()[-1].startswith('curl ')
    count = len(downloads.read_text().splitlines())
    run('curl failure cannot fall back', '--check', success=False, TEST_FAIL='1')
    assert len(downloads.read_text().splitlines()) == count + 1
    assert downloads.read_text().splitlines()[-1].startswith('curl ')
    (tools / 'curl').unlink()
    run('GNU wget validates certificates', '--check', TEST_HELP='GNU Wget')
    assert '--check-certificate=on' in downloads.read_text().splitlines()[-1]
    run('wget without certificate support rejected', '--check', success=False,
        message='проверкой сертификатов HTTPS', TEST_HELP='BusyBox wget')
