#!/bin/sh
# SPDX-License-Identifier: MIT
# Simulated OpenWrt on Linux amd64. No host paths or real downloads.
set -eu
binary=$(realpath "${1:-work/build/amd64/smartdns-core}")
if [ "$#" -eq 1 ] || [ "$#" -eq 0 ]; then
 exec unshare -m -n --propagation private sh "$0" "$binary" "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)"
fi
test "$(readlink /proc/self/ns/net)" != "$2"
test "$(readlink /proc/self/ns/mnt)" != "$3"
ip link set lo up
mount -t tmpfs tmpfs /etc
mount -t tmpfs tmpfs /usr/sbin
mount -t tmpfs tmpfs /opt
mkdir /etc/smartdns-manager-install
touch /etc/openwrt_release
ln -s "$binary" /usr/sbin/smartdns-manager
echo '{"product":"SmartDNS Manager","layout":"c11-clean-v1","platform":"openwrt","committed":true}' >/etc/smartdns-manager-install/owner.json
ln -s "$(command -v curl)" /usr/sbin/local-curl
cat >/usr/sbin/curl <<'EOF'
#!/bin/sh
if [ "$2" = --noproxy ]; then exec /usr/sbin/local-curl "$@"; fi
while [ "$1" != -o ]; do shift; done
echo "$3" >> /etc/requests
case "$3" in
 */latest) cp /etc/release "$2";;
 *) echo unsigned > "$2";;
esac
EOF
chmod +x /usr/sbin/curl
export PATH=/usr/sbin:$PATH TZ=UTC0
python3 - "$binary" <<'PY'
import datetime,json,pathlib,subprocess,sys,time,urllib.request
binary=sys.argv[1]
data=pathlib.Path('/etc/smartdns-manager')
log=pathlib.Path('/etc/requests')
state=data/'manager-update.json'
config=data/'config.json'
subprocess.run([binary,'init','--data',data],check=True)
conf=data/'dns.conf'
conf.write_text(f'listen 127.0.0.1:5354\nhosts {data}/active.hosts\nupstream https://127.0.0.1:9/dns-query\ncache_size 256\n')
original=json.loads(config.read_text())
assert not original.get('manager_update',{}).get('enabled')
def cli(*args,valid=True):
    p=subprocess.run([binary,'auto-update',*args],capture_output=True,timeout=15)
    assert (p.returncode==0)==valid,(args,p.stderr)
    return p.stdout.decode()
assert '04:00' in cli('status')
assert '00:00' in cli('on','00:00')
assert '00:00' in cli('off')
assert '00:00' in cli('on')
assert '23:59' in cli('on','23:59')
before=config.read_bytes()
for value in ('24:00','00:60','3:00','12:34:56','10:xx','-1:00'):
    cli('on',value,valid=False)
cli('off','03:30',valid=False)
assert config.read_bytes()==before
cli('off')
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def current():
    with opener.open('http://127.0.0.1:8092/api/config',timeout=2) as reply:
        return json.load(reply)
child=subprocess.Popen([binary,'serve','--data',data,'--dns-config',conf])
try:
    for i in range(60):
        try:
            if current(): break
        except OSError: time.sleep(.1)
    assert current()['manager_update']=={'minute':1439,'enabled':False}
    # Keep this control test outside the current UTC minute.
    at='03:30' if datetime.datetime.now().hour!=3 else '04:30'
    expected=210 if at=='03:30' else 270
    assert at in cli('on',at)
    assert current()['manager_update']=={'minute':expected,'enabled':True}
    assert at in cli('off')
    assert current()['manager_update']=={'minute':expected,'enabled':False}
    saved=json.loads(config.read_text())
    assert saved.pop('manager_update')=={'minute':expected,'enabled':False} and saved==original
finally:
    child.terminate()
    child.wait(timeout=10)
print('SSH: offline, live panel, validation, saved time and unchanged DNS settings passed')
def check(enabled,offset,stage,zone=0):
    now=datetime.datetime.now(datetime.timezone(datetime.timedelta(minutes=zone)))
    minute=(now.hour*60+now.minute+offset)%1440
    config.write_text(json.dumps(dict(original,manager_update=dict(enabled=enabled,minute=minute))))
    child=subprocess.Popen([binary,'serve','--data',data,'--dns-config',conf,'--listen','127.0.0.1:8092'])
    try:
        for i in range(60 if stage else 10):
            time.sleep(.1)
            assert child.poll() is None
            if stage and state.exists() and json.loads(state.read_text())['stage']==stage: break
        if stage: assert json.loads(state.read_text())['stage']==stage
    finally:
        child.terminate()
        child.wait(timeout=10)
meta=pathlib.Path('/etc/release')
meta.write_text('{"tag_name":"v0.0.1"}')
# Keep the restart test in one local minute even on slow CI.
if datetime.datetime.now().second >= 48:
    time.sleep(61-datetime.datetime.now().second)
check(False,0,None)
check(True,10,None)
assert not log.exists()
check(True,0,'current')
check(True,0,None)
assert len(log.read_text().splitlines())==1
state.unlink()
meta.write_text('{"tag_name":"v99.0.0","assets":[{"name":"smartdns-manager-v99.0.0-openwrt-amd64.tar.gz"}]}')
check(True,0,'failed')
assert 'Подпись' in json.loads(state.read_text())['message']
assert len(log.read_text().splitlines())==3
print('Schedule: disabled, outside window, current, restart deduplication and unsigned package rejection passed')
# Router TZ is authoritative even when the static process inherited UTC.
tz=pathlib.Path('/etc/TZ')
tz.write_text('MSK-3\n')
state.unlink()
meta.write_text('{"tag_name":"v0.0.1"}')
if datetime.datetime.now().second >= 48:
    time.sleep(61-datetime.datetime.now().second)
check(True,0,'current',180)
check(True,0,None,180)
assert len(log.read_text().splitlines())==4

def verify_clock(url,offset):
    before=datetime.datetime.now(datetime.timezone(datetime.timedelta(minutes=offset))).strftime('%H:%M')
    with opener.open(url+'/api/manager-update/status',timeout=3) as reply:
        info=json.load(reply)
    after=datetime.datetime.now(datetime.timezone(datetime.timedelta(minutes=offset))).strftime('%H:%M')
    assert info['router_time'] in (before,after), (info,before,after)

state.unlink()
config.write_text(json.dumps(dict(original,manager_update=dict(enabled=False,minute=240))))
child=subprocess.Popen([binary,'serve','--data',data,'--dns-config',conf])
try:
    for i in range(60):
        try:
            if current():break
        except OSError:time.sleep(.1)
    verify_clock('http://127.0.0.1:8092',180)
    tz.write_text('NPT-5:45\n')
    verify_clock('http://127.0.0.1:8092',345)
    if datetime.datetime.now().second>=45:
        time.sleep(61-datetime.datetime.now().second)
    local_now=datetime.datetime.now(datetime.timezone(datetime.timedelta(minutes=345))).strftime('%H:%M')
    assert local_now in cli('on',local_now)
    for i in range(150):
        if state.exists() and json.loads(state.read_text())['stage']=='current':break
        time.sleep(.1)
    assert json.loads(state.read_text())['stage']=='current'
    assert len(log.read_text().splitlines())==5
finally:
    child.terminate()
    child.wait(timeout=10)
print('Router time: Moscow, live switch to Nepal and scheduled checks passed')
# Verify daylight saving rules using a fixed UTC instant in each season.
clock_binary=pathlib.Path(binary).with_name('test_update_version')
if not clock_binary.is_file():
    clock_binary=pathlib.Path(binary).parent/'cmake/test_update_version'
if clock_binary.is_file():
    tz.write_text('CET-1CEST,M3.5.0/2,M10.5.0/3\n')
    for month,expected in ((1,'2026-01-15 13:00 +0100'),(7,'2026-07-15 14:00 +0200')):
        stamp=int(datetime.datetime(2026,month,15,12,tzinfo=datetime.timezone.utc).timestamp())
        actual=subprocess.check_output([clock_binary,'--router-clock',str(stamp)],text=True).strip()
        assert actual==expected,(actual,expected)
    print('Router time: seasonal UTC offsets passed')
# Switch only the private namespace to Keenetic paths and a custom port.
pathlib.Path('/etc/openwrt_release').unlink()
tz.write_text('MSK-3\n')
keen=pathlib.Path('/opt/etc/smartdns-manager')
keen.mkdir(parents=True)
subprocess.run([binary,'init','--data',keen,'--listen','127.0.0.1:18092'],check=True)
assert '04:00' in cli('status')
child=subprocess.Popen([binary,'serve','--dns-config',conf])
try:
    url='http://127.0.0.1:18092/api/config'
    for i in range(60):
        try:
            with opener.open(url,timeout=2): break
        except OSError: time.sleep(.1)
    assert '18:15' in cli('on','18:15')
    with opener.open(url,timeout=2) as reply:
        assert json.load(reply)['manager_update']=={'minute':1095,'enabled':True}
    assert '18:15' in cli('off')
    verify_clock('http://127.0.0.1:18092',180)
finally:
    child.terminate()
    child.wait(timeout=10)
print('Keenetic paths and custom panel port passed')
PY
