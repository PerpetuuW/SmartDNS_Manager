#!/usr/bin/env python3
"""Black-box verification of the C11 panel, rules, snapshots and independent DNS."""
import argparse,base64,concurrent.futures,copy,gzip,hashlib,io,json,os,pathlib,resource,shlex,signal,socket,struct,subprocess,tarfile,tempfile,time,urllib.error,urllib.request
from datetime import datetime
from project_version import VERSION

ROOT=pathlib.Path(__file__).resolve().parents[1]

p=argparse.ArgumentParser();p.add_argument('--binary',default='work/build/amd64/smartdns-core');a=p.parse_args();BINARY=str((ROOT/a.binary).resolve());ENV=os.environ.copy();OPENER=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def port():
 s=socket.socket();s.bind(('127.0.0.1',0));n=s.getsockname()[1];s.close();return n
def request(base,path,method='GET',data=None,raw=False,expected=200,headers=None,timeout=45):
 body=data if isinstance(data,bytes) else None if data is None else json.dumps(data).encode()
 req=urllib.request.Request(base+path,data=body,method=method,headers={'Content-Type':'application/json',**(headers or {})})
 try:r=OPENER.open(req,timeout=timeout)
 except urllib.error.HTTPError as e:r=e
 with r:
  b=r.read();assert r.status==expected,(path,r.status,b[:700]);return b if raw else json.loads(b)
def query(address,name,kind=1):
 q=struct.pack('!6H',123,0x100,1,0,0,0)+b''.join(bytes([len(x)])+x.encode() for x in name.split('.'))+b'\0'+struct.pack('!HH',kind,1)
 with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:s.settimeout(3);s.sendto(q,address);r=s.recv(65535)
 return r
def utc(value):
 return datetime.strptime(value,'%Y-%m-%dT%H:%M:%SZ')

def test_background_reads():
 # Keep an actual DNS-AI scan waiting, with no exchanges on the public network.
 with tempfile.TemporaryDirectory(prefix='sdm-background-') as directory, socket.socket(type=socket.SOCK_DGRAM) as bootstrap:
  d=pathlib.Path(directory);data=d/'data';conf=d/'dns.conf';dns_port,web_port=port(),port();base=f'http://127.0.0.1:{web_port}'
  bootstrap.bind(('127.0.0.1',0))
  subprocess.run([BINARY,'init','--data',str(data)],env=ENV,check=True)
  cfg=json.loads((data/'config.json').read_text());cfg['auto_update']=False
  cfg['groups']=[{'id':'chat','name':'ChatGPT','enabled':True,'ai_dns':True}];cfg['rule_groups']={'chatgpt.com':'chat'}
  (data/'config.json').write_text(json.dumps(cfg))
  (data/'dns-ai-catalog.json').write_text(json.dumps({'checked':int(time.time()),'catalog':{'schema':2,'providers':[{'id':'fixture','name':'Fixture','enabled':True,'endpoints':[{'protocol':'doh','url':'https://resolver.example/dns-query','status':'confirmed','services':['chatgpt']}]}]}}))
  conf.write_text(f'listen 127.0.0.1:{dns_port}\nhosts {data}/active.hosts\nupstream https://127.0.0.1:9/dns-query\nbootstrap 127.0.0.1:{bootstrap.getsockname()[1]}\ncache_size 256\n')
  core=subprocess.Popen([BINARY,'dns','-c',str(conf)],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  panel=subprocess.Popen([BINARY,'serve','--data',str(data),'--dns-config',str(conf),'--listen',f'127.0.0.1:{web_port}'],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  scan=None
  try:
   for _ in range(250):
    for children in pathlib.Path(f'/proc/{panel.pid}/task').glob('*/children'):
     try:
      for child in children.read_text().split():
       if b'ai-dns-scan' in pathlib.Path(f'/proc/{child}/cmdline').read_bytes().split(b'\0'):
        os.kill(int(child),signal.SIGSTOP);scan=int(child);break
     except (OSError,ProcessLookupError):pass
     if scan:break
    if scan:break
    time.sleep(.02)
   assert scan,'DNS-AI scan was not started'
   with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
    write=pool.submit(request,base,'/api/config','PUT',cfg,timeout=10)
    try:
     time.sleep(.1);assert not write.done(),'Settings writer must wait for the background scan'
     for path in ('/api/status?summary=1','/api/backups','/api/ai-dns','/api/dns-profile','/api/records?limit=1','/api/dns-catalog'):
      assert request(base,path,timeout=2) is not None,path
     assert not write.done(),'A write ran while the scan was stopped'
    finally:
     os.kill(scan,signal.SIGKILL);scan=None
    assert write.result(timeout=5)['saved']
   print('Panel reads and navigation stay available during a background DNS-AI scan',flush=True)
  finally:
   if scan:
    try:os.kill(scan,signal.SIGKILL)
    except ProcessLookupError:pass
   for child in (panel,core):
    if child.poll() is None:child.terminate()
    try:child.wait(timeout=10)
    except subprocess.TimeoutExpired:child.kill();child.wait()

test_background_reads()
with tempfile.TemporaryDirectory(prefix='sdm-native-') as directory:
 d=pathlib.Path(directory);data=d/'data';conf=d/'dns.conf';pid=d/'dns.pid';init=d/'service';dns_port,web_port=port(),port();base=f'http://127.0.0.1:{web_port}'
 subprocess.run([BINARY,'init','--data',str(data)],env=ENV,check=True)
 cfg=json.loads((data/'config.json').read_text());cfg['auto_update']=False;(data/'config.json').write_text(json.dumps(cfg))
 state_path=data/'state.json'
 state=json.loads(state_path.read_text())
 state_path.write_text(json.dumps({**state,'history':{}}))
 invalid_state=subprocess.run([BINARY,'serve','--data',str(data)],env=ENV,capture_output=True,timeout=5)
 assert invalid_state.returncode==1 and b'state.json' in invalid_state.stderr
 state['diagnostics']=None
 state_path.write_text(json.dumps(state))
 conf.write_text(f'listen 127.0.0.1:{dns_port}\nhosts {data}/active.hosts\nupstream https://127.0.0.1:9/dns-query\ncache_size 256\n')
 init.write_text('#!/bin/sh\ncase "$1" in\nstart) '+shlex.quote(BINARY)+' dns -c '+shlex.quote(str(conf))+' > '+shlex.quote(str(d/'dns-restarts.log'))+' 2>&1 < /dev/null & echo $! > '+shlex.quote(str(pid))+'; sleep 1;;\nstop) if [ -f '+shlex.quote(str(pid))+' ]; then kill -TERM "$(cat '+shlex.quote(str(pid))+')" 2>/dev/null || true; sleep 1; fi;;\nrestart) "$0" stop; "$0" start;;\nesac\n');init.chmod(0o755)
 logs=[];children=[]
 def launch(mode,*args):
  log=(d/(mode+'-'+str(len(logs))+'.log')).open('w+');logs.append(log);child=subprocess.Popen([BINARY,mode,*map(str,args)],env=ENV,stdout=log,stderr=subprocess.STDOUT,restore_signals=(mode!='serve'));children.append(child);return child
 core=launch('dns','-c',conf);pid.write_text(str(core.pid));panel=launch('serve','--data',data,'--dns-config',conf,'--dns-init',init,'--listen',f'127.0.0.1:{web_port}')
 try:
  for attempt in range(200):
   try:
    status=request(base,'/api/status')
    if status.get('dns_ok') and status.get('dns_running'):break
   except OSError:pass
   time.sleep(.05)
  else:raise AssertionError('panel not ready')
  assert status['dns_ok'] and status['dns_running'] and status['version']==VERSION,status
  assert request(base,'/api/status?summary=1')['state'] == {
      k:status['state'][k] for k in ('last_error','pending','applied')}
  request(base,'/api/unknown',expected=404)
  request(base,'/api/status',expected=403,headers={'Host':'panel.example.test'})
  request(base,'/api/export?kind=config',expected=403,headers={'Host':'panel.example.test'})
  assert request(base.replace('127.0.0.1','localhost'),'/api/status')['version']==VERSION
  for headers in ({'Sec-Fetch-Site':'cross-site'}, {'Sec-Fetch-Site':'same-site'},
                  {'Origin':'http://other.example.test'}, {'Origin':'null'}):
   request(base,'/api/cache','POST',{},expected=403,headers=headers)
  request(base,'/api/cache','POST',{},expected=415,headers={'Content-Type':'text/plain'})
  request(base,'/api/cache','POST',{},expected=415,headers={'Content-Type':'application/jsonp'})
  request(base,'/api/cache','POST',{},headers={
   'Content-Type':'application/json; charset=utf-8','Origin':base,'Sec-Fetch-Site':'same-origin'})
  page = request(base,'/',raw=True)
  assert b'{{MANAGER_VERSION}}' not in page
  compressed = request(base,'/',raw=True,headers={'Accept-Encoding':'br, gzip;q=1.0'})
  assert gzip.decompress(compressed) == page
  assert request(base,'/',raw=True,headers={'Accept-Encoding':'gzip;q=0, br'}) == page
  assert b'data-tab' not in page
  web=ROOT/'manager/web'
  for name in ('winter-tree.webp','world-map.webp'):
   asset=web/name
   with OPENER.open(base+'/'+name,timeout=15) as image:
    assert image.headers.get_content_type()=='image/webp' and image.read()==asset.read_bytes()
   assert gzip.decompress(request(base,'/'+name,raw=True,headers={'Accept-Encoding':'gzip'}))==asset.read_bytes()
  bundle=request(base,'/observe.js',raw=True)
  for asset in web.iterdir():
   if asset.suffix not in ('.js','.css'):continue
   path='/'+asset.name
   if path.encode() in page:
    assert len(request(base,path,raw=True))>100,asset.name
   else:
    assert asset.suffix=='.js' and asset.read_bytes() in bundle,asset.name
  catalog = request(base,'/api/dns-catalog')
  assert catalog['catalog']['schema'] == 2 and catalog['catalog']['providers']
  subscription = {'id':'fixture-dns','name':'Local test','url':'https://example.com/dns.txt','enabled':False,'interval_minutes':30}
  cfg['dns_subscriptions'] = [subscription]
  request(base,'/api/config','PUT',cfg)
  assert request(base,'/api/config')['dns_subscriptions'] == [subscription]
  assert request(base,'/api/dns-subscriptions') == {}
  assert request(base,'/api/dns-subscriptions?id=fixture-dns') == {}
  schedule='/api/update-schedule'
  for invalid in (-1,1440,1.5,'00:00',None):
   request(base,schedule,'PUT',{'enabled':True,'minute':invalid},expected=400)
  request(base,schedule,'PUT',{'enabled':'yes','minute':240},expected=400)
  for enabled,minute in [(True,0),(True,1439),(False,240)]:
   choice={'enabled':enabled,'minute':minute}
   assert request(base,schedule,'PUT',choice)==choice
   assert json.loads((data/'config.json').read_text())['manager_update']==choice
  update=request(base,'/api/manager-update/status')
  datetime.strptime(update['router_time'], '%H:%M')
  assert update['current']==VERSION and update['stage']=='idle' and update['supported'] is False
  request(base,'/api/manager-update/upload','POST',b'\x1f\x8b\x00',expected=403)
  request(base,'/api/manager-update/check','POST',expected=403,headers={'X-SmartDNS-Update':'1','Sec-Fetch-Site':'cross-site'})
  request(base,'/api/manager-update/check','POST',expected=409,headers={'X-SmartDNS-Update':'1','Sec-Fetch-Site':'same-origin'})
  removal='/api/manager-update/uninstall';confirmed='УДАЛИТЬ'.encode()
  trusted={'X-SmartDNS-Update':'1','Sec-Fetch-Site':'same-origin'}
  request(base,removal,'POST',confirmed,expected=403)
  request(base,removal,'POST',confirmed,expected=403,headers={**trusted,'Host':'example.test'})
  request(base,removal,'POST',confirmed,expected=403,headers={**trusted,'Sec-Fetch-Site':'cross-site'})
  request(base,removal,'POST',confirmed,expected=409,headers=trusted)
  access='/api/panel-access'; proxy={'Host':'panel.example.test:8443'}
  proxied={**proxy,'Origin':'https://panel.example.test:8443','Sec-Fetch-Site':'same-origin'}
  assert request(base,'/api/config')['reverse_proxy'] is False
  request(base,access,'PUT',{'reverse_proxy':'true'},expected=400)
  request(base,access,'PUT',{'reverse_proxy':True},expected=403,headers=proxied)
  assert request(base,access,'PUT',{'reverse_proxy':True}) is True
  assert json.loads((data/'config.json').read_text())['reverse_proxy'] is True
  assert request(base,'/api/status',headers=proxy)['version']==VERSION
  request(base,'/api/cache','POST',{},headers=proxied)
  for headers in ({'Origin':'https://other.example.test:8443'},
                  {'Origin':'https://panel.example.test'},
                  {'Sec-Fetch-Site':'cross-site'}):
   request(base,'/api/cache','POST',{},expected=403,headers={**proxied,**headers})
  request(base,'/api/cache','POST',{},expected=415,headers={**proxied,'Content-Type':'text/plain'})
  request(base,removal,'POST',confirmed,expected=403,headers={**proxied,**trusted})
  assert request(base,access,'PUT',{'reverse_proxy':False},headers=proxied) is False
  assert json.loads((data/'config.json').read_text())['reverse_proxy'] is False
  request(base,'/api/status',expected=403,headers=proxy)
  legacy=request(base,'/api/config');legacy.pop('reverse_proxy')
  request(base,'/api/config','PUT',legacy)
  request(base,'/api/status',expected=403,headers=proxy)
  cfg=request(base,'/api/config');original=copy.deepcopy(cfg)
  assert [(s['id'],s['name']) for s in cfg['sources']]==[
   ('russiafancy','RussiaFancyLists Smart'),('astracat','AstraCat')]
  assert cfg['query_log_enabled'] is False
  assert cfg['hosts_enabled'] is False and not any(s['enabled'] for s in cfg['sources'])
  active=(data/'active.hosts').read_text()
  assert '# smartdns-disable-local\n' in active
  assert all(line.startswith('#') or not line or line.endswith('.snapshot.smartdns.example.com') for line in active.splitlines())
  def hosts_mode(enabled,**extra):
   return request(base,'/api/action','POST',dict(action='set-hosts-mode',enabled=enabled,**extra))
  assert hosts_mode(True)['applied']
  assert request(base,'/api/status?summary=1')['applied_hosts_enabled'] is True
  assert hosts_mode(False)['applied']
  # A pending manual record needs consent. A changed draft invalidates consent.
  draft=copy.deepcopy(cfg)
  draft['manual']['mode.test']=['1.1.1.1']
  request(base,'/api/config','PUT',draft)
  prompt=hosts_mode(True)
  assert prompt['other_changes'] and prompt['confirmation']
  assert request(base,'/api/config')['hosts_enabled'] is False
  assert request(base,'/api/status?summary=1')['applied_hosts_enabled'] is False
  draft['manual']['mode.test']=['8.8.8.8']
  request(base,'/api/config','PUT',draft)
  updated=hosts_mode(True,confirmation=prompt['confirmation'])
  assert updated['confirmation']!=prompt['confirmation']
  backup_dir=data/'backups'
  backup_dir.rename(data/'backups.saved')
  backup_dir.touch()
  try:
   request(base,'/api/action','POST',dict(action='set-hosts-mode',enabled=True,
           confirmation=updated['confirmation']),expected=400)
   assert request(base,'/api/config')['hosts_enabled'] is False
   assert request(base,'/api/status?summary=1')['applied_hosts_enabled'] is False
  finally:
   backup_dir.unlink()
   (data/'backups.saved').rename(backup_dir)
  assert hosts_mode(True,confirmation=updated['confirmation'])['applied']
  assert query(('127.0.0.1',dns_port),'mode.test')[-4:]==socket.inet_aton('8.8.8.8')
  request(base,'/api/config','PUT',cfg)
  prompt=hosts_mode(False)
  assert prompt['other_changes'] and hosts_mode(False,confirmation=prompt['confirmation'])['applied']
  assert (data/'active.hosts').read_text()==active
  request(base,'/api/config','PUT',b'{} {}',expected=400)
  bad=copy.deepcopy(cfg);bad['sources'][0]['url']='http://example.com/list';request(base,'/api/config','PUT',bad,expected=400)
  for field,value in [('manual',{'null.test':[None]}),('exclusions',[None]),('disabled_imported_groups',[None])]:
   invalid=copy.deepcopy(cfg);invalid[field]=value;request(base,'/api/config','PUT',invalid,expected=400)
  source='# group: Games\n1.1.1.1 dual.test\n2606:4700:4700::1111 dual.test\n# group: Сервисы\n9.9.9.9 other.test\n1.1.1.1 ПРИМЕР.РФ\n'
  request(base,'/api/action','POST',{'action':'import','id':'localtest','content':source})
  request(base,'/api/action','POST',{'action':'import','id':'bad','content':'bad-address x.test'},expected=400)
  for s in cfg['sources']:s['enabled']=False
  cfg['sources'].append(dict(id='localtest',name='Local source',description='',url='local:localtest',format='hosts',enabled=True,priority=10,interval_hours=6,import_groups=True))
  cfg['hosts_enabled']=True;cfg['manual']['MANUAL.TEST']=['8.8.8.8'];request(base,'/api/config','PUT',cfg)
  request(base,'/api/action','POST',{'action':'update','id':'localtest','force':True})
  checked=request(base,'/api/status')['state']['sources']['localtest']
  success=utc(checked['success'])
  assert (utc(checked['next'])-success).total_seconds()==6*3600
  for interval in (10,30,60,120,180,360,720,1440):
   candidate=copy.deepcopy(cfg);candidate['interval_minutes']=interval
   candidate['sources'][-1].pop('interval_hours')
   candidate['sources'][-1]['interval_minutes']=1440
   request(base,'/api/config','PUT',candidate)
   rescheduled=request(base,'/api/status')
   assert rescheduled['state']['sources']['localtest']['next']==rescheduled['next_update']
   delay=(utc(rescheduled['next_update'])-success).total_seconds()
   assert delay==interval*60,(interval,delay)
  candidate['interval_hours']=6;candidate.pop('interval_minutes')
  candidate['sources'][-1]['interval_minutes']=30
  request(base,'/api/config','PUT',candidate)
  next_check=request(base,'/api/status')['next_update']
  assert (utc(next_check)-success).total_seconds()==1800
  candidate['sources'][-1]['interval_minutes']=5
  request(base,'/api/config','PUT',candidate,expected=400)
  request(base,'/api/config','PUT',cfg)
  records=request(base,'/api/records');assert records['total']==4,records
  # Overlapping subscriptions keep every alternative and the chosen source.
  overlap=copy.deepcopy(cfg)
  overlap['sources'].append(dict(overlap['sources'][-1],id='second',url='local:second',priority=20))
  request(base,'/api/action','POST',{'action':'import','id':'second','content':'8.8.8.8 dual.test\n'})
  request(base,'/api/config','PUT',overlap)
  request(base,'/api/action','POST',{'action':'update','id':'second','force':True})
  for owner in ('localtest','second'):
   overlap['selected']['dual.test']=owner
   request(base,'/api/config','PUT',overlap)
   row,=request(base,'/api/records?q=dual.test')['rows']
   assert row['source']==owner and [v['source'] for v in row['conflicts']]==['localtest','second'],row
   assert row['ips']==next(v['ips'] for v in row['conflicts'] if v['source']==owner)
  request(base,'/api/config','PUT',cfg)
  # A local upload creates and loads its subscription as one action.
  uploaded_source={**cfg['sources'][0],'id':'one-step-file','name':'Uploaded','enabled':False,'url':'local:one-step-file'}
  upload={'action':'import-source','source':uploaded_source,'content':'1.1.1.1 upload.test\n'}
  # A failed first cache write must leave the ID available for a retry.
  cache_dir=data/'cache'
  cache_dir.rename(data/'cache.saved')
  try:
   cache_dir.write_text('blocked')
   request(base,'/api/action','POST',upload,expected=400)
   assert all(v['id']!='one-step-file' for v in request(base,'/api/config')['sources'])
   assert 'one-step-file' not in request(base,'/api/status')['state']['sources']
   assert not (data/'imports/one-step-file.hosts').exists()
  finally:
   cache_dir.unlink()
   (data/'cache.saved').rename(cache_dir)
  request(base,'/api/action','POST',upload)
  assert any(v['id']=='one-step-file' for v in request(base,'/api/config')['sources'])
  assert request(base,'/api/status')['state']['sources']['one-step-file']['domains']==1
  request(base,'/api/action','POST',{**upload,'content':'8.8.8.8 changed.test\n'},expected=400)
  request(base,'/api/config','PUT',cfg)
  groups=request(base,'/api/imported-groups');assert sorted(g['name'] for g in groups)==['Games','Сервисы'],groups
  gid='auto:'+hashlib.sha256(b'localtest\0games').hexdigest()[:32];assert next(g for g in groups if g['name']=='Games')['id']==gid
  # Text import uses the existing HOSTS parser and saves only after confirmation.
  original=request(base,'/api/config'); active_before=(data/'active.hosts').read_bytes()
  def bulk(content,confirmation=None,expected=200):
   body={'action':'import-manual-hosts','content':content}
   if confirmation is not None:body['confirmation']=confirmation
   return request(base,'/api/action','POST',body,expected=expected)
  rejected=bulk('1.1.1.1 safe.test\n\n192.168.1.10 nas.home.arpa',expected=400)
  assert 'Строка 3' in rejected['error'] and 'Разрешить специальные и локальные IP' in rejected['error']
  rejected=bulk('# group: Дом\nfd00::10 nas.home.arpa',expected=400)
  assert 'Строка 2' in rejected['error'] and 'Разрешить специальные и локальные IP' in rejected['error']
  assert 'Строка 3' in bulk('1.1.1.1 safe.test\n\nwrong bad.test',expected=400)['error']
  assert 'Строка 3' in bulk('1.1.1.1 safe.test\n\n# group:',expected=400)['error']
  assert 'Строка 4' in bulk('# group: Дом\n1.1.1.1 duplicate.test\n# group: Работа\n8.8.8.8 duplicate.test',expected=400)['error']
  assert request(base,'/api/config')==original and (data/'active.hosts').read_bytes()==active_before
  draft=copy.deepcopy(original);draft['allow_special']=True
  draft['groups'].append(dict(id='work-existing',name='Работа',enabled=False))
  draft['manual']['replace.test']=['1.1.1.1'];draft['pinned']['replace.test']='1.1.1.1'
  draft['rule_groups']['replace.test']='work-existing'
  request(base,'/api/config','PUT',draft)
  draft=request(base,'/api/config')
  text=('\ufeff8.8.8.8 replace.test\n9.9.9.9 dual.test\n192.168.1.30 plain.home.arpa\n\n# group: Дом\n'
        '192.168.1.10 nas.home.arpa printer.home.arpa\n192.168.1.10 NAS.HOME.ARPA. # duplicate\n'
        'fd00::10 nas.home.arpa\n192.168.1.20 *.local.test\n# group: работа\n10.10.10.10 git.example.com\n').replace('\n','\r\n')
  result=bulk(text)
  assert (result['added'],result['changed'],result['unchanged'],result['duplicates'],result['conflicts'])==(6,1,0,1,2),result
  assert result['groups']==['Дом'] and any(row['pin_removed'] for row in result['warnings'])
  assert request(base,'/api/config')==draft and (data/'active.hosts').read_bytes()==active_before
  # A concurrent settings edit invalidates the displayed preview without overwriting it.
  draft['diagnostic_retries']=3
  request(base,'/api/config','PUT',draft)
  renewed=bulk(text,result['confirmation'])
  assert renewed['confirmation']!=result['confirmation'] and not renewed.get('saved')
  assert request(base,'/api/config')==draft
  assert bulk(text,renewed['confirmation'])['saved']
  saved=request(base,'/api/config');home=next(group for group in saved['groups'] if group['name']=='Дом')
  assert home['enabled'] and not home.get('dns') and not home.get('ai_dns')
  assert saved['manual']['nas.home.arpa']==['192.168.1.10','fd00::10']
  assert saved['manual']['*.local.test']==['192.168.1.20'] and saved['manual']['replace.test']==['8.8.8.8']
  assert saved['manual']['plain.home.arpa']==['192.168.1.30'] and 'plain.home.arpa' not in saved['rule_groups']
  assert 'replace.test' not in saved['pinned'] and saved['rule_groups']['replace.test']=='work-existing'
  assert saved['rule_groups']['nas.home.arpa']==saved['rule_groups']['printer.home.arpa']==home['id']
  assert saved['rule_groups']['git.example.com']=='work-existing' and not next(g for g in saved['groups'] if g['id']=='work-existing')['enabled']
  assert saved['diagnostic_retries']==3 and saved['sources']==draft['sources']
  assert (data/'active.hosts').read_bytes()==active_before
  repeated=bulk(text);assert repeated['unchanged']==7 and repeated['added']==repeated['changed']==0 and not repeated['groups'],repeated
  config_bytes=(data/'config.json').read_bytes();config_mtime=(data/'config.json').stat().st_mtime_ns
  assert bulk(text,repeated['confirmation'])['saved']
  assert (data/'config.json').read_bytes()==config_bytes and (data/'config.json').stat().st_mtime_ns==config_mtime
  local_preview=request(base,'/api/action','POST',{'action':'preview'})
  request(base,'/api/action','POST',{'action':'apply','hash':local_preview['hash']})
  assert query(('127.0.0.1',dns_port),'nas.home.arpa')[-4:]==socket.inet_aton('192.168.1.10')
  assert query(('127.0.0.1',dns_port),'nas.home.arpa',28)[-16:]==socket.inet_pton(socket.AF_INET6,'fd00::10')
  assert query(('127.0.0.1',dns_port),'host.local.test')[-4:]==socket.inet_aton('192.168.1.20')
  assert query(('127.0.0.1',dns_port),'plain.home.arpa')[-4:]==socket.inet_aton('192.168.1.30')
  print('Manual HOSTS import: preview, duplicate and group handling, IPv4/IPv6, atomic confirmation passed',flush=True)
  request(base,'/api/config','PUT',cfg)
  preview=request(base,'/api/action','POST',{'action':'preview'});request(base,'/api/action','POST',{'action':'apply','hash':preview['hash']})
  # Compare each row with the applied snapshot, including disabled source rows.
  draft=copy.deepcopy(request(base,'/api/config'))
  # Choosing the already effective provider must survive a snapshot without a HOSTS rewrite.
  draft['selected']['dual.test']='localtest'
  request(base,'/api/config','PUT',draft)
  assert request(base,'/api/action','POST',{'action':'preview'})['hash']==preview['hash']
  request(base,'/api/action','POST',{'action':'apply','hash':preview['hash']})
  assert json.loads((data/'active-config.json').read_text())['selected']==draft['selected']
  draft['selected'].pop('dual.test')
  request(base,'/api/config','PUT',draft)
  request(base,'/api/action','POST',{'action':'apply','hash':preview['hash']})
  assert json.loads((data/'active-config.json').read_text())['selected']==draft['selected']
  def record(domain):
   return next(row for row in request(base,'/api/records?q='+domain)['rows'] if row['domain']==domain)
  assert not record('dual.test')['pending'] and not record('manual.test')['pending']
  draft['disabled']=['dual.test'];draft['exclusions']=['dual.test']
  request(base,'/api/config','PUT',draft)
  row=record('dual.test')
  assert not row['enabled'] and row['pending'] and row['exclusion']=='dual.test' and row['ips']
  request(base,'/api/action','POST',{'action':'apply','hash':request(base,'/api/action','POST',{'action':'preview'})['hash']})
  assert not record('dual.test')['pending']
  draft['disabled']=[]
  request(base,'/api/config','PUT',draft)
  row=record('dual.test')
  assert row['enabled'] and row['pending'] and row['exclusion']=='dual.test'
  request(base,'/api/action','POST',{'action':'apply','hash':request(base,'/api/action','POST',{'action':'preview'})['hash']})
  assert not record('dual.test')['pending'] and record('dual.test')['exclusion']=='dual.test'
  request(base,'/api/config','PUT',cfg)
  request(base,'/api/action','POST',{'action':'apply','hash':request(base,'/api/action','POST',{'action':'preview'})['hash']})
  guarded=copy.deepcopy(cfg)
  guarded['guard_changes']=True
  guarded['manual'].update({f'guard-{i}.example':['1.1.1.1'] for i in range(32)})
  request(base,'/api/config','PUT',guarded)
  assert request(base,'/api/action','POST',{'action':'apply-rules'})['applied']
  request(base,'/api/config','PUT',cfg)
  reduced=request(base,'/api/action','POST',{'action':'apply-rules'})
  assert reduced['diff']['suspicious'] and 'applied' not in reduced
  assert query(('127.0.0.1',dns_port),'guard-0.example')[-4:]==socket.inet_aton('1.1.1.1')
  request(base,'/api/action','POST',{'action':'apply','hash':reduced['hash']})
  # A read failure must never turn the previous snapshot into an empty baseline.
  active_file=data/'active.hosts'
  saved=data/'saved.hosts'
  active_file.rename(saved)
  try:
   active_file.mkdir()
   failure=request(base,'/api/action','POST',{'action':'preview'},expected=400)
   assert 'HOSTS' in failure['error']
  finally:
   active_file.rmdir()
   saved.rename(active_file)
  # A withdrawn source change must clear the pending snapshot.
  for content,changed in ((source+'8.8.4.4 transient.test\n',True),(source,False)):
   request(base,'/api/action','POST',{'action':'import','id':'localtest','content':content})
   request(base,'/api/action','POST',{'action':'update','id':'localtest','force':True})
   assert bool(request(base,'/api/status?summary=1')['state']['pending'])==changed
   if changed:
    # Neither a failed state write nor a failed config write may commit an edit.
    before=request(base,'/api/config')
    pending=request(base,'/api/status?summary=1')['state']['pending']
    edit={**before,'auto_update':not before['auto_update']}
    for blocked in (state_path,data/'config.json'):
     backup=blocked.with_suffix('.saved')
     blocked.rename(backup)
     try:
      blocked.mkdir()
      request(base,'/api/config','PUT',edit,expected=400)
     finally:
      blocked.rmdir()
      backup.rename(blocked)
     assert request(base,'/api/config')==before
     assert json.loads((data/'config.json').read_text())==before
     assert request(base,'/api/status?summary=1')['state']['pending']==pending
     assert json.loads(state_path.read_text())['pending']==pending
  assert query(('127.0.0.1',dns_port),'dual.test')[-4:]==socket.inet_aton('1.1.1.1')
  assert query(('127.0.0.1',dns_port),'xn--e1afmkfd.xn--p1ai')[-4:]==socket.inet_aton('1.1.1.1')
  assert query(('127.0.0.1',dns_port),'dual.test',28)[-16:]==socket.inet_pton(socket.AF_INET6,'2606:4700:4700::1111')
  trace=request(base,'/api/explain','POST',{'domain':'dual.test','type':'A'});assert trace['path']=='hosts' and trace['group']==gid and trace['source']=='localtest',trace
  trace=request(base,'/api/explain','POST',{'domain':'ПРИМЕР.РФ','type':'A'});assert trace['path']=='hosts' and trace['answers']==['1.1.1.1'],trace
  runtime=request(base,'/api/runtime?limit=10');assert runtime['manager_resources']['available'] and runtime['dns_resources']['available'],runtime
  assert runtime['logging'] is False and runtime['retained']==0 and runtime['total']>0,runtime
  assert runtime['network_incidents']==0 and not runtime['network_incident_active']
  assert runtime['dot_priority_queries']==0
  servers=request(base,'/api/upstreams')
  assert set(servers)=={'upstreams'} and servers['upstreams'],servers
  assert [(s['server'],s['pool']) for s in servers['upstreams']]==[(s['server'],s['pool']) for s in runtime['upstreams']]
  request(base,'/api/journal','POST',{'enabled':True})
  query(('127.0.0.1',dns_port),'manual.test')
  journal=request(base,'/api/runtime?limit=10')
  assert journal['logging'] is True and journal['retained']>0 and journal['capacity']==1024,journal
  query(('127.0.0.1',dns_port),'dual.test',28)
  found=request(base,'/api/runtime?limit=50&q=2606%3A4700%3A4700%3A%3A1111&path=hosts')
  assert found['limit']==50 and any(row['domain']=='dual.test' for row in found['rows']),found
  routing=copy.deepcopy(request(base,'/api/config'))
  routing['groups'].append({'id':'dedicated','name':'Dedicated','enabled':True,'dns':'https://127.0.0.1:8/dns-query'})
  routing['rule_groups']['manual.test']='dedicated'
  routing['groups'].extend([
   {'id':'zone','name':'Zone','enabled':True,'dns':'https://127.0.0.1:6/dns-query'},
   {'id':'subzone','name':'Subzone','enabled':True,'dns':'https://127.0.0.1:7/dns-query'},
  ])
  routing['rule_groups'].update({'*.test':'zone','*.invalid':'zone','*.deep.test':'subzone'})
  invalid=copy.deepcopy(routing)
  invalid['groups'][-1]['dns']='udp://127.0.0.1'
  request(base,'/api/config','PUT',invalid,expected=400)
  routing['rule_groups'].update({'*video.test':'dedicated','*.video.test':'subzone',
   'cdn.video.test':'zone','*stream.example':'zone','*lord*':'zone','lord*':'dedicated',
   '*overlord*':'subzone','*xn--e1afmkfd.xn--p1ai':'dedicated'})
  for pattern in ('*', '*.', '*..test', 'test','**','a*b','*foo','*.bad*','*abc**','abc.*','**bad.com'):
   invalid=copy.deepcopy(routing)
   invalid['rule_groups'][pattern]='zone'
   request(base,'/api/config','PUT',invalid,expected=400)
  invalid=copy.deepcopy(routing)
  invalid['manual']['*.test']=['1.1.1.1']
  request(base,'/api/config','PUT',invalid,expected=400)
  for hosts_enabled in (False,True):
   routing['hosts_enabled']=hosts_enabled
   request(base,'/api/config','PUT',routing)
   pending=request(base,'/api/action','POST',{'action':'preview'})
   assert pending['diff']['hosts_enabled'] is hosts_enabled,pending
   changes=request(base,'/api/group-changes')
   assert request(base,'/api/status?summary=1')['applied_hosts_enabled'] is changes['hosts_enabled']
   assert changes['known'] and ('dedicated' in changes['changed'] or changes['hosts_enabled'] != hosts_enabled),changes
   request(base,'/api/action','POST',{'action':'apply','hash':'stale'},expected=400)
   request(base,'/api/action','POST',{'action':'apply','hash':pending['hash']})
   changes=request(base,'/api/group-changes')
   summary=request(base,'/api/status?summary=1')
   assert summary['applied_hosts_enabled'] is hosts_enabled and summary['dot_priority']=='off',summary
   assert changes['known'] and not changes['changed'] and changes['hosts_enabled'] is hosts_enabled,changes
   trace=request(base,'/api/explain','POST',{'domain':'manual.test','type':'A'})
   imported=request(base,'/api/explain','POST',{'domain':'dual.test','type':'A'})
   if hosts_enabled:
    assert imported['path']=='hosts' and imported['group']==gid,imported
   else:
    assert imported['path']=='group' and imported['group']=='zone',imported
   if hosts_enabled:
    assert trace['path']=='hosts' and trace['answers']==['8.8.8.8'],trace
   else:
    assert trace['path']=='group' and trace['rcode']=='SERVFAIL' and trace['group']=='dedicated',trace
    assert trace['upstream']=='https://127.0.0.1:8/dns-query',trace
   for domain,group in (
    ('video.test','dedicated'),('cdn.video.test','zone'),('a.b.video.test','subzone'),
    ('stream.example','zone'),('a.b.stream.example','zone'),('fakestream.example',None),
    ('lord-cdn.example','dedicated'),('my-lord.example','zone'),('overlord.example','subzone'),
    ('lord.test','zone'),('a.xn--e1afmkfd.xn--p1ai','dedicated'),
    ('site.test','zone'),('a.b.site.test','zone'),('deep.test','zone'),
    ('site.deep.test','subzone'),('site.invalid','zone'),('site.nottest',None),
   ):
    trace=request(base,'/api/explain','POST',{'domain':domain,'type':'A'})
    if group:
     assert trace['path']=='group' and trace['group']==group,trace
    else:
     assert trace['path']!='group',trace
  # Real DNS request, then the same journal filters as the panel.
  sample='mstitelli-lordfilms.ru'
  query(('127.0.0.1',dns_port),sample)
  for term in ('', 'lord', '*lord*', '%2ALORD%2A', 'mstitelli*', '*.ru'):
   result=request(base,'/api/runtime?limit=50&path=group&q='+term)
   assert any(row['domain']==sample and row['group']=='zone' for row in result['rows']),term
  for term in ('lord*','*lordfilms.ru','*.mstitelli-lordfilms.ru'):
   result=request(base,'/api/runtime?limit=50&q='+term)
   assert all(row['domain']!=sample for row in result['rows']),term
  # Named profiles are references. Save, apply and reload must preserve shared
  # IDs, with one health entry per endpoint and no probes for unused profiles.
  named=copy.deepcopy(routing)
  primary='tls://127.0.0.1:19011'
  reserve='https://127.0.0.1:19012/dns-query'
  unused='tls://127.0.0.1:19013'
  named['dns_profiles']=[
   dict(id='media',name='Медиа',server_selection='ordered',upstreams=[primary],fallbacks=[reserve]),
   dict(id='extra',name='Дополнительный',server_selection='fastest',upstreams=[unused],fallbacks=[])]
  for group_id,domain in [('audio','music.example'),('video','video.example')]:
   named['groups'].append(dict(id=group_id,name=group_id,enabled=True,dns_profile_id='media'))
   named['rule_groups'][domain]=group_id
  for patch in [{'upstreams':[]},{'upstreams':['udp://wrong.invalid']},{'fallbacks':[primary]},
                {'name':' '},{'id':'extra'},{'server_selection':'invalid'}]:
   bad=copy.deepcopy(named)
   bad['dns_profiles'][0].update(patch)
   request(base,'/api/config','PUT',bad,expected=400)
  for patch in [{'dns':primary},{'ai_dns':True},{'dns_profile_id':'absent'}]:
   bad=copy.deepcopy(named)
   bad['groups'][-1].update(patch)
   request(base,'/api/config','PUT',bad,expected=400)
  request(base,'/api/config','PUT',named)
  def profile_servers():
   return [s['server'] for s in request(base,'/api/runtime?limit=1')['upstreams'] if s['pool']=='group']
  assert primary not in profile_servers()
  request(base,'/api/action','POST',{'action':'apply-rules'})
  servers=profile_servers()
  assert servers.count(primary)==servers.count(reserve)==1 and unused not in servers,servers
  for domain in ('music.example','video.example'):
   trace=request(base,'/api/explain','POST',{'domain':domain,'type':'A'})
   assert trace['path']=='group' and trace['group']==named['rule_groups'][domain],trace
   assert trace['rcode']=='SERVFAIL' and trace['upstream'] in (primary,reserve,''),trace
  for enabled in (False,True):
   named['dns_profiles'][0]['enabled']=enabled
   request(base,'/api/config','PUT',named)
   if not enabled:
    # Fail the backup write before apply. The saved choice must stay retryable.
    limits=resource.prlimit(panel.pid,resource.RLIMIT_FSIZE)
    resource.prlimit(panel.pid,resource.RLIMIT_FSIZE,(32,limits[1]))
    try:
     request(base,'/api/action','POST',{'action':'apply-rules'},expected=400)
    finally:
     resource.prlimit(panel.pid,resource.RLIMIT_FSIZE,limits)
    assert request(base,'/api/group-changes')['active_profiles']['media'] is True
    assert request(base,'/api/config')['dns_profiles'][0]['enabled'] is False
    assert primary in profile_servers()
   request(base,'/api/action','POST',{'action':'apply-rules'})
   assert request(base,'/api/group-changes')['active_profiles']['media']==enabled
   assert (primary in profile_servers())==enabled
   for domain in ('music.example','video.example'):
    trace=request(base,'/api/explain','POST',{'domain':domain,'type':'A'})
    assert (trace['path']=='group')==enabled,trace
   saved=request(base,'/api/config')
   assert all(g['dns_profile_id']=='media' for g in saved['groups'][-2:])
  named['dns_profiles'][0]['name']='Переименованный'
  request(base,'/api/config','PUT',named)
  changes=request(base,'/api/group-changes')['changed']
  assert changes.get('audio') and changes.get('video'),changes
  assert request(base,'/api/action','POST',{'action':'preview'})['diff']['pending_rules']
  request(base,'/api/action','POST',{'action':'apply-rules'})
  assert not request(base,'/api/group-changes')['changed']
  assert request(base,'/api/action','POST',{'action':'backup'})['config']['dns_profiles']==named['dns_profiles']
  request(base,'/api/config','PUT',{**named,'dns_profiles':[]},expected=400)
  for g in named['groups'][-2:]:g['enabled']=False
  request(base,'/api/config','PUT',named)
  request(base,'/api/action','POST',{'action':'apply-rules'})
  assert not set(profile_servers()).intersection([primary,reserve,unused])
  # Disabling a dedicated DNS route (even a whole zone) must preserve HOSTS.
  disabled_routes=copy.deepcopy(routing)
  for group in disabled_routes['groups']:
   if group['id'] in ('dedicated','zone'): group['enabled']=False
  request(base,'/api/config','PUT',disabled_routes)
  request(base,'/api/action','POST',{'action':'apply-rules'})
  for domain,ip in (('manual.test','8.8.8.8'),('dual.test','1.1.1.1')):
   assert query(('127.0.0.1',dns_port),domain)[-4:]==socket.inet_aton(ip)
  trace=request(base,'/api/explain','POST',{'domain':'site.invalid','type':'A'})
  assert trace['path']!='group',trace
  request(base,'/api/config','PUT',routing)
  request(base,'/api/action','POST',{'action':'apply-rules'})
  backups=request(base,'/api/backups');assert backups
  backup_id=backups[0]['id']
  exported=request(base,'/api/export?kind=backup&id='+backup_id,raw=True)
  assert exported==(data/'backups'/(backup_id+'.json')).read_bytes()
  snapshot=request(base,'/api/action','POST',{'action':'backup'})
  assert snapshot['config']['query_log_enabled'] is True,snapshot['config']['query_log_enabled']
  export_journal='/api/export?kind=journal'
  # Fill and wrap the ring before exporting with recording switched off.
  for _ in range(1025):
   query(('127.0.0.1',dns_port),'manual.test')
  request(base,'/api/journal','POST',{'enabled':False})
  with OPENER.open(base+export_journal,timeout=10) as download:
   assert download.headers.get_filename()=='smartdns-journal.json'
   rows=json.load(download)
  ids=[row['id'] for row in rows]
  assert len(ids)==1024 and ids==sorted(set(ids),reverse=True)
  assert rows[:50]==request(base,'/api/runtime?limit=50')['rows']
  for capacity in (2048,4096):
   request(base,'/api/journal','POST',{'capacity':capacity})
   assert request(base,'/api/runtime?summary=1')['capacity']==capacity
   assert request(base,export_journal)==rows
  request(base,'/api/journal','POST',{'enabled':True})
  for _ in range(4100):
   query(('127.0.0.1',dns_port),'manual.test')
  request(base,'/api/journal','POST',{'enabled':False})
  full=request(base,export_journal)
  assert len(full)==4096 and full[0]['id']>full[-1]['id']
  page=request(base,'/api/runtime?q=manual.test&offset=4095&limit=1')
  assert page['filtered']==4096 and page['rows']==full[-1:]
  request(base,'/api/journal','POST',{'capacity':8192},expected=400)
  stale=request(base,'/api/config')
  stale.update(query_log_capacity=1024,query_log_enabled=True)
  request(base,'/api/config','PUT',stale)
  live_snapshot=request(base,'/api/action','POST',{'action':'backup'})
  assert live_snapshot['config']['query_log_capacity']==4096
  assert live_snapshot['config']['query_log_enabled'] is False
  request(base,'/api/journal','POST',{'enabled':True})
  request(base,'/api/action','POST',{'action':'restore-upload','snapshot':live_snapshot})
  assert request(base,'/api/runtime?summary=1')['logging'] is False
  assert request(base,export_journal)==full
  legacy_snapshot=copy.deepcopy(live_snapshot)
  legacy_snapshot['config']['query_log_capacity']=8192
  request(base,'/api/action','POST',{'action':'restore-upload','snapshot':legacy_snapshot})
  assert request(base,'/api/config')['query_log_capacity']==4096
  # Let configuration reads succeed while the panel's next atomic write fails.
  limits=resource.prlimit(panel.pid,resource.RLIMIT_FSIZE)
  resource.prlimit(panel.pid,resource.RLIMIT_FSIZE,(32,limits[1]))
  try:
   failure=request(base,'/api/journal','POST',{'capacity':1024},expected=400)
   assert 'сохранить настройки журнала' in failure['error'],failure
  finally:
   resource.prlimit(panel.pid,resource.RLIMIT_FSIZE,limits)
  assert request(base,export_journal)==full
  assert request(base,'/api/runtime?summary=1')['capacity']==4096
  for capacity in (2048,1024):
   request(base,'/api/journal','POST',{'capacity':capacity})
   assert request(base,export_journal)==full[:capacity]
   assert json.loads((data/'config.json').read_text())['query_log_capacity']==capacity
  archive=request(base,'/api/export?kind=archive',raw=True)
  with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tar:assert set(tar.getnames())=={'snapshot.json','config.json','active.hosts'}
  cfg=request(base,'/api/config');cfg['disabled_imported_groups']=[gid];request(base,'/api/config','PUT',cfg)
  preview=request(base,'/api/action','POST',{'action':'preview'});request(base,'/api/action','POST',{'action':'apply','hash':preview['hash']})
  trace=request(base,'/api/explain','POST',{'domain':'dual.test','type':'A'});assert trace['path']!='hosts',trace
  assert isinstance(trace['attempts'],list),trace
  broken=copy.deepcopy(snapshot);broken['hosts']=base64.b64encode(b'1.1.1.1 unsealed.test\n').decode();request(base,'/api/action','POST',{'action':'restore-upload','snapshot':broken},expected=400)
  request(base,'/api/action','POST',{'action':'restore-upload','snapshot':snapshot})
  assert request(base,'/api/runtime?summary=1')['logging'] is True
  assert query(('127.0.0.1',dns_port),'dual.test')[-4:]==socket.inet_aton('1.1.1.1')
  profile=request(base,'/api/dns-profile')
  assert profile['server_selection']=='ordered'
  assert profile['gateway_selection']=='ordered' and profile['gateway_endpoints']==[]
  saved_conf=conf.read_bytes()
  gateway=['https://location.cloudflare-gateway.com/dns-query','tls://location.cloudflare-gateway.com']
  try:
   conf.write_bytes(saved_conf+f'gateway_endpoint {gateway[0]}\n'.encode())
   legacy=request(base,'/api/dns-profile')
   assert legacy['gateway_endpoints']==gateway[:1] and legacy['endpoint']==gateway[0]
   conf.write_bytes(saved_conf+('gateway_selection fastest\n'+''.join(f'gateway_endpoint {url}\n' for url in gateway)).encode())
   mixed=request(base,'/api/dns-profile')
   assert mixed['gateway_endpoints']==gateway and mixed['gateway_selection']=='fastest'
   assert mixed['server_selection']=='ordered' and mixed['endpoint']==gateway[0]
  finally:
   conf.write_bytes(saved_conf)
  for changes in ({'gateway_endpoints':[]},{'gateway_endpoints':[gateway[0],42]},
                  {'gateway_endpoints':[gateway[0],'tls://dns.example.com']},
                  {'gateway_selection':'invalid','gateway_endpoints':gateway}):
   request(base,'/api/dns-profile','PUT',{**profile,'mode':'gateway',**changes},expected=400)
  assert request(base,'/api/dns-profile')==profile
  request(base,'/api/dns-profile','PUT',{**profile,'server_selection':'invalid'},expected=400)
  bad=copy.deepcopy(profile);bad['upstreams']=['https://127.0.0.1:9/dns-query'];request(base,'/api/dns-profile','PUT',bad,expected=400);assert request(base,'/api/dns-profile')==profile
  request(base,'/api/journal','POST',{'enabled':False,'clear':True});request(base,'/api/cache','POST',{})
  assert request(base,export_journal)==[]
  request(base,'/api/journal','POST',{'capacity':4096})
  request(base,'/api/action','POST',{'action':'engine','command':'stop'});assert request(base,'/api/status')['dns_running'] is False
  entered=d/'started-operation';release=d/'resume-operation'
  original_init=init.read_text()
  init.write_text(original_init.replace('start) ', 'start) touch '+shlex.quote(str(entered))+'; for i in 1 2 3 4 5; do [ -f '+shlex.quote(str(release))+' ] && break; sleep 1; done; ',1))
  with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
   action=pool.submit(request,base,'/api/action','POST',{'action':'engine','command':'start'})
   for _ in range(100):
    if entered.exists():break
    time.sleep(.05)
   assert entered.exists()
   assert request(base,'/api/config') and not action.done()
   release.touch();action.result()
  init.write_text(original_init)
  assert request(base,'/api/runtime?summary=1')['capacity']==4096
  assert request(base,'/api/status')['dns_ok']
  assert request(base,'/api/runtime?summary=1')['logging'] is False
  with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(lambda _:request(base,'/api/records'),range(12)))
  panel.terminate();assert panel.wait(timeout=20)==0
  assert query(('127.0.0.1',dns_port),'manual.test')[-4:]==socket.inet_aton('8.8.8.8')
  # Put the oldest diagnostic last alphabetically to verify time-based eviction.
  seeded=json.loads(state_path.read_text())
  seeded['diagnostics']={f'a-{i:03}.invalid':{'time':'2025-01-02T00:00:00Z'} for i in range(199)}
  seeded['diagnostics']['z-oldest.invalid']={'time':'2025-01-01T00:00:00Z'}
  state_path.write_text(json.dumps(seeded))
  # Every source, import and active snapshot remains available across a panel restart.
  panel=launch('serve','--data',data,'--dns-config',conf,'--dns-init',init,'--listen',f'127.0.0.1:{web_port}');time.sleep(.2)
  assert request(base,'/api/records')['total']==4
  persisted=json.loads((data/'state.json').read_text())
  assert persisted['history']
  detailed=request(base,'/api/status')
  assert detailed['state']['history']==persisted['history']
  assert 'history' not in request(base,'/api/status?summary=1')['state']
  request(base,'/api/config','PUT',request(base,'/api/config'))
  saved=json.loads((data/'state.json').read_text())
  assert all(saved[key]==persisted[key] for key in ('history','diagnostics'))
  new='new-diagnostic.invalid'
  result=request(base,'/api/action','POST',{'action':'diagnose','domain':new})
  assert result['domain']==new
  diagnostics=json.loads(state_path.read_text())['diagnostics']
  assert len(diagnostics)==200 and new in diagnostics
  assert 'a-000.invalid' in diagnostics and 'z-oldest.invalid' not in diagnostics
  for hosts_path, message in ((d/'missing.hosts', b'HOSTS:'),
                              (data/'active.hosts', b'cannot allocate DNS listener')):
   invalid_conf=d/'invalid-dns.conf'
   invalid_conf.write_text(conf.read_text().replace(str(data/'active.hosts'),str(hosts_path)))
   failed=subprocess.run([BINARY,'dns','-c',str(invalid_conf)],capture_output=True,timeout=10)
   assert failed.returncode==1 and message in failed.stderr,failed.stderr
   assert b'Sanitizer' not in failed.stderr and b'runtime error:' not in failed.stderr,failed.stderr
  try:
   with socket.socket(socket.AF_INET6,socket.SOCK_STREAM) as listener:
    listener.bind(('::1',0))
  except OSError:
   print('IPv6 panel check skipped: IPv6 loopback unavailable',flush=True)
  else:
   panel.terminate();assert panel.wait(timeout=20)==0
   v6_port=port()
   panel=launch('serve','--data',data,'--dns-config',conf,'--dns-init',init,'--listen',f'[::]:{v6_port}')
   v6_base=f'http://[::1]:{v6_port}'
   for attempt in range(100):
    try:
     assert request(v6_base,'/api/status')['version']==VERSION
     break
    except urllib.error.URLError:
     time.sleep(.05)
   else:raise AssertionError('IPv6 panel not ready')
   assert request(f'http://127.0.0.1:{v6_port}','/api/status')['version']==VERSION
   request(v6_base,'/api/cache','POST',{},headers={'Origin':v6_base,'Sec-Fetch-Site':'same-origin'})
  panel.terminate();assert panel.wait(timeout=20)==0
  journal=data/'transaction.json'
  journal.write_bytes(b'{')
  panel=launch('serve','--data',data,'--dns-config',conf,'--dns-init',init,'--listen',f'127.0.0.1:{web_port}')
  for _ in range(100):
   try:
    if request(base,'/api/status')['read_only']:break
   except OSError:pass
   time.sleep(.05)
  else:raise AssertionError('read-only recovery panel not ready')
  request(base,'/api/cache','POST',{},expected=503)
  assert journal.read_bytes()==b'{'
  print('C11 panel: assets, subscriptions, groups, IPv4/IPv6, diagnostics, snapshots, rollback guards, service controls, restart and independent DNS passed',flush=True)
 finally:
  for child in children:
   if child.poll() is None:child.terminate()
  for child in children:
   try:child.wait(timeout=20)
   except subprocess.TimeoutExpired:child.kill();child.wait()
  if pid.exists():
   try:os.kill(int(pid.read_text()),15)
   except ProcessLookupError:pass
  for log in logs:
   log.seek(0);text=log.read();log.close();assert 'Sanitizer' not in text and 'runtime error:' not in text,text
