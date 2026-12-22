from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from playwright.sync_api import sync_playwright

web=Path(__file__).resolve().parents[1]/'manager/web'
main=dict(mode='normal',upstreams=['quic://dns.quad9.net'],fallbacks=['tls://dns.adguard-dns.com'],server_selection='ordered')
config=dict(dns_profiles=[dict(id='media',name='Медиа',upstreams=['tls://media.test'],fallbacks=[],server_selection='fastest'),dict(id='game',name='Игры',upstreams=['tls://game.test'],fallbacks=[],server_selection='ordered')],groups=[dict(id='ai-chatgpt',name='ChatGPT',enabled=True,dns_profile_id='media',ai_dns=False,ai_transport='auto',dns='')],rule_groups={'chatgpt.com':'ai-chatgpt'})
responses={'status?summary=1':dict(platform='Keenetic',dns_ok=True,version='0.10.0'),'ai-domains':['chatgpt.com','openrouter.ai'],'config':config,'dns-profile':main,
 'upstreams':dict(upstreams=[dict(server=url,pool=pool,state='up') for url,pool in [('tls://media.test','group'),('quic://dns.quad9.net','primary')]]),
 'dns-catalog':dict(catalog=dict(providers=[dict(id='test',name='Test',enabled=True,url='tls://other.test',status='experimental')])), 'dns-subscriptions':{}}
applies=[]
uploads=[]
ip_checks=[]
manual_imports=[]
record_queries=[]
journal_queries=[]
active={'media':True,'game':True}
fail_apply=False
pending_rules=False
def serve(r):
 name=r.request.url.split('/')[-1] or 'index.html'
 if '/api/' in r.request.url:
  if name.startswith('records?'):
   record_queries.append(parse_qs(urlsplit(r.request.url).query,keep_blank_values=True))
   imported=[dict(id='auto:fixture',name='Из подписки')] if any(s['id']=='fixture-file' and s['enabled'] for s in responses['config'].get('sources',[])) else []
   return r.fulfill(json={'total':0,'rows':[],'imported_groups':imported})
  if name.startswith('journal-page?'):
   params=parse_qs(urlsplit(r.request.url).query,keep_blank_values=True)
   journal_queries.append(params)
   rows=[dict(time='2026-01-01T00:00:00Z',domain=domain,type='A',path=path,answers=['1.1.1.1'],milliseconds=0) for domain,path in [('cached.example','cache'),('upstream.example','upstream')] if params['q'][0] in domain and (not params['path'][0] or params['path'][0]==path)]
   return r.fulfill(json={'rows':rows,'filtered':len(rows),'retained':2,'capacity':1024,'logging':True})
  if name=='action' and r.request.post_data_json.get('action')=='set-hosts-mode':
   body=r.request.post_data_json
   if pending_rules and not body.get('confirmation'):
    return r.fulfill(json={'other_changes':True,'confirmation':'snapshot'})
   if fail_apply:return r.fulfill(status=400,json={'error':'Не удалось применить HOSTS'})
   responses['status?summary=1']['applied_hosts_enabled']=body['enabled']
   return r.fulfill(json={'applied':True})
  if name=='group-changes':
   return r.fulfill(json={'known':True,'active_profiles':active,'changed':{}})
  if name=='action' and r.request.post_data_json=={'action':'preview'}:
   return r.fulfill(json={'diff':{'pending_rules':pending_rules}})
  if name=='action' and r.request.post_data_json=={'action':'apply-rules'}:
   applies.append(True)
   if fail_apply:return r.fulfill(status=400,json={'error':'Не удалось применить'})
   active.update({p['id']:p.get('enabled',True) for p in responses['config']['dns_profiles']})
   return r.fulfill(json={'applied':True})
  if name=='action' and r.request.post_data_json.get('action')=='import-source':
   body=r.request.post_data_json
   uploads.append(body)
   responses['config']['sources'].append(body['source'])
   return r.fulfill(json={'saved':True})
  if name=='action' and r.request.post_data_json.get('action')=='select-ips':
   ip_checks.append(True)
   return r.fulfill(json='Альтернативные IP проверены')
  if name=='action' and r.request.post_data_json.get('action')=='import-manual-hosts':
   body=r.request.post_data_json
   manual_imports.append(body)
   if body['content']=='invalid':return r.fulfill(status=400,json={'error':'Строка 1: неверный адрес или домен'})
   if body.get('confirmation')=='preview-token':
    responses['config'].setdefault('manual',{})['nas.home.arpa']=['192.168.1.10']
    return r.fulfill(json={'saved':True})
   row=dict(domain='nas.home.arpa',state='changed',group='Дом',old_group='',source='manual',
            ips=['192.168.1.10'],ip_count=1,old_ips=['192.168.1.20'],old_ip_count=1,pin_removed=False)
   return r.fulfill(json=dict(confirmation='preview-token',added=0,changed=1,unchanged=0,duplicates=1,conflicts=1,groups=['Дом'],rows=[row],warnings=[row]))
  if r.request.method=='PUT':
   assert name in ('config','dns-profile')
   responses[name]=r.request.post_data_json
  return r.fulfill(json=responses.get(name,{}))
 f=web/name
 if f.is_file():return r.fulfill(path=f)
 r.abort()

with sync_playwright() as pw:
 b=pw.chromium.launch()
 page=b.new_page(reduced_motion='reduce')
 page.set_default_timeout(3000)
 errors=[];page.on('pageerror',lambda e: errors.append(str(e)))
 page.route('**/*',serve)
 page.goto('http://127.0.0.1/#profiles')
 q=page.locator
 def records_section(tab):
  q(f'.profile-tabs a[href="#{tab}"][aria-current="page"]').wait_for()
  assert q('#title').inner_text()=='DNS-записи'
  assert q('nav a.active').get_attribute('href')=='#records'
  assert not q('nav a[href="#sources"]').count()
  assert q('.profile-tabs a').evaluate_all('links=>links.map(a=>a.hash)')==['#records','#sources']
 q('.main-profile').wait_for()
 assert not q('nav a[href="#dns"],.main-profile [data-observe=profile-delete]').count()
 for width in [320,390,1024,1440,1920]:
  page.set_viewport_size(dict(width=width,height=920))
  assert page.evaluate("Array.from(document.querySelectorAll('#content,.named-profile,.profile-tabs')).every(f=>f.scrollWidth<=f.clientWidth+1)"),width
 page.set_viewport_size(dict(width=390,height=844))
 q('[data-observe=copy-main]').click()
 assert q('#named-profile-form [name=upstreams]').input_value()==main['upstreams'][0]
 page.keyboard.press('Escape')
 page.evaluate("groupForm('', 'ai-openrouter')")
 assert q('#group-form [name=dns_mode]').input_value()=='ai'
 q('#group-form [name=domains]').fill('*.ru')
 page.wait_for_function("document.querySelector('#group-form option[value=ai]').disabled")
 assert q('#group-form [name=dns_mode]').input_value()=='default'
 page.keyboard.press('Escape')
 assert not q('.profile-assignments').count()
 toggle=q('[data-profile-toggle="media"]')
 pending_rules=True
 page.once('dialog',lambda dialog:dialog.dismiss())
 toggle.click()
 page.wait_for_function("document.querySelector('[data-profile-toggle=media]').checked && !document.querySelector('[data-profile-toggle=media]').disabled")
 assert not applies
 pending_rules=False
 fail_apply=True
 toggle.click()
 q('.named-profile').filter(has_text='Действующий профиль включён').wait_for()
 page.wait_for_function("document.body.innerText.includes('Не удалось применить')")
 page.reload()
 retry=q('.named-profile').filter(has_text='Действующий профиль включён').locator('[data-action=apply-rules]')
 retry.wait_for()
 assert active['media'] and not responses['config']['dns_profiles'][0]['enabled']
 fail_apply=False
 retry.click()
 page.wait_for_function("cfg.dns_profiles[0].enabled===false")
 q('.named-profile').filter(has_text='Профиль выключен').wait_for()
 toggle.check()
 page.wait_for_function("cfg.dns_profiles[0].enabled===true")
 page.evaluate("groupForm()")
 q('#group-form [name=name]').fill('Копия')
 q('#group-form [name=domains]').fill('CHATGPT.COM.')
 assert 'ChatGPT' in q('[data-duplicates]').inner_text()
 q('#group-form button.primary').click()
 assert q('#group-form').is_visible() and len(responses['config']['groups'])==1
 page.keyboard.press('Escape')
 q('.profile-users button').click()
 assert q('#group-form [name=dns_mode]').input_value()=='profile:media'
 q('#group-form [name=dns_mode]').select_option('default')
 q('#group-form button.primary').click()
 q('.main-profile .profile-users button').wait_for()
 assert len(applies)==4
 q('nav a[href="#groups"]').click()
 q('.rule-group-summary [data-action=edit-profile]').click()
 assert q('#dns-profile-form [name=mode]').input_value()=='normal'
 page.keyboard.press('Escape')
 q('.rule-group-grid [data-observe=edit-group]').click()
 q('#group-form [name=dns_mode]').select_option('profile:media')
 q('#group-form button.primary').click()
 q('.rule-group-summary [data-observe=profile-edit]').click()
 assert q('#named-profile-form [name=name]').input_value()=='Медиа'
 page.keyboard.press('Escape')
 q('nav a[href="#profiles"]').click()
 q('.profile-counts[href="#dns?profile=profile%3Amedia"]').focus()
 page.keyboard.press('Enter')
 q('#dns-server-status').wait_for()
 assert 'media.test' in q('#dns-server-status').inner_text() and 'quad9' not in q('#dns-server-status').inner_text()
 q('[href="#dns"]').click()
 page.wait_for_function("document.querySelector('#dns-server-status')?.innerText.includes('quad9')")
 assert q('nav a.active').get_attribute('href')=='#profiles'
 assert q('#title').inner_text()=='DNS-профили'
 q('[name=status_profile]').select_option('main')
 page.wait_for_function("document.querySelector('#dns-server-status') && !document.querySelector('#dns-server-status').innerText.includes('media.test')")
 q('[href="#dns-catalog"]').click()
 q('[name=origin]').select_option('@manual')
 q('#manual-catalog-form textarea').fill('tls://manual.test')
 q('#manual-catalog-form button').click()
 page.wait_for_function("cfg.manual_smart_dns?.includes('tls://manual.test')")
 assert 'tls://manual.test' in q('#dns-catalog-results').inner_text()
 q('[name=origin]').select_option('@catalog')
 q('[data-observe=dns-catalog-use]').first.click()
 q('#catalog-target [name=target]').select_option('profile:game')
 q('#catalog-target button').click()
 assert q('#named-profile-form [name=fallbacks]').input_value()=='tls://other.test'
 q('#named-profile-form .primary').click()
 q('.main-profile').wait_for()
 assert responses['config']['dns_profiles'][1]['fallbacks']==['tls://other.test']
 assert responses['dns-profile']==main
 main.update(mode='gateway',gateway_endpoints=['tls://secret.test'])
 page.reload()
 q('.main-profile').wait_for()
 assert not q('[data-observe=copy-main]').count() and 'secret.test' not in q('.main-profile').inner_text()
 q('[data-action=edit-profile]').click()
 assert q('#dns-profile-form [name=mode]').input_value()=='gateway'
 page.keyboard.press('Escape')
 responses['config'].update(sources=[],disabled=[],exclusions=[],hosts_enabled=True)
 responses['status?summary=1']['applied_hosts_enabled']=False
 q('nav a[href="#records"]').click()
 records_section('records')
 switch=q('#hosts-mode')
 switch.wait_for()
 assert not switch.is_checked()
 for width in (360,1440):
  page.set_viewport_size(dict(width=width,height=850))
  tip=q('#hosts-mode-hint')
  q('[aria-describedby=hosts-mode-hint].journal-help').click()
  assert tip.is_visible() and 'ручных записей и записей из подписок' in tip.inner_text()
  box=tip.bounding_box()
  assert box['x']>=0 and box['x']+box['width']<=width
  page.keyboard.press('Escape')
  assert not tip.is_visible()
 pending_rules=True
 page.once('dialog',lambda dialog:dialog.dismiss())
 switch.click()
 page.wait_for_function("!document.querySelector('#hosts-mode').disabled")
 assert not switch.is_checked() and not responses['status?summary=1']['applied_hosts_enabled']
 page.once('dialog',lambda dialog:dialog.accept())
 switch.click()
 page.wait_for_function("document.querySelector('#hosts-mode')?.checked")
 pending_rules=False
 fail_apply=True
 switch.click()
 page.wait_for_function("document.querySelector('#notice').textContent.includes('Не удалось применить HOSTS')")
 assert switch.is_checked()
 fail_apply=False
 switch.click()
 page.wait_for_function("!document.querySelector('#hosts-mode')?.checked && !document.querySelector('#hosts-mode')?.disabled")
 q('nav a[href="#groups"]').click()
 q('summary').filter(has_text='Как выбирается DNS').click()
 assert q('details[open]').filter(has_text='Cloudflare Gateway').count()==1
 assert not q('#hosts-mode,[name=hosts_enabled],#hosts-mode-form').count()
 responses['config'].update(sources=[],interval_minutes=360,keep_backups=5)
 responses['status']={**responses['status?summary=1'],'state':{'sources':{}}}
 q('nav a[href="#records"]').click()
 records_section('records')
 q('.profile-tabs a[href="#sources"]').click()
 records_section('sources')
 page.go_back();records_section('records')
 page.go_forward();records_section('sources')
 page.reload();records_section('sources')
 for width in (390,1440,1920):
  page.set_viewport_size(dict(width=width,height=850))
  assert q('.profile-tabs').evaluate('f=>f.scrollWidth<=f.clientWidth+1'),width
 q('[data-action=add-source]').click()
 form=q('#source-form')
 origin, url, file=form.locator('[name=origin]'),form.locator('[name=url]'),form.locator('[name=file]')
 assert form.evaluate('f => f.id instanceof HTMLInputElement')
 assert url.is_visible() and url.is_enabled() and not file.is_visible() and file.is_disabled()
 origin.select_option('file')
 assert not url.is_visible() and url.is_disabled() and file.is_visible() and file.is_enabled()
 assert file.evaluate('el => el.required')
 origin.select_option('url')
 assert url.is_visible() and url.is_enabled() and not file.is_visible() and file.is_disabled()
 assert not file.evaluate('el => el.required')
 form.locator('[name=name]').fill('Local HOSTS')
 form.locator('[name=id]').fill('fixture-file')
 origin.select_option('file')
 content=b'1.1.1.1 upload.test\n'
 file.set_input_files({'name':'test.hosts','mimeType':'text/plain','buffer':content})
 form.locator('button.primary').click()
 form.wait_for(state='hidden')
 assert len(uploads)==1 and uploads[0]['content']==content.decode()
 assert uploads[0]['source']['url']=='local:fixture-file'
 assert uploads[0]['source']['id']=='fixture-file'
 q('.source-list').wait_for()
 assert 'Local HOSTS' in q('.source-list').inner_text()
 responses['config']['sources'].append(dict(id='other',name='Другой источник',url='local:other',enabled=False,priority=10))
 responses['config'].update(check_ips=False,allow_special=False,auto_select_ip=False,diagnostic_retries=2,diagnostic_interval_seconds=2)
 responses['status']['state']['history']=[dict(time='2026-01-01T00:00:00Z',source='fixture-file',result='Обновлён',diff={'added_count':12})]
 page.reload()
 q('#source-priority-form [name=primary]').select_option('fixture-file')
 q('#source-priority-form button').click()
 page.wait_for_function("cfg.sources.find(s=>s.id==='fixture-file')?.priority===0")
 q('.update-history summary').click()
 assert 'fixture-file' in q('.update-history').inner_text() and '+12' in q('.update-history').inner_text()
 assert not q('#settings-form,#diagnostic-settings-form').count()
 for width in (390,1440,1920):
  page.set_viewport_size(dict(width=width,height=850))
  assert q('#source-priority-form').evaluate('f=>f.scrollWidth<=f.clientWidth+1'),width
 q('.profile-tabs a[href="#records"]').click()
 records_section('records')
 q('summary').filter(has_text='Проверка и выбор IP').click()
 for name in ('check_ips','allow_special','auto_select'):
  q(f'#settings-form [name={name}]').check()
 q('[form=settings-form]').click()
 page.wait_for_function('cfg.check_ips && cfg.allow_special && cfg.auto_select_ip')
 assert responses['config']['diagnostic_retries']==2 and responses['config']['sources'][0]['priority']==0
 q('[data-action=select-ips]').click()
 page.wait_for_function("document.querySelector('#notice').textContent.includes('Альтернативные адреса проверены')")
 assert ip_checks==[True]
 assert not q('.update-history,#source-priority-form,#diagnostic-settings-form').count()
 for width in (390,1440,1920):
  page.set_viewport_size(dict(width=width,height=850))
  assert q('#settings-form').evaluate('f=>f.scrollWidth<=f.clientWidth+1'),width
 q('[data-action=add-record]').click()
 form=q('#manual-hosts-form');content=form.locator('textarea');button=form.locator('button.primary')
 content.fill('invalid');button.click()
 form.locator('[role=alert]').wait_for()
 assert 'Строка 1' in form.locator('[role=alert]').inner_text()
 text='# group: Дом\n192.168.1.10 nas.home.arpa\n192.168.1.10 nas.home.arpa'
 content.fill(text);button.click()
 page.wait_for_function("document.querySelector('#manual-hosts-form')?.dataset.confirmation==='preview-token'")
 assert 'Дублей в списке: 1' in form.inner_text() and 'Конфликтов' in form.inner_text()
 assert '192.168.1.20' in form.inner_text() and 'Сохранить записи' in button.inner_text()
 for width in (390,1920):
  page.set_viewport_size(dict(width=width,height=850))
  assert form.evaluate('f=>f.scrollWidth<=f.clientWidth+1'),width
 content.fill(text+'\n# comment')
 assert not form.locator('[data-import-preview]').is_visible() and 'Проверить список' in button.inner_text()
 button.click()
 page.wait_for_function("document.querySelector('#manual-hosts-form')?.dataset.confirmation==='preview-token'")
 assert manual_imports[-1]['confirmation']==''
 button.click();form.wait_for(state='hidden')
 assert manual_imports[-1]['confirmation']=='preview-token' and responses['config']['manual']['nas.home.arpa']==['192.168.1.10']
 q('nav a[href="#diagnostics"]').click()
 diagnostic=q('#diagnostic-settings-form')
 diagnostic.locator('[name=retries]').fill('3')
 diagnostic.locator('[name=interval]').fill('5')
 diagnostic.locator('button').click()
 page.wait_for_function('cfg.diagnostic_retries===3 && cfg.diagnostic_interval_seconds===5')
 assert responses['config']['auto_select_ip'] and responses['config']['check_ips']
 assert not q('.update-history,#settings-form,#source-priority-form').count()
 for width in (390,1440,1920):
  page.set_viewport_size(dict(width=width,height=850))
  assert diagnostic.evaluate('f=>f.scrollWidth<=f.clientWidth+1'),width
 # Disable a selected subscription and apply changes. Neither its filter nor its
 # imported group may leave a hidden selection after navigation or a reload.
 fixture=next(s for s in responses['config']['sources'] if s['id']=='fixture-file')
 responses['status']['state']['sources']['fixture-file']={'url':fixture['url'],'sha256':'fixture'}
 q('nav a[href="#records"]').click()
 q('.profile-tabs a[href="#sources"]').click()
 records_section('sources')
 toggle=q('[data-toggle-source="fixture-file"]:visible')
 toggle.check()
 page.wait_for_function("cfg.sources.find(s=>s.id==='fixture-file').enabled")
 q('.profile-tabs a[href="#records"]').click()
 records_section('records')
 source=q('#filters [name=source]');group=q('#filters [name=group]')
 source.select_option('fixture-file');group.select_option('auto:fixture')
 q('#filters button').click()
 page.wait_for_function("sourceFilter==='fixture-file' && groupFilter==='auto:fixture'")
 assert record_queries[-1]['source']==['fixture-file'] and record_queries[-1]['group']==['auto:fixture']
 q('.profile-tabs a[href="#sources"]').click();records_section('sources');toggle.uncheck()
 page.wait_for_function("!cfg.sources.find(s=>s.id==='fixture-file').enabled")
 q('[data-action=apply-rules]').click()
 page.wait_for_function("document.querySelector('#notice').textContent.includes('Правила применены')")
 q('.profile-tabs a[href="#records"]').click()
 records_section('records')
 page.wait_for_function("sourceFilter==='' && groupFilter==='' && document.querySelector('#filters [name=source]')")
 assert source.input_value()==group.input_value()==''
 assert source.locator('option').evaluate_all('options=>options.map(o=>o.value)')==['','manual']
 assert not group.locator('option[value="auto:fixture"]').count()
 assert record_queries[-1]['source']==record_queries[-1]['group']==['']
 page.reload();source.wait_for()
 assert source.locator('option').evaluate_all('options=>options.map(o=>o.value)')==['','manual']
 q('.profile-tabs a[href="#sources"]').click();records_section('sources');toggle.check()
 q('.profile-tabs a[href="#records"]').click();records_section('records');source.wait_for()
 assert source.locator('option[value="fixture-file"]').count()==1
 # The journal has only the clear button; input, Enter and the path selector
 # still submit filters without a visible search button.
 q('nav a[href="#logs"]').click()
 search=q('#journal-filters input[name=q]');search.wait_for()
 assert q('#journal-filters button').count()==1
 assert q('#journal-filters button').get_attribute('aria-label')=='Очистить поиск'
 search.fill('cached')
 page.wait_for_function("document.querySelector('#journal-counts').textContent.includes('найдено 1')")
 assert search.evaluate('el=>el===document.activeElement') and journal_queries[-1]['q']==['cached']
 before=len(journal_queries);search.press('Enter')
 page.wait_for_function("!journalLoading")
 assert len(journal_queries)>before
 q('#journal-filters [name=path]').select_option('upstream')
 page.wait_for_function("document.querySelector('#journal-counts').textContent.includes('найдено 0')")
 q('#journal-filters [aria-label="Очистить поиск"]').click()
 page.wait_for_function("document.querySelector('#journal-counts').textContent.includes('найдено 1')")
 assert journal_queries[-1]['q']==[''] and journal_queries[-1]['path']==['upstream']
 for width in (390,1920):
  page.set_viewport_size(dict(width=width,height=850))
  assert q('#journal-filters').evaluate('f=>f.scrollWidth<=f.clientWidth+1'),width
 assert not errors,errors
 b.close()
 print("Profiles UI passed")
