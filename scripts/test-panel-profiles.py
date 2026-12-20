from pathlib import Path
from playwright.sync_api import sync_playwright

web=Path(__file__).resolve().parents[1]/'manager/web'
main=dict(mode='normal',upstreams=['quic://dns.quad9.net'],fallbacks=['tls://dns.adguard-dns.com'],server_selection='ordered')
config=dict(dns_profiles=[dict(id='media',name='Медиа',upstreams=['tls://media.test'],fallbacks=[],server_selection='fastest'),dict(id='game',name='Игры',upstreams=['tls://game.test'],fallbacks=[],server_selection='ordered')],groups=[dict(id='ai-chatgpt',name='ChatGPT',enabled=True,dns_profile_id='media',ai_dns=False,ai_transport='auto',dns='')],rule_groups={'chatgpt.com':'ai-chatgpt'})
responses={'status?summary=1':dict(platform='Keenetic',dns_ok=True,version='0.10.0'),'ai-domains':['chatgpt.com','openrouter.ai'],'config':config,'dns-profile':main,
 'upstreams':dict(upstreams=[dict(server=url,pool=pool,state='up') for url,pool in [('tls://media.test','group'),('quic://dns.quad9.net','primary')]]),
 'dns-catalog':dict(catalog=dict(providers=[dict(id='test',name='Test',enabled=True,url='tls://other.test',status='experimental')])), 'dns-subscriptions':{}}
applies=[]
active={'media':True,'game':True}
fail_apply=False
pending_rules=False
def serve(r):
 name=r.request.url.split('/')[-1] or 'index.html'
 if '/api/' in r.request.url:
  if name.startswith('records?'):return r.fulfill(json={'total':0,'rows':[]})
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
 assert not errors,errors
 b.close()
 print("Profiles UI passed")
