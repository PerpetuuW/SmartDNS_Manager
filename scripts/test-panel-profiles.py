from pathlib import Path
from playwright.sync_api import sync_playwright

web=Path(__file__).resolve().parents[1]/'manager/web'
main=dict(mode='normal',upstreams=['quic://dns.quad9.net'],fallbacks=['tls://dns.adguard-dns.com'],server_selection='ordered')
config=dict(dns_profiles=[dict(id='media',name='Медиа',upstreams=['tls://media.test'],fallbacks=[],server_selection='fastest'),dict(id='game',name='Игры',upstreams=['tls://game.test'],fallbacks=[],server_selection='ordered')],groups=[dict(id='ai-chatgpt',name='ChatGPT',enabled=True,dns_profile_id='media',ai_dns=False,ai_transport='auto',dns='')],rule_groups={'chatgpt.com':'ai-chatgpt'})
responses={'status?summary=1':dict(platform='Keenetic',dns_ok=True,version='0.10.0'),'ai-domains':['chatgpt.com','openrouter.ai'],'config':config,'dns-profile':main,
 'upstreams':dict(upstreams=[dict(server=url,pool=pool,state='up') for url,pool in [('tls://media.test','group'),('quic://dns.quad9.net','primary')]]),
 'dns-catalog':dict(catalog=dict(providers=[dict(id='test',name='Test',enabled=True,url='tls://other.test',status='experimental')])), 'dns-subscriptions':{}}
def serve(r):
 name=r.request.url.split('/')[-1] or 'index.html'
 if '/api/' in r.request.url:
  if name=='action' and r.request.post_data_json=={'action':'apply-rules'}:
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
 q('.profile-users button').click()
 assert q('#group-form [name=dns_mode]').input_value()=='profile:media'
 q('#group-form [name=dns_mode]').select_option('default')
 q('#group-form button.primary').click()
 q('.main-profile .profile-users button').wait_for()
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
 page.wait_for_function("!document.querySelector('#dns-server-status').innerText.includes('media.test')")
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
 assert not errors,errors
 b.close()
 print("Profiles UI passed")
