"""Exercise the dashboard decorations in the actual panel HTML, JS and CSS."""
import argparse
from datetime import datetime
import json
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright
from project_version import VERSION

root = Path(__file__).resolve().parents[1]
web = root / 'manager/web'
config = json.loads((root / 'manager/default.json').read_text(encoding='utf-8'))
status = {'version': VERSION, 'platform': 'Keenetic / Netcraze',
          'dns_ok': True, 'dns_running': True, 'state': {'sources': {}},
          'domains': 0, 'wildcards': 0, 'dot_priority': 'active', 'applied_hosts_enabled': False}
runtime = {'now': '2026-12-24T12:00:00Z', 'total': 36869, 'paths': {'cache': 15000},
           'ready_cache': 9500, 'shared_replies': 5500, 'cache_entries': 214, 'errors': 2,
           'buckets': [], 'mean_ms': 63.2, 'upstreams': [], 'uptime_seconds': 3600}


def serve(route):
    path = urlsplit(route.request.url).path
    if path.startswith('/api/'):
        endpoints = {'config': config, 'status': status, 'runtime': runtime, 'backups': [],
                     'dns-priority': {'enabled': True}, 'dns-isolation': {'supported': False},
                     'manager-update/status': {'current': status['version'], 'router_time': '15:00'}}
        return route.fulfill(json=endpoints.get(path[5:], {}))
    file = web / (path.lstrip('/') or 'index.html')
    if file.is_file():
        return route.fulfill(path=file)
    route.abort()


parser = argparse.ArgumentParser()
parser.add_argument('--screenshots', type=Path)
args = parser.parse_args()
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    page = browser.new_page(color_scheme='dark', reduced_motion='reduce')
    errors = []
    page.on('pageerror', lambda error: errors.append(str(error)))
    page.route('**/*', serve)
    page.clock.set_fixed_time(datetime(2026, 12, 24, 12))
    page.goto('http://127.0.0.1/#home')
    card = page.locator('.overview-metrics .card').filter(has_text='Всего запросов')
    tree = card.locator('.winter-tree')
    world = card.locator('.world-map')
    card.wait_for()

    for width, height, visible in ((1920,1080,True), (390,844,True), (320,720,True),
                                   (980,1800,True), (1024,1700,True), (1366,768,False)):
        page.set_viewport_size({'width': width, 'height': height})
        tree.wait_for(state='visible' if visible else 'hidden')
        assert not world.is_visible()
        assert card.evaluate('element => element.scrollWidth <= element.clientWidth + 1')
        if visible:
            assert page.evaluate('''() => {
              const art=document.querySelector('.winter-tree'), box=art.getBoundingClientRect();
              const copy=art.parentElement.getBoundingClientRect(), card=art.closest('.card').getBoundingClientRect();
              const style=getComputedStyle(art);
              if (style.position==='absolute') return copy.right <= box.left + 1 && style.backgroundImage.includes('winter-tree.webp');
              const text=art.parentElement.querySelector('.sub').getBoundingClientRect();
              return text.bottom <= box.top + 1 && box.left >= card.left && box.right <= card.right &&
                box.bottom <= card.bottom && getComputedStyle(art,'::before').backgroundImage.includes('winter-tree.webp');
            }'''), width
            assert page.evaluate('''async () => {const image = new Image(); image.src='/winter-tree.webp';
              await image.decode(); return image.naturalWidth > 0;}''')
            if args.screenshots and width != 320:
                args.screenshots.mkdir(parents=True, exist_ok=True)
                card.screenshot(path=args.screenshots / f'winter-card-{width}.png')
        print(width, height, 'tree visible' if visible else 'compact card')

    page.set_viewport_size({'width': 390, 'height': 844})
    page.goto('http://127.0.0.1/#settings')
    page.locator('#winter-view').uncheck()
    page.goto('http://127.0.0.1/#home')
    card.wait_for()
    world.wait_for()
    assert not tree.is_visible()
    assert world.locator('i').count() == 22
    assert world.locator('i').first.evaluate('el => getComputedStyle(el).animationName') == 'none'
    assert page.evaluate('''async () => {const image = new Image(); image.src='/world-map.webp';
      await image.decode(); return image.naturalWidth === 720;}''')
    page.emulate_media(reduced_motion='no-preference')
    assert world.locator('i').first.evaluate('el => getComputedStyle(el).animationName') == 'world-map-flash'
    for width, height, visible in ((1920,1080,True), (390,844,True), (320,720,True), (1366,768,False)):
        page.set_viewport_size({'width': width, 'height': height})
        world.wait_for(state='visible' if visible else 'hidden')
        assert not tree.is_visible()
        assert card.evaluate('element => element.scrollWidth <= element.clientWidth + 1')
        if visible:
            assert world.evaluate('el => getComputedStyle(el).backgroundImage.includes("world-map.webp")')
            if args.screenshots and width != 320:
                page.wait_for_timeout(350)
                card.screenshot(path=args.screenshots / f'world-map-{width}.png')
        print(width, height, 'world map visible' if visible else 'compact card')
    page.set_viewport_size({'width': 390, 'height': 844})
    page.goto('http://127.0.0.1/#settings')
    page.locator('#simple-view').check()
    page.goto('http://127.0.0.1/#home')
    card.wait_for()
    assert not world.is_visible() and not tree.is_visible()
    page.goto('http://127.0.0.1/#settings')
    page.locator('#winter-view').check()
    page.goto('http://127.0.0.1/#home')
    card.wait_for()
    assert not tree.is_visible() and not world.is_visible() and page.locator('.snow-cap').is_visible()
    page.set_viewport_size({'width': 980, 'height': 1800})
    assert not tree.is_visible() and not world.is_visible()
    page.set_viewport_size({'width': 390, 'height': 844})
    page.goto('http://127.0.0.1/#settings')
    page.locator('#simple-view').uncheck()
    page.goto('http://127.0.0.1/#home')
    tree.wait_for()
    page.locator('#theme').click()
    assert tree.is_visible()
    for month, day, visible in ((1,10,True), (1,11,False), (12,19,False), (12,20,True)):
        page.clock.set_fixed_time(datetime(2027, month, day, 12))
        page.evaluate('document.dispatchEvent(new Event("visibilitychange"))')
        assert tree.is_visible() == visible, (month,day)
        assert world.is_visible() != visible, (month,day)
    assert not errors, errors
    browser.close()
print('Dashboard art: seasonal dates, map, preference, simplified mode and both themes passed')
