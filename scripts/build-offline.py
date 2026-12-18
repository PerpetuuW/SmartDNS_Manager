#!/usr/bin/env python3
"""Build a complete offline kit from verified local release packages."""
import argparse,hashlib,pathlib,shutil,zipfile,json,tarfile
from project_version import VERSION

ROOT=pathlib.Path(__file__).resolve().parents[1]

parser=argparse.ArgumentParser()
parser.add_argument('--dist',type=pathlib.Path,default=ROOT/f'dist-v{VERSION}')
parser.add_argument('--output-dir',type=pathlib.Path,default=ROOT.parent/f'SmartDNS-Manager-v{VERSION}-offline')
args=parser.parse_args()
DIST=args.dist.resolve()
OUT=args.output_dir.resolve()
OUT.mkdir(parents=True,exist_ok=True)
for folder in ('packages','docs','screenshots'): (OUT/folder).mkdir(exist_ok=True)
for name in ('README.md', 'CHANGELOG.md', 'LICENSE'):
 shutil.copyfile(ROOT/name, OUT/name)
for doc in (ROOT/'docs').glob('*.md'):
 shutil.copyfile(doc, OUT/'docs'/doc.name)
for image in (ROOT/'screenshots').glob('*.png'):
 shutil.copyfile(image, OUT/'screenshots'/image.name)
for p in DIST.glob(f'smartdns-manager-v{VERSION}-*.tar.gz'):
 if p.name.endswith('-source.tar.gz'): continue
 with tarfile.open(p) as t:
  sums=json.load(t.extractfile('manifest.json'))
  for n,h in sums.items(): assert hashlib.sha256(t.extractfile(n).read()).hexdigest()==h
 shutil.copyfile(p,OUT/'packages'/p.name)
assert len(list((OUT/'packages').glob('*.tar.gz')))==8
shutil.copyfile(ROOT/'packaging/install-local.sh',OUT/'install-local.sh')
(OUT/'VERSION').write_text(VERSION+'\n', encoding='ascii', newline='\n')
text=f'''SmartDNS Manager {VERSION} — автономный установщик

1. Распакуйте ZIP на компьютере. Передайте ВСЮ папку в /tmp/smartdns-kit на роутере.
2. Подключитесь по root SSH, выполните:
   cd /tmp/smartdns-kit
   sh install-local.sh --check
3. Если уже установлена версия 0.6.x или новее, сохраните копию настроек через панель
   и выполните обновление с сохранением данных
   sh install-local.sh --update
   Затем переходите к шагу 5.

   Для первой установки на Keenetic / Netcraze с Entware выполните
   sh install-local.sh 192.168.1.1
   Подставьте LAN IPv4 своего роутера.
   Для первой установки на OpenWrt выполните
   sh install-local.sh
4. При чистой установке на Keenetic можно выбрать «Приоритет SmartDNS». Для него нужен
   компонент DNS-over-TLS и рабочий штатный DNS на случай отказа. На OpenWrt
   переключение между SmartDNS и прежними серверами выполняет dnsmasq автоматически.
5. Панель: http://LAN_IP:8092/

Архитектура и платформа выбираются автоматически. Внутри 8 готовых пакетов:
Keenetic: ARM64, MIPS LE/BE; OpenWrt: ARM64, ARMv7, MIPS LE/BE, amd64.
Скачиваний сборок, компилятора, Go, Python и Node на роутере не требуется.
Для Keenetic нужен уже установленный Entware. Установщик не загружает Entware.
Интернет нужен для проверки рабочего/резервного DNS и дальнейших подписок.
--check не устанавливает и не перезапускает службы. Проверка на компьютере не заменяет испытания на конкретном роутере.

Чистая установка: обычный DNS с основным сервером Quad9 (quic://dns.quad9.net).
Резервные серверы DoT и DoQ (при обновлении ваш список сохраняется):
tls://one.one.one.one
tls://dns.google
https://dns.google/dns-query
quic://p0.freedns.controld.com
quic://dns.nextdns.io
quic://dns.comss.one
quic://dns.adguard-dns.com
quic://dns.alidns.com:853
quic://doq.ffmuc.net
Личные настройки и пароли в комплект не включены.
Для полного удаления установленного менеджера выполните:
  /opt/sbin/smartdns-manager uninstall --yes
На OpenWrt: /usr/sbin/smartdns-manager uninstall --yes
Удаляются настройки, правила, HOSTS, кэши и резервные копии менеджера.
Сохраните нужные данные через экспорт панели заранее.
Рабочий DNS сохраняется до проверки новой службы. При ошибке установки возвращается исходный DNS.
В комплекте готовые пакеты, установщик, документация и лицензии. Исходники приложения не включены.
'''
(OUT/'НАЧНИТЕ ЗДЕСЬ.txt').write_text(text,encoding='utf-8',newline='\n')
files=[p for p in sorted(OUT.rglob('*')) if p.is_file() and p.name!='SHA256SUMS']
(OUT/'SHA256SUMS').write_text(''.join(hashlib.sha256(p.read_bytes()).hexdigest()+'  '+p.relative_to(OUT).as_posix()+'\n' for p in files),encoding='utf-8',newline='\n')
dest=OUT.parent/(OUT.name+'.zip')
with zipfile.ZipFile(dest,'w',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
 for p in sorted(OUT.rglob('*')):
  if p.is_file():z.write(p,p.relative_to(OUT))
print(dest)
