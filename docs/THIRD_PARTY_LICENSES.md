# Сторонние компоненты SmartDNS Manager

Собственный код DNS, менеджера и сервера панели — MIT. В готовом пакете один C11-файл, без Go runtime. Тестовые зависимости перечислены отдельно ниже.

| Компонент | Версия | Лицензия и источник |
|---|---|---|
| LobeHub Icons (значки четырёх групп ИИ) | 1.107.0 | MIT, https://github.com/lobehub/lobe-icons |
| Natural Earth (силуэт карты мира) | 1:110m, набор v5.1.2 | [Public domain](https://www.naturalearthdata.com/about/terms-of-use/), [геометрия суши](https://github.com/nvkelso/natural-earth-vector/blob/v5.1.2/geojson/ne_110m_land.geojson) |
| OpenSSL | 3.5.10 | Apache-2.0, https://github.com/openssl/openssl/tree/openssl-3.5.10 |
| ngtcp2 | 1.26.0 | MIT, https://github.com/ngtcp2/ngtcp2/tree/v1.26.0 |
| nghttp2 | 1.71.0 | [MIT](../third_party/licenses/nghttp2-MIT.txt), https://github.com/nghttp2/nghttp2/tree/v1.71.0 |
| nghttp3 | 1.19.0 | MIT, https://github.com/ngtcp2/nghttp3/tree/v1.19.0 |
| puff | 2.3 из zlib 1.3.2 | Zlib, https://github.com/madler/zlib/tree/v1.3.2/contrib/puff |
| json-c | 0.19 + f291fa8 | MIT, https://github.com/json-c/json-c/pull/936 |
| musl | из Zig 0.12.1 | MIT, https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT |
| Компоненты Zig | 0.12.1 | MIT, https://github.com/ziglang/zig/tree/0.12.1 |
| Mozilla CA bundle | 2026-12-03 | MPL-2.0, https://curl.se/docs/caextract.html |
| RussiaFancyLists | начальный снимок и каталог HOSTS | MIT, [уведомление поставщика](../third_party/licenses/RussiaFancyLists-MIT.txt) |
| ImMALWARE / dns.malw.link | совместимость с источником HOSTS | [Сохранённое уведомление MIT](../third_party/licenses/ImMALWARE-MIT.txt) |
| Оформление веб-интерфейса | ранее использованные элементы | MIT, сохранённое уведомление keenetic-doq-web-MIT.txt |

OpenSSL, ngtcp2, nghttp2, nghttp3, json-c и musl статически включены в исполняемый файл. Код примера ngtcp2 сохраняет отдельное MIT-уведомление. Исправление json-c f291fa81c6f21d925ea771a8cca597f5886309cc применено из официального проекта; его файл и исходные архивы проверяются по закреплённым SHA-256.

Тексты лицензий доступны в [LICENSE](../LICENSE) и [third_party/licenses](../third_party/licenses) в исходниках, а также в `LICENSE` и `licenses/` готового пакета. Исходный PEM находится в `core/certs/roots.pem` в репозитории и `certificates/roots.pem` в пакете. Его копия встроена как резерв. Можно использовать внешнюю копию через SSL_CERT_FILE. Сначала используются доступные системные сертификаты. Сертификаты проверяются, отключение TLS-проверки не предусмотрено.

### Дополнительные уведомления

В [components-NOTICES.txt](../third_party/licenses/components-NOTICES.txt) собраны авторские уведомления из исходников json-c, nghttp2, nghttp3 и ngtcp2. В состав nghttp3 входит sfparse с декодером UTF-8 Бьёрна Хёрманна (MIT). Для кода PCG в ngtcp2 доступны Apache-2.0 или MIT, здесь выбран вариант MIT. В пакетах этот файл находится в каталоге `licenses/` начиная с версии 0.10.0.

Встроенный снимок HOSTS взят из [RussiaFancyLists](https://github.com/Noktomezo/RussiaFancyLists). Адреса внешних DNS и ссылки на подписки, включая [AstraCat](https://github.com/ASTRACAT2022/host-DNS), приведены для настройки. Загружаемые списки и услуги регулируются условиями их поставщиков. Лицензия на графику не даёт прав на товарные знаки.

### Только для тестов

[Стенд интеграционных тестов](../core/integration/go.mod) собирается отдельно. Исходники этих модулей и тестовый исполняемый файл в пакеты роутера не входят.

| Модуль | Версия | Лицензия |
|---|---|---|
| miekg/dns | 1.1.74 | [BSD-3-Clause](https://github.com/miekg/dns/blob/v1.1.74/LICENSE) |
| quic-go | 0.66.0 | [MIT](https://github.com/quic-go/quic-go/blob/v0.66.0/LICENSE) |
| quic-go/qpack | 0.6.0 | [MIT](https://github.com/quic-go/qpack/blob/v0.6.0/LICENSE.md) |
| golang.org/x/crypto | 0.62.0 | [BSD-3-Clause](https://github.com/golang/crypto/blob/v0.62.0/LICENSE) |
| golang.org/x/net | 0.65.0 | [BSD-3-Clause](https://github.com/golang/net/blob/v0.65.0/LICENSE) |
| golang.org/x/sys | 0.51.0 | [BSD-3-Clause](https://github.com/golang/sys/blob/v0.51.0/LICENSE) |
| golang.org/x/text | 0.45.0 | [BSD-3-Clause](https://github.com/golang/text/blob/v0.45.0/LICENSE) |

### Установка

Компилятор Zig и исходники приложения на роутер не устанавливаются. Исходные сертификаты и лицензионные уведомления устанавливаются в каталог данных менеджера. Исторические Go-исходники и относящиеся к ним уведомления сохранены отдельно локально.
