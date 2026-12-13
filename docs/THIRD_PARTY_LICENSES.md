# Сторонние компоненты SmartDNS Manager

Собственный код DNS, менеджера и сервера панели — MIT. В готовом пакете один C11-файл, без Go runtime. Go-библиотеки miekg/dns и quic-go используются только локальным стендом испытаний и в пакет не входят.

| Компонент | Версия | Лицензия и источник |
|---|---|---|
| LobeHub Icons (значки четырёх групп ИИ) | 1.107.0 | MIT, https://github.com/lobehub/lobe-icons |
| OpenSSL | 3.5.10 | Apache-2.0, https://github.com/openssl/openssl/tree/openssl-3.5.10 |
| ngtcp2 | 1.26.0 | MIT, https://github.com/ngtcp2/ngtcp2/tree/v1.26.0 |
| nghttp3 | 1.19.0 | MIT, https://github.com/ngtcp2/nghttp3/tree/v1.19.0 |
| puff | 2.3 из zlib 1.3.2 | Zlib, https://github.com/madler/zlib/tree/v1.3.2/contrib/puff |
| json-c | 0.19 + f291fa8 | MIT, https://github.com/json-c/json-c/pull/936 |
| musl | из Zig 0.12.1 | MIT, https://git.musl-libc.org/cgit/musl/tree/COPYRIGHT |
| Компоненты Zig | 0.12.1 | MIT, https://github.com/ziglang/zig/tree/0.12.1 |
| Mozilla CA bundle | 2026-12-03 | MPL-2.0, https://curl.se/docs/caextract.html |
| RussiaFancyLists | начальный снимок и каталог HOSTS | MIT, уведомление поставщика |
| Оформление веб-интерфейса | ранее использованные элементы | MIT, сохранённое уведомление keenetic-doq-web-MIT.txt |

OpenSSL, ngtcp2, nghttp3, json-c и musl статически включены в исполняемый файл. Код примера ngtcp2 сохраняет отдельное MIT-уведомление. Исправление json-c f291fa81c6f21d925ea771a8cca597f5886309cc применено из официального проекта; его файл и исходные архивы проверяются по закреплённым SHA-256.

Тексты лицензий доступны в [LICENSE](../LICENSE) и [third_party/licenses](../third_party/licenses) в исходниках, а также в `LICENSE` и `licenses/` готового пакета. Исходный PEM находится в `core/certs/roots.pem` в репозитории и `certificates/roots.pem` в пакете. Его копия встроена как резерв. Можно использовать внешнюю копию через SSL_CERT_FILE. Сначала используются доступные системные сертификаты. Сертификаты проверяются, отключение TLS-проверки не предусмотрено.

Компилятор Zig и исходники приложения на роутер не устанавливаются. Исходные сертификаты и лицензионные уведомления устанавливаются в каталог данных менеджера. Исторические Go-исходники и относящиеся к ним уведомления сохранены отдельно локально.
