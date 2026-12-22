# DNS Manager for Windows

DNS-менеджер с Desktop GUI для управления зашифрованным DNS на Windows.

## Возможности

- **Зашифрованный DNS**: DoH, DoT, DoQ, DoH3
- **Кэш**: TTL-based с LRU eviction
- **Маршрутизация**: группы правил с доменными масками (*.ru, api*, *example.com, *fragment*)
- **Ручные HOSTS**: локальные записи A/AAAA
- **Здоровье серверов**: фоновые проверки, латентность, автоматический failover
- **Системный DNS**: автоматическая смена DNS Windows на 127.0.0.1, восстановление при выходе
- **GUI**: Dashboard, Серверы, Правила, Журнал, Диагностика, Настройки
- **Системный трей**: индикатор статуса, быстрое управление

## Установка

```powershell
# Создание виртуального окружения
cd dns_manager_win
python -m venv .venv
.venv\Scripts\Activate.ps1

# Установка зависимостей
pip install -e ".[dev]"
```

## Запуск

```powershell
python main.py
```

**Примечание:** Для изменения системного DNS требуются права Administrator.

## Структура

```
dns_manager_win/
├── main.py                    # Точка входа
├── pyproject.toml             # Зависимости
├── dns_manager/
│   ├── config.py              # Конфигурация
│   ├── models.py              # Dataclasses
│   ├── core/
│   │   ├── cache.py           # Кэш DNS
│   │   ├── routing.py         # Правила маршрутизации
│   │   ├── health.py          # Проверка здоровья серверов
│   │   ├── transport.py       # DoH/DoT/DoQ/DoH3
│   │   └── resolver.py        # Главный резолвер
│   ├── windows/
│   │   ├── dns_manager.py     # Управление DNS Windows
│   │   └── service.py         # UDP-слушатель 127.0.0.1:53
│   ├── gui/
│   │   ├── main_window.py     # Главное окно
│   │   ├── dashboard.py       # Dashboard
│   │   ├── server_panel.py    # Серверы
│   │   ├── rule_panel.py      # Правила
│   │   ├── query_log.py       # Журнал
│   │   ├── diagnostics.py     # Диагностика
│   │   ├── settings.py        # Настройки
│   │   └── tray.py            # Системный трей
│   └── utils/
│       ├── domain_matcher.py  # Matching паттернов
│       └── format.py          # Утилиты форматирования
└── tests/
    ├── test_domain_matcher.py
    ├── test_cache.py
    └── test_routing.py
```

## Тесты

```powershell
pytest tests/ -v
```

## Лицензия

MIT
