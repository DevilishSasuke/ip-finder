# ip-finder

CLI-утилита для сбора доменов, IP-адресов и CIDR-подсетей, необходимых для
split-tunneling: через VPN должны идти только выбранные сайты.

> Статус: Этап 4 — живой перехват Playwright (headless/interactive, пассивные
> источники CSP/SAN/CNAME, сборка `ScanResult`). Прикладные CLI-команды появятся
> на Этапе 6.

## Требования

- Windows 10/11 (основная платформа), Linux/macOS — насколько позволяет Python.
- Python 3.11+ (`py -3.11` в Windows).
- Git.
- Chromium для Playwright нужен для живых сканов (`playwright install chromium`);
  офлайн-тесты браузер не запускают.

## Быстрый старт для разработки

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m ip_finder --help
```

После установки доступна консольная команда `.venv\Scripts\ip-finder.exe --help`.

## Что уже реализовано

- `ip_finder.contracts` — неизменяемые Pydantic-модели сканов, экспорта, diff,
  бенчмарка и правил с типизированными кодами предупреждений и `schema_version`.
- `ip_finder.config` — загрузка и валидация TOML-конфига; пример в
  [`examples/config.toml`](examples/config.toml).
- `ip_finder.services.rulesets` — загрузка встроенных правил и пользовательских
  overlay-файлов из `rulesets/` (трекеры, категории, исключения схлопывания, CDN,
  закреплённый снимок PSL).
- `ip_finder.core` — офлайн-ядро: нормализация и очистка URL/хостов (IDN, IPv4/IPv6,
  удаление query/fragment/учётных данных), схлопывание через закреплённый PSL с
  исключениями для общих платформ, классификация хостов и фильтрация трекеров при
  экспорте без удаления их из отчётов.
- `ip_finder.core.capture` — живой перехват Chromium через Playwright: режимы
  headless и interactive, одноразовый или постоянный профиль, проброс proxy без
  сохранения секретов, перехват страниц/фреймов/popup/WebSocket, пассивные
  источники CSP (включая Report-Only), SAN сертификата и CNAME-кандидаты,
  агрегация `Evidence` с `seen_count`, типизированные предупреждения и сборка
  `ScanResult`. DNS/ASN/CDN-обогащение запланировано на Этап 5.

## Документация

Архитектура, подтверждённые требования, правила тестирования и Git-процесс
описаны в [AGENTS.md](AGENTS.md).
