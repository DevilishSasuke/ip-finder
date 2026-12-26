# ip-finder

CLI-утилита для сбора доменов, IP-адресов и CIDR-подсетей, необходимых для
split-tunneling: через VPN должны идти только выбранные сайты.

> Статус: Этап 5 — резолв и обогащение + заморозка ядра завершён (IP scope,
> DoH JSON/RFC 8484, CNAME, ASN/BGP с TTL-кэшем, общие CDN,
> `enrich_scan_result`); офлайн-проверки зелёные, `core/` и `contracts/`
> заморожены. Прикладные CLI-команды появятся на Этапе 6.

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
  бенчмарка, правил и кэша ASN с типизированными кодами предупреждений и
  `schema_version`.
- `ip_finder.config` — загрузка и валидация TOML-конфига (включая формат DoH
  endpoint `json`/`wire`); пример в [`examples/config.toml`](examples/config.toml).
- `ip_finder.services.rulesets` — загрузка встроенных правил и пользовательских
  overlay-файлов из `rulesets/` (трекеры, категории, исключения схлопывания, CDN,
  закреплённый снимок PSL).
- `ip_finder.core` — офлайн-ядро: нормализация и очистка URL/хостов (IDN, IPv4/IPv6,
  удаление query/fragment/учётных данных), схлопывание через закреплённый PSL с
  исключениями для общих платформ, классификация хостов и фильтрация трекеров при
  экспорте без удаления их из отчётов; резолв и обогащение: классификация IP scope,
  DoH-клиент (JSON и RFC 8484 wire) с CNAME-цепочками и системным фоллбэком только
  вне proxy, Team Cymru/RIPEstat для ASN/BGP с TTL-кэшем (30 дней успех, 1 час
  ошибка), определение общих CDN и `enrich_scan_result` с неизменяемыми снимками
  и типизированными предупреждениями; по умолчанию обогащаются только
  active-хосты с observed-evidence, passive-only — при явном
  `EnrichmentOptions(enrich_passive=True)`.
- `ip_finder.core.capture` — живой перехват Chromium через Playwright: режимы
  headless и interactive, одноразовый или постоянный профиль, проброс proxy без
  сохранения секретов, перехват страниц/фреймов/popup/WebSocket, пассивные
  источники CSP (включая Report-Only), SAN сертификата и CNAME-кандидаты,
  агрегация `Evidence` с `seen_count`, типизированные предупреждения и сборка
  `ScanResult`.

## Документация

Архитектура, подтверждённые требования, правила тестирования и Git-процесс
описаны в [AGENTS.md](AGENTS.md).
