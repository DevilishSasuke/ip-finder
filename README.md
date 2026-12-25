# ip-finder

CLI-утилита для сбора доменов, IP-адресов и CIDR-подсетей, необходимых для
split-tunneling: через VPN должны идти только выбранные сайты.

> Статус: Этап 2 — канонические контракты, TOML-конфиг и стартовые rulesets.
> Прикладные CLI-команды появятся на Этапе 6.

## Требования

- Windows 10/11 (основная платформа), Linux/macOS — насколько позволяет Python.
- Python 3.11+ (`py -3.11` в Windows).
- Git.
- Chromium для Playwright понадобится на Этапе 4.

## Быстрый старт для разработки

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m ip_finder --help
```

После установки доступна консольная команда `.venv\Scripts\ip-finder.exe --help`.

## Что уже реализовано на Этапе 2

- `ip_finder.contracts` — неизменяемые Pydantic-модели сканов, экспорта, diff,
  бенчмарка и правил с типизированными кодами предупреждений и `schema_version`.
- `ip_finder.config` — загрузка и валидация TOML-конфига; пример в
  [`examples/config.toml`](examples/config.toml).
- `ip_finder.services.rulesets` — загрузка встроенных правил и пользовательских
  overlay-файлов из `rulesets/` (трекеры, категории, исключения схлопывания, CDN,
  закреплённый снимок PSL).

## Документация

Архитектура, подтверждённые требования, правила тестирования и Git-процесс
описаны в [AGENTS.md](AGENTS.md).
