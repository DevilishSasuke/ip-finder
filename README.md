# ip-finder

CLI-утилита для сбора доменов, IP-адресов и CIDR-подсетей, необходимых для
split-tunneling: через VPN должны идти только выбранные сайты.

> Статус: Этапы 1–9 реализованы; Этап 9 (бенчмарк) ожидает коммита и отдельного
> живого прогона по реальным сайтам. Добавлены `benchmarks.yaml`, загрузка и
> валидация спецификации, единая сводка `BenchmarkSummary` для терминала, HTML и
> `benchmark-summary.json`, сервис `BenchmarkService` и команда `benchmark`.
> `core/` и `contracts/` заморожены и не менялись. Доступны `add`, `set-policy`,
> `scan`, `remove`, `list`, `refresh`, `export`, `report`, `benchmark`,
> `export-library`, `import-library`, `backup`, `restore`; этап 10
> (стабилизация и выпуск) не начат.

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
Базовый сценарий работы с библиотекой:

```powershell
.venv\Scripts\ip-finder.exe --db data\ip-finder.db add https://example.com/
.venv\Scripts\ip-finder.exe --db data\ip-finder.db add --policy direct https://direct.example/
.venv\Scripts\ip-finder.exe --db data\ip-finder.db list --policy direct
.venv\Scripts\ip-finder.exe --db data\ip-finder.db set-policy example.com direct
.venv\Scripts\ip-finder.exe --db data\ip-finder.db scan example.com
.venv\Scripts\ip-finder.exe --db data\ip-finder.db refresh --all
.venv\Scripts\ip-finder.exe --db data\ip-finder.db export -o out --format clash --policy all
.venv\Scripts\ip-finder.exe --db data\ip-finder.db export -o out --format clash --policy all --layout combined --overlap prefer-direct --proxy-group VPN
.venv\Scripts\ip-finder.exe --db data\ip-finder.db export -o out --format plain --policy proxy --mode diff --include-bgp-prefixes
.venv\Scripts\ip-finder.exe --db data\ip-finder.db report example.com -o reports\example.html
.venv\Scripts\ip-finder.exe --db data\ip-finder.db report --scan 00000000-0000-0000-0000-000000000000 -o reports\scan.html
.venv\Scripts\ip-finder.exe --db data\ip-finder.db export-library library.json
.venv\Scripts\ip-finder.exe --db data\ip-finder.db import-library library.json
.venv\Scripts\ip-finder.exe --db data\ip-finder.db backup backups\ip-finder.db
.venv\Scripts\ip-finder.exe --db data\ip-finder.db restore backups\ip-finder.db --force
.venv\Scripts\ip-finder.exe --db data\ip-finder.db remove example.com
.venv\Scripts\ip-finder.exe benchmark benchmarks.yaml -o reports\benchmark.html
```

`export` формирует правила для выбранных сайтов: по умолчанию `clash` в
раскладке `split` с двумя файлами политик при `--policy all`; для объединённого
файла с действиями `PROXY`/`DIRECT` используйте `--layout combined` (только
`clash`). Флаги `--include-passive`, `--include-bgp-prefixes` и
`--force-shared-cdn` меняют эффективный набор правил, а `--mode diff` выгружает
только новые правила и сохраняет удалённые в sidecar `<файл>.removed.txt`.
Имя proxy-группы Clash по умолчанию `PROXY`; его можно задать флагом
`--proxy-group` или секцией `[export]` в конфиге (`clash_proxy_group`).
`export-library`/`import-library` переносят только список сайтов (URL и
политику), без истории сканов. Для полного переноса используйте `backup` и
`restore`; восстановление поверх существующей БД требует `--force`.

`report` печатает Rich-дерево по текущему скану сайта (или по конкретному скану
через `--scan`/`--scan-id`) и по `-o/--output` атомарно записывает автономный
тёмный HTML без внешних CSS/JS/шрифтов и сетевых ссылок. В отчёте видны
категории хостов, доказательства, IP/ASN/BGP/CIDR, бейджи Shared CDN, пассивные
кандидаты с провенансом, предупреждения и отдельный блок трекеров/рекламы,
которые по-прежнему исключаются из экспорта.

`benchmark` читает `benchmarks.yaml` (или переданный путь), сканирует каждый
сайт с изоляцией ошибок и печатает прогресс по сайтам с немедленным flush.
Ошибки сети, DNS, ASN, невалидные IP и таймауты попадают в отчёт как
`BenchmarkError` и не прерывают остальные сайты. По завершении атомарно
записываются автономный тёмный HTML и соседний `benchmark-summary.json`; `-o`
принимает файл HTML или каталог. Если хотя бы один сайт завершился ошибкой,
команда возвращает код 1, но артефакты всё равно создаются. Живой `benchmark`
требует Chromium и сеть/желательно включённый VPN; при необходимости доступны
`--interactive` и `--profile-dir`.

Живой `scan`/`refresh` требует установленный Chromium (`playwright install chromium`)
и сеть; офлайн-тесты используют моки capture/enrichment и временную SQLite-БД.

## Что уже реализовано

- `ip_finder.contracts` — неизменяемые Pydantic-модели сканов, экспорта, diff,
  бенчмарка, правил и кэша ASN с типизированными кодами предупреждений и
  `schema_version`.
- `ip_finder.config` — загрузка и валидация TOML-конфига (включая формат DoH
  endpoint `json`/`wire` и секцию `[export]` с `clash_proxy_group`); пример в
  [`examples/config.toml`](examples/config.toml).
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
- `ip_finder.storage` — SQLite (WAL, `foreign_keys`, транзакционные миграции v2):
  библиотека сайтов с политикой `proxy`/`direct`, неизменяемая история сканов,
  текущее эффективное состояние, метаданные экспорта, снимки эффективных правил
  и diff-курсоры по `(экспортёр, политика, сайты)`, SQLite-адаптер TTL-кэша
  ASN/BGP с очисткой устаревших записей; канонические JSON-документы контрактов
  с `schema_version=2` и чтением v1.
- `ip_finder.exporters` — чистые рендереры `ExportBundle` без доступа к БД и
  сети: `clash` (classical rule-provider YAML для split и action-bearing rules
  для combined), `keenetic_bat` (только IPv4-строки `route ADD ... MASK ...`,
  IPv6 пропускается с предупреждением `IPV6_UNSUPPORTED`), `plain` (отдельные
  детерминированные списки доменов и CIDR).
- `ip_finder.services` — сценарии библиотеки (`add`/`set-policy`/`remove`/`list`),
  скана (`scan` с загрузкой rulesets, локальным PSL-экстрактором и вызовом
  capture/enrichment), `refresh` с атомарностью по сайту и изоляцией ошибок;
  экспорт (`export`) со сборкой эффективных правил по политикам, фильтрацией
  passive/trackers/BGP/Shared CDN/private, обнаружением и разрешением пересечений
  `proxy`/`direct`, diff по снимкам, sidecar удалённых правил и атомарной
  записью всех артефактов; версионированный JSON-экспорт/импорт списка сайтов;
  `backup`/`restore` SQLite через backup API с проверкой целостности и
  атомарной заменой; `ReportService` с выбором текущего или исторического скана
  по сайту/scan id, построением отчётов и атомарной записью HTML;
  `BenchmarkService` с загрузкой/валидацией `benchmarks.yaml`, сканированием
  сайтов с изоляцией ошибок, сопоставлением паттернов, проверкой IP и атомарной
  записью HTML и `benchmark-summary.json`; общая утилита атомарной записи файлов
  (`services/atomic.py`).
- `ip_finder.reporters` — единая модель представления отчёта из контрактов
  `ScanResult` (категории, IP/CIDR/ASN, Shared CDN, пассивные кандидаты с
  провенансом, трекеры отдельным блоком, предупреждения), терминальное
  Rich-дерево и автономный тёмный HTML со встроенными CSS/JS, сворачиваемым
  деревом и экранированием всех строк; рендереры `BenchmarkSummary` в
  терминальное дерево и автономный HTML; без доступа к БД и сети.
- `ip_finder.cli` — команды `add`, `set-policy`, `scan`, `remove`, `list`,
  `refresh`, `export`, `report`, `benchmark`, `export-library`, `import-library`,
  `backup`, `restore` на Typer/Rich с глобальными опциями `--config`, `--db`,
  `--verbose`, понятными кодами возврата (валидационные ошибки
  экспорта/отчёта/спецификации бенчмарка — код 2) и выводом ошибок без traceback
  и секретов.

## Документация

Архитектура, подтверждённые требования, правила тестирования и Git-процесс
описаны в [AGENTS.md](AGENTS.md).
