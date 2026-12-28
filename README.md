# ip-finder

CLI-утилита для сбора доменов, IP-адресов и CIDR-подсетей, необходимых для
split-tunneling: через VPN должны идти только выбранные сайты.

> Статус: Этапы 1–10 завершены. Версия `0.1.0`. `core/` и `contracts/`
> заморожены; изменения допускаются только для критических исправлений с явного
> разрешения пользователя. Доступны команды `add`, `set-policy`, `scan`, `remove`,
> `list`, `refresh`, `export`, `report`, `benchmark`, `export-library`,
> `import-library`, `backup`, `restore`.

## Требования

- Windows 10/11 (основная платформа), Linux/macOS — насколько позволяет Python.
- Python 3.11+ (`py -3.11` в Windows).
- Git.
- Chromium для Playwright нужен только для живых `scan`, `refresh` и `benchmark`;
  офлайн-тесты браузер не запускают.

## Установка

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Обычная установка без dev-зависимостей:

```powershell
.venv\Scripts\python.exe -m pip install .
.venv\Scripts\ip-finder.exe --version
```

После установки доступны консольная команда `ip-finder` (`.venv\Scripts\ip-finder.exe`
в Windows) и запуск через `python -m ip_finder`.

### Chromium для живых сканов

Chromium устанавливается отдельной ручной командой; `ip-finder` не скачивает
браузер автоматически при сканировании. Выполните один раз:

```powershell
.venv\Scripts\playwright.exe install chromium
```

В Linux/macOS:

```bash
.venv/bin/playwright install chromium
```

Если браузер не установлен, `scan`/`refresh`/`benchmark` завершатся понятной
ошибкой без traceback. Для интерактивного режима используйте `--interactive`
(видимое окно Chromium) и при необходимости `--profile-dir <каталог>` для
повторного использования сессии; по умолчанию профиль одноразовый и удаляется
после скана.

## Быстрый старт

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
.venv\Scripts\ip-finder.exe --db data\ip-finder.db export-library library.json
.venv\Scripts\ip-finder.exe --db data\ip-finder.db import-library library.json
.venv\Scripts\ip-finder.exe --db data\ip-finder.db backup backups\ip-finder.db
.venv\Scripts\ip-finder.exe --db data\ip-finder.db restore backups\ip-finder.db --force
.venv\Scripts\ip-finder.exe benchmark benchmarks.yaml -o reports\benchmark.html
```

Глобальные опции: `--config <toml>`, `--db <sqlite>`, `--verbose/-v`,
`--version`. Если `--config` не задан, используется пользовательский конфиг (если
он существует) или значения по умолчанию. Если `--db` не задан, база создаётся в
пользовательском каталоге данных `platformdirs`.

Коды возврата: `0` — успех; `1` — ошибка выполнения (включая частичный провал
`refresh`/`benchmark`); `2` — ошибка валидации аргументов, конфига или
спецификации. Ошибки выводятся в stderr как `Error: ...` без traceback и без
секретов.

## Команды

- `add URL [--policy proxy|direct]` — нормализовать URL (схема/host/path, без
  query/fragment/учётных данных), схлопнуть до registrable domain через PSL и
  добавить сайт в библиотеку. Поддерживаются IDN: домен и URL сохраняются в
  punycode.
- `set-policy SITE POLICY` — изменить политику существующего сайта.
- `list [--policy proxy|direct]` — таблица сайтов, политик, статусов и счётчиков.
- `scan SITE [--interactive] [--profile-dir DIR]` — снять новый снимок сайта
  (Playwright + DNS/ASN/CDN-обогащение), сохранить его в историю и текущее
  состояние.
- `refresh [SITE | --all]` — пересканировать сайт или все сайты с изоляцией
  ошибок; при ошибке сайт получает статус `error`, прежний снимок сохраняется.
- `export -o DIR ...` — сформировать правила для выбранных политик.
- `report [SITE | --scan UUID] [-o FILE.html]` — показать терминальное Rich-дерево
  и при необходимости записать автономный тёмный HTML без внешних ресурсов.
- `benchmark [benchmarks.yaml] [-o FILE_OR_DIR] [--interactive] [--profile-dir DIR]` —
  прогнать произвольный набор сайтов и записать HTML и `benchmark-summary.json`.
- `export-library FILE` / `import-library FILE` — перенос версионированного JSON
  списка сайтов (очищенный URL + политика) без истории сканов. Импорт
  валидирует весь файл заранее, добавляет новые сайты одной транзакцией и не
  перезаписывает политику существующих.
- `backup DEST` — целостная копия SQLite через backup API (включая WAL).
- `restore SOURCE [--force]` — проверить целостность и схему копии, мигрировать
  временную копию и атомарно заменить целевую БД; без `--force` поверх
  существующей БД не перезаписывает.

## Конфигурация

TOML-конфиг валидируется строго; пример — [`examples/config.toml`](examples/config.toml).
Основные секции:

- `rulesets_dir` — каталог overlay-файлов правил; относительный путь считается
  от каталога конфига.
- `[capture]` — таймауты навигации/ожидания, число шагов прокрутки, пауза,
  максимальная длительность скана.
- `[dns]` — список DoH-endpoint'ов (`name`, `url`, `format = "json"|"wire"`),
  `system_fallback` (по умолчанию `true`), `timeout_s`.
- `[asn]` — `success_ttl_days` (30), `error_ttl_hours` (1.0), `timeout_s`,
  `ripestat_url`.
- `[export]` — `clash_proxy_group` (по умолчанию `PROXY`) для combined-правил
  Clash.
- `[proxy]` — опциональный `server` (SOCKS5/HTTP), `username`, `password`. При
  заданном proxy `dns.system_fallback` обязан быть `false`, чтобы не было утечки
  DNS мимо прокси. Пример в репозитории содержит только placeholder-пароль.

## Rulesets и overlay

Встроенные данные лежат в `src/ip_finder/rulesets/`: `trackers.yaml`,
`categories.yaml`, `collapse.yaml`, `cdn.yaml`, `psl.yaml` и закреплённый
`public_suffix_list.dat` (tldextract, offline-снимок). Обновление списков — это
изменение данных, а не кода `core/`.

Пользовательские overlay-файлы (`trackers.yaml`, `categories.yaml`,
`collapse.yaml`, `cdn.yaml`) в `rulesets_dir` добавляют или заменяют записи по
идентификатору; `disabled` удаляет встроенные записи. Неизвестные файлы в
каталоге и отключение несуществующих id считаются ошибкой. Синтаксис описан в
[`src/ip_finder/rulesets/README.md`](src/ip_finder/rulesets/README.md).

Категории хостов: `core`, `media_cdn`, `auth_captcha`, `third_party`,
`trackers_ads`. Трекеры и реклама остаются в отчётах, но всегда исключаются из
экспорта. Пассивные кандидаты (CSP, SAN сертификата, CNAME) сохраняются с
провенансом и попадают в экспорт только с `--include-passive`.

## Экспорт

Команда `export` поддерживает форматы:

- `clash` — classical rule-provider YAML для `--layout split` (по умолчанию) и
  action-bearing rules с действиями `PROXY`/`DIRECT` для `--layout combined`;
  имя proxy-группы задаётся `--proxy-group` или `[export].clash_proxy_group`.
- `keenetic_bat` — только IPv4-строки `route ADD <network> MASK <mask> 0.0.0.0`;
  IPv6-правила пропускаются с предупреждением `ipv6_unsupported`.
- `plain` — отдельные детерминированные списки доменов и CIDR.

Политики: `--policy proxy` (по умолчанию), `direct` или `all`. При `all` в
раскладке `split` создаются два отдельных набора файлов с суффиксами политик, а
`combined` доступен только форматам с действиями (`clash`), для `plain` и
`keenetic_bat` это ошибка валидации до записи.

Фильтрация: по умолчанию экспортируются host-маршруты `/32` и `/128` для
публичных адресов вне общих CDN; `--include-bgp-prefixes` добавляет BGP-префиксы,
`--include-passive` — пассивных кандидатов, `--force-shared-cdn` — адреса общих
CDN (с предупреждением). Private/reserved/fake-IP адреса не экспортируются.
Пересечения между `proxy` и `direct` по умолчанию дают предупреждение; для
`combined` требуется явный `--overlap prefer-direct|prefer-proxy`.

Режим `--mode diff` выгружает только новые правила с прошлого экспорта. Курсор
хранится для тройки `(формат, конкретная политика, отсортированный набор
сайтов)`; смена флагов фильтрации честно меняет diff. Удалённые правила не
попадают в payload: они печатаются в терминал и сохраняются в sidecar
`<output>.removed.txt` (при split-экспорте двух политик — отдельные sidecar с
суффиксом политики). Курсор сдвигается только после атомарной записи всех
артефактов.

## Отчёты и бенчмарк

`report` печатает Rich-дерево по текущему или указанному скану и по
`-o/--output` атомарно пишет автономный HTML: сворачиваемое дерево, хосты и
категории, доказательства, IP/ASN/BGP/CIDR, бейджи Shared CDN, пассивные
кандидаты с источниками, предупреждения с `host`/`ip` и отдельный блок
отфильтрованных трекеров. HTML не содержит внешних CSS/JS/шрифтов/ссылок и
экранирует все строки.

`benchmark` читает YAML-спецификацию (`version: 1`, список `sites` с `id`, `url`,
опциональными `name` и `expected`-паттернами `required`/опционально), сканирует
сайты с изоляцией ошибок и печатает прогресс. Ошибки сети, DNS, ASN, невалидные
IP и таймауты становятся `BenchmarkError` по сайту и не прерывают остальные сайты.
По завершении атомарно пишутся автономный тёмный HTML и соседний
`benchmark-summary.json` (валидный JSON контрактной `BenchmarkSummary`); `-o`
принимает файл HTML или каталог. Если хотя бы один сайт завершился ошибкой,
команда возвращает код 1, но артефакты всё равно создаются. Живой прогон требует
Chromium и сеть/желательно VPN.

## Ограничения

- Живые `scan`/`refresh`/`benchmark` зависят от доступности сайта, капч и
  сетевых таймаутов; это отражается в предупреждениях/ошибках, а не скрывается.
- Общие CDN (`cloudfront.net`, `amazonaws.com`, `workers.dev`, `pages.dev`,
  `github.io` и т.п.) не схлопываются до платформы и по умолчанию исключаются из
  IP-экспорта; BGP-префиксы CDN также требуют `--force-shared-cdn`.
- `keenetic_bat` не поддерживает IPv6 — такие правила пропускаются с
  предупреждением.
- Proxy-конфигурация запрещает системный DNS-фоллбэк; живой трафик через proxy
  при необходимости настраивается отдельно.
- `restore` не перезаписывает существующую БД без `--force`; `import-library` не
  меняет политику уже существующих сайтов.
- Web UI не входит в версию `0.1.0`.

## Troubleshooting

- **Chromium не найден** — выполните `playwright install chromium` вручную и
  повторите команду; проверьте путь в тексте ошибки.
- **`dns.system_fallback must be false when a proxy is configured`** — отключите
  системный фоллбэк в `[dns]` или уберите `[proxy]`.
- **Ошибка DoH/таймаут** — проверьте доступность DoH-endpoint'ов; при
  разрешённом фоллбэке в отчёте будет предупреждение об источнике резолва.
- **Пустой результат экспорта** — проверьте, что у сайтов есть сохранённые сканы,
  а правила не отфильтрованы как passive/tracker/private/shared CDN.
- **`restore target already exists`** — это защита от перезаписи; используйте
  `--force` осознанно после проверки backup.
- **Неверный overlay-ruleset** — проверьте имя файла, синтаксис YAML и
  идентификаторы; неизвестные файлы в `rulesets_dir` запрещены.
- **Повреждённая БД** — команда вернёт понятную ошибку SQLite; восстановите из
  backup через `restore --force`.

## Разработка и проверки

```powershell
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m pytest -q --tb=short
.venv\Scripts\python.exe -m mypy
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
.venv\Scripts\lint-imports.exe
```

Дефолтный `pytest` запускает только офлайн-тесты (без сети и реального
браузера). Живые проверки (`ip-finder benchmark`) выполняются только по
отдельному явному запросу. Архитектура и дисциплина описаны в
[`AGENTS.md`](AGENTS.md), план и статус — в [`PLAN.md`](PLAN.md), история
изменений — в [`CHANGELOG.md`](CHANGELOG.md).
