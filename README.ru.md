# ip-finder

[English](README.md) | **Русский**

`ip-finder` — кроссплатформенная консольная утилита для **split-tunneling**.
Она собирает домены, IP-адреса и CIDR-подсети, которые реально нужны сайту, и
превращает их в правила маршрутизации: через VPN идут только выбранные сайты,
остальной трафик остаётся напрямую.

Ключевые идеи:

- **Библиотека сайтов с политиками** — у каждого сайта одна политика: `proxy`
  (трафик через VPN, по умолчанию) или `direct` (напрямую, мимо VPN). Политики
  задаются явно и выгружаются отдельными наборами правил `PROXY`/`DIRECT`.
- **Реальный перехват браузером** — Playwright + Chromium записывают запросы
  страницы (документы, скрипты, стили, изображения, медиа, шрифты, XHR/fetch,
  WebSocket, iframe и всплывающие окна). Пассивные кандидаты из CSP, SAN
  сертификата и CNAME-цепочек сохраняются с провенансом и попадают в экспорт
  только по запросу.
- **Обогащение через DoH и ASN/BGP** — DNS резолвится через DoH (`json` или
  `wire`, с опциональным системным фоллбэком), публичные IP обогащаются данными
  ASN и BGP-префиксов (Team Cymru DNS с фоллбэком на RIPEstat, кэш в SQLite).
- **Защита Shared CDN** — общие платформы вроде `cloudfront.net`,
  `amazonaws.com`, `workers.dev`, `pages.dev` или `github.io` не схлопываются до
  самой платформы, а их IP-диапазоны по умолчанию исключаются из экспорта
  (`--force-shared-cdn` включает их с предупреждением).
- **Отчёты и экспорт** — понятные отчёты в терминале и HTML, правила Clash в
  раскладках split/combined, маршруты Keenetic BAT, простые списки доменов и
  CIDR, а также режим `diff`, который выгружает только новые правила с прошлого
  экспорта.

Текущая версия: `0.1.0`.

## Требования

- Windows 10/11 (основная платформа) или Linux/macOS с поддержкой Python.
- Python 3.11+ (`py -3.11` в Windows, `python3.11` в Linux).
- Git (для клонирования репозитория).
- Chromium для Playwright — нужен только для живых `scan`, `refresh` и
  `benchmark`; дефолтный набор тестов офлайн и браузер не запускает.

## Установка

### Windows (PowerShell)

```powershell
git clone <repository-url> ip-finder
cd ip-finder
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Для установки только для работы, без dev-зависимостей, замените `".[dev]"`
на `.`:

```powershell
.venv\Scripts\python.exe -m pip install .
```

### Linux (bash)

```bash
git clone <repository-url> ip-finder
cd ip-finder
python3.11 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

Для установки без dev-зависимостей используйте `python -m pip install .`.

### Chromium для живых сканов (обязательно один раз)

`ip-finder` не скачивает браузер автоматически. Установите Chromium для
Playwright один раз в то же окружение, где установлен `ip-finder`:

```powershell
# Windows
.venv\Scripts\playwright.exe install chromium
```

```bash
# Linux / macOS (при активированном виртуальном окружении)
playwright install chromium
```

В Linux, если Chromium не запускается из-за отсутствующих системных библиотек,
выполните `playwright install --with-deps chromium` (может потребоваться
`sudo`) или установите нужные пакеты дистрибутива вручную. Без Chromium
команды `scan`, `refresh` и `benchmark` завершаются понятной ошибкой без
traceback.

### Два способа запуска

После установки один и тот же CLI доступен в двух эквивалентных формах:

```powershell
# 1. Консольная команда (работает при активированном виртуальном окружении)
ip-finder --version

# Windows без активации:
.venv\Scripts\ip-finder.exe --version
# Linux без активации:
.venv/bin/ip-finder --version

# 2. Запуск через модуль Python
python -m ip_finder --version

# Windows без активации:
.venv\Scripts\python.exe -m ip_finder --version
# Linux без активации:
.venv/bin/python -m ip_finder --version
```

Во всех примерах ниже используется короткая форма `ip-finder`. Если
виртуальное окружение не активировано, вызывайте
`.venv\Scripts\ip-finder.exe` (Windows) / `.venv/bin/ip-finder` (Linux) или
добавляйте к командам префикс `.venv\Scripts\python.exe -m ip_finder`
(Windows) / `.venv/bin/python -m ip_finder` (Linux).

## Быстрый старт: от сайта к правилам маршрутизации

В примерах используется явный файл базы, `--db data/ip-finder.db`. Если не
указывать `--db`, база создаётся в пользовательском каталоге данных
`platformdirs` (`ip-finder/ip-finder.db`). Если не указывать `--config`,
используется пользовательский файл конфигурации (когда он существует), иначе
значения по умолчанию.

### 1. Добавить сайты с политиками

```powershell
ip-finder --db data/ip-finder.db add https://example.com/
ip-finder --db data/ip-finder.db add --policy direct https://direct.example/
```

`add` нормализует URL (оставляя только scheme/host/path; query, fragment и
учётные данные отбрасываются), схлопывает хост до registrable domain через
публичный суффиксный список и сохраняет сайт под этим ключом. IDN-домены
сохраняются в punycode. Политика по умолчанию — `proxy`; `--policy direct`
нужен для сайтов, которые должны идти мимо туннеля. Теперь в библиотеке есть
`example.com` (`proxy`) и `direct.example` (`direct`).

### 2. Просканировать сайт

```powershell
ip-finder --db data/ip-finder.db scan example.com
```

Headless-скан загружает страницу, перехватывает запросы, прокручивает её,
резолвит DNS, обогащает IP данными ASN/BGP/CDN и сохраняет новый неизменяемый
снимок скана. Текущее эффективное состояние сайта обновляется до этого снимка.

Для сайтов с авторизацией, капчами или видео используйте интерактивный режим и
постоянный профиль:

```powershell
ip-finder --db data/ip-finder.db scan example.com --interactive --profile-dir profiles/example
```

`--interactive` открывает видимое окно Chromium и продолжает собирать запросы,
пока вы его не закроете: войдите в аккаунт, пройдите капчу, запустите видео и
дайте ему немного поиграть, затем закройте окно. `--profile-dir` переиспользует
cookies и сессию входа в следующих сканах; без него каждый скан использует
чистый одноразовый профиль, который удаляется после завершения.

### 3. Посмотреть HTML-отчёт

```powershell
ip-finder --db data/ip-finder.db report example.com -o reports/example.html
```

`report` печатает Rich-дерево в терминале и с `-o` записывает автономный тёмный
HTML-отчёт. В HTML нет внешних CSS, JS, шрифтов и ссылок; он показывает
сворачиваемое дерево хостов, категории и доказательства, данные
IP/ASN/BGP/CIDR, бейджи Shared CDN, пассивных кандидатов с источниками,
предупреждения с `host`/`ip` и отдельный блок отфильтрованных трекеров. Чтобы
посмотреть конкретный исторический скан, используйте
`report --scan <uuid> -o reports/old.html`.

### 4. Выгрузить правила маршрутизации

```powershell
# Clash, раскладка split: отдельные rule-provider файлы для каждой политики
ip-finder --db data/ip-finder.db export -o out --format clash --policy all

# Clash, раскладка combined: один файл с действиями PROXY/DIRECT
ip-finder --db data/ip-finder.db export -o out --format clash --policy all --layout combined --overlap prefer-direct --proxy-group VPN

# Keenetic BAT: только IPv4-команды маршрутов
ip-finder --db data/ip-finder.db export -o out --format keenetic_bat --policy proxy

# Простые списки: детерминированные domains.txt и cidrs.txt
ip-finder --db data/ip-finder.db export -o out --format plain --policy all

# Режим diff: только новые правила с прошлого экспорта для этого ключа
ip-finder --db data/ip-finder.db export -o out --format clash --policy proxy --mode diff
```

Что записывается:

- `clash` + `--layout split` (по умолчанию): `rules.yaml` для одной политики
  или `rules.proxy.yaml` и `rules.direct.yaml` для `--policy all`. Split-правила
  — классический Clash rule-provider YAML (`payload: ...`).
- `clash` + `--layout combined`: один `rules.yaml` с действиями `PROXY`/`DIRECT`
  (группа для proxy берётся из `--proxy-group` или
  `[export].clash_proxy_group`, по умолчанию `PROXY`). Раскладка combined
  требует `--policy all` и поддерживается только экспортёрами с действиями
  (сейчас это `clash`). Если правила `proxy` и `direct` пересекаются, нужно
  явно указать `--overlap prefer-direct` или `--overlap prefer-proxy`;
  проигравшее правило подавляется с предупреждением.
- `keenetic_bat`: `routes.bat` (или `routes.proxy.bat` / `routes.direct.bat`
  при `--policy all`) со строками
  `route ADD <network> MASK <mask> 0.0.0.0`. IPv6-правила пропускаются с
  предупреждением `ipv6_unsupported`.
- `plain`: `domains.txt` и `cidrs.txt` (с суффиксами `.proxy` / `.direct` при
  `--policy all`).
- `--mode diff`: в payload попадают только правила, добавленные с прошлого
  экспорта. Удалённые правила в payload не попадают: они печатаются в терминал
  и сохраняются в sidecar `<artifact>.removed.txt`. Курсор diff хранится для
  тройки `(формат, конкретная политика, отсортированный набор сайтов)` и
  сдвигается только после атомарной записи всех артефактов. Смена флагов
  фильтрации меняет эффективный набор правил и честно отражается в diff.

По умолчанию в экспорт попадают host-маршруты `/32` и `/128` для публичных
адресов вне общих CDN. `--include-bgp-prefixes` добавляет BGP-префиксы,
`--include-passive` — пассивных кандидатов, `--force-shared-cdn` — адреса общих
CDN (с предупреждением). Private/reserved/fake-IP адреса не экспортируются
никогда. Опция `--site SITE` (можно повторять) или позиционные ключи сайтов
ограничивают экспорт выбранными сайтами.

## Управление библиотекой и данными

Все команды принимают глобальные опции перед подкомандой: `--config <toml>`,
`--db <sqlite>`, `--verbose`/`-v` и `--version`.

### Команды библиотеки

```powershell
# Список всех сайтов с политикой, статусом, последним сканом и счётчиками
ip-finder --db data/ip-finder.db list

# Фильтр по политике
ip-finder --db data/ip-finder.db list --policy direct

# Изменить политику существующего сайта
ip-finder --db data/ip-finder.db set-policy example.com direct

# Пересканировать один сайт или все сайты (ошибки изолируются по сайтам)
ip-finder --db data/ip-finder.db refresh example.com
ip-finder --db data/ip-finder.db refresh --all

# Удалить сайт и его текущее состояние из библиотеки
ip-finder --db data/ip-finder.db remove example.com
```

- `add URL [--policy proxy|direct]` — нормализовать URL, схлопнуть хост до
  registrable domain и добавить сайт в библиотеку.
- `list [--policy proxy|direct]` — таблица сайтов, политик, статусов
  (`ok`/`error`/новый), последнего скана и эффективных счётчиков хостов/IP/
  предупреждений.
- `set-policy SITE POLICY` — изменить политику маршрутизации существующего
  сайта.
- `scan SITE [--interactive] [--profile-dir DIR]` — снять, обогатить и сохранить
  новый снимок скана.
- `refresh SITE | --all` — пересканировать один сайт или всю библиотеку. При
  ошибке сайт получает статус `error`, прежний снимок сохраняется, а команда
  возвращает код `1`, если хотя бы один сайт завершился ошибкой. Нужно указать
  ровно одно: ключ сайта или `--all`.
- `remove SITE` — удалить сайт и его текущее состояние из библиотеки.
- `report [SITE | --scan UUID] [-o FILE.html]` — отчёт Rich-деревом в терминале
  и опционально автономный HTML.

### Перенос библиотеки

```powershell
ip-finder --db data/ip-finder.db export-library library.json
ip-finder --db data/ip-finder.db import-library library.json
```

`export-library` записывает версионированный JSON со списком сайтов (очищенный
URL и политика) без истории сканов. `import-library` заранее валидирует весь
файл, добавляет новые сайты одной транзакцией и не перезаписывает политику уже
существующих сайтов; расхождения политик выводятся в stderr.

### Бэкапы и восстановление

```powershell
ip-finder --db data/ip-finder.db backup backups/ip-finder.db
ip-finder --db data/ip-finder.db restore backups/ip-finder.db --force
```

- `backup DEST` создаёт целостную копию SQLite через backup API (включая
  данные WAL).
- `restore SOURCE [--force]` проверяет целостность и схему копии, мигрирует
  временную копию и атомарно заменяет целевую базу. Без `--force` поверх
  существующей цели не перезаписывает.

### Бенчмарк

```powershell
ip-finder benchmark benchmarks.yaml -o reports/benchmark.html
# или записать benchmark-report.html и benchmark-summary.json в каталог:
ip-finder benchmark benchmarks.yaml -o reports
```

`benchmark` читает YAML-спецификацию версии 1 (`version: 1`, список `sites` с
`id`, `url`, опциональными `name` и `expected`-паттернами с `required`),
сканирует каждый сайт с изоляцией ошибок и печатает прогресс. Сетевые ошибки,
ошибки DNS, ASN, невалидные IP и таймауты становятся ошибками по сайту и не
останавливают остальные сайты. По завершении атомарно пишутся автономный
HTML-отчёт и соседний `benchmark-summary.json`; `-o` принимает файл HTML или
каталог (спецификация по умолчанию: `benchmarks.yaml`, вывод по умолчанию:
`benchmark-report.html`). `--interactive` и `--profile-dir DIR` работают так же,
как в `scan`. Если хотя бы один сайт завершился ошибкой, команда возвращает
код `1`, но артефакты всё равно создаются. Живой прогон требует Chromium и
доступа в сеть/VPN и не использует базу библиотеки.

## Конфигурация

TOML-конфигурация валидируется строго; неизвестный ключ или недопустимое
значение — ошибка. Скопируйте [`examples/config.toml`](examples/config.toml) в
пользовательский каталог конфигурации или передайте явно:

```powershell
ip-finder --config examples/config.toml --db data/ip-finder.db list
```

Структура [`examples/config.toml`](examples/config.toml):

- Верхний уровень: `schema_version = 1`; опциональный `rulesets_dir` — каталог
  overlay-файлов правил. Относительный путь считается от каталога файла
  конфигурации.
- `[capture]` — ограничения захвата браузером: `navigation_timeout_s` (45.0),
  `settle_timeout_s` (5.0), `scroll_steps` (6), `scroll_pause_s` (0.5),
  `max_scan_s` (90.0).
- `[dns]` — `system_fallback` (по умолчанию `true`), `timeout_s` (5.0) и записи
  `[[dns.doh_endpoints]]` с уникальными `name`, HTTPS-`url` и
  `format = "json"` (по умолчанию) или `"wire"` (RFC 8484). Нужен хотя бы один
  endpoint; по умолчанию это JSON-endpoint'ы Cloudflare и Google.
- `[asn]` — `success_ttl_days` (30), `error_ttl_hours` (1.0), `timeout_s`
  (5.0), `ripestat_url`.
- `[export]` — `clash_proxy_group` (по умолчанию `PROXY`), имя proxy-группы для
  combined-правил Clash с действиями.
- `[proxy]` — опциональные `server` (`http://`, `https://` или `socks5://`,
  схема строчными буквами, без учётных данных в URL), `username`, `password`.
  Если `[proxy]` задан, `dns.system_fallback` **обязан** быть `false`, чтобы не
  было утечки DNS мимо прокси. В примере репозитория только placeholder-пароль.

## Rulesets и поведение экспорта

Встроенные данные правил лежат в `src/ip_finder/rulesets/`: `trackers.yaml`,
`categories.yaml`, `collapse.yaml`, `cdn.yaml`, `psl.yaml` и закреплённый
снимок `public_suffix_list.dat`. Обновление этих списков — изменение данных,
не требующее правок замороженного `core/`.

Пользовательские overlay-файлы (`trackers.yaml`, `categories.yaml`,
`collapse.yaml`, `cdn.yaml`) в `rulesets_dir` добавляют или заменяют записи по
идентификатору, а `disabled` удаляет встроенные записи. Неизвестные файлы в
каталоге и отключение несуществующего идентификатора считаются ошибкой.
Синтаксис описан в
[`src/ip_finder/rulesets/README.md`](src/ip_finder/rulesets/README.md).

Категории хостов: `core`, `media_cdn`, `auth_captcha`, `third_party` и
`trackers_ads`. Трекеры и реклама показываются в отчётах, но всегда исключаются
из экспорта. Пассивные кандидаты (CSP, SAN сертификата, CNAME) сохраняют
провенанс и попадают в экспорт только с `--include-passive`.

Общие платформы вроде `cloudfront.net`, `amazonaws.com`, `workers.dev`,
`pages.dev` и `github.io` не схлопываются до платформы — сохраняется зона
арендатора. IP-адреса и BGP-префиксы общих CDN исключаются, если не указан
`--force-shared-cdn`, и всегда сопровождаются предупреждением.

## Коды возврата и ошибки

- `0` — успех.
- `1` — ошибка выполнения, включая частичный провал `refresh` или `benchmark`.
- `2` — ошибка валидации аргументов, конфигурации или спецификации (а также
  неподдерживаемые комбинации экспорта, например `combined` с `plain` или без
  `--policy all`).

Ошибки выводятся в stderr как `Error: ...` без traceback и без секретов.

## Troubleshooting

- **Chromium не найден** — выполните `playwright install chromium` в том же
  виртуальном окружении (`.venv\Scripts\playwright.exe install chromium` в
  Windows) и повторите команду; проверьте путь в тексте ошибки. В Linux
  установите недостающие системные библиотеки командой
  `playwright install --with-deps chromium`.
- **`dns.system_fallback must be false when a proxy is configured`** — задайте
  `system_fallback = false` в `[dns]` или уберите `[proxy]` из конфига.
- **Ошибка или таймаут DoH** — проверьте доступность настроенных DoH-endpoint'ов
  и при необходимости увеличьте `[dns].timeout_s`; при включённом системном
  фоллбэке в отчёте будет предупреждение об источнике резолва. Если задан
  proxy, фоллбэк должен оставаться отключённым.
- **Пустой экспорт** — убедитесь, что у сайтов есть успешные сканы (`list`
  показывает их статус), а правила не отфильтрованы как passive, tracker,
  private или Shared CDN. Осознанно используйте `--include-passive`,
  `--include-bgp-prefixes` или `--force-shared-cdn`, если эти правила нужны.
- **Ошибка валидации `combined`** — используйте `--policy all`, формат с
  поддержкой действий (`clash`) и разрешите пересечения proxy/direct через
  `--overlap prefer-direct` или `--overlap prefer-proxy`.
- **`restore target already exists`** — это защита от перезаписи; проверьте
  backup и используйте `--force` осознанно.
- **Неверный overlay-ruleset** — проверьте имя файла, синтаксис YAML и
  идентификаторы; неизвестные файлы в `rulesets_dir` и неизвестные ID в
  `disabled` отклоняются.
- **Сессия входа теряется между сканами** — передайте `--profile-dir DIR`,
  чтобы переиспользовать постоянный профиль Chromium; без него каждый скан
  одноразовый.
- **Повреждённая база** — команда вернёт понятную ошибку SQLite; восстановите
  базу из backup командой `restore --force`.

## Разработка и проверки

```powershell
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m pytest -q --tb=short
.venv\Scripts\python.exe -m mypy
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
.venv\Scripts\lint-imports.exe
```

Дефолтный запуск `pytest` использует только офлайн-тесты (моки, фикстуры,
временный SQLite и golden-файлы). Сетевые проверки и проверки с реальным
браузером помечены `live` и исключены по умолчанию; живой `benchmark`
запускается только по отдельному явному запросу. CI
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) выполняет те же
проверки на Python 3.11. Архитектура и правила разработки описаны в
[`AGENTS.md`](AGENTS.md), план и статус — в [`PLAN.md`](PLAN.md), история
изменений — в [`CHANGELOG.md`](CHANGELOG.md).

## Лицензия

MIT — см. [`LICENSE`](LICENSE).
