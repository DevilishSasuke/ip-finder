# Changelog

## 0.1.0 — 2026-12-28

Первый выпуск `ip-finder`: CLI-утилита для сбора доменов, IP и CIDR под
split-tunneling.

### Возможности

- `add`, `set-policy`, `remove`, `list` — библиотека сайтов в SQLite с
  политиками `proxy`/`direct`, схлопыванием через PSL и IDN в punycode.
- `scan` и `refresh` — живой перехват Playwright/Chromium в headless и
  интерактивном режимах, пассивные источники CSP/SAN/CNAME, DoH/DNS-обогащение,
  ASN/BGP через Team Cymru и RIPEstat, определение общих CDN и TTL-кэш.
- `export` — форматы `clash` (`split`/`combined`), `keenetic_bat`, `plain`;
  режимы `all`/`diff`, курсоры, снимки правил, sidecar `.removed.txt`,
  обнаружение и разрешение пересечений политик, фильтрация passive/tracker/
  private/Shared CDN/BGP.
- `report` — терминальное Rich-дерево и автономный тёмный HTML без внешних
  ресурсов.
- `benchmark` — YAML-спецификация, изоляция ошибок по сайтам, единая сводка,
  HTML и `benchmark-summary.json`.
- `export-library`/`import-library`, `backup`/`restore` — перенос списка сайтов и
  безопасное резервное копирование SQLite.

### Стабилизация

- Синхронный захват Playwright выполняется вне asyncio event loop через
  `asyncio.to_thread`.
- Предупреждения CLI показывают `host`/`ip` (и правило для экспорта).
- Расширены офлайн-тесты на IDN, IPv6-only, повреждённую БД, отсутствие Chromium
  и правил, упаковочные ресурсы и benchmark-паттерны.
- Документация: README, пример конфигурации и overlay-rulesets.
