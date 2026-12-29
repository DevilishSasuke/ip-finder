# ip-finder

**English** | [Русский](README.ru.md)

`ip-finder` is a cross-platform command-line utility for **split tunneling**. It
collects the domains, IP addresses and CIDR subnets a website actually needs and
turns them into routing rules, so that only selected sites go through a VPN while
everything else stays direct.

The tool is built around a few ideas:

- **Site library with policies** — every site has one policy: `proxy` (route
  through the VPN, default) or `direct` (bypass the VPN). Policies are assigned
  explicitly and can be exported as separate `PROXY`/`DIRECT` rule sets.
- **Real browser capture** — Playwright + Chromium record the requests a page
  makes (documents, scripts, styles, images, media, fonts, XHR/fetch, WebSocket,
  iframes and popups). Passive candidates from CSP, certificate SAN and CNAME
  chains are stored with provenance and included only on request.
- **DoH and ASN/BGP enrichment** — DNS is resolved through DoH (`json` or
  `wire`, with optional system fallback), and public IPs are enriched with ASN
  and BGP prefix data (Team Cymru DNS with RIPEstat fallback, cached in SQLite).
- **Shared CDN protection** — shared platforms such as `cloudfront.net`,
  `amazonaws.com`, `workers.dev`, `pages.dev` or `github.io` are not collapsed
  to the platform itself; their IP ranges are excluded from exports by default
  (`--force-shared-cdn` overrides this with a warning).
- **Reports and exports** — human-readable terminal/HTML reports, Clash
  split/combined rules, Keenetic BAT routes, plain domain/CIDR lists, and a
  `diff` mode that emits only newly added rules since the previous export.

Current version: `0.1.0`.

## Requirements

- Windows 10/11 (primary platform) or Linux/macOS with Python support.
- Python 3.11+ (`py -3.11` on Windows, `python3.11` on Linux).
- Git (to clone the repository).
- Chromium for Playwright — required only for live `scan`, `refresh` and
  `benchmark`; the default test suite is offline and does not launch a browser.

## Installation

### Windows (PowerShell)

```powershell
git clone <repository-url> ip-finder
cd ip-finder
py -3.11 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

For a runtime-only installation without development dependencies, replace
`".[dev]"` with `.`:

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

For a runtime-only installation use `python -m pip install .` instead.

### Chromium for live scans (required once)

`ip-finder` does not download a browser automatically. Install Chromium for
Playwright once in the same environment where `ip-finder` is installed:

```powershell
# Windows
.venv\Scripts\playwright.exe install chromium
```

```bash
# Linux / macOS (with the virtual environment activated)
playwright install chromium
```

On Linux, if Chromium fails to start because of missing system libraries, run
`playwright install --with-deps chromium` (may require `sudo`) or install the
required distribution packages manually. Without Chromium, `scan`, `refresh`
and `benchmark` stop with a clear error and no traceback.

### Two ways to run

After installation the same CLI is available in two equivalent forms:

```powershell
# 1. Console script (works with the virtual environment activated)
ip-finder --version

# Windows without activation:
.venv\Scripts\ip-finder.exe --version
# Linux without activation:
.venv/bin/ip-finder --version

# 2. Python module launcher
python -m ip_finder --version

# Windows without activation:
.venv\Scripts\python.exe -m ip_finder --version
# Linux without activation:
.venv/bin/python -m ip_finder --version
```

All examples below use the short `ip-finder` form. If the virtual environment
is not activated, either call `.venv\Scripts\ip-finder.exe` (Windows) /
`.venv/bin/ip-finder` (Linux), or prefix commands with
`.venv\Scripts\python.exe -m ip_finder` (Windows) /
`.venv/bin/python -m ip_finder` (Linux).

## Quick start: from a site to routing rules

The examples use an explicit database file, `--db data/ip-finder.db`. If you
omit `--db`, the database is created in the per-user data directory provided by
`platformdirs` (`ip-finder/ip-finder.db`). If you omit `--config`, the
per-user config file is used when it exists; otherwise defaults apply.

### 1. Add sites with policies

```powershell
ip-finder --db data/ip-finder.db add https://example.com/
ip-finder --db data/ip-finder.db add --policy direct https://direct.example/
```

`add` normalizes the URL (scheme/host/path only; query, fragment and
credentials are dropped), collapses the host to its registrable domain via the
public suffix list and stores the site under that site key. IDN domains are
stored in punycode. The default policy is `proxy`; use `--policy direct` for
sites that must bypass the tunnel. The library now contains `example.com`
(`proxy`) and `direct.example` (`direct`).

### 2. Scan the site

```powershell
ip-finder --db data/ip-finder.db scan example.com
```

A headless scan loads the page, captures requests, scrolls, resolves DNS,
enriches IPs with ASN/BGP/CDN data and saves a new immutable scan snapshot. The
current effective state of the site is updated to this snapshot.

For sites that require authorization, show captchas or play video, use the
interactive mode and a persistent profile:

```powershell
ip-finder --db data/ip-finder.db scan example.com --interactive --profile-dir profiles/example
```

`--interactive` opens a visible Chromium window and keeps capturing until you
close it: log in, pass the captcha, start the video and let it play, then close
the window. `--profile-dir` reuses cookies and login sessions on later scans;
without it, every scan uses a clean disposable profile that is removed
afterwards.

### 3. Inspect the HTML report

```powershell
ip-finder --db data/ip-finder.db report example.com -o reports/example.html
```

`report` prints a Rich tree to the terminal and, with `-o`, writes a standalone
dark HTML report. The HTML has no external CSS, JS, fonts or links and shows
the collapsible host tree, host categories and evidence, IP/ASN/BGP/CIDR data,
Shared CDN badges, passive candidates with their sources, warnings with
`host`/`ip`, and a separate section of filtered trackers. Use
`report --scan <uuid> -o reports/old.html` to inspect a specific historical
scan.

### 4. Export routing rules

```powershell
# Clash, split layout: separate rule-provider files per policy
ip-finder --db data/ip-finder.db export -o out --format clash --policy all

# Clash, combined layout: one action-bearing file with PROXY/DIRECT actions
ip-finder --db data/ip-finder.db export -o out --format clash --policy all --layout combined --overlap prefer-direct --proxy-group VPN

# Keenetic BAT: IPv4 route commands only
ip-finder --db data/ip-finder.db export -o out --format keenetic_bat --policy proxy

# Plain lists: deterministic domains.txt and cidrs.txt
ip-finder --db data/ip-finder.db export -o out --format plain --policy all

# Diff mode: only new rules since the previous export for this key
ip-finder --db data/ip-finder.db export -o out --format clash --policy proxy --mode diff
```

What gets written:

- `clash` + `--layout split` (default): `rules.yaml` for a single policy, or
  `rules.proxy.yaml` and `rules.direct.yaml` for `--policy all`. Split rules
  are classical Clash rule-provider YAML (`payload: ...`).
- `clash` + `--layout combined`: one `rules.yaml` with actions `PROXY`/`DIRECT`
  (the proxy action uses `--proxy-group` or `[export].clash_proxy_group`,
  default `PROXY`). Combined layout requires `--policy all` and is supported
  only by action-capable exporters (currently `clash`). If `proxy` and `direct`
  rules overlap, `--overlap prefer-direct` or `--overlap prefer-proxy` is
  required; the losing rule is suppressed with a warning.
- `keenetic_bat`: `routes.bat` (or `routes.proxy.bat` / `routes.direct.bat`
  for `--policy all`) with `route ADD <network> MASK <mask> 0.0.0.0` lines.
  IPv6 rules are skipped with an `ipv6_unsupported` warning.
- `plain`: `domains.txt` and `cidrs.txt` (with `.proxy` / `.direct` suffixes
  for `--policy all`).
- `--mode diff`: the payload contains only rules added since the previous
  export. Removed rules are never put into the payload: they are printed to
  the terminal and saved to the sidecar `<artifact>.removed.txt`. The diff
  cursor is tracked per `(format, concrete policy, sorted site set)` and moves
  only after all artifacts have been written atomically. Changing filtering
  flags changes the effective rule set and is reflected honestly in the diff.

By default exports contain host routes `/32` and `/128` for public addresses
outside shared CDNs. `--include-bgp-prefixes` adds BGP prefixes,
`--include-passive` adds passive-only domain candidates, and
`--force-shared-cdn` includes shared CDN addresses (with a warning).
Private/reserved/fake-IP addresses are never exported. `--site SITE` (repeatable)
or positional site keys limit the export to selected sites.

## Library management and data

All commands accept global options before the subcommand: `--config <toml>`,
`--db <sqlite>`, `--verbose`/`-v`, and `--version`.

### Library commands

```powershell
# List all sites with policy, status, last scan and effective counts
ip-finder --db data/ip-finder.db list

# Filter by policy
ip-finder --db data/ip-finder.db list --policy direct

# Change the policy of an existing site
ip-finder --db data/ip-finder.db set-policy example.com direct

# Rescan one site or every site (errors are isolated per site)
ip-finder --db data/ip-finder.db refresh example.com
ip-finder --db data/ip-finder.db refresh --all

# Remove a site and its current state from the library
ip-finder --db data/ip-finder.db remove example.com
```

- `add URL [--policy proxy|direct]` — normalize the URL, collapse the host to
  its registrable domain and add the site to the library.
- `list [--policy proxy|direct]` — table of sites, policies, statuses
  (`ok`/`error`/new), last scan and effective host/IP/warning counts.
- `set-policy SITE POLICY` — change the routing policy of an existing site.
- `scan SITE [--interactive] [--profile-dir DIR]` — capture, enrich and save a
  new scan snapshot.
- `refresh SITE | --all` — rescan one site or the whole library. A failed site
  gets status `error`, its previous snapshot is preserved, and the command
  exits with code `1` if any site failed. Specify exactly one of a site key or
  `--all`.
- `remove SITE` — remove the site and its current state from the library.
- `report [SITE | --scan UUID] [-o FILE.html]` — terminal Rich report and
  optional standalone HTML.

### Moving the library

```powershell
ip-finder --db data/ip-finder.db export-library library.json
ip-finder --db data/ip-finder.db import-library library.json
```

`export-library` writes a versioned JSON file with the site list (cleaned URL
and policy) without scan history. `import-library` validates the whole file
before writing anything, adds new sites in one transaction and never
overwrites the policy of an existing site; policy mismatches are reported to
stderr.

### Backups and restore

```powershell
ip-finder --db data/ip-finder.db backup backups/ip-finder.db
ip-finder --db data/ip-finder.db restore backups/ip-finder.db --force
```

- `backup DEST` creates a consistent SQLite copy through the SQLite backup API
  (including WAL data).
- `restore SOURCE [--force]` validates the backup integrity and schema,
  migrates a temporary copy and atomically replaces the target database. It
  refuses to overwrite an existing target without `--force`.

### Benchmark

```powershell
ip-finder benchmark benchmarks.yaml -o reports/benchmark.html
# or write benchmark-report.html and benchmark-summary.json into a directory:
ip-finder benchmark benchmarks.yaml -o reports
```

`benchmark` reads a version 1 YAML specification (`version: 1`, list of `sites`
with `id`, `url`, optional `name` and `expected` patterns with `required`),
scans each site with per-site error isolation and prints progress. Network,
DNS, ASN, invalid-IP and timeout failures become per-site errors and do not
stop the remaining sites. It atomically writes a standalone HTML report and a
sibling `benchmark-summary.json`; `-o` accepts an HTML file or a directory
(default spec: `benchmarks.yaml`, default output: `benchmark-report.html`).
`--interactive` and `--profile-dir DIR` work the same way as for `scan`. If at
least one site failed, the command exits with code `1` but still writes the
artifacts. Live runs require Chromium plus network/VPN access and do not use
the library database.

## Configuration

A TOML configuration is validated strictly; an unknown key or invalid value is
an error. Copy [`examples/config.toml`](examples/config.toml) to the per-user
config directory or pass it explicitly:

```powershell
ip-finder --config examples/config.toml --db data/ip-finder.db list
```

Structure of [`examples/config.toml`](examples/config.toml):

- Top level: `schema_version = 1`; optional `rulesets_dir` — directory with
  overlay YAML files. A relative path is resolved from the config file's
  directory.
- `[capture]` — browser capture limits: `navigation_timeout_s` (45.0),
  `settle_timeout_s` (5.0), `scroll_steps` (6), `scroll_pause_s` (0.5),
  `max_scan_s` (90.0).
- `[dns]` — `system_fallback` (default `true`), `timeout_s` (5.0), and
  `[[dns.doh_endpoints]]` entries with unique `name`, HTTPS `url` and
  `format = "json"` (default) or `"wire"` (RFC 8484). At least one endpoint is
  required; defaults are Cloudflare and Google JSON endpoints.
- `[asn]` — `success_ttl_days` (30), `error_ttl_hours` (1.0), `timeout_s`
  (5.0), `ripestat_url`.
- `[export]` — `clash_proxy_group` (default `PROXY`), the proxy group name used
  in Clash combined action rules.
- `[proxy]` — optional `server` (`http://`, `https://` or `socks5://`, lowercase
  scheme, no credentials in the URL), `username`, `password`. When `[proxy]` is
  configured, `dns.system_fallback` **must** be `false` to prevent DNS leaks
  outside the proxy. The bundled example contains only a placeholder password.

## Rulesets and export behavior

Built-in rule data lives in `src/ip_finder/rulesets/`: `trackers.yaml`,
`categories.yaml`, `collapse.yaml`, `cdn.yaml`, `psl.yaml` and the pinned
`public_suffix_list.dat` snapshot. Updating these lists is a data change and
does not require modifying the frozen `core/`.

User overlays (`trackers.yaml`, `categories.yaml`, `collapse.yaml`, `cdn.yaml`)
in `rulesets_dir` add or replace entries by identifier, and `disabled` removes
built-in entries. Unknown files in the directory and disabling a nonexistent
identifier are errors. The syntax is documented in
[`src/ip_finder/rulesets/README.md`](src/ip_finder/rulesets/README.md).

Host categories are `core`, `media_cdn`, `auth_captcha`, `third_party` and
`trackers_ads`. Trackers and ads are shown in reports but are always excluded
from exports. Passive candidates (CSP, certificate SAN, CNAME) keep their
provenance and enter exports only with `--include-passive`.

Shared platforms such as `cloudfront.net`, `amazonaws.com`, `workers.dev`,
`pages.dev` and `github.io` are not collapsed to the platform; the tenant zone
is preserved. Shared CDN IPs and BGP prefixes are excluded unless
`--force-shared-cdn` is given, and a warning is always produced.

## Exit codes and errors

- `0` — success.
- `1` — runtime failure, including a partial failure of `refresh` or
  `benchmark`.
- `2` — invalid arguments, configuration or specification (also unsupported
  export combinations such as `combined` with `plain` or without `--policy all`).

Errors are printed to stderr as `Error: ...` without traceback and without
secrets.

## Troubleshooting

- **Chromium is not found** — run `playwright install chromium` in the same
  virtual environment (`.venv\Scripts\playwright.exe install chromium` on
  Windows) and retry; check the path mentioned in the error text. On Linux,
  install missing system libraries with `playwright install --with-deps chromium`.
- **`dns.system_fallback must be false when a proxy is configured`** — set
  `system_fallback = false` in `[dns]` or remove `[proxy]` from the config.
- **DoH error or timeout** — check access to the configured DoH endpoints and
  increase `[dns].timeout_s` if needed; with system fallback enabled the report
  records a warning about the resolution source. When a proxy is configured,
  fallback must stay disabled.
- **Empty export** — make sure the sites have successful scans (`list` shows
  their status) and that rules were not filtered out as passive, tracker,
  private or Shared CDN. Use `--include-passive`, `--include-bgp-prefixes` or
  `--force-shared-cdn` deliberately when those rules are actually needed.
- **`combined` export validation error** — use `--policy all`, choose a
  format that supports actions (`clash`), and resolve proxy/direct overlaps
  with `--overlap prefer-direct` or `--overlap prefer-proxy`.
- **`restore target already exists`** — this is overwrite protection; verify
  the backup and use `--force` deliberately.
- **Invalid overlay ruleset** — check the filename, YAML syntax and
  identifiers; unknown files in `rulesets_dir` and unknown IDs in `disabled`
  are rejected.
- **Login or session is lost between scans** — pass `--profile-dir DIR` to
  reuse a persistent Chromium profile; without it each scan is disposable.
- **Corrupted database** — the command returns a clear SQLite error; restore
  from a backup with `restore --force`.

## Development and checks

```powershell
.venv\Scripts\python.exe -m pytest
.venv\Scripts\python.exe -m pytest -q --tb=short
.venv\Scripts\python.exe -m mypy
.venv\Scripts\ruff.exe check .
.venv\Scripts\ruff.exe format --check .
.venv\Scripts\lint-imports.exe
```

The default `pytest` run uses only offline tests (mocks, fixtures, temporary
SQLite and golden files). Network and real-browser checks are marked `live` and
excluded by default; live `benchmark` is run only on explicit request. CI
([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) runs the same checks
on Python 3.11. Architecture and contribution rules are described in
[`AGENTS.md`](AGENTS.md), the plan and status in [`PLAN.md`](PLAN.md), and the
change history in [`CHANGELOG.md`](CHANGELOG.md).

## License

MIT — see [`LICENSE`](LICENSE).
