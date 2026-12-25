# Bundled rulesets

This directory contains data only; loading and validation live in
`ip_finder.services.rulesets`.

- `public_suffix_list.dat` — PSL snapshot, copied from tldextract 5.4.0.
  Version, commit, source, license and SHA-256 are recorded in `psl.yaml`.
  `tldextract` must be constructed with `include_psl_private_domains=True` and
  this local snapshot URL, with online fetching disabled.
- `trackers.yaml` — host suffixes classified as `trackers_ads`. They remain in
  reports but never enter exports.
- `categories.yaml` — host suffixes for `media_cdn`, `auth_captcha` and
  `third_party`. The longest matching suffix wins after tracker/core checks.
- `collapse.yaml` — shared platforms whose tenant label must survive
  subdomain collapsing.
- `cdn.yaml` — shared CDN providers matched by ASN, CNAME target suffix or
  hostname suffix.

## User overlays

Set `rulesets_dir` in `config.toml` to a directory containing any of
`trackers.yaml`, `categories.yaml`, `collapse.yaml` or `cdn.yaml`. Overlay files
only contain the relevant entries:

```yaml
# trackers.yaml / categories.yaml
rules:
  - id: local-ads
    domain: ads.example
    # For categories.yaml also specify: category: third_party
    note: Local addition
disabled:
  - some-builtin-id
```

```yaml
# collapse.yaml
exceptions:
  - base: example-cdn.net
    keep_labels: 1
disabled:
  - onrender.com
```

```yaml
# cdn.yaml
providers:
  - id: local-cdn
    name: Local CDN
    asns: [64500]
disabled:
  - google
```

Entries replace built-in entries with the same identifier (`id`, or `base` for
collapse exceptions) or are appended. `disabled` removes entries after
replacements; disabling an unknown identifier or both adding and disabling the
same entry is an error. The bundled PSL snapshot cannot be overridden.
