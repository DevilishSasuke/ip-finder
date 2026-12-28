"""Versioned SQLite schema migrations."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Migration:
    """One ordered, transactional schema migration."""

    version: int
    name: str
    statements: tuple[str, ...]


MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="initial library and history schema",
        statements=(
            """
            CREATE TABLE sites (
                site_key TEXT PRIMARY KEY,
                url TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('pending', 'ok', 'error')),
                added_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_scan_id TEXT,
                last_scan_at TEXT,
                last_error TEXT
            )
            """,
            """
            CREATE TABLE scan_history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL UNIQUE,
                site_key TEXT NOT NULL REFERENCES sites(site_key) ON DELETE CASCADE,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX idx_scan_history_site_started
            ON scan_history (site_key, started_at DESC, history_id DESC)
            """,
            """
            CREATE TABLE current_state (
                site_key TEXT PRIMARY KEY REFERENCES sites(site_key) ON DELETE CASCADE,
                scan_id TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE export_manifests (
                export_id TEXT PRIMARY KEY,
                exporter TEXT NOT NULL,
                mode TEXT NOT NULL,
                sites_json TEXT NOT NULL,
                exported_at TEXT NOT NULL,
                schema_version INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE diff_cursors (
                exporter TEXT NOT NULL,
                sites_key TEXT NOT NULL,
                sites_json TEXT NOT NULL,
                export_id TEXT NOT NULL REFERENCES export_manifests(export_id),
                updated_at TEXT NOT NULL,
                PRIMARY KEY (exporter, sites_key)
            )
            """,
            """
            CREATE TABLE enrichment_cache (
                cache_key TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL,
                address TEXT NOT NULL,
                is_error INTEGER NOT NULL CHECK (is_error IN (0, 1)),
                asn INTEGER,
                asn_name TEXT,
                bgp_prefix TEXT,
                stored_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """,
            """
            CREATE INDEX idx_enrichment_cache_expires
            ON enrichment_cache (expires_at)
            """,
        ),
    ),
    Migration(
        version=2,
        name="site policies, policy cursors and export rule snapshots",
        statements=(
            """
            ALTER TABLE sites
            ADD COLUMN policy TEXT NOT NULL DEFAULT 'proxy'
            CHECK (policy IN ('proxy', 'direct'))
            """,
            """
            ALTER TABLE export_manifests
            ADD COLUMN policy TEXT NOT NULL DEFAULT 'proxy'
            CHECK (policy IN ('proxy', 'direct'))
            """,
            """
            ALTER TABLE diff_cursors RENAME TO diff_cursors_v1
            """,
            """
            CREATE TABLE diff_cursors (
                exporter TEXT NOT NULL,
                policy TEXT NOT NULL CHECK (policy IN ('proxy', 'direct')),
                sites_key TEXT NOT NULL,
                sites_json TEXT NOT NULL,
                export_id TEXT NOT NULL REFERENCES export_manifests(export_id),
                updated_at TEXT NOT NULL,
                PRIMARY KEY (exporter, policy, sites_key)
            )
            """,
            """
            INSERT INTO diff_cursors (
                exporter, policy, sites_key, sites_json, export_id, updated_at
            )
            SELECT exporter, 'proxy', sites_key, sites_json, export_id, updated_at
            FROM diff_cursors_v1
            """,
            """
            DROP TABLE diff_cursors_v1
            """,
            """
            CREATE TABLE export_rule_snapshots (
                export_id TEXT NOT NULL REFERENCES export_manifests(export_id) ON DELETE CASCADE,
                rule_key TEXT NOT NULL,
                item_json TEXT NOT NULL,
                PRIMARY KEY (export_id, rule_key)
            )
            """,
        ),
    ),
)
