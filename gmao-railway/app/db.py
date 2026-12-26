"""Accès PostgreSQL (pool de connexions) et migrations de schéma versionnées."""
from __future__ import annotations

import logging
from contextlib import contextmanager
from pathlib import Path

from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool

log = logging.getLogger("gmao.db")
MIGRATIONS = Path(__file__).resolve().parent / "migrations"
_pool: ConnectionPool | None = None


def init_pool(url: str, serverless: bool = False) -> None:
    global _pool
    if _pool is not None:
        return
    # serverless (Vercel) : pas de connexion gardée au repos, peu de connexions par instance,
    # pas de requêtes préparées (compatible avec le pooler « transaction » de Neon / Supabase)
    kw = {"row_factory": dict_row, "autocommit": False}
    if serverless:
        kw["prepare_threshold"] = None
    _pool = ConnectionPool(url, min_size=0 if serverless else 1, max_size=3 if serverless else 20, timeout=10, open=True,
                           max_idle=30 if serverless else 600, kwargs=kw)
    if not serverless:
        _pool.wait(timeout=20)
    with _pool.connection() as c:
        enc = c.execute("SHOW server_encoding").fetchone()["server_encoding"]
    if enc.upper() != "UTF8":
        _pool.close(); _pool = None
        raise RuntimeError(f"La base PostgreSQL est en encodage {enc} : elle doit être créée en UTF8 (CREATE DATABASE gmao ENCODING 'UTF8' TEMPLATE template0).")


def close_pool() -> None:
    global _pool
    if _pool is not None:
        _pool.close()
        _pool = None


@contextmanager
def conn():
    """Connexion du pool : validée en sortie normale, annulée en cas d'exception."""
    assert _pool is not None, "pool non initialisé"
    with _pool.connection() as c:
        yield c


def migrate() -> list[str]:
    """Applique les migrations manquantes (jamais destructif pour les données existantes)."""
    applied: list[str] = []
    with conn() as c:
        c.execute("SELECT pg_advisory_xact_lock(727274)")
        c.execute("CREATE TABLE IF NOT EXISTS schema_migrations (name TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
        done = {r["name"] for r in c.execute("SELECT name FROM schema_migrations").fetchall()}
        for f in sorted(MIGRATIONS.glob("*.sql")):
            if f.name in done:
                continue
            log.info("migration %s", f.name)
            c.execute(f.read_text(encoding="utf-8"))
            c.execute("INSERT INTO schema_migrations (name) VALUES (%s)", (f.name,))
            applied.append(f.name)
    return applied
