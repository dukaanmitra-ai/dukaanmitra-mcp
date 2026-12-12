"""
Unified PostgreSQL / SQLite Database Adapter for standalone DukaanMitra MCP Gateway.

- Production (`NODE_ENV=production` or `DUKAANMITRA_ENV=production`):
  Strictly requires `DATABASE_URL` pointing to Cloud SQL PostgreSQL (`postgresql://` or `postgres://`).
  Fails fast if absent or misconfigured, with zero runtime SQLite file writes.
- Development / Test:
  Uses PostgreSQL when `DATABASE_URL` is a PostgreSQL URL, or falls back to local SQLite
  only in non-production environments.
"""
from __future__ import annotations

import os
import re
import sqlite3
from typing import Any, Callable, List, Optional, Sequence

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SQLITE_PATH = os.path.join(BASE_DIR, "dukaanmitra.db")

_POSTGRES_PREFIXES = ("postgresql://", "postgres://")
_INSERT_OR_IGNORE_RE = re.compile(r"\bINSERT\s+OR\s+IGNORE\s+INTO\b", re.IGNORECASE)
_CUSTOM_PG_CONNECTOR: Optional[Callable[[str], Any]] = None


def is_production() -> bool:
    return (
        os.getenv("NODE_ENV", "").strip().lower() == "production"
        or os.getenv("DUKAANMITRA_ENV", "").strip().lower() == "production"
    )


def get_database_url() -> str:
    return os.getenv("DATABASE_URL", "").strip()


def is_postgres_url(url: str) -> bool:
    return url.lower().startswith(_POSTGRES_PREFIXES)


def set_pg_connector(connector: Optional[Callable[[str], Any]]) -> None:
    """Test hook to inject a mock/custom DB-API PostgreSQL connector."""
    global _CUSTOM_PG_CONNECTOR
    _CUSTOM_PG_CONNECTOR = connector


def validate_database_config() -> str:
    db_url = get_database_url()
    db_mode = os.getenv("DB_MODE", "").strip().lower()

    if is_production():
        if db_mode in ("sqlite", "memory"):
            raise RuntimeError(
                f"DB_MODE={db_mode} is forbidden in production; configure DATABASE_URL for Cloud SQL PostgreSQL."
            )
        if not db_url or not is_postgres_url(db_url):
            raise RuntimeError(
                "DATABASE_URL must be configured to a PostgreSQL connection string (postgresql://...) in production."
            )
        return "postgres"

    if db_url and is_postgres_url(db_url):
        return "postgres"

    return "sqlite"


def translate_sql_for_postgres(sql: str) -> str:
    converted_chars: List[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch == "'" and not in_double:
            if in_single and i + 1 < n and sql[i + 1] == "'":
                converted_chars.append("''")
                i += 2
                continue
            in_single = not in_single
            converted_chars.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            converted_chars.append(ch)
        elif ch == "?" and not in_single and not in_double:
            converted_chars.append("%s")
        else:
            converted_chars.append(ch)
        i += 1

    translated = "".join(converted_chars)
    if _INSERT_OR_IGNORE_RE.search(translated):
        translated = _INSERT_OR_IGNORE_RE.sub("INSERT INTO", translated, count=1)
        stripped = translated.rstrip()
        has_semi = stripped.endswith(";")
        core = stripped[:-1] if has_semi else stripped
        if "on conflict" not in core.lower():
            core = f"{core} ON CONFLICT DO NOTHING"
        translated = f"{core};" if has_semi else core
    return translated


class DictRow(dict):
    def __init__(self, columns: Sequence[str], values: Sequence[Any]):
        super().__init__(zip(columns, values))
        self._values = tuple(values)

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return self._values[key]
        return super().__getitem__(key)


class PostgresCursorWrapper:
    def __init__(self, cursor: Any):
        self._cursor = cursor

    def _wrap_row(self, row: Any) -> Any:
        if row is None:
            return None
        if isinstance(row, DictRow):
            return row
        if isinstance(row, dict):
            return DictRow(list(row.keys()), list(row.values()))
        desc = getattr(self._cursor, "description", None)
        if desc:
            columns = [col[0] for col in desc]
            return DictRow(columns, row)
        return row

    def execute(self, sql: str, params: Sequence[Any] = ()) -> "PostgresCursorWrapper":
        pg_sql = translate_sql_for_postgres(sql)
        if params:
            self._cursor.execute(pg_sql, tuple(params))
        else:
            self._cursor.execute(pg_sql)
        return self

    @property
    def rowcount(self) -> int:
        return getattr(self._cursor, "rowcount", -1)

    def fetchone(self) -> Any:
        return self._wrap_row(self._cursor.fetchone())

    def fetchall(self) -> List[Any]:
        return [self._wrap_row(r) for r in self._cursor.fetchall()]

    def close(self) -> None:
        self._cursor.close()


class PostgresConnectionWrapper:
    backend = "postgres"

    def __init__(self, raw_conn: Any):
        self._conn = raw_conn

    def cursor(self) -> PostgresCursorWrapper:
        return PostgresCursorWrapper(self._conn.cursor())

    def execute(self, sql: str, params: Sequence[Any] = ()) -> PostgresCursorWrapper:
        cur = self.cursor()
        cur.execute(sql, params)
        return cur

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "PostgresConnectionWrapper":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        try:
            if exc_type is None:
                self._conn.commit()
            else:
                self._conn.rollback()
        finally:
            self._conn.close()


def _connect_postgres(db_url: str) -> PostgresConnectionWrapper:
    if _CUSTOM_PG_CONNECTOR is not None:
        return PostgresConnectionWrapper(_CUSTOM_PG_CONNECTOR(db_url))

    try:
        import psycopg  # type: ignore

        return PostgresConnectionWrapper(psycopg.connect(db_url))
    except ImportError:
        pass

    try:
        import psycopg2  # type: ignore

        return PostgresConnectionWrapper(psycopg2.connect(db_url))
    except ImportError as exc:
        raise RuntimeError(
            "PostgreSQL driver (psycopg or psycopg2) is required when DATABASE_URL is configured."
        ) from exc


def get_db(sqlite_path: Optional[str] = None) -> Any:
    backend = validate_database_config()
    if backend == "postgres":
        return _connect_postgres(get_database_url())

    path = sqlite_path or os.getenv("DUKAANMITRA_DB", DEFAULT_SQLITE_PATH)
    if path != ":memory:":
        parent_dir = os.path.dirname(os.path.abspath(path))
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn
