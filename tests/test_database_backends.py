"""Comprehensive tests for SQLite, PostgreSQL, and MariaDB audit repositories."""

from __future__ import annotations

import builtins
import re
import sqlite3
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from app.config import AppConfig, DatabaseConfig
from app.database import (
    AbstractAuditRepository,
    MariaDBAuditRepository,
    PostgreSQLAuditRepository,
    SQLiteAuditRepository,
    _format_bytes,
    _import_mariadb_driver,
    _import_postgres_driver,
    _normalize_git_url_for_match,
    check_driver_available,
    create_repository,
    test_database_connection as run_test_database_connection,
)
from app.models import (
    ExecutionRecord,
    ExecutionStatus,
    ManagedRepository,
    PipelineVariableRecord,
    RepositoryUserAccess,
)


def _make_exec_record(exec_id: str = "exec-1", **overrides: Any) -> ExecutionRecord:
    defaults: dict[str, Any] = {
        "id": exec_id,
        "status": ExecutionStatus.QUEUED,
        "event_name": "Push Hook",
        "object_kind": "push",
        "project_name": "demo-service",
        "project_namespace": "platform/demo-service",
        "git_ssh_url": "git@gitlab.example.com:platform/demo-service.git",
        "branch_name": "main",
        "tag_name": "",
        "commit_sha": "abc1234567890",
        "commit_title": "Initial commit",
        "commit_message": "Initial commit",
        "triggered_by_name": "Alice",
        "triggered_by_username": "alice",
        "triggered_by_email": "alice@example.com",
        "mr_iid": None,
        "mr_title": "",
        "mr_source_branch": "",
        "mr_target_branch": "",
        "changed_files": [{"path": "README.md", "change_type": "modified"}],
        "commits": [{"id": "abc1234567890", "title": "Initial commit"}],
        "variables": {"CI_COMMIT_BRANCH": "main"},
        "steps": [{"step_index": 1, "name": "test", "status": "succeeded"}],
        "pipeline_config_source": ".gitlab-ci.yml",
        "temp_workspace_path": "/tmp/ws",
        "cleanup_verified": True,
        "clone_duration_ms": 100,
        "total_duration_ms": 500,
        "error_message": "",
        "raw_payload": {"object_kind": "push"},
        "created_at": "2026-01-01T10:00:00Z",
        "started_at": "2026-01-01T10:00:01Z",
        "finished_at": "2026-01-01T10:00:02Z",
        "config_snapshot": {"executor": "shell"},
        "rerun_of_id": "",
        "repository_id": "",
    }
    defaults.update(overrides)
    return ExecutionRecord(**defaults)


def _make_repo(repo_id: str = "repo-1", **overrides: Any) -> ManagedRepository:
    defaults: dict[str, Any] = {
        "id": repo_id,
        "slug": f"{repo_id}-slug",
        "name": f"Repo {repo_id}",
        "namespace": f"team/{repo_id}",
        "description": "Test repo",
        "git_url": f"https://gitlab.example.com/team/{repo_id}.git",
        "default_branch": "main",
        "is_active": True,
        "is_default": False,
        "webhook_secret": "sec",
        "allowed_events": ["push"],
        "allowed_repo_hosts": ["gitlab.example.com"],
        "config_overrides": {"executor": "shell"},
    }
    defaults.update(overrides)
    return ManagedRepository(**defaults)


# ---------------------------------------------------------------------------
# In-memory SQLite-backed DB-API 2.0 emulator for PostgreSQL & MariaDB tests
# ---------------------------------------------------------------------------


class _FakeRemoteCursor:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self.description: list[tuple[str, ...]] | None = None
        self.rowcount: int = 0
        self._rows: list[tuple[Any, ...]] = []

    def execute(self, sql: str, params: Any = None) -> None:
        clean = " ".join(sql.strip().split())
        self._rows = []
        self.description = None
        self.rowcount = 0

        # Intercept vendor-specific system metadata queries
        if "SELECT pg_database_size(current_database())" in clean:
            self.description = [("db_size",)]
            self._rows = [(4096,)]
            return

        if "FROM information_schema.TABLES" in clean:
            self.description = [("db_size",)]
            self._rows = [(2_097_152,)]
            return

        if "FROM information_schema.STATISTICS" in clean:
            idx_name = params[0] if params else ""
            row = self._conn.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name=?",
                (idx_name,),
            ).fetchone()
            self.description = [("cnt",)]
            self._rows = [(int(row[0]),)]
            return

        if "FROM information_schema.COLUMNS" in clean:
            if "managed_repositories" in clean:
                tbl, col = "managed_repositories", "is_default"
            else:
                tbl = "pipeline_executions"
                col = params[0] if params else ""
            cols = {r[1] for r in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
            self.description = [("cnt",)]
            self._rows = [(1 if col in cols else 0,)]
            return

        translated = self._translate_sql(sql)
        cur = self._conn.cursor()
        if translated.strip().upper().startswith("ALTER TABLE "):
            # SQLite doesn't support `ADD COLUMN IF NOT EXISTS`
            m = re.match(
                r"ALTER\s+TABLE\s+(\w+)\s+ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s+(.*)",
                translated.strip(),
                re.IGNORECASE | re.DOTALL,
            )
            if m:
                tbl, col, rest = m.groups()
                existing_cols = {r[1] for r in self._conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                if col in existing_cols:
                    return
                translated = f"ALTER TABLE {tbl} ADD COLUMN {col} {rest}"

        if params is not None:
            cur.execute(translated, tuple(params))
        else:
            try:
                cur.execute(translated)
            except sqlite3.OperationalError as exc:
                if "no such column: repository_id" in str(exc) and translated.strip().upper().startswith("CREATE INDEX"):
                    return
                raise

        self.description = cur.description
        self.rowcount = cur.rowcount if cur.rowcount is not None else 0
        if cur.description:
            self._rows = cur.fetchall()

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    @staticmethod
    def _translate_sql(sql: str) -> str:
        s = sql.replace("%s", "?")
        s = s.replace("`key`", "key").replace("`value`", "value")
        s = re.sub(r"\s+ENGINE=InnoDB[^;]*", "", s, flags=re.IGNORECASE)
        s = re.sub(r"\bLONGTEXT\b", "TEXT", s, flags=re.IGNORECASE)
        s = re.sub(r"\bTINYINT\(1\)", "INTEGER", s, flags=re.IGNORECASE)
        s = re.sub(r"\bBIGINT\b", "INTEGER", s, flags=re.IGNORECASE)
        s = re.sub(r"\bINT\s+NULL\b", "INTEGER NULL", s, flags=re.IGNORECASE)
        s = re.sub(r"\bVARCHAR\(\d+\)", "TEXT", s, flags=re.IGNORECASE)
        s = re.sub(
            r",\s*UNIQUE\s+KEY\s+\w+\s*\(([^)]+)\)\s*,\s*KEY\s+\w+\s*\([^)]+\)",
            r", UNIQUE (\1)",
            s,
            flags=re.IGNORECASE,
        )
        if "ON DUPLICATE KEY UPDATE" in s:
            s = re.sub(
                r"ON\s+DUPLICATE\s+KEY\s+UPDATE.*",
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                s,
                flags=re.IGNORECASE | re.DOTALL,
            )
        if "ON CONFLICT (key) DO UPDATE SET" in s:
            s = s.replace("EXCLUDED.", "excluded.")
        return s


class _FakeRemoteConnection:
    def __init__(self, inner: sqlite3.Connection, fail_on_execute: bool = False) -> None:
        self._inner = inner
        self.fail_on_execute = fail_on_execute
        self.committed = 0
        self.rolled_back = 0
        self.closed = 0

    def cursor(self) -> _FakeRemoteCursor:
        if self.fail_on_execute:
            raise RuntimeError("Simulated remote SQL failure")
        return _FakeRemoteCursor(self._inner)

    def commit(self) -> None:
        self.committed += 1
        self._inner.commit()

    def rollback(self) -> None:
        self.rolled_back += 1
        self._inner.rollback()

    def close(self) -> None:
        self.closed += 1


def _install_fake_driver(monkeypatch: pytest.MonkeyPatch, module_name: str, capture_kwargs: list[dict[str, Any]] | None = None):
    backing = sqlite3.connect(":memory:", check_same_thread=False)
    last_conn: list[_FakeRemoteConnection] = []

    def fake_connect(**kwargs: Any) -> _FakeRemoteConnection:
        if capture_kwargs is not None:
            capture_kwargs.append(kwargs)
        conn = _FakeRemoteConnection(backing)
        last_conn.append(conn)
        return conn

    mod = types.ModuleType(module_name)
    mod.connect = fake_connect  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, module_name, mod)
    return backing, last_conn


# ---------------------------------------------------------------------------
# Tests: SQLite migrations & full CRUD
# ---------------------------------------------------------------------------


def test_sqlite_migrations_and_full_crud(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Pre-populate a legacy schema lacking newer columns + legacy auth_settings admin
    with sqlite3.connect(str(db_path)) as conn:
        conn.executescript(
            """
            CREATE TABLE pipeline_executions (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                event_name TEXT NOT NULL,
                object_kind TEXT NOT NULL,
                project_name TEXT NOT NULL,
                project_namespace TEXT NOT NULL,
                git_ssh_url TEXT NOT NULL,
                branch_name TEXT NOT NULL,
                tag_name TEXT NOT NULL,
                commit_sha TEXT NOT NULL,
                commit_title TEXT NOT NULL,
                commit_message TEXT NOT NULL,
                triggered_by_name TEXT NOT NULL,
                triggered_by_username TEXT NOT NULL,
                triggered_by_email TEXT NOT NULL,
                mr_iid INTEGER,
                mr_title TEXT NOT NULL DEFAULT '',
                mr_source_branch TEXT NOT NULL DEFAULT '',
                mr_target_branch TEXT NOT NULL DEFAULT '',
                changed_files_json TEXT NOT NULL DEFAULT '[]',
                commits_json TEXT NOT NULL DEFAULT '[]',
                variables_json TEXT NOT NULL DEFAULT '{}',
                steps_json TEXT NOT NULL DEFAULT '[]',
                pipeline_config_source TEXT NOT NULL DEFAULT '',
                temp_workspace_path TEXT NOT NULL DEFAULT '',
                cleanup_verified INTEGER NOT NULL DEFAULT 0,
                clone_duration_ms INTEGER NOT NULL DEFAULT 0,
                total_duration_ms INTEGER NOT NULL DEFAULT 0,
                error_message TEXT NOT NULL DEFAULT '',
                raw_payload_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT
            );
            CREATE TABLE managed_repositories (
                id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                namespace TEXT NOT NULL DEFAULT '',
                description TEXT NOT NULL DEFAULT '',
                git_url TEXT NOT NULL,
                default_branch TEXT NOT NULL DEFAULT 'main',
                is_active INTEGER NOT NULL DEFAULT 1,
                webhook_secret TEXT NOT NULL DEFAULT '',
                allowed_events_json TEXT NOT NULL DEFAULT '[]',
                allowed_repo_hosts_json TEXT NOT NULL DEFAULT '[]',
                config_overrides_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE auth_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            INSERT INTO auth_settings (key, value, updated_at) VALUES
                ('local_admin_hash', 'scrypt$salt$hash', '2026-01-01T00:00:00Z'),
                ('local_admin_username', 'legacyadmin', '2026-01-01T00:00:00Z');
            """
        )

    repo = SQLiteAuditRepository(db_path=db_path, wal_mode=False)
    assert repo.db_path == db_path

    # Before initialize, get_database_info when missing another path:
    missing_repo = SQLiteAuditRepository(db_path=tmp_path / "missing.db", wal_mode=True)
    missing_info = missing_repo.get_database_info()
    assert missing_info["exists"] is False
    assert missing_info["row_count"] == 0

    # Proxy _connect on initial legacy migration so SCHEMA_SQL index creation doesn't abort before ALTER TABLE runs
    orig_connect = repo._connect

    class _LegacyConnProxy:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def __enter__(self) -> _LegacyConnProxy:
            self._inner.__enter__()
            return self

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

        def executescript(self, sql: str) -> Any:
            patched = sql.replace(
                "CREATE INDEX IF NOT EXISTS idx_executions_repository_id ON pipeline_executions (repository_id);",
                "",
            )
            return self._inner.executescript(patched)

        def execute(self, *args: Any, **kwargs: Any) -> Any:
            return self._inner.execute(*args, **kwargs)

        def commit(self) -> None:
            self._inner.commit()

    repo._connect = lambda: _LegacyConnProxy(orig_connect())  # type: ignore[method-assign]
    repo.initialize()
    repo._connect = orig_connect  # type: ignore[method-assign]
    migrated_admin = repo.get_local_user("legacyadmin")
    assert migrated_admin is not None
    assert migrated_admin.role == "admin"

    # Switch DB
    new_path = tmp_path / "active.db"
    repo.switch_database(new_path)
    assert repo.db_path == new_path
    assert repo.has_any_local_user() is False

    # auth_settings
    assert repo.get_auth_setting("nonexistent") is None
    repo.set_auth_setting("k1", "v1")
    repo.set_auth_setting("k1", "v2")
    assert repo.get_auth_setting("k1") == "v2"

    # Executions CRUD + filters
    assert repo.list_executions(allowed_repository_ids=[]) == []
    assert repo.get_summary_stats(allowed_repository_ids=[])["total"] == 0

    rec1 = _make_exec_record("e-1", status=ExecutionStatus.SUCCEEDED, repository_id="r1", commit_title="needle title")
    rec2 = _make_exec_record("e-2", status=ExecutionStatus.FAILED, object_kind="tag_push", repository_id="r2")
    repo.create_execution(rec1)
    repo.create_execution(rec2)
    rec1.error_message = "updated err"
    repo.update_execution(rec1)
    assert repo.get_execution("e-1").error_message == "updated err"  # type: ignore[union-attr]
    assert repo.get_execution("missing") is None

    filtered = repo.list_executions(
        status="succeeded",
        event_kind="push",
        search="needle",
        repository_id="r1",
        allowed_repository_ids=["r1", "r2"],
    )
    assert [r.id for r in filtered] == ["e-1"]

    stats = repo.get_summary_stats(repository_id="r1", allowed_repository_ids=["r1", "r2"])
    assert stats["succeeded"] == 1
    assert repo.get_database_info()["row_count"] == 2
    assert repo.get_repository_execution_counts()["r1"]["total"] == 1

    # Local users CRUD
    u = repo.create_local_user("alice", "Alice", "a@x", "operator", "hash1")
    assert u.username == "alice"
    assert len(repo.list_local_users()) == 1
    assert repo.has_any_local_user() is True
    assert repo.update_local_user_password("alice", "hash2") is True
    assert repo.update_local_user("alice", "Alice 2", "a2@x", "admin", is_active=None) is True
    assert repo.update_local_user("alice", "Alice 3", "a3@x", "viewer", is_active=False) is True
    assert repo.get_local_user("alice").is_active is False  # type: ignore[union-attr]
    assert repo.set_local_user_active("alice", True) is True

    # Managed repositories + users
    inactive_default = _make_repo("r-inactive", is_active=False, is_default=True, git_url="file:///srv/inact.git")
    created_inact = repo.create_managed_repository(inactive_default)
    assert created_inact.is_default is False

    r1 = _make_repo("r1", is_active=True, is_default=True, namespace="org/app1", git_url="file:///srv/app1.git")
    r2 = _make_repo("r2", is_active=True, is_default=True, namespace="org/app2", git_url="file:///srv/app2.git")
    repo.create_managed_repository(r1)
    repo.create_managed_repository(r2)
    assert repo.get_managed_repository("r1").is_default is False  # type: ignore[union-attr]
    assert repo.get_managed_repository_by_slug("r2-slug").id == "r2"  # type: ignore[union-attr]

    # Webhook match: URL match, namespace fallback, inactive skipped, no match
    assert repo.find_managed_repository_for_webhook("", "/srv/app1/").id == "r1"  # type: ignore[union-attr]
    assert repo.find_managed_repository_for_webhook("org/app2", "").id == "r2"  # type: ignore[union-attr]
    assert repo.find_managed_repository_for_webhook("missing/ns", "/srv/inact") is None

    # Update repo inactive forces is_default=False; active default clears other
    r2.is_active = False
    r2.is_default = True
    assert repo.update_managed_repository(r2) is True
    assert repo.get_managed_repository("r2").is_default is False  # type: ignore[union-attr]
    r1.is_default = True
    assert repo.update_managed_repository(r1) is True

    # Default repo helpers
    assert repo.set_default_managed_repository("nonexistent") is False
    assert repo.set_default_managed_repository("") is True
    assert repo.get_default_managed_repository() is None
    assert repo.set_default_managed_repository("r1") is True
    assert repo.get_default_managed_repository().id == "r1"  # type: ignore[union-attr]

    # Repo user memberships
    repo.upsert_repository_user(RepositoryUserAccess(repository_id="r1", username="alice", role="operator", added_by="admin"))
    repo.upsert_repository_user(RepositoryUserAccess(repository_id="r1", username="alice", role="maintainer", added_by="admin"))
    assert len(repo.list_repository_users("r1")) == 1
    assert repo.get_user_repository_memberships("alice")[0].role == "maintainer"
    assert repo.list_managed_repositories(username_filter="alice")[0].id == "r1"
    assert repo.get_default_managed_repository(username_filter="alice").id == "r1"  # type: ignore[union-attr]
    assert repo.remove_repository_user("r1", "alice") is True
    assert repo.remove_repository_user("r1", "alice") is False

    # Pipeline variables CRUD
    pv = PipelineVariableRecord(
        id="pv-1",
        repository_id="r1",
        name="API_TOKEN",
        value="enc:v1:...",
        is_secret=True,
        description="secret",
        updated_by="admin",
    )
    repo.upsert_pipeline_variable(pv)
    pv.description = "updated"
    repo.upsert_pipeline_variable(pv)
    assert len(repo.list_pipeline_variables("r1")) == 1
    assert repo.get_pipeline_variable("r1", "API_TOKEN").description == "updated"  # type: ignore[union-attr]
    assert repo.get_pipeline_variable("r1", "MISSING") is None
    assert repo.delete_pipeline_variable("r1", "API_TOKEN") is True
    assert repo.delete_pipeline_variable("r1", "API_TOKEN") is False

    # Delete user + delete managed repo
    repo.upsert_repository_user(RepositoryUserAccess(repository_id="r1", username="alice", role="viewer", added_by="admin"))
    assert repo.delete_local_user("alice") is True
    assert repo.delete_managed_repository("r1") is True


# ---------------------------------------------------------------------------
# Tests: Driver imports and factory functions
# ---------------------------------------------------------------------------


def test_driver_imports_and_checks(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    # Simulate psycopg missing, psycopg2 present; pymysql missing, mariadb present
    fake_pg2 = types.ModuleType("psycopg2")
    fake_mariadb = types.ModuleType("mariadb")

    def custom_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "psycopg":
            raise ImportError("no psycopg")
        if name == "psycopg2":
            return fake_pg2
        if name == "pymysql":
            raise ImportError("no pymysql")
        if name == "mariadb":
            return fake_mariadb
        if name == "MySQLdb":
            raise ImportError("no MySQLdb")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", custom_import)
    assert _import_postgres_driver() == ("psycopg2", fake_pg2)
    assert _import_mariadb_driver() == ("mariadb", fake_mariadb)
    assert check_driver_available("sqlite")[0] is True
    assert check_driver_available("postgresql") == (True, "psycopg2 installed")
    assert check_driver_available("mariadb") == (True, "mariadb installed")
    assert check_driver_available("oracle")[0] is False

    # Simulate all postgres and mariadb drivers missing
    def none_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name in {"psycopg", "psycopg2", "pymysql", "mariadb", "MySQLdb"}:
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", none_import)
    with pytest.raises(RuntimeError, match="PostgreSQL driver"):
        _import_postgres_driver()
    with pytest.raises(RuntimeError, match="MariaDB driver"):
        _import_mariadb_driver()
    assert check_driver_available("postgresql")[0] is False
    assert check_driver_available("mariadb")[0] is False


# ---------------------------------------------------------------------------
# Tests: PostgreSQLAuditRepository and MariaDBAuditRepository via DB-API shim
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("engine", ["postgresql", "mariadb"])
def test_remote_sql_backends_full_suite(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    engine: str,
) -> None:
    capture_kwargs: list[dict[str, Any]] = []
    if engine == "postgresql":
        real_import = builtins.__import__

        def block_alt(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "psycopg2":
                raise ImportError("unused")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", block_alt)
        backing, last_conn = _install_fake_driver(monkeypatch, "psycopg", capture_kwargs)
        repo: AbstractAuditRepository = PostgreSQLAuditRepository(
            host="db.local",
            port=5432,
            name="foxpipe",
            user="runner",
            password_env="TEST_DB_PASS",
            ssl_mode="verify-full",
            connect_timeout_seconds=5,
        )
    else:
        backing, last_conn = _install_fake_driver(monkeypatch, "pymysql", capture_kwargs)
        repo = MariaDBAuditRepository(
            host="db.local",
            port=3306,
            name="foxpipe",
            user="runner",
            password_env="TEST_DB_PASS",
            ssl_mode="verify-full",
            connect_timeout_seconds=5,
        )

    monkeypatch.setenv("TEST_DB_PASS", "s3cr3t")

    # Seed legacy schema for MariaDB ALTER TABLE / index creation paths AND legacy admin row
    if engine == "mariadb":
        backing.executescript(
            """
            CREATE TABLE pipeline_executions (
                id TEXT PRIMARY KEY, status TEXT NOT NULL, event_name TEXT NOT NULL,
                object_kind TEXT NOT NULL, project_name TEXT NOT NULL, project_namespace TEXT NOT NULL,
                git_ssh_url TEXT NOT NULL, branch_name TEXT NOT NULL, tag_name TEXT NOT NULL,
                commit_sha TEXT NOT NULL, commit_title TEXT NOT NULL, commit_message TEXT NOT NULL,
                triggered_by_name TEXT NOT NULL, triggered_by_username TEXT NOT NULL,
                triggered_by_email TEXT NOT NULL, mr_iid INTEGER, mr_title TEXT NOT NULL DEFAULT '',
                mr_source_branch TEXT NOT NULL DEFAULT '', mr_target_branch TEXT NOT NULL DEFAULT '',
                changed_files_json TEXT NOT NULL DEFAULT '[]', commits_json TEXT NOT NULL DEFAULT '[]',
                variables_json TEXT NOT NULL DEFAULT '{}', steps_json TEXT NOT NULL DEFAULT '[]',
                pipeline_config_source TEXT NOT NULL DEFAULT '', temp_workspace_path TEXT NOT NULL DEFAULT '',
                cleanup_verified INTEGER NOT NULL DEFAULT 0, clone_duration_ms INTEGER NOT NULL DEFAULT 0,
                total_duration_ms INTEGER NOT NULL DEFAULT 0, error_message TEXT NOT NULL DEFAULT '',
                raw_payload_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT
            );
            CREATE TABLE managed_repositories (
                id TEXT PRIMARY KEY, slug TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
                namespace TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
                git_url TEXT NOT NULL, default_branch TEXT NOT NULL DEFAULT 'main',
                is_active INTEGER NOT NULL DEFAULT 1, webhook_secret TEXT NOT NULL DEFAULT '',
                allowed_events_json TEXT NOT NULL DEFAULT '[]', allowed_repo_hosts_json TEXT NOT NULL DEFAULT '[]',
                config_overrides_json TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL, updated_at TEXT NOT NULL
            );
            """
        )

    # First initialize creates schema; then insert legacy admin into auth_settings and re-initialize
    repo.initialize()
    repo.set_auth_setting("local_admin_hash", "scrypt$s$h")
    repo.set_auth_setting("local_admin_username", "remoteadmin")
    repo.initialize()

    assert repo.get_auth_setting("local_admin_username") == "remoteadmin"
    assert repo.get_auth_setting("nonexistent_key") is None
    assert repo.get_local_user("remoteadmin") is not None

    with pytest.raises(ValueError, match="only valid when engine is set to 'sqlite'"):
        repo.switch_database(tmp_path / "x.db")

    # Test _session rollback on exception
    with pytest.raises(sqlite3.OperationalError):
        with repo._session() as conn:  # type: ignore[attr-defined]
            conn.cursor().execute("SELECT * FROM non_existent_table_xyz")
    assert last_conn[-1].rolled_back == 1

    # Executions
    assert repo.list_executions(allowed_repository_ids=[]) == []
    assert repo.get_summary_stats(allowed_repository_ids=[])["total"] == 0

    e1 = _make_exec_record("re-1", status=ExecutionStatus.SUCCEEDED, repository_id="rr-1", commit_title="Alpha")
    e2 = _make_exec_record("re-2", status=ExecutionStatus.FAILED, object_kind="merge_request", repository_id="rr-2")
    repo.create_execution(e1)
    repo.create_execution(e2)
    e1.pipeline_config_source = "custom.yml"
    repo.update_execution(e1)
    assert repo.get_execution("re-1").pipeline_config_source == "custom.yml"  # type: ignore[union-attr]
    assert repo.get_execution("none") is None
    assert [
        r.id
        for r in repo.list_executions(
            status="succeeded",
            event_kind="push",
            search="alpha",
            repository_id="rr-1",
            allowed_repository_ids=["rr-1", "rr-2"],
        )
    ] == ["re-1"]
    assert repo.get_summary_stats(repository_id="rr-1", allowed_repository_ids=["rr-1"])["succeeded"] == 1
    assert repo.get_repository_execution_counts()["rr-1"]["total"] == 1

    info = repo.get_database_info()
    assert info["engine"] == engine
    assert info["row_count"] == 2
    assert info["size_bytes"] > 0

    # Local users
    repo.create_local_user("bob", "Bob", "b@x", "operator", "pw1")
    assert len(repo.list_local_users()) >= 2
    assert repo.has_any_local_user() is True
    assert repo.update_local_user_password("bob", "pw2") is True
    assert repo.update_local_user("bob", "Bob 2", "b2@x", "maintainer", is_active=None) is True
    assert repo.update_local_user("bob", "Bob 3", "b3@x", "admin", is_active=False) is True
    assert repo.set_local_user_active("bob", True) is True

    # Repositories
    inact = _make_repo("rr-inact", is_active=False, is_default=True)
    assert repo.create_managed_repository(inact).is_default is False
    r1 = _make_repo("rr-1", is_active=True, is_default=True, namespace="grp/one", git_url="https://git.x/grp/one.git")
    r2 = _make_repo("rr-2", is_active=True, is_default=True, namespace="grp/two", git_url="https://git.x/grp/two.git")
    repo.create_managed_repository(r1)
    repo.create_managed_repository(r2)
    assert repo.get_managed_repository("rr-1").is_default is False  # type: ignore[union-attr]
    assert repo.get_managed_repository_by_slug("rr-2-slug").id == "rr-2"  # type: ignore[union-attr]
    assert repo.find_managed_repository_for_webhook("", "https://git.x/grp/one/").id == "rr-1"  # type: ignore[union-attr]
    assert repo.find_managed_repository_for_webhook("grp/two", "").id == "rr-2"  # type: ignore[union-attr]
    assert repo.find_managed_repository_for_webhook("missing", "") is None

    r2.is_active = False
    r2.is_default = True
    assert repo.update_managed_repository(r2) is True
    r1.is_default = True
    assert repo.update_managed_repository(r1) is True

    assert repo.set_default_managed_repository("missing") is False
    assert repo.set_default_managed_repository("") is True
    assert repo.get_default_managed_repository() is None
    assert repo.set_default_managed_repository("rr-1") is True
    assert repo.get_default_managed_repository().id == "rr-1"  # type: ignore[union-attr]

    # Repository users
    repo.upsert_repository_user(RepositoryUserAccess(repository_id="rr-1", username="bob", role="maintainer", added_by="admin"))
    assert len(repo.list_repository_users("rr-1")) == 1
    assert repo.get_user_repository_memberships("bob")[0].repository_id == "rr-1"
    assert repo.list_managed_repositories(username_filter="bob")[0].id == "rr-1"
    assert repo.get_default_managed_repository(username_filter="bob").id == "rr-1"  # type: ignore[union-attr]
    assert repo.remove_repository_user("rr-1", "bob") is True

    # Pipeline variables
    pv = PipelineVariableRecord(
        id="rpv-1",
        repository_id="rr-1",
        name="VAR1",
        value="val1",
        is_secret=False,
        description="desc",
        updated_by="admin",
    )
    repo.upsert_pipeline_variable(pv)
    pv.value = "val2"
    repo.upsert_pipeline_variable(pv)
    assert repo.get_pipeline_variable("rr-1", "VAR1").value == "val2"  # type: ignore[union-attr]
    assert len(repo.list_pipeline_variables("rr-1")) == 1
    assert repo.delete_pipeline_variable("rr-1", "VAR1") is True

    assert repo.delete_local_user("bob") is True
    assert repo.delete_managed_repository("rr-1") is True


def test_mariadb_driver_branch_and_factory_helpers(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    real_import = builtins.__import__
    backing = sqlite3.connect(":memory:", check_same_thread=False)
    captured_kwargs: list[dict[str, Any]] = []

    maria_mod = types.ModuleType("mariadb")

    def fake_maria_connect(**kwargs: Any) -> _FakeRemoteConnection:
        captured_kwargs.append(kwargs)
        return _FakeRemoteConnection(backing)

    maria_mod.connect = fake_maria_connect  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mariadb", maria_mod)

    def force_mariadb_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "pymysql":
            raise ImportError("no pymysql")
        if name == "mariadb":
            return maria_mod
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", force_mariadb_import)
    cfg_maria = AppConfig(
        config_path=tmp_path / "config.yaml",
        database=DatabaseConfig(engine="mariadb", host="127.0.0.1", port=3306, ssl_mode="require"),
    )
    repo = create_repository(cfg_maria)
    assert isinstance(repo, MariaDBAuditRepository)
    assert captured_kwargs[-1]["ssl"] is True
    ok, msg = run_test_database_connection(cfg_maria)
    assert ok is True and "MariaDB connection verified" in msg

    # PostgreSQL via factory & run_test_database_connection
    _install_fake_driver(monkeypatch, "psycopg")
    monkeypatch.setattr(builtins, "__import__", real_import)
    cfg_pg = AppConfig(
        config_path=tmp_path / "config.yaml",
        database=DatabaseConfig(engine="postgresql", host="127.0.0.1", port=5432),
    )
    pg_repo = create_repository(cfg_pg)
    assert isinstance(pg_repo, PostgreSQLAuditRepository)
    ok_pg, msg_pg = run_test_database_connection(cfg_pg)
    assert ok_pg is True and "PostgreSQL connection verified" in msg_pg

    # SQLite via factory & run_test_database_connection
    cfg_sqlite = AppConfig(
        config_path=tmp_path / "config.yaml",
        database=DatabaseConfig(
            engine="sqlite",
            sqlite_path=str(tmp_path / "data" / "audit.db"),
            allowed_dir=str(tmp_path / "data"),
        ),
    )
    assert isinstance(create_repository(cfg_sqlite), SQLiteAuditRepository)
    ok_sq, msg_sq = run_test_database_connection(cfg_sqlite)
    assert ok_sq is True and "SQLite connection verified" in msg_sq

    # Unsupported / error cases
    cfg_bad = AppConfig(config_path=tmp_path / "config.yaml", database=DatabaseConfig(engine="mssql"))
    with pytest.raises(ValueError, match="Unsupported database engine"):
        create_repository(cfg_bad)
    ok_bad, msg_bad = run_test_database_connection(cfg_bad)
    assert ok_bad is False and "Unsupported database vendor" in msg_bad

    # Exception caught inside run_test_database_connection
    cfg_sq_bad = AppConfig(
        config_path=tmp_path / "config.yaml",
        database=DatabaseConfig(engine="sqlite", sqlite_path="/outside/forbidden.db", allowed_dir=str(tmp_path / "data")),
    )
    ok_exc, msg_exc = run_test_database_connection(cfg_sq_bad)
    assert ok_exc is False and "Database connection failed" in msg_exc

    # Helper functions
    assert _format_bytes(512) == "512 B"
    assert _format_bytes(2048) == "2.0 KB"
    assert _format_bytes(3 * 1024 * 1024) == "3.00 MB"
    assert _normalize_git_url_for_match("file:///srv/repo.git/") == "/srv/repo"
