"""Changeable SQLite audit repository for pipeline executions."""

from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import threading
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from app.config import AppConfig
from app.models import (
    ExecutionRecord,
    ExecutionStatus,
    LocalUserRecord,
    ManagedRepository,
    PipelineVariableRecord,
    RepositoryUserAccess,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS pipeline_executions (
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
    config_snapshot_json TEXT NOT NULL DEFAULT '{}',
    rerun_of_id TEXT NOT NULL DEFAULT '',
    repository_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_executions_created_at ON pipeline_executions (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_executions_status ON pipeline_executions (status);
CREATE INDEX IF NOT EXISTS idx_executions_object_kind ON pipeline_executions (object_kind);
CREATE INDEX IF NOT EXISTS idx_executions_branch ON pipeline_executions (branch_name);
CREATE INDEX IF NOT EXISTS idx_executions_repository_id ON pipeline_executions (repository_id);

CREATE TABLE IF NOT EXISTS auth_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS local_users (
    username TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'operator',
    password_hash TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS managed_repositories (
    id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    git_url TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    is_active INTEGER NOT NULL DEFAULT 1,
    is_default INTEGER NOT NULL DEFAULT 0,
    webhook_secret TEXT NOT NULL DEFAULT '',
    allowed_events_json TEXT NOT NULL DEFAULT '[]',
    allowed_repo_hosts_json TEXT NOT NULL DEFAULT '[]',
    config_overrides_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_managed_repos_slug ON managed_repositories (slug);

CREATE TABLE IF NOT EXISTS repository_users (
    repository_id TEXT NOT NULL,
    username TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'operator',
    added_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (repository_id, username)
);

CREATE INDEX IF NOT EXISTS idx_repo_users_username ON repository_users (username);

CREATE TABLE IF NOT EXISTS pipeline_variables (
    id TEXT PRIMARY KEY,
    repository_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    value TEXT NOT NULL DEFAULT '',
    is_secret INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (repository_id, name)
);

CREATE INDEX IF NOT EXISTS idx_pipeline_vars_repo ON pipeline_variables (repository_id);
"""


class AbstractAuditRepository(ABC):
    """Repository interface allowing interchangeable database backends."""

    @abstractmethod
    def initialize(self) -> None:
        """Create schema and verify database readiness."""

    @abstractmethod
    def create_execution(self, record: ExecutionRecord) -> None:
        """Persist a newly queued execution audit record."""

    @abstractmethod
    def update_execution(self, record: ExecutionRecord) -> None:
        """Update an existing execution record with progress or final audit results."""

    @abstractmethod
    def get_execution(self, execution_id: str) -> ExecutionRecord | None:
        """Retrieve a single execution record by ID."""

    @abstractmethod
    def list_executions(
        self,
        status: str = "all",
        event_kind: str = "all",
        search: str = "",
        limit: int = 50,
        offset: int = 0,
        repository_id: str = "",
        allowed_repository_ids: list[str] | None = None,
    ) -> list[ExecutionRecord]:
        """Query execution history with filtering, search, and repository scoping."""

    @abstractmethod
    def get_summary_stats(
        self,
        repository_id: str = "",
        allowed_repository_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Compute aggregate dashboard KPIs."""

    @abstractmethod
    def get_database_info(self) -> dict[str, Any]:
        """Return active database metadata (path, size, row count)."""

    @abstractmethod
    def switch_database(self, new_db_path: Path) -> None:
        """Switch the active database path cleanly at runtime."""

    @abstractmethod
    def get_auth_setting(self, key: str) -> str | None:
        """Retrieve a persisted authentication setting by key."""

    @abstractmethod
    def set_auth_setting(self, key: str, value: str) -> None:
        """Store or update an authentication setting by key."""

    @abstractmethod
    def list_local_users(self) -> list[LocalUserRecord]:
        """Return all configured local users ordered by username."""

    @abstractmethod
    def get_local_user(self, username: str) -> LocalUserRecord | None:
        """Retrieve a local user by username (case-insensitive)."""

    @abstractmethod
    def create_local_user(
        self,
        username: str,
        display_name: str,
        email: str,
        role: str,
        password_hash: str,
    ) -> LocalUserRecord:
        """Insert a new local user with salted password hash."""

    @abstractmethod
    def update_local_user_password(self, username: str, password_hash: str) -> bool:
        """Update a local user's password hash."""

    @abstractmethod
    def update_local_user(
        self,
        username: str,
        display_name: str,
        email: str,
        role: str,
        is_active: bool | None = None,
    ) -> bool:
        """Update a local user's profile attributes (display name, email, role, active state)."""

    @abstractmethod
    def set_local_user_active(self, username: str, is_active: bool) -> bool:
        """Enable or disable a local user account."""

    @abstractmethod
    def delete_local_user(self, username: str) -> bool:
        """Delete a local user account."""

    @abstractmethod
    def has_any_local_user(self) -> bool:
        """Return True if at least one local user exists."""

    @abstractmethod
    def list_managed_repositories(self, username_filter: str | None = None) -> list[ManagedRepository]:
        """Return registered repositories (optionally filtered to those assigned to username_filter)."""

    @abstractmethod
    def get_managed_repository(self, repo_id: str) -> ManagedRepository | None:
        """Retrieve a managed repository by ID."""

    @abstractmethod
    def get_managed_repository_by_slug(self, slug: str) -> ManagedRepository | None:
        """Retrieve a managed repository by URL slug."""

    @abstractmethod
    def find_managed_repository_for_webhook(self, namespace: str, git_url: str) -> ManagedRepository | None:
        """Match an active managed repository by namespace or Git remote URL."""

    @abstractmethod
    def create_managed_repository(self, repo: ManagedRepository) -> ManagedRepository:
        """Persist a new managed repository."""

    @abstractmethod
    def update_managed_repository(self, repo: ManagedRepository) -> bool:
        """Update an existing managed repository."""

    @abstractmethod
    def delete_managed_repository(self, repo_id: str) -> bool:
        """Delete a managed repository and its user assignments."""

    @abstractmethod
    def get_default_managed_repository(self, username_filter: str | None = None) -> ManagedRepository | None:
        """Return the active default managed repository, optionally scoped to username_filter."""

    @abstractmethod
    def set_default_managed_repository(self, repo_id: str | None) -> bool:
        """Mark one repository as the default repository (or clear all if repo_id is empty/None)."""

    @abstractmethod
    def list_repository_users(self, repository_id: str) -> list[RepositoryUserAccess]:
        """List users assigned to a repository."""

    @abstractmethod
    def get_user_repository_memberships(self, username: str) -> list[RepositoryUserAccess]:
        """List all repository assignments for a given username."""

    @abstractmethod
    def upsert_repository_user(self, access: RepositoryUserAccess) -> None:
        """Assign or update a user's role on a repository."""

    @abstractmethod
    def remove_repository_user(self, repository_id: str, username: str) -> bool:
        """Remove a user's assignment from a repository."""

    @abstractmethod
    def get_repository_execution_counts(self) -> dict[str, dict[str, Any]]:
        """Aggregate run counts and last activity timestamp per repository_id."""

    @abstractmethod
    def list_pipeline_variables(self, repository_id: str = "") -> list[PipelineVariableRecord]:
        """List global (repository_id='') or per-repository pipeline secrets and custom variables."""

    @abstractmethod
    def get_pipeline_variable(self, repository_id: str, name: str) -> PipelineVariableRecord | None:
        """Fetch a single pipeline variable by scope and exact name."""

    @abstractmethod
    def upsert_pipeline_variable(self, var: PipelineVariableRecord) -> None:
        """Create or update a pipeline variable/secret."""

    @abstractmethod
    def delete_pipeline_variable(self, repository_id: str, name: str) -> bool:
        """Delete a pipeline variable/secret by scope and exact name."""


class SQLiteAuditRepository(AbstractAuditRepository):
    """Thread-safe SQLite implementation of the pipeline audit repository."""

    def __init__(self, db_path: Path, wal_mode: bool = True) -> None:
        self._db_path = db_path
        self._wal_mode = wal_mode
        self._lock = threading.RLock()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def _connect(self) -> sqlite3.Connection:
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self._db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        if self._wal_mode:
            conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def initialize(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.executescript(SCHEMA_SQL)
                cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(pipeline_executions)").fetchall()
                }
                if "config_snapshot_json" not in cols:
                    conn.execute(
                        "ALTER TABLE pipeline_executions ADD COLUMN config_snapshot_json TEXT NOT NULL DEFAULT '{}'"
                    )
                if "rerun_of_id" not in cols:
                    conn.execute(
                        "ALTER TABLE pipeline_executions ADD COLUMN rerun_of_id TEXT NOT NULL DEFAULT ''"
                    )
                if "repository_id" not in cols:
                    conn.execute(
                        "ALTER TABLE pipeline_executions ADD COLUMN repository_id TEXT NOT NULL DEFAULT ''"
                    )
                    conn.execute(
                        "CREATE INDEX IF NOT EXISTS idx_executions_repository_id ON pipeline_executions (repository_id)"
                    )

                repo_cols = {
                    row["name"]
                    for row in conn.execute("PRAGMA table_info(managed_repositories)").fetchall()
                }
                if "is_default" not in repo_cols:
                    conn.execute(
                        "ALTER TABLE managed_repositories ADD COLUMN is_default INTEGER NOT NULL DEFAULT 0"
                    )

                user_cnt_row = conn.execute("SELECT COUNT(*) AS cnt FROM local_users").fetchone()
                if user_cnt_row and int(user_cnt_row["cnt"]) == 0:
                    hash_row = conn.execute(
                        "SELECT value FROM auth_settings WHERE key = 'local_admin_hash'"
                    ).fetchone()
                    name_row = conn.execute(
                        "SELECT value FROM auth_settings WHERE key = 'local_admin_username'"
                    ).fetchone()
                    if hash_row and hash_row["value"]:
                        admin_name = str(name_row["value"]) if name_row and name_row["value"] else "admin"
                        now = ExecutionRecord.utc_now_iso()
                        conn.execute(
                            """
                            INSERT INTO local_users (
                                username, display_name, email, role, password_hash, is_active, created_at, updated_at
                            ) VALUES (?, ?, '', 'admin', ?, 1, ?, ?)
                            """,
                            (admin_name, admin_name, str(hash_row["value"]), now, now),
                        )
                conn.commit()

    def switch_database(self, new_db_path: Path) -> None:
        with self._lock:
            self._db_path = new_db_path
            self.initialize()

    def create_execution(self, record: ExecutionRecord) -> None:
        sql = """
        INSERT INTO pipeline_executions (
            id, status, event_name, object_kind, project_name, project_namespace,
            git_ssh_url, branch_name, tag_name, commit_sha, commit_title, commit_message,
            triggered_by_name, triggered_by_username, triggered_by_email,
            mr_iid, mr_title, mr_source_branch, mr_target_branch,
            changed_files_json, commits_json, variables_json, steps_json,
            pipeline_config_source, temp_workspace_path, cleanup_verified,
            clone_duration_ms, total_duration_ms, error_message, raw_payload_json,
            config_snapshot_json, rerun_of_id, repository_id,
            created_at, started_at, finished_at
        ) VALUES (
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?, ?,
            ?, ?, ?,
            ?, ?, ?
        )
        """
        params = (
            record.id,
            record.status.value,
            record.event_name,
            record.object_kind,
            record.project_name,
            record.project_namespace,
            record.git_ssh_url,
            record.branch_name,
            record.tag_name,
            record.commit_sha,
            record.commit_title,
            record.commit_message,
            record.triggered_by_name,
            record.triggered_by_username,
            record.triggered_by_email,
            record.mr_iid,
            record.mr_title,
            record.mr_source_branch,
            record.mr_target_branch,
            json.dumps(record.changed_files),
            json.dumps(record.commits),
            json.dumps(record.variables),
            json.dumps(record.steps),
            record.pipeline_config_source,
            record.temp_workspace_path,
            1 if record.cleanup_verified else 0,
            record.clone_duration_ms,
            record.total_duration_ms,
            record.error_message,
            json.dumps(record.raw_payload),
            json.dumps(record.config_snapshot),
            record.rerun_of_id,
            record.repository_id,
            record.created_at,
            record.started_at,
            record.finished_at,
        )
        with self._lock:
            with self._connect() as conn:
                conn.execute(sql, params)
                conn.commit()

    def update_execution(self, record: ExecutionRecord) -> None:
        sql = """
        UPDATE pipeline_executions SET
            status = ?,
            changed_files_json = ?,
            commits_json = ?,
            variables_json = ?,
            steps_json = ?,
            pipeline_config_source = ?,
            temp_workspace_path = ?,
            cleanup_verified = ?,
            clone_duration_ms = ?,
            total_duration_ms = ?,
            error_message = ?,
            config_snapshot_json = ?,
            started_at = ?,
            finished_at = ?
        WHERE id = ?
        """
        params = (
            record.status.value,
            json.dumps(record.changed_files),
            json.dumps(record.commits),
            json.dumps(record.variables),
            json.dumps(record.steps),
            record.pipeline_config_source,
            record.temp_workspace_path,
            1 if record.cleanup_verified else 0,
            record.clone_duration_ms,
            record.total_duration_ms,
            record.error_message,
            json.dumps(record.config_snapshot),
            record.started_at,
            record.finished_at,
            record.id,
        )
        with self._lock:
            with self._connect() as conn:
                conn.execute(sql, params)
                conn.commit()

    def get_execution(self, execution_id: str) -> ExecutionRecord | None:
        sql = "SELECT * FROM pipeline_executions WHERE id = ?"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, (execution_id,)).fetchone()
        return self._row_to_record(row) if row else None

    def list_executions(
        self,
        status: str = "all",
        event_kind: str = "all",
        search: str = "",
        limit: int = 50,
        offset: int = 0,
        repository_id: str = "",
        allowed_repository_ids: list[str] | None = None,
    ) -> list[ExecutionRecord]:
        if allowed_repository_ids is not None and len(allowed_repository_ids) == 0:
            return []

        clauses: list[str] = []
        params: list[Any] = []

        if repository_id.strip():
            clauses.append("repository_id = ?")
            params.append(repository_id.strip())

        if allowed_repository_ids is not None:
            placeholders = ", ".join("?" for _ in allowed_repository_ids)
            clauses.append(f"repository_id IN ({placeholders})")
            params.extend(allowed_repository_ids)

        norm_status = status.strip().lower()
        if norm_status and norm_status != "all":
            clauses.append("status = ?")
            params.append(norm_status)

        norm_event = event_kind.strip().lower()
        if norm_event and norm_event != "all":
            clauses.append("object_kind = ?")
            params.append(norm_event)

        norm_search = search.strip()
        if norm_search:
            like = f"%{norm_search}%"
            clauses.append(
                "(id LIKE ? OR project_name LIKE ? OR branch_name LIKE ? OR tag_name LIKE ? "
                "OR commit_title LIKE ? OR commit_sha LIKE ? OR triggered_by_name LIKE ? "
                "OR triggered_by_username LIKE ? OR changed_files_json LIKE ? OR mr_title LIKE ?)"
            )
            params.extend([like] * 10)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
        SELECT * FROM pipeline_executions
        {where_sql}
        ORDER BY created_at DESC, rowid DESC
        LIMIT ? OFFSET ?
        """
        params.extend([limit, offset])

        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql, params).fetchall()

        return [self._row_to_record(row) for row in rows]

    def get_summary_stats(
        self,
        repository_id: str = "",
        allowed_repository_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        if allowed_repository_ids is not None and len(allowed_repository_ids) == 0:
            return {"total": 0, "succeeded": 0, "failed": 0, "active": 0, "avg_duration_ms": 0}

        clauses: list[str] = []
        params: list[Any] = []
        if repository_id.strip():
            clauses.append("repository_id = ?")
            params.append(repository_id.strip())
        if allowed_repository_ids is not None:
            placeholders = ", ".join("?" for _ in allowed_repository_ids)
            clauses.append(f"repository_id IN ({placeholders})")
            params.extend(allowed_repository_ids)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        sql = f"""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END) AS succeeded,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
            SUM(CASE WHEN status IN ('queued', 'cloning', 'running') THEN 1 ELSE 0 END) AS active,
            AVG(CASE WHEN total_duration_ms > 0 THEN total_duration_ms END) AS avg_duration_ms
        FROM pipeline_executions
        {where_sql}
        """
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, params).fetchone()

        total = int(row["total"] or 0) if row else 0
        succeeded = int(row["succeeded"] or 0) if row else 0
        failed = int(row["failed"] or 0) if row else 0
        active = int(row["active"] or 0) if row else 0
        avg_ms = round(float(row["avg_duration_ms"])) if row and row["avg_duration_ms"] is not None else 0
        return {
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
            "active": active,
            "avg_duration_ms": avg_ms,
        }

    def get_database_info(self) -> dict[str, Any]:
        with self._lock:
            exists = self._db_path.exists()
            size_bytes = self._db_path.stat().st_size if exists else 0
            row_count = 0
            if exists:
                with self._connect() as conn:
                    res = conn.execute("SELECT COUNT(*) AS cnt FROM pipeline_executions").fetchone()
                    row_count = int(res["cnt"]) if res else 0

        return {
            "engine": "sqlite",
            "path": str(self._db_path),
            "exists": exists,
            "size_bytes": size_bytes,
            "size_human": _format_bytes(size_bytes),
            "row_count": row_count,
            "wal_mode": self._wal_mode,
        }

    def get_auth_setting(self, key: str) -> str | None:
        sql = "SELECT value FROM auth_settings WHERE key = ?"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, (key,)).fetchone()
        return str(row["value"]) if row else None

    def set_auth_setting(self, key: str, value: str) -> None:
        sql = """
        INSERT INTO auth_settings (key, value, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        """
        now = ExecutionRecord.utc_now_iso()
        with self._lock:
            with self._connect() as conn:
                conn.execute(sql, (key, value, now))
                conn.commit()

    def list_local_users(self) -> list[LocalUserRecord]:
        sql = "SELECT * FROM local_users ORDER BY LOWER(username) ASC"
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql).fetchall()
        return [self._row_to_local_user(row) for row in rows]

    def get_local_user(self, username: str) -> LocalUserRecord | None:
        sql = "SELECT * FROM local_users WHERE LOWER(username) = LOWER(?)"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, (username.strip(),)).fetchone()
        return self._row_to_local_user(row) if row else None

    def create_local_user(
        self,
        username: str,
        display_name: str,
        email: str,
        role: str,
        password_hash: str,
    ) -> LocalUserRecord:
        now = ExecutionRecord.utc_now_iso()
        sql = """
        INSERT INTO local_users (
            username, display_name, email, role, password_hash, is_active, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, 1, ?, ?)
        """
        with self._lock:
            with self._connect() as conn:
                conn.execute(sql, (username, display_name, email, role, password_hash, now, now))
                conn.commit()
        return LocalUserRecord(
            username=username,
            display_name=display_name,
            email=email,
            role=role,
            password_hash=password_hash,
            is_active=True,
            created_at=now,
            updated_at=now,
        )

    def update_local_user_password(self, username: str, password_hash: str) -> bool:
        now = ExecutionRecord.utc_now_iso()
        sql = "UPDATE local_users SET password_hash = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)"
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(sql, (password_hash, now, username.strip()))
                conn.commit()
                return cur.rowcount > 0

    def update_local_user(
        self,
        username: str,
        display_name: str,
        email: str,
        role: str,
        is_active: bool | None = None,
    ) -> bool:
        now = ExecutionRecord.utc_now_iso()
        with self._lock:
            with self._connect() as conn:
                if is_active is None:
                    sql = """
                    UPDATE local_users
                    SET display_name = ?, email = ?, role = ?, updated_at = ?
                    WHERE LOWER(username) = LOWER(?)
                    """
                    cur = conn.execute(sql, (display_name, email, role, now, username.strip()))
                else:
                    sql = """
                    UPDATE local_users
                    SET display_name = ?, email = ?, role = ?, is_active = ?, updated_at = ?
                    WHERE LOWER(username) = LOWER(?)
                    """
                    cur = conn.execute(
                        sql, (display_name, email, role, 1 if is_active else 0, now, username.strip())
                    )
                conn.commit()
                return cur.rowcount > 0

    def set_local_user_active(self, username: str, is_active: bool) -> bool:
        now = ExecutionRecord.utc_now_iso()
        sql = "UPDATE local_users SET is_active = ?, updated_at = ? WHERE LOWER(username) = LOWER(?)"
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(sql, (1 if is_active else 0, now, username.strip()))
                conn.commit()
                return cur.rowcount > 0

    def delete_local_user(self, username: str) -> bool:
        cleaned = username.strip()
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM repository_users WHERE LOWER(username) = LOWER(?)", (cleaned,))
                cur = conn.execute("DELETE FROM local_users WHERE LOWER(username) = LOWER(?)", (cleaned,))
                conn.commit()
                return cur.rowcount > 0

    def has_any_local_user(self) -> bool:
        sql = "SELECT COUNT(*) AS cnt FROM local_users WHERE is_active = 1"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql).fetchone()
        return bool(row and int(row["cnt"]) > 0)

    def list_managed_repositories(self, username_filter: str | None = None) -> list[ManagedRepository]:
        with self._lock:
            with self._connect() as conn:
                if username_filter is not None:
                    sql = """
                    SELECT r.* FROM managed_repositories r
                    INNER JOIN repository_users ru ON ru.repository_id = r.id
                    WHERE LOWER(ru.username) = LOWER(?)
                    ORDER BY LOWER(r.name) ASC, r.created_at DESC
                    """
                    rows = conn.execute(sql, (username_filter.strip(),)).fetchall()
                else:
                    sql = "SELECT * FROM managed_repositories ORDER BY LOWER(name) ASC, created_at DESC"
                    rows = conn.execute(sql).fetchall()
        return [self._row_to_managed_repo(dict(row)) for row in rows]

    def get_managed_repository(self, repo_id: str) -> ManagedRepository | None:
        sql = "SELECT * FROM managed_repositories WHERE id = ?"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, (repo_id.strip(),)).fetchone()
        return self._row_to_managed_repo(dict(row)) if row else None

    def get_managed_repository_by_slug(self, slug: str) -> ManagedRepository | None:
        sql = "SELECT * FROM managed_repositories WHERE LOWER(slug) = LOWER(?)"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, (slug.strip(),)).fetchone()
        return self._row_to_managed_repo(dict(row)) if row else None

    def find_managed_repository_for_webhook(self, namespace: str, git_url: str) -> ManagedRepository | None:
        clean_ns = namespace.strip().lower()
        clean_url = _normalize_git_url_for_match(git_url)
        repos = self.list_managed_repositories()
        for repo in repos:
            if not repo.is_active:
                continue
            if clean_url and _normalize_git_url_for_match(repo.git_url) == clean_url:
                return repo
        for repo in repos:
            if not repo.is_active:
                continue
            if clean_ns and repo.namespace.strip().lower() == clean_ns:
                return repo
        return None

    def create_managed_repository(self, repo: ManagedRepository) -> ManagedRepository:
        now = ExecutionRecord.utc_now_iso()
        repo.created_at = repo.created_at or now
        repo.updated_at = repo.updated_at or now
        if not repo.is_active:
            repo.is_default = False
        sql = """
        INSERT INTO managed_repositories (
            id, slug, name, namespace, description, git_url, default_branch, is_active, is_default,
            webhook_secret, allowed_events_json, allowed_repo_hosts_json, config_overrides_json,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """
        params = (
            repo.id,
            repo.slug,
            repo.name,
            repo.namespace,
            repo.description,
            repo.git_url,
            repo.default_branch,
            1 if repo.is_active else 0,
            1 if repo.is_default else 0,
            repo.webhook_secret,
            json.dumps(repo.allowed_events),
            json.dumps(repo.allowed_repo_hosts),
            json.dumps(repo.config_overrides),
            repo.created_at,
            repo.updated_at,
        )
        with self._lock:
            with self._connect() as conn:
                if repo.is_default:
                    conn.execute("UPDATE managed_repositories SET is_default = 0")
                conn.execute(sql, params)
                conn.commit()
        return repo

    def update_managed_repository(self, repo: ManagedRepository) -> bool:
        repo.updated_at = ExecutionRecord.utc_now_iso()
        if not repo.is_active:
            repo.is_default = False
        sql = """
        UPDATE managed_repositories SET
            slug = ?, name = ?, namespace = ?, description = ?, git_url = ?,
            default_branch = ?, is_active = ?, is_default = ?, webhook_secret = ?,
            allowed_events_json = ?, allowed_repo_hosts_json = ?, config_overrides_json = ?,
            updated_at = ?
        WHERE id = ?
        """
        params = (
            repo.slug,
            repo.name,
            repo.namespace,
            repo.description,
            repo.git_url,
            repo.default_branch,
            1 if repo.is_active else 0,
            1 if repo.is_default else 0,
            repo.webhook_secret,
            json.dumps(repo.allowed_events),
            json.dumps(repo.allowed_repo_hosts),
            json.dumps(repo.config_overrides),
            repo.updated_at,
            repo.id,
        )
        with self._lock:
            with self._connect() as conn:
                if repo.is_default:
                    conn.execute("UPDATE managed_repositories SET is_default = 0 WHERE id != ?", (repo.id,))
                cur = conn.execute(sql, params)
                conn.commit()
                return cur.rowcount > 0

    def delete_managed_repository(self, repo_id: str) -> bool:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM repository_users WHERE repository_id = ?", (repo_id,))
                conn.execute("DELETE FROM pipeline_variables WHERE repository_id = ?", (repo_id,))
                cur = conn.execute("DELETE FROM managed_repositories WHERE id = ?", (repo_id,))
                conn.commit()
                return cur.rowcount > 0

    def get_default_managed_repository(self, username_filter: str | None = None) -> ManagedRepository | None:
        with self._lock:
            with self._connect() as conn:
                if username_filter is not None:
                    sql = """
                    SELECT r.* FROM managed_repositories r
                    INNER JOIN repository_users ru ON ru.repository_id = r.id
                    WHERE r.is_default = 1 AND r.is_active = 1 AND LOWER(ru.username) = LOWER(?)
                    LIMIT 1
                    """
                    row = conn.execute(sql, (username_filter.strip(),)).fetchone()
                else:
                    sql = "SELECT * FROM managed_repositories WHERE is_default = 1 AND is_active = 1 LIMIT 1"
                    row = conn.execute(sql).fetchone()
        return self._row_to_managed_repo(dict(row)) if row else None

    def set_default_managed_repository(self, repo_id: str | None) -> bool:
        now = ExecutionRecord.utc_now_iso()
        clean_id = (repo_id or "").strip()
        with self._lock:
            with self._connect() as conn:
                if not clean_id:
                    conn.execute("UPDATE managed_repositories SET is_default = 0")
                    conn.commit()
                    return True
                exists = conn.execute("SELECT id FROM managed_repositories WHERE id = ?", (clean_id,)).fetchone()
                if not exists:
                    return False
                conn.execute("UPDATE managed_repositories SET is_default = 0")
                cur = conn.execute(
                    "UPDATE managed_repositories SET is_default = 1, updated_at = ? WHERE id = ?",
                    (now, clean_id),
                )
                conn.commit()
                return cur.rowcount > 0

    def list_repository_users(self, repository_id: str) -> list[RepositoryUserAccess]:
        sql = "SELECT * FROM repository_users WHERE repository_id = ? ORDER BY LOWER(username) ASC"
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql, (repository_id,)).fetchall()
        return [self._row_to_repo_user(dict(row)) for row in rows]

    def get_user_repository_memberships(self, username: str) -> list[RepositoryUserAccess]:
        sql = "SELECT * FROM repository_users WHERE LOWER(username) = LOWER(?) ORDER BY repository_id ASC"
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql, (username.strip(),)).fetchall()
        return [self._row_to_repo_user(dict(row)) for row in rows]

    def upsert_repository_user(self, access: RepositoryUserAccess) -> None:
        now = ExecutionRecord.utc_now_iso()
        access.created_at = access.created_at or now
        sql = """
        INSERT INTO repository_users (repository_id, username, role, added_by, created_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(repository_id, username) DO UPDATE SET role = excluded.role, added_by = excluded.added_by
        """
        with self._lock:
            with self._connect() as conn:
                conn.execute(sql, (access.repository_id, access.username, access.role, access.added_by, access.created_at))
                conn.commit()

    def remove_repository_user(self, repository_id: str, username: str) -> bool:
        sql = "DELETE FROM repository_users WHERE repository_id = ? AND LOWER(username) = LOWER(?)"
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(sql, (repository_id, username.strip()))
                conn.commit()
                return cur.rowcount > 0

    def get_repository_execution_counts(self) -> dict[str, dict[str, Any]]:
        sql = """
        SELECT
            repository_id,
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END) AS succeeded,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
            MAX(created_at) AS last_run_at
        FROM pipeline_executions
        WHERE repository_id != ''
        GROUP BY repository_id
        """
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql).fetchall()
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            out[str(row["repository_id"])] = {
                "total": int(row["total"] or 0),
                "succeeded": int(row["succeeded"] or 0),
                "failed": int(row["failed"] or 0),
                "last_run_at": str(row["last_run_at"] or ""),
            }
        return out

    def list_pipeline_variables(self, repository_id: str = "") -> list[PipelineVariableRecord]:
        sql = "SELECT * FROM pipeline_variables WHERE repository_id = ? ORDER BY LOWER(name) ASC"
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(sql, (repository_id,)).fetchall()
        return [self._row_to_pipeline_variable(dict(row)) for row in rows]

    def get_pipeline_variable(self, repository_id: str, name: str) -> PipelineVariableRecord | None:
        sql = "SELECT * FROM pipeline_variables WHERE repository_id = ? AND name = ?"
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(sql, (repository_id, name)).fetchone()
        return self._row_to_pipeline_variable(dict(row)) if row else None

    def upsert_pipeline_variable(self, var: PipelineVariableRecord) -> None:
        now = ExecutionRecord.utc_now_iso()
        var.created_at = var.created_at or now
        var.updated_at = var.updated_at or now
        sql = """
        INSERT INTO pipeline_variables (
            id, repository_id, name, value, is_secret, description, updated_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(repository_id, name) DO UPDATE SET
            value = excluded.value,
            is_secret = excluded.is_secret,
            description = excluded.description,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        """
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    sql,
                    (
                        var.id,
                        var.repository_id,
                        var.name,
                        var.value,
                        1 if var.is_secret else 0,
                        var.description,
                        var.updated_by,
                        var.created_at,
                        var.updated_at,
                    ),
                )
                conn.commit()

    def delete_pipeline_variable(self, repository_id: str, name: str) -> bool:
        sql = "DELETE FROM pipeline_variables WHERE repository_id = ? AND name = ?"
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(sql, (repository_id, name))
                conn.commit()
                return cur.rowcount > 0

    @staticmethod
    def _row_to_pipeline_variable(row: dict[str, Any]) -> PipelineVariableRecord:
        return PipelineVariableRecord(
            id=str(row["id"]),
            repository_id=str(row.get("repository_id") or ""),
            name=str(row["name"]),
            value=str(row.get("value") or ""),
            is_secret=bool(row.get("is_secret", 0)),
            description=str(row.get("description") or ""),
            updated_by=str(row.get("updated_by") or ""),
            created_at=str(row.get("created_at") or ""),
            updated_at=str(row.get("updated_at") or ""),
        )

    @staticmethod
    def _row_to_managed_repo(row: dict[str, Any]) -> ManagedRepository:
        return ManagedRepository(
            id=str(row["id"]),
            slug=str(row["slug"]),
            name=str(row["name"]),
            namespace=str(row.get("namespace") or ""),
            description=str(row.get("description") or ""),
            git_url=str(row["git_url"]),
            default_branch=str(row.get("default_branch") or "main"),
            is_active=bool(row.get("is_active", 1)),
            is_default=bool(row.get("is_default", 0)),
            webhook_secret=str(row.get("webhook_secret") or ""),
            allowed_events=json.loads(row.get("allowed_events_json") or "[]"),
            allowed_repo_hosts=json.loads(row.get("allowed_repo_hosts_json") or "[]"),
            config_overrides=json.loads(row.get("config_overrides_json") or "{}"),
            created_at=str(row.get("created_at") or ""),
            updated_at=str(row.get("updated_at") or ""),
        )

    @staticmethod
    def _row_to_repo_user(row: dict[str, Any]) -> RepositoryUserAccess:
        return RepositoryUserAccess(
            repository_id=str(row["repository_id"]),
            username=str(row["username"]),
            role=str(row.get("role") or "operator"),
            added_by=str(row.get("added_by") or ""),
            created_at=str(row.get("created_at") or ""),
        )

    @staticmethod
    def _row_to_local_user(row: sqlite3.Row) -> LocalUserRecord:
        return LocalUserRecord(
            username=row["username"],
            display_name=row["display_name"] or row["username"],
            email=row["email"] or "",
            role=row["role"] or "operator",
            password_hash=row["password_hash"],
            is_active=bool(row["is_active"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ExecutionRecord:
        row_keys = row.keys()
        snapshot_raw = row["config_snapshot_json"] if "config_snapshot_json" in row_keys else "{}"
        rerun_of_raw = row["rerun_of_id"] if "rerun_of_id" in row_keys else ""
        repo_id_raw = row["repository_id"] if "repository_id" in row_keys else ""
        return ExecutionRecord(
            id=row["id"],
            status=ExecutionStatus(row["status"]),
            event_name=row["event_name"],
            object_kind=row["object_kind"],
            project_name=row["project_name"],
            project_namespace=row["project_namespace"],
            git_ssh_url=row["git_ssh_url"],
            branch_name=row["branch_name"],
            tag_name=row["tag_name"],
            commit_sha=row["commit_sha"],
            commit_title=row["commit_title"],
            commit_message=row["commit_message"],
            triggered_by_name=row["triggered_by_name"],
            triggered_by_username=row["triggered_by_username"],
            triggered_by_email=row["triggered_by_email"],
            mr_iid=row["mr_iid"],
            mr_title=row["mr_title"],
            mr_source_branch=row["mr_source_branch"],
            mr_target_branch=row["mr_target_branch"],
            changed_files=json.loads(row["changed_files_json"] or "[]"),
            commits=json.loads(row["commits_json"] or "[]"),
            variables=json.loads(row["variables_json"] or "{}"),
            steps=json.loads(row["steps_json"] or "[]"),
            pipeline_config_source=row["pipeline_config_source"],
            temp_workspace_path=row["temp_workspace_path"],
            cleanup_verified=bool(row["cleanup_verified"]),
            clone_duration_ms=int(row["clone_duration_ms"] or 0),
            total_duration_ms=int(row["total_duration_ms"] or 0),
            error_message=row["error_message"] or "",
            raw_payload=json.loads(row["raw_payload_json"] or "{}"),
            created_at=row["created_at"],
            started_at=row["started_at"],
            finished_at=row["finished_at"],
            config_snapshot=json.loads(snapshot_raw or "{}"),
            rerun_of_id=rerun_of_raw or "",
            repository_id=repo_id_raw or "",
        )


POSTGRES_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS pipeline_executions (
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
        clone_duration_ms BIGINT NOT NULL DEFAULT 0,
        total_duration_ms BIGINT NOT NULL DEFAULT 0,
        error_message TEXT NOT NULL DEFAULT '',
        raw_payload_json TEXT NOT NULL DEFAULT '{}',
        config_snapshot_json TEXT NOT NULL DEFAULT '{}',
        rerun_of_id TEXT NOT NULL DEFAULT '',
        repository_id TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        started_at TEXT,
        finished_at TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_executions_created_at ON pipeline_executions (created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_executions_status ON pipeline_executions (status)",
    "CREATE INDEX IF NOT EXISTS idx_executions_object_kind ON pipeline_executions (object_kind)",
    "CREATE INDEX IF NOT EXISTS idx_executions_branch ON pipeline_executions (branch_name)",
    "ALTER TABLE pipeline_executions ADD COLUMN IF NOT EXISTS config_snapshot_json TEXT NOT NULL DEFAULT '{}'",
    "ALTER TABLE pipeline_executions ADD COLUMN IF NOT EXISTS rerun_of_id TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE pipeline_executions ADD COLUMN IF NOT EXISTS repository_id TEXT NOT NULL DEFAULT ''",
    "CREATE INDEX IF NOT EXISTS idx_executions_repository_id ON pipeline_executions (repository_id)",
    """
    CREATE TABLE IF NOT EXISTS auth_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS local_users (
        username TEXT PRIMARY KEY,
        display_name TEXT NOT NULL DEFAULT '',
        email TEXT NOT NULL DEFAULT '',
        role TEXT NOT NULL DEFAULT 'operator',
        password_hash TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS managed_repositories (
        id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        namespace TEXT NOT NULL DEFAULT '',
        description TEXT NOT NULL DEFAULT '',
        git_url TEXT NOT NULL,
        default_branch TEXT NOT NULL DEFAULT 'main',
        is_active INTEGER NOT NULL DEFAULT 1,
        is_default INTEGER NOT NULL DEFAULT 0,
        webhook_secret TEXT NOT NULL DEFAULT '',
        allowed_events_json TEXT NOT NULL DEFAULT '[]',
        allowed_repo_hosts_json TEXT NOT NULL DEFAULT '[]',
        config_overrides_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    "ALTER TABLE managed_repositories ADD COLUMN IF NOT EXISTS is_default INTEGER NOT NULL DEFAULT 0",
    "CREATE INDEX IF NOT EXISTS idx_managed_repos_slug ON managed_repositories (slug)",
    """
    CREATE TABLE IF NOT EXISTS repository_users (
        repository_id TEXT NOT NULL,
        username TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'operator',
        added_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        PRIMARY KEY (repository_id, username)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_repo_users_username ON repository_users (username)",
    """
    CREATE TABLE IF NOT EXISTS pipeline_variables (
        id TEXT PRIMARY KEY,
        repository_id TEXT NOT NULL DEFAULT '',
        name TEXT NOT NULL,
        value TEXT NOT NULL DEFAULT '',
        is_secret INTEGER NOT NULL DEFAULT 0,
        description TEXT NOT NULL DEFAULT '',
        updated_by TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (repository_id, name)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_pipeline_vars_repo ON pipeline_variables (repository_id)",
]

MARIADB_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS pipeline_executions (
        id VARCHAR(64) PRIMARY KEY,
        status VARCHAR(32) NOT NULL,
        event_name VARCHAR(128) NOT NULL,
        object_kind VARCHAR(64) NOT NULL,
        project_name VARCHAR(255) NOT NULL,
        project_namespace VARCHAR(255) NOT NULL,
        git_ssh_url VARCHAR(512) NOT NULL,
        branch_name VARCHAR(255) NOT NULL,
        tag_name VARCHAR(255) NOT NULL,
        commit_sha VARCHAR(128) NOT NULL,
        commit_title TEXT NOT NULL,
        commit_message LONGTEXT NOT NULL,
        triggered_by_name VARCHAR(255) NOT NULL,
        triggered_by_username VARCHAR(255) NOT NULL,
        triggered_by_email VARCHAR(255) NOT NULL,
        mr_iid INT NULL,
        mr_title TEXT NOT NULL,
        mr_source_branch VARCHAR(255) NOT NULL,
        mr_target_branch VARCHAR(255) NOT NULL,
        changed_files_json LONGTEXT NOT NULL,
        commits_json LONGTEXT NOT NULL,
        variables_json LONGTEXT NOT NULL,
        steps_json LONGTEXT NOT NULL,
        pipeline_config_source VARCHAR(255) NOT NULL,
        temp_workspace_path VARCHAR(512) NOT NULL,
        cleanup_verified TINYINT(1) NOT NULL DEFAULT 0,
        clone_duration_ms BIGINT NOT NULL DEFAULT 0,
        total_duration_ms BIGINT NOT NULL DEFAULT 0,
        error_message LONGTEXT NOT NULL,
        raw_payload_json LONGTEXT NOT NULL,
        config_snapshot_json LONGTEXT NOT NULL,
        rerun_of_id VARCHAR(64) NOT NULL DEFAULT '',
        repository_id VARCHAR(64) NOT NULL DEFAULT '',
        created_at VARCHAR(64) NOT NULL,
        started_at VARCHAR(64) NULL,
        finished_at VARCHAR(64) NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_settings (
        `key` VARCHAR(128) PRIMARY KEY,
        `value` LONGTEXT NOT NULL,
        updated_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS local_users (
        username VARCHAR(64) PRIMARY KEY,
        display_name VARCHAR(128) NOT NULL DEFAULT '',
        email VARCHAR(255) NOT NULL DEFAULT '',
        role VARCHAR(32) NOT NULL DEFAULT 'operator',
        password_hash VARCHAR(255) NOT NULL,
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        created_at VARCHAR(64) NOT NULL,
        updated_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS managed_repositories (
        id VARCHAR(64) PRIMARY KEY,
        slug VARCHAR(128) NOT NULL UNIQUE,
        name VARCHAR(255) NOT NULL,
        namespace VARCHAR(255) NOT NULL DEFAULT '',
        description TEXT NOT NULL,
        git_url VARCHAR(512) NOT NULL,
        default_branch VARCHAR(128) NOT NULL DEFAULT 'main',
        is_active TINYINT(1) NOT NULL DEFAULT 1,
        is_default TINYINT(1) NOT NULL DEFAULT 0,
        webhook_secret VARCHAR(255) NOT NULL DEFAULT '',
        allowed_events_json LONGTEXT NOT NULL,
        allowed_repo_hosts_json LONGTEXT NOT NULL,
        config_overrides_json LONGTEXT NOT NULL,
        created_at VARCHAR(64) NOT NULL,
        updated_at VARCHAR(64) NOT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS repository_users (
        repository_id VARCHAR(64) NOT NULL,
        username VARCHAR(64) NOT NULL,
        role VARCHAR(32) NOT NULL DEFAULT 'operator',
        added_by VARCHAR(64) NOT NULL DEFAULT '',
        created_at VARCHAR(64) NOT NULL,
        PRIMARY KEY (repository_id, username)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
    """
    CREATE TABLE IF NOT EXISTS pipeline_variables (
        id VARCHAR(64) PRIMARY KEY,
        repository_id VARCHAR(64) NOT NULL DEFAULT '',
        name VARCHAR(128) NOT NULL,
        value LONGTEXT NOT NULL,
        is_secret TINYINT(1) NOT NULL DEFAULT 0,
        description TEXT NOT NULL,
        updated_by VARCHAR(64) NOT NULL DEFAULT '',
        created_at VARCHAR(64) NOT NULL,
        updated_at VARCHAR(64) NOT NULL,
        UNIQUE KEY uq_pipeline_vars_repo_name (repository_id, name),
        KEY idx_pipeline_vars_repo (repository_id)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
    """,
]

MARIADB_INDEXES = [
    ("idx_executions_created_at", "CREATE INDEX idx_executions_created_at ON pipeline_executions (created_at)"),
    ("idx_executions_status", "CREATE INDEX idx_executions_status ON pipeline_executions (status)"),
    ("idx_executions_object_kind", "CREATE INDEX idx_executions_object_kind ON pipeline_executions (object_kind)"),
    ("idx_executions_branch", "CREATE INDEX idx_executions_branch ON pipeline_executions (branch_name)"),
    ("idx_executions_repository_id", "CREATE INDEX idx_executions_repository_id ON pipeline_executions (repository_id)"),
]


def _import_postgres_driver() -> tuple[str, Any]:
    """Return ('psycopg', module) or ('psycopg2', module) if installed."""
    for mod_name in ("psycopg", "psycopg2"):
        try:
            return mod_name, __import__(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "PostgreSQL driver is not installed in this Python runtime. "
        "Install 'psycopg[binary]' (or 'psycopg2-binary') from requirements.txt."
    )


def _import_mariadb_driver() -> tuple[str, Any]:
    """Return ('pymysql', module), ('mariadb', module), or ('MySQLdb', module) if installed."""
    for mod_name in ("pymysql", "mariadb", "MySQLdb"):
        try:
            return mod_name, __import__(mod_name)
        except ImportError:
            continue
    raise RuntimeError(
        "MariaDB driver is not installed in this Python runtime. "
        "Install 'PyMySQL' (or 'mariadb') from requirements.txt."
    )


def check_driver_available(engine: str) -> tuple[bool, str]:
    """Report whether the Python driver for the given vendor is available."""
    norm = engine.strip().lower()
    if norm == "sqlite":
        return True, "sqlite3 (built-in)"
    if norm == "postgresql":
        try:
            driver_name, _ = _import_postgres_driver()
            return True, f"{driver_name} installed"
        except RuntimeError as exc:
            return False, str(exc)
    if norm == "mariadb":
        try:
            driver_name, _ = _import_mariadb_driver()
            return True, f"{driver_name} installed"
        except RuntimeError as exc:
            return False, str(exc)
    return False, f"Unsupported database engine '{engine}'."


class _RemoteSQLAuditRepository(AbstractAuditRepository):
    """Shared DB-API %s-parameterized repository logic for PostgreSQL and MariaDB."""

    engine_name: str = ""

    def __init__(
        self,
        host: str,
        port: int,
        name: str,
        user: str,
        password_env: str,
        ssl_mode: str = "prefer",
        connect_timeout_seconds: int = 10,
    ) -> None:
        self._host = host
        self._port = port
        self._name = name
        self._user = user
        self._password_env = password_env or "RUNNER_DB_PASSWORD"
        self._ssl_mode = ssl_mode or "prefer"
        self._connect_timeout_seconds = max(2, int(connect_timeout_seconds))
        self._lock = threading.RLock()

    @abstractmethod
    def _open_connection(self) -> Any:
        """Open a DB-API 2.0 connection to the remote vendor."""

    @contextlib.contextmanager
    def _session(self) -> Iterator[Any]:
        conn = self._open_connection()
        try:
            yield conn
            conn.commit()
        except Exception:
            with contextlib.suppress(Exception):
                conn.rollback()
            raise
        finally:
            with contextlib.suppress(Exception):
                conn.close()

    @staticmethod
    def _fetchall_dicts(cur: Any) -> list[dict[str, Any]]:
        cols = [desc[0] for desc in (cur.description or [])]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    @staticmethod
    def _fetchone_dict(cur: Any) -> dict[str, Any] | None:
        cols = [desc[0] for desc in (cur.description or [])]
        row = cur.fetchone()
        return dict(zip(cols, row)) if row is not None else None

    def _safe_dsn_label(self) -> str:
        return f"{self.engine_name}://{self._user}@{self._host}:{self._port}/{self._name}"

    def create_execution(self, record: ExecutionRecord) -> None:
        sql = """
        INSERT INTO pipeline_executions (
            id, status, event_name, object_kind, project_name, project_namespace,
            git_ssh_url, branch_name, tag_name, commit_sha, commit_title, commit_message,
            triggered_by_name, triggered_by_username, triggered_by_email,
            mr_iid, mr_title, mr_source_branch, mr_target_branch,
            changed_files_json, commits_json, variables_json, steps_json,
            pipeline_config_source, temp_workspace_path, cleanup_verified,
            clone_duration_ms, total_duration_ms, error_message, raw_payload_json,
            config_snapshot_json, rerun_of_id, repository_id,
            created_at, started_at, finished_at
        ) VALUES (
            %s, %s, %s, %s, %s, %s,
            %s, %s, %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s, %s,
            %s, %s, %s,
            %s, %s, %s
        )
        """
        params = (
            record.id,
            record.status.value,
            record.event_name,
            record.object_kind,
            record.project_name,
            record.project_namespace,
            record.git_ssh_url,
            record.branch_name,
            record.tag_name,
            record.commit_sha,
            record.commit_title,
            record.commit_message,
            record.triggered_by_name,
            record.triggered_by_username,
            record.triggered_by_email,
            record.mr_iid,
            record.mr_title,
            record.mr_source_branch,
            record.mr_target_branch,
            json.dumps(record.changed_files),
            json.dumps(record.commits),
            json.dumps(record.variables),
            json.dumps(record.steps),
            record.pipeline_config_source,
            record.temp_workspace_path,
            1 if record.cleanup_verified else 0,
            record.clone_duration_ms,
            record.total_duration_ms,
            record.error_message,
            json.dumps(record.raw_payload),
            json.dumps(record.config_snapshot),
            record.rerun_of_id,
            record.repository_id,
            record.created_at,
            record.started_at,
            record.finished_at,
        )
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)

    def update_execution(self, record: ExecutionRecord) -> None:
        sql = """
        UPDATE pipeline_executions SET
            status = %s,
            changed_files_json = %s,
            commits_json = %s,
            variables_json = %s,
            steps_json = %s,
            pipeline_config_source = %s,
            temp_workspace_path = %s,
            cleanup_verified = %s,
            clone_duration_ms = %s,
            total_duration_ms = %s,
            error_message = %s,
            config_snapshot_json = %s,
            started_at = %s,
            finished_at = %s
        WHERE id = %s
        """
        params = (
            record.status.value,
            json.dumps(record.changed_files),
            json.dumps(record.commits),
            json.dumps(record.variables),
            json.dumps(record.steps),
            record.pipeline_config_source,
            record.temp_workspace_path,
            1 if record.cleanup_verified else 0,
            record.clone_duration_ms,
            record.total_duration_ms,
            record.error_message,
            json.dumps(record.config_snapshot),
            record.started_at,
            record.finished_at,
            record.id,
        )
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)

    def get_execution(self, execution_id: str) -> ExecutionRecord | None:
        sql = "SELECT * FROM pipeline_executions WHERE id = %s"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (execution_id,))
            row = self._fetchone_dict(cur)
        return self._row_to_record(row) if row else None

    def list_executions(
        self,
        status: str = "all",
        event_kind: str = "all",
        search: str = "",
        limit: int = 50,
        offset: int = 0,
        repository_id: str = "",
        allowed_repository_ids: list[str] | None = None,
    ) -> list[ExecutionRecord]:
        if allowed_repository_ids is not None and len(allowed_repository_ids) == 0:
            return []

        clauses: list[str] = []
        params: list[Any] = []

        if repository_id.strip():
            clauses.append("repository_id = %s")
            params.append(repository_id.strip())

        if allowed_repository_ids is not None:
            placeholders = ", ".join("%s" for _ in allowed_repository_ids)
            clauses.append(f"repository_id IN ({placeholders})")
            params.extend(allowed_repository_ids)

        norm_status = status.strip().lower()
        if norm_status and norm_status != "all":
            clauses.append("status = %s")
            params.append(norm_status)

        norm_event = event_kind.strip().lower()
        if norm_event and norm_event != "all":
            clauses.append("object_kind = %s")
            params.append(norm_event)

        norm_search = search.strip()
        if norm_search:
            like = f"%{norm_search}%"
            clauses.append(
                "(LOWER(id) LIKE LOWER(%s) OR LOWER(project_name) LIKE LOWER(%s) "
                "OR LOWER(branch_name) LIKE LOWER(%s) OR LOWER(tag_name) LIKE LOWER(%s) "
                "OR LOWER(commit_title) LIKE LOWER(%s) OR LOWER(commit_sha) LIKE LOWER(%s) "
                "OR LOWER(triggered_by_name) LIKE LOWER(%s) OR LOWER(triggered_by_username) LIKE LOWER(%s) "
                "OR LOWER(changed_files_json) LIKE LOWER(%s) OR LOWER(mr_title) LIKE LOWER(%s))"
            )
            params.extend([like] * 10)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
        SELECT * FROM pipeline_executions
        {where_sql}
        ORDER BY created_at DESC, id DESC
        LIMIT %s OFFSET %s
        """
        params.extend([limit, offset])

        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)
            rows = self._fetchall_dicts(cur)

        return [self._row_to_record(row) for row in rows]

    def get_summary_stats(
        self,
        repository_id: str = "",
        allowed_repository_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        if allowed_repository_ids is not None and len(allowed_repository_ids) == 0:
            return {"total": 0, "succeeded": 0, "failed": 0, "active": 0, "avg_duration_ms": 0}

        clauses: list[str] = []
        params: list[Any] = []
        if repository_id.strip():
            clauses.append("repository_id = %s")
            params.append(repository_id.strip())
        if allowed_repository_ids is not None:
            placeholders = ", ".join("%s" for _ in allowed_repository_ids)
            clauses.append(f"repository_id IN ({placeholders})")
            params.extend(allowed_repository_ids)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        sql = f"""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END) AS succeeded,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
            SUM(CASE WHEN status IN ('queued', 'cloning', 'running') THEN 1 ELSE 0 END) AS active,
            AVG(CASE WHEN total_duration_ms > 0 THEN total_duration_ms END) AS avg_duration_ms
        FROM pipeline_executions
        {where_sql}
        """
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, params)
            row = self._fetchone_dict(cur)

        total = int(row["total"] or 0) if row else 0
        succeeded = int(row["succeeded"] or 0) if row else 0
        failed = int(row["failed"] or 0) if row else 0
        active = int(row["active"] or 0) if row else 0
        avg_ms = round(float(row["avg_duration_ms"])) if row and row["avg_duration_ms"] is not None else 0
        return {
            "total": total,
            "succeeded": succeeded,
            "failed": failed,
            "active": active,
            "avg_duration_ms": avg_ms,
        }

    def switch_database(self, new_db_path: Path) -> None:
        raise ValueError("SQLite file switching is only valid when engine is set to 'sqlite'.")

    def list_local_users(self) -> list[LocalUserRecord]:
        sql = "SELECT * FROM local_users ORDER BY LOWER(username) ASC"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql)
            rows = self._fetchall_dicts(cur)
        return [self._row_to_local_user(row) for row in rows]

    def get_local_user(self, username: str) -> LocalUserRecord | None:
        sql = "SELECT * FROM local_users WHERE LOWER(username) = LOWER(%s)"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (username.strip(),))
            row = self._fetchone_dict(cur)
        return self._row_to_local_user(row) if row else None

    def create_local_user(
        self,
        username: str,
        display_name: str,
        email: str,
        role: str,
        password_hash: str,
    ) -> LocalUserRecord:
        now = ExecutionRecord.utc_now_iso()
        sql = """
        INSERT INTO local_users (
            username, display_name, email, role, password_hash, is_active, created_at, updated_at
        ) VALUES (%s, %s, %s, %s, %s, 1, %s, %s)
        """
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (username, display_name, email, role, password_hash, now, now))
        return LocalUserRecord(
            username=username,
            display_name=display_name,
            email=email,
            role=role,
            password_hash=password_hash,
            is_active=True,
            created_at=now,
            updated_at=now,
        )

    def update_local_user_password(self, username: str, password_hash: str) -> bool:
        now = ExecutionRecord.utc_now_iso()
        sql = "UPDATE local_users SET password_hash = %s, updated_at = %s WHERE LOWER(username) = LOWER(%s)"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (password_hash, now, username.strip()))
            return cur.rowcount > 0

    def update_local_user(
        self,
        username: str,
        display_name: str,
        email: str,
        role: str,
        is_active: bool | None = None,
    ) -> bool:
        now = ExecutionRecord.utc_now_iso()
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            if is_active is None:
                sql = """
                UPDATE local_users
                SET display_name = %s, email = %s, role = %s, updated_at = %s
                WHERE LOWER(username) = LOWER(%s)
                """
                cur.execute(sql, (display_name, email, role, now, username.strip()))
            else:
                sql = """
                UPDATE local_users
                SET display_name = %s, email = %s, role = %s, is_active = %s, updated_at = %s
                WHERE LOWER(username) = LOWER(%s)
                """
                cur.execute(sql, (display_name, email, role, 1 if is_active else 0, now, username.strip()))
            return cur.rowcount > 0

    def set_local_user_active(self, username: str, is_active: bool) -> bool:
        now = ExecutionRecord.utc_now_iso()
        sql = "UPDATE local_users SET is_active = %s, updated_at = %s WHERE LOWER(username) = LOWER(%s)"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (1 if is_active else 0, now, username.strip()))
            return cur.rowcount > 0

    def delete_local_user(self, username: str) -> bool:
        cleaned = username.strip()
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM repository_users WHERE LOWER(username) = LOWER(%s)", (cleaned,))
            cur.execute("DELETE FROM local_users WHERE LOWER(username) = LOWER(%s)", (cleaned,))
            return cur.rowcount > 0

    def has_any_local_user(self) -> bool:
        sql = "SELECT COUNT(*) AS cnt FROM local_users WHERE is_active = 1"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql)
            row = self._fetchone_dict(cur)
        return bool(row and int(row["cnt"]) > 0)

    def list_managed_repositories(self, username_filter: str | None = None) -> list[ManagedRepository]:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            if username_filter is not None:
                sql = """
                SELECT r.* FROM managed_repositories r
                INNER JOIN repository_users ru ON ru.repository_id = r.id
                WHERE LOWER(ru.username) = LOWER(%s)
                ORDER BY LOWER(r.name) ASC, r.created_at DESC
                """
                cur.execute(sql, (username_filter.strip(),))
            else:
                sql = "SELECT * FROM managed_repositories ORDER BY LOWER(name) ASC, created_at DESC"
                cur.execute(sql)
            rows = self._fetchall_dicts(cur)
        return [SQLiteAuditRepository._row_to_managed_repo(row) for row in rows]

    def get_managed_repository(self, repo_id: str) -> ManagedRepository | None:
        sql = "SELECT * FROM managed_repositories WHERE id = %s"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (repo_id.strip(),))
            row = self._fetchone_dict(cur)
        return SQLiteAuditRepository._row_to_managed_repo(row) if row else None

    def get_managed_repository_by_slug(self, slug: str) -> ManagedRepository | None:
        sql = "SELECT * FROM managed_repositories WHERE LOWER(slug) = LOWER(%s)"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (slug.strip(),))
            row = self._fetchone_dict(cur)
        return SQLiteAuditRepository._row_to_managed_repo(row) if row else None

    def find_managed_repository_for_webhook(self, namespace: str, git_url: str) -> ManagedRepository | None:
        clean_ns = namespace.strip().lower()
        clean_url = _normalize_git_url_for_match(git_url)
        repos = self.list_managed_repositories()
        for repo in repos:
            if not repo.is_active:
                continue
            if clean_url and _normalize_git_url_for_match(repo.git_url) == clean_url:
                return repo
        for repo in repos:
            if not repo.is_active:
                continue
            if clean_ns and repo.namespace.strip().lower() == clean_ns:
                return repo
        return None

    def create_managed_repository(self, repo: ManagedRepository) -> ManagedRepository:
        now = ExecutionRecord.utc_now_iso()
        repo.created_at = repo.created_at or now
        repo.updated_at = repo.updated_at or now
        if not repo.is_active:
            repo.is_default = False
        sql = """
        INSERT INTO managed_repositories (
            id, slug, name, namespace, description, git_url, default_branch, is_active, is_default,
            webhook_secret, allowed_events_json, allowed_repo_hosts_json, config_overrides_json,
            created_at, updated_at
        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        """
        params = (
            repo.id,
            repo.slug,
            repo.name,
            repo.namespace,
            repo.description,
            repo.git_url,
            repo.default_branch,
            1 if repo.is_active else 0,
            1 if repo.is_default else 0,
            repo.webhook_secret,
            json.dumps(repo.allowed_events),
            json.dumps(repo.allowed_repo_hosts),
            json.dumps(repo.config_overrides),
            repo.created_at,
            repo.updated_at,
        )
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            if repo.is_default:
                cur.execute("UPDATE managed_repositories SET is_default = 0")
            cur.execute(sql, params)
        return repo

    def update_managed_repository(self, repo: ManagedRepository) -> bool:
        repo.updated_at = ExecutionRecord.utc_now_iso()
        if not repo.is_active:
            repo.is_default = False
        sql = """
        UPDATE managed_repositories SET
            slug = %s, name = %s, namespace = %s, description = %s, git_url = %s,
            default_branch = %s, is_active = %s, is_default = %s, webhook_secret = %s,
            allowed_events_json = %s, allowed_repo_hosts_json = %s, config_overrides_json = %s,
            updated_at = %s
        WHERE id = %s
        """
        params = (
            repo.slug,
            repo.name,
            repo.namespace,
            repo.description,
            repo.git_url,
            repo.default_branch,
            1 if repo.is_active else 0,
            1 if repo.is_default else 0,
            repo.webhook_secret,
            json.dumps(repo.allowed_events),
            json.dumps(repo.allowed_repo_hosts),
            json.dumps(repo.config_overrides),
            repo.updated_at,
            repo.id,
        )
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            if repo.is_default:
                cur.execute("UPDATE managed_repositories SET is_default = 0 WHERE id != %s", (repo.id,))
            cur.execute(sql, params)
            return cur.rowcount > 0

    def delete_managed_repository(self, repo_id: str) -> bool:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute("DELETE FROM repository_users WHERE repository_id = %s", (repo_id,))
            cur.execute("DELETE FROM pipeline_variables WHERE repository_id = %s", (repo_id,))
            cur.execute("DELETE FROM managed_repositories WHERE id = %s", (repo_id,))
            return cur.rowcount > 0

    def get_default_managed_repository(self, username_filter: str | None = None) -> ManagedRepository | None:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            if username_filter is not None:
                sql = """
                SELECT r.* FROM managed_repositories r
                INNER JOIN repository_users ru ON ru.repository_id = r.id
                WHERE r.is_default = 1 AND r.is_active = 1 AND LOWER(ru.username) = LOWER(%s)
                LIMIT 1
                """
                cur.execute(sql, (username_filter.strip(),))
            else:
                sql = "SELECT * FROM managed_repositories WHERE is_default = 1 AND is_active = 1 LIMIT 1"
                cur.execute(sql)
            row = self._fetchone_dict(cur)
        return SQLiteAuditRepository._row_to_managed_repo(row) if row else None

    def set_default_managed_repository(self, repo_id: str | None) -> bool:
        now = ExecutionRecord.utc_now_iso()
        clean_id = (repo_id or "").strip()
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            if not clean_id:
                cur.execute("UPDATE managed_repositories SET is_default = 0")
                return True
            cur.execute("SELECT id FROM managed_repositories WHERE id = %s", (clean_id,))
            if not self._fetchone_dict(cur):
                return False
            cur.execute("UPDATE managed_repositories SET is_default = 0")
            cur.execute(
                "UPDATE managed_repositories SET is_default = 1, updated_at = %s WHERE id = %s",
                (now, clean_id),
            )
            return cur.rowcount > 0

    def list_repository_users(self, repository_id: str) -> list[RepositoryUserAccess]:
        sql = "SELECT * FROM repository_users WHERE repository_id = %s ORDER BY LOWER(username) ASC"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (repository_id,))
            rows = self._fetchall_dicts(cur)
        return [SQLiteAuditRepository._row_to_repo_user(row) for row in rows]

    def get_user_repository_memberships(self, username: str) -> list[RepositoryUserAccess]:
        sql = "SELECT * FROM repository_users WHERE LOWER(username) = LOWER(%s) ORDER BY repository_id ASC"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (username.strip(),))
            rows = self._fetchall_dicts(cur)
        return [SQLiteAuditRepository._row_to_repo_user(row) for row in rows]

    def upsert_repository_user(self, access: RepositoryUserAccess) -> None:
        now = ExecutionRecord.utc_now_iso()
        access.created_at = access.created_at or now
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(
                "DELETE FROM repository_users WHERE repository_id = %s AND LOWER(username) = LOWER(%s)",
                (access.repository_id, access.username),
            )
            cur.execute(
                """
                INSERT INTO repository_users (repository_id, username, role, added_by, created_at)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (access.repository_id, access.username, access.role, access.added_by, access.created_at),
            )

    def remove_repository_user(self, repository_id: str, username: str) -> bool:
        sql = "DELETE FROM repository_users WHERE repository_id = %s AND LOWER(username) = LOWER(%s)"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (repository_id, username.strip()))
            return cur.rowcount > 0

    def get_repository_execution_counts(self) -> dict[str, dict[str, Any]]:
        sql = """
        SELECT
            repository_id,
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'succeeded' THEN 1 ELSE 0 END) AS succeeded,
            SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) AS failed,
            MAX(created_at) AS last_run_at
        FROM pipeline_executions
        WHERE repository_id != ''
        GROUP BY repository_id
        """
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql)
            rows = self._fetchall_dicts(cur)
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            out[str(row["repository_id"])] = {
                "total": int(row["total"] or 0),
                "succeeded": int(row["succeeded"] or 0),
                "failed": int(row["failed"] or 0),
                "last_run_at": str(row["last_run_at"] or ""),
            }
        return out

    def list_pipeline_variables(self, repository_id: str = "") -> list[PipelineVariableRecord]:
        sql = "SELECT * FROM pipeline_variables WHERE repository_id = %s ORDER BY LOWER(name) ASC"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (repository_id,))
            rows = self._fetchall_dicts(cur)
        return [SQLiteAuditRepository._row_to_pipeline_variable(row) for row in rows]

    def get_pipeline_variable(self, repository_id: str, name: str) -> PipelineVariableRecord | None:
        sql = "SELECT * FROM pipeline_variables WHERE repository_id = %s AND name = %s"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (repository_id, name))
            row = self._fetchone_dict(cur)
        return SQLiteAuditRepository._row_to_pipeline_variable(row) if row else None

    def upsert_pipeline_variable(self, var: PipelineVariableRecord) -> None:
        now = ExecutionRecord.utc_now_iso()
        var.created_at = var.created_at or now
        var.updated_at = var.updated_at or now
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(
                "SELECT id FROM pipeline_variables WHERE repository_id = %s AND name = %s",
                (var.repository_id, var.name),
            )
            existing = self._fetchone_dict(cur)
            if existing:
                cur.execute(
                    """
                    UPDATE pipeline_variables
                    SET value = %s, is_secret = %s, description = %s, updated_by = %s, updated_at = %s
                    WHERE id = %s
                    """,
                    (
                        var.value,
                        1 if var.is_secret else 0,
                        var.description,
                        var.updated_by,
                        var.updated_at,
                        str(existing["id"]),
                    ),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO pipeline_variables (
                        id, repository_id, name, value, is_secret, description, updated_by, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        var.id,
                        var.repository_id,
                        var.name,
                        var.value,
                        1 if var.is_secret else 0,
                        var.description,
                        var.updated_by,
                        var.created_at,
                        var.updated_at,
                    ),
                )

    def delete_pipeline_variable(self, repository_id: str, name: str) -> bool:
        sql = "DELETE FROM pipeline_variables WHERE repository_id = %s AND name = %s"
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (repository_id, name))
            return cur.rowcount > 0

    @staticmethod
    def _row_to_local_user(row: dict[str, Any]) -> LocalUserRecord:
        return LocalUserRecord(
            username=str(row["username"]),
            display_name=str(row.get("display_name") or row["username"]),
            email=str(row.get("email") or ""),
            role=str(row.get("role") or "operator"),
            password_hash=str(row["password_hash"]),
            is_active=bool(row["is_active"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def _row_to_record(row: dict[str, Any]) -> ExecutionRecord:
        return ExecutionRecord(
            id=str(row["id"]),
            status=ExecutionStatus(str(row["status"])),
            event_name=str(row["event_name"]),
            object_kind=str(row["object_kind"]),
            project_name=str(row["project_name"]),
            project_namespace=str(row["project_namespace"]),
            git_ssh_url=str(row["git_ssh_url"]),
            branch_name=str(row["branch_name"]),
            tag_name=str(row["tag_name"]),
            commit_sha=str(row["commit_sha"]),
            commit_title=str(row["commit_title"]),
            commit_message=str(row["commit_message"]),
            triggered_by_name=str(row["triggered_by_name"]),
            triggered_by_username=str(row["triggered_by_username"]),
            triggered_by_email=str(row["triggered_by_email"]),
            mr_iid=row.get("mr_iid"),
            mr_title=str(row.get("mr_title") or ""),
            mr_source_branch=str(row.get("mr_source_branch") or ""),
            mr_target_branch=str(row.get("mr_target_branch") or ""),
            changed_files=json.loads(row.get("changed_files_json") or "[]"),
            commits=json.loads(row.get("commits_json") or "[]"),
            variables=json.loads(row.get("variables_json") or "{}"),
            steps=json.loads(row.get("steps_json") or "[]"),
            pipeline_config_source=str(row.get("pipeline_config_source") or ""),
            temp_workspace_path=str(row.get("temp_workspace_path") or ""),
            cleanup_verified=bool(row.get("cleanup_verified")),
            clone_duration_ms=int(row.get("clone_duration_ms") or 0),
            total_duration_ms=int(row.get("total_duration_ms") or 0),
            error_message=str(row.get("error_message") or ""),
            raw_payload=json.loads(row.get("raw_payload_json") or "{}"),
            created_at=str(row["created_at"]),
            started_at=row.get("started_at"),
            finished_at=row.get("finished_at"),
            config_snapshot=json.loads(row.get("config_snapshot_json") or "{}"),
            rerun_of_id=str(row.get("rerun_of_id") or ""),
            repository_id=str(row.get("repository_id") or ""),
        )


class PostgreSQLAuditRepository(_RemoteSQLAuditRepository):
    """Thread-safe PostgreSQL audit repository using psycopg / psycopg2."""

    engine_name = "postgresql"

    def _open_connection(self) -> Any:
        _, pg = _import_postgres_driver()
        password = os.environ.get(self._password_env, "")
        return pg.connect(
            host=self._host,
            port=self._port,
            dbname=self._name,
            user=self._user,
            password=password,
            sslmode=self._ssl_mode,
            connect_timeout=self._connect_timeout_seconds,
        )

    def initialize(self) -> None:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            for stmt in POSTGRES_STATEMENTS:
                cur.execute(stmt)
            cur.execute("SELECT COUNT(*) AS cnt FROM local_users")
            cnt_row = self._fetchone_dict(cur)
            if cnt_row and int(cnt_row["cnt"]) == 0:
                cur.execute("SELECT value FROM auth_settings WHERE key = %s", ("local_admin_hash",))
                hash_row = self._fetchone_dict(cur)
                cur.execute("SELECT value FROM auth_settings WHERE key = %s", ("local_admin_username",))
                name_row = self._fetchone_dict(cur)
                if hash_row and hash_row.get("value"):
                    admin_name = str(name_row["value"]) if name_row and name_row.get("value") else "admin"
                    now = ExecutionRecord.utc_now_iso()
                    cur.execute(
                        """
                        INSERT INTO local_users (
                            username, display_name, email, role, password_hash, is_active, created_at, updated_at
                        ) VALUES (%s, %s, '', 'admin', %s, 1, %s, %s)
                        """,
                        (admin_name, admin_name, str(hash_row["value"]), now, now),
                    )

    def get_auth_setting(self, key: str) -> str | None:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute("SELECT value FROM auth_settings WHERE key = %s", (key,))
            row = self._fetchone_dict(cur)
        return str(row["value"]) if row else None

    def set_auth_setting(self, key: str, value: str) -> None:
        now = ExecutionRecord.utc_now_iso()
        sql = """
        INSERT INTO auth_settings (key, value, updated_at)
        VALUES (%s, %s, %s)
        ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
        """
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (key, value, now))

    def get_database_info(self) -> dict[str, Any]:
        size_bytes = 0
        row_count = 0
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) AS cnt FROM pipeline_executions")
            cnt_row = self._fetchone_dict(cur)
            row_count = int(cnt_row["cnt"]) if cnt_row else 0
            cur.execute("SELECT pg_database_size(current_database()) AS db_size")
            size_row = self._fetchone_dict(cur)
            size_bytes = int(size_row["db_size"] or 0) if size_row else 0

        return {
            "engine": "postgresql",
            "path": self._safe_dsn_label(),
            "exists": True,
            "size_bytes": size_bytes,
            "size_human": _format_bytes(size_bytes),
            "row_count": row_count,
            "wal_mode": False,
        }


class MariaDBAuditRepository(_RemoteSQLAuditRepository):
    """Thread-safe MariaDB / MySQL audit repository using PyMySQL / mariadb."""

    engine_name = "mariadb"

    def _open_connection(self) -> Any:
        driver_name, mod = _import_mariadb_driver()
        password = os.environ.get(self._password_env, "")
        kwargs: dict[str, Any] = {
            "host": self._host,
            "port": self._port,
            "user": self._user,
            "password": password,
            "database": self._name,
            "connect_timeout": self._connect_timeout_seconds,
        }
        if driver_name == "pymysql":
            kwargs["charset"] = "utf8mb4"
            kwargs["autocommit"] = False
            if self._ssl_mode in {"require", "verify-ca", "verify-full"}:
                kwargs["ssl"] = {"check_hostname": self._ssl_mode == "verify-full"}
        elif driver_name == "mariadb":
            kwargs["autocommit"] = False
            if self._ssl_mode in {"require", "verify-ca", "verify-full"}:
                kwargs["ssl"] = True
        return mod.connect(**kwargs)

    def initialize(self) -> None:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            for stmt in MARIADB_STATEMENTS:
                cur.execute(stmt)

            for idx_name, idx_sql in MARIADB_INDEXES:
                cur.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM information_schema.STATISTICS
                    WHERE table_schema = DATABASE() AND table_name = 'pipeline_executions' AND index_name = %s
                    """,
                    (idx_name,),
                )
                idx_row = self._fetchone_dict(cur)
                if not idx_row or int(idx_row["cnt"]) == 0:
                    cur.execute(idx_sql)

            for col_name, alter_sql in (
                (
                    "config_snapshot_json",
                    "ALTER TABLE pipeline_executions ADD COLUMN config_snapshot_json LONGTEXT NOT NULL",
                ),
                (
                    "rerun_of_id",
                    "ALTER TABLE pipeline_executions ADD COLUMN rerun_of_id VARCHAR(64) NOT NULL DEFAULT ''",
                ),
                (
                    "repository_id",
                    "ALTER TABLE pipeline_executions ADD COLUMN repository_id VARCHAR(64) NOT NULL DEFAULT ''",
                ),
            ):
                cur.execute(
                    """
                    SELECT COUNT(*) AS cnt FROM information_schema.COLUMNS
                    WHERE table_schema = DATABASE() AND table_name = 'pipeline_executions' AND column_name = %s
                    """,
                    (col_name,),
                )
                col_row = self._fetchone_dict(cur)
                if not col_row or int(col_row["cnt"]) == 0:
                    cur.execute(alter_sql)

            cur.execute(
                """
                SELECT COUNT(*) AS cnt FROM information_schema.COLUMNS
                WHERE table_schema = DATABASE() AND table_name = 'managed_repositories' AND column_name = 'is_default'
                """
            )
            repo_col_row = self._fetchone_dict(cur)
            if not repo_col_row or int(repo_col_row["cnt"]) == 0:
                cur.execute(
                    "ALTER TABLE managed_repositories ADD COLUMN is_default TINYINT(1) NOT NULL DEFAULT 0"
                )

            cur.execute("SELECT COUNT(*) AS cnt FROM local_users")
            cnt_row = self._fetchone_dict(cur)
            if cnt_row and int(cnt_row["cnt"]) == 0:
                cur.execute("SELECT `value` FROM auth_settings WHERE `key` = %s", ("local_admin_hash",))
                hash_row = self._fetchone_dict(cur)
                cur.execute("SELECT `value` FROM auth_settings WHERE `key` = %s", ("local_admin_username",))
                name_row = self._fetchone_dict(cur)
                if hash_row and hash_row.get("value"):
                    admin_name = str(name_row["value"]) if name_row and name_row.get("value") else "admin"
                    now = ExecutionRecord.utc_now_iso()
                    cur.execute(
                        """
                        INSERT INTO local_users (
                            username, display_name, email, role, password_hash, is_active, created_at, updated_at
                        ) VALUES (%s, %s, '', 'admin', %s, 1, %s, %s)
                        """,
                        (admin_name, admin_name, str(hash_row["value"]), now, now),
                    )

    def get_auth_setting(self, key: str) -> str | None:
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute("SELECT `value` FROM auth_settings WHERE `key` = %s", (key,))
            row = self._fetchone_dict(cur)
        return str(row["value"]) if row else None

    def set_auth_setting(self, key: str, value: str) -> None:
        now = ExecutionRecord.utc_now_iso()
        sql = """
        INSERT INTO auth_settings (`key`, `value`, updated_at)
        VALUES (%s, %s, %s)
        ON DUPLICATE KEY UPDATE `value` = VALUES(`value`), updated_at = VALUES(updated_at)
        """
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute(sql, (key, value, now))

    def get_database_info(self) -> dict[str, Any]:
        size_bytes = 0
        row_count = 0
        with self._lock, self._session() as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) AS cnt FROM pipeline_executions")
            cnt_row = self._fetchone_dict(cur)
            row_count = int(cnt_row["cnt"]) if cnt_row else 0
            cur.execute(
                """
                SELECT COALESCE(SUM(data_length + index_length), 0) AS db_size
                FROM information_schema.TABLES WHERE table_schema = DATABASE()
                """
            )
            size_row = self._fetchone_dict(cur)
            size_bytes = int(size_row["db_size"] or 0) if size_row else 0

        return {
            "engine": "mariadb",
            "path": self._safe_dsn_label(),
            "exists": True,
            "size_bytes": size_bytes,
            "size_human": _format_bytes(size_bytes),
            "row_count": row_count,
            "wal_mode": False,
        }


def create_repository(config: AppConfig) -> AbstractAuditRepository:
    """Factory that builds and initializes the configured audit database backend."""
    engine = config.database.engine.strip().lower()
    if engine == "sqlite":
        db_path = config.resolve_path(config.database.sqlite_path)
        repo: AbstractAuditRepository = SQLiteAuditRepository(db_path=db_path, wal_mode=config.database.wal_mode)
    elif engine == "postgresql":
        repo = PostgreSQLAuditRepository(
            host=config.database.host,
            port=config.database.port,
            name=config.database.name,
            user=config.database.user,
            password_env=config.database.password_env,
            ssl_mode=config.database.ssl_mode,
            connect_timeout_seconds=config.database.connect_timeout_seconds,
        )
    elif engine == "mariadb":
        repo = MariaDBAuditRepository(
            host=config.database.host,
            port=config.database.port,
            name=config.database.name,
            user=config.database.user,
            password_env=config.database.password_env,
            ssl_mode=config.database.ssl_mode,
            connect_timeout_seconds=config.database.connect_timeout_seconds,
        )
    else:
        raise ValueError(f"Unsupported database engine '{engine}'. Supported: sqlite, postgresql, mariadb.")

    repo.initialize()
    return repo


def test_database_connection(config: AppConfig) -> tuple[bool, str]:
    """Verify driver availability, connectivity, and schema readiness for the given DatabaseConfig."""
    engine = config.database.engine.strip().lower()
    try:
        if engine == "sqlite":
            resolved = config.validate_database_path(config.database.sqlite_path)
            repo = SQLiteAuditRepository(db_path=resolved, wal_mode=config.database.wal_mode)
            repo.initialize()
            info = repo.get_database_info()
            return True, f"SQLite connection verified at {config.database.sqlite_path} ({info['row_count']} runs)."

        if engine == "postgresql":
            repo_pg = PostgreSQLAuditRepository(
                host=config.database.host,
                port=config.database.port,
                name=config.database.name,
                user=config.database.user,
                password_env=config.database.password_env,
                ssl_mode=config.database.ssl_mode,
                connect_timeout_seconds=config.database.connect_timeout_seconds,
            )
            repo_pg.initialize()
            info = repo_pg.get_database_info()
            return True, f"PostgreSQL connection verified at {info['path']} ({info['row_count']} runs)."

        if engine == "mariadb":
            repo_maria = MariaDBAuditRepository(
                host=config.database.host,
                port=config.database.port,
                name=config.database.name,
                user=config.database.user,
                password_env=config.database.password_env,
                ssl_mode=config.database.ssl_mode,
                connect_timeout_seconds=config.database.connect_timeout_seconds,
            )
            repo_maria.initialize()
            info = repo_maria.get_database_info()
            return True, f"MariaDB connection verified at {info['path']} ({info['row_count']} runs)."

        return False, f"Unsupported database vendor '{engine}'."
    except Exception as exc:
        return False, f"Database connection failed: {exc}"


def _format_bytes(num: int) -> str:
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    return f"{num / (1024 * 1024):.2f} MB"


def _normalize_git_url_for_match(url: str) -> str:
    cleaned = (url or "").strip().lower().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if cleaned.startswith("file://"):
        cleaned = cleaned[len("file://") :]
    return cleaned

