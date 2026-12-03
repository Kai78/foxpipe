"""Tests for LDAP authentication, first-run local admin setup, CSRF protection, and editable config GUI."""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.auth import authenticate_ldap
from app.config import load_config
from app.main import create_app


def _extract_csrf(html_text: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert match, "Expected csrf_token hidden input in HTML form"
    return match.group(1)


def _write_test_config(tmp_path: Path, auth_enabled: bool = True) -> Path:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        f"""
server:
  host: "127.0.0.1"
  port: 8090
  app_title: "Test Runner"
webhook:
  secret_token: "secret"
  allowed_events: ["Push Hook"]
  enable_local_simulator: true
ssh:
  private_key_path: "keys/id_ed25519"
  known_hosts_path: "keys/known_hosts"
  strict_host_key_checking: "accept-new"
  clone_timeout_seconds: 30
  clone_depth: 10
pipeline:
  temp_base_dir: "{tmp_path}/workspaces"
  repo_config_filename: ".pipeline.yml"
  step_timeout_seconds: 30
  max_background_workers: 2
  secure_cleanup: true
database:
  engine: "sqlite"
  sqlite_path: "{tmp_path}/data/audit.db"
  allowed_dir: "{tmp_path}/data"
  wal_mode: true
logging:
  log_file: "{tmp_path}/logs/runner.log"
  level: "INFO"
  max_bytes: 1048576
  backup_count: 2
auth:
  enabled: {str(auth_enabled).lower()}
  session_max_age_seconds: 3600
  allow_local_fallback: true
  ldap:
    enabled: false
    server_uri: "ldap://ldap.example.internal:389"
    use_ssl: false
    start_tls: false
    auth_mode: "direct_bind"
    base_dn: "dc=example,dc=internal"
    user_dn_template: "uid={{username}},ou=people,dc=example,dc=internal"
    bind_dn: ""
    bind_password_env: "LDAP_BIND_PASSWORD"
    user_search_filter: "(uid={{username}})"
    allowed_group_dn: ""
    timeout_seconds: 5
""",
        encoding="utf-8",
    )
    return cfg_file


def test_login_setup_session_and_editable_config_gui(tmp_path: Path) -> None:
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        # Unauthenticated dashboard redirects to /login
        unauth_dash = client.get("/", follow_redirects=False)
        assert unauth_dash.status_code == 303
        assert unauth_dash.headers["location"].startswith("/login")

        # Unauthenticated API returns 401
        assert client.get("/api/executions").status_code == 401

        # First-run setup form renders and claims local admin
        login_page = client.get("/login")
        assert login_page.status_code == 200
        assert "Create Local Admin Passcode" in login_page.text
        assert 'id="login-theme-toggle"' in login_page.text
        assert "foxpipe_theme" in login_page.text
        csrf = _extract_csrf(login_page.text)

        setup_resp = client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )
        assert setup_resp.status_code == 303
        assert setup_resp.headers["location"] == "/"

        # Authenticated access to dashboard and config succeeds
        dash_resp = client.get("/")
        assert dash_resp.status_code == 200
        assert "opsadmin" in dash_resp.text
        assert 'id="theme-toggle-btn"' in dash_resp.text
        assert "foxpipe_theme" in dash_resp.text

        cfg_resp = client.get("/config")
        assert cfg_resp.status_code == 200
        cfg_csrf = _extract_csrf(cfg_resp.text)

        # Modify LDAP configuration via GUI
        ldap_save = client.post(
            "/config/ldap",
            data={
                "csrf_token": cfg_csrf,
                "auth_enabled": "on",
                "ldap_enabled": "on",
                "allow_local_fallback": "on",
                "server_uri": "ldaps://directory.corp.example:636",
                "auth_mode": "search_bind",
                "base_dn": "ou=users,dc=corp,dc=example",
                "user_dn_template": "uid={username},ou=users,dc=corp,dc=example",
                "bind_dn": "cn=svc-gitlab,ou=svc,dc=corp,dc=example",
                "bind_password_env": "LDAP_BIND_PASSWORD",
                "user_search_filter": "(sAMAccountName={username})",
                "allowed_group_dn": "cn=ci-admins,ou=groups,dc=corp,dc=example",
                "timeout_seconds": "15",
                "session_max_age_seconds": "7200",
                "use_ssl": "on",
            },
            follow_redirects=False,
        )
        assert ldap_save.status_code == 303
        assert "notice=" in ldap_save.headers["location"]

        # Reload config from YAML to verify persistence
        reloaded = load_config(cfg_file)
        assert reloaded.auth.ldap.enabled is True
        assert reloaded.auth.ldap.server_uri == "ldaps://directory.corp.example:636"
        assert reloaded.auth.ldap.auth_mode == "search_bind"
        assert reloaded.auth.ldap.use_ssl is True
        assert reloaded.auth.ldap.allowed_group_dn == "cn=ci-admins,ou=groups,dc=corp,dc=example"

        # Modify general runner settings via GUI
        gen_save = client.post(
            "/config/save",
            data={
                "csrf_token": cfg_csrf,
                "app_title": "Corp GitLab Runner",
                "allowed_events": "Push Hook, Merge Request Hook",
                "allowed_repo_hosts": "gitlab.corp.example",
                "enable_local_simulator": "on",
                "ssh_private_key_path": "keys/id_ed25519",
                "ssh_known_hosts_path": "keys/known_hosts",
                "strict_host_key_checking": "yes",
                "clone_timeout_seconds": "90",
                "clone_depth": "25",
                "temp_base_dir": str(tmp_path / "workspaces"),
                "repo_config_filename": ".pipeline.yml",
                "fallback_config_filenames": "pipeline.yml",
                "step_timeout_seconds": "180",
                "max_background_workers": "6",
                "secure_cleanup": "on",
                "default_scripts_lines": "Check :: echo ok",
                "log_file": "logs/runner.log",
                "log_level": "DEBUG",
                "wal_mode": "on",
            },
            follow_redirects=False,
        )
        assert gen_save.status_code == 303
        assert "notice=" in gen_save.headers["location"]
        reloaded2 = load_config(cfg_file)
        assert reloaded2.server.app_title == "Corp GitLab Runner"
        assert reloaded2.ssh.strict_host_key_checking == "yes"
        assert reloaded2.pipeline.max_background_workers == 6
        assert reloaded2.logging.level == "DEBUG"

        # Configure custom executable path for gitlab-ci-local and verify validation + rendering
        custom_gcl = tmp_path / "custom-gitlab-ci-local"
        custom_gcl.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        custom_gcl.chmod(0o755)

        gcl_save = client.post(
            "/config/save",
            data={
                "csrf_token": cfg_csrf,
                "active_section": "pipeline",
                "app_title": "Corp GitLab Runner",
                "ssh_private_key_path": "keys/id_ed25519",
                "ssh_known_hosts_path": "keys/known_hosts",
                "temp_base_dir": str(tmp_path / "workspaces"),
                "gitlab_ci_local_bin": str(custom_gcl),
                "pipeline_form_present": "1",
                "shell_isolation": "on",
                "discover_subdirectories": "on",
                "secure_cleanup": "on",
            },
            follow_redirects=False,
        )
        assert gcl_save.status_code == 303
        assert "notice=" in gcl_save.headers["location"]
        assert load_config(cfg_file).pipeline.gitlab_ci_local_bin == str(custom_gcl)

        pipe_cfg_html = client.get("/config?section=pipeline")
        assert pipe_cfg_html.status_code == 200
        assert f"Active (custom): {custom_gcl}" in pipe_cfg_html.text

        # Non-existent executable path is rejected cleanly
        bad_gcl = client.post(
            "/config/save",
            data={
                "csrf_token": cfg_csrf,
                "active_section": "pipeline",
                "app_title": "Corp GitLab Runner",
                "ssh_private_key_path": "keys/id_ed25519",
                "ssh_known_hosts_path": "keys/known_hosts",
                "temp_base_dir": str(tmp_path / "workspaces"),
                "gitlab_ci_local_bin": str(tmp_path / "does-not-exist-gcl"),
                "pipeline_form_present": "1",
            },
            follow_redirects=False,
        )
        assert bad_gcl.status_code == 303
        assert "error=" in bad_gcl.headers["location"]
        assert load_config(cfg_file).pipeline.gitlab_ci_local_bin == str(custom_gcl)

        # Sign out clears session
        logout_resp = client.post("/logout", data={"csrf_token": cfg_csrf}, follow_redirects=False)
        assert logout_resp.status_code == 303
        assert client.get("/", follow_redirects=False).status_code == 303


def test_ldap_authentication_direct_and_group_check(tmp_path: Path) -> None:
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    cfg = load_config(cfg_file)
    cfg.auth.ldap.enabled = True
    cfg.auth.ldap.allowed_group_dn = "cn=ci-users,ou=groups,dc=example,dc=internal"

    # Empty password rejected before touching LDAP
    empty_res = authenticate_ldap("alice", "", cfg)
    assert empty_res.success is False

    fake_entry = SimpleNamespace(
        entry_dn="uid=alice,ou=people,dc=example,dc=internal",
        displayName=SimpleNamespace(value="Alice Dev"),
        cn=SimpleNamespace(value="Alice Dev"),
        mail=SimpleNamespace(value="alice@example.internal"),
        memberOf=SimpleNamespace(values=["cn=ci-users,ou=groups,dc=example,dc=internal"]),
    )

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            self.user = kwargs.get("user", "")
            self.entries = [fake_entry]

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def open(self):
            return True

        def start_tls(self):
            return True

        def bind(self):
            return True

        def search(self, **kwargs):
            return True

    with patch("app.auth.Server"), patch("app.auth.Connection", FakeConnection):
        res = authenticate_ldap("alice", "valid-ldap-password", cfg)
        assert res.success is True
        assert res.user is not None
        assert res.user.display_name == "Alice Dev"
        assert res.user.email == "alice@example.internal"
        assert res.user.auth_source == "ldap"

        # Missing required group fails
        cfg.auth.ldap.allowed_group_dn = "cn=admins,ou=groups,dc=example,dc=internal"
        denied = authenticate_ldap("alice", "valid-ldap-password", cfg)
        assert denied.success is False


def test_branding_logo_and_customization(tmp_path: Path) -> None:
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        # Default logo image appears on /login and is served cleanly
        login_page = client.get("/login")
        assert login_page.status_code == 200
        assert "/static/img/default_logo.png" in login_page.text
        assert 'width="128"' in login_page.text
        assert "foxpipe" in login_page.text
        assert client.get("/static/img/default_logo.png").status_code == 200
        csrf = _extract_csrf(login_page.text)

        setup_resp = client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )
        assert setup_resp.status_code == 303

        # Default logo image appears in left sidebar only (56px); mobile top header omits brand logo
        dash_resp = client.get("/")
        assert dash_resp.status_code == 200
        assert "/static/img/default_logo.png" in dash_resp.text
        assert 'width="56"' in dash_resp.text
        assert 'class="lg:hidden flex items-center gap-2.5 shrink-0' not in dash_resp.text
        assert "Audit Storage" not in dash_resp.text
        assert "Workspace" in dash_resp.text
        assert "Diagnostics" in dash_resp.text
        assert "System" in dash_resp.text

        cfg_resp = client.get("/config")
        assert cfg_resp.status_code == 200
        cfg_csrf = _extract_csrf(cfg_resp.text)

        # Reject SVG uploads for security
        svg_resp = client.post(
            "/config/branding",
            data={
                "csrf_token": cfg_csrf,
                "brand_name": "Acme CI",
                "login_subtitle": "Internal Runner",
                "logo_url": "",
            },
            files={"logo_file": ("bad.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>", "image/svg+xml")},
            follow_redirects=False,
        )
        assert svg_resp.status_code == 303
        assert "error=" in svg_resp.headers["location"]

        # Reject javascript: logo URLs
        bad_url_resp = client.post(
            "/config/branding",
            data={
                "csrf_token": cfg_csrf,
                "brand_name": "Acme CI",
                "login_subtitle": "Internal Runner",
                "logo_url": "javascript:alert(1)",
            },
            follow_redirects=False,
        )
        assert bad_url_resp.status_code == 303
        assert "error=" in bad_url_resp.headers["location"]

        # Valid 1x1 PNG upload succeeds and persists
        valid_png = (
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
            b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00\x05\x00\x01"
            b"\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
        )
        upload_resp = client.post(
            "/config/branding",
            data={
                "csrf_token": cfg_csrf,
                "brand_name": "Acme Corp CI",
                "login_subtitle": "Engineering Release Pipelines",
                "logo_url": "",
            },
            files={"logo_file": ("acme.png", valid_png, "image/png")},
            follow_redirects=False,
        )
        assert upload_resp.status_code == 303
        assert "notice=" in upload_resp.headers["location"]

        reloaded = load_config(cfg_file)
        assert reloaded.branding.brand_name == "Acme Corp CI"
        assert reloaded.branding.login_subtitle == "Engineering Release Pipelines"
        assert reloaded.branding.logo_path.startswith("/static/branding/brand_")

        # Custom logo renders on dashboard and is served via /static/branding/
        dash_custom = client.get("/")
        assert dash_custom.status_code == 200
        assert "Acme Corp CI" in dash_custom.text
        assert reloaded.branding.logo_path in dash_custom.text
        assert client.get(reloaded.branding.logo_path).status_code == 200

        # Reset logo clears uploaded file and restores default SVG mark
        reset_resp = client.post(
            "/config/branding",
            data={
                "csrf_token": cfg_csrf,
                "brand_name": "Acme Corp CI",
                "login_subtitle": "Engineering Release Pipelines",
                "logo_url": reloaded.branding.logo_path,
                "reset_logo": "on",
            },
            follow_redirects=False,
        )
        assert reset_resp.status_code == 303
        assert "notice=" in reset_resp.headers["location"]

        reloaded_reset = load_config(cfg_file)
        assert reloaded_reset.branding.logo_path == ""


def test_local_users_security_and_tree_config(tmp_path: Path) -> None:
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        login_page = client.get("/login")
        csrf = _extract_csrf(login_page.text)

        # Claim initial local admin
        setup_resp = client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/config?section=security",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )
        assert setup_resp.status_code == 303

        # Verify Config navigation uses horizontal tabs on /config rather than the removed sidebar config tree
        sec_cfg = client.get("/config?section=security")
        assert sec_cfg.status_code == 200
        assert 'id="sidebar-config-tree"' not in sec_cfg.text
        assert 'id="config-section-tabs"' in sec_cfg.text
        assert "Local Users &amp; Passwords" in sec_cfg.text
        assert "Authentication Policy &amp; LDAP Directory" in sec_cfg.text
        assert "opsadmin" in sec_cfg.text
        sec_csrf = _extract_csrf(sec_cfg.text)

        # Add a new local user with password
        add_user_resp = client.post(
            "/config/security/users/add",
            data={
                "csrf_token": sec_csrf,
                "username": "alice.ci",
                "display_name": "Alice CI",
                "email": "alice@example.internal",
                "role": "admin",
                "password": "alice-password-123",
                "confirm_password": "alice-password-123",
            },
            follow_redirects=False,
        )
        assert add_user_resp.status_code == 303
        assert "section=security" in add_user_resp.headers["location"]
        assert "notice=" in add_user_resp.headers["location"]

        # Reject duplicate username
        dup_resp = client.post(
            "/config/security/users/add",
            data={
                "csrf_token": sec_csrf,
                "username": "ALICE.CI",
                "display_name": "Alice Dup",
                "email": "",
                "role": "operator",
                "password": "alice-password-123",
                "confirm_password": "alice-password-123",
            },
            follow_redirects=False,
        )
        assert dup_resp.status_code == 303
        assert "error=" in dup_resp.headers["location"]

        # Sign out and sign in as newly added local user
        client.post("/logout", data={"csrf_token": sec_csrf}, follow_redirects=False)
        login2 = client.get("/login")
        csrf2 = _extract_csrf(login2.text)

        alice_login = client.post(
            "/login",
            data={
                "username": "alice.ci",
                "password": "alice-password-123",
                "next_url": "/",
                "csrf_token": csrf2,
            },
            follow_redirects=False,
        )
        assert alice_login.status_code == 303
        assert alice_login.headers["location"] == "/"

        dash = client.get("/")
        assert dash.status_code == 200
        assert "Alice CI" in dash.text
        alice_csrf = _extract_csrf(dash.text)

        # Reset password for opsadmin, then sign in with updated password
        pw_resp = client.post(
            "/config/security/users/opsadmin/password",
            data={
                "csrf_token": alice_csrf,
                "new_password": "new-ops-password-999",
                "confirm_password": "new-ops-password-999",
            },
            follow_redirects=False,
        )
        assert pw_resp.status_code == 303
        assert "notice=" in pw_resp.headers["location"]

        # Disable opsadmin -> blocks login; re-enable -> allows login
        toggle_off = client.post(
            "/config/security/users/opsadmin/toggle",
            data={"csrf_token": alice_csrf},
            follow_redirects=False,
        )
        assert toggle_off.status_code == 303
        assert "disabled" in toggle_off.headers["location"]

        toggle_on = client.post(
            "/config/security/users/opsadmin/toggle",
            data={"csrf_token": alice_csrf},
            follow_redirects=False,
        )
        assert toggle_on.status_code == 303
        assert "enabled" in toggle_on.headers["location"]


def test_database_vendor_switching_postgresql_and_mariadb(tmp_path: Path) -> None:
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        login_page = client.get("/login")
        csrf = _extract_csrf(login_page.text)
        client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/config?section=storage",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )

        storage_page = client.get("/config?section=storage")
        assert storage_page.status_code == 200
        assert "Show All" not in storage_page.text
        assert "SQLite (Default)" in storage_page.text
        assert "PostgreSQL" in storage_page.text
        assert "MariaDB" in storage_page.text
        storage_csrf = _extract_csrf(storage_page.text)

        # Reject invalid vendor
        bad_vendor = client.post(
            "/config/database",
            data={
                "csrf_token": storage_csrf,
                "engine": "oracle",
                "action": "switch",
            },
            follow_redirects=False,
        )
        assert bad_vendor.status_code == 303
        assert "error=" in bad_vendor.headers["location"]

        # Lightweight fake DB-API driver recording parameterized queries & simulating results
        executed_queries: list[tuple[str, tuple]] = []

        class FakeCursor:
            def __init__(self, dialect: str):
                self.dialect = dialect
                self.description = [("cnt",), ("db_size",)]
                self._rows: list[tuple] = [(0, 4096)]
                self.rowcount = 1

            def execute(self, sql: str, params=()):
                norm = " ".join(sql.split())
                executed_queries.append((norm, tuple(params) if isinstance(params, (list, tuple)) else ()))
                if "SELECT COUNT(*) AS cnt FROM local_users" in norm:
                    self.description = [("cnt",)]
                    self._rows = [(1,)]
                elif "SELECT COUNT(*) AS cnt FROM pipeline_executions" in norm:
                    self.description = [("cnt",)]
                    self._rows = [(3,)]
                elif "pg_database_size" in norm or "information_schema.TABLES" in norm:
                    self.description = [("db_size",)]
                    self._rows = [(8192,)]
                elif "information_schema.STATISTICS" in norm or "information_schema.COLUMNS" in norm:
                    self.description = [("cnt",)]
                    self._rows = [(1,)]
                else:
                    self.description = [("cnt",)]
                    self._rows = [(0,)]

            def fetchone(self):
                return self._rows[0] if self._rows else None

            def fetchall(self):
                return list(self._rows)

        class FakeConn:
            def __init__(self, dialect: str):
                self.dialect = dialect

            def cursor(self):
                return FakeCursor(self.dialect)

            def commit(self):
                pass

            def rollback(self):
                pass

            def close(self):
                pass

        # Switch to PostgreSQL via GUI
        with patch("app.database._import_postgres_driver", return_value=("psycopg", SimpleNamespace(connect=lambda **kw: FakeConn("postgresql")))):
            pg_test = client.post(
                "/config/database",
                data={
                    "csrf_token": storage_csrf,
                    "engine": "postgresql",
                    "host": "pg.internal",
                    "port": "5432",
                    "name": "ci_audit",
                    "user_name": "ci_runner",
                    "password_env": "RUNNER_DB_PASSWORD",
                    "ssl_mode": "require",
                    "connect_timeout_seconds": "10",
                    "action": "test",
                },
                follow_redirects=False,
            )
            assert pg_test.status_code == 303
            assert "notice=" in pg_test.headers["location"]

            pg_switch = client.post(
                "/config/database",
                data={
                    "csrf_token": storage_csrf,
                    "engine": "postgresql",
                    "host": "pg.internal",
                    "port": "5432",
                    "name": "ci_audit",
                    "user_name": "ci_runner",
                    "password_env": "RUNNER_DB_PASSWORD",
                    "ssl_mode": "require",
                    "connect_timeout_seconds": "10",
                    "action": "switch",
                },
                follow_redirects=False,
            )
            assert pg_switch.status_code == 303
            assert "notice=" in pg_switch.headers["location"]

            reloaded_pg = load_config(cfg_file)
            assert reloaded_pg.database.engine == "postgresql"
            assert reloaded_pg.database.host == "pg.internal"
            assert reloaded_pg.database.port == 5432
            assert reloaded_pg.database.name == "ci_audit"
            assert reloaded_pg.database.ssl_mode == "require"

        # Switch to MariaDB via GUI
        with patch("app.database._import_mariadb_driver", return_value=("pymysql", SimpleNamespace(connect=lambda **kw: FakeConn("mariadb")))):
            maria_switch = client.post(
                "/config/database",
                data={
                    "csrf_token": storage_csrf,
                    "engine": "mariadb",
                    "host": "mariadb.internal",
                    "port": "3306",
                    "name": "ci_mariadb",
                    "user_name": "ci_runner",
                    "password_env": "RUNNER_DB_PASSWORD",
                    "ssl_mode": "prefer",
                    "connect_timeout_seconds": "10",
                    "action": "switch",
                },
                follow_redirects=False,
            )
            assert maria_switch.status_code == 303
            assert "notice=" in maria_switch.headers["location"]

            reloaded_maria = load_config(cfg_file)
            assert reloaded_maria.database.engine == "mariadb"
            assert reloaded_maria.database.host == "mariadb.internal"
            assert reloaded_maria.database.port == 3306
            assert reloaded_maria.database.name == "ci_mariadb"

        # Verify MariaDB & PostgreSQL DDL ran cleanly
        assert any("CREATE TABLE IF NOT EXISTS pipeline_executions" in q for q, _ in executed_queries)
        assert any("ENGINE=InnoDB" in q for q, _ in executed_queries)

        # Switch back to SQLite default cleanly
        sqlite_back = client.post(
            "/config/database",
            data={
                "csrf_token": storage_csrf,
                "engine": "sqlite",
                "sqlite_path": str(tmp_path / "data/audit.db"),
                "action": "switch",
            },
            follow_redirects=False,
        )
        assert sqlite_back.status_code == 303
        assert "notice=" in sqlite_back.headers["location"]
        assert load_config(cfg_file).database.engine == "sqlite"


def test_realtime_log_stream_and_replay(tmp_path: Path) -> None:
    import time

    from app.models import ExecutionRecord, ExecutionStatus
    from app.pipeline_runner import PipelineStepSpec, execute_pipeline_steps

    # 1. Verify live Popen streaming callback emits step, command, stdout, stderr, and exit lines
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)
    cfg = app.state.config
    streamed: list[tuple[str, str]] = []
    step_snapshots: list[int] = []

    results, ok, err = execute_pipeline_steps(
        workspace_dir=tmp_path,
        steps=[PipelineStepSpec(name="Live Echo", command="echo line-one && echo warn-msg >&2")],
        gitlab_env={"GITLAB_BRANCH": "main"},
        config=cfg,
        execution_id="exec-livecheck",
        on_output=lambda s, txt: streamed.append((s, txt)),
        on_step_complete=lambda partial: step_snapshots.append(len(partial)),
    )
    assert ok is True
    assert err == ""
    assert len(results) == 1
    assert step_snapshots == [1]
    assert ("stdout", "line-one") in streamed
    assert ("stderr", "warn-msg") in streamed
    assert any(s == "step" and "Live Echo" in txt for s, txt in streamed)

    # 2. Verify /api/executions/{id}/stream auth protection, live delta polling, and DB replay
    with TestClient(app) as client:
        unauth = client.get("/api/executions/exec-missing/stream")
        assert unauth.status_code == 401

        login_page = client.get("/login")
        csrf = _extract_csrf(login_page.text)
        client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )

        # Missing execution returns 404
        not_found = client.get("/api/executions/exec-does-not-exist/stream")
        assert not_found.status_code == 404

        # Trigger real simulated webhook execution and poll incremental stream until done
        sim = client.post("/api/webhook/simulate", json={"event_type": "push"})
        assert sim.status_code == 202
        exec_id = sim.json()["execution_id"]

        collected_chunks: list[dict] = []
        after_seq = 0
        done = False
        for _ in range(40):
            resp = client.get(f"/api/executions/{exec_id}/stream?after_seq={after_seq}")
            assert resp.status_code == 200
            data = resp.json()
            assert data["execution_id"] == exec_id
            for chunk in data["chunks"]:
                assert chunk["seq"] > after_seq
                collected_chunks.append(chunk)
            after_seq = data["next_seq"]
            if data["done"]:
                done = True
                break
            time.sleep(0.1)

        assert done is True
        assert len(collected_chunks) > 0
        assert any(c["stream"] == "step" for c in collected_chunks)

        # Subsequent poll with latest after_seq returns zero duplicate chunks
        tail_resp = client.get(f"/api/executions/{exec_id}/stream?after_seq={after_seq}")
        assert tail_resp.status_code == 200
        assert tail_resp.json()["chunks"] == []
        assert tail_resp.json()["done"] is True

        # Historical record not in live broker memory replays from persisted DB record
        hist = ExecutionRecord(
            id="exec-hist01",
            status=ExecutionStatus.SUCCEEDED,
            event_name="Push Hook",
            object_kind="push",
            project_name="hist-repo",
            project_namespace="group/hist-repo",
            git_ssh_url="git@gitlab.example.com:group/hist-repo.git",
            branch_name="main",
            tag_name="",
            commit_sha="deadbeef1234",
            commit_title="Historical build",
            commit_message="Historical build",
            triggered_by_name="Alice",
            triggered_by_username="alice",
            triggered_by_email="alice@example.com",
            mr_iid=None,
            mr_title="",
            mr_source_branch="",
            mr_target_branch="",
            changed_files=[],
            commits=[],
            variables={},
            steps=[
                {
                    "step_index": 1,
                    "name": "Build",
                    "command": "echo archived-ok",
                    "exit_code": 0,
                    "stdout": "archived-ok\n",
                    "stderr": "",
                    "duration_ms": 12,
                    "status": "succeeded",
                }
            ],
            pipeline_config_source=".pipeline.yml",
            temp_workspace_path="/tmp/none",
            cleanup_verified=True,
            clone_duration_ms=25,
            total_duration_ms=42,
            error_message="",
            raw_payload={},
            created_at=ExecutionRecord.utc_now_iso(),
        )
        app.state.repository.create_execution(hist)
        replay = client.get("/api/executions/exec-hist01/stream?after_seq=0")
        assert replay.status_code == 200
        replay_data = replay.json()
        assert replay_data["done"] is True
        assert any("archived-ok" in c["text"] for c in replay_data["chunks"])

        # Dashboard and execution detail include the live log stream viewer
        dash = client.get("/")
        assert dash.status_code == 200
        assert "Live Log Stream" in dash.text
        assert "stream-terminal" in dash.text

        detail = client.get(f"/executions/{exec_id}")
        assert detail.status_code == 200
        assert "Live Execution Log Stream" in detail.text


def test_recent_activity_drawer_and_last_10_webhooks(tmp_path: Path) -> None:
    """Recent Activity API & drawer list at most the last 10 webhook events with status, repo, and trigger user."""
    from datetime import datetime, timedelta, timezone

    from app.models import ExecutionRecord, ExecutionStatus

    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)
    repo = app.state.repository

    base_dt = datetime(2026, 5, 1, 10, 0, 0, tzinfo=timezone.utc)
    statuses = [ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED, ExecutionStatus.RUNNING, ExecutionStatus.QUEUED]
    for i in range(12):
        ts = (base_dt + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
        repo.create_execution(
            ExecutionRecord(
                id=f"exec-act-{i:02d}",
                status=statuses[i % len(statuses)],
                event_name="Push Hook",
                object_kind="push",
                project_name=f"svc-{i:02d}",
                project_namespace=f"platform/svc-{i:02d}",
                git_ssh_url=f"git@gitlab.example.com:platform/svc-{i:02d}.git",
                branch_name="main",
                tag_name="",
                commit_sha=f"abc{i:05d}",
                commit_title=f"Commit {i:02d}",
                commit_message=f"Commit {i:02d}",
                triggered_by_name=f"Developer {i:02d}",
                triggered_by_username=f"dev{i:02d}",
                triggered_by_email=f"dev{i:02d}@example.com",
                mr_iid=None,
                mr_title="",
                mr_source_branch="",
                mr_target_branch="",
                changed_files=[],
                commits=[],
                variables={},
                steps=[],
                pipeline_config_source=".pipeline.yml",
                temp_workspace_path="",
                cleanup_verified=True,
                clone_duration_ms=10,
                total_duration_ms=50,
                error_message="",
                raw_payload={},
                created_at=ts,
            )
        )

    with TestClient(app) as client:
        # Unauthenticated calls rejected
        assert client.get("/api/recent-activity").status_code == 401
        assert client.get("/api/queue").status_code == 401

        login_page = client.get("/login")
        csrf = _extract_csrf(login_page.text)
        client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )

        # API returns the 10 most recent webhook events (indices 11 down to 2)
        act_resp = client.get("/api/recent-activity?limit=10")
        assert act_resp.status_code == 200
        act_data = act_resp.json()
        events = act_data["events"]
        assert len(events) == 10
        assert events[0]["id"] == "exec-act-11"
        assert events[-1]["id"] == "exec-act-02"
        assert events[0]["project_namespace"] == "platform/svc-11"
        assert events[0]["triggered_by_name"] == "Developer 11"
        assert events[0]["triggered_by_username"] == "dev11"
        assert events[0]["status"] in {"succeeded", "failed", "running", "queued"}

        # Dashboard SSR drawer renders hidden by default and shows the 10 events, omitting the 2 oldest ones (00, 01)
        dash = client.get("/")
        assert dash.status_code == 200
        assert 'id="recent-activity-drawer"' in dash.text
        drawer_start = dash.text.index('id="recent-activity-drawer"')
        drawer_end = dash.text.index("</aside>", drawer_start)
        drawer_html = dash.text[drawer_start:drawer_end]
        assert 'aria-hidden="true"' in drawer_html
        assert "\n      hidden\n" in drawer_html or " hidden" in drawer_html
        assert "Last 10 webhook events received" in drawer_html
        assert "platform/svc-11" in drawer_html
        assert "Developer 11" in drawer_html
        assert "platform/svc-02" in drawer_html
        assert "platform/svc-00" not in drawer_html
        assert "platform/svc-01" not in drawer_html


def test_statistics_page_clickable_breadcrumbs_and_execution_nav(tmp_path: Path) -> None:
    """Verify Statistics sidebar entry & page, clickable breadcrumbs on all pages, and execution detail section nav."""
    from datetime import datetime, timedelta, timezone

    from app.models import ExecutionRecord, ExecutionStatus

    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)
    repo = app.state.repository

    now_utc = datetime.now(timezone.utc)
    for idx, st in enumerate([ExecutionStatus.SUCCEEDED, ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED]):
        ts = (now_utc - timedelta(days=idx)).strftime("%Y-%m-%dT%H:%M:%SZ")
        repo.create_execution(
            ExecutionRecord(
                id=f"exec-stat-{idx:02d}",
                status=st,
                event_name="Merge Request Hook" if idx == 1 else "Push Hook",
                object_kind="merge_request" if idx == 1 else "push",
                project_name=f"repo-{idx}",
                project_namespace=f"org/repo-{idx}",
                git_ssh_url=f"git@gitlab.example.com:org/repo-{idx}.git",
                branch_name="main",
                tag_name="",
                commit_sha=f"deadbeef0{idx}",
                commit_title=f"Change {idx}",
                commit_message=f"Change {idx}",
                triggered_by_name="Jane Doe" if idx < 2 else "Bob Ops",
                triggered_by_username="jdoe" if idx < 2 else "bops",
                triggered_by_email="dev@example.com",
                mr_iid=12 if idx == 1 else None,
                mr_title="MR" if idx == 1 else "",
                mr_source_branch="feat" if idx == 1 else "",
                mr_target_branch="main" if idx == 1 else "",
                changed_files=[{"path": "app.py", "change_type": "modified", "commit_id": "123", "previous_path": ""}],
                commits=[{"id": "123", "short_sha": "123", "title": "Init", "author_name": "Jane Doe", "author_email": ""}],
                variables={"GITLAB_BRANCH": "main"},
                steps=[
                    {
                        "step_index": 1,
                        "name": "Build",
                        "command": "echo ok",
                        "exit_code": 0 if st == ExecutionStatus.SUCCEEDED else 1,
                        "stdout": "ok",
                        "stderr": "",
                        "duration_ms": 1200 + idx * 500,
                        "status": "succeeded" if st == ExecutionStatus.SUCCEEDED else "failed",
                    }
                ],
                pipeline_config_source=".pipeline.yml",
                temp_workspace_path="",
                cleanup_verified=True,
                clone_duration_ms=150,
                total_duration_ms=1400 + idx * 500,
                error_message="",
                raw_payload={},
                created_at=ts,
            )
        )

    with TestClient(app) as client:
        # Unauthenticated /statistics redirects to /login
        unauth_stats = client.get("/statistics", follow_redirects=False)
        assert unauth_stats.status_code == 303
        assert unauth_stats.headers["location"].startswith("/login")

        login_page = client.get("/login")
        csrf = _extract_csrf(login_page.text)
        client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/statistics",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )

        # Sidebar has dedicated Statistics entry and Statistics page renders charts + breakdowns
        stats_resp = client.get("/statistics")
        assert stats_resp.status_code == 200
        assert 'href="/statistics"' in stats_resp.text
        assert "Visual Statistics" in stats_resp.text
        assert "Daily Execution Volume" in stats_resp.text
        assert "Status Distribution" in stats_resp.text
        assert "66.7%" in stats_resp.text
        assert "org/repo-0" in stats_resp.text
        assert "Jane Doe" in stats_resp.text

        # Timeframe filter works cleanly
        stats_7d = client.get("/statistics?days=7")
        assert stats_7d.status_code == 200
        assert "Last 7 Days" in stats_7d.text

        # Clickable breadcrumbs on /statistics, /config, /logs, and /executions/{id}
        for path, expected_hrefs in [
            ("/statistics", ['href="/"', 'href="/statistics"']),
            ("/config?section=security", ['href="/"', 'href="/config"', 'href="/config?section=security"']),
            ("/logs", ['href="/"', 'href="/logs"']),
            ("/executions/exec-stat-01", ['href="/"', 'href="/executions/exec-stat-01"']),
        ]:
            page = client.get(path)
            assert page.status_code == 200
            bc_start = page.text.index('aria-label="Breadcrumb"')
            bc_end = page.text.index("</nav>", bc_start)
            bc_html = page.text[bc_start:bc_end]
            for expected_href in expected_hrefs:
                assert expected_href in bc_html, f"Expected clickable breadcrumb {expected_href} on {path}"

        # Execution detail page has section jump navigation, Single Section mode toggle, collapse controls, and Newer/Older links
        detail = client.get("/executions/exec-stat-01")
        assert detail.status_code == 200
        assert 'id="execution-section-nav"' in detail.text
        for sec_href in [
            'href="#section-overview"',
            'href="#section-steps"',
            'href="#section-stream"',
            'href="#section-step-logs"',
            'href="#section-changes"',
            'href="#section-variables"',
        ]:
            assert sec_href in detail.text
        assert 'id="exec-view-mode-focus"' in detail.text
        assert 'href="/executions/exec-stat-00"' in detail.text  # Newer
        assert 'href="/executions/exec-stat-02"' in detail.text  # Older


def test_webhook_debugger_syntax_highlighting_edit_local_user_and_log_download(tmp_path: Path) -> None:
    """Verify Webhook Debugger + Highlight.js assets, editing local users, and downloading raw execution logs."""
    from app.models import ExecutionRecord, ExecutionStatus

    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)
    repo = app.state.repository

    sample_payload = {
        "object_kind": "push",
        "event_name": "push",
        "ref": "refs/heads/release-v2",
        "checkout_sha": "cafebabe99887766",
        "user_username": "mchen",
        "project": {
            "name": "billing-api",
            "path_with_namespace": "core/billing-api",
            "git_ssh_url": "git@gitlab.example.com:core/billing-api.git",
        },
        "total_commits_count": 2,
    }

    repo.create_execution(
        ExecutionRecord(
            id="exec-dbg-01",
            status=ExecutionStatus.SUCCEEDED,
            event_name="Push Hook",
            object_kind="push",
            project_name="billing-api",
            project_namespace="core/billing-api",
            git_ssh_url="git@gitlab.example.com:core/billing-api.git",
            branch_name="release-v2",
            tag_name="",
            commit_sha="cafebabe99887766",
            commit_title="Release prep",
            commit_message="Release prep",
            triggered_by_name="Maya Chen",
            triggered_by_username="mchen",
            triggered_by_email="mchen@example.com",
            mr_iid=None,
            mr_title="",
            mr_source_branch="",
            mr_target_branch="",
            changed_files=[],
            commits=[],
            variables={"GITLAB_BRANCH": "release-v2"},
            steps=[
                {
                    "step_index": 1,
                    "name": "Run Unit Tests",
                    "command": "pytest -q",
                    "exit_code": 0,
                    "stdout": "18 passed in 0.42s\nRAW_LINE_CHECK_OK",
                    "stderr": "deprecation-warning-line",
                    "duration_ms": 420,
                    "status": "succeeded",
                }
            ],
            pipeline_config_source=".pipeline.yml",
            temp_workspace_path="",
            cleanup_verified=True,
            clone_duration_ms=80,
            total_duration_ms=500,
            error_message="",
            raw_payload=sample_payload,
            created_at="2026-05-02T12:00:00Z",
            config_snapshot={"headers": {"X-Gitlab-Event": "Push Hook", "Content-Type": "application/json"}},
        )
    )

    with TestClient(app) as client:
        # Unauthenticated debugger & log download redirect to /login
        assert client.get("/webhooks/debugger", follow_redirects=False).status_code == 303
        assert client.get("/executions/exec-dbg-01/logs/download", follow_redirects=False).status_code == 303

        login_page = client.get("/login")
        csrf = _extract_csrf(login_page.text)
        client.post(
            "/login/setup",
            data={
                "username": "opsadmin",
                "passcode": "super-secret-pass",
                "confirm_passcode": "super-secret-pass",
                "next_url": "/webhooks/debugger",
                "csrf_token": csrf,
            },
            follow_redirects=False,
        )

        # 1. Webhook Debugger renders raw JSON payload + Highlight.js assets
        dbg = client.get("/webhooks/debugger?execution_id=exec-dbg-01")
        assert dbg.status_code == 200
        assert 'href="/webhooks/debugger"' in dbg.text
        assert "Webhook Debugger" in dbg.text
        assert "Raw JSON Payload" in dbg.text
        assert "cafebabe99887766" in dbg.text
        assert "core/billing-api" in dbg.text
        assert "/static/vendor/highlight/highlight.min.js" in dbg.text
        assert "/static/vendor/highlight/highlight-theme.css" in dbg.text
        assert "hljs.highlightElement" in dbg.text
        assert client.get("/static/vendor/highlight/highlight.min.js").status_code == 200
        assert client.get("/static/vendor/highlight/highlight-theme.css").status_code == 200

        payload_dl = client.get("/webhooks/debugger/exec-dbg-01/payload.json")
        assert payload_dl.status_code == 200
        assert "attachment;" in payload_dl.headers.get("content-disposition", "")
        assert '"checkout_sha": "cafebabe99887766"' in payload_dl.text

        # 2. Execution detail shows 'Download Logs' button and log export endpoint returns .log file
        detail = client.get("/executions/exec-dbg-01")
        assert detail.status_code == 200
        assert "Download Logs" in detail.text
        assert 'href="/executions/exec-dbg-01/logs/download"' in detail.text

        log_dl = client.get("/executions/exec-dbg-01/logs/download")
        assert log_dl.status_code == 200
        assert log_dl.headers["content-type"].startswith("text/plain")
        assert 'filename="foxpipe-exec-dbg-01.log"' in log_dl.headers.get("content-disposition", "")
        assert "Execution ID: exec-dbg-01" in log_dl.text
        assert "$ pytest -q" in log_dl.text
        assert "RAW_LINE_CHECK_OK" in log_dl.text
        assert "deprecation-warning-line" in log_dl.text

        # 3. Create and edit a local user (display_name, email, role, active state, password)
        sec_page = client.get("/config?section=security")
        assert sec_page.status_code == 200
        sec_csrf = _extract_csrf(sec_page.text)

        client.post(
            "/config/security/users/add",
            data={
                "csrf_token": sec_csrf,
                "username": "bob.dev",
                "display_name": "Bob Dev",
                "email": "bob@old.internal",
                "role": "operator",
                "password": "initial-password-1",
                "confirm_password": "initial-password-1",
            },
            follow_redirects=False,
        )

        edit_resp = client.post(
            "/config/security/users/bob.dev/edit",
            data={
                "csrf_token": sec_csrf,
                "display_name": "Bob Lead",
                "email": "bob@new.internal",
                "role": "admin",
                "is_active": "1",
                "new_password": "updated-password-2",
                "confirm_password": "updated-password-2",
            },
            follow_redirects=False,
        )
        assert edit_resp.status_code == 303
        assert "notice=" in edit_resp.headers["location"]

        updated_user = app.state.repository.get_local_user("bob.dev")
        assert updated_user is not None
        assert updated_user.display_name == "Bob Lead"
        assert updated_user.email == "bob@new.internal"
        assert updated_user.role == "admin"
        assert updated_user.is_active is True

        # Sign out and sign in as edited user with new password
        client.post("/logout", data={"csrf_token": sec_csrf}, follow_redirects=False)
        login2 = client.get("/login")
        csrf2 = _extract_csrf(login2.text)
        bob_login = client.post(
            "/login",
            data={
                "username": "bob.dev",
                "password": "updated-password-2",
                "next_url": "/config?section=security",
                "csrf_token": csrf2,
            },
            follow_redirects=False,
        )
        assert bob_login.status_code == 303
        assert bob_login.headers["location"] == "/config?section=security"

        sec_after = client.get("/config?section=security")
        assert sec_after.status_code == 200
        assert "Bob Lead" in sec_after.text
        assert "bob@new.internal" in sec_after.text
