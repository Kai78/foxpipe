"""Integration and unit tests targeting 100% coverage for app/routers/{webhook,dashboard,repositories}.py."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import auth as auth_mod
from app import local_simulator as local_sim_mod
from app import main as main_mod
from app.config import AppConfig, AuthConfig, DatabaseConfig, LoggingConfig, PipelineConfig, SSHConfig, WebhookConfig, save_config_to_yaml
from app.models import ExecutionRecord, ExecutionStatus, ManagedRepository, RepositoryUserAccess
from app.routers import dashboard as dash_mod
from app.routers import repositories as repos_mod
from app.routers import webhook as webhook_mod


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


def _create_isolated_app(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    auth_enabled: bool = True,
    listen_webhooks: bool = True,
    listen_local_hooks: bool = True,
    enable_local_simulator: bool = True,
    secret_token: str = "",
) -> tuple[Any, AppConfig, Path]:
    (tmp_path / "data").mkdir(parents=True, exist_ok=True)
    (tmp_path / "logs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "keys").mkdir(parents=True, exist_ok=True)
    (tmp_path / "ws").mkdir(parents=True, exist_ok=True)
    (tmp_path / "branding").mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(dash_mod, "BRANDING_UPLOAD_DIR", tmp_path / "branding")
    monkeypatch.setattr(local_sim_mod, "PROJECT_ROOT", tmp_path)

    cfg_path = tmp_path / "config.yaml"
    cfg = AppConfig(
        config_path=cfg_path,
        webhook=WebhookConfig(
            secret_token=secret_token,
            enable_local_simulator=enable_local_simulator,
            listen_webhooks=listen_webhooks,
            listen_local_hooks=listen_local_hooks,
        ),
        ssh=SSHConfig(
            private_key_path="keys/id_ed25519",
            known_hosts_path="keys/known_hosts",
        ),
        pipeline=PipelineConfig(temp_base_dir=str(tmp_path / "ws")),
        database=DatabaseConfig(
            engine="sqlite",
            sqlite_path=str(tmp_path / "data" / "audit.db"),
            allowed_dir=str(tmp_path / "data"),
        ),
        logging=LoggingConfig(log_file="logs/foxpipe.log"),
        auth=AuthConfig(enabled=auth_enabled, allow_local_fallback=True),
    )
    save_config_to_yaml(cfg)
    app = main_mod.create_app(cfg_path)
    # Keep webhook integration tests fast unless executing real pipelines explicitly
    monkeypatch.setattr(app.state.worker, "submit", lambda rec, ctx, config_override=None: None)
    return app, app.state.config, cfg_path


def _login_session(client: TestClient, app: Any, username: str = "admin", role: str = "admin") -> str:
    repo = app.state.repository
    if repo.get_local_user(username) is None:
        auth_mod.create_local_user_account(username, "Password123!", repo, display_name=username, role=role)
    r = client.post(
        "/login",
        data={
            "username": username,
            "password": "Password123!",
            "next_url": "/",
            "csrf_token": auth_mod.create_csrf_token("login"),
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    return auth_mod.create_csrf_token(username)


def _seed_local_bare_repo(tmp_path: Path, name: str = "local_demo") -> Path:
    work = tmp_path / f"{name}_work"
    bare = tmp_path / f"{name}.git"
    work.mkdir(parents=True, exist_ok=True)
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.name", "Bot")
    _git(work, "config", "user.email", "bot@example.com")
    (work / ".gitlab-ci.yml").write_text("stages:\n  - test\nunit:\n  script:\n    - echo ok\n", encoding="utf-8")
    (work / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(work, "add", "-A")
    _git(work, "commit", "-m", "init")
    subprocess.run(["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True)
    return bare


# ---------------------------------------------------------------------------
# Direct helper unit coverage in dashboard.py & repositories.py
# ---------------------------------------------------------------------------


def test_dashboard_and_repo_module_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dash_mod, "BRANDING_UPLOAD_DIR", tmp_path / "branding")
    (tmp_path / "branding").mkdir()

    # _detect_safe_raster_extension edge cases (lines 85, 87, 95-102)
    with pytest.raises(ValueError, match="empty"):
        dash_mod._detect_safe_raster_extension(b"", "a.png")
    with pytest.raises(ValueError, match="2 MB"):
        dash_mod._detect_safe_raster_extension(b"x" * (dash_mod.MAX_LOGO_BYTES + 1), "big.png")
    with pytest.raises(ValueError, match="SVG"):
        dash_mod._detect_safe_raster_extension(b"<svg></svg>", "logo.svg")
    assert dash_mod._detect_safe_raster_extension(b"\xff\xd8\xff\xe0abc", "pic.jpeg") == ".jpg"
    assert dash_mod._detect_safe_raster_extension(b"RIFF1234WEBP", "pic.webp") == ".webp"
    assert dash_mod._detect_safe_raster_extension(b"\x00\x00\x01\x00rest", "fav.ico") == ".ico"
    with pytest.raises(ValueError, match="Unsupported"):
        dash_mod._detect_safe_raster_extension(b"notanimage", "bad.bin")

    # _cleanup_old_uploaded_logo traversal & valid unlink (lines 111-115)
    dash_mod._cleanup_old_uploaded_logo("/static/branding/../evil.png")
    uploaded = tmp_path / "branding" / "ok.png"
    uploaded.write_bytes(b"png")
    dash_mod._cleanup_old_uploaded_logo("/static/branding/ok.png")
    assert not uploaded.exists()

    # _format_duration >= 60s, _format_timestamp(None), _safe_next_url("//evil") (126-128, 133, 144)
    assert dash_mod._format_duration(65_500) == "1m 5.5s"
    assert dash_mod._format_timestamp(None) == "—"
    assert dash_mod._safe_next_url("//evil.com/x") == "/"

    # _extract_git_host empty & non-matching (1608, 1614)
    assert dash_mod._extract_git_host("") == ""
    assert dash_mod._extract_git_host("plain/local/path") == ""

    # repositories._slugify & _parse_default_scripts_text (71, 82-90)
    assert repos_mod._slugify("!!!").startswith("repo-")
    parsed = repos_mod._parse_default_scripts_text("\n  \nBuild :: make build\necho hello\n")
    assert parsed == [{"name": "Build", "command": "make build"}, {"name": "Pipeline Step", "command": "echo hello"}]


# ---------------------------------------------------------------------------
# app/routers/webhook.py full branch coverage
# ---------------------------------------------------------------------------


def test_webhook_router_error_and_edge_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app, cfg, _ = _create_isolated_app(tmp_path, monkeypatch)
    bare = _seed_local_bare_repo(tmp_path)
    repo_store = app.state.repository

    # Create repos: active normal, disabled, local-hook-disabled, demo-service sample, and restricted events
    r_main = ManagedRepository(
        id="r-main",
        slug="main-repo",
        name="Main Repo",
        namespace="team/main",
        description="",
        git_url=str(bare),
        default_branch="main",
        is_active=True,
        webhook_secret="sec-main",
        allowed_events=["Push Hook"],
    )
    r_disabled = ManagedRepository(
        id="r-off",
        slug="off-repo",
        name="Off Repo",
        namespace="team/off",
        description="",
        git_url=str(bare),
        is_active=False,
    )
    r_no_lh = ManagedRepository(
        id="r-nolh",
        slug="no-lh",
        name="No LH",
        namespace="team/nolh",
        description="",
        git_url=str(bare),
        is_active=True,
        config_overrides={"listen_webhooks": True, "listen_local_hooks": False},
    )
    r_sample = ManagedRepository(
        id="r-sample",
        slug="demo-service",
        name="Demo Service",
        namespace="platform/demo-service",
        description="",
        git_url=f"file://{tmp_path / 'sample_data' / 'demo-service.git'}",
        is_active=True,
    )
    for r in (r_main, r_disabled, r_no_lh, r_sample):
        repo_store.create_managed_repository(r)

    with TestClient(app) as client:
        # Unauthenticated API checks -> 401 (line 46, 553, 629, 679, 730, 767, 820, 830, 881)
        assert client.get("/api/executions").status_code == 401
        assert client.get("/api/health").status_code == 200

        # Global /webhook/gitlab invalid JSON & non-dict JSON -> 400 (346-347, 350)
        assert client.post("/webhook/gitlab", content=b"{bad", headers={"Content-Type": "application/json"}).status_code == 400
        assert client.post("/webhook/gitlab", json=[1, 2]).status_code == 400

        # Per-repo /webhook/gitlab/{slug}: missing 404, disabled 403, bad token 401, invalid JSON 400, non-dict 400, allowed_events mismatch 400, minimal project fallback 202
        assert client.post("/webhook/gitlab/missing", json={}).status_code == 404
        assert client.post("/webhook/gitlab/off-repo", json={}).status_code == 403
        assert client.post("/webhook/gitlab/main-repo", json={}, headers={"X-Gitlab-Token": "wrong"}).status_code == 401
        assert client.post("/webhook/gitlab/main-repo", content=b"notjson", headers={"X-Gitlab-Token": "sec-main"}).status_code == 400
        assert client.post("/webhook/gitlab/main-repo", json=["arr"], headers={"X-Gitlab-Token": "sec-main"}).status_code == 400
        assert client.post(
            "/webhook/gitlab/main-repo",
            json={"object_kind": "note"},
            headers={"X-Gitlab-Token": "sec-main", "X-Gitlab-Event": "Note Hook"},
        ).status_code == 400
        ok_min = client.post(
            "/webhook/gitlab/main-repo",
            json={"object_kind": "push", "ref": "refs/heads/main"},
            headers={"X-Gitlab-Token": "sec-main", "X-Gitlab-Event": "Push Hook"},
        )
        assert ok_min.status_code == 202
        created_exec_id = ok_min.json()["execution_id"]

        # Local hook routes: invalid JSON, non-dict, unknown slug, unmatched disabled vs enabled 403/404, disabled repo 403, invalid hook ref 400
        assert client.post("/hooks/local", content=b"{bad").status_code == 400
        assert client.post("/hooks/local", json=[1]).status_code == 400
        assert client.post("/hooks/local/does-not-exist", json={}).status_code == 404
        cfg.webhook.listen_local_hooks = False
        assert client.post("/hooks/local", json={"repo_path": "/unmatched/path"}).status_code == 403
        cfg.webhook.listen_local_hooks = True
        assert client.post("/hooks/local", json={"repo_path": "/unmatched/path"}).status_code == 404
        assert client.post("/hooks/local/off-repo", json={}).status_code == 403
        assert client.post("/hooks/local/no-lh", json={}).status_code == 403
        assert client.post("/hooks/local/main-repo", json={"ref": "../bad-ref"}, headers={"X-Foxpipe-Hook-Token": "sec-main"}).status_code == 400
        # Direct _enqueue_webhook local_hook disabled rejection (line 197)
        with pytest.raises(Exception) as exc_lh:
            webhook_mod._enqueue_webhook(
                SimpleNamespace(app=app),
                {"object_kind": "push"},
                {"X-Foxpipe-Trigger-Source": "local_hook", "X-Gitlab-Event": "Push Hook"},
                managed_repo=r_no_lh,
            )
        assert getattr(exc_lh.value, "status_code", None) == 403

        # Sign in as operator (no repo assignment) and admin
        csrf_admin = _login_session(client, app, "admin", "admin")
        csrf_op = _login_session(client, app, "op_user", "operator")
        # Log back in as op_user for restricted checks
        _login_session(client, app, "op_user", "operator")

        # Simulator: disabled 403, forbidden repo 403, missing repo 404, non-repo execution 403
        cfg.webhook.enable_local_simulator = False
        assert client.post("/api/webhook/simulate", json={}).status_code == 403
        cfg.webhook.enable_local_simulator = True
        assert client.post("/api/webhook/simulate", json={"repository_id": "missing"}).status_code == 404
        assert client.post("/api/webhook/simulate", json={"repository_id": "r-main"}).status_code == 403
        # Simulate fallback to sample bare repository with bad JSON & invalid event_type -> lines 568-569, 573, 594-595
        assert client.post("/api/webhook/simulate", content=b"not-json").status_code == 202
        assert client.get(f"/api/executions?repository_id={r_main.id}").status_code == 403
        assert client.get("/api/executions/missing-id").status_code == 404
        assert client.get(f"/api/executions/{created_exec_id}").status_code == 403
        assert client.post(f"/api/executions/{created_exec_id}/rerun").status_code == 403
        assert client.get(f"/api/recent-activity?repository_id={r_main.id}").status_code == 403
        assert client.get(f"/api/executions/{created_exec_id}/stream").status_code == 403

        # Non-repo execution access checks for operator vs admin
        no_repo_rec = ExecutionRecord(
            id="exec-norepo",
            status=ExecutionStatus.FAILED,
            event_name="Push Hook",
            object_kind="push",
            project_name="orphan",
            project_namespace="orphan",
            git_ssh_url="",
            branch_name="main",
            tag_name="",
            commit_sha="aa112233",
            commit_title="t",
            commit_message="m",
            triggered_by_name="op",
            triggered_by_username="op",
            triggered_by_email="",
            mr_iid=None,
            mr_title="",
            mr_source_branch="",
            mr_target_branch="",
            changed_files=[],
            commits=[],
            variables={},
            steps=[{"step_index": 1, "name": "s1", "status": "failed"}],
            pipeline_config_source=".gitlab-ci.yml",
            temp_workspace_path="",
            cleanup_verified=True,
            clone_duration_ms=0,
            total_duration_ms=1,
            error_message="",
            raw_payload={},
            config_snapshot={},
            created_at=ExecutionRecord.utc_now_iso(),
        )
        repo_store.create_execution(no_repo_rec)
        assert client.post("/api/executions/exec-norepo/rerun").status_code == 403
        assert client.post("/api/executions/exec-norepo/steps/1/action", json={"csrf_token": csrf_op, "action": "set_ok"}).status_code == 403

        # Switch back to admin session
        csrf_admin = _login_session(client, app, "admin", "admin")

        # _build_repo_trigger_payload branches: demo-service default & browse_repository failure fallback (lines 273-280, 293-294)
        sim_sample = client.post("/api/webhook/simulate", json={"repository_id": "r-sample", "event_type": "invalid_ev"})
        assert sim_sample.status_code == 202
        monkeypatch.setattr(webhook_mod, "browse_repository", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("browse fail")))
        sim_tag = client.post("/api/webhook/simulate", json={"repository_id": "r-nolh", "event_type": "tag_push", "ref": "v1.0"})
        assert sim_tag.status_code == 202
        monkeypatch.undo()

        # Rerun non-existent (404), rerun with empty snapshot/payload (lines 237, 245, 740)
        assert client.post("/api/executions/does-not-exist/rerun").status_code == 404
        assert client.post("/api/executions/exec-norepo/rerun").status_code == 202

        # Step action validation branches (lines 774-775, 777, 785, 794, 799)
        assert client.post(f"/api/executions/{created_exec_id}/steps/1/action", content=b"badjson").status_code == 403
        assert client.post(f"/api/executions/{created_exec_id}/steps/1/action", json=[1]).status_code == 400
        assert client.post("/api/executions/missing-id/steps/1/action", json={"csrf_token": csrf_admin, "action": "set_ok"}).status_code == 404
        assert client.post("/api/executions/exec-norepo/steps/0/action", json={"csrf_token": csrf_admin, "action": "set_ok"}).status_code == 400

        # Worker=None & broker=None fallback paths (lines 799, 823, 896, 922)
        orig_worker = app.state.worker
        orig_broker = app.state.log_broker
        app.state.worker = None
        assert client.post("/api/executions/exec-norepo/steps/1/action", json={"csrf_token": csrf_admin, "action": "set_ok"}).status_code == 503
        assert client.get("/api/queue").json()["active_count"] == 0
        # Stream with broker returning empty steps falls back to record.steps (line 922)
        orig_read_since = orig_broker.read_since
        monkeypatch.setattr(orig_broker, "read_since", lambda *a, **kw: {"steps": [], "chunks": []})
        assert client.get("/api/executions/exec-norepo/stream").json()["steps"][0]["name"] == "s1"
        monkeypatch.setattr(orig_broker, "read_since", orig_read_since)
        app.state.log_broker = None
        assert client.get("/api/executions/exec-norepo/stream").json()["chunks"] == []
        app.state.worker = orig_worker
        app.state.log_broker = orig_broker


# ---------------------------------------------------------------------------
# app/routers/dashboard.py full branch coverage
# ---------------------------------------------------------------------------


def test_dashboard_router_all_routes_and_error_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app, cfg, _ = _create_isolated_app(tmp_path, monkeypatch)
    repo_store = app.state.repository
    bare = _seed_local_bare_repo(tmp_path, "dash_bare")

    r1 = ManagedRepository(id="r1", slug="r1", name="R1", namespace="ns/r1", description="", git_url=str(bare), is_active=True, is_default=True)
    repo_store.create_managed_repository(r1)
    auth_mod.create_local_user_account("admin", "Password123!", repo_store, role="admin")
    auth_mod.create_local_user_account("bob", "Password123!", repo_store, role="operator")
    repo_store.upsert_repository_user(RepositoryUserAccess(repository_id="r1", username="bob", role="viewer"))

    # Executions: newest (no repo), middle (with repo, non-dict cmd & cmd-list synthesis, no steps but broker chunks), oldest (empty logs)
    ex_new = ExecutionRecord(
        id="ex-new",
        status=ExecutionStatus.SUCCEEDED,
        event_name="Push Hook",
        object_kind="push",
        project_name="R1",
        project_namespace="ns/r1",
        git_ssh_url="git@gitlab.example.com:ns/r1.git",
        branch_name="main",
        tag_name="",
        commit_sha="11112222",
        commit_title="new",
        commit_message="new",
        triggered_by_name="Admin",
        triggered_by_username="admin",
        triggered_by_email="",
        mr_iid=None,
        mr_title="",
        mr_source_branch="",
        mr_target_branch="",
        changed_files=[],
        commits=[],
        variables={"K": "V"},
        steps=[{"step_index": 1, "name": "silent", "status": "succeeded", "command": "true", "stdout": "", "stderr": "", "duration_ms": 1}],
        pipeline_config_source=".gitlab-ci.yml",
        temp_workspace_path="",
        cleanup_verified=True,
        clone_duration_ms=10,
        total_duration_ms=20,
        error_message="non-fatal warning",
        raw_payload={"ok": True},
        config_snapshot={"pipeline_commands": ["bad-item", {"cmd": ["echo", "from-cmd-list"], "cwd": ".", "config_file": ".gitlab-ci.yml"}]},
        created_at="2026-01-03T00:00:00Z",
        repository_id="r1",
    )
    ex_mid = ExecutionRecord(
        id="ex-mid",
        status=ExecutionStatus.FAILED,
        event_name="Merge Request Hook",
        object_kind="merge_request",
        project_name="R1",
        project_namespace="ns/r1",
        git_ssh_url="https://other.host/ns/r1.git",
        branch_name="feat",
        tag_name="",
        commit_sha="33334444",
        commit_title="mid",
        commit_message="mid",
        triggered_by_name="Admin",
        triggered_by_username="admin",
        triggered_by_email="",
        mr_iid=7,
        mr_title="MR",
        mr_source_branch="feat",
        mr_target_branch="main",
        changed_files=[],
        commits=[],
        variables={},
        steps=[],
        pipeline_config_source="",
        temp_workspace_path="",
        cleanup_verified=False,
        clone_duration_ms=0,
        total_duration_ms=0,
        error_message="",
        raw_payload={},
        config_snapshot={},
        created_at="2026-01-02T00:00:00Z",
        repository_id="r1",
    )
    ex_old = ExecutionRecord(
        id="ex-old",
        status=ExecutionStatus.QUEUED,
        event_name="Push Hook",
        object_kind="push",
        project_name="Orphan",
        project_namespace="orphan",
        git_ssh_url="",
        branch_name="main",
        tag_name="",
        commit_sha="55556666",
        commit_title="old",
        commit_message="old",
        triggered_by_name="Admin",
        triggered_by_username="admin",
        triggered_by_email="",
        mr_iid=None,
        mr_title="",
        mr_source_branch="",
        mr_target_branch="",
        changed_files=[],
        commits=[],
        variables={},
        steps=[],
        pipeline_config_source="",
        temp_workspace_path="",
        cleanup_verified=True,
        clone_duration_ms=0,
        total_duration_ms=0,
        error_message="",
        raw_payload={},
        config_snapshot={},
        created_at="2026-01-01T00:00:00Z",
        repository_id="",
    )
    for rec in (ex_old, ex_mid, ex_new):
        repo_store.create_execution(rec)
    app.state.log_broker.append("ex-mid", "stdout", "stream line 1")

    with TestClient(app) as client:
        # Unauthenticated redirects on /statistics, /executions/ex-new, /logs/download, /config, /logs, /payload.json
        for p in ("/statistics", "/executions/ex-new", "/executions/ex-new/logs/download", "/config", "/logs", "/webhooks/debugger/ex-new/payload.json"):
            assert client.get(p, follow_redirects=False).status_code == 303

        # Unauthenticated POST -> 401; invalid CSRF POST -> 403
        assert client.post("/config/branding", data={"csrf_token": "x", "brand_name": "B"}).status_code == 401
        assert client.post("/login", data={"username": "admin", "password": "pw", "csrf_token": "bad"}, follow_redirects=False).headers["location"].endswith("try+again.")

        # Login with LDAP enabled + fallback, then auth unconfigured
        cfg.auth.ldap.enabled = True
        cfg.auth.allow_local_fallback = True
        monkeypatch.setattr(dash_mod, "authenticate_ldap", lambda u, p, c: SimpleNamespace(success=False, user=None, error_message="ldap down"))
        assert client.post(
            "/login",
            data={"username": "admin", "password": "Password123!", "csrf_token": auth_mod.create_csrf_token("login")},
            follow_redirects=False,
        ).headers["location"] == "/"
        monkeypatch.undo()
        cfg.auth.ldap.enabled = False

        # GET /login while already signed in redirects to next URL (line 221)
        assert client.get("/login?next=/statistics", follow_redirects=False).status_code == 303

        # Sign out so we can test /login with auth unconfigured + /login/setup errors
        csrf_admin = auth_mod.create_csrf_token("admin")
        client.post("/logout", data={"csrf_token": csrf_admin}, follow_redirects=False)
        cfg.auth.allow_local_fallback = False
        assert "not+configured" in client.post(
            "/login",
            data={"username": "a", "password": "b", "csrf_token": auth_mod.create_csrf_token("login")},
            follow_redirects=False,
        ).headers["location"]
        cfg.auth.allow_local_fallback = True

        # /login/setup error branches (309, 314, 324-325)
        assert "expired" in client.post("/login/setup", data={"username": "u", "passcode": "12345678", "confirm_passcode": "12345678", "csrf_token": "bad"}, follow_redirects=False).headers["location"]
        assert "do+not+match" in client.post("/login/setup", data={"username": "u", "passcode": "12345678", "confirm_passcode": "diff", "csrf_token": auth_mod.create_csrf_token("l")}, follow_redirects=False).headers["location"]
        assert "already" in client.post("/login/setup", data={"username": "u", "passcode": "12345678", "confirm_passcode": "12345678", "csrf_token": auth_mod.create_csrf_token("l")}, follow_redirects=False).headers["location"]

        # Log in as bob (viewer on r1 only) to check 403 guards
        _login_session(client, app, "bob", "operator")
        csrf_bob = auth_mod.create_csrf_token("bob")
        assert client.get("/?repo_id=other").status_code == 403
        assert client.get("/statistics?repo_id=other").status_code == 403
        assert client.get("/executions/ex-old/logs/download").status_code == 403
        assert client.post("/executions/ex-new/rerun", data={"csrf_token": csrf_bob}, follow_redirects=False).headers["location"].startswith("/?error=")
        assert client.post("/executions/ex-old/rerun", data={"csrf_token": csrf_bob}, follow_redirects=False).headers["location"].startswith("/?error=")
        assert client.post("/config/branding", data={"csrf_token": csrf_bob, "brand_name": "X"}).status_code == 403
        assert client.get("/webhooks/debugger?repo_id=other").status_code == 403
        assert client.get("/webhooks/debugger?execution_id=ex-old").status_code == 403
        assert client.get("/webhooks/debugger/ex-old/payload.json").status_code == 403

        # Log in as admin for full admin dashboard paths
        csrf_admin = _login_session(client, app, "admin", "admin")
        assert client.post("/config/branding", data={"csrf_token": "expired-csrf", "brand_name": "X"}).status_code == 403

        # Execution detail: newer/older sibling + cmd synthesis + 404
        assert client.get("/executions/missing").status_code == 404
        det_mid = client.get("/executions/ex-mid")
        assert det_mid.status_code == 200 and 'href="/executions/ex-new"' in det_mid.text
        det_new = client.get("/executions/ex-new")
        assert det_new.status_code == 200 and "echo from-cmd-list" in det_new.text

        # Logs download: 404 + step empty + live stream chunks + empty logs fallback
        assert client.get("/executions/missing/logs/download").status_code == 404
        dl_new = client.get("/executions/ex-new/logs/download")
        assert "(no output)" in dl_new.text and "non-fatal warning" in dl_new.text
        dl_mid = client.get("/executions/ex-mid/logs/download")
        assert "Live Execution Log Stream" in dl_mid.text
        dl_old = client.get("/executions/ex-old/logs/download")
        assert "No pipeline step logs recorded" in dl_old.text

        # Rerun form target=detail, target=repository, missing 404 redirect, unexpected Exception redirect
        rr_det = client.post("/executions/ex-new/rerun", data={"csrf_token": csrf_admin, "target": "detail"}, follow_redirects=False)
        assert rr_det.headers["location"].startswith("/executions/")
        rr_repo = client.post("/executions/ex-new/rerun", data={"csrf_token": csrf_admin, "target": "repository"}, follow_redirects=False)
        assert "/repositories/r1?tab=executions" in rr_repo.headers["location"]
        rr_miss = client.post("/executions/missing/rerun", data={"csrf_token": csrf_admin}, follow_redirects=False)
        assert "error=" in rr_miss.headers["location"]
        monkeypatch.setattr(dash_mod, "rerun_execution_by_id", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("rerun err")))
        rr_exc = client.post("/executions/ex-new/rerun", data={"csrf_token": csrf_admin}, follow_redirects=False)
        assert "rerun+err" in rr_exc.headers["location"]
        monkeypatch.undo()

        # /config page & variables delete hit/miss
        assert client.get("/config?section=variables").status_code == 200
        assert "not+found" in client.post("/config/variables/delete", data={"csrf_token": csrf_admin, "name": "NOPE"}, follow_redirects=False).headers["location"]
        client.post("/config/variables/save", data={"csrf_token": csrf_admin, "name": "G_VAR", "value": "1", "var_type": "custom"})
        assert "Removed" in client.post("/config/variables/delete", data={"csrf_token": csrf_admin, "name": "G_VAR"}, follow_redirects=False).headers["location"]
        assert "error=" in client.post("/config/variables/save", data={"csrf_token": csrf_admin, "name": "bad-var", "value": "1"}, follow_redirects=False).headers["location"]

        # Branding validation & old logo cleanup (lines 972, 974, 978, 993, 999-1001)
        assert "cannot+be+empty" in client.post("/config/branding", data={"csrf_token": csrf_admin, "brand_name": "  "}, follow_redirects=False).headers["location"]
        assert "80+characters" in client.post("/config/branding", data={"csrf_token": csrf_admin, "brand_name": "x" * 81}, follow_redirects=False).headers["location"]
        assert "120+characters" in client.post("/config/branding", data={"csrf_token": csrf_admin, "brand_name": "Ok", "login_subtitle": "s" * 121}, follow_redirects=False).headers["location"]
        # Upload valid png then replace with external URL -> covers _cleanup_old_uploaded_logo via 1000
        client.post(
            "/config/branding",
            data={"csrf_token": csrf_admin, "brand_name": "Ok"},
            files={"logo_file": ("logo.png", b"\x89PNG\r\n\x1a\n123", "image/png")},
            follow_redirects=False,
        )
        assert "notice=" in client.post("/config/branding", data={"csrf_token": csrf_admin, "brand_name": "Ok", "logo_url": "https://example.com/l.png"}, follow_redirects=False).headers["location"]
        # Trigger path escape guard in save_branding_configuration (line 993) via monkeypatched BRANDING_UPLOAD_DIR resolve
        orig_is_rel = Path.is_relative_to
        monkeypatch.setattr(Path, "is_relative_to", lambda self, other: False if "brand_" in self.name else orig_is_rel(self, other))
        res_esc = client.post(
            "/config/branding",
            data={"csrf_token": csrf_admin, "brand_name": "Ok"},
            files={"logo_file": ("logo.png", b"\x89PNG\r\n\x1a\n123", "image/png")},
            follow_redirects=False,
        )
        assert "Invalid+branding+storage+path" in res_esc.headers["location"]
        monkeypatch.undo()

        # Security user error + edit self cookie refresh branches (1036, 1070, 1077-1078, 1126, 1138-1139, 1163-1164, 1177-1188)
        assert "do+not+match" in client.post("/config/security/users/add", data={"csrf_token": csrf_admin, "username": "u2", "password": "Password123", "confirm_password": "diff"}, follow_redirects=False).headers["location"]
        assert "do+not+match" in client.post("/config/security/users/bob/password", data={"csrf_token": csrf_admin, "new_password": "Password123", "confirm_password": "diff"}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post("/config/security/users/ghost/password", data={"csrf_token": csrf_admin, "new_password": "Password123", "confirm_password": "Password123"}, follow_redirects=False).headers["location"]
        # Edit own admin user triggers line 1126 cookie refresh
        assert "Updated" in client.post("/config/security/users/admin/edit", data={"csrf_token": csrf_admin, "display_name": "Admin Root", "role": "admin", "is_active": "1"}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post("/config/security/users/ghost/edit", data={"csrf_token": csrf_admin, "display_name": "G", "role": "operator"}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post("/config/security/users/ghost/toggle", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post("/config/security/users/ghost/delete", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        auth_mod.create_local_user_account("tempu", "Password123!", repo_store)
        assert "removed" in client.post("/config/security/users/tempu/delete", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]

        # /config/save validation branches (1240, 1248, 1252, 1256, 1262, 1268, 1272, 1274, 1282, 1287-1288, 1298, 1302)
        base_cfg_form = {
            "csrf_token": csrf_admin,
            "app_title": "Foxpipe",
            "ssh_private_key_path": "keys/id_ed25519",
            "ssh_known_hosts_path": "keys/known_hosts",
            "strict_host_key_checking": "accept-new",
            "temp_base_dir": str(tmp_path / "ws"),
            "log_file": "logs/foxpipe.log",
            "log_level": "INFO",
            "pipeline_executor": "shell",
            "subdir_cwd_mode": "repo_root",
        }
        assert "empty" in client.post("/config/save", data={**base_cfg_form, "app_title": " "}, follow_redirects=False).headers["location"]
        assert "StrictHostKeyChecking" in client.post("/config/save", data={**base_cfg_form, "strict_host_key_checking": "bad"}, follow_redirects=False).headers["location"]
        assert "Log+level" in client.post("/config/save", data={**base_cfg_form, "log_level": "TRACE"}, follow_redirects=False).headers["location"]
        assert "absolute+path" in client.post("/config/save", data={**base_cfg_form, "temp_base_dir": "relative/ws"}, follow_redirects=False).headers["location"]
        assert "Listener+mode" in client.post("/config/save", data={**base_cfg_form, "listener_mode": "bad"}, follow_redirects=False).headers["location"]
        assert "Pipeline+executor" in client.post("/config/save", data={**base_cfg_form, "pipeline_executor": "k8s"}, follow_redirects=False).headers["location"]
        assert "Subdirectory" in client.post("/config/save", data={**base_cfg_form, "subdir_cwd_mode": "weird"}, follow_redirects=False).headers["location"]

        # Valid /config/save exercising default_scripts (blank + :: + plain), clear_webhook_secret, webhook_listener_form_present
        assert "notice=" in client.post(
            "/config/save",
            data={
                **base_cfg_form,
                "webhook_secret_token": "tok1",
                "webhook_listener_form_present": "1",
                "listen_webhooks": "on",
                "default_scripts_lines": "\n   \nLint :: ruff check .\necho bare\n",
            },
            follow_redirects=False,
        ).headers["location"]
        assert "notice=" in client.post(
            "/config/save",
            data={**base_cfg_form, "clear_webhook_secret": "on"},
            follow_redirects=False,
        ).headers["location"]

        # /config/ldap validation error + /config/ldap/test ok & fail (1384, 1414-1415, 1424-1428)
        assert "auth+mode" in client.post(
            "/config/ldap",
            data={"csrf_token": csrf_admin, "server_uri": "ldap://ldap.local:389", "auth_mode": "bad", "base_dn": "dc=x"},
            follow_redirects=False,
        ).headers["location"]
        monkeypatch.setattr(dash_mod, "test_ldap_connection", lambda c: (True, "ldap ok"))
        assert "notice=ldap+ok" in client.post("/config/ldap/test", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        monkeypatch.undo()

        # /config/database switch to another sqlite file in allowed_dir (lines 1509-1511)
        assert "switched" in client.post(
            "/config/database",
            data={"csrf_token": csrf_admin, "engine": "sqlite", "sqlite_path": str(tmp_path / "data" / "audit2.db"), "action": "switch"},
            follow_redirects=False,
        ).headers["location"]

        # /config/ssh-key ok & error (1547-1556)
        monkeypatch.setattr(dash_mod, "generate_ssh_keypair", lambda c: {"private_key_exists": True})
        assert "notice=" in client.post("/config/ssh-key", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        monkeypatch.setattr(dash_mod, "generate_ssh_keypair", lambda c: (_ for _ in ()).throw(FileExistsError("exists")))
        assert "error=exists" in client.post("/config/ssh-key", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        monkeypatch.undo()

        # /webhooks/debugger branches (1636, 1656, 1662, 1689, 1693, 1699-1702, 1771)
        # Re-seed ex-new / ex-mid into audit2.db since database switched above!
        repo_store2 = app.state.repository
        repo_store2.create_execution(ex_new)
        repo_store2.create_execution(ex_mid)
        cfg.webhook.allowed_events = ["Tag Push Hook"]
        cfg.webhook.allowed_repo_hosts = ["gitlab.example.com"]
        dbg_miss = client.get("/webhooks/debugger?execution_id=no-such-id")
        assert dbg_miss.status_code == 200 and "no-such-id" in dbg_miss.text
        cfg.webhook.allowed_events = []
        assert client.get("/webhooks/debugger?execution_id=ex-mid").status_code == 200
        assert client.get("/webhooks/debugger/missing/payload.json").status_code == 404


# ---------------------------------------------------------------------------
# app/routers/repositories.py full branch coverage
# ---------------------------------------------------------------------------


def test_repositories_router_all_routes_and_error_branches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    app, cfg, _ = _create_isolated_app(tmp_path, monkeypatch)
    repo_store = app.state.repository
    bare = _seed_local_bare_repo(tmp_path, "repo_int")

    auth_mod.create_local_user_account("admin", "Password123!", repo_store, role="admin")
    auth_mod.create_local_user_account("op", "Password123!", repo_store, role="operator")
    auth_mod.create_local_user_account("maint", "Password123!", repo_store, role="operator")

    with TestClient(app) as client:
        # Unauthenticated checks (lines 108, 131, 355, 1282)
        assert client.get("/repositories", follow_redirects=False).status_code == 303
        assert client.get("/repositories/r1", follow_redirects=False).status_code == 303
        assert client.get("/api/repositories").status_code == 401
        assert client.get("/api/repositories/r1/tree").status_code == 401

        # Operator non-admin checks (lines 241, 299-302, 1166, 1195, 1240)
        csrf_op = _login_session(client, app, "op", "operator")
        assert "Only+administrators" in client.post("/repositories", data={"csrf_token": csrf_op, "name": "X", "git_url": str(bare)}, follow_redirects=False).headers["location"]
        assert "Only+administrators" in client.post("/repositories/import-sample", data={"csrf_token": csrf_op}, follow_redirects=False).headers["location"]
        assert client.post("/repositories/x/delete", data={"csrf_token": csrf_op}).status_code == 403
        assert client.post("/repositories/default", data={"csrf_token": csrf_op}).status_code == 403
        assert client.post("/repositories/x/default", data={"csrf_token": csrf_op}).status_code == 403

        # Admin creates repositories, import-sample, validation errors (249, 252, 254, 282-283, 304-333)
        csrf_admin = _login_session(client, app, "admin", "admin")
        assert "required" in client.post("/repositories", data={"csrf_token": csrf_admin, "name": "  ", "git_url": str(bare)}, follow_redirects=False).headers["location"]
        monkeypatch.setattr(repos_mod, "_slugify", lambda s: "!")
        assert "Slug+must+be" in client.post("/repositories", data={"csrf_token": csrf_admin, "name": "Good", "git_url": str(bare)}, follow_redirects=False).headers["location"]
        monkeypatch.undo()

        # Import sample when disabled -> error, then enabled -> import, then second call -> already registered
        cfg.webhook.enable_local_simulator = False
        cfg.webhook.listen_local_hooks = False
        assert "disabled" in client.post("/repositories/import-sample", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        cfg.webhook.enable_local_simulator = True
        cfg.webhook.listen_local_hooks = True
        imp1 = client.post("/repositories/import-sample", data={"csrf_token": csrf_admin}, follow_redirects=False)
        assert "?tab=files&notice=" in imp1.headers["location"]
        assert client.get("/repositories").status_code == 200
        imp2 = client.post("/repositories/import-sample", data={"csrf_token": csrf_admin}, follow_redirects=False)
        assert "already+registered" in imp2.headers["location"]

        # Create primary repo + duplicate slug error
        res_create = client.post(
            "/repositories",
            data={"csrf_token": csrf_admin, "name": "Alpha", "slug": "alpha", "git_url": str(bare), "is_default": "on"},
            follow_redirects=False,
        )
        assert "&registered=1" in res_create.headers["location"]
        repo_id = res_create.headers["location"].split("/repositories/")[1].split("?")[0]
        reg_page = client.get(res_create.headers["location"])
        assert reg_page.status_code == 200
        assert f'/repositories/{repo_id}?tab=webhooks' in reg_page.text
        assert f'/repositories/{repo_id}?tab=config#ssh-overrides' in reg_page.text
        assert '/config?section=ssh' in reg_page.text
        assert "already+exists" in client.post(
            "/repositories",
            data={"csrf_token": csrf_admin, "name": "Alpha2", "slug": "alpha", "git_url": str(bare)},
            follow_redirects=False,
        ).headers["location"]

        # List with ?q=alpha search query (line 144) & /api/repositories (1276-1312)
        list_page = client.get("/repositories?q=alpha")
        assert list_page.status_code == 200 and "Alpha" in list_page.text
        assert len(client.get("/api/repositories").json()["repositories"]) >= 2

        # 404 & 403 on workspace/tree/raw (112, 361, 381-382)
        assert client.get("/repositories/nonexistent").status_code == 404
        assert client.get("/api/repositories/nonexistent/tree").status_code == 404
        assert client.get(f"/api/repositories/{repo_id}/tree?path=missing.txt").status_code == 404
        assert client.get(f"/api/repositories/{repo_id}/tree?path=../escape").status_code == 400
        assert client.get(f"/repositories/{repo_id}/raw?path=missing.txt").status_code == 404
        assert client.get(f"/repositories/{repo_id}/raw?path=").status_code == 400

        # Browse error fallback on /files when repo points to bad dir (line 381-382)
        r_broken = ManagedRepository(id="r-brk", slug="brk", name="Broken", namespace="ns/brk", description="", git_url="/does/not/exist.git")
        repo_store.create_managed_repository(r_broken)
        assert "does not exist" in client.get("/repositories/r-brk/files").text

        # Tab=webhooks with explicit execution_id + global variables inherited tab (lines 409-411)
        ex_r = ExecutionRecord(
            id="ex-for-wh",
            status=ExecutionStatus.SUCCEEDED,
            event_name="Push Hook",
            object_kind="push",
            project_name="Alpha",
            project_namespace="alpha",
            git_ssh_url="git@gitlab.example.com:alpha.git",
            branch_name="main",
            tag_name="",
            commit_sha="abcd",
            commit_title="t",
            commit_message="m",
            triggered_by_name="a",
            triggered_by_username="a",
            triggered_by_email="",
            mr_iid=None,
            mr_title="",
            mr_source_branch="",
            mr_target_branch="",
            changed_files=[],
            commits=[],
            variables={},
            steps=[],
            pipeline_config_source=".gitlab-ci.yml",
            temp_workspace_path="",
            cleanup_verified=True,
            clone_duration_ms=0,
            total_duration_ms=0,
            error_message="",
            raw_payload={"ref": "refs/heads/main"},
            config_snapshot={"headers": {"X-Gitlab-Event": "Push Hook"}},
            created_at=ExecutionRecord.utc_now_iso(),
            repository_id=repo_id,
        )
        repo_store.create_execution(ex_r)
        client.post("/config/variables/save", data={"csrf_token": csrf_admin, "name": "GLOBAL_K", "value": "gv"})
        assert client.get(f"/repositories/{repo_id}?tab=webhooks&execution_id=ex-for-wh").status_code == 200
        assert client.get(f"/repositories/{repo_id}?tab=variables").status_code == 200

        # Variables save/delete error & miss & 404/403 (lines 601, 629-630, 644-666)
        assert client.post("/repositories/missing/variables/save", data={"csrf_token": csrf_admin, "name": "K"}).status_code == 404
        assert client.post("/repositories/missing/variables/delete", data={"csrf_token": csrf_admin, "name": "K"}).status_code == 404
        assert "error=" in client.post(f"/repositories/{repo_id}/variables/save", data={"csrf_token": csrf_admin, "name": "bad-name"}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post(f"/repositories/{repo_id}/variables/delete", data={"csrf_token": csrf_admin, "name": "MISSING"}, follow_redirects=False).headers["location"]
        client.post(f"/repositories/{repo_id}/variables/save", data={"csrf_token": csrf_admin, "name": "REPO_VAR", "value": "1"})
        assert "Removed" in client.post(f"/repositories/{repo_id}/variables/delete", data={"csrf_token": csrf_admin, "name": "REPO_VAR"}, follow_redirects=False).headers["location"]

        # Sync & Trigger 404/error/success (lines 707-769)
        assert client.post("/repositories/missing/sync", data={"csrf_token": csrf_admin}).status_code == 404
        assert "notice=" in client.post(f"/repositories/{repo_id}/sync", data={"csrf_token": csrf_admin, "ref": "main", "path": "README.md"}, follow_redirects=False).headers["location"]
        assert "error=" in client.post("/repositories/r-brk/sync", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]

        assert client.post("/repositories/missing/trigger", data={"csrf_token": csrf_admin}).status_code == 404
        assert "/executions/" in client.post(f"/repositories/{repo_id}/trigger", data={"csrf_token": csrf_admin, "event_type": "invalid"}, follow_redirects=False).headers["location"]
        cfg.webhook.enable_local_simulator = False
        cfg.webhook.listen_local_hooks = False
        assert "disabled" in client.post(f"/repositories/{repo_id}/trigger", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        cfg.webhook.enable_local_simulator = True
        cfg.webhook.listen_local_hooks = True

        # Repo /config overrides save: all branches (lines 808, 815, 818, 821, 847-916)
        assert client.post("/repositories/missing/config", data={"csrf_token": csrf_admin, "name": "X", "slug": "xx", "git_url": str(bare)}).status_code == 404
        assert "empty" in client.post(f"/repositories/{repo_id}/config", data={"csrf_token": csrf_admin, "name": " ", "slug": "alpha", "git_url": str(bare)}, follow_redirects=False).headers["location"]
        monkeypatch.setattr(repos_mod, "_slugify", lambda s: "!")
        assert "Slug+must+be" in client.post(f"/repositories/{repo_id}/config", data={"csrf_token": csrf_admin, "name": "Alpha", "slug": "x", "git_url": str(bare)}, follow_redirects=False).headers["location"]
        monkeypatch.undo()
        assert "already+used" in client.post(f"/repositories/{repo_id}/config", data={"csrf_token": csrf_admin, "name": "Alpha", "slug": "demo-service", "git_url": str(bare)}, follow_redirects=False).headers["location"]

        # Full overrides save + preserve previous listener override + default via config_form_present==""
        assert "saved" in client.post(
            f"/repositories/{repo_id}/config",
            data={
                "csrf_token": csrf_admin,
                "name": "Alpha",
                "slug": "alpha",
                "git_url": str(bare),
                "is_active": "on",
                "repo_config_filename": ".gitlab-ci.yml",
                "fallback_config_filenames": ".ci.yml",
                "executor": "shell",
                "shell_isolation": "on",
                "discover_subdirectories": "off",
                "only_changed_directories": "on",
                "subdir_cwd_mode": "file_dir",
                "step_timeout_seconds": "120",
                "default_scripts_text": "S1 :: echo 1",
                "ssh_private_key_path": "keys/id_ed25519",
                "ssh_known_hosts_path": "keys/known_hosts",
                "ssh_strict_host_key_checking": "no",
                "ssh_clone_depth": "5",
                "ssh_clone_timeout_seconds": "60",
                "listener_mode": "both",
            },
            follow_redirects=False,
        ).headers["location"]
        assert "saved" in client.post(
            f"/repositories/{repo_id}/config",
            data={"csrf_token": csrf_admin, "name": "Alpha", "slug": "alpha", "git_url": str(bare), "is_active": "on", "is_default": "on", "listener_mode": "keep"},
            follow_redirects=False,
        ).headers["location"]

        # Webhooks save: 404, set secret, clear secret, inherit mode (lines 939, 944, 946, 954-955)
        assert client.post("/repositories/missing/webhooks", data={"csrf_token": csrf_admin}).status_code == 404
        client.post(f"/repositories/{repo_id}/webhooks", data={"csrf_token": csrf_admin, "webhook_secret": "s1", "listener_mode": "webhooks"}, follow_redirects=False)
        client.post(f"/repositories/{repo_id}/webhooks", data={"csrf_token": csrf_admin, "clear_webhook_secret": "on", "listener_mode": "inherit"}, follow_redirects=False)

        # Local hook install: 404, disabled local hooks, backup existing hook, ValueError (988, 994, 1006, 1011-1012)
        assert client.post("/repositories/missing/local-hook/install", data={"csrf_token": csrf_admin}).status_code == 404
        assert "error=" in client.post(f"/repositories/{repo_id}/local-hook/install", data={"csrf_token": csrf_admin, "hook_type": "invalid"}, follow_redirects=False).headers["location"]
        assert "error=" in client.post("/repositories/r-brk/local-hook/install", data={"csrf_token": csrf_admin, "hook_type": "post-commit"}, follow_redirects=False).headers["location"]
        # Backup notice when installing into a working repo with pre-existing hook
        work_bare = tmp_path / "work_with_hook"
        work_bare.mkdir()
        _git(work_bare, "init", "-b", "main")
        (work_bare / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
        (work_bare / ".git" / "hooks" / "post-commit").write_text("#!/bin/sh\necho old\n", encoding="utf-8")
        r_hk = ManagedRepository(id="r-hk", slug="hk", name="HK", namespace="hk", description="", git_url=str(work_bare))
        repo_store.create_managed_repository(r_hk)
        hk_res = client.post("/repositories/r-hk/local-hook/install", data={"csrf_token": csrf_admin, "hook_type": "post-commit"}, follow_redirects=False)
        assert "backed+up" in hk_res.headers["location"]

        # Repo users endpoints: assign/role/remove 404 + validation + success (1037, 1044, 1059-1062, 1083-1148)
        assert client.post("/repositories/missing/users/assign", data={"csrf_token": csrf_admin}).status_code == 404
        assert "must+be" in client.post(f"/repositories/{repo_id}/users/assign", data={"csrf_token": csrf_admin, "repo_role": "bad"}, follow_redirects=False).headers["location"]
        assert "valid+local+user" in client.post(f"/repositories/{repo_id}/users/assign", data={"csrf_token": csrf_admin, "mode": "existing", "username": "nobody"}, follow_redirects=False).headers["location"]
        assert "Assigned" in client.post(f"/repositories/{repo_id}/users/assign", data={"csrf_token": csrf_admin, "mode": "existing", "username": "maint", "repo_role": "maintainer"}, follow_redirects=False).headers["location"]
        assert client.post("/repositories/missing/users/maint/role", data={"csrf_token": csrf_admin, "repo_role": "operator"}).status_code == 404
        assert "Invalid" in client.post(f"/repositories/{repo_id}/users/maint/role", data={"csrf_token": csrf_admin, "repo_role": "bad"}, follow_redirects=False).headers["location"]
        assert "Updated" in client.post(f"/repositories/{repo_id}/users/maint/role", data={"csrf_token": csrf_admin, "repo_role": "operator"}, follow_redirects=False).headers["location"]
        assert client.post("/repositories/missing/users/maint/remove", data={"csrf_token": csrf_admin}).status_code == 404
        assert "Removed" in client.post(f"/repositories/{repo_id}/users/maint/remove", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]

        # Maintainer permission enforcement on 403 endpoints (lines 603, 651, 714, 748, 810, 941, 990, 1039, 1106, 1145)
        repo_store.upsert_repository_user(RepositoryUserAccess(repository_id=repo_id, username="maint", role="viewer"))
        csrf_maint = _login_session(client, app, "maint", "operator")
        assert client.post(f"/repositories/{repo_id}/variables/save", data={"csrf_token": csrf_maint, "name": "A"}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/variables/delete", data={"csrf_token": csrf_maint, "name": "A"}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/sync", data={"csrf_token": csrf_maint}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/trigger", data={"csrf_token": csrf_maint}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/config", data={"csrf_token": csrf_maint, "name": "A", "slug": "a", "git_url": str(bare)}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/webhooks", data={"csrf_token": csrf_maint}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/local-hook/install", data={"csrf_token": csrf_maint}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/users/assign", data={"csrf_token": csrf_maint}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/users/maint/role", data={"csrf_token": csrf_maint, "repo_role": "operator"}).status_code == 403
        assert client.post(f"/repositories/{repo_id}/users/maint/remove", data={"csrf_token": csrf_maint}).status_code == 403

        # Default & Delete endpoints as admin (lines 1168-1272)
        csrf_admin = _login_session(client, app, "admin", "admin")
        assert "not+found" in client.post("/repositories/default", data={"csrf_token": csrf_admin, "default_repo_id": "missing"}, follow_redirects=False).headers["location"]
        assert client.post("/repositories/default", data={"csrf_token": csrf_admin, "default_repo_id": "r-brk"}, follow_redirects=False).status_code == 303
        r_brk_obj = repo_store.get_managed_repository("r-brk")
        assert r_brk_obj is not None
        r_brk_obj.is_active = False
        repo_store.update_managed_repository(r_brk_obj)
        assert "Disabled" in client.post("/repositories/default", data={"csrf_token": csrf_admin, "default_repo_id": "r-brk"}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post("/repositories/missing/default", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        assert "Disabled" in client.post("/repositories/r-brk/default", data={"csrf_token": csrf_admin, "return_to": "detail"}, follow_redirects=False).headers["location"]
        assert "no+longer" in client.post(f"/repositories/{repo_id}/default", data={"csrf_token": csrf_admin, "action": "clear", "return_to": "detail"}, follow_redirects=False).headers["location"]
        assert "now+the+default" in client.post(f"/repositories/{repo_id}/default", data={"csrf_token": csrf_admin, "action": "set", "return_to": "detail"}, follow_redirects=False).headers["location"]
        assert "not+found" in client.post("/repositories/missing/delete", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
        assert "Deleted" in client.post("/repositories/r-brk/delete", data={"csrf_token": csrf_admin}, follow_redirects=False).headers["location"]
