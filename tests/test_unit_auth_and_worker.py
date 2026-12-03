"""Unit tests targeting 100% coverage for app/auth.py and app/worker.py."""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import HTTPException, Response
from starlette.requests import Request

from app import auth as auth_mod
from app import worker as worker_mod
from app.config import AppConfig, AuthConfig, LDAPConfig, PipelineConfig
from app.database import SQLiteAuditRepository
from app.log_stream import ExecutionLogBroker
from app.models import (
    ExecutionRecord,
    ExecutionStatus,
    GitLabContext,
    PipelineStepResult,
    RepositoryUserAccess,
)
from app.pipeline_runner import PipelineStepSpec


def _make_request(
    *,
    scheme: str = "http",
    headers: dict[str, str] | None = None,
    cookies: dict[str, str] | None = None,
) -> Request:
    raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()]
    if cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
        raw_headers.append((b"cookie", cookie_str.encode("latin-1")))
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/test",
        "scheme": scheme,
        "headers": raw_headers,
        "query_string": b"",
        "server": ("127.0.0.1", 8090),
    }
    return Request(scope)


def _make_record(rec_id: str = "exec-1", **overrides: Any) -> ExecutionRecord:
    defaults: dict[str, Any] = {
        "id": rec_id,
        "status": ExecutionStatus.QUEUED,
        "event_name": "Push Hook",
        "object_kind": "push",
        "project_name": "demo",
        "project_namespace": "team/demo",
        "git_ssh_url": "file:///tmp/demo.git",
        "branch_name": "main",
        "tag_name": "",
        "commit_sha": "abcdef12",
        "commit_title": "init",
        "commit_message": "init",
        "triggered_by_name": "Alice",
        "triggered_by_username": "alice",
        "triggered_by_email": "alice@example.com",
        "mr_iid": None,
        "mr_title": "",
        "mr_source_branch": "",
        "mr_target_branch": "",
        "changed_files": [],
        "commits": [],
        "variables": {},
        "steps": [],
        "pipeline_config_source": ".gitlab-ci.yml",
        "temp_workspace_path": "",
        "cleanup_verified": False,
        "clone_duration_ms": 0,
        "total_duration_ms": 0,
        "error_message": "",
        "raw_payload": {
            "object_kind": "push",
            "ref": "refs/heads/main",
            "after": "abcdef12",
            "project": {"name": "demo", "git_ssh_url": "file:///tmp/demo.git"},
        },
        "created_at": ExecutionRecord.utc_now_iso(),
    }
    defaults.update(overrides)
    return ExecutionRecord(**defaults)


def _make_context() -> GitLabContext:
    return GitLabContext(
        event_name="Push Hook",
        object_kind="push",
        x_gitlab_event="Push Hook",
        x_gitlab_event_uuid="",
        project_id=1,
        project_name="demo",
        project_path_with_namespace="team/demo",
        project_web_url="",
        git_ssh_url="file:///tmp/demo.git",
        git_http_url="",
        default_branch="main",
        ref="refs/heads/main",
        branch_name="main",
        tag_name="",
        is_tag=False,
        before_sha="",
        after_sha="abcdef12",
        checkout_sha="abcdef12",
        commit_message="init",
        commit_title="init",
        total_commits_count=1,
        triggered_by_name="Alice",
        triggered_by_username="alice",
        triggered_by_email="alice@example.com",
        triggered_by_id=1,
        triggered_by_avatar="",
    )


# ---------------------------------------------------------------------------
# app/auth.py
# ---------------------------------------------------------------------------


def test_auth_csrf_origin_https_cookies_and_passwords(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = AppConfig(config_path=tmp_path / "config.yaml", auth=AuthConfig(enabled=True))
    repo = SQLiteAuditRepository(tmp_path / "audit.db")
    repo.initialize()

    # Empty & malformed CSRF token
    assert auth_mod.verify_csrf_token("") is False
    assert auth_mod.verify_csrf_token("bad-token") is False

    # Cross-origin rejected
    cross_req = _make_request(headers={"host": "app.local", "origin": "https://evil.example"})
    with pytest.raises(HTTPException) as exc_cross:
        auth_mod.verify_same_origin(cross_req)
    assert exc_cross.value.status_code == 403

    # HTTPS detection variants + Partitioned cookie set & clear
    assert auth_mod.is_https_request(_make_request(headers={"x-forwarded-proto": "https"})) is True
    assert auth_mod.is_https_request(_make_request(scheme="https")) is True
    assert auth_mod.is_https_request(_make_request(headers={"origin": "https://foxpipe.local"})) is True
    assert auth_mod.is_https_request(_make_request(headers={"x-forwarded-host": "my-app.run.app"})) is True

    https_req = _make_request(scheme="https")
    resp = Response()
    user = auth_mod.AuthenticatedUser(username="alice", display_name="Alice", email="a@e.com", auth_source="local")
    auth_mod.set_session_cookie(resp, https_req, user, 3600)
    assert "Partitioned" in resp.headers.get("set-cookie", "")

    resp_clear = Response()
    auth_mod.clear_session_cookie(resp_clear, https_req)
    assert "Max-Age=0" in resp_clear.headers.get("set-cookie", "")

    # get_session_user invalid payload dict without "u" & bad signature
    bad_payload_cookie = auth_mod._get_serializer().dumps({"not_u": "x"})
    assert auth_mod.get_session_user(_make_request(cookies={auth_mod.SESSION_COOKIE_NAME: bad_payload_cookie}), cfg) is None
    assert auth_mod.get_session_user(_make_request(cookies={auth_mod.SESSION_COOKIE_NAME: "tampered"}), cfg) is None

    # _verify_scrypt_hash malformed format
    assert auth_mod._verify_scrypt_hash("pw", "not-scrypt") is False

    # ADMIN_PASSCODE env claiming & auth
    monkeypatch.setenv("ADMIN_PASSCODE", "supersecret99")
    assert auth_mod.is_local_admin_claimed(repo) is True
    with pytest.raises(ValueError, match="already been configured"):
        auth_mod.claim_local_admin("admin", "password1234", repo)
    env_ok = auth_mod.authenticate_local_admin("admin", "supersecret99", repo)
    assert env_ok.success is True and env_ok.user is not None
    # Non-matching username falls through to failure
    assert auth_mod.authenticate_local_admin("other", "supersecret99", repo).success is False
    monkeypatch.delenv("ADMIN_PASSCODE", raising=False)

    # Unclaimed local admin checks & empty password
    assert auth_mod.authenticate_local_admin("admin", "", repo).success is False
    assert auth_mod.authenticate_local_admin("admin", "wrongpass", repo).error_message == "No local user account configured yet."

    # claim_local_admin validation errors
    with pytest.raises(ValueError, match="Username must"):
        auth_mod.claim_local_admin("x", "password1234", repo)
    with pytest.raises(ValueError, match="at least 8"):
        auth_mod.claim_local_admin("admin", "short", repo)

    # Valid claim & legacy fallback auth with empty username
    claimed = auth_mod.claim_local_admin("admin", "AdminPass123!", repo)
    assert claimed.username == "admin"
    legacy_res = auth_mod.authenticate_local_admin("", "AdminPass123!", repo)
    assert legacy_res.success is True
    assert auth_mod.authenticate_local_admin("admin", "WrongPass!", repo).success is False

    # create_local_user_account validation errors
    with pytest.raises(ValueError, match="Username"):
        auth_mod.create_local_user_account("?", "longenough", repo)
    with pytest.raises(ValueError, match="at least 8"):
        auth_mod.create_local_user_account("bob", "short", repo)
    with pytest.raises(ValueError, match="256"):
        auth_mod.create_local_user_account("bob", "x" * 257, repo)
    with pytest.raises(ValueError, match="Role"):
        auth_mod.create_local_user_account("bob", "Password123", repo, role="superhero")

    auth_mod.create_local_user_account("bob", "Password123", repo, display_name="Bob", role="operator")
    # Re-create duplicate raises ValueError
    with pytest.raises(ValueError, match="already exists"):
        auth_mod.create_local_user_account("bob", "Password123", repo)

    # change_local_user_password validation errors
    with pytest.raises(ValueError, match="at least 8"):
        auth_mod.change_local_user_password("bob", "123", repo)
    with pytest.raises(ValueError, match="256"):
        auth_mod.change_local_user_password("bob", "x" * 257, repo)
    with pytest.raises(ValueError, match="not found"):
        auth_mod.change_local_user_password("nobody", "Password123", repo)

    # update_local_user_account errors
    with pytest.raises(ValueError, match="not found"):
        auth_mod.update_local_user_account("nobody", "D", "", "operator", "admin", cfg, repo)
    with pytest.raises(ValueError, match="Role"):
        auth_mod.update_local_user_account("bob", "D", "", "badrole", "admin", cfg, repo)
    with pytest.raises(ValueError, match="own active account"):
        auth_mod.update_local_user_account("bob", "D", "", "operator", "bob", cfg, repo, is_active=False)
    with pytest.raises(ValueError, match="do not match"):
        auth_mod.update_local_user_account("bob", "D", "", "operator", "admin", cfg, repo, new_password="Password123", confirm_password="other")
    with pytest.raises(ValueError, match="at least 8"):
        auth_mod.update_local_user_account("bob", "D", "", "operator", "admin", cfg, repo, new_password="123", confirm_password="123")
    with pytest.raises(ValueError, match="256"):
        auth_mod.update_local_user_account("bob", "D", "", "operator", "admin", cfg, repo, new_password="x" * 257, confirm_password="x" * 257)

    # toggle_local_user_status + last active user lock protection + remove_local_user_account
    with pytest.raises(ValueError, match="not found"):
        auth_mod.toggle_local_user_status("nobody", "admin", cfg, repo)
    with pytest.raises(ValueError, match="own active account"):
        auth_mod.toggle_local_user_status("bob", "bob", cfg, repo)

    # Disable bob, then cannot disable or delete last active user admin
    assert auth_mod.toggle_local_user_status("bob", "admin", cfg, repo) is False
    # Disabled bob cannot log in
    assert auth_mod.authenticate_local_admin("bob", "Password123", repo).success is False
    # Re-enable bob then disable via update_local_user_account when only 1 active left
    assert auth_mod.toggle_local_user_status("bob", "admin", cfg, repo) is True
    assert auth_mod.toggle_local_user_status("bob", "admin", cfg, repo) is False
    with pytest.raises(ValueError, match="last active"):
        auth_mod.toggle_local_user_status("admin", "other_admin", cfg, repo)
    with pytest.raises(ValueError, match="last active"):
        auth_mod.update_local_user_account("admin", "Admin", "", "admin", "other_admin", cfg, repo, is_active=False)
    with pytest.raises(ValueError, match="last active"):
        auth_mod.remove_local_user_account("admin", "other_admin", cfg, repo)

    # remove_local_user_account self / missing / success
    with pytest.raises(ValueError, match="not found"):
        auth_mod.remove_local_user_account("nobody", "admin", cfg, repo)
    with pytest.raises(ValueError, match="own active"):
        auth_mod.remove_local_user_account("admin", "admin", cfg, repo)
    auth_mod.remove_local_user_account("bob", "admin", cfg, repo)
    assert repo.get_local_user("bob") is None

    # Access helper edge cases: repository exception in is_global_admin, missing user, no repo role, can_access_execution empty repo id
    bad_repo = SimpleNamespace(
        get_local_user=lambda _u: (_ for _ in ()).throw(RuntimeError("db down")),
        get_user_repository_memberships=lambda _u: [RepositoryUserAccess(repository_id="r1", username="op1", role="operator")],
    )
    op_user = auth_mod.AuthenticatedUser(username="op1", display_name="Op", email="", auth_source="local", role="operator")
    assert auth_mod.is_global_admin(op_user, cfg, bad_repo) is False  # type: ignore[arg-type]

    no_user_repo = SimpleNamespace(
        get_local_user=lambda _u: None,
        get_user_repository_memberships=lambda _u: [],
    )
    assert auth_mod.is_global_admin(op_user, cfg, no_user_repo) is False  # type: ignore[arg-type]
    assert auth_mod.has_repository_role(op_user, "r1", "viewer", cfg, no_user_repo) is False  # type: ignore[arg-type]
    assert auth_mod.can_access_execution(op_user, "", cfg, no_user_repo) is False  # type: ignore[arg-type]

    # Auth disabled -> returns operator user; legacy hash wrong pass -> failure; LDAP user -> global admin
    cfg_disabled = AppConfig(config_path=tmp_path / "config.yaml", auth=AuthConfig(enabled=False))
    disabled_user = auth_mod.get_session_user(_make_request(), cfg_disabled)
    assert disabled_user is not None and disabled_user.auth_source == "disabled"
    assert auth_mod.is_global_admin(op_user, cfg_disabled, no_user_repo) is True  # type: ignore[arg-type]
    assert auth_mod.get_repository_role(op_user, "r1", cfg_disabled, no_user_repo) == "admin"  # type: ignore[arg-type]

    legacy_repo = SQLiteAuditRepository(tmp_path / "legacy_auth.db")
    legacy_repo.initialize()
    legacy_repo.set_auth_setting("local_admin_username", "rootop")
    legacy_repo.set_auth_setting("local_admin_hash", auth_mod._hash_passcode("Secret1234!"))
    assert auth_mod.authenticate_local_admin("rootop", "WrongSecret1", legacy_repo).success is False

    # Membership lookup & execution access positive/negative paths
    assert auth_mod.has_repository_role(op_user, "r1", "viewer", cfg, bad_repo) is True  # type: ignore[arg-type]
    assert auth_mod.can_access_execution(op_user, "r1", cfg, bad_repo) is True  # type: ignore[arg-type]
    assert auth_mod.can_access_execution(op_user, "r9", cfg, bad_repo) is False  # type: ignore[arg-type]


def test_auth_ldap_search_bind_direct_bind_and_connection_test(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ldap3.core.exceptions import LDAPException

    # Entry helpers including attribute read failure branches
    class _BrokenEntry:
        @property
        def displayName(self) -> Any:
            raise RuntimeError("attr error")

        @property
        def memberOf(self) -> Any:
            raise RuntimeError("list error")

    assert auth_mod._entry_attr(_BrokenEntry(), "displayName") == ""
    assert auth_mod._entry_list(_BrokenEntry(), "memberOf") == []
    assert auth_mod._entry_list(SimpleNamespace(memberOf=SimpleNamespace(values=[])), "memberOf") == []

    # Fake Server & Connection state machine
    behavior = {
        "svc_bind": True,
        "svc_search": True,
        "svc_entries": True,
        "user_bind": True,
        "user_search_raise": False,
        "raise_ldap": False,
        "groups": ["cn=ci-users,ou=groups,dc=example,dc=com"],
    }

    class _AttrVal:
        def __init__(self, v: Any) -> None:
            self.value = v
            self.values = v if isinstance(v, list) else [v]

    class _FakeServer:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

    class _FakeConnection:
        def __init__(self, server: Any, user: str | None = None, password: str | None = None, **kwargs: Any) -> None:
            self.user = user
            self.entries: list[Any] = []

        def __enter__(self) -> _FakeConnection:
            return self

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
            return False

        def open(self) -> bool:
            if behavior["raise_ldap"]:
                raise LDAPException("connect failed")
            return True

        def start_tls(self) -> bool:
            return True

        def bind(self) -> bool:
            if behavior["raise_ldap"]:
                raise LDAPException("bind failed")
            if self.user == "cn=svc,dc=example,dc=com":
                return bool(behavior["svc_bind"])
            return bool(behavior["user_bind"])

        def search(self, **kwargs: Any) -> bool:
            if self.user == "cn=svc,dc=example,dc=com":
                if behavior["svc_entries"]:
                    self.entries = [
                        SimpleNamespace(
                            entry_dn="uid=alice,ou=people,dc=example,dc=com",
                            displayName=_AttrVal("Alice LDAP"),
                            cn=_AttrVal("Alice"),
                            mail=_AttrVal("alice@example.com"),
                            memberOf=_AttrVal(behavior["groups"]),
                        )
                    ]
                else:
                    self.entries = []
                return bool(behavior["svc_search"])
            if behavior["user_search_raise"]:
                raise LDAPException("search timeout")
            self.entries = [
                SimpleNamespace(
                    entry_dn="uid=alice,ou=people,dc=example,dc=com",
                    displayName=_AttrVal("Alice Direct"),
                    cn=_AttrVal("Alice"),
                    mail=_AttrVal("alice@example.com"),
                    memberOf=_AttrVal(behavior["groups"]),
                )
            ]
            return True

    monkeypatch.setattr(auth_mod, "Server", _FakeServer)
    monkeypatch.setattr(auth_mod, "Connection", _FakeConnection)

    # Empty credentials
    cfg_sb = AppConfig(
        config_path=tmp_path / "config.yaml",
        auth=AuthConfig(
            enabled=True,
            ldap=LDAPConfig(
                enabled=True,
                auth_mode="search_bind",
                bind_dn="cn=svc,dc=example,dc=com",
                bind_password_env="LDAP_TEST_PW",
                start_tls=True,
                allowed_group_dn="cn=ci-users,ou=groups,dc=example,dc=com",
            ),
        ),
    )
    assert auth_mod.authenticate_ldap("", "", cfg_sb).success is False

    # Missing bind password env
    monkeypatch.delenv("LDAP_TEST_PW", raising=False)
    assert auth_mod.authenticate_ldap("alice", "pw", cfg_sb).success is False

    monkeypatch.setenv("LDAP_TEST_PW", "svc-secret")
    # Service bind failure
    behavior["svc_bind"] = False
    assert auth_mod.authenticate_ldap("alice", "pw", cfg_sb).error_message == "LDAP service bind failed."
    assert auth_mod.test_ldap_connection(cfg_sb)[0] is False

    # User not found in search
    behavior["svc_bind"] = True
    behavior["svc_entries"] = False
    assert auth_mod.authenticate_ldap("alice", "pw", cfg_sb).error_message == "Invalid LDAP credentials."

    # Group mismatch
    behavior["svc_entries"] = True
    behavior["groups"] = ["cn=other,dc=example,dc=com"]
    assert "not a member" in auth_mod.authenticate_ldap("alice", "pw", cfg_sb).error_message

    # Search-bind success & test_ldap_connection search_bind success
    behavior["groups"] = ["cn=ci-users,ou=groups,dc=example,dc=com"]
    ok_sb = auth_mod.authenticate_ldap("alice", "pw", cfg_sb)
    assert ok_sb.success is True and ok_sb.user is not None and ok_sb.user.display_name == "Alice LDAP"
    assert auth_mod.test_ldap_connection(cfg_sb)[0] is True

    # Direct bind with start_tls + user_bind fail + user_search LDAPException ignored + direct_bind test_ldap_connection
    cfg_db = AppConfig(
        config_path=tmp_path / "config.yaml",
        auth=AuthConfig(
            enabled=True,
            ldap=LDAPConfig(enabled=True, auth_mode="direct_bind", start_tls=True, base_dn="dc=example,dc=com"),
        ),
    )
    behavior["user_bind"] = False
    assert auth_mod.authenticate_ldap("alice", "badpw", cfg_db).error_message == "Invalid LDAP credentials."
    behavior["user_bind"] = True
    behavior["user_search_raise"] = True
    ok_db = auth_mod.authenticate_ldap("alice", "pw", cfg_db)
    assert ok_db.success is True
    assert auth_mod.test_ldap_connection(cfg_db)[0] is True

    # LDAPException caught cleanly in authenticate_ldap and test_ldap_connection
    behavior["raise_ldap"] = True
    assert auth_mod.authenticate_ldap("alice", "pw", cfg_db).success is False
    assert auth_mod.test_ldap_connection(cfg_db)[0] is False


# ---------------------------------------------------------------------------
# app/worker.py
# ---------------------------------------------------------------------------


def test_worker_recompute_status_and_step_actions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # recompute_execution_status edge cases (lines 59-101)
    r_empty = _make_record("r-empty", steps=[])
    worker_mod.recompute_execution_status(r_empty)
    assert r_empty.status == ExecutionStatus.QUEUED

    r_running = _make_record("r-run", steps=[{"status": "running"}])
    worker_mod.recompute_execution_status(r_running)
    assert r_running.status == ExecutionStatus.RUNNING

    r_fail = _make_record("r-fail", steps=[{"name": "build", "status": "failed", "exit_code": 2}])
    worker_mod.recompute_execution_status(r_fail)
    assert r_fail.status == ExecutionStatus.FAILED and "exit code 2" in r_fail.error_message

    r_canceled = _make_record("r-canc", steps=[{"name": "build", "status": "canceled", "when": "on_success"}])
    worker_mod.recompute_execution_status(r_canceled)
    assert r_canceled.status == ExecutionStatus.FAILED and "canceled" in r_canceled.error_message

    r_none_ok = _make_record("r-none", steps=[{"name": "skip", "status": "skipped"}], error_message="")
    worker_mod.recompute_execution_status(r_none_ok)
    assert r_none_ok.status == ExecutionStatus.FAILED and "No pipeline steps" in r_none_ok.error_message

    # PipelineWorkerManager tests
    repo = SQLiteAuditRepository(tmp_path / "worker.db")
    repo.initialize()
    cfg = AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=PipelineConfig(temp_base_dir=str(tmp_path / "ws"), max_background_workers=1),
    )
    broker = ExecutionLogBroker()
    mgr = worker_mod.PipelineWorkerManager(cfg, repo, broker)

    # Validation & missing record / missing step errors (lines 212, 220, 229)
    with pytest.raises(worker_mod.StepActionError) as exc_bad:
        mgr.perform_step_action("x", 1, "invalid_action", "admin")
    assert exc_bad.value.status_code == 400

    with pytest.raises(worker_mod.StepActionError) as exc_404:
        mgr.perform_step_action("missing", 1, "set_ok", "admin")
    assert exc_404.value.status_code == 404

    rec_base = _make_record(
        "rec-actions",
        status=ExecutionStatus.FAILED,
        steps=[
            {"step_index": 1, "name": "build", "status": "running", "when": "on_success"},
            {"step_index": 2, "name": "deploy", "status": "waiting_confirmation", "when": "manual"},
            {"step_index": 3, "name": "cleanup", "status": "pending", "when": "on_success"},
        ],
    )
    repo.create_execution(rec_base)

    with pytest.raises(worker_mod.StepActionError) as exc_step_404:
        mgr.perform_step_action("rec-actions", 99, "set_ok", "admin")
    assert exc_step_404.value.status_code == 404

    # Simulate execution active & queued conflicts
    with mgr._lock:
        mgr._active_jobs["rec-actions"] = {"id": "rec-actions", "status": "running"}
        mgr._cancel_events["rec-actions"] = threading.Event()

    # 1) set_ok while running + active -> 409 (line 238)
    with pytest.raises(worker_mod.StepActionError) as exc_ok_run:
        mgr.perform_step_action("rec-actions", 1, "set_ok", "admin")
    assert exc_ok_run.value.status_code == 409

    # 2) confirm waiting_confirmation while active -> 409 (line 433), confirm pending while active -> succeeds (407-431)
    with pytest.raises(worker_mod.StepActionError) as exc_conf_wait:
        mgr.perform_step_action("rec-actions", 2, "confirm", "admin")
    assert exc_conf_wait.value.status_code == 409

    res_preconfirm = mgr.perform_step_action("rec-actions", 3, "confirm", "admin")
    assert res_preconfirm["background_started"] is False

    # 3) rerun while active -> 409 (line 453), rerun pending step -> 409 invalid status (line 448)
    with pytest.raises(worker_mod.StepActionError) as exc_rerun_bad:
        mgr.perform_step_action("rec-actions", 3, "rerun", "admin")
    assert exc_rerun_bad.value.status_code == 409

    # Mark step 1 succeeded and verify rerun blocked while active
    rec_base.steps[0]["status"] = "succeeded"
    repo.update_execution(rec_base)
    with pytest.raises(worker_mod.StepActionError) as exc_rerun_active:
        mgr.perform_step_action("rec-actions", 1, "rerun", "admin")
    assert exc_rerun_active.value.status_code == 409

    # 4) confirm on succeeded step -> 409 invalid state (line 403), cancel on succeeded step -> 409 invalid state (line 277)
    with pytest.raises(worker_mod.StepActionError):
        mgr.perform_step_action("rec-actions", 1, "confirm", "admin")
    with pytest.raises(worker_mod.StepActionError):
        mgr.perform_step_action("rec-actions", 1, "cancel", "admin")

    # 5) cancel pending step while active (non-running, lines 344-368) + cancel while idle (lines 371-399)
    res_cancel_pending = mgr.perform_step_action("rec-actions", 3, "cancel", "admin")
    assert res_cancel_pending["step"]["status"] == "canceled"

    with mgr._lock:
        mgr._active_jobs.pop("rec-actions", None)
    res_cancel_idle = mgr.perform_step_action("rec-actions", 2, "cancel", "admin")
    assert res_cancel_idle["step"]["status"] == "canceled"

    # set_ok when finished_at is None and inactive sets finished_at (line 251)
    r_nofin = _make_record("r-nofin", finished_at=None, steps=[{"step_index": 1, "name": "s1", "status": "failed"}])
    repo.create_execution(r_nofin)
    res_nofin = mgr.perform_step_action("r-nofin", 1, "set_ok", "admin")
    assert res_nofin["execution_status"] == "succeeded"
    assert repo.get_execution("r-nofin").finished_at is not None  # type: ignore[union-attr]

    # 6) cancel queued item removes it from _pending_queue (lines 285-320) & get_queue_position
    gate = threading.Event()
    monkeypatch.setattr(mgr, "_run_pipeline", lambda *a, **kw: gate.wait(timeout=3))
    r_blocker = _make_record("r-blk")
    r_queued = _make_record(
        "r-q",
        steps=[
            {"step_index": 1, "name": "s1", "status": "pending"},
            {"step_index": 2, "name": "s2", "status": "pending"},
        ],
    )
    repo.create_execution(r_blocker)
    repo.create_execution(r_queued)
    f_blk = mgr.submit(r_blocker, _make_context())
    f_q = mgr.submit(r_queued, _make_context())
    assert mgr.get_queue_position("r-q") == 1
    assert mgr.get_queue_position("not-queued") is None

    res_cancel_q = mgr.perform_step_action("r-q", 1, "cancel", "admin")
    assert res_cancel_q["step"]["status"] == "canceled"
    gate.set()
    f_blk.result(timeout=5)
    f_q.result(timeout=5)
    monkeypatch.undo()

    # 7) Shutdown prevents submit and _enqueue_single_step_locked (lines 152-153, 476)
    mgr.shutdown(wait=True)
    f_rej = mgr.submit(_make_record("r-rej"), _make_context())
    with pytest.raises(RuntimeError, match="shutting down"):
        f_rej.result()
    with mgr._lock:
        with pytest.raises(worker_mod.StepActionError) as exc_503:
            mgr._enqueue_single_step_locked(rec_base, rec_base.steps, 0, 1, "rerun", "admin")
        assert exc_503.value.status_code == 503


def test_worker_execution_paths_cancellation_and_single_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = SQLiteAuditRepository(tmp_path / "exec_paths.db")
    repo.initialize()
    cfg = AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=PipelineConfig(temp_base_dir=str(tmp_path / "ws"), max_background_workers=2),
    )
    broker = ExecutionLogBroker()
    mgr = worker_mod.PipelineWorkerManager(cfg, repo, broker)

    ctx = _make_context()
    # 1) _worker_entry exception propagation (lines 626-628)
    monkeypatch.setattr(mgr, "_run_pipeline", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("worker boom")))
    r_boom = _make_record("r-boom")
    repo.create_execution(r_boom)
    f_boom = mgr.submit(r_boom, ctx)
    with pytest.raises(RuntimeError, match="worker boom"):
        f_boom.result(timeout=5)
    monkeypatch.undo()

    # 2) Pre-canceled before clone + during clone (lines 840-841, 860-861, 1105-1110, 1122-1123)
    r_pre = _make_record("r-pre")
    repo.create_execution(r_pre)
    with mgr._lock:
        mgr._cancel_events["r-pre"] = threading.Event()
        mgr._cancel_events["r-pre"].set()
        mgr._cancel_actors["r-pre"] = "alice"
    mgr._run_pipeline(r_pre, ctx, cfg)
    assert r_pre.status == ExecutionStatus.FAILED and "canceled" in r_pre.error_message.lower()

    # Cancel during clone_and_inspect_repository -> triggers line 860-861
    r_mid = _make_record("r-mid")
    repo.create_execution(r_mid)
    with mgr._lock:
        ev_mid = threading.Event()
        mgr._cancel_events["r-mid"] = ev_mid
        mgr._cancel_actors["r-mid"] = "alice"

    def _fake_clone_sets_cancel(**kw: Any) -> Any:
        ev_mid.set()
        return SimpleNamespace(clone_duration_ms=5, discovered_changed_files=[{"path": "a.py", "change_type": "modified"}], checked_out_sha="deadbeef")

    monkeypatch.setattr(worker_mod, "create_temp_workspace", lambda c, eid: tmp_path / "ws" / eid)
    monkeypatch.setattr(worker_mod, "clone_and_inspect_repository", _fake_clone_sets_cancel)
    monkeypatch.setattr(worker_mod, "secure_cleanup_workspace", lambda d, eid: True)
    mgr._run_pipeline(r_mid, ctx, cfg)
    assert "during clone" in r_mid.error_message
    monkeypatch.undo()

    # 3) _run_pipeline full flow covering live step cancel, extra env vars, failed step skipping, and cancel_event after execution
    r_full = _make_record(
        "r-full",
        repository_id="repo-1",
        rerun_of_id="orig-0",
        changed_files=[{"path": "README.md", "change_type": "modified"}],
        variables={"FOXPIPE_TRIGGER_SOURCE": "webhook"},
        config_snapshot="not-a-dict",  # type: ignore[arg-type]
    )
    repo.create_execution(r_full)
    with mgr._lock:
        mgr._cancel_events["r-full"] = threading.Event()
        mgr._canceled_steps["r-full"] = {1}
        mgr._cancel_actors["r-full"] = "bob"

    ws_full = tmp_path / "ws" / "r-full"
    ws_full.mkdir(parents=True)
    monkeypatch.setattr(worker_mod, "create_temp_workspace", lambda c, eid: ws_full)
    monkeypatch.setattr(
        worker_mod,
        "clone_and_inspect_repository",
        lambda **kw: SimpleNamespace(clone_duration_ms=5, discovered_changed_files=[{"path": "new.py", "change_type": "added"}], checked_out_sha="12345678"),
    )
    monkeypatch.setattr(
        worker_mod,
        "load_repository_pipeline_steps",
        lambda *a, **kw: (
            [
                PipelineStepSpec(name="s1", command="echo 1"),
                PipelineStepSpec(name="s2", command="echo 2"),
                PipelineStepSpec(name="s3", command="echo 3"),
            ],
            ".gitlab-ci.yml",
        ),
    )

    def _fake_exec_steps(**kw: Any) -> tuple[list[PipelineStepResult], bool, str]:
        kw["on_command"]({"one_line": "gcl"})
        kw["on_step_start"](1, PipelineStepSpec(name="s1", command="echo 1"))
        r1 = PipelineStepResult(step_index=1, name="s1", command="echo 1", exit_code=1, stdout="", stderr="", duration_ms=5, status="failed")
        kw["on_step_complete"]([r1])
        return [r1], False, "canceled"

    monkeypatch.setattr(worker_mod, "execute_pipeline_steps", _fake_exec_steps)
    monkeypatch.setattr(worker_mod, "secure_cleanup_workspace", lambda d, eid: True)
    ctx_no_sha = replace(ctx, checkout_sha="", after_sha="")
    mgr._run_pipeline(r_full, ctx_no_sha, cfg)
    assert r_full.status == ExecutionStatus.FAILED
    assert r_full.steps[0]["status"] == "canceled"
    assert r_full.steps[1]["status"] == "skipped"
    monkeypatch.undo()

    # 4) _run_single_step branches: missing step_index, pre-canceled, mid-clone cancel, step_res=None, Exception
    r_single = _make_record(
        "r-single",
        repository_id="repo-1",
        rerun_of_id="orig-1",
        changed_files=[{"path": "x.py", "change_type": "modified"}],
        variables={"FOXPIPE_TRIGGER_SOURCE": "local_hook"},
        config_snapshot="not-a-dict",  # type: ignore[arg-type]
        steps=[{"step_index": 1, "name": "deploy", "command": "echo deploy", "when": "manual"}],
    )
    repo.create_execution(r_single)

    # Missing step index (lines 670-672)
    mgr._run_single_step(r_single, ctx, cfg, step_index=999, action="confirm", actor="alice")

    # Pre-canceled (line 685, 771-784)
    with mgr._lock:
        mgr._cancel_events["r-single"] = threading.Event()
        mgr._cancel_events["r-single"].set()
        mgr._cancel_actors["r-single"] = "alice"
    mgr._run_single_step(r_single, ctx, cfg, step_index=1, action="confirm", actor="alice")
    assert r_single.steps[0]["status"] == "canceled"

    # Mid-clone cancel (line 698)
    with mgr._lock:
        ev_s = threading.Event()
        mgr._cancel_events["r-single"] = ev_s
    ws_s = tmp_path / "ws" / "r-single"
    ws_s.mkdir(parents=True, exist_ok=True)
    monkeypatch.setattr(worker_mod, "create_temp_workspace", lambda c, eid: ws_s)
    monkeypatch.setattr(worker_mod, "clone_and_inspect_repository", lambda **kw: (ev_s.set(), SimpleNamespace(clone_duration_ms=2, discovered_changed_files=[], checked_out_sha="aa"))[1])
    monkeypatch.setattr(worker_mod, "secure_cleanup_workspace", lambda d, eid: True)
    mgr._run_single_step(r_single, replace(ctx, checkout_sha=""), cfg, step_index=1, action="rerun", actor="alice")
    assert r_single.steps[0]["status"] == "canceled"

    # step_res=None with cancel + command callback + exception path (lines 722-766, 785-799)
    monkeypatch.setattr(worker_mod, "clone_and_inspect_repository", lambda **kw: SimpleNamespace(clone_duration_ms=2, discovered_changed_files=[], checked_out_sha="bb"))
    with mgr._lock:
        ev_s2 = threading.Event()
        mgr._cancel_events["r-single"] = ev_s2
    monkeypatch.setattr(
        worker_mod,
        "execute_single_pipeline_step",
        lambda **kw: (kw["on_command"]({"one_line": "gcl"}), ev_s2.set(), (None, False, "aborted"))[2],
    )
    mgr._run_single_step(r_single, ctx, cfg, step_index=1, action="rerun", actor="alice")
    assert r_single.steps[0]["status"] == "canceled"

    # step_res returned with canceled status and fresh cancel event set mid-run (lines 747-750)
    with mgr._lock:
        ev_s3 = threading.Event()
        mgr._cancel_events["r-single"] = ev_s3
    monkeypatch.setattr(
        worker_mod,
        "execute_single_pipeline_step",
        lambda **kw: (
            ev_s3.set(),
            (PipelineStepResult(step_index=1, name="deploy", command="echo", exit_code=130, stdout="", stderr="", duration_ms=1, status="canceled"), False, "canceled"),
        )[1],
    )
    mgr._run_single_step(r_single, ctx, cfg, step_index=1, action="rerun", actor="alice")
    assert r_single.steps[0]["status"] == "canceled"

    # Unexpected exception in _run_single_step (lines 785-799)
    with mgr._lock:
        mgr._cancel_events.pop("r-single", None)
    monkeypatch.setattr(worker_mod, "execute_single_pipeline_step", lambda **kw: (_ for _ in ()).throw(RuntimeError("boom step")))
    mgr._run_single_step(r_single, ctx, cfg, step_index=1, action="rerun", actor="alice")
    assert r_single.steps[0]["status"] == "failed"

    # Non-canceled failure leaves pending step -> skipped (line 1094) + live _canceled_steps (976, 1009, 1071, 1080, 1082) + RuntimeError (1112-1117)
    r_pfail = _make_record("r-pfail")
    repo.create_execution(r_pfail)
    ws_pfail = tmp_path / "ws" / "r-pfail"
    ws_pfail.mkdir(parents=True)
    monkeypatch.setattr(worker_mod, "create_temp_workspace", lambda c, eid: ws_pfail)
    monkeypatch.setattr(worker_mod, "clone_and_inspect_repository", lambda **kw: SimpleNamespace(clone_duration_ms=1, discovered_changed_files=[], checked_out_sha="aa"))
    monkeypatch.setattr(worker_mod, "load_repository_pipeline_steps", lambda *a, **kw: ([PipelineStepSpec(name="a", command="echo a"), PipelineStepSpec(name="b", command="echo b")], ".gitlab-ci.yml"))
    monkeypatch.setattr(worker_mod, "execute_pipeline_steps", lambda **kw: ([PipelineStepResult(step_index=1, name="a", command="echo a", exit_code=1, stdout="", stderr="", duration_ms=1, status="failed")], False, "step a failed"))
    mgr._run_pipeline(r_pfail, ctx, cfg)
    assert r_pfail.steps[1]["status"] == "skipped"

    r_livec = _make_record("r-livec")
    repo.create_execution(r_livec)
    ws_livec = tmp_path / "ws" / "r-livec"
    ws_livec.mkdir(parents=True)
    monkeypatch.setattr(worker_mod, "create_temp_workspace", lambda c, eid: ws_livec)
    monkeypatch.setattr(worker_mod, "load_repository_pipeline_steps", lambda *a, **kw: ([PipelineStepSpec(name="s1", command="e1"), PipelineStepSpec(name="s2", command="e2"), PipelineStepSpec(name="s3", command="e3"), PipelineStepSpec(name="s4", command="e4")], ".gitlab-ci.yml"))
    with mgr._lock:
        ev_livec = threading.Event()
        mgr._cancel_events["r-livec"] = ev_livec

    def _exec_live_cancel(**kw: Any) -> Any:
        # s1 starts as running (still active)
        kw["on_step_start"](1, PipelineStepSpec(name="s1", command="e1"))
        # Mark step 2 as canceled WITHOUT pre-existing action_note, then call on_step_start(2) -> line 976
        with mgr._lock:
            mgr._canceled_steps.setdefault("r-livec", set()).add(2)
        kw["on_step_start"](2, PipelineStepSpec(name="s2", command="e2"))
        # Mark step 3 canceled WITHOUT action_note right before on_step_complete -> line 1009
        with mgr._lock:
            mgr._canceled_steps["r-livec"].add(3)
        r3 = PipelineStepResult(step_index=3, name="s3", command="e3", exit_code=0, stdout="", stderr="", duration_ms=1, status="succeeded")
        kw["on_step_complete"]([r3])
        # Mark step 3 DB action_note cleared via repo? Simpler: add a 4th step? No, r3 returns with empty action_note; clear step_plan action_note via returning r3 after clearing DB step note!
        rec_db = repo.get_execution("r-livec")
        assert rec_db is not None
        rec_db.steps[2]["action_note"] = ""
        repo.update_execution(rec_db)
        r3_ret = PipelineStepResult(step_index=3, name="s3", command="e3", exit_code=0, stdout="", stderr="", duration_ms=1, status="succeeded")
        return [r3_ret], False, "canceled"

    monkeypatch.setattr(worker_mod, "execute_pipeline_steps", _exec_live_cancel)
    mgr._run_pipeline(r_livec, ctx, cfg)
    assert r_livec.status == ExecutionStatus.FAILED

    # _run_pipeline unexpected exception branch (lines 1112-1117)
    r_exc = _make_record("r-exc")
    repo.create_execution(r_exc)
    monkeypatch.setattr(worker_mod, "clone_and_inspect_repository", lambda **kw: (_ for _ in ()).throw(RuntimeError("boom clone")))
    mgr._run_pipeline(r_exc, ctx, cfg)
    assert r_exc.status == ExecutionStatus.FAILED and "boom clone" in r_exc.error_message

    # Trigger shutdown(wait=True) wait condition loop (line 583-584)
    wait_ev = threading.Event()
    monkeypatch.setattr(mgr, "_run_pipeline", lambda *a, **kw: wait_ev.wait(timeout=2))
    r_wait = _make_record("r-wait")
    repo.create_execution(r_wait)
    mgr.submit(r_wait, ctx)
    t_rel = threading.Timer(0.15, wait_ev.set)
    t_rel.start()
    mgr.shutdown(wait=True)
    t_rel.join(timeout=2)
