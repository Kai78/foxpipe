"""Comprehensive unit tests targeting 100% coverage of core helper modules."""

from __future__ import annotations

import os
import runpy
import sys
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from app import config as config_mod
from app import local_simulator, log_stream, logging_config, rsync_shim, stats, variables_service, webhook_parser
from app.models import ExecutionRecord, ExecutionStatus, PipelineVariableRecord


def _make_exec_record(**overrides: Any) -> ExecutionRecord:
    defaults: dict[str, Any] = {
        "id": "rec-1",
        "status": ExecutionStatus.SUCCEEDED,
        "event_name": "Push Hook",
        "object_kind": "push",
        "project_name": "alpha",
        "project_namespace": "grp/alpha",
        "git_ssh_url": "git@host:grp/alpha.git",
        "branch_name": "main",
        "tag_name": "",
        "commit_sha": "aaa111",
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
        "temp_workspace_path": "/tmp/ws",
        "cleanup_verified": True,
        "clone_duration_ms": 10,
        "total_duration_ms": 100,
        "error_message": "",
        "raw_payload": {},
        "created_at": "2026-06-01T12:00:00Z",
    }
    defaults.update(overrides)
    return ExecutionRecord(**defaults)


# ---------------------------------------------------------------------------
# app/logging_config.py
# ---------------------------------------------------------------------------


def test_logging_config_missing_unreadable_and_filters(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        logging=config_mod.LoggingConfig(log_file=str(tmp_path / "logs" / "app.log"), level="DEBUG"),
    )
    logger = logging_config.configure_logging(cfg)
    assert logging_config.get_logger() is logger
    # Re-configure closes existing handlers
    logging_config.configure_logging(cfg)

    missing_file = tmp_path / "does_not_exist.log"
    assert logging_config.read_recent_log_lines(missing_file) == []

    # Unreadable file -> OSError branch
    unreadable = tmp_path / "unreadable.log"
    unreadable.write_text("line\n", encoding="utf-8")
    orig_read_text = Path.read_text

    def _fail_read_text(self: Path, *args: Any, **kwargs: Any) -> str:
        if self == unreadable:
            raise OSError("permission denied")
        return orig_read_text(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", _fail_read_text)
    assert logging_config.read_recent_log_lines(unreadable) == []
    monkeypatch.undo()

    # Pipe-delimited + plain unstructured lines + level filter
    sample_log = tmp_path / "sample.log"
    sample_log.write_text(
        "2026-01-01 00:00:00 | INFO    | started ok\n"
        "unstructured raw traceback line\n"
        "2026-01-01 00:00:01 | ERROR   | boom happened\n",
        encoding="utf-8",
    )
    err_only = logging_config.read_recent_log_lines(sample_log, limit=50, level_filter="ERROR")
    assert len(err_only) == 1
    assert err_only[0]["message"] == "boom happened"
    all_lines = logging_config.read_recent_log_lines(sample_log, limit=50, level_filter="ALL")
    assert len(all_lines) == 3
    assert all_lines[1]["timestamp"] == "" and all_lines[1]["level"] == "INFO"


# ---------------------------------------------------------------------------
# app/stats.py
# ---------------------------------------------------------------------------


def test_stats_helpers_edge_cases() -> None:
    # _parse_utc_iso: empty, naive (gets UTC tzinfo), invalid ValueError
    assert stats._parse_utc_iso("") is None
    assert stats._parse_utc_iso(None) is None
    naive = stats._parse_utc_iso("2026-01-01T12:00:00")
    assert naive is not None and naive.tzinfo == timezone.utc
    assert stats._parse_utc_iso("not-an-iso") is None

    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
    # Invalid days falls back to "all", empty records gives p95_duration_ms=0
    empty_res = stats.compute_pipeline_statistics([], days="invalid-days", now_utc=now)
    assert empty_res["days"] == "all"
    assert empty_res["p95_duration_ms"] == 0

    # Historical records older than 7 days skipped when days="7"; also date outside 14-day window + running status in daily bucket
    old_rec = _make_exec_record(
        id="old-1",
        status=ExecutionStatus.SUCCEEDED,
        created_at=(now - timedelta(days=40)).isoformat(),
        total_duration_ms=100,
    )
    active_recent = _make_exec_record(
        id="act-1",
        status=ExecutionStatus.RUNNING,
        created_at=(now - timedelta(days=1)).isoformat(),
        total_duration_ms=0,
    )
    # Filtered days="7": skips old_rec (line 47), keeps active_recent (line 113 active bucket)
    res_7 = stats.compute_pipeline_statistics([old_rec, active_recent], days="7", now_utc=now)
    assert res_7["total"] == 1
    assert res_7["active"] == 1

    # Only old historical records in "all" mode triggers fallback base_dates (line 121)
    res_hist = stats.compute_pipeline_statistics([old_rec], days="all", now_utc=now)
    assert len(res_hist["daily_series"]) == 14
    assert res_hist["total"] == 1


# ---------------------------------------------------------------------------
# app/webhook_parser.py
# ---------------------------------------------------------------------------


def test_webhook_parser_edge_cases() -> None:
    # _clean_int invalid TypeError/ValueError
    assert webhook_parser._clean_int("not-int") is None
    assert webhook_parser._clean_int(object()) is None  # type: ignore[arg-type]

    # _extract_branch_and_tag tag_push without refs/tags/ prefix
    assert webhook_parser._extract_branch_and_tag("v1.0.0", "tag_push") == ("", "v1.0.0", True)

    # _flatten_scalar_variables empty sanitized key (e.g., "---")
    flat = webhook_parser._flatten_scalar_variables({"---": "ignored", "ok": "val"})
    assert "GITLAB_RAW_OK" in flat

    # Non-dict item in commits + author recovery + checkout_sha recovery + fallback commit_title from top message & mr_title
    ctx1 = webhook_parser.parse_gitlab_webhook(
        {
            "object_kind": "push",
            "ref": "refs/heads/main",
            "after": "0" * 40,
            "commits": [
                "not-a-dict",
                {
                    "id": "abcdef123456",
                    "message": "Commit body line",
                    "author": {"name": "Commit Author", "email": "ca@example.com"},
                },
            ],
            "project": {"name": "demo"},
        }
    )
    assert ctx1.triggered_by_name == "Commit Author"
    assert ctx1.triggered_by_email == "ca@example.com"
    assert ctx1.checkout_sha == "abcdef123456"

    # Top-level message fallback when no commits (lines 172-173)
    ctx_msg = webhook_parser.parse_gitlab_webhook(
        {
            "object_kind": "tag_push",
            "ref": "v0.1.0",
            "message": "Tag line 1\nLine 2",
            "project": {"name": "demo"},
        }
    )
    assert ctx_msg.commit_title == "Tag line 1"

    # Merge request with commit_title fallback from mr_title + assignees/reviewers + _derive_event_header custom kind
    ctx_mr = webhook_parser.parse_gitlab_webhook(
        {
            "object_kind": "merge_request",
            "project": {"name": "demo"},
            "object_attributes": {
                "iid": 9,
                "title": "MR Title Only",
                "source_branch": "feat/x",
                "target_branch": "main",
            },
            "assignees": [{"username": "dev1"}],
            "reviewers": [{"name": "Reviewer Name"}],
        }
    )
    assert ctx_mr.commit_title == "MR Title Only"
    assert ctx_mr.mr_assignees == ["dev1"]
    assert ctx_mr.mr_reviewers == ["Reviewer Name"]
    assert webhook_parser._derive_event_header("custom_kind", "Custom Event") == "Custom Event"

    # Merge request fallback line 239 (empty commit title) & line 258 (branch_name fallback)
    ctx_mr_existing_commit = webhook_parser.parse_gitlab_webhook(
        {
            "object_kind": "merge_request",
            "project": {"name": "demo"},
            "commits": [{"id": "111", "message": ""}],
            "object_attributes": {"title": "From MR Title"},
        }
    )
    assert ctx_mr_existing_commit.commit_title == "From MR Title"

    ctx_branch_only = webhook_parser.parse_gitlab_webhook(
        {"object_kind": "push", "ref": "refs/heads/feature/solo", "project": {"name": "demo"}}
    )
    assert ctx_branch_only.commit_title == "Event on feature/solo"

    # synthesize_payload_from_record for branch and tag
    rec = _make_exec_record(id="e1", status=ExecutionStatus.FAILED, object_kind="tag_push", branch_name="", tag_name="v1.0")
    synth = webhook_parser.synthesize_payload_from_record(rec)
    assert synth["ref"] == "refs/tags/v1.0"
    rec_branch = _make_exec_record(id="e2", branch_name="develop", tag_name="")
    assert webhook_parser.synthesize_payload_from_record(rec_branch)["ref"] == "refs/heads/develop"


# ---------------------------------------------------------------------------
# app/log_stream.py
# ---------------------------------------------------------------------------


def test_execution_log_broker_edge_cases() -> None:
    broker = log_stream.ExecutionLogBroker(max_executions=10)

    # init_stream twice hits update-existing branch (line 44)
    broker.init_stream("e1", status="queued")
    broker.init_stream("e1", status="running")

    # set_status & reopen_stream on uninitialized execution IDs (lines 51-52, 62-63)
    broker.set_status("e_new", "running")
    broker.reopen_stream("e_reopen_new", "running")
    broker.reopen_stream("e_reopen_new", "running")  # existing stream path

    # append empty list guard (mock splitlines scenario via empty string returns [""], so monkeypatch unlikely needed unless text="")
    # Actually line 78: lines = text.splitlines() if text else [""] -> what if text="\n"? "\n".splitlines() == [""], always non-empty unless subclasses; wait "\x0b" is single line.
    # Let's cover lines 85-86 (append before init_stream) & 103-104 (mark_done before init_stream)
    broker.append("e_uninit_append", "stdout", "auto-created line")
    broker.mark_done("e_uninit_done", "failed")

    # read_since completely unknown execution returns status="unknown" (lines 149-156)
    unknown = broker.read_since("never-seen", after_seq=0, fallback_record=None)
    assert unknown["status"] == "unknown"
    assert unknown["done"] is True

    # set_steps on uninitialized execution ID (lines 72-73) + append str subclass with empty splitlines (line 80)
    broker.set_steps("e_steps_first", [{"name": "s1"}])

    class _EmptySplitStr(str):
        def splitlines(self, keepends: bool = False) -> list[str]:
            return []

    broker.append("e_steps_first", "stdout", _EmptySplitStr("ignored"))

    # _hydrate_from_record with stderr + error_message (lines 192, 195)
    rec = _make_exec_record(
        id="e_hyd",
        status=ExecutionStatus.FAILED,
        steps=[{"step_index": 1, "name": "test", "command": "false", "stdout": "out", "stderr": "err line", "exit_code": 1, "duration_ms": 5}],
        error_message="Step failed",
    )
    hyd = broker.read_since("e_hyd", after_seq=0, fallback_record=rec)
    assert any(c["stream"] == "stderr" and "err line" in c["text"] for c in hyd["chunks"])
    assert any(c["stream"] == "error" and "Step failed" in c["text"] for c in hyd["chunks"])

    # _evict_if_needed with done stream evicted and active stream re-queued & loop broken (lines 206-211)
    small_broker = log_stream.ExecutionLogBroker(max_executions=10)
    small_broker.init_stream("done-0", status="running")
    small_broker.mark_done("done-0", "succeeded")
    for i in range(9):
        small_broker.init_stream(f"act-{i}", status="running")
    # 11th triggers eviction of done-0 (popped & removed)
    small_broker.init_stream("act-9", status="running")
    assert "done-0" not in small_broker._streams
    # 12th sees act-0 (not done), re-appends it and breaks loop cleanly
    small_broker.init_stream("act-10", status="running")
    assert len(small_broker._streams) == 11


# ---------------------------------------------------------------------------
# app/variables_service.py
# ---------------------------------------------------------------------------


def test_variables_service_validation_encryption_and_masking(monkeypatch: pytest.MonkeyPatch) -> None:
    @dataclass
    class _FakeVarRepo:
        settings: dict[str, str] = field(default_factory=dict)
        rows: dict[tuple[str, str], PipelineVariableRecord] = field(default_factory=dict)

        def get_auth_setting(self, key: str) -> str | None:
            return self.settings.get(key)

        def set_auth_setting(self, key: str, value: str) -> None:
            self.settings[key] = value

        def get_pipeline_variable(self, repository_id: str, name: str) -> PipelineVariableRecord | None:
            return self.rows.get((repository_id, name))

        def upsert_pipeline_variable(self, record: PipelineVariableRecord) -> None:
            self.rows[(record.repository_id, record.name)] = record

        def list_pipeline_variables(self, repository_id: str) -> list[PipelineVariableRecord]:
            return [r for (rid, _), r in self.rows.items() if rid == repository_id]

    repo = _FakeVarRepo()
    monkeypatch.delenv("FOXPIPE_SECRETS_KEY", raising=False)

    # Validate variable names (empty, invalid regex, reserved)
    with pytest.raises(ValueError):
        variables_service.validate_variable_name("   ")
    with pytest.raises(ValueError):
        variables_service.validate_variable_name("123BAD")
    with pytest.raises(ValueError):
        variables_service.validate_variable_name("PATH")

    # decrypt_secret branches (empty, legacy plain, wrong parts, bad base64 padding, tampered MAC, round-trip)
    assert variables_service.decrypt_secret("", repo) == ""
    assert variables_service.decrypt_secret("legacy-plain", repo) == "legacy-plain"
    with pytest.raises(ValueError, match="Corrupted"):
        variables_service.decrypt_secret("enc:v1:only:two", repo)
    with pytest.raises(ValueError, match="Malformed"):
        variables_service.decrypt_secret("enc:v1:a:b:c", repo)  # length 1 triggers binascii padding Error

    # save_pipeline_variable + resolve_execution_variables + serialize_variables_for_ui (hits all remaining lines)
    sec_rec = variables_service.save_pipeline_variable(
        repo, repository_id="", name="GLOBAL_SEC", value="super-secret-value", is_secret=True, description="secret", updated_by="admin"
    )
    plain_rec = variables_service.save_pipeline_variable(
        repo, repository_id="", name="GLOBAL_VAR", value="plain-val", is_secret=False, description="plain", updated_by="admin"
    )
    assert variables_service.decrypt_secret(sec_rec.value, repo) == "super-secret-value"
    # Existing secret tampered MAC
    parts = sec_rec.value.split(":")
    parts[3] = parts[3][:-2] + ("AA" if not parts[3].endswith("AA") else "BB")
    with pytest.raises(ValueError, match="integrity"):
        variables_service.decrypt_secret(":".join(parts), repo)

    # Override GLOBAL_SEC as non-secret in repo to exercise lines 242-243, keep SECRET_TWO
    variables_service.save_pipeline_variable(
        repo, repository_id="r1", name="GLOBAL_SEC", value="overridden-plain", is_secret=False, description="", updated_by="u"
    )
    variables_service.save_pipeline_variable(
        repo, repository_id="r1", name="REPO_SEC", value="repo-secret-xyz", is_secret=True, description="sec", updated_by="u"
    )
    runtime_env, audit_env, sec_keys, sec_vals = variables_service.resolve_execution_variables(
        repo, "r1", {"INLINE": "contains repo-secret-xyz"}
    )
    assert runtime_env["GLOBAL_SEC"] == "overridden-plain"
    assert audit_env["REPO_SEC"] == variables_service.MASKED_PLACEHOLDER
    assert variables_service.MASKED_PLACEHOLDER in audit_env["INLINE"]
    assert "REPO_SEC" in sec_keys and "repo-secret-xyz" in sec_vals
    ui_secrets, ui_vars = variables_service.serialize_variables_for_ui([sec_rec, plain_rec])
    assert len(ui_secrets) == 1 and len(ui_vars) == 1

    # save_pipeline_variable errors: null byte, >32KB, empty secret, short secret
    with pytest.raises(ValueError, match="null"):
        variables_service.save_pipeline_variable(
            repo, repository_id="", name="OK_VAR", value="a\x00b", is_secret=False, description="", updated_by="u"
        )
    with pytest.raises(ValueError, match="32 KB"):
        variables_service.save_pipeline_variable(
            repo, repository_id="", name="OK_VAR", value="x" * 33000, is_secret=False, description="", updated_by="u"
        )
    with pytest.raises(ValueError, match="empty"):
        variables_service.save_pipeline_variable(
            repo, repository_id="", name="SEC_VAR", value="", is_secret=True, description="", updated_by="u"
        )
    with pytest.raises(ValueError, match="at least"):
        variables_service.save_pipeline_variable(
            repo, repository_id="", name="SEC_VAR", value="abc", is_secret=True, description="", updated_by="u"
        )

    # mask_command_args handling split "--variable", "SECRET=val", "--variable" non-kv, AND "--variable=SECRET=val"
    masked_cmd = variables_service.mask_command_args(
        ["gitlab-ci-local", "--variable", "MY_SEC=super-secret-value", "--variable", "plain-super-secret-value", "--variable=MY_SEC=super-secret-value"],
        secret_keys={"MY_SEC"},
        secret_values=["super-secret-value"],
    )
    assert masked_cmd[2] == f"MY_SEC={variables_service.MASKED_PLACEHOLDER}"
    assert masked_cmd[4] == f"plain-{variables_service.MASKED_PLACEHOLDER}"
    assert masked_cmd[5] == f"--variable=MY_SEC={variables_service.MASKED_PLACEHOLDER}"


# ---------------------------------------------------------------------------
# app/config.py
# ---------------------------------------------------------------------------


def test_config_validation_and_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = config_mod.AppConfig(config_path=tmp_path / "config.yaml")

    # validate_project_subpath empty & outside PROJECT_ROOT
    with pytest.raises(ValueError):
        cfg.validate_project_subpath("  ", "SSH Key Path")
    with pytest.raises(ValueError):
        cfg.validate_project_subpath("/tmp/outside_foxpipe_root", "SSH Key Path")

    # validate_database_path: empty, wrong extension, outside allowed_dir
    with pytest.raises(ValueError):
        cfg.validate_database_path("  ")
    with pytest.raises(ValueError):
        cfg.validate_database_path("data/audit.txt")
    with pytest.raises(ValueError):
        cfg.validate_database_path("/tmp/not_in_data/audit.db")

    # validate_ldap_server_uri & validate_logo_url
    with pytest.raises(ValueError):
        config_mod.validate_ldap_server_uri("http://bad.local")
    assert config_mod.validate_logo_url("") == ""
    assert config_mod.validate_logo_url("https://example.com/logo.png") == "https://example.com/logo.png"
    assert config_mod.validate_logo_url("/static/uploads/logo.png") == "/static/uploads/logo.png"
    with pytest.raises(ValueError):
        config_mod.validate_logo_url("/static/../secret.png")
    with pytest.raises(ValueError):
        config_mod.validate_logo_url("ftp://example.com/logo.png")

    # listener flags / modes
    assert config_mod.listener_flags_from_mode("webhooks") == (True, False)
    assert config_mod.listener_flags_from_mode("local_hooks") == (False, True)
    assert config_mod.listener_flags_from_mode("disabled") == (False, False)
    assert config_mod.listener_flags_from_mode("other") == (True, True)
    assert config_mod.listener_mode_from_flags(True, False) == "webhooks"
    assert config_mod.listener_mode_from_flags(False, True) == "local_hooks"
    assert config_mod.listener_mode_from_flags(False, False) == "disabled"
    assert config_mod.describe_listener_mode(True, False) == "Webhooks Only"
    assert config_mod.describe_listener_mode(False, True) == "Local Hooks Only"
    assert config_mod.describe_listener_mode(False, False) == "Disabled"

    # validate_database_vendor_config error paths
    for kwargs in [
        dict(engine="postgresql", host="", port=5432, name="db", user="u", password_env="PW", ssl_mode="prefer", connect_timeout_seconds=5),
        dict(engine="postgresql", host="db", port=0, name="db", user="u", password_env="PW", ssl_mode="prefer", connect_timeout_seconds=5),
        dict(engine="postgresql", host="db", port=5432, name="", user="u", password_env="PW", ssl_mode="prefer", connect_timeout_seconds=5),
        dict(engine="postgresql", host="db", port=5432, name="db", user="", password_env="PW", ssl_mode="prefer", connect_timeout_seconds=5),
        dict(engine="postgresql", host="db", port=5432, name="db", user="u", password_env="BAD-PW", ssl_mode="prefer", connect_timeout_seconds=5),
        dict(engine="mariadb", host="db", port=3306, name="db", user="u", password_env="PW", ssl_mode="bogus", connect_timeout_seconds=5),
    ]:
        with pytest.raises(ValueError):
            config_mod.validate_database_vendor_config(**kwargs)  # type: ignore[arg-type]

    # load_config env overrides ignored when invalid
    monkeypatch.setenv("RUNNER_CONFIG_PATH", "/tmp/bad.txt")
    monkeypatch.setenv("RUNNER_DB_PATH", "/tmp/bad.txt")
    monkeypatch.setenv("RUNNER_DB_ENGINE", "unknown_db")
    loaded = config_mod.load_config(tmp_path / "missing.yaml")
    assert loaded.database.engine == "sqlite"
    monkeypatch.delenv("RUNNER_CONFIG_PATH", raising=False)
    monkeypatch.delenv("RUNNER_DB_PATH", raising=False)
    monkeypatch.delenv("RUNNER_DB_ENGINE", raising=False)

    # update_database_path_in_yaml + get_redacted_yaml_preview (missing file -> empty dict -> yaml dump)
    assert config_mod.get_redacted_yaml_preview(cfg).strip() == "{}"
    config_mod.update_database_path_in_yaml(cfg, "data/updated.db")
    assert cfg.config_path.exists()

    # restore_execution_config with None snapshot and with empty default_scripts fallback
    assert config_mod.restore_execution_config(cfg, None) is cfg
    restored = config_mod.restore_execution_config(cfg, {"pipeline": {"default_scripts": []}})
    assert len(restored.pipeline.default_scripts) == len(cfg.pipeline.default_scripts)

    # apply_repository_config covering ssh_strict invalid, fallback_config_filenames list, default_scripts list with valid and empty items
    @dataclass
    class _RepoObj:
        webhook_secret: str = "sec"
        allowed_events: list[str] = field(default_factory=lambda: ["Push Hook"])
        allowed_repo_hosts: list[str] = field(default_factory=lambda: ["git.example.com"])
        config_overrides: dict[str, Any] = field(
            default_factory=lambda: {
                "ssh_strict_host_key_checking": "invalid-mode",
                "fallback_config_filenames": ["custom.yml"],
                "default_scripts": [{"name": "Run", "command": "echo ok"}],
            }
        )

    applied1 = config_mod.apply_repository_config(cfg, _RepoObj())
    assert applied1.ssh.strict_host_key_checking == cfg.ssh.strict_host_key_checking
    assert applied1.pipeline.fallback_config_filenames == ["custom.yml"]
    assert applied1.pipeline.default_scripts[0].name == "Run"

    # When default_scripts list has only blank commands, falls back to base_config scripts (lines 856-857)
    _RepoObj_blank = _RepoObj(config_overrides={"default_scripts": [{"name": "Blank", "command": "   "}]})
    applied2 = config_mod.apply_repository_config(cfg, _RepoObj_blank)
    assert applied2.pipeline.default_scripts == cfg.pipeline.default_scripts

    # When repo has empty allowed_events/allowed_repo_hosts and no default_scripts override (lines 768, 772, 862)
    _RepoObj_empty = _RepoObj(allowed_events=[], allowed_repo_hosts=[], config_overrides={})
    applied3 = config_mod.apply_repository_config(cfg, _RepoObj_empty)
    assert applied3.webhook.allowed_events == cfg.webhook.allowed_events
    assert applied3.pipeline.default_scripts == cfg.pipeline.default_scripts


# ---------------------------------------------------------------------------
# app/local_simulator.py
# ---------------------------------------------------------------------------


def test_local_simulator_edge_cases(tmp_path: Path) -> None:
    # Corrupted/incomplete bare repo directory without HEAD/.gitlab-ci.yml gets cleanly wiped and rebuilt (line 33)
    broken_bare = tmp_path / "demo-service.git"
    broken_bare.mkdir(parents=True)
    (broken_bare / "HEAD").write_text("ref: refs/heads/missing\n", encoding="utf-8")

    info = local_simulator.ensure_sample_bare_repository(tmp_path)
    assert Path(info["repo_path"]).exists()

    # tag_push and merge_request simulated payloads
    h_tag, p_tag = local_simulator.build_simulated_webhook_payload("tag_push", info)
    assert h_tag["X-Gitlab-Event"] == "Tag Push Hook"
    assert p_tag["object_kind"] == "tag_push"

    h_mr, p_mr = local_simulator.build_simulated_webhook_payload("merge_request", info)
    assert h_mr["X-Gitlab-Event"] == "Merge Request Hook"
    assert p_mr["object_kind"] == "merge_request"


# ---------------------------------------------------------------------------
# app/rsync_shim.py
# ---------------------------------------------------------------------------


def test_rsync_shim_full_behavior(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Missing --exclude-from file is safe no-op
    excludes: list[str] = []
    rsync_shim._read_exclude_file(str(tmp_path / "nope.txt"), excludes)
    assert excludes == []

    # Fewer than 2 positional args returns 0 cleanly
    monkeypatch.setattr(sys, "argv", ["rsync", "-a", "--delete"])
    assert rsync_shim.main() == 0

    src = tmp_path / "src"
    dst = tmp_path / "dst"
    src.mkdir()
    (src / "keep.txt").write_text("keep", encoding="utf-8")
    (src / "skip.tmp").write_text("skip", encoding="utf-8")
    (src / "sub").mkdir()
    (src / "sub" / "nested_dir").mkdir()
    (src / "sub" / "nested_dir" / "deep.txt").write_text("deep", encoding="utf-8")
    (src / "sub" / "nested.txt").write_text("nested", encoding="utf-8")
    (src / "ignored_dir").mkdir()
    (src / "ignored_dir" / "inside.txt").write_text("ignored", encoding="utf-8")
    os.symlink("keep.txt", src / "link_ok")

    excl_file = tmp_path / "excludes.txt"
    excl_file.write_text("# comment\n*.tmp\nignored_dir/**\n/\n", encoding="utf-8")

    files_from = tmp_path / "files.txt"
    files_from.write_text("\n./\n./keep.txt\nsub\nlink_ok\nignored_dir\n", encoding="utf-8")

    # --files-from + --exclude-from= + --exclude + --delete
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "rsync",
            "-a",
            "--delete",
            f"--exclude-from={excl_file}",
            "--exclude",
            "*.bak",
            f"--files-from={files_from}",
            str(src),
            str(dst),
        ],
    )
    assert rsync_shim.main() == 0
    assert (dst / "keep.txt").exists()
    assert (dst / "sub" / "nested.txt").exists()
    assert (dst / "link_ok").is_symlink()
    assert not (dst / "ignored_dir").exists()

    # Overwrite symlink via _copy_entry + space-separated --exclude-from / --files-from / --exclude=
    (dst / "stale.txt").write_text("stale", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "rsync",
            "--exclude-from",
            str(excl_file),
            "--exclude=*.tmp",
            "--files-from",
            str(files_from),
            str(src),
            str(dst),
        ],
    )
    assert rsync_shim.main() == 0

    # Full directory walk with --delete wiping previous dst and dst inside src protection
    dst2 = src / "nested_dst"
    dst2.mkdir()
    (dst2 / "old.txt").write_text("old", encoding="utf-8")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "rsync",
            "-a",
            "--delete",
            f"--exclude-from={excl_file}",
            str(src),
            str(dst2),
        ],
    )
    assert rsync_shim.main() == 0
    assert (dst2 / "keep.txt").exists()
    assert not (dst2 / "old.txt").exists()
    assert not (dst2 / "ignored_dir").exists()

    # Cover __main__ guard via runpy
    monkeypatch.setattr(sys, "argv", ["app.rsync_shim", "-a"])
    with pytest.raises(SystemExit) as sys_exit:
        runpy.run_module("app.rsync_shim", run_name="__main__")
    assert sys_exit.value.code == 0
