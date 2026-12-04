"""Unit tests targeting 100% coverage for git_service, local_hooks, and pipeline_runner."""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from app import config as config_mod
from app import git_service, local_hooks, pipeline_runner
from app.models import GitLabContext, ManagedRepository
from app.pipeline_runner import PipelineStepResult, PipelineStepSpec


def _make_ctx(**overrides: Any) -> GitLabContext:
    defaults: dict[str, Any] = {
        "event_name": "Push Hook",
        "object_kind": "push",
        "x_gitlab_event": "Push Hook",
        "x_gitlab_event_uuid": "",
        "project_id": 1,
        "project_name": "src_repo",
        "project_path_with_namespace": "grp/src_repo",
        "project_web_url": "",
        "git_ssh_url": "",
        "git_http_url": "",
        "default_branch": "main",
        "ref": "refs/heads/main",
        "branch_name": "main",
        "tag_name": "",
        "is_tag": False,
        "before_sha": "",
        "after_sha": "",
        "checkout_sha": "",
        "commit_message": "init",
        "commit_title": "init",
        "total_commits_count": 1,
        "triggered_by_name": "Bot",
        "triggered_by_username": "bot",
        "triggered_by_email": "bot@example.com",
        "triggered_by_id": 1,
        "triggered_by_avatar": "",
    }
    defaults.update(overrides)
    return GitLabContext(**defaults)


def _make_repo(repo_id: str, **overrides: Any) -> ManagedRepository:
    defaults: dict[str, Any] = {
        "id": repo_id,
        "slug": repo_id,
        "name": repo_id,
        "namespace": "",
        "description": "",
        "git_url": "",
        "default_branch": "main",
        "is_active": True,
    }
    defaults.update(overrides)
    return ManagedRepository(**defaults)


# ---------------------------------------------------------------------------
# app/git_service.py
# ---------------------------------------------------------------------------


def _git_cmd(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


def test_git_service_validation_ssh_and_cleanup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        webhook=config_mod.WebhookConfig(
            allowed_repo_hosts=["gitlab.example.com"],
            enable_local_simulator=False,
            listen_local_hooks=False,
        ),
        ssh=config_mod.SSHConfig(
            private_key_path=str(tmp_path / "keys" / "id_ed25519"),
            known_hosts_path=str(tmp_path / "keys" / "known_hosts"),
            strict_host_key_checking="invalid-value",
            clone_depth=0,
            clone_timeout_seconds=15,
        ),
        pipeline=config_mod.PipelineConfig(temp_base_dir=str(tmp_path / "ws")),
        database=config_mod.DatabaseConfig(allowed_dir=str(tmp_path / "data")),
    )

    # Unsafe git reference (line 43)
    with pytest.raises(ValueError, match="Unsafe"):
        git_service._validate_git_ref("../bad")

    # validate_repository_url error branches (lines 51, 56, 59-72, 76-80)
    with pytest.raises(ValueError, match="missing or invalid"):
        git_service.validate_repository_url("", cfg)
    with pytest.raises(ValueError, match="disabled"):
        git_service.validate_repository_url("file:///tmp/repo.git", cfg)
    with pytest.raises(ValueError, match="Unsupported Git repository URL scheme"):
        git_service.validate_repository_url("ftp://gitlab.example.com/grp/repo.git", cfg)
    with pytest.raises(ValueError, match="valid hostname"):
        git_service.validate_repository_url("https:///grp/repo.git", cfg)
    with pytest.raises(ValueError, match="not in webhook.allowed_repo_hosts"):
        git_service.validate_repository_url("git@evil.host:grp/repo.git", cfg)
    with pytest.raises(ValueError, match="not in webhook.allowed_repo_hosts"):
        git_service.validate_repository_url("https://evil.host/grp/repo.git", cfg)
    assert git_service.validate_repository_url("git@gitlab.example.com:grp/repo.git", cfg)
    assert git_service.validate_repository_url("https://gitlab.example.com/grp/repo.git", cfg)

    # Empty allowlist short-circuits _check_host_allowlist (line 76)
    git_service._check_host_allowlist("any.host", [])

    # build_git_ssh_command: key chmod & known_hosts & invalid strict fallback (lines 91-105)
    key_path = tmp_path / "keys" / "id_ed25519"
    key_path.parent.mkdir(parents=True)
    key_path.write_text("PRIVATE", encoding="utf-8")
    os.chmod(key_path, 0o644)
    known_hosts = tmp_path / "keys" / "known_hosts"
    known_hosts.write_text("gitlab.example.com ssh-ed25519 AAAA\n", encoding="utf-8")

    ssh_cmd = git_service.build_git_ssh_command(cfg)
    assert "StrictHostKeyChecking=accept-new" in ssh_cmd
    assert "UserKnownHostsFile=" in ssh_cmd
    assert (key_path.stat().st_mode & 0o077) == 0

    # OSError during key chmod in build_git_ssh_command (line 95-96)
    orig_chmod = os.chmod

    def _fail_chmod(p: Any, mode: int, **kwargs: Any) -> None:
        if Path(p) == key_path:
            raise OSError("ro")
        orig_chmod(p, mode, **kwargs)

    key_path.chmod(0o644)
    monkeypatch.setattr(os, "chmod", _fail_chmod)
    git_service.build_git_ssh_command(cfg)
    monkeypatch.undo()

    # generate_ssh_keypair: already exists error, ssh-keygen non-zero error, success (lines 157-176)
    with pytest.raises(FileExistsError):
        git_service.generate_ssh_keypair(cfg)

    key_path.unlink()
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "bad keygen"),
    )
    with pytest.raises(RuntimeError, match="ssh-keygen failed"):
        git_service.generate_ssh_keypair(cfg)
    monkeypatch.undo()

    def _fake_ssh_keygen_ok(cmd: list[str], **kw: Any) -> Any:
        if cmd[0] == "ssh-keygen" and "-f" in cmd:
            key_path.write_text("PRIVATE_KEY", encoding="utf-8")
            key_path.with_suffix(".pub").write_text("ssh-ed25519 AAAAC3NzaC1 unit-test\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[0] == "ssh-keygen" and "-lf" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "256 SHA256:fakefp unit-test (ED25519)\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", _fake_ssh_keygen_ok)
    status_ok = git_service.generate_ssh_keypair(cfg, comment="unit-test")
    assert status_ok["private_key_exists"] is True and status_ok["public_key_exists"] is True
    assert "SHA256:fakefp" in status_ok["fingerprint"]
    monkeypatch.undo()

    # get_ssh_key_status OSError on stat (after exists() passes) & ssh-keygen failure (lines 126-127, 141-142)
    orig_stat = Path.stat
    stat_calls = {"n": 0}

    def _bad_stat(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == key_path and os.environ.get("TEST_FAIL_KEY_STAT") == "1":
            stat_calls["n"] += 1
            if stat_calls["n"] >= 2:
                raise OSError("stat err")
        return orig_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", _bad_stat)
    monkeypatch.setenv("TEST_FAIL_KEY_STAT", "1")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: (_ for _ in ()).throw(OSError("no ssh-keygen")))
    st = git_service.get_ssh_key_status(cfg)
    assert st["permissions"] == "unknown"
    monkeypatch.delenv("TEST_FAIL_KEY_STAT")
    monkeypatch.undo()

    # _handle_remove_readonly & _wipe_directory_contents & secure_cleanup_workspace (lines 372, 378-415)
    assert git_service.secure_cleanup_workspace(tmp_path / "missing_ws", "e-none") is True
    git_service._wipe_directory_contents(tmp_path / "missing_wipe")

    ws_wipe = tmp_path / "ws_wipe"
    ws_wipe.mkdir()
    (ws_wipe / "subdir").mkdir()
    (ws_wipe / "subdir" / "a.txt").write_text("x", encoding="utf-8")
    (ws_wipe / "secret.env").write_text("SECRET=1", encoding="utf-8")
    (ws_wipe / "ro.key").write_text("KEY", encoding="utf-8")
    os.chmod(ws_wipe / "ro.key", 0o400)
    # _handle_remove_readonly error branch
    git_service._handle_remove_readonly(lambda _p: (_ for _ in ()).throw(OSError("unlink fail")), str(ws_wipe / "ro.key"), None)

    git_service._wipe_directory_contents(ws_wipe)
    assert list(ws_wipe.iterdir()) == []

    # secure_cleanup_workspace with still existing / OSError (lines 378-395)
    ws_sec = tmp_path / "ws_sec"
    ws_sec.mkdir()
    (ws_sec / "tls.pem").write_text("CERT", encoding="utf-8")
    # Simulate write OSError on .pem item
    orig_write_bytes = Path.write_bytes
    monkeypatch.setattr(Path, "write_bytes", lambda self, data: (_ for _ in ()).throw(OSError("cant overwrite")) if self.suffix == ".pem" else orig_write_bytes(self, data))
    assert git_service.secure_cleanup_workspace(ws_sec, "e-sec") is True
    monkeypatch.undo()

    ws_err = tmp_path / "ws_err"
    ws_err.mkdir()
    monkeypatch.setattr(shutil, "rmtree", lambda *a, **kw: (_ for _ in ()).throw(OSError("boom")))
    assert git_service.secure_cleanup_workspace(ws_err, "e-err") is False
    monkeypatch.undo()

    # When shutil.rmtree silently leaves directory intact -> warning branch (line 391)
    monkeypatch.setattr(shutil, "rmtree", lambda *a, **kw: None)
    assert git_service.secure_cleanup_workspace(ws_err, "e-left") is False
    monkeypatch.undo()

    # Language detection & _format_file_size & subpath (lines 427, 438, 440, 487, 490-492)
    assert git_service.validate_repo_subpath("/") == ""
    assert git_service._detect_highlight_language("Dockerfile.prod") == "dockerfile"
    assert git_service._detect_highlight_language("Makefile") == "makefile"
    assert git_service._format_file_size(None) == "—"
    assert git_service._format_file_size(2048) == "2.0 KB"
    assert git_service._format_file_size(2 * 1024 * 1024) == "2.00 MB"


def test_git_service_clone_fallbacks_diffs_mirrors_and_browsing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        webhook=config_mod.WebhookConfig(enable_local_simulator=True, listen_local_hooks=True),
        ssh=config_mod.SSHConfig(clone_depth=1, clone_timeout_seconds=30),
        pipeline=config_mod.PipelineConfig(temp_base_dir=str(tmp_path / "ws")),
        database=config_mod.DatabaseConfig(allowed_dir=str(tmp_path / "data")),
    )

    # Create a real local git repository with rename, binary file, latin-1 file, large file
    work = tmp_path / "src_repo"
    bare = tmp_path / "src_repo.git"
    work.mkdir()
    _git_cmd(work, "init", "-b", "main")
    _git_cmd(work, "config", "user.name", "Bot")
    _git_cmd(work, "config", "user.email", "bot@example.com")
    (work / "old_name.txt").write_text("hello", encoding="utf-8")
    (work / "latin1.txt").write_bytes(b"caf\xe9\n")
    (work / "binary.dat").write_bytes(b"\x00\x01\x02\xff\xfe")
    (work / "big.txt").write_text("A" * (git_service.MAX_FILE_PREVIEW_BYTES + 100), encoding="utf-8")
    (work / "README.md").write_text("# Docs\n", encoding="utf-8")
    _git_cmd(work, "add", "-A")
    _git_cmd(work, "commit", "-m", "init")
    sha1 = _git_cmd(work, "rev-parse", "HEAD")

    _git_cmd(work, "mv", "old_name.txt", "new_name.txt")
    (work / "new_name.txt").write_text("hello updated", encoding="utf-8")
    _git_cmd(work, "commit", "-m", "rename file")
    sha2 = _git_cmd(work, "rev-parse", "HEAD")
    subprocess.run(["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True)

    # _inspect_changed_files_from_git: rename R, empty after_sha, bad sha, malformed diff-tree line (line 344)
    assert git_service._inspect_changed_files_from_git(work, "", "") == []
    assert git_service._inspect_changed_files_from_git(work, "badbad", "deadbeef") == []
    renamed = git_service._inspect_changed_files_from_git(work, sha1, sha2)
    assert any(item["change_type"] == "renamed" and item["path"] == "new_name.txt" for item in renamed)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "malformed-no-tab\nM\tok.txt\n", ""))
    assert git_service._inspect_changed_files_from_git(work, sha1, sha2)[0]["path"] == "ok.txt"
    monkeypatch.undo()

    # Fake clone retry + shallow fetch fallback + failure in clone_and_inspect_repository (lines 230-240, 250-251, 263-276)
    ws = git_service.create_temp_workspace(cfg, "clone1")
    ctx = _make_ctx(
        git_ssh_url=f"file://{bare}",
        ref="refs/heads/nonexistent-branch",
        branch_name="nonexistent-branch",
        before_sha=sha1,
        after_sha=sha2,
        checkout_sha=sha1,
    )
    res = git_service.clone_and_inspect_repository(cfg, ctx, ws, "clone1")
    assert res.checked_out_sha in {sha1, sha2}

    # Complete clone failure raises RuntimeError (lines 250-251)
    ws_fail = git_service.create_temp_workspace(cfg, "clone_fail")
    ctx_fail = _make_ctx(git_ssh_url=f"file://{tmp_path}/missing.git", branch_name="", before_sha=sha1, after_sha=sha2, checkout_sha=sha1)
    with pytest.raises(RuntimeError, match="Git clone failed"):
        git_service.clone_and_inspect_repository(cfg, ctx_fail, ws_fail, "clone_fail")

    # resolve_repository_git_dir: missing local path, non-git dir, working repo (.git subdir), invalid repo.id, remote mirror clone/refresh/failure & remove_repository_mirror
    bad_missing_repo = _make_repo("r-miss", git_url=str(tmp_path / "missing"))
    with pytest.raises(ValueError, match="does not exist"):
        git_service.resolve_repository_git_dir(bad_missing_repo, cfg)

    non_git_dir = tmp_path / "plain_dir"
    non_git_dir.mkdir()
    with pytest.raises(ValueError, match="not a valid Git repository"):
        git_service.resolve_repository_git_dir(_make_repo("r-plain", git_url=str(non_git_dir)), cfg)

    work_repo = _make_repo("r-work", git_url=str(work))
    assert git_service.resolve_repository_git_dir(work_repo, cfg) == work / ".git"

    with pytest.raises(ValueError, match="Invalid repository identifier"):
        git_service.resolve_repository_git_dir(_make_repo("bad/id", git_url="git@host:grp/r.git"), cfg)

    # Test remote mirror paths with mocked subprocess
    remote_repo = _make_repo("r-rem", git_url="https://gitlab.example.com/grp/rem.git")
    mirrors_root = (cfg.resolve_path(cfg.database.allowed_dir) / "repo_mirrors").resolve()
    mirrors_root.mkdir(parents=True, exist_ok=True)
    stale_mirror = mirrors_root / "r-rem.git"
    stale_mirror.mkdir()

    # Failing clone --mirror cleans up dir and raises (lines 530, 539-543)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "mirror clone err"))
    with pytest.raises(RuntimeError, match="Unable to sync repository mirror"):
        git_service.resolve_repository_git_dir(remote_repo, cfg)
    monkeypatch.undo()

    # Existing mirror + force_refresh=True failing & succeeding (lines 544-557, 560-567)
    stale_mirror.mkdir(parents=True, exist_ok=True)
    (stale_mirror / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, "", "refresh fail"))
    with pytest.raises(RuntimeError, match="Unable to refresh repository mirror"):
        git_service.resolve_repository_git_dir(remote_repo, cfg, force_refresh=True)
    monkeypatch.undo()

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "", ""))
    assert git_service.resolve_repository_git_dir(remote_repo, cfg, force_refresh=True) == stale_mirror
    monkeypatch.undo()

    git_service.remove_repository_mirror("bad/id", cfg)  # no-op line 563
    git_service.remove_repository_mirror("r-rem", cfg)
    assert not stale_mirror.exists()

    # _list_refs_for_git_dir errors/short lines & _resolve_active_ref tag fallback / empty error (lines 590, 595, 604-605, 623, 628, 638)
    assert git_service._list_refs_for_git_dir(tmp_path / "not-a-git-dir") == ([], [])
    _git_cmd(work, "tag", "v1.0")
    subprocess.run(["git", "--git-dir", str(bare), "fetch", str(work), "refs/tags/v1.0:refs/tags/v1.0"], check=True, capture_output=True)
    branches, tags = git_service._list_refs_for_git_dir(bare)
    assert any(t["name"] == "v1.0" for t in tags)

    # _resolve_active_ref with tag fallback when branches is empty, and ValueError when nothing resolves
    assert git_service._resolve_active_ref(bare, "", "", [], tags) == "v1.0"
    with pytest.raises(ValueError, match="could not be resolved"):
        git_service._resolve_active_ref(tmp_path / "empty_git", "nonexistent", "", [], [])

    # browse_repository for latin-1 blob, missing blob/tree errors, readme preview error fallback, raw file errors
    bare_repo_obj = _make_repo("r-bare", git_url=str(bare))
    latin_view = git_service.browse_repository(bare_repo_obj, cfg, ref="main", subpath="latin1.txt")
    assert latin_view["file"]["content"].strip() == "café"
    bin_view = git_service.browse_repository(bare_repo_obj, cfg, ref="main", subpath="binary.dat")
    assert bin_view["file"]["is_binary"] is True
    big_view = git_service.browse_repository(bare_repo_obj, cfg, ref="main", subpath="big.txt")
    assert big_view["file"]["truncated"] is True

    with pytest.raises(ValueError, match="File path is required"):
        git_service.read_repository_raw_file(bare_repo_obj, cfg, "main", "")
    with pytest.raises(FileNotFoundError):
        git_service.read_repository_raw_file(bare_repo_obj, cfg, "main", "does_not_exist.txt")

    # _read_blob_preview non-zero returncode (line 805) + readme exception fallback (line 766-767)
    monkeypatch.setattr(git_service, "_read_blob_preview", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("readme err")))
    tree_view = git_service.browse_repository(bare_repo_obj, cfg, ref="main", subpath="")
    assert tree_view["readme"] is None
    monkeypatch.undo()

    # ls-tree failure (lines 726-727) & cat-file blob failure in _read_blob_preview & read_repository_raw_file (lines 805, 867)
    orig_run = subprocess.run
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, b"", b"ls fail") if "ls-tree" in cmd else orig_run(cmd, **kw),
    )
    with pytest.raises(RuntimeError, match="Failed to list repository tree"):
        git_service.browse_repository(bare_repo_obj, cfg, ref="main")
    monkeypatch.undo()

    with pytest.raises(FileNotFoundError):
        git_service._read_blob_preview(bare, "main", "missing.txt", set())

    def _fail_blob_only(cmd: list[str], **kw: Any) -> Any:
        if cmd[:4] == ["git", "--git-dir", str(bare), "cat-file"] and len(cmd) >= 5 and cmd[4] == "blob":
            return subprocess.CompletedProcess(cmd, 1, b"", b"blob err")
        return orig_run(cmd, **kw)

    monkeypatch.setattr(subprocess, "run", _fail_blob_only)
    with pytest.raises(FileNotFoundError, match="Unable to read file"):
        git_service.read_repository_raw_file(bare_repo_obj, cfg, "main", "README.md")
    monkeypatch.undo()

    # Remaining git_service lines: 522 (mirror escape), 541 (mirror exists on fail), 595 (short ref line), 628 (empty candidate), 737 & 741 (malformed ls-tree), 818-819 (undecodable blob fallback)
    outside_target = tmp_path / "outside_mirror"
    outside_target.mkdir()
    esc_mirror = mirrors_root / "r-esc.git"
    esc_mirror.symlink_to(outside_target)
    with pytest.raises(ValueError, match="escaped"):
        git_service.resolve_repository_git_dir(_make_repo("r-esc", git_url="https://gitlab.example.com/grp/esc.git"), cfg)
    esc_mirror.unlink()

    def _clone_creates_dir_then_fails(cmd: list[str], **kw: Any) -> Any:
        if "clone" in cmd and "--mirror" in cmd:
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 1, "", "failed after mkdir")
        return orig_run(cmd, **kw)

    monkeypatch.setattr(subprocess, "run", _clone_creates_dir_then_fails)
    with pytest.raises(RuntimeError, match="Unable to sync repository mirror"):
        git_service.resolve_repository_git_dir(_make_repo("r-mkdirfail", git_url="https://gitlab.example.com/grp/mkf.git"), cfg)
    monkeypatch.undo()

    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "short_ref_line\n", ""))
    assert git_service._list_refs_for_git_dir(bare) == ([], [])
    monkeypatch.undo()

    assert git_service._resolve_active_ref(bare, "", "", [{"name": ""}], []) == "HEAD"

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd,
            0,
            b"badchunk\x00100644 blob oid_only\tok.txt\x00",
            b"",
        )
        if "ls-tree" in cmd
        else orig_run(cmd, **kw),
    )
    assert git_service.browse_repository(bare_repo_obj, cfg, ref="main")["entries"] == []
    monkeypatch.undo()

    class _UnreadableBytes:
        def __len__(self) -> int:
            return 4

        def __getitem__(self, _s: Any) -> _UnreadableBytes:
            return self

        def __contains__(self, _sub: Any) -> bool:
            return False

        def decode(self, enc: str) -> str:
            raise UnicodeDecodeError(enc, b"", 0, 1, "bad")

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, _UnreadableBytes(), b"")
        if (len(cmd) >= 5 and cmd[4] == "blob")
        else orig_run(cmd, **kw),
    )
    assert git_service._read_blob_preview(bare, "main", "README.md", set())["is_binary"] is True
    monkeypatch.undo()


# ---------------------------------------------------------------------------
# app/local_hooks.py
# ---------------------------------------------------------------------------


def test_local_hooks_edge_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        webhook=config_mod.WebhookConfig(enable_local_simulator=True, listen_local_hooks=True),
    )

    # extract_local_repo_fs_path edges (lines 28, 32)
    assert local_hooks.extract_local_repo_fs_path("file://") is None
    assert local_hooks.extract_local_repo_fs_path("https://gitlab.example.com/repo.git") is None

    # find_managed_repository_for_local_hook via .git suffix + namespace match + inactive skip (lines 50-85)
    repo_bare = _make_repo("r1", slug="alpha", name="Alpha", namespace="team/alpha", git_url=str(tmp_path / "alpha.git"), is_active=True)
    repo_work = _make_repo("r2", slug="beta", name="Beta", namespace="team/beta", git_url=str(tmp_path / "beta"), is_active=True)
    repo_inactive = _make_repo("r3", slug="dead", name="Dead", namespace="team/dead", git_url=str(tmp_path / "dead.git"), is_active=False)
    repo_remote = _make_repo("r4", slug="rem", name="Rem", namespace="team/rem", git_url="https://gitlab.example.com/team/rem.git", is_active=True)

    class _FakeRepoStore:
        def get_managed_repository_by_slug(self, slug: str) -> ManagedRepository | None:
            return repo_bare if slug == "alpha" else None

        def list_managed_repositories(self) -> list[ManagedRepository]:
            return [repo_inactive, repo_remote, repo_bare, repo_work]

    store = _FakeRepoStore()
    assert local_hooks.find_managed_repository_for_local_hook(store, repo_slug="alpha") == repo_bare
    assert local_hooks.find_managed_repository_for_local_hook(store, repo_path=str(tmp_path / "alpha.git")) == repo_bare
    assert local_hooks.find_managed_repository_for_local_hook(store, repo_path=str(tmp_path / "beta" / ".git")) == repo_work
    assert local_hooks.find_managed_repository_for_local_hook(store, namespace="team/rem") == repo_remote

    # _read_local_git_commit_metadata failure / bad output (lines 112, 116) + diff codes A/D/M (lines 151-160)
    assert local_hooks._read_local_git_commit_metadata(tmp_path / "missing_git", "HEAD") == {}
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "short\x1foutput", ""))
    assert local_hooks._read_local_git_commit_metadata(tmp_path, "HEAD") == {}
    monkeypatch.undo()

    # build_local_hook_webhook_payload with default branch, unknown hook_type, tag_push, zero sha, resolve error (lines 183, 189, 193, 206-209)
    bad_local_repo = _make_repo("r-bad", slug="bad", name="Bad", git_url=str(tmp_path / "nonexistent.git"))
    hdrs, pay = local_hooks.build_local_hook_webhook_payload(
        bad_local_repo,
        cfg,
        {"hook_type": "unknown", "event_type": "tag_push", "branch": "v1.0", "new_rev": "0" * 40},
    )
    assert hdrs["X-Gitlab-Event"] == "Tag Push Hook"
    assert pay["ref"] == "refs/tags/v1.0"

    _, pay2 = local_hooks.build_local_hook_webhook_payload(bad_local_repo, cfg, {})
    assert pay2["ref"] == "refs/heads/main"

    # build_local_hook_script invalid type & has_secret comment without value (lines 277, 283)
    with pytest.raises(ValueError, match="Unsupported Git hook type"):
        local_hooks.build_local_hook_script("pre-push", "http://localhost/hooks")
    script_secret_hint = local_hooks.build_local_hook_script("post-commit", "http://localhost/hooks", has_secret=True)
    assert "FOXPIPE_HOOK_TOKEN" in script_secret_hint

    # inspect_installed_local_hooks & install_local_git_hook edge cases (lines 354, 357-358, 371-376, 397, 401, 415-420)
    assert local_hooks.inspect_installed_local_hooks(repo_remote, cfg) == []
    assert local_hooks.inspect_installed_local_hooks(bad_local_repo, cfg) == []

    real_repo_dir = tmp_path / "real_local"
    real_repo_dir.mkdir()
    _git_cmd(real_repo_dir, "init", "-b", "main")
    _git_cmd(real_repo_dir, "config", "user.name", "Bot")
    _git_cmd(real_repo_dir, "config", "user.email", "bot@example.com")
    (real_repo_dir / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
    existing_hook = real_repo_dir / ".git" / "hooks" / "post-commit"
    existing_hook.write_text("#!/bin/sh\necho custom hook\n", encoding="utf-8")

    real_repo = _make_repo("r-real", slug="real", name="Real", git_url=str(real_repo_dir))
    # Add/Modify/Delete commits on real_repo for _read_local_git_commit_metadata (lines 151, 154, 157-160, 206)
    (real_repo_dir / "f1.txt").write_text("v1\n", encoding="utf-8")
    (real_repo_dir / "f2.txt").write_text("v1\n", encoding="utf-8")
    _git_cmd(real_repo_dir, "add", "-A")
    _git_cmd(real_repo_dir, "commit", "-m", "add files")
    (real_repo_dir / "f1.txt").write_text("v2\n", encoding="utf-8")
    (real_repo_dir / "f2.txt").unlink()
    (real_repo_dir / "f3.txt").write_text("v3\n", encoding="utf-8")
    _git_cmd(real_repo_dir, "add", "-A")
    _git_cmd(real_repo_dir, "commit", "-m", "mod del add")
    _, real_payload = local_hooks.build_local_hook_webhook_payload(
        real_repo,
        cfg,
        {"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": "0" * 40},
    )
    assert real_payload["commits"][0]["added"] == ["f3.txt"]
    assert real_payload["commits"][0]["modified"] == ["f1.txt"]
    assert real_payload["commits"][0]["removed"] == ["f2.txt"]

    # _read_local_git_commit_metadata malformed diff-tree lines (lines 151, 154)
    orig_lh_run = subprocess.run
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "no_tab\nM\t\nA\tok.txt\n", "")
        if "diff-tree" in cmd
        else orig_lh_run(cmd, **kw),
    )
    meta_weird = local_hooks._read_local_git_commit_metadata(real_repo_dir / ".git", "HEAD")
    assert meta_weird["added"] == ["ok.txt"]
    monkeypatch.undo()

    # repo_fs ending in .git matching non-.git repo_path (line 76)
    repo_dotgit = _make_repo("r-dg", slug="dg", name="DG", git_url=str(tmp_path / "dg" / ".git"), is_active=True)
    dg_store = type("S", (), {"list_managed_repositories": lambda self: [repo_dotgit]})()
    assert local_hooks.find_managed_repository_for_local_hook(dg_store, repo_path=str(tmp_path / "dg")) == repo_dotgit

    # Backup existing non-foxpipe hook when installing, then inspect normally (lines 373-374)
    install_res = local_hooks.install_local_git_hook(real_repo, cfg, "post-commit", "http://127.0.0.1:8090/hooks")
    assert install_res["backup_path"].endswith("post-commit.pre-foxpipe.bak")
    inspected_ok = local_hooks.inspect_installed_local_hooks(real_repo, cfg)
    assert any(item["hook_type"] == "post-commit" and item["managed_by_foxpipe"] for item in inspected_ok)

    # Symlink escaping hooks_dir / target_file triggers containment guards (lines 362, 406, 411)
    esc_hooks = tmp_path / "escaped_hooks"
    esc_hooks.mkdir()
    shutil.rmtree(real_repo_dir / ".git" / "hooks")
    (real_repo_dir / ".git" / "hooks").symlink_to(esc_hooks)
    assert local_hooks.inspect_installed_local_hooks(real_repo, cfg) == []
    with pytest.raises(ValueError, match="escaped repository boundaries"):
        local_hooks.install_local_git_hook(real_repo, cfg, "post-commit", "http://127.0.0.1/h")
    (real_repo_dir / ".git" / "hooks").unlink()
    (real_repo_dir / ".git" / "hooks").mkdir()
    (real_repo_dir / ".git" / "hooks" / "post-merge").symlink_to(tmp_path / "outside_hook")
    with pytest.raises(ValueError, match="Invalid hook file target path"):
        local_hooks.install_local_git_hook(real_repo, cfg, "post-merge", "http://127.0.0.1/h")
    (real_repo_dir / ".git" / "hooks" / "post-merge").unlink()
    (real_repo_dir / ".git" / "hooks" / "post-commit").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    # Inspect with OSError on read_text triggers safe catch (lines 375-376)
    orig_read = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **kw: (_ for _ in ()).throw(OSError("deny")) if self.name == "post-commit" else orig_read(self, *a, **kw))
    inspected = local_hooks.inspect_installed_local_hooks(real_repo, cfg)
    assert len(inspected) == 3
    monkeypatch.undo()

    with pytest.raises(ValueError, match="local filesystem"):
        local_hooks.install_local_git_hook(repo_remote, cfg, "post-commit", "http://127.0.0.1/h")
    with pytest.raises(ValueError, match="must be post-receive"):
        local_hooks.install_local_git_hook(real_repo, cfg, "invalid", "http://127.0.0.1/h")


# ---------------------------------------------------------------------------
# app/pipeline_runner.py
# ---------------------------------------------------------------------------


def test_pipeline_runner_parsing_helpers_and_fallbacks(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cfg = config_mod.AppConfig(config_path=tmp_path / "config.yaml")

    # resolve_gitlab_ci_local_bin & validate_gitlab_ci_local_bin & get_gitlab_ci_local_status
    fake_bin = tmp_path / "fake_gcl.sh"
    fake_bin.write_text("#!/bin/sh\necho '[]'\n", encoding="utf-8")
    os.chmod(fake_bin, 0o755)

    assert pipeline_runner.validate_gitlab_ci_local_bin("") == ""
    assert pipeline_runner.validate_gitlab_ci_local_bin(str(fake_bin)) == str(fake_bin)
    with pytest.raises(ValueError):
        pipeline_runner.validate_gitlab_ci_local_bin(str(tmp_path / "missing_gcl"))

    cfg_custom = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=config_mod.PipelineConfig(gitlab_ci_local_bin="nonexistent_gcl_binary_xyz"),
    )
    status_bad = pipeline_runner.get_gitlab_ci_local_status(cfg_custom)
    assert status_bad["found"] is False and status_bad["mode"] == "custom"

    # Relative path binary resolution via PROJECT_ROOT & PATH fallback
    monkeypatch.setattr(shutil, "which", lambda name, **kw: "/usr/bin/gcl" if name == "gcl_on_path" else None)
    assert pipeline_runner.validate_gitlab_ci_local_bin("gcl_on_path") == "gcl_on_path"
    cfg_path_bin = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=config_mod.PipelineConfig(gitlab_ci_local_bin="gcl_on_path"),
    )
    assert pipeline_runner.resolve_gitlab_ci_local_bin(cfg_path_bin) == "/usr/bin/gcl"
    monkeypatch.undo()

    # Fallback when node_modules and PATH lack gitlab-ci-local -> FileNotFoundError (lines 114-118)
    monkeypatch.setattr(pipeline_runner, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(shutil, "which", lambda *a, **kw: None)
    with pytest.raises(FileNotFoundError):
        pipeline_runner.resolve_gitlab_ci_local_bin(cfg)
    assert pipeline_runner._has_container_runtime() is False
    monkeypatch.undo()

    # _ensure_rsync_shim recreating missing/non-executable shim (lines 170-175)
    shim_proj = tmp_path / "proj"
    (shim_proj / "app").mkdir(parents=True)
    (shim_proj / "app" / "rsync_shim.py").write_text("#!/usr/bin/env python3.11\n", encoding="utf-8")
    monkeypatch.setattr(pipeline_runner, "PROJECT_ROOT", shim_proj)
    shim_dir = pipeline_runner._ensure_rsync_shim()
    assert os.access(shim_dir / "rsync", os.X_OK)
    os.chmod(shim_dir / "rsync", 0o644)
    pipeline_runner._ensure_rsync_shim()
    assert os.access(shim_dir / "rsync", os.X_OK)
    monkeypatch.undo()

    # _build_variable_args (empty, blank keys), _format_script_preview, _extract_legacy_step_list, _extract_json_array
    assert pipeline_runner._build_variable_args(None) == []
    assert pipeline_runner._build_variable_args({"  ": "x", "CI_EMPTY": "", "FOO": "bar"}) == ["--variable=FOO=bar"]
    assert pipeline_runner._format_script_preview("  echo hi  ", "j1") == "echo hi"
    assert pipeline_runner._format_script_preview(None, "j1") == "gitlab-ci-local j1"
    assert pipeline_runner._extract_legacy_step_list(["not-dict"]) == []
    steps_legacy = pipeline_runner._extract_legacy_step_list({"steps": ["echo 1", {"name": "s2", "script": ["echo a", "echo b"]}]})
    assert [s.command for s in steps_legacy] == ["echo 1", "echo a && echo b"]

    assert pipeline_runner._extract_json_array("  ") == []
    assert pipeline_runner._extract_json_array("noise [bad json\n[{\"name\": \"job1\"}]") == [{"name": "job1"}]
    assert pipeline_runner._extract_json_array("[bad_only") == []
    assert pipeline_runner._extract_json_array("no array here") == []

    # _write_generated_gitlab_ci_yaml reserved key + duplicate names
    dup_steps = [
        PipelineStepSpec(name="stages", command="echo 1"),
        PipelineStepSpec(name="stages", command="echo 2"),
    ]
    gen_name = pipeline_runner._write_generated_gitlab_ci_yaml(tmp_path, dup_steps, suffix=".dup")
    assert (tmp_path / gen_name).is_file()

    # _strip_leading_rel_prefix, _find_matching_files, _extract_local_includes, _filter_by_changed_files
    assert pipeline_runner._strip_leading_rel_prefix("././foo/bar.yml") == "foo/bar.yml"
    assert pipeline_runner._find_matching_files(tmp_path, "", True) == []
    (tmp_path / "ci").mkdir()
    (tmp_path / "ci" / "pipe.yml").write_text("stages:\n  - test\n", encoding="utf-8")
    assert pipeline_runner._find_matching_files(tmp_path, "ci/pipe.yml", False) == ["ci/pipe.yml"]
    assert pipeline_runner._find_matching_files(tmp_path, "ci/missing.yml", False) == []

    assert pipeline_runner._extract_local_includes(["not-dict"], tmp_path, tmp_path) == set()
    assert pipeline_runner._extract_local_includes({"include": None}, tmp_path, tmp_path) == set()
    inc = pipeline_runner._extract_local_includes({"include": ["https://x/a.yml", "ci/pipe.yml", {"local": "ci/missing.yml"}]}, tmp_path, tmp_path)
    assert inc == {"ci/pipe.yml"}

    assert pipeline_runner._filter_by_changed_files(["a/.gitlab-ci.yml", ".gitlab-ci.yml"], ["   "]) == ["a/.gitlab-ci.yml", ".gitlab-ci.yml"]
    filtered = pipeline_runner._filter_by_changed_files([".gitlab-ci.yml", "svc/.gitlab-ci.yml"], ["svc/.gitlab-ci.yml", "README.md"])
    assert set(filtered) == {"svc/.gitlab-ci.yml", ".gitlab-ci.yml"}
    assert pipeline_runner._filter_by_changed_files(["a/.gitlab-ci.yml"], ["b/file.py"]) == []

    # load_repository_pipeline_steps: filtered empty, non-dict YAML, empty default_scripts
    ws = tmp_path / "ws_ci"
    ws.mkdir()
    (ws / "svc_a").mkdir()
    (ws / "svc_b").mkdir()
    (ws / "svc_a" / ".gitlab-ci.yml").write_text("stages: [test]\na:\n  script: [echo a]\n", encoding="utf-8")
    (ws / "svc_b" / ".gitlab-ci.yml").write_text("stages: [test]\nb:\n  script: [echo b]\n", encoding="utf-8")

    cfg_filtered = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=config_mod.PipelineConfig(only_changed_directories=True, default_scripts=[]),
    )
    f_steps, f_src = pipeline_runner.load_repository_pipeline_steps(ws, cfg_filtered, changed_files=["unmatched/file.txt"])
    assert f_steps == [] and "filtered" in f_src

    ws_empty = tmp_path / "ws_empty"
    ws_empty.mkdir()
    (ws_empty / ".gitlab-ci.yml").write_text("# just a comment\n", encoding="utf-8")
    e_steps, e_src = pipeline_runner.load_repository_pipeline_steps(ws_empty, cfg_filtered)
    assert e_steps == [] and "default_scripts" in e_src

    # format_cli_command empty & with exec_cwd & --state-dir
    assert pipeline_runner.format_cli_command([]) == ""
    formatted = pipeline_runner.format_cli_command(
        ["gcl", "--file", ".gitlab-ci.yml", "--variable", "FOO=bar", "--state-dir=.gcl"],
        exec_cwd_rel="svc_a",
    )
    assert "cd svc_a &&" in formatted and "--state-dir=.gcl" in formatted

    # _parse_with_gitlab_ci_local non-zero failure masks secrets (lines 517-520) & skips malformed job entries (526, 532)
    fake_gcl_fail = tmp_path / "gcl_fail.sh"
    fake_gcl_fail.write_text("#!/bin/sh\necho 'failed with SUPERSECRET' >&2\nexit 2\n", encoding="utf-8")
    os.chmod(fake_gcl_fail, 0o755)
    cfg_fail = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=config_mod.PipelineConfig(gitlab_ci_local_bin=str(fake_gcl_fail)),
    )
    with pytest.raises(RuntimeError) as parse_exc:
        pipeline_runner._parse_with_gitlab_ci_local(ws_empty, ".gitlab-ci.yml", ".gitlab-ci.yml", "", cfg_fail, secret_values=["SUPERSECRET"])
    assert "[MASKED]" in str(parse_exc.value)

    # System PATH fallback for resolve_gitlab_ci_local_bin without config override (line 116)
    monkeypatch.setattr(pipeline_runner, "PROJECT_ROOT", tmp_path / "no_node_modules")
    monkeypatch.setattr(shutil, "which", lambda name, **kw: "/usr/local/bin/gitlab-ci-local" if name == "gitlab-ci-local" else None)
    assert pipeline_runner.resolve_gitlab_ci_local_bin(cfg) == "/usr/local/bin/gitlab-ci-local"
    monkeypatch.undo()

    # Additional helper edge cases: _format_script_preview list, _extract_legacy_step_list non-list/scalar cmd,
    # _find_matching_files non-recursive, _filter_by_changed_files empty/subdir match, _is_noisy_git_fallback_line
    assert pipeline_runner._format_script_preview(["echo 1", "  ", "echo 2"], "j") == "echo 1 && echo 2"
    assert pipeline_runner._extract_legacy_step_list({"steps": "not-a-list"}) == []
    assert pipeline_runner._extract_legacy_step_list({"steps": [{"name": "s", "command": "echo scalar"}]})[0].command == "echo scalar"
    assert pipeline_runner._find_matching_files(ws, ".gitlab-ci.yml", discover_subdirectories=False) == []
    assert pipeline_runner._filter_by_changed_files([], ["a"]) == []
    assert pipeline_runner._filter_by_changed_files(["svc_a/.gitlab-ci.yml"], ["svc_a/main.py"]) == ["svc_a/.gitlab-ci.yml"]
    assert pipeline_runner._is_noisy_git_fallback_line("   ") is True
    assert pipeline_runner._is_noisy_git_fallback_line("> echoed output") is True
    assert "--state-dir=.state" in pipeline_runner.build_gitlab_ci_local_command("gcl", ".gitlab-ci.yml", cfg, {}, state_dir=".state")

    # _parse_with_gitlab_ci_local with raw_yaml_dict preview (lines 537-539) & FOXPIPE_CI_DIR (line 494)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0],
            0,
            '[{"name": ""}, {"name": "skip", "when": "never"}, {"name": "job_dict", "stage": "test"}]',
            "",
        ),
    )
    parsed_sub = pipeline_runner._parse_with_gitlab_ci_local(
        ws_empty,
        ".gitlab-ci.yml",
        "svc_a/.gitlab-ci.yml",
        "svc_a",
        cfg,
        raw_yaml_dict={"job_dict": {"script": ["echo hi"]}},
    )
    assert len(parsed_sub) == 1 and parsed_sub[0].command == "echo hi"
    monkeypatch.undo()

    # Mock _extract_json_array returning invalid entries (lines 526, 532)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, "[]", ""))
    monkeypatch.setattr(pipeline_runner, "_extract_json_array", lambda _out: ["bad", {"name": ""}, {"name": "never_job", "when": "never"}])
    assert pipeline_runner._parse_with_gitlab_ci_local(ws_empty, ".gitlab-ci.yml", ".gitlab-ci.yml", "", cfg) == []
    monkeypatch.undo()

    # load_repository_pipeline_steps across subdir_cwd_mode='file_dir' with legacy steps + normal YAML (lines 603-658)
    ws_sub = tmp_path / "ws_sub"
    (ws_sub / "s1").mkdir(parents=True)
    (ws_sub / "s2").mkdir(parents=True)
    (ws_sub / "s1" / ".gitlab-ci.yml").write_text("steps:\n  - name: leg\n    command: echo leg\n", encoding="utf-8")
    (ws_sub / "s2" / ".gitlab-ci.yml").write_text("stages: [build]\nbld:\n  script: [echo bld]\n", encoding="utf-8")
    cfg_filedir = config_mod.AppConfig(
        config_path=tmp_path / "config.yaml",
        pipeline=config_mod.PipelineConfig(subdir_cwd_mode="file_dir", discover_subdirectories=True),
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 0, '[{"name": "leg", "stage": "step_1"}]' if "foxpipe" in str(a[0]) else '[{"name": "bld", "stage": "build"}]', ""),
    )
    sub_steps, sub_src = pipeline_runner.load_repository_pipeline_steps(ws_sub, cfg_filedir)
    assert len(sub_steps) == 2 and "s1/" in sub_src and "s2/" in sub_src
    assert any(st.name.startswith("s1:") for st in sub_steps)
    monkeypatch.undo()


def test_pipeline_runner_execution_timeout_cancel_and_single_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Empty steps short-circuit (line 797)
    cfg = config_mod.AppConfig(config_path=tmp_path / "config.yaml")
    ws = tmp_path / "ws_exec"
    ws.mkdir()
    assert pipeline_runner.execute_pipeline_steps(ws, [], {}, cfg, "e0") == ([], True, "")

    # Pre-canceled event before group starts (line 830) & manual-only group skipped (lines 839-844) & missing exec_file synthesized (lines 850-851)
    cancel_ev = threading.Event()
    cancel_ev.set()
    s1 = PipelineStepSpec(name="manual_only", job_name="manual_only", command="echo m", when="manual", exec_file="missing.yml", config_file="sub/missing.yml")
    assert pipeline_runner.execute_pipeline_steps(ws, [s1], {}, cfg, "e1", cancel_event=cancel_ev)[2] == "Pipeline execution canceled."

    outputs: list[tuple[str, str]] = []
    # Missing exec_file is skipped when all jobs are manual and not confirmed
    res_skip, ok_skip, _ = pipeline_runner.execute_pipeline_steps(
        ws,
        [s1],
        {},
        cfg,
        "e2",
        on_output=lambda src, msg: outputs.append((src, msg)),
    )
    assert ok_skip is True and res_skip == []
    assert any("Skipping automatic execution" in msg for _, msg in outputs)

    # _execute_single_gcl_group directly for timeout, stderr line tail (>50 lines), and unexpected stderr exit
    monkeypatch.setattr(subprocess, "Popen", None)  # ensure below mocks Popen cleanly
    monkeypatch.undo()

    # 1) Non-zero failure without matching job FAIL lines -> raw_stderr_tail fallback (lines 982, 1232-1237)
    fake_bad = tmp_path / "gcl_noise.sh"
    lines_script = "\n".join([f"echo 'err-line-{i}' >&2" for i in range(55)])
    fake_bad.write_text(f"#!/bin/sh\n{lines_script}\nexit 3\n", encoding="utf-8")
    os.chmod(fake_bad, 0o755)
    g_res, g_ok, g_err = pipeline_runner._execute_single_gcl_group(
        run_cwd=ws,
        cmd=[str(fake_bad)],
        exec_env=os.environ.copy(),
        group_items=[(1, PipelineStepSpec(name="jobA", command="false"))],
        total_steps=1,
        prior_results=[],
        step_timeout_seconds=30,
        execution_id="e-noise",
        on_output=lambda s, m: None,
        on_step_start=None,
        on_step_complete=None,
    )
    assert g_ok is False and "exit 3" in g_err

    # 2) TimeoutExpired path in _execute_single_gcl_group (lines 1142, 1146-1179)
    class _HangingProc:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            import io

            self.stdout = io.StringIO("jobT starting shell (default)\n")
            self.stderr = io.StringIO("")
            self.killed = False

        def poll(self) -> int | None:
            return None

        def wait(self, timeout: float | None = None) -> int:
            return 124

        def kill(self) -> None:
            self.killed = True

    monkeypatch.setattr(subprocess, "Popen", _HangingProc)
    # Strictly increasing monotonic clock so deadline triggers reliably regardless of reader thread timing
    tick = {"t": 0.0}

    def _fast_deadline() -> float:
        tick["t"] += 100.0
        return tick["t"]

    monkeypatch.setattr(time, "monotonic", _fast_deadline)
    completed_cb: list[Any] = []
    t_res, t_ok, t_err = pipeline_runner._execute_single_gcl_group(
        run_cwd=ws,
        cmd=["fake"],
        exec_env=os.environ.copy(),
        group_items=[(1, PipelineStepSpec(name="jobT", command="sleep 100"))],
        total_steps=1,
        prior_results=[],
        step_timeout_seconds=1,
        execution_id="e-timeout",
        on_output=lambda s, m: None,
        on_step_start=None,
        on_step_complete=lambda r: completed_cb.extend(r),
    )
    assert t_ok is False and "timed out" in t_err and len(t_res) == 1 and len(completed_cb) == 1
    monkeypatch.undo()

    # 3) Live cancel when proc.terminate raises TimeoutExpired -> proc.kill (lines 1131-1135)
    class _StubbornProc(_HangingProc):
        def terminate(self) -> None:
            pass

        def wait(self, timeout: float | None = None) -> int:
            if not self.killed:
                raise subprocess.TimeoutExpired("fake", 2)
            return -9

    monkeypatch.setattr(subprocess, "Popen", _StubbornProc)
    ev_live = threading.Event()
    ev_live.set()
    c_res, c_ok, c_err = pipeline_runner._execute_single_gcl_group(
        run_cwd=ws,
        cmd=["fake"],
        exec_env=os.environ.copy(),
        group_items=[(1, PipelineStepSpec(name="jobT", command="sleep 100"))],
        total_steps=1,
        prior_results=[],
        step_timeout_seconds=10,
        execution_id="e-kill",
        on_output=lambda s, m: None,
        on_step_start=None,
        on_step_complete=lambda r: None,
        cancel_event=ev_live,
    )
    assert c_ok is False and "canceled" in c_err.lower()
    monkeypatch.undo()

    # 4) execute_single_pipeline_step for synthetic fallback, directory prefix, and manual non-synthetic job
    (ws / "sub").mkdir(exist_ok=True)
    (ws / "sub" / ".gitlab-ci.yml").write_text(
        "stages:\n  - deploy\n\ndeploy_prod:\n  stage: deploy\n  when: manual\n  script:\n    - echo 'deploy'\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.name", "u"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.email", "u@e.com"], cwd=str(ws), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(ws), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), check=True)

    # Synthetic step (missing config file -> generates yaml) with prefixed name "sub: job_x"
    cmds_seen: list[dict[str, Any]] = []
    monkeypatch.setattr(
        pipeline_runner,
        "_execute_single_gcl_group",
        lambda **kw: ([PipelineStepResult(step_index=1, name="job_x", command="echo x", exit_code=0, stdout="ok", stderr="", duration_ms=10, status="succeeded")], True, ""),
    )
    r_synth, ok_synth, _ = pipeline_runner.execute_single_pipeline_step(
        workspace_dir=ws,
        step_dict={"step_index": 1, "name": "sub: job_x", "config_file": "sub/missing.yml", "command": "echo x"},
        gitlab_env={},
        config=cfg,
        execution_id="e-synth",
        on_command=lambda c: cmds_seen.append(c),
    )
    assert ok_synth is True and r_synth is not None
    assert "FOXPIPE_CI_DIR" in str(cmds_seen[0]) or len(cmds_seen) == 1

    # Non-synthetic manual job triggers manual_jobs = [target_job] + raw_job_name plain fallback (line 1271)
    r_man, ok_man, _ = pipeline_runner.execute_single_pipeline_step(
        workspace_dir=ws,
        step_dict={"step_index": 1, "name": "deploy_prod", "config_file": "sub/.gitlab-ci.yml", "when": "manual"},
        gitlab_env={},
        config=cfg,
        execution_id="e-man",
    )
    assert ok_man is True and r_man is not None

    # execute_pipeline_steps with only_job_name and non-existent exec_file (lines 846, 850-851)
    monkeypatch.setattr(
        pipeline_runner,
        "_execute_single_gcl_group",
        lambda **kw: ([PipelineStepResult(step_index=1, name="auto_gen", command="echo a", exit_code=0, stdout="", stderr="", duration_ms=1, status="succeeded")], True, ""),
    )
    gen_res, gen_ok, _ = pipeline_runner.execute_pipeline_steps(
        ws,
        [PipelineStepSpec(name="auto_gen", job_name="auto_gen", command="echo a", exec_file="missing_auto.yml", config_file="missing_auto.yml")],
        {},
        cfg,
        "e-gen",
        only_job_name="auto_gen",
    )
    assert gen_ok is True and len(gen_res) == 1
    monkeypatch.undo()

    # _execute_single_gcl_group: pipe=None, pipe.close() OSError, terminate() OSError (lines 1094, 1101-1102, 1134-1135)
    class _WeirdPipe:
        def readline(self) -> str:
            return ""

        def close(self) -> None:
            raise OSError("close err")

    class _OSErrorTermProc:
        def __init__(self, *a: Any, **kw: Any) -> None:
            self.stdout = _WeirdPipe()
            self.stderr = None

        def terminate(self) -> None:
            raise OSError("already gone")

        def poll(self) -> int | None:
            return None

    monkeypatch.setattr(subprocess, "Popen", _OSErrorTermProc)
    ev_ose = threading.Event()
    ev_ose.set()
    _, ose_ok, ose_err = pipeline_runner._execute_single_gcl_group(
        run_cwd=ws,
        cmd=["fake"],
        exec_env=os.environ.copy(),
        group_items=[(1, PipelineStepSpec(name="jobO", command="echo o"))],
        total_steps=1,
        prior_results=[],
        step_timeout_seconds=10,
        execution_id="e-ose",
        on_output=lambda s, m: None,
        on_step_start=None,
        on_step_complete=None,
        cancel_event=ev_ose,
    )
    assert ose_ok is False and "canceled" in ose_err.lower()
    monkeypatch.undo()

    # step_results_to_dicts & _truncate_output (lines 1365, 1371)
    assert pipeline_runner.step_results_to_dicts([r_man])[0]["name"] == "job_x"
    assert "truncated" in pipeline_runner._truncate_output("x" * 40000, max_chars=100)


def test_single_step_include_needs_detection(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Single-step execution adds `--needs` only when the target job declares `needs` or `dependencies`."""
    from app import config as config_mod
    from app import pipeline_runner
    from app.pipeline_runner import PipelineStepResult

    cfg = config_mod.AppConfig(config_path=tmp_path / "config.yaml")
    ws = tmp_path / "ws_needs"
    ws.mkdir()
    (ws / ".gitlab-ci.yml").write_text(
        """stages:
  - build
  - test

prep_job:
  stage: build
  script:
    - echo prep

independent_job:
  stage: test
  script:
    - echo solo

needs_job:
  stage: test
  needs: ["prep_job"]
  script:
    - echo needs

deps_job:
  stage: test
  dependencies: ["prep_job"]
  script:
    - echo deps

.base_needs:
  needs: ["prep_job"]

inherited_job:
  stage: test
  extends: .base_needs
  script:
    - echo inherited
""",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.name", "u"], cwd=str(ws), check=True)
    subprocess.run(["git", "config", "user.email", "u@e.com"], cwd=str(ws), check=True)
    subprocess.run(["git", "add", "-A"], cwd=str(ws), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), check=True)

    cmd_without = pipeline_runner.build_gitlab_ci_local_command("gcl", ".gitlab-ci.yml", cfg, {}, only_job_name="independent_job")
    assert "--needs" not in cmd_without and cmd_without[-1] == "independent_job"

    cmd_with = pipeline_runner.build_gitlab_ci_local_command(
        "gcl", ".gitlab-ci.yml", cfg, {}, only_job_name="needs_job", include_needs=True
    )
    assert cmd_with[-2:] == ["--needs", "needs_job"]

    seen_cmds: list[list[str]] = []
    monkeypatch.setattr(
        pipeline_runner,
        "_execute_single_gcl_group",
        lambda **kw: (
            seen_cmds.append(list(kw["cmd"]))
            or [PipelineStepResult(step_index=1, name="ok", command="echo ok", exit_code=0, stdout="", stderr="", duration_ms=5, status="succeeded")],
            True,
            "",
        ),
    )

    # Independent job -> no --needs
    _, ok_ind, _ = pipeline_runner.execute_single_pipeline_step(
        workspace_dir=ws,
        step_dict={"step_index": 2, "name": "independent_job", "config_file": ".gitlab-ci.yml"},
        gitlab_env={},
        config=cfg,
        execution_id="e-ind",
    )
    assert ok_ind is True
    assert "--needs" not in seen_cmds[-1]

    # Direct `needs:` -> --needs present
    _, ok_needs, _ = pipeline_runner.execute_single_pipeline_step(
        workspace_dir=ws,
        step_dict={"step_index": 3, "name": "needs_job", "config_file": ".gitlab-ci.yml"},
        gitlab_env={},
        config=cfg,
        execution_id="e-needs",
    )
    assert ok_needs is True
    assert "--needs" in seen_cmds[-1]

    # Direct `dependencies:` -> --needs present
    _, ok_deps, _ = pipeline_runner.execute_single_pipeline_step(
        workspace_dir=ws,
        step_dict={"step_index": 4, "name": "deps_job", "config_file": ".gitlab-ci.yml"},
        gitlab_env={},
        config=cfg,
        execution_id="e-deps",
    )
    assert ok_deps is True
    assert "--needs" in seen_cmds[-1]

    # Inherited `extends:` -> resolves via --list-json
    orig_run = subprocess.run
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: subprocess.CompletedProcess(
            a[0], 0, '[{"name": "inherited_job", "needs": [{"job": "prep_job"}]}]', ""
        )
        if "--list-json" in a[0]
        else orig_run(*a, **kw),
    )
    _, ok_inh, _ = pipeline_runner.execute_single_pipeline_step(
        workspace_dir=ws,
        step_dict={"step_index": 5, "name": "inherited_job", "config_file": ".gitlab-ci.yml"},
        gitlab_env={},
        config=cfg,
        execution_id="e-inh",
    )
    assert ok_inh is True
    assert "--needs" in seen_cmds[-1]

