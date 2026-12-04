"""Tests for multi-repository management, per-repo webhooks/config/users/stats, and Git file browser."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from fastapi.testclient import TestClient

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
  app_title: "Foxpipe Multi-Repo Test"
webhook:
  secret_token: "global-secret"
  allowed_events: ["Push Hook", "Tag Push Hook", "Merge Request Hook"]
  enable_local_simulator: true
ssh:
  private_key_path: "keys/id_ed25519"
  known_hosts_path: "keys/known_hosts"
  strict_host_key_checking: "accept-new"
  clone_timeout_seconds: 30
  clone_depth: 10
pipeline:
  temp_base_dir: "{tmp_path}/workspaces"
  repo_config_filename: ".gitlab-ci.yml"
  executor: "shell"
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
""",
        encoding="utf-8",
    )
    return cfg_file


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _create_bare_repo(
    base_dir: Path,
    name: str,
    marker_text: str = "alpha-ok",
    branch_extra: str = "feature/ui",
) -> tuple[Path, str]:
    work = base_dir / f"{name}-work"
    bare = base_dir / f"{name}.git"
    work.mkdir(parents=True, exist_ok=True)
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.name", "Test Bot")
    _git(work, "config", "user.email", "bot@example.com")

    (work / "README.md").write_text(f"# {name}\n\nRepository readme for {name}.\n", encoding="utf-8")
    (work / ".gitlab-ci.yml").write_text(
        f"stages:\n  - test\n\nunit_test:\n  stage: test\n  script:\n    - echo '{marker_text}'\n",
        encoding="utf-8",
    )
    (work / "custom.pipeline.yml").write_text(
        "stages:\n  - build\n\ncustom_job:\n  stage: build\n  script:\n    - echo 'custom-override-ran'\n",
        encoding="utf-8",
    )
    (work / "src").mkdir(exist_ok=True)
    (work / "src" / "app.py").write_text("def greet():\n    return 'hello from main'\n", encoding="utf-8")
    (work / "docs").mkdir(exist_ok=True)
    (work / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")

    _git(work, "add", "-A")
    _git(work, "commit", "-m", f"Initial commit for {name}")
    main_sha = _git(work, "rev-parse", "HEAD")

    if branch_extra:
        _git(work, "checkout", "-b", branch_extra)
        (work / "src" / "app.py").write_text("def greet():\n    return 'hello from feature'\n", encoding="utf-8")
        _git(work, "add", "src/app.py")
        _git(work, "commit", "-m", "Feature branch update")
        _git(work, "checkout", "main")

    subprocess.run(["git", "clone", "--bare", str(work), str(bare)], check=True, capture_output=True)
    return bare, main_sha


def _wait_for_execution(client: TestClient, exec_id: str, timeout_s: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = client.get(f"/api/executions/{exec_id}")
        if res.status_code == 200:
            data = res.json()
            if data["status"] in {"succeeded", "failed"}:
                return data
        time.sleep(0.15)
    raise AssertionError(f"Execution {exec_id} did not finish within {timeout_s}s")


def _claim_admin(client: TestClient, username: str = "opsadmin", password: str = "admin-secret-123") -> None:
    login_page = client.get("/login")
    assert login_page.status_code == 200
    csrf = _extract_csrf(login_page.text)
    resp = client.post(
        "/login/setup",
        data={
            "username": username,
            "passcode": password,
            "confirm_passcode": password,
            "next_url": "/",
            "csrf_token": csrf,
        },
        follow_redirects=False,
    )
    assert resp.status_code == 303


def test_repository_file_browser_api_and_security(tmp_path: Path) -> None:
    bare_alpha, _ = _create_bare_repo(tmp_path / "repos", "alpha-svc", marker_text="alpha-ci")
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        _claim_admin(client)
        repos_page = client.get("/repositories")
        assert repos_page.status_code == 200
        csrf = _extract_csrf(repos_page.text)

        create_resp = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Alpha Service",
                "slug": "alpha-svc",
                "namespace": "platform/alpha-svc",
                "git_url": f"file://{bare_alpha}",
                "default_branch": "main",
                "description": "Core alpha microservice",
                "webhook_secret": "alpha-webhook-token",
            },
            follow_redirects=False,
        )
        assert create_resp.status_code == 303
        loc = create_resp.headers["location"]
        assert loc.startswith("/repositories/repo-")
        repo_id = loc.split("/repositories/", 1)[1].split("?", 1)[0]

        # Root directory tree API
        tree_resp = client.get(f"/api/repositories/{repo_id}/tree")
        assert tree_resp.status_code == 200
        tree = tree_resp.json()
        assert tree["kind"] == "tree"
        assert tree["active_ref"] == "main"
        entry_names = [e["name"] for e in tree["entries"]]
        # Directories sorted before files
        assert entry_names.index("docs") < entry_names.index(".gitlab-ci.yml")
        assert entry_names.index("src") < entry_names.index("README.md")
        ci_entry = next(e for e in tree["entries"] if e["name"] == ".gitlab-ci.yml")
        assert ci_entry["is_ci_config"] is True
        assert tree["readme"] is not None
        assert "Repository readme for alpha-svc" in tree["readme"]["content"]

        # Nested directory listing
        src_resp = client.get(f"/api/repositories/{repo_id}/tree", params={"path": "src"})
        assert src_resp.status_code == 200
        src_data = src_resp.json()
        assert src_data["kind"] == "tree"
        assert [e["name"] for e in src_data["entries"]] == ["app.py"]
        assert src_data["breadcrumbs"] == [{"name": "src", "path": "src"}]

        # File preview on main vs feature/ui branch
        blob_main = client.get(f"/api/repositories/{repo_id}/tree", params={"ref": "main", "path": "src/app.py"}).json()
        assert blob_main["kind"] == "blob"
        assert blob_main["file"]["language"] == "python"
        assert "hello from main" in blob_main["file"]["content"]

        blob_feat = client.get(
            f"/api/repositories/{repo_id}/tree",
            params={"ref": "feature/ui", "path": "src/app.py"},
        ).json()
        assert blob_feat["kind"] == "blob"
        assert "hello from feature" in blob_feat["file"]["content"]

        # Raw file download headers and bytes
        raw_resp = client.get(f"/repositories/{repo_id}/raw", params={"ref": "main", "path": "src/app.py"})
        assert raw_resp.status_code == 200
        assert raw_resp.headers.get("x-content-type-options") == "nosniff"
        assert "attachment;" in raw_resp.headers.get("content-disposition", "")
        assert "hello from main" in raw_resp.text

        # Path traversal & invalid ref rejection
        for bad_path in ["../etc/passwd", "src/../../secret", "src/\x00app.py"]:
            bad = client.get(f"/api/repositories/{repo_id}/tree", params={"path": bad_path})
            assert bad.status_code == 400
        missing_root = client.get(f"/api/repositories/{repo_id}/tree", params={"path": "/etc/hosts"})
        assert missing_root.status_code in {400, 404}

        # HTML workspace view + directory listing page
        ws_resp = client.get(f"/repositories/{repo_id}", params={"tab": "files"})
        assert ws_resp.status_code == 200
        assert "Alpha Service" in ws_resp.text
        assert "repo_file_browser.js" in ws_resp.text
        assert ".gitlab-ci.yml" in ws_resp.text
        assert "Files &amp; Directories" not in ws_resp.text
        assert "Files & Directories" not in ws_resp.text
        assert "lg:grid-cols-12" in ws_resp.text


def test_per_repo_webhooks_config_overrides_and_user_rbac(tmp_path: Path) -> None:
    bare_alpha, sha_alpha = _create_bare_repo(tmp_path / "repos", "alpha-svc", marker_text="alpha-run-ok")
    bare_beta, sha_beta = _create_bare_repo(tmp_path / "repos", "beta-svc", marker_text="beta-run-ok")
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        _claim_admin(client)
        repos_page = client.get("/repositories")
        csrf = _extract_csrf(repos_page.text)

        r1 = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Alpha Service",
                "slug": "alpha-svc",
                "namespace": "team/alpha-svc",
                "git_url": f"file://{bare_alpha}",
                "default_branch": "main",
                "webhook_secret": "alpha-secret",
            },
            follow_redirects=False,
        )
        alpha_id = r1.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        r2 = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Beta Service",
                "slug": "beta-svc",
                "namespace": "team/beta-svc",
                "git_url": f"file://{bare_beta}",
                "default_branch": "main",
                "webhook_secret": "beta-secret",
            },
            follow_redirects=False,
        )
        beta_id = r2.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        # Override Alpha's CI filename to custom.pipeline.yml
        alpha_cfg_page = client.get(f"/repositories/{alpha_id}?tab=config")
        assert alpha_cfg_page.status_code == 200
        cfg_csrf = _extract_csrf(alpha_cfg_page.text)
        save_cfg = client.post(
            f"/repositories/{alpha_id}/config",
            data={
                "csrf_token": cfg_csrf,
                "name": "Alpha Service",
                "slug": "alpha-svc",
                "namespace": "team/alpha-svc",
                "git_url": f"file://{bare_alpha}",
                "default_branch": "main",
                "is_active": "on",
                "repo_config_filename": "custom.pipeline.yml",
            },
            follow_redirects=False,
        )
        assert save_cfg.status_code == 303

        # Wrong per-repo secret is rejected (401)
        bad_wh = client.post(
            "/webhook/gitlab/alpha-svc",
            headers={"X-Gitlab-Token": "beta-secret", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_alpha},
        )
        assert bad_wh.status_code == 401

        # Valid per-repo webhook executes with Alpha's config override
        ok_alpha = client.post(
            "/webhook/gitlab/alpha-svc",
            headers={"X-Gitlab-Token": "alpha-secret", "X-Gitlab-Event": "Push Hook"},
            json={
                "object_kind": "push",
                "ref": "refs/heads/main",
                "checkout_sha": sha_alpha,
                "user_name": "Alpha Dev",
                "user_username": "adev",
                "project": {"name": "alpha-svc", "path_with_namespace": "team/alpha-svc", "git_ssh_url": f"file://{bare_alpha}"},
                "commits": [{"id": sha_alpha, "title": "Alpha commit", "message": "Alpha commit"}],
            },
        )
        assert ok_alpha.status_code == 202
        alpha_exec_id = ok_alpha.json()["execution_id"]
        alpha_exec = _wait_for_execution(client, alpha_exec_id)
        assert alpha_exec["status"] == "succeeded"
        assert alpha_exec["repository_id"] == alpha_id
        assert alpha_exec["pipeline_config_source"] == "custom.pipeline.yml"
        assert any("custom-override-ran" in (s.get("stdout") or "") for s in alpha_exec["steps"])

        # Trigger Beta via its own endpoint using default .gitlab-ci.yml
        ok_beta = client.post(
            "/webhook/gitlab/beta-svc",
            headers={"X-Gitlab-Token": "beta-secret", "X-Gitlab-Event": "Push Hook"},
            json={
                "object_kind": "push",
                "ref": "refs/heads/main",
                "checkout_sha": sha_beta,
                "user_name": "Beta Dev",
                "user_username": "bdev",
                "project": {"name": "beta-svc", "path_with_namespace": "team/beta-svc", "git_ssh_url": f"file://{bare_beta}"},
                "commits": [{"id": sha_beta, "title": "Beta commit", "message": "Beta commit"}],
            },
        )
        assert ok_beta.status_code == 202
        beta_exec_id = ok_beta.json()["execution_id"]
        beta_exec = _wait_for_execution(client, beta_exec_id)
        assert beta_exec["status"] == "succeeded"
        assert beta_exec["repository_id"] == beta_id
        assert beta_exec["pipeline_config_source"] == ".gitlab-ci.yml"

        # Verify repo-scoped statistics and webhook debugger tabs stay isolated
        stats_alpha = client.get(f"/repositories/{alpha_id}?tab=statistics")
        assert stats_alpha.status_code == 200
        assert "100.0%" in stats_alpha.text
        wh_alpha = client.get(f"/repositories/{alpha_id}?tab=webhooks")
        assert wh_alpha.status_code == 200
        assert 'id="repo_allowed_events_select"' in wh_alpha.text
        assert 'id="repo_allowed_events_input"' in wh_alpha.text
        deliveries_section = wh_alpha.text.split("Repository Deliveries", 1)[1].split("</main>", 1)[0]
        assert alpha_exec_id in deliveries_section
        assert beta_exec_id not in deliveries_section

        # Create & assign non-admin user 'alice' ONLY to Alpha as 'viewer'
        users_tab = client.get(f"/repositories/{alpha_id}?tab=users")
        assert users_tab.status_code == 200
        user_csrf = _extract_csrf(users_tab.text)
        assign_resp = client.post(
            f"/repositories/{alpha_id}/users/assign",
            data={
                "csrf_token": user_csrf,
                "mode": "create",
                "new_username": "alice",
                "new_display_name": "Alice Viewer",
                "new_email": "alice@example.com",
                "new_password": "alice-password-123",
                "repo_role": "viewer",
            },
            follow_redirects=False,
        )
        assert assign_resp.status_code == 303

        # Sign out admin and sign in as Alice
        logout_csrf = _extract_csrf(client.get("/").text)
        client.post("/logout", data={"csrf_token": logout_csrf}, follow_redirects=False)
        login_csrf = _extract_csrf(client.get("/login").text)
        alice_login = client.post(
            "/login",
            data={
                "username": "alice",
                "password": "alice-password-123",
                "next_url": "/",
                "csrf_token": login_csrf,
            },
            follow_redirects=False,
        )
        assert alice_login.status_code == 303

        # Alice sees Alpha, NOT Beta
        alice_repos = client.get("/api/repositories").json()["repositories"]
        assert [r["id"] for r in alice_repos] == [alpha_id]

        assert client.get(f"/repositories/{alpha_id}?tab=files").status_code == 200
        assert client.get(f"/api/repositories/{alpha_id}/tree").status_code == 200
        assert client.get(f"/repositories/{beta_id}?tab=files").status_code == 403
        assert client.get(f"/api/repositories/{beta_id}/tree").status_code == 403

        # Alice sees Alpha execution, forbidden from Beta execution
        alice_execs = client.get("/api/executions").json()["executions"]
        assert [e["id"] for e in alice_execs] == [alpha_exec_id]
        assert client.get(f"/executions/{alpha_exec_id}").status_code == 200
        assert client.get(f"/executions/{beta_exec_id}").status_code == 403

        # Viewer Alice cannot modify Alpha config or global config
        alice_csrf = _extract_csrf(client.get(f"/repositories/{alpha_id}?tab=config").text)
        forbid_repo_cfg = client.post(
            f"/repositories/{alpha_id}/config",
            data={
                "csrf_token": alice_csrf,
                "name": "Hacked",
                "slug": "alpha-svc",
                "git_url": f"file://{bare_alpha}",
            },
            follow_redirects=False,
        )
        assert forbid_repo_cfg.status_code == 403

        forbid_global_cfg = client.post(
            "/config/branding",
            data={
                "csrf_token": alice_csrf,
                "brand_name": "pwned",
                "subtitle": "nope",
            },
            follow_redirects=False,
        )
        assert forbid_global_cfg.status_code == 403


def test_adjustable_webhooks_vs_local_hooks_global_and_per_repo(tmp_path: Path) -> None:
    bare_alpha, sha_alpha = _create_bare_repo(tmp_path / "repos", "alpha-hooks", marker_text="alpha-hook-ok")
    bare_beta, sha_beta = _create_bare_repo(tmp_path / "repos", "beta-hooks", marker_text="beta-hook-ok")
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    def _save_global_listener(client: TestClient, csrf_tok: str, mode: str) -> None:
        resp = client.post(
            "/config/save",
            data={
                "csrf_token": csrf_tok,
                "active_section": "webhook",
                "app_title": "Foxpipe Multi-Repo Test",
                "allowed_events": "Push Hook, Tag Push Hook, Merge Request Hook",
                "allowed_repo_hosts": "",
                "enable_local_simulator": "on",
                "listener_mode": mode,
                "webhook_listener_form_present": "1",
                "ssh_private_key_path": "keys/id_ed25519",
                "ssh_known_hosts_path": "keys/known_hosts",
                "strict_host_key_checking": "accept-new",
                "clone_timeout_seconds": "30",
                "clone_depth": "10",
                "temp_base_dir": str(tmp_path / "workspaces"),
                "repo_config_filename": ".gitlab-ci.yml",
                "step_timeout_seconds": "30",
                "max_background_workers": "2",
                "secure_cleanup": "on",
                "log_file": "logs/runner.log",
                "log_level": "INFO",
                "wal_mode": "on",
            },
            follow_redirects=False,
        )
        assert resp.status_code == 303
        assert "notice=" in resp.headers["location"]

    with TestClient(app) as client:
        _claim_admin(client)
        repos_page = client.get("/repositories")
        csrf = _extract_csrf(repos_page.text)

        r1 = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Alpha Hooks",
                "slug": "alpha-hooks",
                "namespace": "team/alpha-hooks",
                "git_url": f"file://{bare_alpha}",
                "default_branch": "main",
                "webhook_secret": "alpha-tok",
            },
            follow_redirects=False,
        )
        alpha_id = r1.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        r2 = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Beta Hooks",
                "slug": "beta-hooks",
                "namespace": "team/beta-hooks",
                "git_url": f"file://{bare_beta}",
                "default_branch": "main",
                "webhook_secret": "beta-tok",
            },
            follow_redirects=False,
        )
        beta_id = r2.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        cfg_csrf = _extract_csrf(client.get("/config?section=webhook").text)

        # 1) Global mode = local_hooks only -> HTTP webhooks rejected (403), Local hooks accepted (202)
        _save_global_listener(client, cfg_csrf, "local_hooks")

        wh_blocked = client.post(
            "/webhook/gitlab/alpha-hooks",
            headers={"X-Gitlab-Token": "alpha-tok", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_alpha},
        )
        assert wh_blocked.status_code == 403

        wh_global_blocked = client.post(
            "/webhook/gitlab",
            headers={"X-Gitlab-Token": "global-secret", "X-Gitlab-Event": "Push Hook"},
            json={
                "object_kind": "push",
                "ref": "refs/heads/main",
                "checkout_sha": sha_alpha,
                "project": {"name": "alpha-hooks", "path_with_namespace": "team/alpha-hooks", "git_ssh_url": f"file://{bare_alpha}"},
            },
        )
        assert wh_global_blocked.status_code == 403

        # Wrong local hook token -> 401
        lh_bad_tok = client.post(
            "/hooks/local/alpha-hooks",
            headers={"X-Foxpipe-Hook-Token": "wrong"},
            json={"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": sha_alpha},
        )
        assert lh_bad_tok.status_code == 401

        # Valid local hook via global /hooks/local matched by repo_path -> 202 and executes
        lh_global_ok = client.post(
            "/hooks/local",
            headers={"X-Foxpipe-Hook-Token": "alpha-tok"},
            json={"hook_type": "post-commit", "repo_path": str(bare_alpha), "ref": "refs/heads/main", "new_rev": sha_alpha},
        )
        assert lh_global_ok.status_code == 202
        lh_data = lh_global_ok.json()
        assert lh_data["trigger_source"] == "local_hook"
        assert lh_data["local_hook_type"] == "post-commit"
        lh_exec = _wait_for_execution(client, lh_data["execution_id"])
        assert lh_exec["status"] == "succeeded"
        assert lh_exec["variables"]["FOXPIPE_TRIGGER_SOURCE"] == "local_hook"
        assert lh_exec["variables"]["FOXPIPE_LOCAL_HOOK_TYPE"] == "post-commit"
        assert any("alpha-hook-ok" in (s.get("stdout") or "") for s in lh_exec["steps"])

        # 2) Global mode = webhooks only -> Local hooks rejected (403), HTTP webhooks accepted (202)
        _save_global_listener(client, cfg_csrf, "webhooks")

        lh_blocked = client.post(
            "/hooks/local/beta-hooks",
            headers={"X-Foxpipe-Hook-Token": "beta-tok"},
            json={"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": sha_beta},
        )
        assert lh_blocked.status_code == 403

        wh_ok = client.post(
            "/webhook/gitlab/beta-hooks",
            headers={"X-Gitlab-Token": "beta-tok", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_beta},
        )
        assert wh_ok.status_code == 202
        assert wh_ok.json()["trigger_source"] == "webhook"
        assert _wait_for_execution(client, wh_ok.json()["execution_id"])["status"] == "succeeded"

        # 3) Global mode = disabled -> Both rejected (403)
        _save_global_listener(client, cfg_csrf, "disabled")
        assert client.post(
            "/webhook/gitlab/alpha-hooks",
            headers={"X-Gitlab-Token": "alpha-tok", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_alpha},
        ).status_code == 403
        assert client.post(
            "/hooks/local/alpha-hooks",
            headers={"X-Foxpipe-Hook-Token": "alpha-tok"},
            json={"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": sha_alpha},
        ).status_code == 403

        # 4) Global mode = both, with per-repo overrides:
        # Alpha = webhooks only, Beta = local_hooks only
        _save_global_listener(client, cfg_csrf, "both")

        alpha_wh_csrf = _extract_csrf(client.get(f"/repositories/{alpha_id}?tab=webhooks").text)
        assert client.post(
            f"/repositories/{alpha_id}/webhooks",
            data={"csrf_token": alpha_wh_csrf, "listener_mode": "webhooks"},
            follow_redirects=False,
        ).status_code == 303

        beta_wh_csrf = _extract_csrf(client.get(f"/repositories/{beta_id}?tab=webhooks").text)
        assert client.post(
            f"/repositories/{beta_id}/webhooks",
            data={"csrf_token": beta_wh_csrf, "listener_mode": "local_hooks"},
            follow_redirects=False,
        ).status_code == 303

        # Saving Beta's general config tab preserves its listener override
        beta_cfg_csrf = _extract_csrf(client.get(f"/repositories/{beta_id}?tab=config").text)
        assert client.post(
            f"/repositories/{beta_id}/config",
            data={
                "csrf_token": beta_cfg_csrf,
                "name": "Beta Hooks",
                "slug": "beta-hooks",
                "namespace": "team/beta-hooks",
                "git_url": f"file://{bare_beta}",
                "default_branch": "main",
                "is_active": "on",
            },
            follow_redirects=False,
        ).status_code == 303

        # Alpha allows webhooks, rejects local hooks
        assert client.post(
            "/hooks/local/alpha-hooks",
            headers={"X-Foxpipe-Hook-Token": "alpha-tok"},
            json={"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": sha_alpha},
        ).status_code == 403
        assert client.post(
            "/webhook/gitlab/alpha-hooks",
            headers={"X-Gitlab-Token": "alpha-tok", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_alpha},
        ).status_code == 202

        # Beta rejects webhooks (both slugged & global), allows local hooks
        assert client.post(
            "/webhook/gitlab/beta-hooks",
            headers={"X-Gitlab-Token": "beta-tok", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_beta},
        ).status_code == 403
        assert client.post(
            "/webhook/gitlab",
            headers={"X-Gitlab-Token": "global-secret", "X-Gitlab-Event": "Push Hook"},
            json={
                "object_kind": "push",
                "ref": "refs/heads/main",
                "checkout_sha": sha_beta,
                "project": {"name": "beta-hooks", "path_with_namespace": "team/beta-hooks", "git_ssh_url": f"file://{bare_beta}"},
            },
        ).status_code == 403

        beta_lh = client.post(
            "/hooks/local/beta-hooks",
            headers={"X-Foxpipe-Hook-Token": "beta-tok"},
            json={"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": sha_beta},
        )
        assert beta_lh.status_code == 202
        beta_exec = _wait_for_execution(client, beta_lh.json()["execution_id"])
        assert beta_exec["status"] == "succeeded"
        assert any("beta-hook-ok" in (s.get("stdout") or "") for s in beta_exec["steps"])

        # 5) Install local Git hook into Beta bare repo succeeds; rejected on Alpha (webhooks-only)
        install_beta = client.post(
            f"/repositories/{beta_id}/local-hook/install",
            data={"csrf_token": beta_wh_csrf, "hook_type": "post-receive"},
            follow_redirects=False,
        )
        assert install_beta.status_code == 303
        assert "notice=" in install_beta.headers["location"]
        hook_file = bare_beta / "hooks" / "post-receive"
        assert hook_file.is_file()
        assert "# Managed by foxpipe local hook" in hook_file.read_text(encoding="utf-8")

        install_alpha = client.post(
            f"/repositories/{alpha_id}/local-hook/install",
            data={"csrf_token": alpha_wh_csrf, "hook_type": "post-receive"},
            follow_redirects=False,
        )
        assert install_alpha.status_code == 303
        assert "error=" in install_alpha.headers["location"]

        # Verify /api/repositories exposes listener flags accurately
        api_repos = {r["id"]: r for r in client.get("/api/repositories").json()["repositories"]}
        assert api_repos[alpha_id]["listener_mode"] == "webhooks"
        assert api_repos[alpha_id]["listen_webhooks"] is True
        assert api_repos[alpha_id]["listen_local_hooks"] is False
        assert api_repos[beta_id]["listener_mode"] == "local_hooks"
        assert api_repos[beta_id]["listen_webhooks"] is False
        assert api_repos[beta_id]["listen_local_hooks"] is True


def test_default_repository_selection_and_fallbacks(tmp_path: Path) -> None:
    bare_alpha, sha_alpha = _create_bare_repo(tmp_path / "repos", "alpha-def", marker_text="alpha-default-ok")
    bare_beta, sha_beta = _create_bare_repo(tmp_path / "repos", "beta-def", marker_text="beta-default-ok")
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    with TestClient(app) as client:
        _claim_admin(client)
        repos_page = client.get("/repositories")
        csrf = _extract_csrf(repos_page.text)

        r1 = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Alpha Default",
                "slug": "alpha-def",
                "namespace": "team/alpha-def",
                "git_url": f"file://{bare_alpha}",
                "default_branch": "main",
                "webhook_secret": "alpha-def-tok",
            },
            follow_redirects=False,
        )
        alpha_id = r1.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        r2 = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Beta Default",
                "slug": "beta-def",
                "namespace": "team/beta-def",
                "git_url": f"file://{bare_beta}",
                "default_branch": "main",
                "webhook_secret": "beta-def-tok",
            },
            follow_redirects=False,
        )
        beta_id = r2.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        # Initially neither is default
        initial_api = client.get("/api/repositories").json()
        assert initial_api["default_repository_id"] == ""
        assert all(not r["is_default"] for r in initial_api["repositories"])

        # 1) Set Beta as default via per-repo endpoint
        list_csrf = _extract_csrf(client.get("/repositories").text)
        set_beta = client.post(
            f"/repositories/{beta_id}/default",
            data={"csrf_token": list_csrf, "action": "set"},
            follow_redirects=False,
        )
        assert set_beta.status_code == 303
        assert "notice=" in set_beta.headers["location"]

        api_after_beta = client.get("/api/repositories").json()
        assert api_after_beta["default_repository_id"] == beta_id
        by_id = {r["id"]: r for r in api_after_beta["repositories"]}
        assert by_id[beta_id]["is_default"] is True
        assert by_id[alpha_id]["is_default"] is False

        # /repositories shows high-level clickable repository cards without embedded File & Directory Explorer or per-card tabs
        repos_html = client.get("/repositories").text
        assert 'id="directory-repo-browser"' not in repos_html
        assert 'data-repo-file-browser' not in repos_html
        assert "Open Details" in repos_html
        assert f'data-repo-card="{beta_id}"' in repos_html
        assert f'data-repo-card="{alpha_id}"' in repos_html
        assert f'href="/repositories/{beta_id}?tab=files"' in repos_html
        assert f'href="/repositories/{alpha_id}?tab=files"' in repos_html
        assert "Beta Default (beta-def)" in repos_html

        # Clicking into repository details shows File & Directory Explorer and Set/Unset Default
        beta_detail_html = client.get(f"/repositories/{beta_id}?tab=files").text
        assert "File &amp; Directory Explorer" in beta_detail_html
        assert "Unset Default Repository" in beta_detail_html

        # Dashboard simulator modal pre-selects Beta
        dash_html = client.get("/").text
        assert re.search(rf'<option value="{re.escape(beta_id)}"\s+selected', dash_html)

        # POST /api/webhook/simulate without repository_id dispatches against default repo (Beta)
        sim_resp = client.post(
            "/api/webhook/simulate",
            json={"event_type": "push"},
        )
        assert sim_resp.status_code == 202
        sim_exec = _wait_for_execution(client, sim_resp.json()["execution_id"])
        assert sim_exec["status"] == "succeeded"
        assert sim_exec["repository_id"] == beta_id
        assert any("beta-default-ok" in (s.get("stdout") or "") for s in sim_exec["steps"])

        # Unscoped global POST /webhook/gitlab (no project URL/slug) falls back to default repo (Beta)
        wh_fallback = client.post(
            "/webhook/gitlab",
            headers={"X-Gitlab-Token": "global-secret", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_beta},
        )
        assert wh_fallback.status_code == 202
        wh_exec = _wait_for_execution(client, wh_fallback.json()["execution_id"])
        assert wh_exec["status"] == "succeeded"
        assert wh_exec["repository_id"] == beta_id

        # Unscoped global POST /hooks/local falls back to default repo (Beta)
        lh_fallback = client.post(
            "/hooks/local",
            headers={"X-Foxpipe-Hook-Token": "beta-def-tok"},
            json={"hook_type": "post-receive", "ref": "refs/heads/main", "new_rev": sha_beta},
        )
        assert lh_fallback.status_code == 202
        lh_exec = _wait_for_execution(client, lh_fallback.json()["execution_id"])
        assert lh_exec["status"] == "succeeded"
        assert lh_exec["repository_id"] == beta_id

        # 2) Switch default to Alpha via selector endpoint -> Beta is cleared automatically
        sel_alpha = client.post(
            "/repositories/default",
            data={"csrf_token": list_csrf, "default_repo_id": alpha_id},
            follow_redirects=False,
        )
        assert sel_alpha.status_code == 303
        assert "notice=" in sel_alpha.headers["location"]

        api_after_alpha = client.get("/api/repositories").json()
        assert api_after_alpha["default_repository_id"] == alpha_id
        by_id2 = {r["id"]: r for r in api_after_alpha["repositories"]}
        assert by_id2[alpha_id]["is_default"] is True
        assert by_id2[beta_id]["is_default"] is False

        # Verify default indicator switched to Alpha card on /repositories
        repos_after_alpha = client.get("/repositories").text
        assert re.search(rf'data-repo-card="{re.escape(alpha_id)}"[^>]*data-repo-default="1"', repos_after_alpha)
        assert re.search(rf'data-repo-card="{re.escape(beta_id)}"[^>]*data-repo-default="0"', repos_after_alpha)

        # Unscoped webhook now targets Alpha
        wh_alpha_fb = client.post(
            "/webhook/gitlab",
            headers={"X-Gitlab-Token": "global-secret", "X-Gitlab-Event": "Push Hook"},
            json={"object_kind": "push", "ref": "refs/heads/main", "checkout_sha": sha_alpha},
        )
        assert wh_alpha_fb.status_code == 202
        assert _wait_for_execution(client, wh_alpha_fb.json()["execution_id"])["repository_id"] == alpha_id

        # 3) Clear default via selector endpoint -> none default
        clr_resp = client.post(
            "/repositories/default",
            data={"csrf_token": list_csrf, "default_repo_id": ""},
            follow_redirects=False,
        )
        assert clr_resp.status_code == 303
        assert client.get("/api/repositories").json()["default_repository_id"] == ""

        # 4) Toggle via /repositories/{id}/config form and verify deactivating clears is_default
        beta_cfg_csrf = _extract_csrf(client.get(f"/repositories/{beta_id}?tab=config").text)
        cfg_set = client.post(
            f"/repositories/{beta_id}/config",
            data={
                "csrf_token": beta_cfg_csrf,
                "repo_config_form_present": "1",
                "name": "Beta Default",
                "slug": "beta-def",
                "namespace": "team/beta-def",
                "git_url": f"file://{bare_beta}",
                "default_branch": "main",
                "is_active": "on",
                "is_default": "on",
            },
            follow_redirects=False,
        )
        assert cfg_set.status_code == 303
        assert client.get("/api/repositories").json()["default_repository_id"] == beta_id

        # Disable Beta -> clears is_default automatically
        cfg_disable = client.post(
            f"/repositories/{beta_id}/config",
            data={
                "csrf_token": beta_cfg_csrf,
                "repo_config_form_present": "1",
                "name": "Beta Default",
                "slug": "beta-def",
                "namespace": "team/beta-def",
                "git_url": f"file://{bare_beta}",
                "default_branch": "main",
                "is_default": "on",
            },
            follow_redirects=False,
        )
        assert cfg_disable.status_code == 303
        assert client.get("/api/repositories").json()["default_repository_id"] == ""

        # Attempting to set disabled Beta via selector fails cleanly
        disabled_try = client.post(
            "/repositories/default",
            data={"csrf_token": list_csrf, "default_repo_id": beta_id},
            follow_redirects=False,
        )
        assert disabled_try.status_code == 303
        assert "error=" in disabled_try.headers["location"]
        assert client.get("/api/repositories").json()["default_repository_id"] == ""

        # 5) Non-admin user cannot change default repository (403)
        users_csrf = _extract_csrf(client.get(f"/repositories/{alpha_id}?tab=users").text)
        client.post(
            f"/repositories/{alpha_id}/users/assign",
            data={
                "csrf_token": users_csrf,
                "mode": "create",
                "new_username": "devbob",
                "new_display_name": "Dev Bob",
                "new_email": "bob@example.com",
                "new_password": "bob-password-123",
                "repo_role": "operator",
            },
            follow_redirects=False,
        )
        logout_csrf = _extract_csrf(client.get("/").text)
        client.post("/logout", data={"csrf_token": logout_csrf}, follow_redirects=False)
        login_csrf = _extract_csrf(client.get("/login").text)
        client.post(
            "/login",
            data={
                "username": "devbob",
                "password": "bob-password-123",
                "next_url": "/",
                "csrf_token": login_csrf,
            },
            follow_redirects=False,
        )
        bob_csrf = _extract_csrf(client.get("/repositories").text)
        assert client.post(
            "/repositories/default",
            data={"csrf_token": bob_csrf, "default_repo_id": alpha_id},
            follow_redirects=False,
        ).status_code == 403
        assert client.post(
            f"/repositories/{alpha_id}/default",
            data={"csrf_token": bob_csrf, "action": "set"},
            follow_redirects=False,
        ).status_code == 403


def test_repositories_overview_horizontal_grid_and_cta(tmp_path: Path) -> None:
    cfg_file = _write_test_config(tmp_path)
    bare_1, _ = _create_bare_repo(tmp_path, "grid-one", "one")
    bare_2, _ = _create_bare_repo(tmp_path, "grid-two", "two")
    bare_3, _ = _create_bare_repo(tmp_path, "grid-three", "three")

    app = create_app(cfg_file)
    with TestClient(app) as client:
        _claim_admin(client)
        csrf = _extract_csrf(client.get("/repositories").text)

        # 1 repository -> full horizontal single-column layout (no md:grid-cols-2 / xl:grid-cols-3)
        client.post(
            "/repositories",
            data={"csrf_token": csrf, "name": "Grid One", "slug": "grid-one", "git_url": f"file://{bare_1}"},
            follow_redirects=False,
        )
        html_1 = client.get("/repositories").text
        assert "grid-cols-1  gap-4" in html_1 or 'class="grid grid-cols-1  gap-4"' in html_1
        assert "md:grid-cols-2" not in html_1
        assert "xl:grid-cols-3" not in html_1
        assert "Files, Stats, Webhooks, Users &amp; Config" not in html_1
        assert "Open Details" in html_1

        # 2 repositories -> still full horizontal single-column (only densify > 2)
        client.post(
            "/repositories",
            data={"csrf_token": csrf, "name": "Grid Two", "slug": "grid-two", "git_url": f"file://{bare_2}"},
            follow_redirects=False,
        )
        html_2 = client.get("/repositories").text
        assert "md:grid-cols-2" not in html_2
        assert "xl:grid-cols-3" not in html_2

        # 3 repositories -> densify to max 2 columns per row (md:grid-cols-2, never xl:grid-cols-3)
        client.post(
            "/repositories",
            data={"csrf_token": csrf, "name": "Grid Three", "slug": "grid-three", "git_url": f"file://{bare_3}"},
            follow_redirects=False,
        )
        html_3 = client.get("/repositories").text
        assert "grid-cols-1 md:grid-cols-2 gap-4" in html_3
        assert "xl:grid-cols-3" not in html_3


def test_pipeline_secrets_and_custom_variables_crud_rbac_and_encryption(tmp_path: Path) -> None:
    import sqlite3

    cfg_file = _write_test_config(tmp_path)
    bare_repo, _ = _create_bare_repo(tmp_path, "vars-service", "vars-ok")

    app = create_app(cfg_file)
    with TestClient(app) as client:
        _claim_admin(client)

        repos_csrf = _extract_csrf(client.get("/repositories").text)
        create_resp = client.post(
            "/repositories",
            data={
                "csrf_token": repos_csrf,
                "name": "Vars Service",
                "slug": "vars-service",
                "namespace": "team/vars-service",
                "git_url": f"file://{bare_repo}",
                "default_branch": "main",
            },
            follow_redirects=False,
        )
        repo_id = create_resp.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        # Global secret & global custom variables
        cfg_csrf = _extract_csrf(client.get("/config?section=variables").text)
        r_gs = client.post(
            "/config/variables/save",
            data={
                "csrf_token": cfg_csrf,
                "var_type": "secret",
                "name": "GLOBAL_API_TOKEN",
                "value": "super-secret-global-99",
                "description": "Shared API token",
            },
            follow_redirects=False,
        )
        assert r_gs.status_code == 303
        assert "notice=" in r_gs.headers["location"]

        r_gc1 = client.post(
            "/config/variables/save",
            data={
                "csrf_token": cfg_csrf,
                "var_type": "custom",
                "name": "DEPLOY_REGION",
                "value": "eu-west-1",
                "description": "Default region",
            },
            follow_redirects=False,
        )
        assert r_gc1.status_code == 303

        # Reject dangerous env names and short secrets
        bad_env = client.post(
            "/config/variables/save",
            data={"csrf_token": cfg_csrf, "var_type": "custom", "name": "LD_PRELOAD", "value": "/tmp/evil.so"},
            follow_redirects=False,
        )
        assert bad_env.status_code == 303
        assert "error=" in bad_env.headers["location"]

        bad_short = client.post(
            "/config/variables/save",
            data={"csrf_token": cfg_csrf, "var_type": "secret", "name": "SHORT_SECRET", "value": "abc"},
            follow_redirects=False,
        )
        assert bad_short.status_code == 303
        assert "error=" in bad_short.headers["location"]

        # Repository secret & repository custom override
        repo_csrf = _extract_csrf(client.get(f"/repositories/{repo_id}?tab=variables").text)
        r_rs = client.post(
            f"/repositories/{repo_id}/variables/save",
            data={
                "csrf_token": repo_csrf,
                "var_type": "secret",
                "name": "REPO_DB_PASS",
                "value": "repo-db-pass-77",
                "description": "DB password",
            },
            follow_redirects=False,
        )
        assert r_rs.status_code == 303
        assert "notice=" in r_rs.headers["location"]

        r_rc = client.post(
            f"/repositories/{repo_id}/variables/save",
            data={
                "csrf_token": repo_csrf,
                "var_type": "custom",
                "name": "DEPLOY_REGION",
                "value": "us-east-2",
                "description": "Repo override region",
            },
            follow_redirects=False,
        )
        assert r_rc.status_code == 303

        # Verify raw DB encrypts secrets and never stores plaintext secret values
        db_path = tmp_path / "data" / "audit.db"
        with sqlite3.connect(db_path) as conn:
            rows = conn.execute("SELECT repository_id, name, value, is_secret FROM pipeline_variables").fetchall()
        row_map = {(r[0], r[1]): (r[2], bool(r[3])) for r in rows}
        assert row_map[("", "GLOBAL_API_TOKEN")][1] is True
        assert row_map[("", "GLOBAL_API_TOKEN")][0].startswith("enc:v1:")
        assert "super-secret-global-99" not in row_map[("", "GLOBAL_API_TOKEN")][0]
        assert row_map[(repo_id, "REPO_DB_PASS")][1] is True
        assert row_map[(repo_id, "REPO_DB_PASS")][0].startswith("enc:v1:")
        assert "repo-db-pass-77" not in row_map[(repo_id, "REPO_DB_PASS")][0]
        assert row_map[(repo_id, "DEPLOY_REGION")] == ("us-east-2", False)

        # Verify UI never exposes plaintext secret values and shows override status
        cfg_html = client.get("/config?section=variables").text
        assert "GLOBAL_API_TOKEN" in cfg_html
        assert "super-secret-global-99" not in cfg_html
        assert "eu-west-1" in cfg_html

        repo_vars_html = client.get(f"/repositories/{repo_id}?tab=variables").text
        assert "REPO_DB_PASS" in repo_vars_html
        assert "repo-db-pass-77" not in repo_vars_html
        assert "super-secret-global-99" not in repo_vars_html
        assert "us-east-2" in repo_vars_html
        assert "Overridden by repository" in repo_vars_html

        # RBAC: assign maintainer and operator; verify operator gets 403 on repo & global mutations, maintainer succeeds on repo
        users_csrf = _extract_csrf(client.get(f"/repositories/{repo_id}?tab=users").text)
        client.post(
            f"/repositories/{repo_id}/users/assign",
            data={
                "csrf_token": users_csrf,
                "mode": "create",
                "new_username": "opuser",
                "new_password": "op-password-123",
                "repo_role": "operator",
            },
            follow_redirects=False,
        )
        client.post(
            f"/repositories/{repo_id}/users/assign",
            data={
                "csrf_token": users_csrf,
                "mode": "create",
                "new_username": "maintuser",
                "new_password": "maint-password-123",
                "repo_role": "maintainer",
            },
            follow_redirects=False,
        )

        # Login as operator
        client.post("/logout", data={"csrf_token": _extract_csrf(client.get("/").text)}, follow_redirects=False)
        client.post(
            "/login",
            data={"username": "opuser", "password": "op-password-123", "csrf_token": _extract_csrf(client.get("/login").text)},
            follow_redirects=False,
        )
        op_csrf = _extract_csrf(client.get(f"/repositories/{repo_id}?tab=variables").text)
        assert client.post(
            f"/repositories/{repo_id}/variables/save",
            data={"csrf_token": op_csrf, "var_type": "custom", "name": "HACK_VAR", "value": "1"},
            follow_redirects=False,
        ).status_code == 403
        assert client.post(
            "/config/variables/save",
            data={"csrf_token": op_csrf, "var_type": "custom", "name": "HACK_GLOBAL", "value": "1"},
            follow_redirects=False,
        ).status_code == 403

        # Login as maintainer -> allowed on repo, blocked on global
        client.post("/logout", data={"csrf_token": _extract_csrf(client.get("/").text)}, follow_redirects=False)
        client.post(
            "/login",
            data={"username": "maintuser", "password": "maint-password-123", "csrf_token": _extract_csrf(client.get("/login").text)},
            follow_redirects=False,
        )
        maint_csrf = _extract_csrf(client.get(f"/repositories/{repo_id}?tab=variables").text)
        ok_maint = client.post(
            f"/repositories/{repo_id}/variables/save",
            data={"csrf_token": maint_csrf, "var_type": "custom", "name": "BUILD_PROFILE", "value": "release"},
            follow_redirects=False,
        )
        assert ok_maint.status_code == 303
        assert "notice=" in ok_maint.headers["location"]
        assert client.post(
            "/config/variables/delete",
            data={"csrf_token": maint_csrf, "name": "GLOBAL_API_TOKEN"},
            follow_redirects=False,
        ).status_code == 403


def test_private_repo_mirror_failure_returns_clean_error_instead_of_500(tmp_path: Path, monkeypatch) -> None:
    """Private SSH repos that fail mirror sync after registration must not raise 500 in HTML or /tree API."""
    from app.models import ManagedRepository

    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    import app.routers.repositories as repos_router

    def _raise_ssh_auth_failure(*args, **kwargs):
        raise RuntimeError(
            "Unable to sync repository mirror: Cloning into bare repository '/tmp/repo.git'...\n"
            "git@svrcai02.hs.coop.ch: Permission denied (publickey,password,keyboard-interactive).\n"
            "fatal: Could not read from remote repository."
        )

    def _raise_timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(cmd=["git", "clone", "--mirror"], timeout=30)

    with TestClient(app) as client:
        _claim_admin(client)
        repo_id = "repo-sshfail"
        app.state.repository.create_managed_repository(
            ManagedRepository(
                id=repo_id,
                slug="private-ssh-repo",
                name="Private SSH Repo",
                namespace="team/private-ssh-repo",
                description="",
                git_url="git@svrcai02.hs.coop.ch:team/private-ssh-repo.git",
                default_branch="main",
                is_active=True,
            )
        )

        monkeypatch.setattr(repos_router, "browse_repository", _raise_ssh_auth_failure)
        monkeypatch.setattr(repos_router, "read_repository_raw_file", _raise_ssh_auth_failure)
        monkeypatch.setattr(repos_router, "resolve_repository_git_dir", _raise_ssh_auth_failure)

        # SSR Files tab renders cleanly with actionable SSH guidance and marks data-ssr-error="1"
        ws_resp = client.get(f"/repositories/{repo_id}", params={"tab": "files", "registered": "1"})
        assert ws_resp.status_code == 200
        assert 'data-ssr-error="1"' in ws_resp.text
        assert "Git authentication failed while accessing this repository." in ws_resp.text
        assert "Permission denied (publickey,password,keyboard-interactive)." in ws_resp.text

        # Tree JSON API returns structured 502 instead of crashing with 500
        tree_resp = client.get(f"/api/repositories/{repo_id}/tree", params={"ref": "main"})
        assert tree_resp.status_code == 502
        tree_err = tree_resp.json()
        assert "Git authentication failed while accessing this repository." in tree_err["detail"]

        # Raw download returns structured 502 instead of crashing with 500
        raw_resp = client.get(f"/repositories/{repo_id}/raw", params={"ref": "main", "path": "README.md"})
        assert raw_resp.status_code == 502
        assert "Git authentication failed" in raw_resp.json()["detail"]

        # Sync POST redirects cleanly with error message
        sync_csrf = _extract_csrf(ws_resp.text)
        sync_resp = client.post(
            f"/repositories/{repo_id}/sync",
            data={"csrf_token": sync_csrf, "ref": "main", "path": ""},
            follow_redirects=False,
        )
        assert sync_resp.status_code == 303
        assert "error=" in sync_resp.headers["location"]

        # Timeout returns 504 Gateway Timeout with clean detail
        monkeypatch.setattr(repos_router, "browse_repository", _raise_timeout)
        timeout_resp = client.get(f"/api/repositories/{repo_id}/tree", params={"ref": "main"})
        assert timeout_resp.status_code == 504
        assert "timed out after 30s" in timeout_resp.json()["detail"]


def test_register_repository_ssh_key_and_connection_test_gate(tmp_path: Path, monkeypatch) -> None:
    """Users can provide an SSH key during registration, test it, and failed tests never save the repository."""
    import stat

    import pytest
    import app.git_service as git_service

    bare_repo, _ = _create_bare_repo(tmp_path / "repos", "gated-ssh-svc", marker_text="ssh-gated-ok")
    cfg_file = _write_test_config(tmp_path, auth_enabled=True)
    app = create_app(cfg_file)

    sample_private_key = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "QyNTUxOQAAACBTestFakeKeyMaterialOnlyForUnitTests00000000000000000000\n"
        "-----END OPENSSH PRIVATE KEY-----"
    )

    # Pure key validation checks
    with pytest.raises(ValueError, match="SSH public key"):
        git_service.validate_ssh_private_key_content("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI user@host")
    with pytest.raises(ValueError, match="Passphrase-protected"):
        git_service.validate_ssh_private_key_content(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nabc\n-----END RSA PRIVATE KEY-----"
        )
    with pytest.raises(ValueError, match="Invalid SSH private key format"):
        git_service.validate_ssh_private_key_content("not-a-private-key")
    assert git_service.validate_ssh_private_key_content(sample_private_key).endswith("\n")

    with TestClient(app) as client:
        _claim_admin(client)
        repos_html = client.get("/repositories").text
        assert 'id="create_repo_ssh_key"' in repos_html
        assert 'id="test-repo-conn-btn"' in repos_html
        assert 'id="create-repo-submit-btn"' in repos_html
        csrf = _extract_csrf(repos_html)

        # 1) Invalid SSH key fails /api/repositories/test-connection with 400 and creates nothing
        bad_key_test = client.post(
            "/api/repositories/test-connection",
            data={
                "csrf_token": csrf,
                "git_url": "git@svrcai02.hs.coop.ch:team/private.git",
                "default_branch": "main",
                "ssh_private_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI public-key-oops",
            },
        )
        assert bad_key_test.status_code == 400
        assert "public key" in bad_key_test.json()["detail"]

        # 2) Failing remote SSH auth returns 502 on test-connection AND prevents saving on POST /repositories
        real_run = subprocess.run

        def _mock_ssh_fail_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd[:2] == ["git", "ls-remote"]:
                return subprocess.CompletedProcess(
                    cmd,
                    128,
                    stdout="",
                    stderr="git@svrcai02.hs.coop.ch: Permission denied (publickey,password,keyboard-interactive).",
                )
            return real_run(cmd, *args, **kwargs)

        monkeypatch.setattr(git_service.subprocess, "run", _mock_ssh_fail_run)

        fail_test = client.post(
            "/api/repositories/test-connection",
            data={
                "csrf_token": csrf,
                "git_url": "git@svrcai02.hs.coop.ch:team/private.git",
                "default_branch": "main",
                "ssh_private_key": sample_private_key,
            },
        )
        assert fail_test.status_code == 502
        assert "Git authentication failed" in fail_test.json()["detail"]

        # Attempt direct POST /repositories while connection test fails -> rejected and NEVER saved
        blocked_create = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Blocked SSH Repo",
                "slug": "blocked-ssh-repo",
                "git_url": "git@svrcai02.hs.coop.ch:team/private.git",
                "default_branch": "main",
                "ssh_private_key": sample_private_key,
            },
            follow_redirects=False,
        )
        assert blocked_create.status_code == 303
        assert "error=" in blocked_create.headers["location"]
        assert app.state.repository.get_managed_repository_by_slug("blocked-ssh-repo") is None
        keys_dir = tmp_path / "data" / "repo_keys"
        assert not keys_dir.exists() or list(keys_dir.iterdir()) == []

        # 3) When SSH auth succeeds: test-connection returns 200 and POST /repositories saves repo + 0600 key
        captured_ssh_envs: list[str] = []

        def _mock_ssh_ok_run(cmd, *args, **kwargs):
            if isinstance(cmd, list) and cmd[:2] == ["git", "ls-remote"]:
                env = kwargs.get("env") or {}
                captured_ssh_envs.append(env.get("GIT_SSH_COMMAND", ""))
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="1111111111111111111111111111111111111111\trefs/heads/main\n"
                    "2222222222222222222222222222222222222222\trefs/heads/feature/ui\n",
                    stderr="",
                )
            return real_run(cmd, *args, **kwargs)

        monkeypatch.setattr(git_service.subprocess, "run", _mock_ssh_ok_run)

        ok_test = client.post(
            "/api/repositories/test-connection",
            data={
                "csrf_token": csrf,
                "git_url": "git@svrcai02.hs.coop.ch:team/private.git",
                "default_branch": "main",
                "ssh_private_key": sample_private_key,
                "ssh_strict_host_key_checking": "accept-new",
            },
        )
        assert ok_test.status_code == 200
        ok_data = ok_test.json()
        assert ok_data["ok"] is True
        assert ok_data["used_custom_ssh_key"] is True
        assert ok_data["branch_count"] == 2
        assert ok_data["default_branch_matched"] is True
        assert "id_key" in captured_ssh_envs[-1]
        # Verify key was NOT persisted during test-connection alone
        assert app.state.repository.get_managed_repository_by_slug("private-verified") is None
        assert not keys_dir.exists() or list(keys_dir.iterdir()) == []

        # Now register repository -> succeeds and persists key file with 0600 mode
        monkeypatch.undo()
        ok_create = client.post(
            "/repositories",
            data={
                "csrf_token": csrf,
                "name": "Verified Repo",
                "slug": "private-verified",
                "namespace": "team/private-verified",
                "git_url": f"file://{bare_repo}",
                "default_branch": "main",
                "ssh_private_key": sample_private_key,
                "ssh_strict_host_key_checking": "accept-new",
            },
            follow_redirects=False,
        )
        assert ok_create.status_code == 303
        assert "&registered=1" in ok_create.headers["location"]
        repo_id = ok_create.headers["location"].split("/repositories/", 1)[1].split("?", 1)[0]

        saved_repo = app.state.repository.get_managed_repository(repo_id)
        assert saved_repo is not None
        saved_key_path = Path(saved_repo.config_overrides["ssh_private_key_path"])
        assert saved_key_path.is_file()
        assert stat.S_IMODE(saved_key_path.stat().st_mode) == 0o600
        assert "BEGIN OPENSSH PRIVATE KEY" in saved_key_path.read_text(encoding="utf-8")
        assert saved_repo.config_overrides["ssh_strict_host_key_checking"] == "accept-new"

        # Editing repository config later preserves the saved ssh_private_key_path cleanly
        cfg_csrf = _extract_csrf(client.get(f"/repositories/{repo_id}?tab=config").text)
        cfg_save = client.post(
            f"/repositories/{repo_id}/config",
            data={
                "csrf_token": cfg_csrf,
                "name": "Verified Repo Updated",
                "slug": "private-verified",
                "namespace": "team/private-verified",
                "git_url": f"file://{bare_repo}",
                "default_branch": "main",
                "is_active": "on",
                "ssh_private_key_path": str(saved_key_path),
            },
            follow_redirects=False,
        )
        assert cfg_save.status_code == 303
        assert "notice=" in cfg_save.headers["location"]

        # Deleting repository wipes and removes its stored SSH key file
        del_resp = client.post(
            f"/repositories/{repo_id}/delete",
            data={"csrf_token": csrf},
            follow_redirects=False,
        )
        assert del_resp.status_code == 303
        assert not saved_key_path.exists()





