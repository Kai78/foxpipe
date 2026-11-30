"""Local Git hook receiver helpers, payload normalization, and hook script installer."""

from __future__ import annotations

import os
import shlex
import subprocess
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from app.config import AppConfig
from app.git_service import _validate_git_ref, resolve_repository_git_dir
from app.logging_config import get_logger
from app.models import ExecutionRecord, ManagedRepository

SUPPORTED_LOCAL_HOOK_TYPES = {"post-receive", "post-commit", "post-merge"}
HOOK_MARKER = "# Managed by foxpipe local hook"


def extract_local_repo_fs_path(git_url: str) -> Path | None:
    """Return resolved filesystem Path when git_url refers to a local directory or file:// URI."""
    cleaned = (git_url or "").strip()
    if cleaned.startswith("file://"):
        parsed = urlparse(cleaned)
        raw_path = unquote(parsed.path or "")
        if not raw_path:
            return None
        return Path(raw_path).resolve()
    if cleaned.startswith("/"):
        return Path(cleaned).resolve()
    return None


def is_local_repository_url(git_url: str) -> bool:
    """Return True when git_url targets a local filesystem repository."""
    cleaned = (git_url or "").strip()
    return cleaned.startswith("file://") or cleaned.startswith("/")


def find_managed_repository_for_local_hook(
    repository: Any,
    repo_slug: str = "",
    repo_path: str = "",
    namespace: str = "",
) -> ManagedRepository | None:
    """Resolve an active managed repository from slug, local repo path, or namespace."""
    clean_slug = (repo_slug or "").strip()
    if clean_slug:
        repo = repository.get_managed_repository_by_slug(clean_slug)
        if repo is not None:
            return repo

    repos = repository.list_managed_repositories()
    clean_ns = (namespace or "").strip().lower()
    raw_path = (repo_path or "").strip()
    candidate_paths: set[Path] = set()
    if raw_path:
        resolved = extract_local_repo_fs_path(raw_path)
        if resolved is not None:
            candidate_paths.add(resolved)
            if resolved.name == ".git":
                candidate_paths.add(resolved.parent)
            else:
                candidate_paths.add((resolved / ".git").resolve())

    if candidate_paths:
        for repo in repos:
            if not repo.is_active:
                continue
            repo_fs = extract_local_repo_fs_path(repo.git_url)
            if repo_fs is None:
                continue
            repo_variants = {repo_fs}
            if repo_fs.name == ".git":
                repo_variants.add(repo_fs.parent)
            else:
                repo_variants.add((repo_fs / ".git").resolve())
            if candidate_paths & repo_variants:
                return repo

    if clean_ns:
        for repo in repos:
            if repo.is_active and repo.namespace.strip().lower() == clean_ns:
                return repo

    return None


def _read_local_git_commit_metadata(
    git_dir: Path,
    ref_or_sha: str,
) -> dict[str, Any]:
    """Read commit SHA, title, message, author, and changed files safely from local git_dir."""
    safe_target = _validate_git_ref(ref_or_sha) if ref_or_sha else "HEAD"
    log_proc = subprocess.run(
        [
            "git",
            "--git-dir",
            str(git_dir),
            "log",
            "-1",
            "--format=%H%x1f%s%x1f%B%x1f%an%x1f%ae%x1f%aI",
            safe_target,
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if log_proc.returncode != 0 or not log_proc.stdout.strip():
        return {}

    parts = log_proc.stdout.split("\x1f")
    if len(parts) < 6:
        return {}

    sha = parts[0].strip()
    subject = parts[1].strip()
    message = parts[2].strip()
    author_name = parts[3].strip()
    author_email = parts[4].strip()
    timestamp = parts[5].strip()

    added: list[str] = []
    modified: list[str] = []
    removed: list[str] = []

    if sha:
        diff_proc = subprocess.run(
            [
                "git",
                "--git-dir",
                str(git_dir),
                "diff-tree",
                "--no-commit-id",
                "--name-status",
                "-r",
                "--root",
                sha,
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if diff_proc.returncode == 0:
            for line in diff_proc.stdout.splitlines():
                segs = line.split("\t", 1)
                if len(segs) != 2:
                    continue
                code, fpath = segs[0].strip(), segs[1].strip()
                if not fpath:
                    continue
                if code.startswith("A"):
                    added.append(fpath)
                elif code.startswith("D"):
                    removed.append(fpath)
                else:
                    modified.append(fpath)

    return {
        "sha": sha,
        "title": subject,
        "message": message or subject,
        "author_name": author_name,
        "author_email": author_email,
        "timestamp": timestamp or ExecutionRecord.utc_now_iso(),
        "added": added,
        "modified": modified,
        "removed": removed,
    }


def build_local_hook_webhook_payload(
    repo: ManagedRepository,
    config: AppConfig,
    hook_body: dict[str, Any],
) -> tuple[dict[str, str], dict[str, Any]]:
    """Build normalized GitLab-compatible headers and payload from a local Git hook notification."""
    raw_hook_type = str(hook_body.get("hook_type") or "post-receive").strip().lower()
    if raw_hook_type not in SUPPORTED_LOCAL_HOOK_TYPES:
        raw_hook_type = "post-receive"

    raw_ref = str(hook_body.get("ref") or hook_body.get("branch") or "").strip()
    if raw_ref:
        safe_ref = _validate_git_ref(raw_ref)
    else:
        safe_ref = f"refs/heads/{repo.default_branch or 'main'}"

    is_tag = safe_ref.startswith("refs/tags/") or str(hook_body.get("event_type") or "").strip().lower() == "tag_push"
    if not safe_ref.startswith("refs/"):
        safe_ref = f"refs/tags/{safe_ref}" if is_tag else f"refs/heads/{safe_ref}"

    raw_old_rev = str(hook_body.get("old_rev") or hook_body.get("before") or ("0" * 40)).strip()
    raw_new_rev = str(hook_body.get("new_rev") or hook_body.get("after") or hook_body.get("checkout_sha") or "").strip()
    old_rev = _validate_git_ref(raw_old_rev) if raw_old_rev else ("0" * 40)
    new_rev = _validate_git_ref(raw_new_rev) if raw_new_rev else ""

    git_meta: dict[str, Any] = {}
    if is_local_repository_url(repo.git_url):
        try:
            git_dir = resolve_repository_git_dir(repo, config, force_refresh=False)
            lookup_target = new_rev or safe_ref
            if set(lookup_target) == {"0"}:
                lookup_target = safe_ref
            git_meta = _read_local_git_commit_metadata(git_dir, lookup_target)
        except Exception:
            git_meta = {}

    commit_sha = new_rev if new_rev and set(new_rev) != {"0"} else str(git_meta.get("sha") or "")
    commit_msg = str(hook_body.get("commit_message") or git_meta.get("message") or f"Local hook ({raw_hook_type})").strip()
    commit_title = str(hook_body.get("commit_title") or git_meta.get("title") or commit_msg.splitlines()[0]).strip()
    author_name = str(hook_body.get("author_name") or git_meta.get("author_name") or "Local Git Hook").strip()
    author_email = str(hook_body.get("author_email") or git_meta.get("author_email") or "local-hook@localhost").strip()
    author_username = str(hook_body.get("author_username") or author_name.lower().replace(" ", ".") or "local-hook").strip()

    event_header = "Tag Push Hook" if is_tag else "Push Hook"
    object_kind = "tag_push" if is_tag else "push"

    headers = {
        "X-Gitlab-Event": event_header,
        "X-Foxpipe-Trigger-Source": "local_hook",
        "X-Foxpipe-Local-Hook-Type": raw_hook_type,
    }

    payload: dict[str, Any] = {
        "object_kind": object_kind,
        "event_name": object_kind,
        "trigger_source": "local_hook",
        "local_hook_type": raw_hook_type,
        "before": old_rev,
        "after": commit_sha,
        "ref": safe_ref,
        "checkout_sha": commit_sha,
        "user_name": author_name,
        "user_username": author_username,
        "user_email": author_email,
        "project": {
            "name": repo.name,
            "path_with_namespace": repo.namespace or repo.slug,
            "git_ssh_url": repo.git_url,
            "git_http_url": repo.git_url,
            "default_branch": repo.default_branch or "main",
        },
        "commits": (
            [
                {
                    "id": commit_sha,
                    "message": commit_msg,
                    "title": commit_title,
                    "timestamp": str(git_meta.get("timestamp") or ExecutionRecord.utc_now_iso()),
                    "author": {"name": author_name, "email": author_email},
                    "added": list(git_meta.get("added") or []),
                    "modified": list(git_meta.get("modified") or []),
                    "removed": list(git_meta.get("removed") or []),
                }
            ]
            if commit_sha or commit_title
            else []
        ),
        "total_commits_count": 1 if (commit_sha or commit_title) else 0,
    }
    return headers, payload


def build_local_hook_script(
    hook_type: str,
    callback_url: str,
    has_secret: bool = False,
    secret_env_var: str = "FOXPIPE_HOOK_TOKEN",
    secret_value: str = "",
) -> str:
    """Build a safe POSIX shell script for local Git post-receive or post-commit/post-merge hooks."""
    clean_type = hook_type.strip().lower()
    if clean_type not in SUPPORTED_LOCAL_HOOK_TYPES:
        raise ValueError("Unsupported Git hook type. Use post-receive, post-commit, or post-merge.")

    token_line = ""
    if secret_value:
        token_line = f"export {secret_env_var}={shlex.quote(secret_value)}\n"
    elif has_secret:
        token_line = f"# Export {secret_env_var} with this repository's webhook secret before committing/pushing.\n"

    quoted_url = shlex.quote(callback_url)
    quoted_type = shlex.quote(clean_type)

    if clean_type == "post-receive":
        return (
            "#!/bin/sh\n"
            f"{HOOK_MARKER} ({clean_type})\n"
            "set -eu\n"
            f"{token_line}"
            f"FOXPIPE_URL={quoted_url}\n"
            f"FOXPIPE_HOOK_TYPE={quoted_type}\n"
            'FOXPIPE_TOKEN="${' + secret_env_var + ':-}"\n'
            'export FOXPIPE_URL FOXPIPE_HOOK_TYPE FOXPIPE_TOKEN\n'
            "while read -r oldrev newrev refname; do\n"
            '  [ -z "${refname:-}" ] && continue\n'
            '  python3 - "$oldrev" "$newrev" "$refname" <<\'PY\' || true\n'
            "import json, os, sys, urllib.request\n"
            "old_rev, new_rev, ref_name = sys.argv[1:4]\n"
            "payload = {\n"
            '    "hook_type": os.environ["FOXPIPE_HOOK_TYPE"],\n'
            '    "old_rev": old_rev,\n'
            '    "new_rev": new_rev,\n'
            '    "ref": ref_name,\n'
            '    "repo_path": os.getcwd(),\n'
            "}\n"
            'headers = {"Content-Type": "application/json"}\n'
            'tok = os.environ.get("FOXPIPE_TOKEN", "")\n'
            "if tok:\n"
            '    headers["X-Foxpipe-Hook-Token"] = tok\n'
            'req = urllib.request.Request(os.environ["FOXPIPE_URL"], data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")\n'
            "with urllib.request.urlopen(req, timeout=5) as resp:\n"
            "    resp.read()\n"
            "PY\n"
            "done\n"
        )

    return (
        "#!/bin/sh\n"
        f"{HOOK_MARKER} ({clean_type})\n"
        "set -eu\n"
        f"{token_line}"
        f"FOXPIPE_URL={quoted_url}\n"
        f"FOXPIPE_HOOK_TYPE={quoted_type}\n"
        'FOXPIPE_TOKEN="${' + secret_env_var + ':-}"\n'
        'REF_NAME="$(git symbolic-ref -q HEAD 2>/dev/null || echo HEAD)"\n'
        'NEW_REV="$(git rev-parse HEAD 2>/dev/null || echo "")"\n'
        'export FOXPIPE_URL FOXPIPE_HOOK_TYPE FOXPIPE_TOKEN REF_NAME NEW_REV\n'
        "python3 - <<'PY' || true\n"
        "import json, os, urllib.request\n"
        "payload = {\n"
        '    "hook_type": os.environ["FOXPIPE_HOOK_TYPE"],\n'
        '    "ref": os.environ.get("REF_NAME", "HEAD"),\n'
        '    "new_rev": os.environ.get("NEW_REV", ""),\n'
        '    "repo_path": os.getcwd(),\n'
        "}\n"
        'headers = {"Content-Type": "application/json"}\n'
        'tok = os.environ.get("FOXPIPE_TOKEN", "")\n'
        "if tok:\n"
        '    headers["X-Foxpipe-Hook-Token"] = tok\n'
        'req = urllib.request.Request(os.environ["FOXPIPE_URL"], data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")\n'
        "with urllib.request.urlopen(req, timeout=5) as resp:\n"
        "    resp.read()\n"
        "PY\n"
    )


def inspect_installed_local_hooks(repo: ManagedRepository, config: AppConfig) -> list[dict[str, Any]]:
    """Inspect hook files inside a local repository's hooks/ directory."""
    if not is_local_repository_url(repo.git_url):
        return []
    try:
        git_dir = resolve_repository_git_dir(repo, config, force_refresh=False)
    except Exception:
        return []

    hooks_dir = (git_dir / "hooks").resolve()
    if not hooks_dir.is_relative_to(git_dir.resolve()):
        return []

    results: list[dict[str, Any]] = []
    for hook_name in ("post-receive", "post-commit", "post-merge"):
        hook_file = hooks_dir / hook_name
        exists = hook_file.is_file()
        managed = False
        executable = False
        if exists:
            try:
                content = hook_file.read_text(encoding="utf-8", errors="ignore")
                managed = HOOK_MARKER in content
                executable = os.access(hook_file, os.X_OK)
            except OSError:
                pass
        results.append(
            {
                "hook_type": hook_name,
                "path": str(hook_file),
                "exists": exists,
                "managed_by_foxpipe": managed,
                "executable": executable,
            }
        )
    return results


def install_local_git_hook(
    repo: ManagedRepository,
    config: AppConfig,
    hook_type: str,
    callback_url: str,
) -> dict[str, Any]:
    """Install a foxpipe local Git hook script into a registered local repository."""
    if not is_local_repository_url(repo.git_url):
        raise ValueError("One-click local hook installation only applies to local filesystem repositories.")

    clean_type = hook_type.strip().lower()
    if clean_type not in SUPPORTED_LOCAL_HOOK_TYPES:
        raise ValueError("Hook type must be post-receive, post-commit, or post-merge.")

    git_dir = resolve_repository_git_dir(repo, config, force_refresh=False)
    hooks_dir = (git_dir / "hooks").resolve()
    if not hooks_dir.is_relative_to(git_dir.resolve()):
        raise ValueError("Resolved hooks directory escaped repository boundaries.")
    hooks_dir.mkdir(parents=True, exist_ok=True)

    target_file = (hooks_dir / clean_type).resolve()
    if not target_file.is_relative_to(hooks_dir):
        raise ValueError("Invalid hook file target path.")

    backup_path = ""
    if target_file.exists():
        existing_text = target_file.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing_text:
            backup_file = hooks_dir / f"{clean_type}.pre-foxpipe.bak"
            if not backup_file.exists():
                backup_file.write_text(existing_text, encoding="utf-8")
                backup_path = str(backup_file)

    effective_secret = repo.webhook_secret or config.webhook.secret_token
    script_content = build_local_hook_script(
        hook_type=clean_type,
        callback_url=callback_url,
        has_secret=bool(effective_secret),
        secret_value=effective_secret,
    )
    target_file.write_text(script_content, encoding="utf-8")
    # Restrict permissions when secret token is present in the hook script
    os.chmod(target_file, 0o700 if effective_secret else 0o755)
    get_logger().info(
        "Installed local '%s' hook for repository '%s' at %s.",
        clean_type,
        repo.slug,
        target_file,
    )
    return {
        "hook_type": clean_type,
        "hook_path": str(target_file),
        "backup_path": backup_path,
        "installed": True,
    }
