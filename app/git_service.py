"""SSH-authenticated GitLab repository cloner, diff inspector, and secure workspace cleaner."""

from __future__ import annotations

import os
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import unquote, urlparse

from app.config import PROJECT_ROOT, AppConfig, SSHConfig, apply_repository_config
from app.logging_config import get_logger
from app.models import ChangeType, GitLabContext, ManagedRepository

SAFE_REF_PATTERN = re.compile(r"^[A-Za-z0-9._/\-]+$")
SCP_SSH_PATTERN = re.compile(r"^([A-Za-z0-9._-]+)@([A-Za-z0-9._-]+):([A-Za-z0-9._/\-~]+)(?:\.git)?$")
MAX_FILE_PREVIEW_BYTES = 512 * 1024
MAX_SSH_KEY_BYTES = 64 * 1024


@dataclass(slots=True)
class CloneResult:
    """Outcome of cloning and inspecting a Git repository in an ephemeral temp directory."""

    workspace_dir: Path
    clone_duration_ms: int
    discovered_changed_files: list[dict[str, str]]
    checked_out_sha: str


def _validate_git_ref(ref_value: str) -> str:
    """Reject empty or potentially dangerous git ref values (prevents flag injection)."""
    cleaned = ref_value.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("-") or ".." in cleaned or not SAFE_REF_PATTERN.match(cleaned):
        raise ValueError(f"Unsafe or malformed git reference '{cleaned}'.")
    return cleaned


def validate_repository_url(repo_url: str, config: AppConfig) -> str:
    """Validate repository clone URL against allowed schemes and configured GitLab hosts."""
    cleaned = repo_url.strip()
    if not cleaned or cleaned.startswith("-"):
        raise ValueError("Repository URL is missing or invalid.")

    # Local repository path allowed when local hooks or local simulator is enabled
    if cleaned.startswith("file://") or cleaned.startswith("/"):
        if not (config.webhook.enable_local_simulator or config.webhook.listen_local_hooks):
            raise ValueError("Local repository paths are disabled by configuration.")
        return cleaned

    scp_match = SCP_SSH_PATTERN.match(cleaned)
    if scp_match:
        host = scp_match.group(2)
        _check_host_allowlist(host, config.webhook.allowed_repo_hosts)
        return cleaned

    parsed = urlparse(cleaned)
    if parsed.scheme not in {"ssh", "https", "http"}:
        raise ValueError(f"Unsupported Git repository URL scheme '{parsed.scheme}'. Use SSH (git@...) or HTTPS.")
    if not parsed.hostname:
        raise ValueError("Repository URL does not contain a valid hostname.")

    _check_host_allowlist(parsed.hostname, config.webhook.allowed_repo_hosts)
    return cleaned


def _check_host_allowlist(host: str, allowed_hosts: list[str]) -> None:
    if not allowed_hosts:
        return
    normalized = host.lower()
    if normalized not in {h.lower() for h in allowed_hosts}:
        raise ValueError(f"Repository host '{host}' is not in webhook.allowed_repo_hosts.")


def build_git_ssh_command(config: AppConfig, key_path_override: Path | None = None) -> str:
    """Construct an explicit, safe GIT_SSH_COMMAND using the configured or provided private key."""
    key_path = key_path_override if key_path_override is not None else config.resolve_path(config.ssh.private_key_path)
    known_hosts_path = config.resolve_path(config.ssh.known_hosts_path)

    ssh_args = ["ssh", "-o", "BatchMode=yes"]
    if key_path.exists():
        # Ensure restrictive permissions required by OpenSSH
        try:
            current_mode = stat.S_IMODE(key_path.stat().st_mode)
            if current_mode & 0o077:
                os.chmod(key_path, 0o600)
        except OSError:
            pass
        ssh_args.extend(["-i", str(key_path), "-o", "IdentitiesOnly=yes"])

    strict = config.ssh.strict_host_key_checking.strip().lower()
    if strict not in {"yes", "no", "accept-new"}:
        strict = "accept-new"
    ssh_args.extend(["-o", f"StrictHostKeyChecking={strict}"])

    if known_hosts_path.exists():
        ssh_args.extend(["-o", f"UserKnownHostsFile={known_hosts_path}"])
    elif strict == "no":
        ssh_args.extend(["-o", "UserKnownHostsFile=/dev/null"])

    return " ".join(shlex.quote(arg) for arg in ssh_args)


def validate_ssh_private_key_content(raw_key: str) -> str:
    """Validate and normalize an unencrypted OpenSSH or PEM private key."""
    cleaned = (raw_key or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not cleaned:
        return ""
    if "\x00" in cleaned:
        raise ValueError("SSH private key contains invalid null bytes.")
    if len(cleaned.encode("utf-8")) > MAX_SSH_KEY_BYTES:
        raise ValueError("SSH private key exceeds maximum allowed size (64 KB).")

    first_line = cleaned.splitlines()[0].strip() if cleaned.splitlines() else ""
    if first_line.startswith(("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "ssh-dss ", "sk-ssh-")):
        raise ValueError(
            "The provided value looks like an SSH public key. "
            "Paste the private key (starting with '-----BEGIN ... PRIVATE KEY-----')."
        )

    begin_match = re.search(r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----", cleaned)
    end_match = re.search(r"-----END ([A-Z0-9 ]*PRIVATE KEY)-----", cleaned)
    if not begin_match or not end_match or begin_match.end() >= end_match.start():
        raise ValueError(
            "Invalid SSH private key format. Expected a PEM or OpenSSH private key block "
            "('-----BEGIN ... PRIVATE KEY-----' to '-----END ... PRIVATE KEY-----')."
        )

    if begin_match.group(1) != end_match.group(1):
        raise ValueError("SSH private key BEGIN and END headers do not match.")

    if "ENCRYPTED PRIVATE KEY" in begin_match.group(1) or "Proc-Type: 4,ENCRYPTED" in cleaned:
        raise ValueError(
            "Passphrase-protected SSH private keys are not supported for automated CI/CD cloning. "
            "Provide an unencrypted deploy key."
        )

    body = cleaned[begin_match.end() : end_match.start()].strip()
    if not body:
        raise ValueError("SSH private key body is empty.")

    return cleaned + "\n"


def _write_private_key_file(target_path: Path, normalized_key: str) -> None:
    """Atomically write an SSH private key with strict 0600 permissions."""
    fd = os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, normalized_key.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(target_path, 0o600)


def save_repository_ssh_key(repo_id: str, raw_key: str, config: AppConfig) -> str:
    """Persist a validated per-repository SSH private key under <allowed_dir>/repo_keys/."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", repo_id or ""):
        raise ValueError("Invalid repository identifier.")
    normalized = validate_ssh_private_key_content(raw_key)
    if not normalized:
        raise ValueError("SSH private key cannot be empty.")

    keys_dir = (config.resolve_path(config.database.allowed_dir) / "repo_keys").resolve()
    keys_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(keys_dir, 0o700)
    except OSError:
        pass

    key_path = (keys_dir / f"{repo_id}_id").resolve()
    if not key_path.is_relative_to(keys_dir):
        raise ValueError("Repository SSH key path escaped allowed directory.")

    _write_private_key_file(key_path, normalized)
    if key_path.is_relative_to(PROJECT_ROOT):
        return str(key_path.relative_to(PROJECT_ROOT))
    return str(key_path)


def remove_repository_ssh_key(repo_id: str, config: AppConfig) -> None:
    """Securely wipe and remove a per-repository SSH private key when a repository is deleted."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", repo_id or ""):
        return
    keys_dir = (config.resolve_path(config.database.allowed_dir) / "repo_keys").resolve()
    key_path = (keys_dir / f"{repo_id}_id").resolve()
    if key_path.is_relative_to(keys_dir) and key_path.is_file():
        try:
            size = key_path.stat().st_size
            if 0 < size <= MAX_SSH_KEY_BYTES:
                key_path.chmod(0o600)
                key_path.write_bytes(b"\x00" * size)
        except OSError:
            pass
        key_path.unlink(missing_ok=True)


def test_repository_connection(
    git_url: str,
    config: AppConfig,
    default_branch: str = "main",
    ssh_private_key: str = "",
    strict_host_key_checking: str = "",
) -> dict[str, Any]:
    """Verify live Git reachability and SSH/credential authentication before saving a repository."""
    validated_url = validate_repository_url(git_url, config)
    clean_branch = _validate_git_ref(default_branch) or "main"
    normalized_key = validate_ssh_private_key_content(ssh_private_key)

    strict = strict_host_key_checking.strip().lower() or config.ssh.strict_host_key_checking
    if strict not in {"accept-new", "yes", "no"}:
        strict = config.ssh.strict_host_key_checking

    test_config = AppConfig(
        config_path=config.config_path,
        server=config.server,
        webhook=config.webhook,
        ssh=SSHConfig(
            private_key_path=config.ssh.private_key_path,
            known_hosts_path=config.ssh.known_hosts_path,
            strict_host_key_checking=strict,
            clone_timeout_seconds=config.ssh.clone_timeout_seconds,
            clone_depth=config.ssh.clone_depth,
        ),
        pipeline=config.pipeline,
        database=config.database,
        logging=config.logging,
        auth=config.auth,
        branding=config.branding,
    )

    tmp_dir_obj: tempfile.TemporaryDirectory[str] | None = None
    temp_key_path: Path | None = None
    try:
        if normalized_key:
            tmp_dir_obj = tempfile.TemporaryDirectory(prefix="foxpipe_ssh_test_")
            tmp_dir_path = Path(tmp_dir_obj.name)
            try:
                os.chmod(tmp_dir_path, 0o700)
            except OSError:
                pass
            temp_key_path = tmp_dir_path / "id_key"
            _write_private_key_file(temp_key_path, normalized_key)

        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GIT_SSH_COMMAND"] = build_git_ssh_command(test_config, key_path_override=temp_key_path)

        timeout_s = max(5, min(int(test_config.ssh.clone_timeout_seconds or 30), 30))
        proc = subprocess.run(
            ["git", "ls-remote", "--heads", "--tags", "--", validated_url],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or proc.stdout.strip() or "git ls-remote failed"
            raise RuntimeError(f"Repository connection test failed: {err}")

        branches: list[str] = []
        tags: list[str] = []
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 1)
            if len(parts) != 2:
                continue
            ref_name = parts[1].strip()
            if ref_name.startswith("refs/heads/"):
                branches.append(ref_name.removeprefix("refs/heads/"))
            elif ref_name.startswith("refs/tags/"):
                tags.append(ref_name.removeprefix("refs/tags/"))

        branch_matched = (len(branches) == 0) or (clean_branch in branches)
        if not branches:
            summary = "Connection verified! Remote repository is reachable (no branches pushed yet)."
        elif branch_matched:
            summary = (
                f"Connection verified! Found {len(branches)} branch(es); "
                f"default branch '{clean_branch}' exists."
            )
        else:
            preview = ", ".join(branches[:4])
            suffix = ", ..." if len(branches) > 4 else ""
            summary = (
                f"Connection verified ({len(branches)} branch(es) found: {preview}{suffix}), "
                f"though default branch '{clean_branch}' was not found yet."
            )

        return {
            "ok": True,
            "git_url": validated_url,
            "branches": branches[:20],
            "branch_count": len(branches),
            "tag_count": len(tags),
            "default_branch": clean_branch,
            "default_branch_matched": branch_matched,
            "used_custom_ssh_key": bool(normalized_key),
            "message": summary,
        }
    finally:
        if temp_key_path is not None and temp_key_path.exists():
            try:
                size = temp_key_path.stat().st_size
                if 0 < size <= MAX_SSH_KEY_BYTES:
                    temp_key_path.chmod(0o600)
                    temp_key_path.write_bytes(b"\x00" * size)
            except OSError:
                pass
        if tmp_dir_obj is not None:
            tmp_dir_obj.cleanup()


def get_ssh_key_status(config: AppConfig) -> dict[str, str | bool]:
    """Inspect configured SSH keypair for the Configuration dashboard."""
    key_path = config.resolve_path(config.ssh.private_key_path)
    pub_path = Path(f"{key_path}.pub")
    exists = key_path.exists()
    pub_exists = pub_path.exists()

    public_key = ""
    fingerprint = ""
    permissions = ""

    if exists:
        try:
            permissions = oct(stat.S_IMODE(key_path.stat().st_mode))
        except OSError:
            permissions = "unknown"

    if pub_exists:
        try:
            public_key = pub_path.read_text(encoding="utf-8").strip()
            proc = subprocess.run(
                ["ssh-keygen", "-lf", str(pub_path)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0:
                fingerprint = proc.stdout.strip()
        except (OSError, subprocess.SubprocessError):
            pass

    return {
        "private_key_path": str(key_path),
        "public_key_path": str(pub_path),
        "private_key_exists": exists,
        "public_key_exists": pub_exists,
        "permissions": permissions,
        "public_key": public_key,
        "fingerprint": fingerprint,
    }


def generate_ssh_keypair(config: AppConfig, comment: str = "foxpipe") -> dict[str, str | bool]:
    """Generate a new Ed25519 SSH keypair at the configured ssh.private_key_path."""
    key_path = config.resolve_path(config.ssh.private_key_path)
    if key_path.exists():
        raise FileExistsError(f"SSH key already exists at {key_path}.")

    key_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(key_path.parent, 0o700)

    proc = subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(key_path)],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ssh-keygen failed: {proc.stderr.strip() or proc.stdout.strip()}")

    os.chmod(key_path, 0o600)
    get_logger().info("Generated new Ed25519 SSH deploy key at %s.", key_path)
    return get_ssh_key_status(config)


def create_temp_workspace(config: AppConfig, execution_id: str) -> Path:
    """Create a private temporary workspace directory for cloning a repository."""
    base_dir = Path(config.pipeline.temp_base_dir)
    base_dir.mkdir(parents=True, exist_ok=True)
    workspace = Path(tempfile.mkdtemp(prefix=f"run_{execution_id}_", dir=str(base_dir)))
    os.chmod(workspace, 0o700)
    return workspace


def clone_and_inspect_repository(
    config: AppConfig,
    context: GitLabContext,
    workspace_dir: Path,
    execution_id: str,
) -> CloneResult:
    """Clone the GitLab repository using SSH keys, checkout target ref/SHA, and inspect changed files."""
    logger = get_logger()
    repo_url = context.git_ssh_url or context.git_http_url
    validated_url = validate_repository_url(repo_url, config)

    target_branch = _validate_git_ref(context.mr_source_branch or context.branch_name)
    target_tag = _validate_git_ref(context.tag_name)
    target_sha = _validate_git_ref(context.checkout_sha or context.after_sha)

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_SSH_COMMAND"] = build_git_ssh_command(config)

    started = time.monotonic()
    clone_cmd = ["git", "clone", "--no-tags"]
    if config.ssh.clone_depth > 0:
        clone_cmd.extend(["--depth", str(config.ssh.clone_depth)])

    ref_to_clone = target_tag or target_branch
    if ref_to_clone:
        clone_cmd.extend(["--branch", ref_to_clone])

    clone_cmd.extend([validated_url, str(workspace_dir)])

    logger.info("[%s] Cloning repository '%s' into ephemeral workspace...", execution_id, validated_url)
    clone_proc = subprocess.run(
        clone_cmd,
        env=env,
        capture_output=True,
        text=True,
        timeout=config.ssh.clone_timeout_seconds,
        check=False,
    )

    # Retry without --branch if specific ref wasn't directly cloneable (e.g., detached SHA or MR fork)
    if clone_proc.returncode != 0 and ref_to_clone:
        logger.warning(
            "[%s] Branch/tag clone failed for '%s', retrying default clone...",
            execution_id,
            ref_to_clone,
        )
        _wipe_directory_contents(workspace_dir)
        fallback_cmd = ["git", "clone"]
        if config.ssh.clone_depth > 0:
            fallback_cmd.extend(["--depth", str(config.ssh.clone_depth)])
        fallback_cmd.extend([validated_url, str(workspace_dir)])
        clone_proc = subprocess.run(
            fallback_cmd,
            env=env,
            capture_output=True,
            text=True,
            timeout=config.ssh.clone_timeout_seconds,
            check=False,
        )

    if clone_proc.returncode != 0:
        err_msg = clone_proc.stderr.strip() or clone_proc.stdout.strip() or "git clone failed"
        raise RuntimeError(f"Git clone failed: {err_msg}")

    if target_sha:
        checkout_proc = subprocess.run(
            ["git", "-C", str(workspace_dir), "checkout", "--force", target_sha],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if checkout_proc.returncode != 0:
            logger.info(
                "[%s] Direct SHA checkout '%s' unavailable in shallow clone; fetching ref...",
                execution_id,
                target_sha[:8],
            )
            subprocess.run(
                ["git", "-C", str(workspace_dir), "fetch", "--all", "--tags"],
                env=env,
                capture_output=True,
                text=True,
                timeout=config.ssh.clone_timeout_seconds,
                check=False,
            )
            subprocess.run(
                ["git", "-C", str(workspace_dir), "checkout", "--force", target_sha],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

    head_proc = subprocess.run(
        ["git", "-C", str(workspace_dir), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    checked_out_sha = head_proc.stdout.strip() if head_proc.returncode == 0 else target_sha

    discovered_files = _inspect_changed_files_from_git(
        workspace_dir=workspace_dir,
        before_sha=context.before_sha,
        after_sha=checked_out_sha,
    )

    clone_duration_ms = int((time.monotonic() - started) * 1000)
    logger.info(
        "[%s] Repository cloned cleanly in %d ms (HEAD=%s).",
        execution_id,
        clone_duration_ms,
        checked_out_sha[:8] if checked_out_sha else "unknown",
    )

    return CloneResult(
        workspace_dir=workspace_dir,
        clone_duration_ms=clone_duration_ms,
        discovered_changed_files=discovered_files,
        checked_out_sha=checked_out_sha,
    )


def _inspect_changed_files_from_git(
    workspace_dir: Path,
    before_sha: str,
    after_sha: str,
) -> list[dict[str, str]]:
    """Inspect changed files directly via git diff-tree as an authoritative supplement."""
    zero_sha = "0" * 40
    if before_sha and after_sha and before_sha != zero_sha:
        cmd = ["git", "-C", str(workspace_dir), "diff", "--name-status", before_sha, after_sha]
    elif after_sha:
        cmd = ["git", "-C", str(workspace_dir), "diff-tree", "--no-commit-id", "--name-status", "-r", "--root", after_sha]
    else:
        return []

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    if proc.returncode != 0:
        return []

    status_map = {
        "A": ChangeType.ADDED.value,
        "M": ChangeType.MODIFIED.value,
        "D": ChangeType.REMOVED.value,
        "R": ChangeType.RENAMED.value,
    }
    files: list[dict[str, str]] = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        code = parts[0][0].upper()
        change_type = status_map.get(code, ChangeType.MODIFIED.value)
        if code == "R" and len(parts) >= 3:
            files.append(
                {
                    "path": parts[2],
                    "previous_path": parts[1],
                    "change_type": change_type,
                    "commit_id": after_sha,
                }
            )
        else:
            files.append(
                {
                    "path": parts[1],
                    "previous_path": "",
                    "change_type": change_type,
                    "commit_id": after_sha,
                }
            )
    return files


def secure_cleanup_workspace(workspace_dir: Path, execution_id: str) -> bool:
    """Securely remove temporary cloned repository files including read-only .git objects."""
    logger = get_logger()
    if not workspace_dir.exists():
        return True

    try:
        # Overwrite temporary script/secret files if any exist inside workspace root before deletion
        for item in workspace_dir.rglob("*"):
            if item.is_file() and item.suffix in {".key", ".pem", ".env"}:
                try:
                    size = item.stat().st_size
                    if size > 0 and size <= 1_048_576:
                        item.chmod(0o600)
                        item.write_bytes(b"\x00" * size)
                except OSError:
                    pass

        shutil.rmtree(workspace_dir, onerror=_handle_remove_readonly)
        removed = not workspace_dir.exists()
        if removed:
            logger.info("[%s] Securely cleaned up temporary workspace '%s'.", execution_id, workspace_dir)
        else:
            logger.warning("[%s] Temporary workspace '%s' still present after cleanup.", execution_id, workspace_dir)
        return removed
    except OSError as exc:
        logger.error("[%s] Failed to clean up workspace '%s': %s", execution_id, workspace_dir, exc)
        return False


def _wipe_directory_contents(directory: Path) -> None:
    if not directory.exists():
        return
    for child in directory.iterdir():
        if child.is_dir():
            shutil.rmtree(child, onerror=_handle_remove_readonly)
        else:
            child.chmod(0o600)
            child.unlink(missing_ok=True)


def _handle_remove_readonly(func: Callable[[str], None], path: str, _exc_info: object) -> None:
    """Ensure read-only Git pack/index files can be cleanly unlinked during cleanup."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def validate_repo_subpath(subpath: str) -> str:
    """Validate and normalize a repository-relative POSIX path, rejecting traversal attempts."""
    raw = (subpath or "").strip()
    if not raw:
        return ""
    if "\x00" in raw or "\\" in raw:
        raise ValueError("Invalid characters in repository path.")
    cleaned = raw.strip("/")
    if not cleaned:
        return ""
    segments = cleaned.split("/")
    for seg in segments:
        if not seg or seg in {".", ".."}:
            raise ValueError("Path traversal segments are not allowed.")
    return "/".join(segments)


def _detect_highlight_language(filename: str) -> str:
    lower = filename.lower()
    if lower in {"dockerfile", "containerfile"} or lower.startswith("dockerfile."):
        return "dockerfile"
    if lower in {"makefile", "gnumakefile"}:
        return "makefile"
    ext = Path(lower).suffix
    mapping = {
        ".yml": "yaml",
        ".yaml": "yaml",
        ".py": "python",
        ".js": "javascript",
        ".mjs": "javascript",
        ".cjs": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".jsx": "javascript",
        ".json": "json",
        ".sh": "bash",
        ".bash": "bash",
        ".zsh": "bash",
        ".md": "markdown",
        ".markdown": "markdown",
        ".html": "xml",
        ".htm": "xml",
        ".xml": "xml",
        ".svg": "xml",
        ".css": "css",
        ".scss": "scss",
        ".sql": "sql",
        ".toml": "ini",
        ".ini": "ini",
        ".cfg": "ini",
        ".conf": "ini",
        ".env": "bash",
        ".go": "go",
        ".rs": "rust",
        ".java": "java",
        ".rb": "ruby",
        ".php": "php",
        ".c": "c",
        ".h": "c",
        ".cpp": "cpp",
        ".hpp": "cpp",
        ".cs": "csharp",
        ".tf": "hcl",
    }
    return mapping.get(ext, "plaintext")


def _format_file_size(num: int | None) -> str:
    if num is None or num < 0:
        return "—"
    if num < 1024:
        return f"{num} B"
    if num < 1024 * 1024:
        return f"{num / 1024:.1f} KB"
    return f"{num / (1024 * 1024):.2f} MB"


def resolve_repository_git_dir(
    repo: ManagedRepository,
    config: AppConfig,
    force_refresh: bool = False,
) -> Path:
    """Resolve a local git repository path or maintain a bare mirror for browsing remote repos."""
    effective_config = apply_repository_config(config, repo)
    validated_url = validate_repository_url(repo.git_url, effective_config)

    if validated_url.startswith("file://") or validated_url.startswith("/"):
        local_raw = unquote(urlparse(validated_url).path) if validated_url.startswith("file://") else validated_url
        local_path = Path(local_raw).resolve()
        if not local_path.exists():
            raise ValueError(f"Local repository path '{local_path}' does not exist.")
        if (local_path / "HEAD").is_file() and (local_path / "objects").is_dir():
            return local_path
        if (local_path / ".git").exists():
            return local_path / ".git"
        raise ValueError(f"Directory '{local_path}' is not a valid Git repository.")

    if not re.fullmatch(r"[A-Za-z0-9._-]+", repo.id):
        raise ValueError("Invalid repository identifier.")

    mirrors_root = (config.resolve_path(config.database.allowed_dir) / "repo_mirrors").resolve()
    mirrors_root.mkdir(parents=True, exist_ok=True)
    mirror_dir = (mirrors_root / f"{repo.id}.git").resolve()
    if not mirror_dir.is_relative_to(mirrors_root):
        raise ValueError("Repository mirror path escaped allowed directory.")

    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_SSH_COMMAND"] = build_git_ssh_command(effective_config)

    if not (mirror_dir / "HEAD").is_file():
        if mirror_dir.exists():
            shutil.rmtree(mirror_dir, onerror=_handle_remove_readonly)
        proc = subprocess.run(
            ["git", "clone", "--mirror", validated_url, str(mirror_dir)],
            env=env,
            capture_output=True,
            text=True,
            timeout=effective_config.ssh.clone_timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            if mirror_dir.exists():
                shutil.rmtree(mirror_dir, onerror=_handle_remove_readonly)
            err = proc.stderr.strip() or proc.stdout.strip() or "git clone --mirror failed"
            raise RuntimeError(f"Unable to sync repository mirror: {err}")
    elif force_refresh:
        proc = subprocess.run(
            ["git", "--git-dir", str(mirror_dir), "remote", "update", "--prune"],
            env=env,
            capture_output=True,
            text=True,
            timeout=effective_config.ssh.clone_timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or proc.stdout.strip() or "git remote update failed"
            raise RuntimeError(f"Unable to refresh repository mirror: {err}")

    return mirror_dir


def remove_repository_mirror(repo_id: str, config: AppConfig) -> None:
    """Clean up cached bare mirror directory when a managed repository is deleted."""
    if not re.fullmatch(r"[A-Za-z0-9._-]+", repo_id or ""):
        return
    mirrors_root = (config.resolve_path(config.database.allowed_dir) / "repo_mirrors").resolve()
    mirror_dir = (mirrors_root / f"{repo_id}.git").resolve()
    if mirror_dir.is_relative_to(mirrors_root) and mirror_dir.exists():
        shutil.rmtree(mirror_dir, onerror=_handle_remove_readonly)


def _list_refs_for_git_dir(git_dir: Path) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    proc = subprocess.run(
        [
            "git",
            "--git-dir",
            str(git_dir),
            "for-each-ref",
            "--sort=-committerdate",
            "--format=%(refname:short)\t%(refname)\t%(objectname:short)\t%(committerdate:iso8601)",
            "refs/heads",
            "refs/tags",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    branches: list[dict[str, str]] = []
    tags: list[dict[str, str]] = []
    if proc.returncode != 0:
        return branches, tags

    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        item = {
            "name": parts[0],
            "full_ref": parts[1],
            "sha": parts[2],
            "date": parts[3],
        }
        if parts[1].startswith("refs/heads/"):
            branches.append(item)
        elif parts[1].startswith("refs/tags/"):
            tags.append(item)
    return branches, tags


def _resolve_active_ref(
    git_dir: Path,
    requested_ref: str,
    default_branch: str,
    branches: list[dict[str, str]],
    tags: list[dict[str, str]],
) -> str:
    cleaned = _validate_git_ref(requested_ref) if requested_ref.strip() else ""
    candidates = [cleaned] if cleaned else []
    if default_branch.strip():
        candidates.append(_validate_git_ref(default_branch))
    if branches:
        candidates.append(branches[0]["name"])
    if tags:
        candidates.append(tags[0]["name"])
    candidates.append("HEAD")

    for cand in candidates:
        if not cand:
            continue
        proc = subprocess.run(
            ["git", "--git-dir", str(git_dir), "rev-parse", "--verify", "--quiet", f"{cand}^{{commit}}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if proc.returncode == 0:
            return cand
    raise ValueError(f"Git reference '{requested_ref or default_branch or 'HEAD'}' could not be resolved.")


def browse_repository(
    repo: ManagedRepository,
    config: AppConfig,
    ref: str = "",
    subpath: str = "",
    force_refresh: bool = False,
) -> dict[str, Any]:
    """Browse directories, branches/tags, and syntax-highlightable file contents of a repository."""
    effective_config = apply_repository_config(config, repo)
    clean_path = validate_repo_subpath(subpath)
    git_dir = resolve_repository_git_dir(repo, config, force_refresh=force_refresh)

    branches, tags = _list_refs_for_git_dir(git_dir)
    active_ref = _resolve_active_ref(git_dir, ref, repo.default_branch, branches, tags)

    commit_info: dict[str, str] = {"sha": "", "short_sha": "", "subject": "", "author": "", "date": ""}
    log_args = [
        "git",
        "--git-dir",
        str(git_dir),
        "log",
        "-1",
        "--format=%H\t%h\t%s\t%an\t%cI",
        active_ref,
    ]
    if clean_path:
        log_args.extend(["--", clean_path])
    log_proc = subprocess.run(log_args, capture_output=True, text=True, timeout=15, check=False)
    if log_proc.returncode == 0 and log_proc.stdout.strip():
        parts = log_proc.stdout.strip().split("\t")
        if len(parts) >= 5:
            commit_info = {
                "sha": parts[0],
                "short_sha": parts[1],
                "subject": parts[2],
                "author": parts[3],
                "date": parts[4],
            }

    path_breadcrumbs: list[dict[str, str]] = []
    if clean_path:
        acc: list[str] = []
        for seg in clean_path.split("/"):
            acc.append(seg)
            path_breadcrumbs.append({"name": seg, "path": "/".join(acc)})

    ci_filenames = {effective_config.pipeline.repo_config_filename} | set(
        effective_config.pipeline.fallback_config_filenames
    )

    obj_kind = "tree"
    if clean_path:
        type_proc = subprocess.run(
            ["git", "--git-dir", str(git_dir), "cat-file", "-t", f"{active_ref}:{clean_path}"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if type_proc.returncode != 0:
            raise FileNotFoundError(f"Path '{clean_path}' not found at ref '{active_ref}'.")
        obj_kind = type_proc.stdout.strip()

    if obj_kind == "blob":
        file_data = _read_blob_preview(git_dir, active_ref, clean_path, ci_filenames)
        return {
            "branches": branches,
            "tags": tags,
            "active_ref": active_ref,
            "active_commit": commit_info,
            "subpath": clean_path,
            "breadcrumbs": path_breadcrumbs,
            "kind": "blob",
            "entries": [],
            "file": file_data,
            "readme": None,
        }

    # Directory listing via ls-tree
    ls_cmd = ["git", "--git-dir", str(git_dir), "ls-tree", "-l", "-z", active_ref]
    if clean_path:
        ls_cmd.extend(["--", f"{clean_path}/"])

    ls_proc = subprocess.run(ls_cmd, capture_output=True, timeout=15, check=False)
    if ls_proc.returncode != 0:
        err = ls_proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Failed to list repository tree: {err}")

    entries: list[dict[str, Any]] = []
    readme_entry_path = ""
    raw_chunks = ls_proc.stdout.split(b"\x00")
    for chunk in raw_chunks:
        if not chunk:
            continue
        decoded = chunk.decode("utf-8", errors="replace")
        if "\t" not in decoded:
            continue
        meta_part, entry_path = decoded.split("\t", 1)
        meta_fields = meta_part.split()
        if len(meta_fields) < 4:
            continue
        mode, obj_type, _oid, raw_size = meta_fields[0], meta_fields[1], meta_fields[2], meta_fields[3]
        entry_name = entry_path.rsplit("/", 1)[-1]
        size_val: int | None = int(raw_size) if raw_size.isdigit() else None
        is_ci = obj_type == "blob" and entry_name in ci_filenames
        if obj_type == "blob" and entry_name.lower() in {"readme.md", "readme.txt", "readme"} and not readme_entry_path:
            readme_entry_path = entry_path
        entries.append(
            {
                "name": entry_name,
                "path": entry_path,
                "type": obj_type,
                "mode": mode,
                "size": size_val,
                "size_human": _format_file_size(size_val) if obj_type == "blob" else "—",
                "is_ci_config": is_ci,
            }
        )

    entries.sort(key=lambda item: (0 if item["type"] == "tree" else 1, item["name"].lower()))

    readme_preview: dict[str, Any] | None = None
    if readme_entry_path:
        try:
            readme_preview = _read_blob_preview(git_dir, active_ref, readme_entry_path, ci_filenames)
        except Exception:
            readme_preview = None

    return {
        "branches": branches,
        "tags": tags,
        "active_ref": active_ref,
        "active_commit": commit_info,
        "subpath": clean_path,
        "breadcrumbs": path_breadcrumbs,
        "kind": "tree",
        "entries": entries,
        "file": None,
        "readme": readme_preview,
    }


def _read_blob_preview(
    git_dir: Path,
    active_ref: str,
    clean_path: str,
    ci_filenames: set[str],
) -> dict[str, Any]:
    size_proc = subprocess.run(
        ["git", "--git-dir", str(git_dir), "cat-file", "-s", f"{active_ref}:{clean_path}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    total_size = int(size_proc.stdout.strip()) if size_proc.returncode == 0 and size_proc.stdout.strip().isdigit() else 0

    blob_proc = subprocess.run(
        ["git", "--git-dir", str(git_dir), "cat-file", "blob", f"{active_ref}:{clean_path}"],
        capture_output=True,
        timeout=15,
        check=False,
    )
    if blob_proc.returncode != 0:
        raise FileNotFoundError(f"Unable to read file '{clean_path}'.")

    raw_bytes = blob_proc.stdout
    truncated = len(raw_bytes) > MAX_FILE_PREVIEW_BYTES
    sample = raw_bytes[:MAX_FILE_PREVIEW_BYTES]
    is_binary = b"\x00" in sample[:8192]
    text_content = ""
    if not is_binary:
        try:
            text_content = sample.decode("utf-8")
        except UnicodeDecodeError:
            try:
                text_content = sample.decode("latin-1")
            except UnicodeDecodeError:
                is_binary = True

    filename = clean_path.rsplit("/", 1)[-1]
    return {
        "name": filename,
        "path": clean_path,
        "size": total_size or len(raw_bytes),
        "size_human": _format_file_size(total_size or len(raw_bytes)),
        "is_binary": is_binary,
        "truncated": truncated,
        "language": _detect_highlight_language(filename),
        "content": text_content,
        "line_count": (text_content.count("\n") + 1) if text_content else 0,
        "is_ci_config": filename in ci_filenames,
    }


def read_repository_raw_file(
    repo: ManagedRepository,
    config: AppConfig,
    ref: str,
    subpath: str,
) -> tuple[bytes, str]:
    """Read raw file bytes safely from a managed repository for download."""
    clean_path = validate_repo_subpath(subpath)
    if not clean_path:
        raise ValueError("File path is required.")
    git_dir = resolve_repository_git_dir(repo, config, force_refresh=False)
    branches, tags = _list_refs_for_git_dir(git_dir)
    active_ref = _resolve_active_ref(git_dir, ref, repo.default_branch, branches, tags)

    type_proc = subprocess.run(
        ["git", "--git-dir", str(git_dir), "cat-file", "-t", f"{active_ref}:{clean_path}"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if type_proc.returncode != 0 or type_proc.stdout.strip() != "blob":
        raise FileNotFoundError(f"File '{clean_path}' not found at ref '{active_ref}'.")

    proc = subprocess.run(
        ["git", "--git-dir", str(git_dir), "cat-file", "blob", f"{active_ref}:{clean_path}"],
        capture_output=True,
        timeout=20,
        check=False,
    )
    if proc.returncode != 0:
        raise FileNotFoundError(f"Unable to read file '{clean_path}'.")

    filename = clean_path.rsplit("/", 1)[-1]
    return proc.stdout, filename

