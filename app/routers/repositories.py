"""Multi-repository management, per-repo settings/users/webhooks/stats, and Git tree/file browser routes."""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import quote, quote_plus

from fastapi import APIRouter, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.auth import (
    create_csrf_token,
    create_local_user_account,
    get_allowed_repository_ids,
    get_repository_role,
    get_session_user,
    has_repository_role,
    is_global_admin,
)
from app.config import (
    PROJECT_ROOT,
    SUPPORTED_LISTENER_MODES,
    SUPPORTED_PIPELINE_EXECUTORS,
    SUPPORTED_SUBDIR_CWD_MODES,
    AppConfig,
    apply_repository_config,
    describe_listener_mode,
    listener_flags_from_mode,
    listener_mode_from_flags,
)
from app.git_service import (
    _validate_git_ref,
    browse_repository,
    get_ssh_key_status,
    read_repository_raw_file,
    remove_repository_mirror,
    remove_repository_ssh_key,
    resolve_repository_git_dir,
    save_repository_ssh_key,
    test_repository_connection,
    validate_repository_url,
    validate_ssh_private_key_content,
)
from app.local_hooks import (
    build_local_hook_script,
    inspect_installed_local_hooks,
    install_local_git_hook,
    is_local_repository_url,
)
from app.local_simulator import ensure_sample_bare_repository
from app.logging_config import get_logger
from app.models import ExecutionRecord, ManagedRepository, RepositoryUserAccess
from app.routers.dashboard import (
    _extract_git_host,
    _get_shell_activity_context,
    _require_post_auth_and_csrf,
    _require_user,
    templates,
)
from app.routers.webhook import _build_repo_trigger_payload, _enqueue_webhook
from app.stats import compute_pipeline_statistics
from app.variables_service import UI_SECRET_MASK, save_pipeline_variable, serialize_variables_for_ui

router = APIRouter(tags=["repositories"])

SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
VALID_REPO_TABS = {"files", "executions", "statistics", "variables", "webhooks", "users", "config"}
VALID_REPO_ROLES = {"viewer", "operator", "maintainer", "admin"}


def _slugify(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "-", (raw or "").strip().lower()).strip("-._")
    if len(cleaned) < 2:
        cleaned = f"repo-{uuid.uuid4().hex[:6]}"
    return cleaned[:64]


def _format_repo_browse_error(exc: Exception) -> str:
    """Turn low-level Git/SSH mirror failures into clear, actionable messages."""
    if isinstance(exc, subprocess.TimeoutExpired):
        timeout_val = getattr(exc, "timeout", None)
        if timeout_val:
            return f"Repository mirror sync timed out after {timeout_val}s while connecting to the remote Git server."
        return "Repository mirror sync timed out while connecting to the remote Git server."

    raw_msg = str(exc).strip() or "Unable to access repository mirror."
    low = raw_msg.lower()
    if "permission denied" in low or "publickey" in low or "authentication failed" in low:
        return (
            "Git authentication failed while accessing this repository. "
            "Add Foxpipe's SSH deploy key (under Configuration -> SSH or this repository's Configuration -> SSH Overrides) "
            f"on your Git server, then click Sync Refs. Details: {raw_msg}"
        )
    if "host key verification failed" in low:
        return (
            "SSH host key verification failed for the remote Git host. "
            "Verify known_hosts or StrictHostKeyChecking in SSH configuration, then click Sync Refs. "
            f"Details: {raw_msg}"
        )
    if (
        "could not resolve hostname" in low
        or "connection refused" in low
        or "name or service not known" in low
        or "could not read from remote repository" in low
    ):
        return (
            "Unable to reach the remote Git repository. "
            "Verify the Git URL, credentials, and network access, then click Sync Refs. "
            f"Details: {raw_msg}"
        )
    return raw_msg


def _validate_repo_ssh_subpath(config: AppConfig, raw_path: str, label: str) -> str:
    """Validate repository SSH key/known_hosts path inside project root or allowed data dir."""
    cleaned = raw_path.strip()
    if not cleaned:
        raise ValueError(f"{label} cannot be empty.")
    allowed_dir = config.resolve_path(config.database.allowed_dir).resolve()
    candidate = Path(cleaned)
    resolved = candidate.resolve() if candidate.is_absolute() else (PROJECT_ROOT / candidate).resolve()
    if resolved.is_relative_to(allowed_dir):
        if resolved.is_relative_to(PROJECT_ROOT):
            return str(resolved.relative_to(PROJECT_ROOT))
        return str(resolved)
    return config.validate_project_subpath(cleaned, label)


def _parse_csv(raw: str) -> list[str]:
    return [item.strip() for item in (raw or "").split(",") if item.strip()]


def _parse_default_scripts_text(raw: str) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for line in (raw or "").splitlines():
        cleaned = line.strip()
        if not cleaned:
            continue
        if "::" in cleaned:
            name, cmd = cleaned.split("::", 1)
            if cmd.strip():
                out.append({"name": name.strip() or "Step", "command": cmd.strip()})
        else:
            out.append({"name": "Pipeline Step", "command": cleaned})
    return out


def _safe_repo_tab(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    return cleaned if cleaned in VALID_REPO_TABS else "files"


def _require_repo_access(
    request: Request,
    repo_id: str,
    min_role: str = "viewer",
) -> tuple[Any, ManagedRepository, str]:
    config = request.app.state.config
    repository = request.app.state.repository
    user = get_session_user(request, config)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    role = get_repository_role(user, repo.id, config, repository)
    if not role or not has_repository_role(user, repo.id, min_role, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient repository permissions.")

    return user, repo, role


@router.get("/repositories", response_class=HTMLResponse)
async def repositories_list_view(
    request: Request,
    q: str = "",
    notice: str = "",
    error: str = "",
) -> Response:
    """Render the managed repositories directory and creation UI."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    global_admin = is_global_admin(auth_check, config, repository)

    all_visible_repos = repository.list_managed_repositories(
        username_filter=None if global_admin else auth_check.username
    )
    default_repo = next((r for r in all_visible_repos if r.is_default and r.is_active), None)
    repos = list(all_visible_repos)
    search_clean = q.strip().lower()
    if search_clean:
        repos = [
            r
            for r in repos
            if search_clean in r.name.lower()
            or search_clean in r.slug.lower()
            or search_clean in r.namespace.lower()
            or search_clean in r.git_url.lower()
            or search_clean in r.description.lower()
        ]

    run_counts = repository.get_repository_execution_counts()
    repo_cards: list[dict[str, Any]] = []
    sample_registered = False
    for r in repos:
        if r.slug == "demo-service" or r.git_url.endswith("demo-service.git"):
            sample_registered = True
        counts = run_counts.get(r.id, {"total": 0, "succeeded": 0, "failed": 0, "last_run_at": ""})
        users = repository.list_repository_users(r.id)
        eff_cfg = apply_repository_config(config, r)
        repo_cards.append(
            {
                "repo": r,
                "runs_total": counts["total"],
                "runs_succeeded": counts["succeeded"],
                "runs_failed": counts["failed"],
                "last_run_at": counts["last_run_at"],
                "user_count": len(users),
                "has_overrides": bool(r.config_overrides or r.webhook_secret or r.allowed_events or r.allowed_repo_hosts),
                "role": get_repository_role(auth_check, r.id, config, repository) or "viewer",
                "listen_webhooks": eff_cfg.webhook.listen_webhooks,
                "listen_local_hooks": eff_cfg.webhook.listen_local_hooks,
                "listener_mode": listener_mode_from_flags(
                    eff_cfg.webhook.listen_webhooks, eff_cfg.webhook.listen_local_hooks
                ),
                "listener_label": describe_listener_mode(
                    eff_cfg.webhook.listen_webhooks, eff_cfg.webhook.listen_local_hooks
                ),
            }
        )

    visible_repo_ids = {card["repo"].id for card in repo_cards}
    if default_repo and default_repo.id in visible_repo_ids:
        initial_browser_repo = default_repo
    else:
        initial_browser_repo = repo_cards[0]["repo"] if repo_cards else None
    db_info = repository.get_database_info()
    return templates.TemplateResponse(
        request,
        "repositories.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "repositories",
            "page_title": "Repositories",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Repositories", "href": "/repositories"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "is_global_admin": global_admin,
            "repo_cards": repo_cards,
            "all_visible_repos": all_visible_repos,
            "default_repo": default_repo,
            "default_repo_id": default_repo.id if default_repo else "",
            "initial_browser_repo": initial_browser_repo,
            "search_query": q,
            "local_simulator_enabled": config.webhook.enable_local_simulator or config.webhook.listen_local_hooks,
            "sample_registered": sample_registered,
            "notice": notice,
            "error": error,
            "db_info": db_info,
            **_get_shell_activity_context(request),
        },
    )


@router.post("/api/repositories/test-connection")
async def api_test_repository_connection(
    request: Request,
    csrf_token: str = Form(...),
    git_url: str = Form(...),
    default_branch: str = Form("main"),
    ssh_private_key: str = Form(""),
    ssh_strict_host_key_checking: str = Form(""),
) -> dict[str, Any]:
    """Verify repository URL and optional SSH private key connectivity without saving anything."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    if not is_global_admin(user, config, repository):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only administrators can test repository connections.",
        )

    try:
        result = test_repository_connection(
            git_url=git_url,
            config=config,
            default_branch=default_branch,
            ssh_private_key=ssh_private_key,
            strict_host_key_checking=ssh_strict_host_key_checking,
        )
        get_logger().info(
            "Repository connection test succeeded for '%s' by '%s' (branches=%d, custom_key=%s).",
            result["git_url"],
            user.username,
            result["branch_count"],
            result["used_custom_ssh_key"],
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        get_logger().warning("Repository connection test timed out for '%s': %s", git_url.strip(), exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=_format_repo_browse_error(exc),
        ) from exc
    except (RuntimeError, OSError) as exc:
        get_logger().warning("Repository connection test failed for '%s': %s", git_url.strip(), exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=_format_repo_browse_error(exc),
        ) from exc


@router.post("/repositories")
async def create_managed_repository_endpoint(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    slug: str = Form(""),
    namespace: str = Form(""),
    git_url: str = Form(...),
    default_branch: str = Form("main"),
    description: str = Form(""),
    webhook_secret: str = Form(""),
    is_default: str = Form(""),
    ssh_private_key: str = Form(""),
    ssh_strict_host_key_checking: str = Form(""),
) -> RedirectResponse:
    """Verify connectivity/SSH key first, then create a new managed repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository

    if not is_global_admin(user, config, repository):
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Only administrators can register new repositories."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    try:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Repository name is required.")
        clean_slug = _slugify(slug or clean_name)
        if not SLUG_PATTERN.match(clean_slug):
            raise ValueError("Slug must be 2-64 lowercase alphanumeric characters, '.', '_', or '-'.")
        if repository.get_managed_repository_by_slug(clean_slug) is not None:
            raise ValueError(f"A repository with slug '{clean_slug}' already exists.")

        validated_url = validate_repository_url(git_url, config)
        clean_branch = _validate_git_ref(default_branch) or "main"
        clean_ns = namespace.strip() or clean_slug
        normalized_ssh_key = validate_ssh_private_key_content(ssh_private_key)
        clean_strict = ssh_strict_host_key_checking.strip().lower()
        if clean_strict not in {"accept-new", "yes", "no"}:
            clean_strict = ""

        # Enforce successful connection test before persisting repository or SSH key
        test_repository_connection(
            git_url=validated_url,
            config=config,
            default_branch=clean_branch,
            ssh_private_key=normalized_ssh_key,
            strict_host_key_checking=clean_strict,
        )

        repo_id = f"repo-{uuid.uuid4().hex[:8]}"
        overrides: dict[str, Any] = {}
        if normalized_ssh_key:
            overrides["ssh_private_key_path"] = save_repository_ssh_key(repo_id, normalized_ssh_key, config)
        if clean_strict:
            overrides["ssh_strict_host_key_checking"] = clean_strict

        repo = ManagedRepository(
            id=repo_id,
            slug=clean_slug,
            name=clean_name[:120],
            namespace=clean_ns[:200],
            description=description.strip()[:500],
            git_url=validated_url,
            default_branch=clean_branch,
            is_active=True,
            is_default=(is_default == "on"),
            webhook_secret=webhook_secret.strip(),
            allowed_events=[],
            allowed_repo_hosts=[],
            config_overrides=overrides,
        )
        repository.create_managed_repository(repo)
        get_logger().info("Managed repository '%s' (%s) created by '%s'.", repo.name, repo.slug, user.username)
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=files&notice="
            + quote_plus(f"Repository '{repo.name}' registered. Webhook endpoint: /webhook/gitlab/{repo.slug}")
            + "&registered=1",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        msg = _format_repo_browse_error(exc) if isinstance(exc, (RuntimeError, subprocess.TimeoutExpired, OSError)) else str(exc)
        return RedirectResponse(
            url="/repositories?error=" + quote_plus(msg),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/import-sample")
async def import_sample_repository_endpoint(
    request: Request,
    csrf_token: str = Form(...),
) -> RedirectResponse:
    """Register the built-in local bare demo-service repository cleanly."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository

    if not is_global_admin(user, config, repository):
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Only administrators can import repositories."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    if not (config.webhook.enable_local_simulator or config.webhook.listen_local_hooks):
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Local repository execution is disabled in config.yaml."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    existing = repository.get_managed_repository_by_slug("demo-service")
    if existing is not None:
        return RedirectResponse(
            url=f"/repositories/{existing.id}?tab=files&notice=" + quote_plus("Sample repository is already registered."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    info = ensure_sample_bare_repository()
    repo = ManagedRepository(
        id=f"repo-{uuid.uuid4().hex[:8]}",
        slug="demo-service",
        name="Demo Service",
        namespace="platform/demo-service",
        description="Built-in sample Git repository with .gitlab-ci.yml stages, calculator module, and unit tests.",
        git_url=f"file://{info['repo_path']}",
        default_branch="main",
        is_active=True,
    )
    repository.create_managed_repository(repo)
    get_logger().info("Sample repository '%s' imported by '%s'.", repo.slug, user.username)
    return RedirectResponse(
        url=f"/repositories/{repo.id}?tab=files&notice="
        + quote_plus("Imported sample repository 'platform/demo-service'.")
        + "&registered=1",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/repositories/{repo_id}", response_class=HTMLResponse)
@router.get("/repositories/{repo_id}/files", response_class=HTMLResponse)
async def repository_workspace_view(
    request: Request,
    repo_id: str,
    tab: str = "files",
    ref: str = "",
    path: str = "",
    days: str = "all",
    status_filter: str = "all",
    event: str = "all",
    q: str = "",
    execution_id: str = "",
    notice: str = "",
    error: str = "",
    registered: str = "",
) -> Response:
    """Render unified multi-tab repository workspace: Files, Executions, Statistics, Webhooks, Users, Config."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    repo_role = get_repository_role(auth_check, repo.id, config, repository)
    if not repo_role:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not have access to this repository.")

    global_admin = is_global_admin(auth_check, config, repository)
    can_operate = has_repository_role(auth_check, repo.id, "operator", config, repository)
    can_maintain = has_repository_role(auth_check, repo.id, "maintainer", config, repository)
    can_admin_repo = has_repository_role(auth_check, repo.id, "admin", config, repository)

    active_tab = "files" if request.url.path.endswith("/files") else _safe_repo_tab(tab)
    effective_config = apply_repository_config(config, repo)

    # Files & Directories tab state
    tree_data: dict[str, Any] | None = None
    browse_error = ""
    if active_tab == "files":
        try:
            tree_data = browse_repository(repo, config, ref=ref, subpath=path, force_refresh=False)
        except Exception as exc:
            get_logger().warning("Repository '%s' file browse failed: %s", repo.slug, exc)
            browse_error = _format_repo_browse_error(exc)

    # Executions & summary counts
    summary_stats = repository.get_summary_stats(repository_id=repo.id)
    repo_executions = repository.list_executions(
        status=status_filter,
        event_kind=event,
        search=q,
        limit=50,
        offset=0,
        repository_id=repo.id,
    )

    # Statistics tab state
    stats_data = None
    if active_tab == "statistics":
        all_repo_runs = repository.list_executions(limit=500, offset=0, repository_id=repo.id)
        stats_data = compute_pipeline_statistics(all_repo_runs, days=days)

    # Webhooks & Debugger tab state
    selected_webhook_record = None
    raw_payload_pretty = "{}"
    raw_payload_compact = "{}"
    captured_headers: dict[str, str] = {}
    webhook_diagnostics: dict[str, Any] = {}
    if active_tab == "webhooks":
        if execution_id.strip():
            cand = repository.get_execution(execution_id.strip())
            if cand and cand.repository_id == repo.id:
                selected_webhook_record = cand
        if selected_webhook_record is None and repo_executions:
            selected_webhook_record = repo_executions[0]
        if selected_webhook_record is not None:
            payload_obj = (
                selected_webhook_record.raw_payload
                if isinstance(selected_webhook_record.raw_payload, dict)
                else {}
            )
            raw_payload_pretty = json.dumps(payload_obj, indent=2, ensure_ascii=False)
            raw_payload_compact = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
            snap = (
                selected_webhook_record.config_snapshot
                if isinstance(selected_webhook_record.config_snapshot, dict)
                else {}
            )
            raw_hdrs = snap.get("headers") if isinstance(snap.get("headers"), dict) else {}
            captured_headers = {str(k): str(v) for k, v in raw_hdrs.items()}
            remote_host = _extract_git_host(selected_webhook_record.git_ssh_url)
            webhook_diagnostics = {
                "remote_host": remote_host,
                "variable_count": len(selected_webhook_record.variables),
                "payload_lines": raw_payload_pretty.count("\n") + 1,
                "payload_bytes": len(raw_payload_compact.encode("utf-8")),
            }

    # Users & Access tab state
    repo_users = repository.list_repository_users(repo.id)
    local_users_list = repository.list_local_users()
    local_users_by_name = {u.username.lower(): u for u in local_users_list}
    assigned_usernames = {u.username.lower() for u in repo_users}
    enriched_repo_users = [
        {
            "access": acc,
            "user": local_users_by_name.get(acc.username.lower()),
        }
        for acc in repo_users
    ]
    available_local_users = [u for u in local_users_list if u.username.lower() not in assigned_usernames]

    # Config overrides preview
    overrides = dict(repo.config_overrides or {})
    default_scripts_list = overrides.get("default_scripts") or []
    default_scripts_text = "\n".join(
        f"{item.get('name', 'Step')} :: {item.get('command', '')}"
        for item in default_scripts_list
        if isinstance(item, dict) and item.get("command")
    )

    is_local_repo = is_local_repository_url(repo.git_url)
    can_trigger_run = can_operate and (
        (not is_local_repo) or config.webhook.enable_local_simulator or effective_config.webhook.listen_local_hooks
    )

    base_host = str(request.base_url).rstrip("/")
    repo_webhook_url = f"{base_host}/webhook/gitlab/{repo.slug}"
    repo_local_hook_url = f"{base_host}/hooks/local/{repo.slug}"

    effective_listener_mode = listener_mode_from_flags(
        effective_config.webhook.listen_webhooks,
        effective_config.webhook.listen_local_hooks,
    )
    effective_listener_label = describe_listener_mode(
        effective_config.webhook.listen_webhooks,
        effective_config.webhook.listen_local_hooks,
    )
    global_listener_label = describe_listener_mode(
        config.webhook.listen_webhooks,
        config.webhook.listen_local_hooks,
    )
    has_listener_override = (
        overrides.get("listen_webhooks") is not None
        or overrides.get("listen_local_hooks") is not None
    )
    override_listener_mode = effective_listener_mode if has_listener_override else "inherit"

    post_receive_script = ""
    post_commit_script = ""
    installed_local_hooks: list[dict[str, Any]] = []
    if active_tab == "webhooks":
        has_eff_secret = bool(effective_config.webhook.secret_token)
        post_receive_script = build_local_hook_script(
            "post-receive", repo_local_hook_url, has_secret=has_eff_secret
        )
        post_commit_script = build_local_hook_script(
            "post-commit", repo_local_hook_url, has_secret=has_eff_secret
        )
        if is_local_repo:
            installed_local_hooks = inspect_installed_local_hooks(repo, effective_config)

    # Secrets & Custom Variables tab state
    repo_var_records = repository.list_pipeline_variables(repo.id)
    repo_secrets, repo_custom_vars = serialize_variables_for_ui(repo_var_records)
    repo_var_names = {item.name for item in repo_var_records}
    global_var_records = repository.list_pipeline_variables("")
    inherited_global_vars = [
        {
            "name": gv.name,
            "is_secret": gv.is_secret,
            "value": "" if gv.is_secret else gv.value,
            "masked_preview": UI_SECRET_MASK if gv.is_secret else "",
            "description": gv.description,
            "overridden": gv.name in repo_var_names,
        }
        for gv in sorted(global_var_records, key=lambda item: item.name.lower())
    ]

    db_info = repository.get_database_info()
    ssh_status = get_ssh_key_status(effective_config)
    return templates.TemplateResponse(
        request,
        "repository_detail.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "repositories",
            "page_title": f"{repo.name}",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Repositories", "href": "/repositories"},
                {"label": repo.name, "href": f"/repositories/{repo.id}"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "repo": repo,
            "repo_role": repo_role,
            "is_global_admin": global_admin,
            "can_operate": can_operate,
            "can_maintain": can_maintain,
            "can_admin_repo": can_admin_repo,
            "can_trigger_run": can_trigger_run,
            "is_local_repo": is_local_repo,
            "active_tab": active_tab,
            "tree_data": tree_data,
            "browse_error": browse_error,
            "summary_stats": summary_stats,
            "executions": repo_executions,
            "status_filter": status_filter.lower(),
            "event_filter": event.lower(),
            "search_query": q,
            "stats": stats_data,
            "selected_webhook_record": selected_webhook_record,
            "raw_payload_pretty": raw_payload_pretty,
            "raw_payload_compact": raw_payload_compact,
            "captured_headers": captured_headers,
            "webhook_diagnostics": webhook_diagnostics,
            "repo_webhook_url": repo_webhook_url,
            "repo_local_hook_url": repo_local_hook_url,
            "effective_listener_mode": effective_listener_mode,
            "effective_listener_label": effective_listener_label,
            "global_listener_label": global_listener_label,
            "override_listener_mode": override_listener_mode,
            "post_receive_script": post_receive_script,
            "post_commit_script": post_commit_script,
            "installed_local_hooks": installed_local_hooks,
            "enriched_repo_users": enriched_repo_users,
            "available_local_users": available_local_users,
            "overrides": overrides,
            "effective_config": effective_config,
            "global_config": config,
            "default_scripts_text": default_scripts_text,
            "supported_executors": sorted(SUPPORTED_PIPELINE_EXECUTORS),
            "supported_cwd_modes": sorted(SUPPORTED_SUBDIR_CWD_MODES),
            "repo_secrets": repo_secrets,
            "repo_custom_vars": repo_custom_vars,
            "inherited_global_vars": inherited_global_vars,
            "ssh_status": ssh_status,
            "registered": registered == "1",
            "notice": notice,
            "error": error,
            "db_info": db_info,
            **_get_shell_activity_context(request),
        },
    )


@router.post("/repositories/{repo_id}/variables/save")
async def save_repository_pipeline_variable(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
    value: str = Form(""),
    var_type: str = Form("custom"),
    description: str = Form(""),
) -> RedirectResponse:
    """Create or update a repository-scoped pipeline secret or custom variable (maintainer+ required)."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "maintainer", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Maintainer or Administrator role required.")

    is_secret = var_type.strip().lower() == "secret"
    try:
        saved = save_pipeline_variable(
            repository,
            repository_id=repo.id,
            name=name,
            value=value,
            is_secret=is_secret,
            description=description,
            updated_by=user.username,
        )
        kind_label = "secret" if saved.is_secret else "custom variable"
        get_logger().info(
            "Repository '%s' pipeline %s '%s' saved by '%s'.",
            repo.slug,
            kind_label,
            saved.name,
            user.username,
        )
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=variables&notice="
            + quote_plus(f"Saved repository {kind_label} '{saved.name}'."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except ValueError as exc:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=variables&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/{repo_id}/variables/delete")
async def delete_repository_pipeline_variable(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
) -> RedirectResponse:
    """Delete a repository-scoped pipeline secret or custom variable (maintainer+ required)."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "maintainer", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Maintainer or Administrator role required.")

    clean_name = name.strip()
    removed = repository.delete_pipeline_variable(repo.id, clean_name)
    if not removed:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=variables&error="
            + quote_plus(f"Repository variable '{clean_name}' was not found."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    get_logger().info("Repository '%s' variable '%s' deleted by '%s'.", repo.slug, clean_name, user.username)
    return RedirectResponse(
        url=f"/repositories/{repo.id}?tab=variables&notice="
        + quote_plus(f"Removed repository variable '{clean_name}'."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/repositories/{repo_id}/raw")
async def download_repository_raw_file(
    request: Request,
    repo_id: str,
    ref: str = "",
    path: str = "",
) -> Response:
    """Download raw file content directly from a managed repository."""
    _user, repo, _role = _require_repo_access(request, repo_id, min_role="viewer")
    config = request.app.state.config
    try:
        raw_bytes, filename = read_repository_raw_file(repo, config, ref=ref, subpath=path)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        get_logger().warning("Repository '%s' raw file download timed out: %s", repo.slug, exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=_format_repo_browse_error(exc),
        ) from exc
    except (RuntimeError, OSError) as exc:
        get_logger().warning("Repository '%s' raw file download failed: %s", repo.slug, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=_format_repo_browse_error(exc),
        ) from exc

    safe_name = re.sub(r'[^A-Za-z0-9._-]', "_", filename) or "file"
    return Response(
        content=raw_bytes,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{safe_name}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post("/repositories/{repo_id}/sync")
async def sync_repository_mirror_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    ref: str = Form(""),
    path: str = Form(""),
) -> RedirectResponse:
    """Refresh local/remote Git repository refs and tree cache."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "operator", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient repository permissions.")

    ref_q = f"&ref={quote(ref)}" if ref else ""
    path_q = f"&path={quote(path)}" if path else ""
    try:
        resolve_repository_git_dir(repo, config, force_refresh=True)
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=files{ref_q}{path_q}&notice="
            + quote_plus("Repository refs and directory tree synchronized."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        get_logger().warning("Repository '%s' mirror sync failed: %s", repo.slug, exc)
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=files{ref_q}{path_q}&error=" + quote_plus(_format_repo_browse_error(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/{repo_id}/trigger")
async def trigger_repository_run_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    event_type: str = Form("push"),
    ref: str = Form(""),
) -> RedirectResponse:
    """Trigger a pipeline run for this specific managed repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "operator", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient repository permissions.")

    try:
        effective_config = apply_repository_config(config, repo)
        is_local = is_local_repository_url(repo.git_url)
        if is_local and not (config.webhook.enable_local_simulator or effective_config.webhook.listen_local_hooks):
            raise ValueError("Local repository execution is disabled in configuration.")
        clean_ev = event_type.strip().lower()
        if clean_ev not in {"push", "tag_push", "merge_request"}:
            clean_ev = "push"
        headers, payload = _build_repo_trigger_payload(repo, effective_config, clean_ev, ref)
        headers["X-Foxpipe-Trigger-Source"] = "manual"
        record, _ = _enqueue_webhook(request, payload, headers, managed_repo=repo)
        return RedirectResponse(
            url=f"/executions/{record.id}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=executions&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/{repo_id}/config")
async def save_repository_config_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    name: str = Form(...),
    slug: str = Form(...),
    namespace: str = Form(""),
    description: str = Form(""),
    git_url: str = Form(...),
    default_branch: str = Form("main"),
    is_active: str = Form(""),
    is_default: str = Form(""),
    repo_config_form_present: str = Form(""),
    repo_config_filename: str = Form(""),
    fallback_config_filenames: str = Form(""),
    executor: str = Form(""),
    shell_isolation: str = Form("inherit"),
    discover_subdirectories: str = Form("inherit"),
    only_changed_directories: str = Form("inherit"),
    subdir_cwd_mode: str = Form(""),
    step_timeout_seconds: str = Form(""),
    default_scripts_text: str = Form(""),
    ssh_private_key_path: str = Form(""),
    ssh_known_hosts_path: str = Form(""),
    ssh_strict_host_key_checking: str = Form(""),
    ssh_clone_depth: str = Form(""),
    ssh_clone_timeout_seconds: str = Form(""),
    listener_mode: str = Form(""),
) -> RedirectResponse:
    """Persist per-repository metadata and pipeline/SSH configuration overrides."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "maintainer", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Maintainer role required.")

    try:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Repository name cannot be empty.")
        clean_slug = _slugify(slug)
        if not SLUG_PATTERN.match(clean_slug):
            raise ValueError("Slug must be 2-64 lowercase alphanumeric characters, '.', '_', or '-'.")
        existing_slug = repository.get_managed_repository_by_slug(clean_slug)
        if existing_slug is not None and existing_slug.id != repo.id:
            raise ValueError(f"Slug '{clean_slug}' is already used by another repository.")

        # Validate git_url with effective host allowlist
        candidate_repo = ManagedRepository(
            id=repo.id,
            slug=clean_slug,
            name=clean_name,
            namespace=namespace.strip() or clean_slug,
            description=description.strip(),
            git_url=git_url.strip(),
            default_branch=_validate_git_ref(default_branch) or "main",
            is_active=is_active == "on",
            webhook_secret=repo.webhook_secret,
            allowed_events=repo.allowed_events,
            allowed_repo_hosts=repo.allowed_repo_hosts,
            config_overrides={},
            created_at=repo.created_at,
        )
        candidate_cfg = apply_repository_config(config, candidate_repo)
        validated_url = validate_repository_url(git_url, candidate_cfg)

        overrides: dict[str, Any] = {}
        if repo_config_filename.strip():
            overrides["repo_config_filename"] = repo_config_filename.strip()
        fallbacks = _parse_csv(fallback_config_filenames)
        if fallbacks:
            overrides["fallback_config_filenames"] = fallbacks
        if executor.strip().lower() in SUPPORTED_PIPELINE_EXECUTORS:
            overrides["executor"] = executor.strip().lower()
        if shell_isolation in {"on", "off"}:
            overrides["shell_isolation"] = shell_isolation == "on"
        if discover_subdirectories in {"on", "off"}:
            overrides["discover_subdirectories"] = discover_subdirectories == "on"
        if only_changed_directories in {"on", "off"}:
            overrides["only_changed_directories"] = only_changed_directories == "on"
        if subdir_cwd_mode.strip().lower() in SUPPORTED_SUBDIR_CWD_MODES:
            overrides["subdir_cwd_mode"] = subdir_cwd_mode.strip().lower()
        if step_timeout_seconds.strip():
            overrides["step_timeout_seconds"] = max(10, min(3600, int(step_timeout_seconds.strip())))
        parsed_scripts = _parse_default_scripts_text(default_scripts_text)
        if parsed_scripts:
            overrides["default_scripts"] = parsed_scripts

        if ssh_private_key_path.strip():
            overrides["ssh_private_key_path"] = _validate_repo_ssh_subpath(
                config, ssh_private_key_path, "Repository SSH Private Key Path"
            )
        if ssh_known_hosts_path.strip():
            overrides["ssh_known_hosts_path"] = _validate_repo_ssh_subpath(
                config, ssh_known_hosts_path, "Repository SSH Known Hosts Path"
            )
        if ssh_strict_host_key_checking.strip().lower() in {"accept-new", "yes", "no"}:
            overrides["ssh_strict_host_key_checking"] = ssh_strict_host_key_checking.strip().lower()
        if ssh_clone_depth.strip():
            overrides["ssh_clone_depth"] = max(0, min(1000, int(ssh_clone_depth.strip())))
        if ssh_clone_timeout_seconds.strip():
            overrides["ssh_clone_timeout_seconds"] = max(10, min(1800, int(ssh_clone_timeout_seconds.strip())))

        prev_overrides = dict(repo.config_overrides or {})
        clean_listener_mode = listener_mode.strip().lower()
        if clean_listener_mode in SUPPORTED_LISTENER_MODES:
            lw, llh = listener_flags_from_mode(clean_listener_mode)
            overrides["listen_webhooks"] = lw
            overrides["listen_local_hooks"] = llh
        elif clean_listener_mode != "inherit":
            if "listen_webhooks" in prev_overrides:
                overrides["listen_webhooks"] = prev_overrides["listen_webhooks"]
            if "listen_local_hooks" in prev_overrides:
                overrides["listen_local_hooks"] = prev_overrides["listen_local_hooks"]

        active_flag = is_active == "on"
        if repo_config_form_present == "1":
            default_flag = (is_default == "on") and active_flag
        elif is_default == "on":
            default_flag = active_flag
        else:
            default_flag = bool(repo.is_default) and active_flag

        repo.name = clean_name[:120]
        repo.slug = clean_slug
        repo.namespace = (namespace.strip() or clean_slug)[:200]
        repo.description = description.strip()[:500]
        repo.git_url = validated_url
        repo.default_branch = candidate_repo.default_branch
        repo.is_active = active_flag
        repo.is_default = default_flag
        repo.config_overrides = overrides

        repository.update_managed_repository(repo)
        get_logger().info("Repository '%s' configuration updated by '%s'.", repo.slug, user.username)
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=config&notice=" + quote_plus("Repository configuration saved."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=config&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/{repo_id}/webhooks")
async def save_repository_webhooks_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    webhook_secret: str = Form(""),
    clear_webhook_secret: str = Form(""),
    allowed_events: str = Form(""),
    allowed_repo_hosts: str = Form(""),
    listener_mode: str = Form("inherit"),
) -> RedirectResponse:
    """Update per-repository webhook secret, listener mode, allowed events, and host allowlist."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "maintainer", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Maintainer role required.")

    if clear_webhook_secret == "on":
        repo.webhook_secret = ""
    elif webhook_secret.strip():
        repo.webhook_secret = webhook_secret.strip()

    repo.allowed_events = _parse_csv(allowed_events)
    repo.allowed_repo_hosts = _parse_csv(allowed_repo_hosts)

    overrides = dict(repo.config_overrides or {})
    clean_mode = listener_mode.strip().lower()
    if clean_mode == "inherit":
        overrides.pop("listen_webhooks", None)
        overrides.pop("listen_local_hooks", None)
    elif clean_mode in SUPPORTED_LISTENER_MODES:
        lw, llh = listener_flags_from_mode(clean_mode)
        overrides["listen_webhooks"] = lw
        overrides["listen_local_hooks"] = llh
    repo.config_overrides = overrides

    repository.update_managed_repository(repo)
    get_logger().info(
        "Repository '%s' webhook & local-hook listener settings updated by '%s' (mode=%s).",
        repo.slug,
        user.username,
        clean_mode,
    )
    return RedirectResponse(
        url=f"/repositories/{repo.id}?tab=webhooks&notice=" + quote_plus("Repository webhook & local hook settings updated."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/repositories/{repo_id}/local-hook/install")
async def install_repository_local_hook_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    hook_type: str = Form("post-receive"),
) -> RedirectResponse:
    """Install a foxpipe Git hook script into a registered local repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "maintainer", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Maintainer role required.")

    effective_config = apply_repository_config(config, repo)
    if not effective_config.webhook.listen_local_hooks:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=webhooks&error="
            + quote_plus("Local Hooks are currently disabled for this repository. Enable Local Hooks first."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    try:
        base_host = str(request.base_url).rstrip("/")
        callback_url = f"{base_host}/hooks/local/{repo.slug}"
        result = install_local_git_hook(repo, effective_config, hook_type, callback_url)
        msg = f"Installed '{result['hook_type']}' local hook at {result['hook_path']}."
        if result.get("backup_path"):
            msg += f" Existing hook backed up to {result['backup_path']}."
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=webhooks&notice=" + quote_plus(msg),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=webhooks&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/{repo_id}/users/assign")
async def assign_repository_user_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    mode: str = Form("existing"),
    username: str = Form(""),
    new_username: str = Form(""),
    new_display_name: str = Form(""),
    new_email: str = Form(""),
    new_password: str = Form(""),
    repo_role: str = Form("operator"),
) -> RedirectResponse:
    """Assign an existing local user or create a new local user and grant access to this repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "admin", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Repository admin role required.")

    try:
        clean_role = repo_role.strip().lower()
        if clean_role not in VALID_REPO_ROLES:
            raise ValueError("Repository role must be viewer, operator, maintainer, or admin.")

        target_username = ""
        if mode.strip().lower() == "create":
            target_username = new_username.strip()
            create_local_user_account(
                username=target_username,
                password=new_password,
                repository=repository,
                display_name=new_display_name,
                email=new_email,
                role="operator",
            )
            msg = f"Created user '{target_username}' and assigned as '{clean_role}'."
        else:
            target_username = username.strip()
            if not target_username or repository.get_local_user(target_username) is None:
                raise ValueError("Please select a valid local user.")
            msg = f"Assigned user '{target_username}' as '{clean_role}'."

        repository.upsert_repository_user(
            RepositoryUserAccess(
                repository_id=repo.id,
                username=target_username,
                role=clean_role,
                added_by=user.username,
            )
        )
        get_logger().info(
            "User '%s' granted '%s' access to repository '%s' by '%s'.",
            target_username,
            clean_role,
            repo.slug,
            user.username,
        )
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=users&notice=" + quote_plus(msg),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=users&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/repositories/{repo_id}/users/{target_username}/role")
async def update_repository_user_role_endpoint(
    request: Request,
    repo_id: str,
    target_username: str,
    csrf_token: str = Form(...),
    repo_role: str = Form(...),
) -> RedirectResponse:
    """Update a user's access role on a specific repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "admin", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Repository admin role required.")

    clean_role = repo_role.strip().lower()
    if clean_role not in VALID_REPO_ROLES:
        return RedirectResponse(
            url=f"/repositories/{repo.id}?tab=users&error=" + quote_plus("Invalid repository role."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    repository.upsert_repository_user(
        RepositoryUserAccess(
            repository_id=repo.id,
            username=target_username.strip(),
            role=clean_role,
            added_by=user.username,
        )
    )
    return RedirectResponse(
        url=f"/repositories/{repo.id}?tab=users&notice="
        + quote_plus(f"Updated '{target_username}' role to '{clean_role}'."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/repositories/{repo_id}/users/{target_username}/remove")
async def remove_repository_user_endpoint(
    request: Request,
    repo_id: str,
    target_username: str,
    csrf_token: str = Form(...),
) -> RedirectResponse:
    """Remove a user's access assignment from a repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    if not has_repository_role(user, repo.id, "admin", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Repository admin role required.")

    repository.remove_repository_user(repo.id, target_username.strip())
    return RedirectResponse(
        url=f"/repositories/{repo.id}?tab=users&notice="
        + quote_plus(f"Removed '{target_username}' from repository access."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/repositories/{repo_id}/delete")
async def delete_repository_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
) -> RedirectResponse:
    """Delete a managed repository and clean up its cached mirror."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    if not is_global_admin(user, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Global administrator required.")

    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Repository not found."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    remove_repository_mirror(repo.id, config)
    remove_repository_ssh_key(repo.id, config)
    repository.delete_managed_repository(repo.id)
    get_logger().info("Managed repository '%s' (%s) deleted by '%s'.", repo.name, repo.slug, user.username)
    return RedirectResponse(
        url="/repositories?notice=" + quote_plus(f"Deleted repository '{repo.name}'."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/repositories/default")
async def set_default_repository_from_selector_endpoint(
    request: Request,
    csrf_token: str = Form(...),
    default_repo_id: str = Form(""),
) -> RedirectResponse:
    """Set or clear the global default repository from the repositories overview selector."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    if not is_global_admin(user, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Global administrator required.")

    clean_id = default_repo_id.strip()
    if not clean_id:
        repository.set_default_managed_repository(None)
        get_logger().info("Default repository cleared by '%s'.", user.username)
        return RedirectResponse(
            url="/repositories?notice=" + quote_plus("Default repository cleared."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    repo = repository.get_managed_repository(clean_id)
    if repo is None:
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Selected repository not found."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    if not repo.is_active:
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Disabled repositories cannot be set as the default repository."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    repository.set_default_managed_repository(repo.id)
    get_logger().info("Default repository set to '%s' (%s) by '%s'.", repo.name, repo.slug, user.username)
    return RedirectResponse(
        url="/repositories?notice=" + quote_plus(f"'{repo.name}' is now the default repository."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/repositories/{repo_id}/default")
async def set_default_repository_endpoint(
    request: Request,
    repo_id: str,
    csrf_token: str = Form(...),
    action: str = Form("set"),
    return_to: str = Form("list"),
    tab: str = Form("files"),
) -> RedirectResponse:
    """Set or clear a specific repository as the default repository."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    if not is_global_admin(user, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Global administrator required.")

    repo = repository.get_managed_repository(repo_id)
    if repo is None:
        return RedirectResponse(
            url="/repositories?error=" + quote_plus("Repository not found."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    safe_tab = _safe_repo_tab(tab)
    base_redirect = f"/repositories/{repo.id}?tab={safe_tab}" if return_to == "detail" else "/repositories"
    sep = "&" if "?" in base_redirect else "?"

    if action.strip().lower() == "clear":
        repository.set_default_managed_repository(None)
        get_logger().info("Default repository cleared from '%s' by '%s'.", repo.slug, user.username)
        return RedirectResponse(
            url=f"{base_redirect}{sep}notice=" + quote_plus(f"'{repo.name}' is no longer the default repository."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    if not repo.is_active:
        return RedirectResponse(
            url=f"{base_redirect}{sep}error=" + quote_plus("Disabled repositories cannot be set as the default repository."),
            status_code=status.HTTP_303_SEE_OTHER,
        )

    repository.set_default_managed_repository(repo.id)
    get_logger().info("Default repository set to '%s' (%s) by '%s'.", repo.name, repo.slug, user.username)
    return RedirectResponse(
        url=f"{base_redirect}{sep}notice=" + quote_plus(f"'{repo.name}' is now the default repository."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/api/repositories")
async def api_list_repositories(request: Request) -> dict[str, Any]:
    """JSON list of accessible managed repositories with summary execution counts."""
    config = request.app.state.config
    repository = request.app.state.repository
    user = get_session_user(request, config)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")

    global_admin = is_global_admin(user, config, repository)
    repos = repository.list_managed_repositories(username_filter=None if global_admin else user.username)
    default_repo = next((r for r in repos if r.is_default and r.is_active), None)
    counts = repository.get_repository_execution_counts()
    return {
        "default_repository_id": default_repo.id if default_repo else "",
        "repositories": [
            {
                "id": r.id,
                "slug": r.slug,
                "name": r.name,
                "namespace": r.namespace,
                "git_url": r.git_url,
                "default_branch": r.default_branch,
                "is_active": r.is_active,
                "is_default": r.is_default,
                "webhook_path": f"/webhook/gitlab/{r.slug}",
                "local_hook_path": f"/hooks/local/{r.slug}",
                "listen_webhooks": (eff := apply_repository_config(config, r)).webhook.listen_webhooks,
                "listen_local_hooks": eff.webhook.listen_local_hooks,
                "listener_mode": listener_mode_from_flags(
                    eff.webhook.listen_webhooks, eff.webhook.listen_local_hooks
                ),
                "role": get_repository_role(user, r.id, config, repository),
                "runs": counts.get(r.id, {"total": 0, "succeeded": 0, "failed": 0, "last_run_at": ""}),
            }
            for r in repos
        ],
    }


@router.get("/api/repositories/{repo_id}/tree")
async def api_browse_repository_tree(
    request: Request,
    repo_id: str,
    ref: str = "",
    path: str = "",
) -> dict[str, Any]:
    """JSON endpoint returning repository branches, tags, directory listing, or file preview."""
    _user, repo, _role = _require_repo_access(request, repo_id, min_role="viewer")
    config = request.app.state.config
    try:
        data = browse_repository(repo, config, ref=ref, subpath=path, force_refresh=False)
        return {"repository_id": repo.id, "slug": repo.slug, **data}
    except FileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except subprocess.TimeoutExpired as exc:
        get_logger().warning("Repository '%s' tree API timed out: %s", repo.slug, exc)
        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail=_format_repo_browse_error(exc),
        ) from exc
    except (RuntimeError, OSError) as exc:
        get_logger().warning("Repository '%s' tree API failed: %s", repo.slug, exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=_format_repo_browse_error(exc),
        ) from exc
