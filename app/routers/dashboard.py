"""Server-side rendered Jinja2 dashboard, login/LDAP auth, editable configuration, and logs."""

from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from urllib.parse import quote_plus

from fastapi import APIRouter, File, Form, HTTPException, Request, Response, UploadFile, status
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.auth import (
    AuthenticatedUser,
    authenticate_ldap,
    authenticate_local_admin,
    can_access_execution,
    change_local_user_password,
    claim_local_admin,
    clear_session_cookie,
    create_csrf_token,
    create_local_user_account,
    get_allowed_repository_ids,
    get_session_user,
    has_repository_role,
    is_global_admin,
    is_local_admin_claimed,
    remove_local_user_account,
    set_session_cookie,
    test_ldap_connection,
    toggle_local_user_status,
    update_local_user_account,
    verify_csrf_token,
    verify_same_origin,
)
from app.config import (
    PROJECT_ROOT,
    SUPPORTED_LISTENER_MODES,
    SUPPORTED_PIPELINE_EXECUTORS,
    SUPPORTED_SUBDIR_CWD_MODES,
    AppConfig,
    DatabaseConfig,
    DefaultScriptConfig,
    describe_listener_mode,
    get_redacted_yaml_preview,
    listener_flags_from_mode,
    listener_mode_from_flags,
    save_config_to_yaml,
    validate_database_vendor_config,
    validate_ldap_server_uri,
    validate_logo_url,
)
from app.database import (
    SQLiteAuditRepository,
    check_driver_available,
    create_repository,
    test_database_connection,
)
from app.git_service import generate_ssh_keypair, get_ssh_key_status
from app.logging_config import configure_logging, get_logger, read_recent_log_lines
from app.pipeline_runner import (
    build_gitlab_ci_local_command,
    format_cli_command,
    get_gitlab_ci_local_status,
    resolve_gitlab_ci_local_bin,
    validate_gitlab_ci_local_bin,
)
from app.routers.webhook import rerun_execution_by_id
from app.stats import compute_pipeline_statistics
from app.variables_service import save_pipeline_variable, serialize_variables_for_ui

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
BRANDING_UPLOAD_DIR = Path(__file__).resolve().parent.parent / "static" / "branding"
MAX_LOGO_BYTES = 2 * 1024 * 1024
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

router = APIRouter(tags=["dashboard"])


def _detect_safe_raster_extension(payload: bytes, filename: str) -> str:
    """Validate uploaded logo bytes against safe raster image signatures only (no SVG/scripts)."""
    if not payload:
        raise ValueError("Uploaded logo file is empty.")
    if len(payload) > MAX_LOGO_BYTES:
        raise ValueError("Logo file must be 2 MB or smaller.")

    ext = Path(filename or "").suffix.lower()
    if ext == ".svg" or payload.lstrip()[:5].lower() in {b"<svg", b"<?xml"}:
        raise ValueError("SVG uploads are disabled for security. Please upload a PNG, JPG, WEBP, or ICO image.")

    if payload.startswith(b"\x89PNG\r\n\x1a\n") and ext in {".png", ""}:
        return ".png"
    if payload.startswith(b"\xff\xd8\xff") and ext in {".jpg", ".jpeg", ""}:
        return ".jpg"
    if len(payload) >= 12 and payload[:4] == b"RIFF" and payload[8:12] == b"WEBP" and ext in {".webp", ""}:
        return ".webp"
    if payload.startswith(b"\x00\x00\x01\x00") and ext in {".ico", ""}:
        return ".ico"

    raise ValueError("Unsupported or invalid image file. Only valid PNG, JPG, WEBP, or ICO files are allowed.")


def _cleanup_old_uploaded_logo(old_logo_path: str) -> None:
    """Remove a previously uploaded /static/branding/ asset when replaced or reset."""
    if not old_logo_path.startswith("/static/branding/"):
        return
    filename = old_logo_path.removeprefix("/static/branding/")
    if not filename or "/" in filename or "\\" in filename or ".." in filename:
        return
    base_dir = BRANDING_UPLOAD_DIR.resolve()
    candidate = (base_dir / filename).resolve()
    if candidate.is_relative_to(base_dir) and candidate.is_file():
        candidate.unlink(missing_ok=True)


def _format_duration(ms: int) -> str:
    if ms <= 0:
        return "0 ms"
    if ms < 1000:
        return f"{ms} ms"
    seconds = ms / 1000.0
    if seconds < 60:
        return f"{seconds:.2f} s"
    minutes = int(seconds // 60)
    rem = seconds % 60
    return f"{minutes}m {rem:.1f}s"


def _format_timestamp(iso_value: str | None) -> str:
    if not iso_value:
        return "—"
    return iso_value.replace("T", " ").replace("Z", " UTC")


templates.env.filters["duration_fmt"] = _format_duration
templates.env.filters["ts_fmt"] = _format_timestamp


def _safe_next_url(raw_next: str) -> str:
    cleaned = (raw_next or "").strip()
    if not cleaned.startswith("/") or cleaned.startswith("//"):
        return "/"
    return cleaned


def _require_user(request: Request) -> AuthenticatedUser | RedirectResponse:
    config = request.app.state.config
    user = get_session_user(request, config)
    if user is not None:
        return user
    next_target = quote_plus(request.url.path + (f"?{request.url.query}" if request.url.query else ""))
    return RedirectResponse(url=f"/login?next={next_target}", status_code=status.HTTP_303_SEE_OTHER)


def _get_shell_activity_context(
    request: Request,
    user: AuthenticatedUser | None = None,
) -> dict[str, object]:
    """Fetch last 10 webhook events and queue snapshot for the Recent Activity drawer."""
    config = request.app.state.config
    repository = request.app.state.repository
    worker = getattr(request.app.state, "worker", None)
    active_user = user or get_session_user(request, config)
    allowed_ids = (
        get_allowed_repository_ids(active_user, config, repository)
        if active_user is not None
        else None
    )
    recent_activity = repository.list_executions(
        limit=10,
        offset=0,
        allowed_repository_ids=allowed_ids,
    )
    queue_snapshot = (
        worker.get_queue_snapshot()
        if worker is not None
        else {"max_workers": 1, "active_count": 0, "queued_count": 0, "active": [], "queued": []}
    )
    queue_positions = {q["id"]: q["position"] for q in queue_snapshot.get("queued", [])}
    return {
        "recent_activity": recent_activity,
        "queue_snapshot": queue_snapshot,
        "queue_positions": queue_positions,
    }


def _require_post_auth_and_csrf(request: Request, csrf_token: str) -> AuthenticatedUser:
    verify_same_origin(request)
    config = request.app.state.config
    user = get_session_user(request, config)
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    if not verify_csrf_token(csrf_token, max_age=config.auth.session_max_age_seconds):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired form CSRF token.")
    return user


def _require_global_admin_post(request: Request, csrf_token: str) -> AuthenticatedUser:
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    if not is_global_admin(user, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required.")
    return user


@router.get("/login", response_class=HTMLResponse)
async def login_page(
    request: Request,
    next: str = "/",
    error: str = "",
    notice: str = "",
) -> Response:
    """Render the LDAP / local admin login page (or first-run local admin setup)."""
    config = request.app.state.config
    repository = request.app.state.repository
    existing = get_session_user(request, config)
    if existing is not None and config.auth.enabled:
        return RedirectResponse(url=_safe_next_url(next), status_code=status.HTTP_303_SEE_OTHER)

    local_claimed = is_local_admin_claimed(repository)
    needs_first_run_setup = (
        config.auth.enabled
        and not config.auth.ldap.enabled
        and config.auth.allow_local_fallback
        and not local_claimed
    )

    return templates.TemplateResponse(
        request,
        "login.html",
        {
            "app_title": config.server.app_title,
            "branding": config.branding,
            "ldap_enabled": config.auth.ldap.enabled,
            "ldap_server_uri": config.auth.ldap.server_uri,
            "ldap_auth_mode": config.auth.ldap.auth_mode,
            "allow_local_fallback": config.auth.allow_local_fallback,
            "needs_first_run_setup": needs_first_run_setup,
            "next_url": _safe_next_url(next),
            "csrf_token": create_csrf_token("login"),
            "error": error,
            "notice": notice,
        },
    )


@router.post("/login")
async def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next_url: str = Form("/"),
    csrf_token: str = Form(...),
) -> Response:
    """Authenticate against configured LDAP directory (with optional local fallback)."""
    verify_same_origin(request)
    config = request.app.state.config
    repository = request.app.state.repository
    target_url = _safe_next_url(next_url)

    if not verify_csrf_token(csrf_token):
        return RedirectResponse(
            url=f"/login?next={quote_plus(target_url)}&error={quote_plus('Session expired. Please try again.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    result = None
    if config.auth.ldap.enabled:
        result = authenticate_ldap(username, password, config)
        if not result.success and config.auth.allow_local_fallback and is_local_admin_claimed(repository):
            fallback = authenticate_local_admin(username, password, repository)
            if fallback.success:
                result = fallback
    elif config.auth.allow_local_fallback:
        result = authenticate_local_admin(username, password, repository)

    if result and result.success and result.user:
        resp = RedirectResponse(url=target_url, status_code=status.HTTP_303_SEE_OTHER)
        set_session_cookie(resp, request, result.user, config.auth.session_max_age_seconds)
        get_logger().info("User '%s' signed in (%s).", result.user.username, result.user.auth_source)
        return resp

    err_msg = result.error_message if result else "Authentication is not configured."
    return RedirectResponse(
        url=f"/login?next={quote_plus(target_url)}&error={quote_plus(err_msg)}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/login/setup")
async def first_run_setup_submit(
    request: Request,
    username: str = Form("admin"),
    passcode: str = Form(...),
    confirm_passcode: str = Form(...),
    next_url: str = Form("/"),
    csrf_token: str = Form(...),
) -> Response:
    """One-time first-run local admin setup when LDAP is not enabled yet."""
    verify_same_origin(request)
    config = request.app.state.config
    repository = request.app.state.repository
    target_url = _safe_next_url(next_url)

    if not verify_csrf_token(csrf_token):
        return RedirectResponse(
            url=f"/login?error={quote_plus('Form token expired. Please submit again.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    if passcode != confirm_passcode:
        return RedirectResponse(
            url=f"/login?error={quote_plus('Passcodes do not match.')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )

    try:
        user = claim_local_admin(username, passcode, repository)
        resp = RedirectResponse(url=target_url, status_code=status.HTTP_303_SEE_OTHER)
        set_session_cookie(resp, request, user, config.auth.session_max_age_seconds)
        return resp
    except ValueError as exc:
        return RedirectResponse(
            url=f"/login?error={quote_plus(str(exc))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/logout")
async def logout_submit(request: Request, csrf_token: str = Form(...)) -> RedirectResponse:
    """Clear active dashboard session cookie."""
    verify_same_origin(request)
    if verify_csrf_token(csrf_token):
        user = get_session_user(request, request.app.state.config)
        if user:
            get_logger().info("User '%s' signed out.", user.username)
    resp = RedirectResponse(url="/login?notice=" + quote_plus("Signed out cleanly."), status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(resp, request)
    return resp


@router.get("/", response_class=HTMLResponse)
async def dashboard_home(
    request: Request,
    status_filter: str = "all",
    event: str = "all",
    q: str = "",
    repo_id: str = "",
    page: int = 1,
    notice: str = "",
    error: str = "",
    rerun_id: str = "",
) -> Response:
    """Render the main pipeline audit dashboard reading directly from SQLite."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    global_admin = is_global_admin(auth_check, config, repository)
    allowed_ids = get_allowed_repository_ids(auth_check, config, repository)
    clean_repo_id = repo_id.strip()
    if clean_repo_id and allowed_ids is not None and clean_repo_id not in allowed_ids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to repository.")

    managed_repos = repository.list_managed_repositories(
        username_filter=None if global_admin else auth_check.username
    )
    repos_by_id = {r.id: r for r in managed_repos}
    default_repo = next((r for r in managed_repos if r.is_default and r.is_active), None)

    per_page = 25
    safe_page = max(1, page)
    offset = (safe_page - 1) * per_page

    executions = repository.list_executions(
        status=status_filter,
        event_kind=event,
        search=q,
        limit=per_page + 1,
        offset=offset,
        repository_id=clean_repo_id,
        allowed_repository_ids=allowed_ids,
    )
    has_next = len(executions) > per_page
    executions = executions[:per_page]
    stats = repository.get_summary_stats(
        repository_id=clean_repo_id,
        allowed_repository_ids=allowed_ids,
    )
    db_info = repository.get_database_info()

    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "executions",
            "page_title": "Executions",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Executions", "href": "/"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "executions": executions,
            "stats": stats,
            "db_info": db_info,
            "managed_repos": managed_repos,
            "repos_by_id": repos_by_id,
            "default_repo_id": default_repo.id if default_repo else "",
            "selected_repo_id": clean_repo_id,
            "status_filter": status_filter.lower(),
            "event_filter": event.lower(),
            "search_query": q,
            "page": safe_page,
            "has_next": has_next,
            "local_simulator_enabled": config.webhook.enable_local_simulator,
            "listen_webhooks": config.webhook.listen_webhooks,
            "listen_local_hooks": config.webhook.listen_local_hooks,
            "listener_mode": listener_mode_from_flags(
                config.webhook.listen_webhooks, config.webhook.listen_local_hooks
            ),
            "listener_label": describe_listener_mode(
                config.webhook.listen_webhooks, config.webhook.listen_local_hooks
            ),
            "notice": notice,
            "error": error,
            "rerun_id": rerun_id,
            **_get_shell_activity_context(request, auth_check),
        },
    )


@router.get("/statistics", response_class=HTMLResponse)
async def statistics_view(
    request: Request,
    days: str = "all",
    repo_id: str = "",
) -> Response:
    """Render visual pipeline statistics, trend charts, and repository/user analytics."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    global_admin = is_global_admin(auth_check, config, repository)
    allowed_ids = get_allowed_repository_ids(auth_check, config, repository)
    clean_repo_id = repo_id.strip()
    if clean_repo_id and allowed_ids is not None and clean_repo_id not in allowed_ids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to repository.")

    managed_repos = repository.list_managed_repositories(
        username_filter=None if global_admin else auth_check.username
    )
    default_repo = next((r for r in managed_repos if r.is_default and r.is_active), None)
    selected_repo = repository.get_managed_repository(clean_repo_id) if clean_repo_id else None

    records = repository.list_executions(
        limit=500,
        offset=0,
        repository_id=clean_repo_id,
        allowed_repository_ids=allowed_ids,
    )
    stats = compute_pipeline_statistics(records, days=days)
    db_info = repository.get_database_info()

    return templates.TemplateResponse(
        request,
        "statistics.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "statistics",
            "page_title": "Visual Statistics",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Statistics", "href": "/statistics"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "stats": stats,
            "managed_repos": managed_repos,
            "default_repo_id": default_repo.id if default_repo else "",
            "selected_repo_id": clean_repo_id,
            "selected_repo": selected_repo,
            "db_info": db_info,
            **_get_shell_activity_context(request, auth_check),
        },
    )


@router.get("/executions/{execution_id}", response_class=HTMLResponse)
async def execution_detail(request: Request, execution_id: str) -> Response:
    """Render full audit details, extracted GitLab variables, changed files, and step logs."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository

    record = repository.get_execution(execution_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution record not found.")
    if not can_access_execution(auth_check, record.repository_id, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to execution.")

    allowed_ids = get_allowed_repository_ids(auth_check, config, repository)
    recent_ids = [
        r.id
        for r in repository.list_executions(
            limit=200,
            offset=0,
            repository_id=record.repository_id,
            allowed_repository_ids=allowed_ids,
        )
    ]
    newer_execution_id: str | None = None
    older_execution_id: str | None = None
    if record.id in recent_ids:
        pos = recent_ids.index(record.id)
        if pos > 0:
            newer_execution_id = recent_ids[pos - 1]
        if pos + 1 < len(recent_ids):
            older_execution_id = recent_ids[pos + 1]

    execution_repo = repository.get_managed_repository(record.repository_id) if record.repository_id else None
    sorted_variables = sorted(record.variables.items(), key=lambda item: item[0])
    db_info = repository.get_database_info()

    snapshot = record.config_snapshot if isinstance(record.config_snapshot, dict) else {}
    raw_pipeline_commands = snapshot.get("pipeline_commands")
    pipeline_commands: list[dict[str, object]] = []
    if isinstance(raw_pipeline_commands, list) and raw_pipeline_commands:
        for item in raw_pipeline_commands:
            if not isinstance(item, dict):
                continue
            formatted = str(item.get("formatted") or item.get("one_line") or "").strip()
            if not formatted and isinstance(item.get("cmd"), list):
                formatted = format_cli_command(item["cmd"], exec_cwd_rel=str(item.get("cwd") or ""))
            if formatted:
                pipeline_commands.append(
                    {
                        "config_file": str(item.get("config_file") or ".gitlab-ci.yml"),
                        "cwd": str(item.get("cwd") or "."),
                        "formatted": formatted,
                        "one_line": str(item.get("one_line") or formatted),
                        "synthesized": False,
                    }
                )
    elif record.pipeline_config_source or record.steps:
        gcl_bin = resolve_gitlab_ci_local_bin(config)
        cfg_file = (
            record.pipeline_config_source.split(",")[0].strip()
            if record.pipeline_config_source
            else config.pipeline.repo_config_filename
        )
        merged_vars = dict(record.variables or {})
        merged_vars.setdefault("CI_CONFIG_PATH", cfg_file)
        fallback_cmd = build_gitlab_ci_local_command(
            gcl_bin=gcl_bin,
            exec_file=cfg_file,
            config=config,
            merged_vars=merged_vars,
        )
        formatted_fallback = format_cli_command(fallback_cmd)
        pipeline_commands.append(
            {
                "config_file": cfg_file,
                "cwd": ".",
                "formatted": formatted_fallback,
                "one_line": formatted_fallback.replace(" \\\n  ", " "),
                "synthesized": True,
            }
        )

    crumbs = [{"label": config.branding.brand_name, "href": "/"}]
    if execution_repo is not None:
        crumbs.append({"label": "Repositories", "href": "/repositories"})
        crumbs.append({"label": execution_repo.name, "href": f"/repositories/{execution_repo.id}?tab=executions"})
    else:
        crumbs.append({"label": "Executions", "href": "/"})
    crumbs.append({"label": record.id, "href": f"/executions/{record.id}"})

    can_operate_steps = (
        has_repository_role(auth_check, record.repository_id, "operator", config, repository)
        if record.repository_id
        else is_global_admin(auth_check, config, repository)
    )

    return templates.TemplateResponse(
        request,
        "execution_detail.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "executions",
            "page_title": f"Run {record.id}",
            "breadcrumbs": crumbs,
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "record": record,
            "execution_repo": execution_repo,
            "newer_execution_id": newer_execution_id,
            "older_execution_id": older_execution_id,
            "sorted_variables": sorted_variables,
            "pipeline_commands": pipeline_commands,
            "can_operate_steps": can_operate_steps,
            "db_info": db_info,
            **_get_shell_activity_context(request, auth_check),
        },
    )


def _build_execution_log_export(record: object, request: Request) -> str:
    """Format an execution's raw step stdout/stderr or live stream output into a downloadable .log file."""
    ref_label = record.tag_name or (f"MR !{record.mr_iid}" if record.mr_iid else record.branch_name or "default")
    trigger_actor = record.triggered_by_name + (
        f" (@{record.triggered_by_username})" if record.triggered_by_username else ""
    )
    lines: list[str] = [
        "# foxpipe execution log export",
        f"Execution ID: {record.id}",
        f"Status:       {record.status.value}",
        f"Event:        {record.event_name} ({record.object_kind})",
        f"Repository:   {record.project_namespace or record.project_name}",
        f"Remote URL:   {record.git_ssh_url or '—'}",
        f"Reference:    {ref_label}",
        f"Commit SHA:   {record.commit_sha or '—'}",
        f"Triggered By: {trigger_actor}",
        f"Config Src:   {record.pipeline_config_source or '—'}",
        f"Created At:   {record.created_at or '—'}",
        f"Started At:   {record.started_at or '—'}",
        f"Finished At:  {record.finished_at or '—'}",
        f"Clone Time:   {_format_duration(record.clone_duration_ms)}",
        f"Total Time:   {_format_duration(record.total_duration_ms)}",
        f"Cleanup OK:   {record.cleanup_verified}",
    ]
    if record.error_message:
        lines.append(f"Error:        {record.error_message}")
    lines.append("")

    if record.steps:
        for step in record.steps:
            step_idx = int(step.get("step_index") or 0)
            step_name = str(step.get("name") or "Step")
            step_status = str(step.get("status") or "unknown")
            exit_code = step.get("exit_code")
            duration_ms = int(step.get("duration_ms") or 0)
            lines.append(
                f"=== [Step {step_idx:02d}] {step_name} | status={step_status} | "
                f"exit_code={exit_code if exit_code is not None else 'n/a'} | "
                f"duration={_format_duration(duration_ms)} ==="
            )
            cmd = str(step.get("command") or "")
            if cmd:
                lines.append(f"$ {cmd}")
            stdout = str(step.get("stdout") or "")
            stderr = str(step.get("stderr") or "")
            if stdout:
                lines.append(stdout.rstrip("\n"))
            if stderr:
                lines.append("--- stderr ---")
                lines.append(stderr.rstrip("\n"))
            if not stdout and not stderr:
                lines.append("(no output)")
            lines.append("")
    else:
        broker = getattr(request.app.state, "log_broker", None)
        stream_chunks = broker.read_since(record.id, after_seq=0).get("chunks", []) if broker else []
        if stream_chunks:
            lines.append("=== Live Execution Log Stream ===")
            for chunk in stream_chunks:
                ts = chunk.get("ts", "--:--:--")
                stream_name = chunk.get("stream", "stdout")
                text = chunk.get("text", "")
                lines.append(f"[{ts}] [{stream_name}] {text}")
            lines.append("")
        else:
            lines.append("No pipeline step logs recorded for this execution.")
            lines.append("")

    return "\n".join(lines)


@router.get("/executions/{execution_id}/logs/download")
async def download_execution_logs(request: Request, execution_id: str) -> Response:
    """Export the raw pipeline execution log output as a downloadable .log file."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    record = repository.get_execution(execution_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution record not found.")
    if not can_access_execution(auth_check, record.repository_id, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", record.id)
    content = _build_execution_log_export(record, request)
    return PlainTextResponse(
        content=content,
        media_type="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="foxpipe-{safe_id}.log"',
            "Cache-Control": "no-store",
        },
    )


@router.post("/executions/{execution_id}/rerun")
async def rerun_execution_form(
    request: Request,
    execution_id: str,
    csrf_token: str = Form(...),
    target: str = Form("dashboard"),
) -> RedirectResponse:
    """Trigger an exact-config re-run from the dashboard history table or detail page."""
    user = _require_post_auth_and_csrf(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    try:
        orig = repository.get_execution(execution_id)
        if orig and orig.repository_id and not has_repository_role(user, orig.repository_id, "operator", config, repository):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient repository permissions.")
        elif orig and not orig.repository_id and not can_access_execution(user, "", config, repository):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

        new_record = rerun_execution_by_id(request, execution_id, requested_by=user.username)
        if target == "detail":
            return RedirectResponse(
                url=f"/executions/{new_record.id}",
                status_code=status.HTTP_303_SEE_OTHER,
            )
        if target == "repository" and new_record.repository_id:
            return RedirectResponse(
                url=f"/repositories/{new_record.repository_id}?tab=executions&notice="
                + quote_plus(f"Re-run {new_record.id} queued from {execution_id}."),
                status_code=status.HTTP_303_SEE_OTHER,
            )
        msg = f"Re-run {new_record.id} queued from {execution_id} with original build configuration."
        return RedirectResponse(
            url=f"/?notice={quote_plus(msg)}&rerun_id={quote_plus(new_record.id)}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except HTTPException as exc:
        return RedirectResponse(
            url=f"/?error={quote_plus(str(exc.detail))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/?error={quote_plus(str(exc))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )


VALID_CONFIG_SECTIONS = {
    "branding",
    "security",
    "webhook",
    "ssh",
    "pipeline",
    "variables",
    "storage",
    "yaml",
    "all",
}


def _safe_section(raw: str) -> str:
    cleaned = (raw or "").strip().lower()
    return cleaned if cleaned in VALID_CONFIG_SECTIONS else "branding"


@router.get("/config", response_class=HTMLResponse)
async def configuration_view(
    request: Request,
    section: str = "branding",
    notice: str = "",
    error: str = "",
) -> Response:
    """Render tree-view editable config.yaml GUI, security/users/LDAP settings, SQLite switcher, and SSH status."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    db_info = repository.get_database_info()
    ssh_status = get_ssh_key_status(config)
    local_users = repository.list_local_users()
    all_repos = repository.list_managed_repositories()
    repos_lookup = {r.id: r for r in all_repos}
    user_repo_map: dict[str, list[dict[str, str]]] = {}
    for lu in local_users:
        memberships = repository.get_user_repository_memberships(lu.username)
        user_repo_map[lu.username.lower()] = [
            {
                "repo_id": m.repository_id,
                "repo_name": repos_lookup[m.repository_id].name if m.repository_id in repos_lookup else m.repository_id,
                "role": m.role,
            }
            for m in memberships
        ]

    data_dir = config.resolve_path(config.database.allowed_dir)
    available_dbs: list[str] = []
    if data_dir.exists():
        available_dbs = sorted(
            str(p.relative_to(PROJECT_ROOT)) if p.is_relative_to(PROJECT_ROOT) else str(p)
            for p in data_dir.iterdir()
            if p.is_file() and p.suffix in {".db", ".sqlite", ".sqlite3"}
        )

    default_scripts_text = "\n".join(
        f"{item.name} :: {item.command}" for item in config.pipeline.default_scripts
    )

    global_vars = repository.list_pipeline_variables("")
    global_secrets, global_custom_vars = serialize_variables_for_ui(global_vars)
    global_admin = is_global_admin(auth_check, config, repository)

    active_sec = _safe_section(section)
    section_labels = {
        "branding": "General & Branding",
        "security": "Security",
        "webhook": "Webhook & Events",
        "ssh": "SSH Keys & Cloning",
        "pipeline": "Workspace & Workers",
        "variables": "Secrets & Variables",
        "storage": "Database & Logs",
        "yaml": "YAML Inspector",
        "all": "All Sections",
    }

    return templates.TemplateResponse(
        request,
        "config.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "config",
            "page_title": "Configuration & Security",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Configuration", "href": "/config"},
                {"label": section_labels.get(active_sec, "Configuration"), "href": f"/config?section={active_sec}"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "is_global_admin": global_admin,
            "config": config,
            "db_info": db_info,
            "db_driver_status": {
                "sqlite": check_driver_available("sqlite"),
                "postgresql": check_driver_available("postgresql"),
                "mariadb": check_driver_available("mariadb"),
            },
            "available_dbs": available_dbs,
            "ssh_status": ssh_status,
            "local_users": local_users,
            "user_repo_map": user_repo_map,
            "global_secrets": global_secrets,
            "global_custom_vars": global_custom_vars,
            "active_section": active_sec,
            "listener_mode": listener_mode_from_flags(
                config.webhook.listen_webhooks, config.webhook.listen_local_hooks
            ),
            "listener_label": describe_listener_mode(
                config.webhook.listen_webhooks, config.webhook.listen_local_hooks
            ),
            "default_scripts_text": default_scripts_text,
            "gitlab_ci_local_status": get_gitlab_ci_local_status(config),
            "config_yaml_text": get_redacted_yaml_preview(config),
            "notice": notice,
            "error": error,
            **_get_shell_activity_context(request, auth_check),
        },
    )


@router.post("/config/variables/save")
async def save_global_pipeline_variable(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
    value: str = Form(""),
    var_type: str = Form("custom"),
    description: str = Form(""),
) -> RedirectResponse:
    """Create or update a global pipeline secret or custom variable (admin only)."""
    user = _require_global_admin_post(request, csrf_token)
    repository = request.app.state.repository
    is_secret = var_type.strip().lower() == "secret"

    try:
        saved = save_pipeline_variable(
            repository,
            repository_id="",
            name=name,
            value=value,
            is_secret=is_secret,
            description=description,
            updated_by=user.username,
        )
        kind_label = "secret" if saved.is_secret else "custom variable"
        get_logger().info("Global pipeline %s '%s' saved by '%s'.", kind_label, saved.name, user.username)
        return RedirectResponse(
            url="/config?section=variables&notice=" + quote_plus(f"Saved global {kind_label} '{saved.name}'."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except ValueError as exc:
        return RedirectResponse(
            url="/config?section=variables&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/variables/delete")
async def delete_global_pipeline_variable(
    request: Request,
    csrf_token: str = Form(...),
    name: str = Form(...),
) -> RedirectResponse:
    """Delete a global pipeline secret or custom variable (admin only)."""
    user = _require_global_admin_post(request, csrf_token)
    repository = request.app.state.repository
    clean_name = name.strip()
    removed = repository.delete_pipeline_variable("", clean_name)
    if not removed:
        return RedirectResponse(
            url="/config?section=variables&error=" + quote_plus(f"Global variable '{clean_name}' was not found."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    get_logger().info("Global pipeline variable '%s' deleted by '%s'.", clean_name, user.username)
    return RedirectResponse(
        url="/config?section=variables&notice=" + quote_plus(f"Removed global variable '{clean_name}'."),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/config/branding")
async def save_branding_configuration(
    request: Request,
    csrf_token: str = Form(...),
    brand_name: str = Form(...),
    login_subtitle: str = Form(""),
    logo_url: str = Form(""),
    reset_logo: str = Form(""),
    logo_file: UploadFile | None = File(None),
) -> RedirectResponse:
    """Update customizable brand name, login subtitle, and custom logo (upload or URL)."""
    user = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config

    try:
        clean_brand = brand_name.strip()
        if not clean_brand:
            raise ValueError("Brand name cannot be empty.")
        if len(clean_brand) > 80:
            raise ValueError("Brand name must be 80 characters or fewer.")

        clean_subtitle = login_subtitle.strip()
        if len(clean_subtitle) > 120:
            raise ValueError("Login subtitle must be 120 characters or fewer.")

        old_logo_path = config.branding.logo_path
        new_logo_path = old_logo_path

        if reset_logo == "on":
            new_logo_path = ""
            _cleanup_old_uploaded_logo(old_logo_path)
        elif logo_file is not None and logo_file.filename:
            raw_bytes = await logo_file.read(MAX_LOGO_BYTES + 1)
            safe_ext = _detect_safe_raster_extension(raw_bytes, logo_file.filename)
            BRANDING_UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
            filename = f"brand_{uuid.uuid4().hex[:12]}{safe_ext}"
            target_file = (BRANDING_UPLOAD_DIR / filename).resolve()
            if not target_file.is_relative_to(BRANDING_UPLOAD_DIR.resolve()):
                raise ValueError("Invalid branding storage path.")
            target_file.write_bytes(raw_bytes)
            new_logo_path = f"/static/branding/{filename}"
            _cleanup_old_uploaded_logo(old_logo_path)
        else:
            validated_url = validate_logo_url(logo_url)
            if validated_url != old_logo_path:
                _cleanup_old_uploaded_logo(old_logo_path)
            new_logo_path = validated_url

        config.branding.brand_name = clean_brand
        config.branding.login_subtitle = clean_subtitle
        config.branding.logo_path = new_logo_path

        save_config_to_yaml(config)
        get_logger().info("Branding settings updated via GUI by '%s'.", user.username)
        return RedirectResponse(
            url="/config?section=branding&notice=" + quote_plus("Branding & logo settings saved."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=branding&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/security/users/add")
async def add_local_user_endpoint(
    request: Request,
    csrf_token: str = Form(...),
    username: str = Form(...),
    display_name: str = Form(""),
    email: str = Form(""),
    role: str = Form("operator"),
    password: str = Form(...),
    confirm_password: str = Form(...),
) -> RedirectResponse:
    """Create a new local user with salted scrypt password hash."""
    actor = _require_global_admin_post(request, csrf_token)
    repository = request.app.state.repository
    try:
        if password != confirm_password:
            raise ValueError("Passwords do not match.")
        create_local_user_account(
            username=username,
            password=password,
            repository=repository,
            display_name=display_name,
            email=email,
            role=role,
        )
        get_logger().info("Local user '%s' (role=%s) added by '%s'.", username.strip(), role.strip(), actor.username)
        return RedirectResponse(
            url="/config?section=security&notice=" + quote_plus(f"Local user '{username.strip()}' added."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=security&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/security/users/{target_username}/password")
async def reset_local_user_password_endpoint(
    request: Request,
    target_username: str,
    csrf_token: str = Form(...),
    new_password: str = Form(...),
    confirm_password: str = Form(...),
) -> RedirectResponse:
    """Update password for an existing local user."""
    actor = _require_global_admin_post(request, csrf_token)
    repository = request.app.state.repository
    try:
        if new_password != confirm_password:
            raise ValueError("Passwords do not match.")
        change_local_user_password(target_username, new_password, repository)
        get_logger().info("Password updated for local user '%s' by '%s'.", target_username, actor.username)
        return RedirectResponse(
            url="/config?section=security&notice=" + quote_plus(f"Password updated for '{target_username}'."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=security&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/security/users/{target_username}/edit")
async def edit_local_user_endpoint(
    request: Request,
    target_username: str,
    csrf_token: str = Form(...),
    display_name: str = Form(""),
    email: str = Form(""),
    role: str = Form("operator"),
    is_active: str = Form("1"),
    new_password: str = Form(""),
    confirm_password: str = Form(""),
) -> RedirectResponse:
    """Edit display name, email, role, active state, and optionally password for a local user."""
    actor = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    try:
        active_flag = is_active.strip().lower() in {"1", "true", "on", "yes", "active"}
        updated = update_local_user_account(
            username=target_username,
            display_name=display_name,
            email=email,
            role=role,
            actor_username=actor.username,
            config=config,
            repository=repository,
            new_password=new_password,
            confirm_password=confirm_password,
            is_active=active_flag,
        )
        get_logger().info(
            "Local user '%s' edited by '%s' (role=%s, active=%s).",
            updated.username,
            actor.username,
            updated.role,
            updated.is_active,
        )
        resp = RedirectResponse(
            url="/config?section=security&notice=" + quote_plus(f"Updated local user '{updated.username}'."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
        if actor.auth_source == "local" and actor.username.lower() == updated.username.lower():
            set_session_cookie(
                resp,
                request,
                AuthenticatedUser(
                    username=updated.username,
                    display_name=updated.display_name,
                    email=updated.email,
                    auth_source="local",
                ),
                config.auth.session_max_age_seconds,
            )
        return resp
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=security&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/security/users/{target_username}/toggle")
async def toggle_local_user_endpoint(
    request: Request,
    target_username: str,
    csrf_token: str = Form(...),
) -> RedirectResponse:
    """Enable or disable a local user account."""
    actor = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    try:
        now_active = toggle_local_user_status(target_username, actor.username, config, repository)
        state_label = "enabled" if now_active else "disabled"
        get_logger().info("Local user '%s' %s by '%s'.", target_username, state_label, actor.username)
        return RedirectResponse(
            url="/config?section=security&notice=" + quote_plus(f"Local user '{target_username}' {state_label}."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=security&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/security/users/{target_username}/delete")
async def delete_local_user_endpoint(
    request: Request,
    target_username: str,
    csrf_token: str = Form(...),
) -> RedirectResponse:
    """Delete a local user account."""
    actor = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository
    try:
        remove_local_user_account(target_username, actor.username, config, repository)
        get_logger().info("Local user '%s' removed by '%s'.", target_username, actor.username)
        return RedirectResponse(
            url="/config?section=security&notice=" + quote_plus(f"Local user '{target_username}' removed."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=security&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/save")
async def save_general_configuration(
    request: Request,
    csrf_token: str = Form(...),
    active_section: str = Form("webhook"),
    app_title: str = Form(...),
    webhook_secret_token: str = Form(""),
    clear_webhook_secret: str = Form(""),
    allowed_events: str = Form(""),
    allowed_repo_hosts: str = Form(""),
    enable_local_simulator: str = Form(""),
    listener_mode: str = Form(""),
    listen_webhooks: str = Form(""),
    listen_local_hooks: str = Form(""),
    webhook_listener_form_present: str = Form(""),
    ssh_private_key_path: str = Form(...),
    ssh_known_hosts_path: str = Form("keys/known_hosts"),
    strict_host_key_checking: str = Form("accept-new"),
    clone_timeout_seconds: int = Form(120),
    clone_depth: int = Form(50),
    temp_base_dir: str = Form(...),
    repo_config_filename: str = Form(".gitlab-ci.yml"),
    fallback_config_filenames: str = Form(""),
    pipeline_executor: str = Form("shell"),
    shell_isolation: str = Form(""),
    gitlab_ci_local_bin: str = Form(""),
    discover_subdirectories: str = Form(""),
    only_changed_directories: str = Form(""),
    subdir_cwd_mode: str = Form("repo_root"),
    pipeline_form_present: str = Form(""),
    step_timeout_seconds: int = Form(300),
    max_background_workers: int = Form(4),
    secure_cleanup: str = Form(""),
    default_scripts_lines: str = Form(""),
    log_file: str = Form("logs/foxpipe.log"),
    log_level: str = Form("INFO"),
    wal_mode: str = Form(""),
) -> RedirectResponse:
    """Validate and persist editable server, webhook, SSH, pipeline, and logging settings."""
    user = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    safe_sec = _safe_section(active_section)

    try:
        clean_title = app_title.strip()
        if not clean_title:
            raise ValueError("Application title cannot be empty.")

        safe_key_path = config.validate_project_subpath(ssh_private_key_path, "SSH private key path")
        safe_hosts_path = config.validate_project_subpath(ssh_known_hosts_path, "SSH known_hosts path")
        safe_log_file = config.validate_project_subpath(log_file, "Logfile path")

        strict = strict_host_key_checking.strip().lower()
        if strict not in {"accept-new", "yes", "no"}:
            raise ValueError("StrictHostKeyChecking must be accept-new, yes, or no.")

        level = log_level.strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise ValueError("Log level must be DEBUG, INFO, WARNING, or ERROR.")

        clean_temp = temp_base_dir.strip()
        if not clean_temp.startswith("/"):
            raise ValueError("Temporary workspace base directory must be an absolute path (e.g. /tmp/...).")

        parsed_scripts: list[DefaultScriptConfig] = []
        for raw_line in default_scripts_lines.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            if "::" in line:
                name_part, cmd_part = line.split("::", 1)
                if cmd_part.strip():
                    parsed_scripts.append(DefaultScriptConfig(name=name_part.strip() or "Step", command=cmd_part.strip()))
            else:
                parsed_scripts.append(DefaultScriptConfig(name="Step", command=line))

        config.server.app_title = clean_title
        if clear_webhook_secret == "on":
            config.webhook.secret_token = ""
        elif webhook_secret_token.strip():
            config.webhook.secret_token = webhook_secret_token.strip()

        config.webhook.allowed_events = [e.strip() for e in allowed_events.split(",") if e.strip()]
        config.webhook.allowed_repo_hosts = [h.strip() for h in allowed_repo_hosts.split(",") if h.strip()]
        config.webhook.enable_local_simulator = enable_local_simulator == "on"
        clean_listener_mode = listener_mode.strip().lower()
        if clean_listener_mode:
            if clean_listener_mode not in SUPPORTED_LISTENER_MODES:
                raise ValueError("Listener mode must be both, webhooks, local_hooks, or disabled.")
            lw, llh = listener_flags_from_mode(clean_listener_mode)
            config.webhook.listen_webhooks = lw
            config.webhook.listen_local_hooks = llh
        elif webhook_listener_form_present == "1":
            config.webhook.listen_webhooks = listen_webhooks == "on"
            config.webhook.listen_local_hooks = listen_local_hooks == "on"

        config.ssh.private_key_path = safe_key_path
        config.ssh.known_hosts_path = safe_hosts_path
        config.ssh.strict_host_key_checking = strict
        config.ssh.clone_timeout_seconds = max(10, min(3600, int(clone_timeout_seconds)))
        config.ssh.clone_depth = max(0, min(1000, int(clone_depth)))

        clean_executor = pipeline_executor.strip().lower() or "shell"
        if clean_executor not in SUPPORTED_PIPELINE_EXECUTORS:
            raise ValueError("Pipeline executor must be shell, auto, or docker.")

        clean_cwd_mode = subdir_cwd_mode.strip().lower() or "repo_root"
        if clean_cwd_mode not in SUPPORTED_SUBDIR_CWD_MODES:
            raise ValueError("Subdirectory working directory mode must be repo_root or file_dir.")

        config.pipeline.temp_base_dir = clean_temp
        config.pipeline.repo_config_filename = repo_config_filename.strip() or ".gitlab-ci.yml"
        config.pipeline.fallback_config_filenames = [
            f.strip() for f in fallback_config_filenames.split(",") if f.strip()
        ]
        config.pipeline.executor = clean_executor
        has_pipeline_form = pipeline_form_present == "1"
        config.pipeline.shell_isolation = (
            shell_isolation == "on" if has_pipeline_form else config.pipeline.shell_isolation
        )
        config.pipeline.discover_subdirectories = (
            discover_subdirectories == "on"
            if has_pipeline_form
            else config.pipeline.discover_subdirectories
        )
        config.pipeline.only_changed_directories = (
            only_changed_directories == "on"
            if has_pipeline_form
            else config.pipeline.only_changed_directories
        )
        clean_gcl_bin = validate_gitlab_ci_local_bin(gitlab_ci_local_bin)

        config.pipeline.subdir_cwd_mode = clean_cwd_mode
        config.pipeline.gitlab_ci_local_bin = clean_gcl_bin
        config.pipeline.step_timeout_seconds = max(10, min(7200, int(step_timeout_seconds)))
        config.pipeline.max_background_workers = max(1, min(32, int(max_background_workers)))
        config.pipeline.secure_cleanup = secure_cleanup == "on"
        if parsed_scripts:
            config.pipeline.default_scripts = parsed_scripts

        config.logging.log_file = safe_log_file
        config.logging.level = level
        config.database.wal_mode = wal_mode == "on"

        save_config_to_yaml(config)
        configure_logging(config)
        worker = getattr(request.app.state, "worker", None)
        if worker is not None:
            worker.update_config(config)
        get_logger().info("Configuration updated via GUI by '%s'.", user.username)

        return RedirectResponse(
            url=f"/config?section={safe_sec}&notice=" + quote_plus("Configuration saved to config.yaml."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/config?section={safe_sec}&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/ldap")
async def save_ldap_configuration(
    request: Request,
    csrf_token: str = Form(...),
    auth_enabled: str = Form(""),
    allow_local_fallback: str = Form(""),
    session_max_age_seconds: int = Form(28_800),
    ldap_enabled: str = Form(""),
    server_uri: str = Form(...),
    use_ssl: str = Form(""),
    start_tls: str = Form(""),
    auth_mode: str = Form("direct_bind"),
    base_dn: str = Form(...),
    user_dn_template: str = Form("uid={username},ou=people,dc=example,dc=com"),
    bind_dn: str = Form(""),
    bind_password_env: str = Form("LDAP_BIND_PASSWORD"),
    user_search_filter: str = Form("(|(uid={username})(sAMAccountName={username})(mail={username}))"),
    allowed_group_dn: str = Form(""),
    timeout_seconds: int = Form(10),
) -> RedirectResponse:
    """Update modifiable authentication and LDAP configuration from the GUI."""
    user = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config

    try:
        validated_uri = validate_ldap_server_uri(server_uri)
        clean_mode = auth_mode.strip().lower()
        if clean_mode not in {"direct_bind", "search_bind"}:
            raise ValueError("LDAP auth mode must be direct_bind or search_bind.")

        config.auth.enabled = auth_enabled == "on"
        config.auth.allow_local_fallback = allow_local_fallback == "on"
        config.auth.session_max_age_seconds = max(300, min(604_800, int(session_max_age_seconds)))

        config.auth.ldap.enabled = ldap_enabled == "on"
        config.auth.ldap.server_uri = validated_uri
        config.auth.ldap.use_ssl = use_ssl == "on"
        config.auth.ldap.start_tls = start_tls == "on"
        config.auth.ldap.auth_mode = clean_mode
        config.auth.ldap.base_dn = base_dn.strip()
        config.auth.ldap.user_dn_template = user_dn_template.strip()
        config.auth.ldap.bind_dn = bind_dn.strip()
        config.auth.ldap.bind_password_env = bind_password_env.strip() or "LDAP_BIND_PASSWORD"
        config.auth.ldap.user_search_filter = user_search_filter.strip()
        config.auth.ldap.allowed_group_dn = allowed_group_dn.strip()
        config.auth.ldap.timeout_seconds = max(2, min(60, int(timeout_seconds)))

        save_config_to_yaml(config)
        get_logger().info(
            "LDAP/Auth settings updated by '%s' (ldap_enabled=%s, server=%s).",
            user.username,
            config.auth.ldap.enabled,
            config.auth.ldap.server_uri,
        )
        return RedirectResponse(
            url="/config?section=security&notice=" + quote_plus("Security, Authentication & LDAP settings updated."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=security&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/ldap/test")
async def test_ldap_endpoint(request: Request, csrf_token: str = Form(...)) -> RedirectResponse:
    """Test reachability of the configured LDAP directory server."""
    _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    ok, message = test_ldap_connection(config)
    param = "notice" if ok else "error"
    return RedirectResponse(
        url=f"/config?section=security&{param}={quote_plus(message)}",
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.post("/config/database")
async def switch_database_endpoint(
    request: Request,
    csrf_token: str = Form(...),
    engine: str = Form("sqlite"),
    sqlite_path: str = Form("data/pipeline_audit.db"),
    host: str = Form("127.0.0.1"),
    port: int = Form(5432),
    name: str = Form("pipeline_audit"),
    user_name: str = Form("foxpipe"),
    password_env: str = Form("RUNNER_DB_PASSWORD"),
    ssl_mode: str = Form("prefer"),
    connect_timeout_seconds: int = Form(10),
    action: str = Form("switch"),
) -> RedirectResponse:
    """Test connection or switch the active audit database vendor (SQLite default, PostgreSQL, or MariaDB)."""
    user = _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    repository = request.app.state.repository

    try:
        validated = validate_database_vendor_config(
            engine=engine,
            host=host,
            port=port,
            name=name,
            user=user_name,
            password_env=password_env,
            ssl_mode=ssl_mode,
            connect_timeout_seconds=connect_timeout_seconds,
        )
        chosen_engine = validated["engine"]
        clean_sqlite_rel = config.database.sqlite_path
        if chosen_engine == "sqlite":
            resolved_path = config.validate_database_path(sqlite_path)
            clean_sqlite_rel = (
                str(resolved_path.relative_to(PROJECT_ROOT))
                if resolved_path.is_relative_to(PROJECT_ROOT)
                else str(resolved_path)
            )

        candidate_db = DatabaseConfig(
            engine=chosen_engine,
            sqlite_path=clean_sqlite_rel,
            allowed_dir=config.database.allowed_dir,
            wal_mode=config.database.wal_mode,
            host=validated["host"],
            port=validated["port"],
            name=validated["name"],
            user=validated["user"],
            password_env=validated["password_env"],
            ssl_mode=validated["ssl_mode"],
            connect_timeout_seconds=validated["connect_timeout_seconds"],
        )
        candidate_cfg = AppConfig(
            config_path=config.config_path,
            server=config.server,
            webhook=config.webhook,
            ssh=config.ssh,
            pipeline=config.pipeline,
            database=candidate_db,
            logging=config.logging,
            auth=config.auth,
            branding=config.branding,
        )

        if action.strip().lower() == "test":
            ok, msg = test_database_connection(candidate_cfg)
            param = "notice" if ok else "error"
            return RedirectResponse(
                url=f"/config?section=storage&{param}={quote_plus(msg)}",
                status_code=status.HTTP_303_SEE_OTHER,
            )

        if chosen_engine == "sqlite" and isinstance(repository, SQLiteAuditRepository):
            resolved_path = config.validate_database_path(sqlite_path)
            repository.switch_database(resolved_path)
            new_repo = repository
        else:
            new_repo = create_repository(candidate_cfg)

        config.database = candidate_db
        request.app.state.repository = new_repo
        worker = getattr(request.app.state, "worker", None)
        if worker is not None:
            worker.set_repository(new_repo)

        save_config_to_yaml(config)
        target_desc = (
            clean_sqlite_rel
            if chosen_engine == "sqlite"
            else f"{chosen_engine}://{candidate_db.user}@{candidate_db.host}:{candidate_db.port}/{candidate_db.name}"
        )
        get_logger().info(
            "Active audit database switched to engine='%s' (%s) by '%s'.",
            chosen_engine,
            target_desc,
            user.username,
        )
        return RedirectResponse(
            url=f"/config?section=storage&notice={quote_plus(f'Active audit database switched to {chosen_engine} ({target_desc}).')}",
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url=f"/config?section=storage&error={quote_plus(str(exc))}",
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.post("/config/ssh-key")
async def generate_ssh_key_endpoint(request: Request, csrf_token: str = Form(...)) -> RedirectResponse:
    """Generate an Ed25519 SSH deploy key at the configured ssh.private_key_path."""
    _require_global_admin_post(request, csrf_token)
    config = request.app.state.config
    try:
        generate_ssh_keypair(config)
        return RedirectResponse(
            url="/config?section=ssh&notice=" + quote_plus("Ed25519 SSH deploy key generated successfully."),
            status_code=status.HTTP_303_SEE_OTHER,
        )
    except Exception as exc:
        return RedirectResponse(
            url="/config?section=ssh&error=" + quote_plus(str(exc)),
            status_code=status.HTTP_303_SEE_OTHER,
        )


@router.get("/logs", response_class=HTMLResponse)
async def logs_view(
    request: Request,
    level: str = "ALL",
    limit: int = 200,
) -> Response:
    """Render friendly foxpipe logfile entries."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    log_path = config.resolve_path(config.logging.log_file)
    safe_limit = max(25, min(limit, 500))
    entries = read_recent_log_lines(log_path, limit=safe_limit, level_filter=level)
    db_info = repository.get_database_info()

    return templates.TemplateResponse(
        request,
        "logs.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "logs",
            "page_title": "Audit Logs",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Audit Logs", "href": "/logs"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "log_entries": entries,
            "log_file_path": str(log_path),
            "level_filter": level.upper(),
            "limit": safe_limit,
            "db_info": db_info,
            **_get_shell_activity_context(request),
        },
    )


def _extract_git_host(git_url: str) -> str:
    cleaned = (git_url or "").strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        rest = cleaned.split("://", 1)[1].split("/", 1)[0]
        return rest.rsplit("@", 1)[-1].split(":", 1)[0].lower()
    if "@" in cleaned and ":" in cleaned:
        return cleaned.split("@", 1)[1].split(":", 1)[0].lower()
    return ""


@router.get("/webhooks/debugger", response_class=HTMLResponse)
async def webhook_debugger_view(
    request: Request,
    execution_id: str = "",
    event: str = "all",
    q: str = "",
    repo_id: str = "",
) -> Response:
    """Render the Webhook Debugger inspecting raw GitLab JSON payloads and config diagnostics."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    global_admin = is_global_admin(auth_check, config, repository)
    allowed_ids = get_allowed_repository_ids(auth_check, config, repository)
    clean_repo_id = repo_id.strip()
    if clean_repo_id and allowed_ids is not None and clean_repo_id not in allowed_ids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to repository.")

    managed_repos = repository.list_managed_repositories(
        username_filter=None if global_admin else auth_check.username
    )
    default_repo = next((r for r in managed_repos if r.is_default and r.is_active), None)
    executions = repository.list_executions(
        event_kind=event,
        search=q,
        limit=50,
        offset=0,
        repository_id=clean_repo_id,
        allowed_repository_ids=allowed_ids,
    )

    selected_record = None
    missing_requested_id = ""
    if execution_id.strip():
        cand = repository.get_execution(execution_id.strip())
        if cand is None:
            missing_requested_id = execution_id.strip()
        elif not can_access_execution(auth_check, cand.repository_id, config, repository):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")
        else:
            selected_record = cand
    if selected_record is None and executions:
        selected_record = executions[0]

    raw_payload_pretty = "{}"
    raw_payload_compact = "{}"
    payload_bytes = 2
    payload_lines = 1
    captured_headers: dict[str, str] = {}
    diagnostics: dict[str, object] = {}

    if selected_record is not None:
        payload_obj = selected_record.raw_payload if isinstance(selected_record.raw_payload, dict) else {}
        raw_payload_pretty = json.dumps(payload_obj, indent=2, ensure_ascii=False)
        raw_payload_compact = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
        payload_bytes = len(raw_payload_compact.encode("utf-8"))
        payload_lines = raw_payload_pretty.count("\n") + 1

        snapshot = selected_record.config_snapshot if isinstance(selected_record.config_snapshot, dict) else {}
        raw_headers = snapshot.get("headers") if isinstance(snapshot.get("headers"), dict) else {}
        captured_headers = {str(k): str(v) for k, v in raw_headers.items()}

        allowed_events = config.webhook.allowed_events
        allowed_lower = {e.lower() for e in allowed_events}
        ev_candidates = {
            selected_record.event_name.lower(),
            selected_record.object_kind.lower(),
        }
        if not allowed_events:
            event_status = ("allowed", "All webhook events permitted (allowed_events is empty)")
        elif ev_candidates & allowed_lower:
            event_status = ("allowed", f"Matched allowed_events ({selected_record.event_name})")
        else:
            event_status = ("mismatch", f"'{selected_record.event_name}' is not in current allowed_events")

        remote_host = _extract_git_host(selected_record.git_ssh_url)
        allowed_hosts = config.webhook.allowed_repo_hosts
        if not allowed_hosts:
            host_status = ("allowed", "All repository hosts permitted")
        elif remote_host and remote_host in {h.lower() for h in allowed_hosts}:
            host_status = ("allowed", f"Host '{remote_host}' matches allowed_repo_hosts")
        else:
            host_status = ("mismatch", f"Host '{remote_host or 'unknown'}' not in allowed_repo_hosts")

        diagnostics = {
            "event_status": event_status[0],
            "event_detail": event_status[1],
            "host_status": host_status[0],
            "host_detail": host_status[1],
            "remote_host": remote_host,
            "variable_count": len(selected_record.variables),
            "top_level_keys": sorted(payload_obj.keys()),
        }

    db_info = repository.get_database_info()

    return templates.TemplateResponse(
        request,
        "webhook_debugger.html",
        {
            "current_user": auth_check,
            "csrf_token": create_csrf_token(auth_check.username),
            "active_nav": "debugger",
            "page_title": "Webhook Debugger",
            "breadcrumbs": [
                {"label": config.branding.brand_name, "href": "/"},
                {"label": "Webhook Debugger", "href": "/webhooks/debugger"},
            ],
            "app_title": config.server.app_title,
            "branding": config.branding,
            "auth_enabled": config.auth.enabled,
            "executions": executions,
            "managed_repos": managed_repos,
            "default_repo_id": default_repo.id if default_repo else "",
            "selected_repo_id": clean_repo_id,
            "selected_record": selected_record,
            "missing_requested_id": missing_requested_id,
            "raw_payload_pretty": raw_payload_pretty,
            "raw_payload_compact": raw_payload_compact,
            "payload_bytes": payload_bytes,
            "payload_lines": payload_lines,
            "captured_headers": captured_headers,
            "diagnostics": diagnostics,
            "event_filter": event.lower(),
            "search_query": q,
            "local_simulator_enabled": config.webhook.enable_local_simulator,
            "listen_webhooks": config.webhook.listen_webhooks,
            "listen_local_hooks": config.webhook.listen_local_hooks,
            "listener_mode": listener_mode_from_flags(
                config.webhook.listen_webhooks, config.webhook.listen_local_hooks
            ),
            "listener_label": describe_listener_mode(
                config.webhook.listen_webhooks, config.webhook.listen_local_hooks
            ),
            "db_info": db_info,
            **_get_shell_activity_context(request, auth_check),
        },
    )


@router.get("/webhooks/debugger/{execution_id}/payload.json")
async def download_webhook_payload_json(request: Request, execution_id: str) -> Response:
    """Download the captured raw GitLab JSON payload for a webhook execution."""
    auth_check = _require_user(request)
    if isinstance(auth_check, RedirectResponse):
        return auth_check

    config = request.app.state.config
    repository = request.app.state.repository
    record = repository.get_execution(execution_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution record not found.")
    if not can_access_execution(auth_check, record.repository_id, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    safe_id = re.sub(r"[^A-Za-z0-9._-]", "_", record.id)
    payload_obj = record.raw_payload if isinstance(record.raw_payload, dict) else {}
    return PlainTextResponse(
        content=json.dumps(payload_obj, indent=2, ensure_ascii=False) + "\n",
        media_type="application/json; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="webhook-{safe_id}.json"',
            "Cache-Control": "no-store",
        },
    )
