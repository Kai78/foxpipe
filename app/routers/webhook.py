"""GitLab Webhook receiver and JSON audit API endpoints."""

from __future__ import annotations

import hmac
import uuid
from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.auth import (
    AuthenticatedUser,
    can_access_execution,
    get_allowed_repository_ids,
    get_session_user,
    has_repository_role,
    is_global_admin,
    verify_csrf_token,
    verify_same_origin,
)
from app.config import (
    AppConfig,
    apply_repository_config,
    restore_execution_config,
    snapshot_execution_config,
)
from app.git_service import browse_repository
from app.local_hooks import (
    build_local_hook_webhook_payload,
    find_managed_repository_for_local_hook,
)
from app.local_simulator import build_simulated_webhook_payload, ensure_sample_bare_repository
from app.logging_config import get_logger
from app.models import ExecutionRecord, ExecutionStatus, ManagedRepository
from app.webhook_parser import parse_gitlab_webhook, synthesize_payload_from_record
from app.worker import StepActionError

router = APIRouter(tags=["webhooks"])


def _require_api_session(request: Request) -> AuthenticatedUser:
    user = get_session_user(request, request.app.state.config)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return user


def _verify_gitlab_token(request: Request, expected_token: str) -> None:
    """Verify X-Gitlab-Token using constant-time comparison when configured."""
    if not expected_token:
        return
    provided = request.headers.get("X-Gitlab-Token", "")
    if not provided or not hmac.compare_digest(provided, expected_token):
        get_logger().warning("Rejected webhook request due to invalid or missing X-Gitlab-Token.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid X-Gitlab-Token header.",
        )


def _verify_local_hook_token(request: Request, expected_token: str) -> None:
    """Verify X-Foxpipe-Hook-Token or X-Gitlab-Token using constant-time comparison when configured."""
    if not expected_token:
        return
    provided = request.headers.get("X-Foxpipe-Hook-Token") or request.headers.get("X-Gitlab-Token", "")
    if not provided or not hmac.compare_digest(provided, expected_token):
        get_logger().warning("Rejected local hook request due to invalid or missing hook token.")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid hook token header.",
        )


def _build_and_enqueue_execution(
    request: Request,
    payload: dict[str, Any],
    headers: dict[str, str],
    effective_config: AppConfig,
    config_snapshot: dict[str, Any],
    rerun_of_id: str = "",
    repository_id: str = "",
) -> tuple[ExecutionRecord, dict[str, str]]:
    """Create ExecutionRecord from parsed webhook context and submit to background worker."""
    repository = request.app.state.repository
    worker = request.app.state.worker

    context = parse_gitlab_webhook(payload, headers)
    execution_id = f"exec-{uuid.uuid4().hex[:10]}"
    env_vars = context.to_env_vars(execution_id)
    lower_headers = {k.lower(): str(v) for k, v in headers.items()}
    trigger_source = lower_headers.get("x-foxpipe-trigger-source") or str(payload.get("trigger_source") or "webhook")
    env_vars["FOXPIPE_TRIGGER_SOURCE"] = trigger_source
    local_hook_type = lower_headers.get("x-foxpipe-local-hook-type") or str(payload.get("local_hook_type") or "")
    if local_hook_type:
        env_vars["FOXPIPE_LOCAL_HOOK_TYPE"] = local_hook_type
    if rerun_of_id:
        env_vars["PIPELINE_RERUN_OF"] = rerun_of_id
    if repository_id:
        env_vars["FOXPIPE_REPOSITORY_ID"] = repository_id

    record = ExecutionRecord(
        id=execution_id,
        status=ExecutionStatus.QUEUED,
        event_name=context.x_gitlab_event or context.event_name,
        object_kind=context.object_kind,
        project_name=context.project_name,
        project_namespace=context.project_path_with_namespace,
        git_ssh_url=context.git_ssh_url or context.git_http_url,
        branch_name=context.branch_name,
        tag_name=context.tag_name,
        commit_sha=context.checkout_sha or context.after_sha,
        commit_title=context.commit_title,
        commit_message=context.commit_message,
        triggered_by_name=context.triggered_by_name,
        triggered_by_username=context.triggered_by_username,
        triggered_by_email=context.triggered_by_email,
        mr_iid=context.mr_iid,
        mr_title=context.mr_title,
        mr_source_branch=context.mr_source_branch,
        mr_target_branch=context.mr_target_branch,
        changed_files=[
            {
                "path": f.path,
                "change_type": f.change_type.value,
                "commit_id": f.commit_id,
                "previous_path": f.previous_path,
            }
            for f in context.changed_files
        ],
        commits=[asdict(c) for c in context.commits],
        variables=env_vars,
        steps=[],
        pipeline_config_source="",
        temp_workspace_path="",
        cleanup_verified=False,
        clone_duration_ms=0,
        total_duration_ms=0,
        error_message="",
        raw_payload=payload,
        created_at=ExecutionRecord.utc_now_iso(),
        config_snapshot=config_snapshot,
        rerun_of_id=rerun_of_id,
        repository_id=repository_id,
    )

    repository.create_execution(record)
    worker.submit(record, context, config_override=effective_config)
    return record, env_vars


def _enqueue_webhook(
    request: Request,
    payload: dict[str, Any],
    headers: dict[str, str],
    managed_repo: ManagedRepository | None = None,
) -> tuple[ExecutionRecord, dict[str, str]]:
    """Parse webhook payload, verify allowed events, apply repo config, and enqueue background job."""
    config = request.app.state.config
    repository = request.app.state.repository
    context = parse_gitlab_webhook(payload, headers)

    if managed_repo is None:
        managed_repo = repository.find_managed_repository_for_webhook(
            context.project_path_with_namespace,
            context.git_ssh_url or context.git_http_url,
        )
        if managed_repo is None and not (context.git_ssh_url or context.git_http_url):
            managed_repo = repository.get_default_managed_repository()
            if managed_repo is not None:
                project_block = payload.get("project") if isinstance(payload.get("project"), dict) else {}
                project_block = dict(project_block)
                project_block["git_ssh_url"] = managed_repo.git_url
                project_block["git_http_url"] = managed_repo.git_url
                project_block.setdefault("name", managed_repo.name)
                project_block.setdefault("path_with_namespace", managed_repo.namespace or managed_repo.slug)
                project_block.setdefault("default_branch", managed_repo.default_branch)
                payload = dict(payload)
                payload["project"] = project_block
                context = parse_gitlab_webhook(payload, headers)

    effective_config = apply_repository_config(config, managed_repo)
    repo_id = managed_repo.id if managed_repo is not None else ""

    lower_headers = {k.lower(): str(v) for k, v in headers.items()}
    trigger_source = lower_headers.get("x-foxpipe-trigger-source", "webhook")
    if trigger_source == "webhook" and not effective_config.webhook.listen_webhooks:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="HTTP webhook listener is disabled for this repository or global configuration.",
        )
    if trigger_source == "local_hook" and not effective_config.webhook.listen_local_hooks:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local hook listener is disabled for this repository or global configuration.",
        )

    if effective_config.webhook.allowed_events:
        allowed_lower = {e.lower() for e in effective_config.webhook.allowed_events}
        event_candidates = {
            context.x_gitlab_event.lower(),
            context.event_name.lower(),
            context.object_kind.lower(),
        }
        if not (event_candidates & allowed_lower) and context.x_gitlab_event.lower() not in allowed_lower:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Event '{context.x_gitlab_event}' is not permitted by webhook.allowed_events.",
            )

    config_snapshot = snapshot_execution_config(effective_config, headers)
    return _build_and_enqueue_execution(
        request=request,
        payload=payload,
        headers=headers,
        effective_config=effective_config,
        config_snapshot=config_snapshot,
        repository_id=repo_id,
    )


def rerun_execution_by_id(
    request: Request,
    execution_id: str,
    requested_by: str = "operator",
) -> ExecutionRecord:
    """Trigger a new background execution using the original build's exact config & payload."""
    config = request.app.state.config
    repository = request.app.state.repository

    original = repository.get_execution(execution_id)
    if not original:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Original execution record not found.")

    snapshot = dict(original.config_snapshot) if original.config_snapshot else {}
    effective_config = restore_execution_config(config, snapshot)
    raw_headers = snapshot.get("headers") if isinstance(snapshot.get("headers"), dict) else {}
    headers = dict(raw_headers) if raw_headers else {"X-Gitlab-Event": original.event_name}
    payload = original.raw_payload if original.raw_payload else synthesize_payload_from_record(original)
    if not snapshot:
        snapshot = snapshot_execution_config(effective_config, headers)

    new_record, _ = _build_and_enqueue_execution(
        request=request,
        payload=payload,
        headers=headers,
        effective_config=effective_config,
        config_snapshot=snapshot,
        rerun_of_id=original.id,
        repository_id=original.repository_id,
    )
    get_logger().info(
        "[%s] Re-run queued from original build '%s' by '%s' using captured build configuration.",
        new_record.id,
        original.id,
        requested_by,
    )
    return new_record


def _build_repo_trigger_payload(
    repo: ManagedRepository,
    config: AppConfig,
    event_type: str,
    branch_or_ref: str = "",
) -> tuple[dict[str, str], dict[str, Any]]:
    """Build a webhook payload targeting a specific managed repository."""
    if repo.git_url.strip().endswith("demo-service.git") and not branch_or_ref:
        repo_info = ensure_sample_bare_repository()
        headers, payload = build_simulated_webhook_payload(event_type, repo_info)
        payload["project"]["name"] = repo.name
        payload["project"]["path_with_namespace"] = repo.namespace or repo.name
        payload["project"]["git_ssh_url"] = repo.git_url
        payload["project"]["git_http_url"] = repo.git_url
        payload["project"]["default_branch"] = repo.default_branch or "main"
        return headers, payload

    target_ref = branch_or_ref.strip() or repo.default_branch or "main"
    commit_sha = ""
    commit_title = "Manual repository pipeline run"
    author_name = "Local Operator"
    try:
        tree_data = browse_repository(repo, config, ref=target_ref, subpath="")
        commit_info = tree_data.get("active_commit") or {}
        commit_sha = str(commit_info.get("sha") or "")
        commit_title = str(commit_info.get("subject") or commit_title)
        author_name = str(commit_info.get("author") or author_name)
        target_ref = str(tree_data.get("active_ref") or target_ref)
    except Exception:
        pass

    is_tag = event_type == "tag_push"
    git_ref = f"refs/tags/{target_ref}" if is_tag else f"refs/heads/{target_ref}"
    headers = {"X-Gitlab-Event": "Tag Push Hook" if is_tag else "Push Hook"}
    payload = {
        "object_kind": "tag_push" if is_tag else "push",
        "event_name": "tag_push" if is_tag else "push",
        "before": "0" * 40,
        "after": commit_sha,
        "ref": git_ref,
        "checkout_sha": commit_sha,
        "user_name": author_name,
        "user_username": "operator",
        "user_email": "operator@example.local",
        "project": {
            "name": repo.name,
            "path_with_namespace": repo.namespace or repo.name,
            "git_ssh_url": repo.git_url,
            "git_http_url": repo.git_url,
            "default_branch": repo.default_branch or "main",
        },
        "commits": (
            [
                {
                    "id": commit_sha,
                    "message": commit_title,
                    "title": commit_title,
                    "timestamp": ExecutionRecord.utc_now_iso(),
                    "author": {"name": author_name, "email": "operator@example.local"},
                    "added": [],
                    "modified": [],
                    "removed": [],
                }
            ]
            if commit_sha
            else []
        ),
        "total_commits_count": 1 if commit_sha else 0,
    }
    return headers, payload


@router.post("/webhook/gitlab", status_code=status.HTTP_202_ACCEPTED)
@router.post("/api/webhook/gitlab", status_code=status.HTTP_202_ACCEPTED)
async def receive_gitlab_webhook(request: Request) -> JSONResponse:
    """Receive GitLab push, tag, commit, or merge-request webhook and return 202 immediately."""
    config = request.app.state.config
    _verify_gitlab_token(request, config.webhook.secret_token)

    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON webhook payload.") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Webhook payload must be a JSON object.")

    headers = {k: v for k, v in request.headers.items()}
    headers["X-Foxpipe-Trigger-Source"] = "webhook"
    record, _ = _enqueue_webhook(request, payload, headers)
    worker = getattr(request.app.state, "worker", None)
    queue_snap = worker.get_queue_snapshot() if worker is not None else {"active_count": 0, "queued_count": 0}
    queue_pos = worker.get_queue_position(record.id) if worker is not None else None

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "accepted": True,
            "execution_id": record.id,
            "repository_id": record.repository_id,
            "trigger_source": "webhook",
            "status": record.status.value,
            "event": record.event_name,
            "project": record.project_namespace,
            "branch": record.branch_name,
            "tag": record.tag_name,
            "queue_position": queue_pos,
            "queued_count": queue_snap.get("queued_count", 0),
            "active_count": queue_snap.get("active_count", 0),
            "message": "Webhook accepted; repository clone and pipeline execution queued in background.",
        },
    )


@router.post("/webhook/gitlab/{repo_slug}", status_code=status.HTTP_202_ACCEPTED)
@router.post("/api/webhook/gitlab/{repo_slug}", status_code=status.HTTP_202_ACCEPTED)
async def receive_repo_gitlab_webhook(request: Request, repo_slug: str) -> JSONResponse:
    """Receive GitLab webhook scoped to a dedicated managed repository slug with its own secret/config."""
    repository = request.app.state.repository
    managed_repo = repository.get_managed_repository_by_slug(repo_slug)
    if managed_repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Repository '{repo_slug}' not found.")
    if not managed_repo.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Repository '{repo_slug}' is disabled.")

    _verify_gitlab_token(request, managed_repo.webhook_secret)
    effective_config = apply_repository_config(request.app.state.config, managed_repo)
    if not effective_config.webhook.listen_webhooks:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"HTTP webhook listener is disabled for repository '{managed_repo.slug}'.",
        )

    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON webhook payload.") from exc

    if not isinstance(payload, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Webhook payload must be a JSON object.")

    # Ensure repository URL/namespace fallback if webhook sender sent minimal project block
    project_block = payload.get("project") if isinstance(payload.get("project"), dict) else {}
    if not project_block.get("git_ssh_url") and not project_block.get("git_http_url"):
        project_block = dict(project_block)
        project_block["git_ssh_url"] = managed_repo.git_url
        project_block["git_http_url"] = managed_repo.git_url
        project_block.setdefault("name", managed_repo.name)
        project_block.setdefault("path_with_namespace", managed_repo.namespace or managed_repo.name)
        project_block.setdefault("default_branch", managed_repo.default_branch)
        payload = dict(payload)
        payload["project"] = project_block

    headers = {k: v for k, v in request.headers.items()}
    headers["X-Foxpipe-Trigger-Source"] = "webhook"
    record, _ = _enqueue_webhook(request, payload, headers, managed_repo=managed_repo)
    worker = getattr(request.app.state, "worker", None)
    queue_snap = worker.get_queue_snapshot() if worker is not None else {"active_count": 0, "queued_count": 0}
    queue_pos = worker.get_queue_position(record.id) if worker is not None else None

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "accepted": True,
            "execution_id": record.id,
            "repository_id": managed_repo.id,
            "repository_slug": managed_repo.slug,
            "trigger_source": "webhook",
            "status": record.status.value,
            "event": record.event_name,
            "project": record.project_namespace,
            "branch": record.branch_name,
            "tag": record.tag_name,
            "queue_position": queue_pos,
            "queued_count": queue_snap.get("queued_count", 0),
            "active_count": queue_snap.get("active_count", 0),
            "message": f"Repository webhook accepted for '{managed_repo.slug}'.",
        },
    )


async def _handle_local_hook_request(request: Request, repo_slug: str = "") -> JSONResponse:
    """Common handler for global and per-repository local Git hook notifications."""
    config = request.app.state.config
    repository = request.app.state.repository

    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON local hook payload.") from exc

    if not isinstance(body, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Local hook payload must be a JSON object.")

    project_raw = body.get("project") if isinstance(body.get("project"), dict) else {}
    target_slug = repo_slug.strip() or str(body.get("repo_slug") or "").strip()
    if target_slug:
        managed_repo = repository.get_managed_repository_by_slug(target_slug)
        if managed_repo is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Repository '{target_slug}' not found.")
    else:
        raw_repo_path = str(body.get("repo_path") or project_raw.get("git_ssh_url") or project_raw.get("git_http_url") or "")
        raw_ns = str(body.get("namespace") or project_raw.get("path_with_namespace") or "")
        managed_repo = find_managed_repository_for_local_hook(
            repository,
            repo_slug=target_slug,
            repo_path=raw_repo_path,
            namespace=raw_ns,
        )
        if managed_repo is None and not raw_repo_path.strip() and not raw_ns.strip():
            managed_repo = repository.get_default_managed_repository()

    if managed_repo is None:
        if not config.webhook.listen_local_hooks:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Local hook listener is disabled by configuration.",
            )
        _verify_local_hook_token(request, config.webhook.secret_token)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active managed repository matched this local hook target.",
        )

    if not managed_repo.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Repository '{managed_repo.slug}' is disabled.",
        )

    effective_config = apply_repository_config(config, managed_repo)
    _verify_local_hook_token(request, effective_config.webhook.secret_token)

    if not effective_config.webhook.listen_local_hooks:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Local hook listener is disabled for repository '{managed_repo.slug}'.",
        )

    try:
        headers, payload = build_local_hook_webhook_payload(managed_repo, effective_config, body)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    record, _ = _enqueue_webhook(request, payload, headers, managed_repo=managed_repo)
    worker = getattr(request.app.state, "worker", None)
    queue_snap = worker.get_queue_snapshot() if worker is not None else {"active_count": 0, "queued_count": 0}
    queue_pos = worker.get_queue_position(record.id) if worker is not None else None

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "accepted": True,
            "execution_id": record.id,
            "repository_id": managed_repo.id,
            "repository_slug": managed_repo.slug,
            "trigger_source": "local_hook",
            "local_hook_type": headers.get("X-Foxpipe-Local-Hook-Type", "post-receive"),
            "status": record.status.value,
            "event": record.event_name,
            "project": record.project_namespace,
            "branch": record.branch_name,
            "tag": record.tag_name,
            "queue_position": queue_pos,
            "queued_count": queue_snap.get("queued_count", 0),
            "active_count": queue_snap.get("active_count", 0),
            "message": f"Local Git hook accepted for '{managed_repo.slug}'.",
        },
    )


@router.post("/hooks/local", status_code=status.HTTP_202_ACCEPTED)
@router.post("/api/hooks/local", status_code=status.HTTP_202_ACCEPTED)
async def receive_global_local_hook(request: Request) -> JSONResponse:
    """Receive a local Git hook event matching an active managed repository."""
    return await _handle_local_hook_request(request, repo_slug="")


@router.post("/hooks/local/{repo_slug}", status_code=status.HTTP_202_ACCEPTED)
@router.post("/api/hooks/local/{repo_slug}", status_code=status.HTTP_202_ACCEPTED)
async def receive_repo_local_hook(request: Request, repo_slug: str) -> JSONResponse:
    """Receive a local Git hook event scoped to a dedicated managed repository slug."""
    return await _handle_local_hook_request(request, repo_slug=repo_slug)


@router.post("/api/webhook/simulate", status_code=status.HTTP_202_ACCEPTED)
async def simulate_local_webhook(request: Request) -> JSONResponse:
    """Trigger a real end-to-end pipeline run using a local bare Git repository (when enabled)."""
    user = _require_api_session(request)
    verify_same_origin(request)
    config = request.app.state.config
    repository = request.app.state.repository
    if not config.webhook.enable_local_simulator:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Local webhook simulator is disabled in config.yaml.",
        )

    body: dict[str, Any] = {}
    try:
        parsed = await request.json()
        if isinstance(parsed, dict):
            body = parsed
    except Exception:
        pass

    event_type = str(body.get("event_type", "push")).strip().lower()
    if event_type not in {"push", "tag_push", "merge_request"}:
        event_type = "push"

    repo_id = str(body.get("repository_id", "")).strip()
    managed_repo: ManagedRepository | None = None
    if repo_id:
        managed_repo = repository.get_managed_repository(repo_id)
        if managed_repo is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
        if not has_repository_role(user, managed_repo.id, "operator", config, repository):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient repository permissions.")
        branch_ref = str(body.get("ref", "")).strip()
        headers, payload = _build_repo_trigger_payload(managed_repo, config, event_type, branch_ref)
    else:
        default_repo = repository.get_default_managed_repository(
            username_filter=None if is_global_admin(user, config, repository) else user.username
        )
        if default_repo is not None and has_repository_role(user, default_repo.id, "operator", config, repository):
            managed_repo = default_repo
            branch_ref = str(body.get("ref", "")).strip()
            headers, payload = _build_repo_trigger_payload(managed_repo, config, event_type, branch_ref)
        else:
            repo_info = ensure_sample_bare_repository()
            headers, payload = build_simulated_webhook_payload(event_type, repo_info)

    headers["X-Foxpipe-Trigger-Source"] = "simulator"
    record, _ = _enqueue_webhook(request, payload, headers, managed_repo=managed_repo)
    worker = getattr(request.app.state, "worker", None)
    queue_snap = worker.get_queue_snapshot() if worker is not None else {"active_count": 0, "queued_count": 0}
    queue_pos = worker.get_queue_position(record.id) if worker is not None else None

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "accepted": True,
            "execution_id": record.id,
            "repository_id": record.repository_id,
            "status": record.status.value,
            "event": record.event_name,
            "queue_position": queue_pos,
            "queued_count": queue_snap.get("queued_count", 0),
            "active_count": queue_snap.get("active_count", 0),
            "redirect_url": f"/executions/{record.id}",
        },
    )


@router.get("/api/executions")
async def api_list_executions(
    request: Request,
    status_filter: str = "all",
    event: str = "all",
    q: str = "",
    repository_id: str = "",
    limit: int = 50,
) -> dict[str, Any]:
    """JSON endpoint for execution history and summary metrics."""
    user = _require_api_session(request)
    config = request.app.state.config
    repository = request.app.state.repository
    allowed_ids = get_allowed_repository_ids(user, config, repository)
    if repository_id.strip() and allowed_ids is not None and repository_id.strip() not in allowed_ids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to repository.")

    safe_limit = max(1, min(limit, 200))
    records = repository.list_executions(
        status=status_filter,
        event_kind=event,
        search=q,
        limit=safe_limit,
        repository_id=repository_id.strip(),
        allowed_repository_ids=allowed_ids,
    )
    stats = repository.get_summary_stats(
        repository_id=repository_id.strip(),
        allowed_repository_ids=allowed_ids,
    )
    return {
        "stats": stats,
        "executions": [
            {
                "id": r.id,
                "repository_id": r.repository_id,
                "status": r.status.value,
                "event_name": r.event_name,
                "object_kind": r.object_kind,
                "project_name": r.project_name,
                "project_namespace": r.project_namespace,
                "branch_name": r.branch_name,
                "tag_name": r.tag_name,
                "commit_sha": r.commit_sha,
                "commit_title": r.commit_title,
                "triggered_by_name": r.triggered_by_name,
                "triggered_by_username": r.triggered_by_username,
                "changed_files_count": len(r.changed_files),
                "total_duration_ms": r.total_duration_ms,
                "cleanup_verified": r.cleanup_verified,
                "created_at": r.created_at,
            }
            for r in records
        ],
    }


@router.get("/api/executions/{execution_id}")
async def api_get_execution(request: Request, execution_id: str) -> dict[str, Any]:
    """JSON endpoint returning full audit details for one pipeline execution."""
    user = _require_api_session(request)
    config = request.app.state.config
    repository = request.app.state.repository
    record = repository.get_execution(execution_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution not found.")
    if not can_access_execution(user, record.repository_id, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied to execution.")
    return {
        "id": record.id,
        "repository_id": record.repository_id,
        "status": record.status.value,
        "event_name": record.event_name,
        "object_kind": record.object_kind,
        "project_name": record.project_name,
        "project_namespace": record.project_namespace,
        "branch_name": record.branch_name,
        "tag_name": record.tag_name,
        "commit_sha": record.commit_sha,
        "commit_title": record.commit_title,
        "commit_message": record.commit_message,
        "triggered_by_name": record.triggered_by_name,
        "triggered_by_username": record.triggered_by_username,
        "triggered_by_email": record.triggered_by_email,
        "mr_iid": record.mr_iid,
        "mr_title": record.mr_title,
        "mr_source_branch": record.mr_source_branch,
        "mr_target_branch": record.mr_target_branch,
        "changed_files": record.changed_files,
        "commits": record.commits,
        "variables": record.variables,
        "steps": record.steps,
        "pipeline_config_source": record.pipeline_config_source,
        "pipeline_commands": (
            record.config_snapshot.get("pipeline_commands", [])
            if isinstance(record.config_snapshot, dict)
            else []
        ),
        "cleanup_verified": record.cleanup_verified,
        "clone_duration_ms": record.clone_duration_ms,
        "total_duration_ms": record.total_duration_ms,
        "error_message": record.error_message,
        "created_at": record.created_at,
        "started_at": record.started_at,
        "finished_at": record.finished_at,
    }


@router.post("/api/executions/{execution_id}/rerun", status_code=status.HTTP_202_ACCEPTED)
async def api_rerun_execution(request: Request, execution_id: str) -> JSONResponse:
    """Re-run a historical pipeline execution with its exact original configuration."""
    user = _require_api_session(request)
    verify_same_origin(request)
    config = request.app.state.config
    repository = request.app.state.repository
    orig = repository.get_execution(execution_id)
    if orig and orig.repository_id and not has_repository_role(user, orig.repository_id, "operator", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient repository permissions.")
    elif orig and not orig.repository_id and not can_access_execution(user, "", config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    new_record = rerun_execution_by_id(request, execution_id, requested_by=user.username)
    worker = getattr(request.app.state, "worker", None)
    queue_snap = worker.get_queue_snapshot() if worker is not None else {"active_count": 0, "queued_count": 0}
    queue_pos = worker.get_queue_position(new_record.id) if worker is not None else None
    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "accepted": True,
            "execution_id": new_record.id,
            "rerun_of_id": new_record.rerun_of_id,
            "repository_id": new_record.repository_id,
            "status": new_record.status.value,
            "queue_position": queue_pos,
            "queued_count": queue_snap.get("queued_count", 0),
            "active_count": queue_snap.get("active_count", 0),
            "redirect_url": f"/executions/{new_record.id}",
        },
    )


@router.post("/api/executions/{execution_id}/steps/{step_index}/action")
async def api_execution_step_action(
    request: Request,
    execution_id: str,
    step_index: int,
) -> JSONResponse:
    """Perform confirm, cancel, rerun, or set_ok on a single pipeline step."""
    user = _require_api_session(request)
    verify_same_origin(request)
    config = request.app.state.config
    repository = request.app.state.repository

    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Request body must be a JSON object.")

    csrf_token = str(body.get("csrf_token") or request.headers.get("X-CSRF-Token") or "").strip()
    if not verify_csrf_token(csrf_token, max_age=config.auth.session_max_age_seconds):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid or expired CSRF token.")

    record = repository.get_execution(execution_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution record not found.")

    if record.repository_id:
        if not has_repository_role(user, record.repository_id, "operator", config, repository):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Operator permission required for step actions.")
    elif not is_global_admin(user, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator permission required for step actions.")

    if step_index < 1:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="step_index must be >= 1.")

    action = str(body.get("action") or "").strip().lower()
    worker = getattr(request.app.state, "worker", None)
    if worker is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Pipeline worker is unavailable.")

    try:
        result = worker.perform_step_action(
            execution_id=execution_id,
            step_index=step_index,
            action=action,
            actor=user.username,
        )
    except StepActionError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail) from exc

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED if result.get("background_started") else status.HTTP_200_OK,
        content=result,
    )


@router.get("/api/queue")
async def api_queue_status(request: Request) -> dict[str, Any]:
    """Return active workers and FIFO-queued pipelines."""
    _require_api_session(request)
    worker = getattr(request.app.state, "worker", None)
    if worker is None:
        return {"max_workers": 1, "active_count": 0, "queued_count": 0, "active": [], "queued": []}
    return worker.get_queue_snapshot()


@router.get("/api/recent-activity")
async def api_recent_activity(request: Request, repository_id: str = "", limit: int = 10) -> dict[str, Any]:
    """Return the last 10 webhook events received plus live queue summary."""
    user = _require_api_session(request)
    config = request.app.state.config
    repository = request.app.state.repository
    allowed_ids = get_allowed_repository_ids(user, config, repository)
    if repository_id.strip() and allowed_ids is not None and repository_id.strip() not in allowed_ids:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    worker = getattr(request.app.state, "worker", None)
    safe_limit = max(1, min(limit, 25))
    records = repository.list_executions(
        limit=safe_limit,
        offset=0,
        repository_id=repository_id.strip(),
        allowed_repository_ids=allowed_ids,
    )
    queue_snap = (
        worker.get_queue_snapshot()
        if worker is not None
        else {"max_workers": 1, "active_count": 0, "queued_count": 0, "active": [], "queued": []}
    )
    queue_positions = {q["id"]: q["position"] for q in queue_snap.get("queued", [])}
    return {
        "queue": queue_snap,
        "events": [
            {
                "id": r.id,
                "repository_id": r.repository_id,
                "status": r.status.value,
                "event_name": r.event_name,
                "object_kind": r.object_kind,
                "project_name": r.project_name,
                "project_namespace": r.project_namespace or r.project_name,
                "ref": r.tag_name or (f"!{r.mr_iid}" if r.mr_iid else r.branch_name or "default"),
                "triggered_by_name": r.triggered_by_name,
                "triggered_by_username": r.triggered_by_username,
                "total_duration_ms": r.total_duration_ms,
                "created_at": r.created_at,
                "queue_position": queue_positions.get(r.id),
            }
            for r in records
        ],
    }


@router.get("/api/executions/{execution_id}/stream")
async def api_stream_execution_logs(
    request: Request,
    execution_id: str,
    after_seq: int = 0,
) -> dict[str, Any]:
    """Return incremental real-time execution output lines and live step progress."""
    user = _require_api_session(request)
    config = request.app.state.config
    repository = request.app.state.repository
    record = repository.get_execution(execution_id)
    if not record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Execution not found.")
    if not can_access_execution(user, record.repository_id, config, repository):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied.")

    broker = getattr(request.app.state, "log_broker", None)
    worker = getattr(request.app.state, "worker", None)
    queue_snap = worker.get_queue_snapshot() if worker is not None else {"max_workers": 1, "active_count": 0, "queued_count": 0}
    queue_pos = worker.get_queue_position(record.id) if worker is not None else None

    if broker is None:
        return {
            "execution_id": record.id,
            "status": record.status.value,
            "done": record.status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED},
            "next_seq": max(0, int(after_seq)),
            "clone_duration_ms": record.clone_duration_ms,
            "total_duration_ms": record.total_duration_ms,
            "cleanup_verified": record.cleanup_verified,
            "error_message": record.error_message,
            "pipeline_config_source": record.pipeline_config_source,
            "steps": record.steps,
            "queue_position": queue_pos,
            "queued_count": queue_snap.get("queued_count", 0),
            "active_count": queue_snap.get("active_count", 0),
            "max_workers": queue_snap.get("max_workers", 1),
            "chunks": [],
        }

    payload = broker.read_since(execution_id, after_seq=after_seq, fallback_record=record)
    payload["status"] = record.status.value
    payload["clone_duration_ms"] = record.clone_duration_ms
    payload["total_duration_ms"] = record.total_duration_ms
    payload["cleanup_verified"] = record.cleanup_verified
    payload["error_message"] = record.error_message
    payload["pipeline_config_source"] = record.pipeline_config_source
    if not payload.get("steps") and record.steps:
        payload["steps"] = record.steps
    payload["queue_position"] = queue_pos
    payload["queued_count"] = queue_snap.get("queued_count", 0)
    payload["active_count"] = queue_snap.get("active_count", 0)
    payload["max_workers"] = queue_snap.get("max_workers", 1)
    return payload


@router.get("/api/health")
async def health_check(request: Request) -> dict[str, Any]:
    """Health check reporting database readiness."""
    db_info = request.app.state.repository.get_database_info()
    return {"status": "ok", "database": db_info["path"], "executions_logged": db_info["row_count"]}
