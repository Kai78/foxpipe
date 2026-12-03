"""Non-blocking background pipeline worker pool with explicit FIFO queue tracking."""

from __future__ import annotations

from collections import deque
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from pathlib import Path
import threading
import time
from typing import Any

from app.config import AppConfig, restore_execution_config
from app.database import AbstractAuditRepository
from app.git_service import (
    clone_and_inspect_repository,
    create_temp_workspace,
    secure_cleanup_workspace,
)
from app.log_stream import ExecutionLogBroker
from app.logging_config import get_logger
from app.models import ExecutionRecord, ExecutionStatus, GitLabContext, PipelineStepResult
from app.pipeline_runner import (
    PipelineStepSpec,
    execute_pipeline_steps,
    execute_single_pipeline_step,
    load_repository_pipeline_steps,
)
from app.variables_service import mask_secrets_in_text, resolve_execution_variables
from app.webhook_parser import parse_gitlab_webhook, synthesize_payload_from_record

VALID_STEP_ACTIONS = {"confirm", "cancel", "rerun", "set_ok"}


class StepActionError(Exception):
    """Domain validation/conflict error for step actions with explicit HTTP status code."""

    def __init__(self, status_code: int, detail: str) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(slots=True)
class _QueuedTask:
    record: ExecutionRecord
    context: GitLabContext
    config_override: AppConfig | None
    future: Future[None]
    step_index: int | None = None
    step_action: str = ""
    actor: str = ""


def recompute_execution_status(record: ExecutionRecord) -> None:
    """Recompute ExecutionRecord.status and error_message from current record.steps."""
    steps = list(record.steps or [])
    if not steps:
        return

    if any(str(s.get("status") or "") in {"running", "queued", "cloning"} for s in steps):
        record.status = ExecutionStatus.RUNNING
        return

    blocking_failures = [
        s
        for s in steps
        if str(s.get("status") or "") == "failed" and not bool(s.get("allow_failure", False))
    ]
    if blocking_failures:
        first_fail = blocking_failures[0]
        record.status = ExecutionStatus.FAILED
        record.error_message = (
            f"Step '{first_fail.get('name', 'Step')}' failed with exit code {first_fail.get('exit_code', 1)}."
        )
        return

    non_manual_canceled = [
        s
        for s in steps
        if str(s.get("status") or "") == "canceled"
        and str(s.get("when") or "on_success").strip().lower() != "manual"
    ]
    if non_manual_canceled:
        first_cancel = non_manual_canceled[0]
        record.status = ExecutionStatus.FAILED
        record.error_message = str(
            first_cancel.get("action_note") or f"Step '{first_cancel.get('name', 'Step')}' was canceled."
        )
        return

    has_succeeded = any(str(s.get("status") or "") == "succeeded" for s in steps)
    has_waiting_manual = any(str(s.get("status") or "") == "waiting_confirmation" for s in steps)
    if has_succeeded or has_waiting_manual:
        record.status = ExecutionStatus.SUCCEEDED
        record.error_message = ""
        return

    record.status = ExecutionStatus.FAILED
    if not record.error_message:
        record.error_message = "No pipeline steps completed successfully."


class PipelineWorkerManager:
    """Executes webhook-triggered pipelines and single-step actions asynchronously using a bounded FIFO queue."""

    def __init__(
        self,
        config: AppConfig,
        repository: AbstractAuditRepository,
        log_broker: ExecutionLogBroker | None = None,
    ) -> None:
        self._config = config
        self._repository = repository
        self._log_broker = log_broker or ExecutionLogBroker()
        self._lock = threading.RLock()
        self._idle_cond = threading.Condition(self._lock)
        self._max_workers = max(1, int(config.pipeline.max_background_workers))
        self._pending_queue: deque[_QueuedTask] = deque()
        self._active_jobs: dict[str, dict[str, Any]] = {}
        self._active_threads: set[threading.Thread] = set()
        self._cancel_events: dict[str, threading.Event] = {}
        self._canceled_steps: dict[str, set[int]] = {}
        self._cancel_actors: dict[str, str] = {}
        self._shutting_down = False

    def set_repository(self, repository: AbstractAuditRepository) -> None:
        """Swap the active audit repository at runtime (e.g. SQLite <-> PostgreSQL/MariaDB)."""
        with self._lock:
            self._repository = repository

    def update_config(self, config: AppConfig) -> None:
        """Apply updated runtime concurrency settings and dispatch queued runs if capacity grew."""
        with self._lock:
            self._config = config
            self._max_workers = max(1, int(config.pipeline.max_background_workers))
            self._dispatch_locked()

    def submit(
        self,
        record: ExecutionRecord,
        context: GitLabContext,
        config_override: AppConfig | None = None,
    ) -> Future[None]:
        """Enqueue a pipeline execution in FIFO order and return immediately without blocking."""
        logger = get_logger()
        ref_label = record.branch_name or record.tag_name or "default"
        future: Future[None] = Future()

        with self._lock:
            if self._shutting_down:
                future.set_exception(RuntimeError("Pipeline worker pool is shutting down."))
                return future

            self._cancel_events[record.id] = threading.Event()
            self._canceled_steps[record.id] = set()
            self._cancel_actors.pop(record.id, None)

            self._pending_queue.append(
                _QueuedTask(
                    record=record,
                    context=context,
                    config_override=config_override,
                    future=future,
                )
            )
            will_queue = len(self._active_jobs) >= self._max_workers
            queue_pos = len(self._pending_queue) if will_queue else 0

            self._log_broker.init_stream(record.id, status=record.status.value)
            if will_queue:
                self._log_broker.append(
                    record.id,
                    "system",
                    f"Queued execution {record.id} at FIFO position #{queue_pos} ({len(self._active_jobs)}/{self._max_workers} workers busy).",
                )
            else:
                self._log_broker.append(
                    record.id,
                    "system",
                    f"Queued execution {record.id} ({record.event_name} on {record.project_namespace or record.project_name} @ {ref_label}).",
                )

            logger.info(
                "[%s] Webhook accepted (%s on %s / %s). Queued for background processing (queue_pos=%s).",
                record.id,
                record.event_name,
                record.project_name,
                ref_label,
                queue_pos if will_queue else "immediate",
            )
            self._dispatch_locked()

        return future

    def is_execution_active_or_queued(self, execution_id: str) -> bool:
        with self._lock:
            if execution_id in self._active_jobs:
                return True
            return any(t.record.id == execution_id for t in self._pending_queue)

    def perform_step_action(
        self,
        execution_id: str,
        step_index: int,
        action: str,
        actor: str,
    ) -> dict[str, Any]:
        """Apply confirm, cancel, rerun, or set_ok to a single step on an execution."""
        clean_action = (action or "").strip().lower()
        if clean_action not in VALID_STEP_ACTIONS:
            raise StepActionError(400, f"Invalid step action '{action}'. Must be one of confirm, cancel, rerun, set_ok.")

        clean_actor = (actor or "operator").strip() or "operator"
        now_iso = ExecutionRecord.utc_now_iso()

        with self._lock:
            record = self._repository.get_execution(execution_id)
            if not record:
                raise StepActionError(404, "Execution record not found.")

            steps = [dict(s) for s in (record.steps or [])]
            target_pos = None
            for idx, st in enumerate(steps):
                if int(st.get("step_index") or 0) == int(step_index):
                    target_pos = idx
                    break
            if target_pos is None:
                raise StepActionError(404, f"Pipeline step #{step_index} was not found on execution '{execution_id}'.")

            target_step = steps[target_pos]
            cur_status = str(target_step.get("status") or "pending").strip().lower()
            step_name = str(target_step.get("name") or f"Step {step_index}")
            is_active = self.is_execution_active_or_queued(execution_id)

            if clean_action == "set_ok":
                if cur_status == "running" and is_active:
                    raise StepActionError(
                        409,
                        f"Step '{step_name}' is currently running. Cancel it first before setting it to OK.",
                    )
                target_step["status"] = "succeeded"
                target_step["exit_code"] = 0
                target_step["action_note"] = f"Manually marked OK by {clean_actor}"
                target_step["action_by"] = clean_actor
                target_step["action_at"] = now_iso
                steps[target_pos] = target_step
                record.steps = steps
                recompute_execution_status(record)
                if not is_active and not record.finished_at:
                    record.finished_at = now_iso
                self._repository.update_execution(record)
                self._log_broker.set_steps(record.id, record.steps)
                self._log_broker.set_status(record.id, record.status.value)
                self._log_broker.append(
                    record.id,
                    "system",
                    f"Step {step_index} ('{step_name}') manually marked OK by {clean_actor}. Execution status: {record.status.value}.",
                )
                if not is_active and record.status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED}:
                    self._log_broker.mark_done(record.id, record.status.value)
                return {
                    "ok": True,
                    "background_started": False,
                    "action": clean_action,
                    "execution_id": record.id,
                    "step_index": step_index,
                    "execution_status": record.status.value,
                    "error_message": record.error_message,
                    "step": target_step,
                    "steps": record.steps,
                    "message": f"Step '{step_name}' marked OK.",
                }

            if clean_action == "cancel":
                if cur_status not in {"running", "pending", "waiting_confirmation", "queued"}:
                    raise StepActionError(
                        409,
                        f"Cannot cancel step '{step_name}' because its status is '{cur_status}'.",
                    )

                if is_active:
                    # Remove from pending queue if still queued
                    queued_removed = False
                    for q_item in list(self._pending_queue):
                        if q_item.record.id == execution_id:
                            self._pending_queue.remove(q_item)
                            queued_removed = True
                            if not q_item.future.done():
                                q_item.future.set_result(None)
                            break

                    self._canceled_steps.setdefault(execution_id, set()).add(step_index)
                    self._cancel_actors[execution_id] = clean_actor

                    if queued_removed or cur_status == "running":
                        ev = self._cancel_events.get(execution_id)
                        if ev is not None:
                            ev.set()
                        target_step["status"] = "canceled"
                        target_step["exit_code"] = 130
                        target_step["action_note"] = f"Canceled by {clean_actor}"
                        target_step["action_by"] = clean_actor
                        target_step["action_at"] = now_iso
                        steps[target_pos] = target_step
                        if queued_removed:
                            for rem in steps:
                                if int(rem.get("step_index") or 0) != step_index and rem.get("status") == "pending":
                                    rem["status"] = "skipped"
                            record.steps = steps
                            recompute_execution_status(record)
                            record.finished_at = now_iso
                            self._repository.update_execution(record)
                            self._log_broker.set_steps(record.id, record.steps)
                            self._log_broker.append(
                                record.id,
                                "error",
                                f"Step {step_index} ('{step_name}') canceled by {clean_actor} before start.",
                            )
                            self._log_broker.mark_done(record.id, record.status.value)
                        else:
                            record.steps = steps
                            self._repository.update_execution(record)
                            self._log_broker.set_steps(record.id, record.steps)
                            self._log_broker.append(
                                record.id,
                                "error",
                                f"Cancellation requested for running step {step_index} ('{step_name}') by {clean_actor}...",
                            )
                        return {
                            "ok": True,
                            "background_started": False,
                            "action": clean_action,
                            "execution_id": record.id,
                            "step_index": step_index,
                            "execution_status": record.status.value,
                            "error_message": record.error_message,
                            "step": target_step,
                            "steps": record.steps,
                            "message": f"Cancellation requested for '{step_name}'.",
                        }

                    # Target step is waiting_confirmation or upcoming pending while another step runs
                    target_step["status"] = "canceled"
                    target_step["action_note"] = f"Canceled by {clean_actor}"
                    target_step["action_by"] = clean_actor
                    target_step["action_at"] = now_iso
                    steps[target_pos] = target_step
                    record.steps = steps
                    self._repository.update_execution(record)
                    self._log_broker.set_steps(record.id, record.steps)
                    self._log_broker.append(
                        record.id,
                        "system",
                        f"Step {step_index} ('{step_name}') marked canceled by {clean_actor}.",
                    )
                    return {
                        "ok": True,
                        "background_started": False,
                        "action": clean_action,
                        "execution_id": record.id,
                        "step_index": step_index,
                        "execution_status": record.status.value,
                        "error_message": record.error_message,
                        "step": target_step,
                        "steps": record.steps,
                        "message": f"Step '{step_name}' canceled.",
                    }

                # Execution is idle (already finished) -> e.g. canceling waiting_confirmation or stale pending step
                target_step["status"] = "canceled"
                target_step["action_note"] = f"Canceled by {clean_actor}"
                target_step["action_by"] = clean_actor
                target_step["action_at"] = now_iso
                steps[target_pos] = target_step
                record.steps = steps
                recompute_execution_status(record)
                self._repository.update_execution(record)
                self._log_broker.set_steps(record.id, record.steps)
                self._log_broker.set_status(record.id, record.status.value)
                self._log_broker.append(
                    record.id,
                    "system",
                    f"Step {step_index} ('{step_name}') canceled by {clean_actor}.",
                )
                if record.status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED}:
                    self._log_broker.mark_done(record.id, record.status.value)
                return {
                    "ok": True,
                    "background_started": False,
                    "action": clean_action,
                    "execution_id": record.id,
                    "step_index": step_index,
                    "execution_status": record.status.value,
                    "error_message": record.error_message,
                    "step": target_step,
                    "steps": record.steps,
                    "message": f"Step '{step_name}' canceled.",
                }

            if clean_action == "confirm":
                if cur_status not in {"waiting_confirmation", "pending"}:
                    raise StepActionError(
                        409,
                        f"Only pending or confirmation-awaiting steps can be confirmed (current status: '{cur_status}').",
                    )
                if is_active and cur_status == "pending":
                    target_step["action_note"] = f"Confirmed by {clean_actor}"
                    target_step["action_by"] = clean_actor
                    target_step["action_at"] = now_iso
                    steps[target_pos] = target_step
                    record.steps = steps
                    self._repository.update_execution(record)
                    self._log_broker.set_steps(record.id, record.steps)
                    self._log_broker.append(
                        record.id,
                        "system",
                        f"Upcoming step {step_index} ('{step_name}') confirmed by {clean_actor}.",
                    )
                    return {
                        "ok": True,
                        "background_started": False,
                        "action": clean_action,
                        "execution_id": record.id,
                        "step_index": step_index,
                        "execution_status": record.status.value,
                        "error_message": record.error_message,
                        "step": target_step,
                        "steps": record.steps,
                        "message": f"Step '{step_name}' confirmed.",
                    }
                if is_active:
                    raise StepActionError(
                        409,
                        "Wait for the active pipeline run to finish before triggering this manual step.",
                    )
                return self._enqueue_single_step_locked(
                    record=record,
                    steps=steps,
                    target_pos=target_pos,
                    step_index=step_index,
                    action=clean_action,
                    actor=clean_actor,
                )

            # clean_action == "rerun"
            if cur_status not in {"succeeded", "failed", "canceled", "skipped"}:
                raise StepActionError(
                    409,
                    f"Cannot rerun step '{step_name}' while status is '{cur_status}'.",
                )
            if is_active:
                raise StepActionError(
                    409,
                    "Another job for this execution is currently running. Wait for it to finish or cancel it first.",
                )
            return self._enqueue_single_step_locked(
                record=record,
                steps=steps,
                target_pos=target_pos,
                step_index=step_index,
                action=clean_action,
                actor=clean_actor,
            )

    def _enqueue_single_step_locked(
        self,
        record: ExecutionRecord,
        steps: list[dict[str, Any]],
        target_pos: int,
        step_index: int,
        action: str,
        actor: str,
    ) -> dict[str, Any]:
        if self._shutting_down:
            raise StepActionError(503, "Pipeline worker pool is shutting down.")

        now_iso = ExecutionRecord.utc_now_iso()
        target_step = steps[target_pos]
        step_name = str(target_step.get("name") or f"Step {step_index}")
        note_prefix = "Confirmed" if action == "confirm" else "Re-run"

        target_step["status"] = "running"
        target_step["exit_code"] = None
        target_step["stdout"] = ""
        target_step["stderr"] = ""
        target_step["duration_ms"] = 0
        target_step["action_note"] = f"{note_prefix} by {actor}"
        target_step["action_by"] = actor
        target_step["action_at"] = now_iso
        steps[target_pos] = target_step

        record.steps = steps
        record.status = ExecutionStatus.RUNNING
        record.error_message = ""
        self._repository.update_execution(record)

        self._cancel_events[record.id] = threading.Event()
        self._canceled_steps[record.id] = set()
        self._cancel_actors.pop(record.id, None)

        self._log_broker.reopen_stream(record.id, status=ExecutionStatus.RUNNING.value)
        self._log_broker.set_steps(record.id, record.steps)
        self._log_broker.append(
            record.id,
            "system",
            f"--- {note_prefix} single step {step_index} ('{step_name}') triggered by {actor} ---",
        )

        snapshot = dict(record.config_snapshot) if isinstance(record.config_snapshot, dict) else {}
        effective_config = restore_execution_config(self._config, snapshot)
        raw_headers = snapshot.get("headers") if isinstance(snapshot.get("headers"), dict) else {}
        headers = dict(raw_headers) if raw_headers else {"X-Gitlab-Event": record.event_name}
        payload = record.raw_payload if record.raw_payload else synthesize_payload_from_record(record)
        context = parse_gitlab_webhook(payload, headers)

        future: Future[None] = Future()
        self._pending_queue.append(
            _QueuedTask(
                record=record,
                context=context,
                config_override=effective_config,
                future=future,
                step_index=step_index,
                step_action=action,
                actor=actor,
            )
        )
        self._dispatch_locked()
        return {
            "ok": True,
            "background_started": True,
            "action": action,
            "execution_id": record.id,
            "step_index": step_index,
            "execution_status": record.status.value,
            "error_message": record.error_message,
            "step": target_step,
            "steps": record.steps,
            "message": f"{note_prefix} started for '{step_name}'.",
        }

    def get_queue_position(self, execution_id: str) -> int | None:
        """Return 1-based FIFO queue position if waiting for a worker slot, else None."""
        with self._lock:
            for idx, item in enumerate(self._pending_queue, start=1):
                if item.record.id == execution_id:
                    return idx
        return None

    def get_queue_snapshot(self) -> dict[str, Any]:
        """Return a thread-safe snapshot of active and queued pipeline executions."""
        with self._lock:
            active_list = [dict(job) for job in self._active_jobs.values()]
            queued_list = [
                {
                    "position": idx,
                    "id": item.record.id,
                    "status": item.record.status.value,
                    "project_name": item.record.project_name,
                    "project_namespace": item.record.project_namespace,
                    "event_name": item.record.event_name,
                    "ref": item.record.tag_name or item.record.branch_name or "default",
                    "triggered_by_name": item.record.triggered_by_name,
                    "triggered_by_username": item.record.triggered_by_username,
                    "created_at": item.record.created_at,
                }
                for idx, item in enumerate(self._pending_queue, start=1)
            ]
            return {
                "max_workers": self._max_workers,
                "active_count": len(active_list),
                "queued_count": len(queued_list),
                "active": active_list,
                "queued": queued_list,
            }

    def shutdown(self, wait: bool = True) -> None:
        """Gracefully drain queued/active pipelines and shut down worker threads."""
        with self._lock:
            self._shutting_down = True
            if wait:
                while self._pending_queue or self._active_jobs or self._active_threads:
                    self._idle_cond.wait(timeout=0.5)

    def _dispatch_locked(self) -> None:
        """Start queued tasks while active worker slots are available."""
        while self._pending_queue and len(self._active_jobs) < self._max_workers:
            task = self._pending_queue.popleft()
            rec = task.record
            self._active_jobs[rec.id] = {
                "id": rec.id,
                "status": rec.status.value,
                "project_name": rec.project_name,
                "project_namespace": rec.project_namespace,
                "event_name": rec.event_name,
                "ref": rec.tag_name or rec.branch_name or "default",
                "triggered_by_name": rec.triggered_by_name,
                "triggered_by_username": rec.triggered_by_username,
                "started_at": rec.created_at,
            }
            thread = threading.Thread(
                target=self._worker_entry,
                args=(task,),
                name=f"pipeline-worker-{rec.id}",
                daemon=True,
            )
            self._active_threads.add(thread)
            thread.start()

    def _worker_entry(self, task: _QueuedTask) -> None:
        try:
            if task.step_index is not None:
                self._run_single_step(
                    task.record,
                    task.context,
                    task.config_override,
                    step_index=task.step_index,
                    action=task.step_action,
                    actor=task.actor,
                )
            else:
                self._run_pipeline(task.record, task.context, task.config_override)
            if not task.future.done():
                task.future.set_result(None)
        except BaseException as exc:
            if not task.future.done():
                task.future.set_exception(exc)
        finally:
            current = threading.current_thread()
            with self._lock:
                self._active_jobs.pop(task.record.id, None)
                self._cancel_events.pop(task.record.id, None)
                self._canceled_steps.pop(task.record.id, None)
                self._cancel_actors.pop(task.record.id, None)
                self._active_threads.discard(current)
                self._dispatch_locked()
                if not self._pending_queue and not self._active_jobs:
                    self._idle_cond.notify_all()

    def _set_active_status(self, execution_id: str, status_value: str) -> None:
        with self._lock:
            entry = self._active_jobs.get(execution_id)
            if entry is not None:
                entry["status"] = status_value

    def _run_single_step(
        self,
        record: ExecutionRecord,
        context: GitLabContext,
        config_override: AppConfig | None,
        step_index: int,
        action: str,
        actor: str,
    ) -> None:
        logger = get_logger()
        effective_config = config_override or self._config
        step_start_mono = time.monotonic()
        workspace_dir: Path | None = None
        secret_keys: set[str] = set()
        secret_values: list[str] = []
        cancel_event = self._cancel_events.get(record.id) or threading.Event()

        steps = [dict(s) for s in (record.steps or [])]
        target_pos = next(
            (i for i, s in enumerate(steps) if int(s.get("step_index") or 0) == int(step_index)),
            None,
        )
        if target_pos is None:
            self._log_broker.append(record.id, "error", f"Step {step_index} not found on execution.")
            self._log_broker.mark_done(record.id, record.status.value)
            return

        target_step = steps[target_pos]
        step_name = str(target_step.get("name") or f"Step {step_index}")
        preserved_note = str(target_step.get("action_note") or "")
        preserved_by = str(target_step.get("action_by") or actor)
        preserved_at = str(target_step.get("action_at") or ExecutionRecord.utc_now_iso())

        self._set_active_status(record.id, ExecutionStatus.RUNNING.value)
        self._log_broker.set_status(record.id, ExecutionStatus.RUNNING.value)

        try:
            if cancel_event.is_set():
                raise InterruptedError(f"Step '{step_name}' canceled by {self._cancel_actors.get(record.id, actor)}.")

            workspace_dir = create_temp_workspace(effective_config, f"{record.id}-step-{step_index}")
            clone_result = clone_and_inspect_repository(
                config=effective_config,
                context=context,
                workspace_dir=workspace_dir,
                execution_id=record.id,
            )
            if clone_result.checked_out_sha and not context.checkout_sha:
                context.checkout_sha = clone_result.checked_out_sha

            if cancel_event.is_set():
                raise InterruptedError(f"Step '{step_name}' canceled by {self._cancel_actors.get(record.id, actor)}.")

            updated_env = context.to_env_vars(record.id)
            for extra_key in ("FOXPIPE_TRIGGER_SOURCE", "FOXPIPE_LOCAL_HOOK_TYPE", "FOXPIPE_REPOSITORY_ID"):
                if record.variables.get(extra_key):
                    updated_env[extra_key] = record.variables[extra_key]
            if record.repository_id and "FOXPIPE_REPOSITORY_ID" not in updated_env:
                updated_env["FOXPIPE_REPOSITORY_ID"] = record.repository_id
            if record.rerun_of_id:
                updated_env["PIPELINE_RERUN_OF"] = record.rerun_of_id
            if record.changed_files:
                updated_env["GITLAB_CHANGED_FILES"] = ",".join(f["path"] for f in record.changed_files)
                updated_env["GITLAB_CHANGED_FILES_COUNT"] = str(len(record.changed_files))

            runtime_env, audit_env, secret_keys, secret_values = resolve_execution_variables(
                self._repository,
                record.repository_id,
                updated_env,
            )
            record.variables = audit_env

            def _emit_live_line(stream_name: str, text: str) -> None:
                self._log_broker.append(record.id, stream_name, mask_secrets_in_text(text, secret_values))

            if not isinstance(record.config_snapshot, dict):
                record.config_snapshot = {}

            def _record_cmd(cmd_info: dict[str, Any]) -> None:
                existing_cmds = list(record.config_snapshot.get("pipeline_commands") or [])
                existing_cmds.append(cmd_info)
                record.config_snapshot["pipeline_commands"] = existing_cmds
                self._repository.update_execution(record)

            step_res, step_ok, step_err = execute_single_pipeline_step(
                workspace_dir=workspace_dir,
                step_dict=target_step,
                gitlab_env=runtime_env,
                config=effective_config,
                execution_id=record.id,
                on_output=_emit_live_line,
                on_command=_record_cmd,
                secret_keys=secret_keys,
                secret_values=secret_values,
                cancel_event=cancel_event,
            )

            if step_res is not None:
                updated_step = asdict(step_res)
                if cancel_event.is_set() and updated_step.get("status") == "canceled":
                    c_actor = self._cancel_actors.get(record.id, actor)
                    updated_step["action_note"] = f"Canceled by {c_actor}"
                    updated_step["action_by"] = c_actor
                    updated_step["action_at"] = ExecutionRecord.utc_now_iso()
                else:
                    updated_step["action_note"] = preserved_note
                    updated_step["action_by"] = preserved_by
                    updated_step["action_at"] = preserved_at
                steps[target_pos] = updated_step
            else:
                target_step["status"] = "canceled" if cancel_event.is_set() else ("succeeded" if step_ok else "failed")
                target_step["exit_code"] = 130 if cancel_event.is_set() else (0 if step_ok else 1)
                target_step["stderr"] = mask_secrets_in_text(step_err, secret_values)
                target_step["duration_ms"] = int((time.monotonic() - step_start_mono) * 1000)
                if cancel_event.is_set():
                    c_actor = self._cancel_actors.get(record.id, actor)
                    target_step["action_note"] = f"Canceled by {c_actor}"
                    target_step["action_by"] = c_actor
                    target_step["action_at"] = ExecutionRecord.utc_now_iso()
                steps[target_pos] = target_step

            record.steps = steps
            recompute_execution_status(record)

        except InterruptedError as exc:
            c_actor = self._cancel_actors.get(record.id, actor)
            target_step["status"] = "canceled"
            target_step["exit_code"] = 130
            target_step["stderr"] = str(exc)
            target_step["duration_ms"] = int((time.monotonic() - step_start_mono) * 1000)
            target_step["action_note"] = f"Canceled by {c_actor}"
            target_step["action_by"] = c_actor
            target_step["action_at"] = ExecutionRecord.utc_now_iso()
            steps[target_pos] = target_step
            record.steps = steps
            recompute_execution_status(record)
            self._log_broker.append(record.id, "error", str(exc))

        except Exception as exc:
            safe_err = mask_secrets_in_text(str(exc), secret_values)
            logger.error("[%s] Single step '%s' failed: %s", record.id, step_name, safe_err)
            target_step["status"] = "failed"
            target_step["exit_code"] = 1
            target_step["stderr"] = safe_err
            target_step["duration_ms"] = int((time.monotonic() - step_start_mono) * 1000)
            target_step["action_note"] = preserved_note
            target_step["action_by"] = preserved_by
            target_step["action_at"] = preserved_at
            steps[target_pos] = target_step
            record.steps = steps
            recompute_execution_status(record)
            self._log_broker.append(record.id, "error", f"Step '{step_name}' failed: {safe_err}")

        finally:
            if workspace_dir is not None and effective_config.pipeline.secure_cleanup:
                record.cleanup_verified = secure_cleanup_workspace(workspace_dir, record.id)
            record.finished_at = ExecutionRecord.utc_now_iso()
            self._repository.update_execution(record)
            self._log_broker.set_steps(record.id, record.steps)
            self._log_broker.append(
                record.id,
                "system",
                f"Single-step {action} finished for '{step_name}' (execution status: '{record.status.value}', cleanup_verified={record.cleanup_verified}).",
            )
            self._log_broker.mark_done(record.id, record.status.value)

    def _run_pipeline(
        self,
        record: ExecutionRecord,
        context: GitLabContext,
        config_override: AppConfig | None = None,
    ) -> None:
        logger = get_logger()
        effective_config = config_override or self._config
        overall_start = time.monotonic()
        workspace_dir: Path | None = None
        secret_keys: set[str] = set()
        secret_values: list[str] = []
        cancel_event = self._cancel_events.get(record.id) or threading.Event()

        record.started_at = ExecutionRecord.utc_now_iso()
        record.status = ExecutionStatus.CLONING
        self._set_active_status(record.id, ExecutionStatus.CLONING.value)
        self._repository.update_execution(record)
        self._log_broker.set_status(record.id, ExecutionStatus.CLONING.value)
        self._log_broker.append(
            record.id,
            "system",
            f"Cloning repository '{record.git_ssh_url or record.project_name}' into temporary workspace...",
        )

        try:
            if cancel_event.is_set():
                c_actor = self._cancel_actors.get(record.id, "operator")
                raise InterruptedError(f"Execution canceled by {c_actor} before cloning.")

            workspace_dir = create_temp_workspace(effective_config, record.id)
            record.temp_workspace_path = str(workspace_dir)

            clone_result = clone_and_inspect_repository(
                config=effective_config,
                context=context,
                workspace_dir=workspace_dir,
                execution_id=record.id,
            )
            record.clone_duration_ms = clone_result.clone_duration_ms
            self._log_broker.append(
                record.id,
                "system",
                f"Repository cloned in {clone_result.clone_duration_ms} ms (SHA: {(clone_result.checked_out_sha or context.checkout_sha or 'unknown')[:12]}).",
            )

            if cancel_event.is_set():
                c_actor = self._cancel_actors.get(record.id, "operator")
                raise InterruptedError(f"Execution canceled by {c_actor} during clone.")

            # Merge files discovered via git diff if webhook payload omitted per-file lists (common for MRs)
            existing_keys = {(f["path"], f["change_type"]) for f in record.changed_files}
            for item in clone_result.discovered_changed_files:
                key = (item["path"], item["change_type"])
                if key not in existing_keys:
                    record.changed_files.append(item)
                    existing_keys.add(key)

            # Refresh exported variables with any newly discovered files or checked-out SHA
            if clone_result.checked_out_sha and not context.checkout_sha:
                context.checkout_sha = clone_result.checked_out_sha
            updated_env = context.to_env_vars(record.id)
            for extra_key in ("FOXPIPE_TRIGGER_SOURCE", "FOXPIPE_LOCAL_HOOK_TYPE", "FOXPIPE_REPOSITORY_ID"):
                if record.variables.get(extra_key):
                    updated_env[extra_key] = record.variables[extra_key]
            if record.repository_id and "FOXPIPE_REPOSITORY_ID" not in updated_env:
                updated_env["FOXPIPE_REPOSITORY_ID"] = record.repository_id
            if record.rerun_of_id:
                updated_env["PIPELINE_RERUN_OF"] = record.rerun_of_id
            if record.changed_files:
                updated_env["GITLAB_CHANGED_FILES"] = ",".join(f["path"] for f in record.changed_files)
                updated_env["GITLAB_CHANGED_FILES_COUNT"] = str(len(record.changed_files))
            runtime_env, audit_env, secret_keys, secret_values = resolve_execution_variables(
                self._repository,
                record.repository_id,
                updated_env,
            )
            record.variables = audit_env

            record.status = ExecutionStatus.RUNNING
            self._set_active_status(record.id, ExecutionStatus.RUNNING.value)

            steps, config_source = load_repository_pipeline_steps(
                workspace_dir,
                effective_config,
                gitlab_env=runtime_env,
                changed_files=[f["path"] for f in record.changed_files],
                secret_values=secret_values,
            )
            record.pipeline_config_source = config_source

            with self._lock:
                canceled_indices = set(self._canceled_steps.get(record.id, set()))
                cancel_actor = self._cancel_actors.get(record.id, "operator")

            # Pre-populate the full step plan before step 1 begins
            step_plan: list[dict[str, Any]] = [
                {
                    "step_index": idx,
                    "name": spec.name,
                    "command": spec.command,
                    "stage": spec.stage,
                    "config_file": spec.config_file,
                    "job_name": spec.job_name or spec.name,
                    "exec_file": spec.exec_file or spec.config_file,
                    "exec_cwd": spec.exec_cwd,
                    "when": spec.when,
                    "allow_failure": spec.allow_failure,
                    "exit_code": None,
                    "stdout": "",
                    "stderr": "",
                    "duration_ms": 0,
                    "status": (
                        "canceled"
                        if idx in canceled_indices
                        else ("waiting_confirmation" if spec.when == "manual" else "pending")
                    ),
                    "action_note": f"Canceled by {cancel_actor}" if idx in canceled_indices else "",
                    "action_by": cancel_actor if idx in canceled_indices else "",
                    "action_at": ExecutionRecord.utc_now_iso() if idx in canceled_indices else "",
                }
                for idx, spec in enumerate(steps, start=1)
            ]
            record.steps = [dict(item) for item in step_plan]
            self._repository.update_execution(record)
            self._log_broker.set_status(record.id, ExecutionStatus.RUNNING.value)
            self._log_broker.set_steps(record.id, record.steps)

            self._log_broker.append(
                record.id,
                "system",
                f"Loaded {len(steps)} pipeline job(s) via gitlab-ci-local from '{config_source}'.",
            )
            logger.info(
                "[%s] Loaded %d pipeline job(s) via gitlab-ci-local from '%s'.",
                record.id,
                len(steps),
                config_source,
            )

            def _emit_live_line(stream_name: str, text: str) -> None:
                self._log_broker.append(record.id, stream_name, mask_secrets_in_text(text, secret_values))

            def _mark_step_running(step_idx: int, _spec: PipelineStepSpec) -> None:
                if 1 <= step_idx <= len(step_plan):
                    with self._lock:
                        live_canceled = set(self._canceled_steps.get(record.id, set()))
                        c_actor = self._cancel_actors.get(record.id, "operator")
                    # Preserve live manual updates made while active
                    latest = self._repository.get_execution(record.id)
                    if latest and len(latest.steps) == len(step_plan):
                        for i, st_item in enumerate(latest.steps):
                            if st_item.get("status") == "canceled" or st_item.get("action_note"):
                                step_plan[i].update(
                                    {
                                        k: st_item.get(k)
                                        for k in ("status", "action_note", "action_by", "action_at")
                                        if st_item.get(k) is not None
                                    }
                                )
                    if step_idx in live_canceled or step_plan[step_idx - 1].get("status") == "canceled":
                        step_plan[step_idx - 1]["status"] = "canceled"
                        if not step_plan[step_idx - 1].get("action_note"):
                            step_plan[step_idx - 1]["action_note"] = f"Canceled by {c_actor}"
                        cancel_event.set()
                    else:
                        step_plan[step_idx - 1]["status"] = "running"
                    record.steps = [dict(item) for item in step_plan]
                    self._repository.update_execution(record)
                    self._log_broker.set_steps(record.id, record.steps)

            def _persist_step_progress(partial_steps: list[PipelineStepResult]) -> None:
                with self._lock:
                    live_canceled = set(self._canceled_steps.get(record.id, set()))
                    c_actor = self._cancel_actors.get(record.id, "operator")
                latest = self._repository.get_execution(record.id)
                if latest and len(latest.steps) == len(step_plan):
                    for i, st_item in enumerate(latest.steps):
                        if st_item.get("status") == "canceled" or st_item.get("action_note"):
                            step_plan[i].update(
                                {
                                    k: st_item.get(k)
                                    for k in ("status", "action_note", "action_by", "action_at")
                                    if st_item.get(k) is not None
                                }
                            )
                for step_res in partial_steps:
                    if 1 <= step_res.step_index <= len(step_plan):
                        prev = step_plan[step_res.step_index - 1]
                        merged = asdict(step_res)
                        for k in ("action_note", "action_by", "action_at"):
                            if not merged.get(k) and prev.get(k):
                                merged[k] = prev[k]
                        if step_res.step_index in live_canceled or prev.get("status") == "canceled":
                            merged["status"] = "canceled"
                            if not merged.get("action_note"):
                                merged["action_note"] = f"Canceled by {c_actor}"
                        step_plan[step_res.step_index - 1] = merged
                failed_indices = [s.step_index for s in partial_steps if s.status == "failed"]
                if failed_indices:
                    first_failed_idx = min(failed_indices)
                    for rem in step_plan:
                        if int(rem.get("step_index", 0)) > first_failed_idx and rem.get("status") == "pending":
                            rem["status"] = "skipped"
                record.steps = [dict(item) for item in step_plan]
                self._repository.update_execution(record)
                self._log_broker.set_steps(record.id, record.steps)

            recorded_commands: list[dict[str, Any]] = []
            if not isinstance(record.config_snapshot, dict):
                record.config_snapshot = {}

            def _record_pipeline_command(cmd_info: dict[str, Any]) -> None:
                recorded_commands.append(cmd_info)
                record.config_snapshot["pipeline_commands"] = list(recorded_commands)
                self._repository.update_execution(record)

            step_results, all_passed, error_msg = execute_pipeline_steps(
                workspace_dir=workspace_dir,
                steps=steps,
                gitlab_env=runtime_env,
                config=effective_config,
                execution_id=record.id,
                on_output=_emit_live_line,
                on_step_complete=_persist_step_progress,
                on_step_start=_mark_step_running,
                on_command=_record_pipeline_command,
                secret_keys=secret_keys,
                secret_values=secret_values,
                cancel_event=cancel_event,
            )

            with self._lock:
                live_canceled = set(self._canceled_steps.get(record.id, set()))
                c_actor = self._cancel_actors.get(record.id, "operator")

            latest = self._repository.get_execution(record.id)
            if latest and len(latest.steps) == len(step_plan):
                for i, st_item in enumerate(latest.steps):
                    if st_item.get("status") == "canceled" or st_item.get("action_note"):
                        step_plan[i].update(
                            {
                                k: st_item.get(k)
                                for k in ("status", "action_note", "action_by", "action_at")
                                if st_item.get(k) is not None
                            }
                        )

            for step_res in step_results:
                if 1 <= step_res.step_index <= len(step_plan):
                    prev = step_plan[step_res.step_index - 1]
                    merged = asdict(step_res)
                    for k in ("action_note", "action_by", "action_at"):
                        if not merged.get(k) and prev.get(k):
                            merged[k] = prev[k]
                    if step_res.step_index in live_canceled or prev.get("status") == "canceled":
                        merged["status"] = "canceled"
                        if not merged.get("action_note"):
                            merged["action_note"] = f"Canceled by {c_actor}"
                    step_plan[step_res.step_index - 1] = merged

            if cancel_event.is_set():
                for rem in step_plan:
                    idx_val = int(rem.get("step_index") or 0)
                    if idx_val in live_canceled or rem.get("status") == "running":
                        rem["status"] = "canceled"
                        if not rem.get("action_note"):
                            rem["action_note"] = f"Canceled by {c_actor}"
                        if not rem.get("action_by"):
                            rem["action_by"] = c_actor
                    elif rem.get("status") == "pending":
                        rem["status"] = "skipped"
                record.steps = [dict(item) for item in step_plan]
                record.status = ExecutionStatus.FAILED
                record.error_message = mask_secrets_in_text(
                    error_msg or f"Pipeline canceled by {c_actor}.",
                    secret_values,
                )
            elif not all_passed:
                for rem in step_plan:
                    if rem.get("status") == "pending":
                        rem["status"] = "skipped"
                record.steps = [dict(item) for item in step_plan]
                record.error_message = mask_secrets_in_text(error_msg, secret_values)
                record.status = ExecutionStatus.FAILED
            else:
                record.steps = [dict(item) for item in step_plan]
                record.error_message = mask_secrets_in_text(error_msg, secret_values)
                recompute_execution_status(record)

            self._log_broker.set_steps(record.id, record.steps)

        except InterruptedError as exc:
            safe_err = mask_secrets_in_text(str(exc), secret_values)
            logger.info("[%s] Pipeline canceled: %s", record.id, safe_err)
            record.status = ExecutionStatus.FAILED
            record.error_message = safe_err
            self._log_broker.append(record.id, "error", safe_err)

        except Exception as exc:
            safe_err = mask_secrets_in_text(str(exc), secret_values)
            logger.error("[%s] Pipeline execution failed: %s", record.id, safe_err)
            record.status = ExecutionStatus.FAILED
            record.error_message = safe_err
            self._log_broker.append(record.id, "error", f"Execution error: {safe_err}")

        finally:
            if workspace_dir is not None and effective_config.pipeline.secure_cleanup:
                record.cleanup_verified = secure_cleanup_workspace(workspace_dir, record.id)
            elif workspace_dir is None:
                record.cleanup_verified = True

            record.total_duration_ms = int((time.monotonic() - overall_start) * 1000)
            record.finished_at = ExecutionRecord.utc_now_iso()
            self._repository.update_execution(record)
            self._log_broker.set_steps(record.id, record.steps)
            self._log_broker.append(
                record.id,
                "system",
                f"Pipeline finished with status '{record.status.value}' in {record.total_duration_ms} ms (cleanup_verified={record.cleanup_verified}).",
            )
            self._log_broker.mark_done(record.id, record.status.value)
            logger.info(
                "[%s] Pipeline finished with status '%s' in %d ms (cleanup_verified=%s).",
                record.id,
                record.status.value,
                record.total_duration_ms,
                record.cleanup_verified,
            )
