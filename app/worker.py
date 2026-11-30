"""Non-blocking background pipeline worker pool with explicit FIFO queue tracking."""

from __future__ import annotations

from collections import deque
from concurrent.futures import Future
from dataclasses import asdict, dataclass
from pathlib import Path
import threading
import time
from typing import Any

from app.config import AppConfig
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
    load_repository_pipeline_steps,
)


@dataclass(slots=True)
class _QueuedTask:
    record: ExecutionRecord
    context: GitLabContext
    config_override: AppConfig | None
    future: Future[None]


class PipelineWorkerManager:
    """Executes webhook-triggered pipelines asynchronously using an explicit bounded FIFO queue."""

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
                self._active_threads.discard(current)
                self._dispatch_locked()
                if not self._pending_queue and not self._active_jobs:
                    self._idle_cond.notify_all()

    def _set_active_status(self, execution_id: str, status_value: str) -> None:
        with self._lock:
            entry = self._active_jobs.get(execution_id)
            if entry is not None:
                entry["status"] = status_value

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
            record.variables = updated_env

            record.status = ExecutionStatus.RUNNING
            self._set_active_status(record.id, ExecutionStatus.RUNNING.value)

            steps, config_source = load_repository_pipeline_steps(
                workspace_dir,
                effective_config,
                gitlab_env=updated_env,
                changed_files=[f["path"] for f in record.changed_files],
            )
            record.pipeline_config_source = config_source

            # Pre-populate the full step plan (pending = about to run) before step 1 begins
            step_plan: list[dict[str, Any]] = [
                {
                    "step_index": idx,
                    "name": spec.name,
                    "command": spec.command,
                    "stage": spec.stage,
                    "config_file": spec.config_file,
                    "exit_code": None,
                    "stdout": "",
                    "stderr": "",
                    "duration_ms": 0,
                    "status": "pending",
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
                self._log_broker.append(record.id, stream_name, text)

            def _mark_step_running(step_idx: int, _spec: PipelineStepSpec) -> None:
                if 1 <= step_idx <= len(step_plan):
                    step_plan[step_idx - 1]["status"] = "running"
                    record.steps = [dict(item) for item in step_plan]
                    self._repository.update_execution(record)
                    self._log_broker.set_steps(record.id, record.steps)

            def _persist_step_progress(partial_steps: list[PipelineStepResult]) -> None:
                for step_res in partial_steps:
                    if 1 <= step_res.step_index <= len(step_plan):
                        step_plan[step_res.step_index - 1] = asdict(step_res)
                failed_indices = [s.step_index for s in partial_steps if s.status == "failed"]
                if failed_indices:
                    first_failed_idx = min(failed_indices)
                    for rem in step_plan:
                        if int(rem.get("step_index", 0)) > first_failed_idx and rem.get("status") == "pending":
                            rem["status"] = "skipped"
                record.steps = [dict(item) for item in step_plan]
                self._repository.update_execution(record)
                self._log_broker.set_steps(record.id, record.steps)

            step_results, all_passed, error_msg = execute_pipeline_steps(
                workspace_dir=workspace_dir,
                steps=steps,
                gitlab_env=updated_env,
                config=effective_config,
                execution_id=record.id,
                on_output=_emit_live_line,
                on_step_complete=_persist_step_progress,
                on_step_start=_mark_step_running,
            )
            for step_res in step_results:
                if 1 <= step_res.step_index <= len(step_plan):
                    step_plan[step_res.step_index - 1] = asdict(step_res)
            if not all_passed:
                for rem in step_plan:
                    if rem.get("status") == "pending":
                        rem["status"] = "skipped"
            record.steps = [dict(item) for item in step_plan]
            record.error_message = error_msg
            record.status = ExecutionStatus.SUCCEEDED if all_passed else ExecutionStatus.FAILED
            self._log_broker.set_steps(record.id, record.steps)

        except Exception as exc:
            logger.exception("[%s] Pipeline execution failed: %s", record.id, exc)
            record.status = ExecutionStatus.FAILED
            record.error_message = str(exc)
            self._log_broker.append(record.id, "error", f"Execution error: {exc}")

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
