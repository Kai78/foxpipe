"""Non-blocking background pipeline worker pool."""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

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
from app.pipeline_runner import execute_pipeline_steps, load_repository_pipeline_steps


class PipelineWorkerManager:
    """Executes webhook-triggered pipelines asynchronously in a bounded worker pool."""

    def __init__(
        self,
        config: AppConfig,
        repository: AbstractAuditRepository,
        log_broker: ExecutionLogBroker | None = None,
    ) -> None:
        self._config = config
        self._repository = repository
        self._log_broker = log_broker or ExecutionLogBroker()
        self._executor = ThreadPoolExecutor(
            max_workers=config.pipeline.max_background_workers,
            thread_name_prefix="pipeline-worker",
        )

    def set_repository(self, repository: AbstractAuditRepository) -> None:
        """Swap the active audit repository at runtime (e.g. SQLite <-> PostgreSQL/MariaDB)."""
        self._repository = repository

    def submit(
        self,
        record: ExecutionRecord,
        context: GitLabContext,
        config_override: AppConfig | None = None,
    ) -> Future[None]:
        """Enqueue a pipeline execution and return immediately without blocking the webhook."""
        logger = get_logger()
        ref_label = record.branch_name or record.tag_name or "default"
        self._log_broker.init_stream(record.id, status=record.status.value)
        self._log_broker.append(
            record.id,
            "system",
            f"Queued execution {record.id} ({record.event_name} on {record.project_namespace or record.project_name} @ {ref_label}).",
        )
        logger.info(
            "[%s] Webhook accepted (%s on %s / %s). Queued for background processing.",
            record.id,
            record.event_name,
            record.project_name,
            ref_label,
        )
        return self._executor.submit(self._run_pipeline, record, context, config_override)

    def shutdown(self, wait: bool = True) -> None:
        """Gracefully shut down the background worker pool."""
        self._executor.shutdown(wait=wait)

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
            if record.rerun_of_id:
                updated_env["PIPELINE_RERUN_OF"] = record.rerun_of_id
            if record.changed_files:
                updated_env["GITLAB_CHANGED_FILES"] = ",".join(f["path"] for f in record.changed_files)
                updated_env["GITLAB_CHANGED_FILES_COUNT"] = str(len(record.changed_files))
            record.variables = updated_env

            record.status = ExecutionStatus.RUNNING
            self._repository.update_execution(record)
            self._log_broker.set_status(record.id, ExecutionStatus.RUNNING.value)

            steps, config_source = load_repository_pipeline_steps(workspace_dir, effective_config)
            record.pipeline_config_source = config_source
            self._log_broker.append(
                record.id,
                "system",
                f"Loaded {len(steps)} pipeline step(s) from '{config_source}'.",
            )
            logger.info(
                "[%s] Loaded %d pipeline step(s) from '%s'.",
                record.id,
                len(steps),
                config_source,
            )

            def _emit_live_line(stream_name: str, text: str) -> None:
                self._log_broker.append(record.id, stream_name, text)

            def _persist_step_progress(partial_steps: list[PipelineStepResult]) -> None:
                record.steps = [asdict(step) for step in partial_steps]
                self._repository.update_execution(record)

            step_results, all_passed, error_msg = execute_pipeline_steps(
                workspace_dir=workspace_dir,
                steps=steps,
                gitlab_env=updated_env,
                config=effective_config,
                execution_id=record.id,
                on_output=_emit_live_line,
                on_step_complete=_persist_step_progress,
            )
            record.steps = [asdict(step) for step in step_results]
            record.error_message = error_msg
            record.status = ExecutionStatus.SUCCEEDED if all_passed else ExecutionStatus.FAILED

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
