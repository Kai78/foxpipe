"""Thread-safe in-memory log stream broker for real-time execution output."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
from typing import Any

from app.models import ExecutionRecord, ExecutionStatus


def _utc_hms() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


@dataclass
class _ExecutionStreamState:
    status: str = "queued"
    done: bool = False
    next_seq: int = 1
    chunks: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=4000))
    steps: list[dict[str, Any]] = field(default_factory=list)


class ExecutionLogBroker:
    """Thread-safe ring-buffered log stream broker keyed by execution ID."""

    def __init__(self, max_executions: int = 100) -> None:
        self._lock = threading.RLock()
        self._streams: dict[str, _ExecutionStreamState] = {}
        self._order: deque[str] = deque()
        self._max_executions = max(10, max_executions)

    def init_stream(self, execution_id: str, status: str = "queued") -> None:
        """Create or reset a live stream buffer for an execution."""
        with self._lock:
            if execution_id not in self._streams:
                self._streams[execution_id] = _ExecutionStreamState(status=status)
                self._order.append(execution_id)
                self._evict_if_needed()
            else:
                self._streams[execution_id].status = status

    def set_status(self, execution_id: str, status: str) -> None:
        """Update current lifecycle status on the stream without closing it."""
        with self._lock:
            state = self._streams.get(execution_id)
            if state is None:
                self.init_stream(execution_id, status=status)
                return
            state.status = status
            if status in {"queued", "cloning", "running"}:
                state.done = False

    def reopen_stream(self, execution_id: str, status: str = "running") -> None:
        """Re-activate a previously completed stream when a single step is confirmed or rerun."""
        with self._lock:
            state = self._streams.get(execution_id)
            if state is None:
                self.init_stream(execution_id, status=status)
                return
            state.status = status
            state.done = False

    def set_steps(self, execution_id: str, steps: list[dict[str, Any]]) -> None:
        """Store the full step plan (completed, running, pending, skipped) for live visualization."""
        with self._lock:
            state = self._streams.get(execution_id)
            if state is None:
                self.init_stream(execution_id)
                state = self._streams[execution_id]
            state.steps = [dict(step) for step in steps]

    def append(self, execution_id: str, stream: str, text: str) -> None:
        """Append one or more output lines with monotonic sequence numbers."""
        lines = text.splitlines() if text else [""]
        if not lines:
            return
        ts = _utc_hms()
        with self._lock:
            state = self._streams.get(execution_id)
            if state is None:
                self.init_stream(execution_id)
                state = self._streams[execution_id]
            for line in lines:
                state.chunks.append(
                    {
                        "seq": state.next_seq,
                        "ts": ts,
                        "stream": stream,
                        "text": line,
                    }
                )
                state.next_seq += 1

    def mark_done(self, execution_id: str, status: str) -> None:
        """Mark execution stream complete so polling clients can finish cleanly."""
        with self._lock:
            state = self._streams.get(execution_id)
            if state is None:
                self.init_stream(execution_id, status=status)
                state = self._streams[execution_id]
            state.status = status
            state.done = True

    def read_since(
        self,
        execution_id: str,
        after_seq: int = 0,
        fallback_record: ExecutionRecord | None = None,
    ) -> dict[str, Any]:
        """Return incremental stream chunks newer than after_seq."""
        safe_after = max(0, int(after_seq))
        with self._lock:
            state = self._streams.get(execution_id)
            if state is not None:
                chunks = [c for c in state.chunks if c["seq"] > safe_after]
                latest_seq = state.chunks[-1]["seq"] if state.chunks else max(safe_after, state.next_seq - 1)
                steps = (
                    [dict(s) for s in state.steps]
                    if state.steps
                    else ([dict(s) for s in fallback_record.steps] if fallback_record is not None else [])
                )
                return {
                    "execution_id": execution_id,
                    "status": state.status,
                    "done": state.done,
                    "next_seq": latest_seq,
                    "chunks": chunks,
                    "steps": steps,
                }

        if fallback_record is not None:
            hydrated = self._hydrate_from_record(fallback_record)
            chunks = [c for c in hydrated if c["seq"] > safe_after]
            latest_seq = hydrated[-1]["seq"] if hydrated else safe_after
            is_done = fallback_record.status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED}
            return {
                "execution_id": execution_id,
                "status": fallback_record.status.value,
                "done": is_done,
                "next_seq": latest_seq,
                "chunks": chunks,
                "steps": [dict(s) for s in fallback_record.steps],
            }

        return {
            "execution_id": execution_id,
            "status": "unknown",
            "done": True,
            "next_seq": safe_after,
            "chunks": [],
            "steps": [],
        }

    def _hydrate_from_record(self, record: ExecutionRecord) -> list[dict[str, Any]]:
        """Build deterministic replay lines from a persisted ExecutionRecord."""
        chunks: list[dict[str, Any]] = []
        seq = 1
        base_ts = (record.started_at or record.created_at or "")[11:19] or "00:00:00"

        def push(stream: str, text: str) -> None:
            nonlocal seq
            for line in (text.splitlines() or [text]):
                chunks.append({"seq": seq, "ts": base_ts, "stream": stream, "text": line})
                seq += 1

        ref_label = record.tag_name or record.branch_name or "default"
        push(
            "system",
            f"Execution {record.id} ({record.event_name} on {record.project_namespace or record.project_name} @ {ref_label})",
        )
        if record.pipeline_config_source:
            push("system", f"Pipeline config source: {record.pipeline_config_source}")

        for step in record.steps:
            idx = step.get("step_index", "?")
            name = step.get("name", "Step")
            exit_code = step.get("exit_code", 0)
            dur = step.get("duration_ms", 0)
            push("step", f"Step {idx}: {name} (exit={exit_code}, {dur} ms)")
            cmd = step.get("command")
            if cmd:
                push("cmd", f"$ {cmd}")
            stdout = step.get("stdout") or ""
            if stdout:
                push("stdout", stdout)
            stderr = step.get("stderr") or ""
            if stderr:
                push("stderr", stderr)

        if record.error_message:
            push("error", f"Error: {record.error_message}")

        if record.status in {ExecutionStatus.SUCCEEDED, ExecutionStatus.FAILED}:
            push(
                "system",
                f"Finished with status '{record.status.value}' in {record.total_duration_ms} ms (cleanup_verified={record.cleanup_verified}).",
            )
        return chunks

    def _evict_if_needed(self) -> None:
        while len(self._streams) > self._max_executions and self._order:
            oldest_id = self._order.popleft()
            candidate = self._streams.get(oldest_id)
            if candidate is not None and not candidate.done:
                self._order.append(oldest_id)
                break
            self._streams.pop(oldest_id, None)
