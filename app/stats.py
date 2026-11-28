"""Visual pipeline statistics and aggregation helpers for foxpipe."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from app.models import ExecutionRecord, ExecutionStatus


def _parse_utc_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    raw = ts.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def compute_pipeline_statistics(
    records: list[ExecutionRecord],
    days: str = "all",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Aggregate execution records into metrics and chart-ready series for /statistics."""
    ref_now = now_utc or datetime.now(timezone.utc)
    clean_days = days.strip().lower() if days else "all"
    if clean_days not in {"all", "7", "30"}:
        clean_days = "all"

    filtered: list[ExecutionRecord] = []
    cutoff: datetime | None = None
    if clean_days in {"7", "30"}:
        cutoff = ref_now - timedelta(days=int(clean_days))

    for rec in records:
        if cutoff is not None:
            dt = _parse_utc_iso(rec.created_at)
            if dt is not None and dt < cutoff:
                continue
        filtered.append(rec)

    total = len(filtered)
    succeeded = sum(1 for r in filtered if r.status == ExecutionStatus.SUCCEEDED)
    failed = sum(1 for r in filtered if r.status == ExecutionStatus.FAILED)
    queued = sum(1 for r in filtered if r.status == ExecutionStatus.QUEUED)
    running = sum(1 for r in filtered if r.status in {ExecutionStatus.CLONING, ExecutionStatus.RUNNING})
    active = queued + running
    completed = succeeded + failed
    success_rate = round((succeeded / completed) * 100.0, 1) if completed > 0 else 0.0

    durations = sorted(r.total_duration_ms for r in filtered if r.total_duration_ms and r.total_duration_ms > 0)
    avg_duration_ms = round(sum(durations) / len(durations)) if durations else 0
    if durations:
        p95_idx = min(len(durations) - 1, max(0, int(0.95 * (len(durations) - 1))))
        p95_duration_ms = durations[p95_idx]
    else:
        p95_duration_ms = 0

    clone_durations = [r.clone_duration_ms for r in filtered if r.clone_duration_ms and r.clone_duration_ms > 0]
    avg_clone_ms = round(sum(clone_durations) / len(clone_durations)) if clone_durations else 0

    cleanup_verified_count = sum(1 for r in filtered if r.cleanup_verified)
    cleanup_rate = round((cleanup_verified_count / total) * 100.0, 1) if total > 0 else 0.0
    total_steps = sum(len(r.steps or []) for r in filtered)

    # SVG Donut Chart segments (r = 44, circumference = 2 * pi * 44 = 276.46)
    circumference = 276.46
    raw_status_items = [
        ("succeeded", "Succeeded", succeeded, "#10b981", "text-emerald-700 dark:text-emerald-400", "bg-emerald-500"),
        ("failed", "Failed", failed, "#f43f5e", "text-rose-700 dark:text-rose-400", "bg-rose-500"),
        ("running", "Running", running, "#2563eb", "text-blue-700 dark:text-blue-400", "bg-blue-600"),
        ("queued", "Queued", queued, "#f59e0b", "text-amber-700 dark:text-amber-400", "bg-amber-500"),
    ]
    status_breakdown: list[dict[str, Any]] = []
    cumulative_offset = 0.0
    for key, label, count, color_hex, text_cls, bar_cls in raw_status_items:
        pct = round((count / total) * 100.0, 1) if total > 0 else 0.0
        arc_len = (count / total) * circumference if total > 0 else 0.0
        status_breakdown.append(
            {
                "key": key,
                "label": label,
                "count": count,
                "pct": pct,
                "color_hex": color_hex,
                "text_class": text_cls,
                "bar_class": bar_cls,
                "dash_array": f"{arc_len:.2f} {circumference:.2f}",
                "dash_offset": f"{-cumulative_offset:.2f}",
            }
        )
        cumulative_offset += arc_len

    # Daily bar chart series (14-day window ending today UTC, or including most recent dates)
    day_buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"succeeded": 0, "failed": 0, "active": 0, "total": 0})
    for r in filtered:
        dt = _parse_utc_iso(r.created_at)
        date_key = dt.strftime("%Y-%m-%d") if dt else (r.created_at[:10] if r.created_at else ref_now.strftime("%Y-%m-%d"))
        day_buckets[date_key]["total"] += 1
        if r.status == ExecutionStatus.SUCCEEDED:
            day_buckets[date_key]["succeeded"] += 1
        elif r.status == ExecutionStatus.FAILED:
            day_buckets[date_key]["failed"] += 1
        else:
            day_buckets[date_key]["active"] += 1

    window_days = 14 if clean_days in {"all", "7", "30"} else 14
    if clean_days == "7":
        window_days = 7
    base_dates = [(ref_now.date() - timedelta(days=offset)).isoformat() for offset in range(window_days - 1, -1, -1)]
    # If records contain historical dates outside recent window and total inside base_dates is 0, show top 14 recorded dates
    if total > 0 and sum(day_buckets[d]["total"] for d in base_dates) == 0:
        base_dates = sorted(day_buckets.keys())[-14:]

    max_daily = max((day_buckets[d]["total"] for d in base_dates), default=0)
    scale_max = max(1, max_daily)
    daily_series: list[dict[str, Any]] = []
    for d_str in base_dates:
        counts = day_buckets[d_str]
        short_label = d_str[5:]  # MM-DD
        s_cnt = counts["succeeded"]
        f_cnt = counts["failed"]
        a_cnt = counts["active"]
        t_cnt = counts["total"]
        daily_series.append(
            {
                "date": d_str,
                "short_label": short_label,
                "total": t_cnt,
                "succeeded": s_cnt,
                "failed": f_cnt,
                "active": a_cnt,
                "succeeded_pct": round((s_cnt / scale_max) * 100.0, 1),
                "failed_pct": round((f_cnt / scale_max) * 100.0, 1),
                "active_pct": round((a_cnt / scale_max) * 100.0, 1),
            }
        )

    # Event breakdown
    event_map: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "succeeded": 0, "failed": 0})
    for r in filtered:
        ev = r.event_name or r.object_kind or "Webhook"
        event_map[ev]["total"] += 1
        if r.status == ExecutionStatus.SUCCEEDED:
            event_map[ev]["succeeded"] += 1
        elif r.status == ExecutionStatus.FAILED:
            event_map[ev]["failed"] += 1

    event_breakdown = []
    for ev_name, counts in sorted(event_map.items(), key=lambda kv: (-kv[1]["total"], kv[0])):
        ev_completed = counts["succeeded"] + counts["failed"]
        event_breakdown.append(
            {
                "event_name": ev_name,
                "total": counts["total"],
                "succeeded": counts["succeeded"],
                "failed": counts["failed"],
                "pass_rate": round((counts["succeeded"] / ev_completed) * 100.0, 1) if ev_completed > 0 else 0.0,
                "pct_of_total": round((counts["total"] / total) * 100.0, 1) if total > 0 else 0.0,
            }
        )

    # Repository breakdown
    repo_map: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"total": 0, "succeeded": 0, "failed": 0, "durations": []}
    )
    for r in filtered:
        repo_name = r.project_namespace or r.project_name or "unknown"
        repo_map[repo_name]["total"] += 1
        if r.status == ExecutionStatus.SUCCEEDED:
            repo_map[repo_name]["succeeded"] += 1
        elif r.status == ExecutionStatus.FAILED:
            repo_map[repo_name]["failed"] += 1
        if r.total_duration_ms and r.total_duration_ms > 0:
            repo_map[repo_name]["durations"].append(r.total_duration_ms)

    max_repo_total = max((v["total"] for v in repo_map.values()), default=1)
    repo_breakdown = []
    for repo_name, info in sorted(repo_map.items(), key=lambda kv: (-kv[1]["total"], kv[0]))[:8]:
        r_comp = info["succeeded"] + info["failed"]
        r_durs = info["durations"]
        repo_breakdown.append(
            {
                "project": repo_name,
                "total": info["total"],
                "succeeded": info["succeeded"],
                "failed": info["failed"],
                "pass_rate": round((info["succeeded"] / r_comp) * 100.0, 1) if r_comp > 0 else 0.0,
                "avg_duration_ms": round(sum(r_durs) / len(r_durs)) if r_durs else 0,
                "pct_of_max": round((info["total"] / max_repo_total) * 100.0, 1),
            }
        )

    # Trigger user breakdown
    user_map: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"name": "", "username": "", "total": 0, "succeeded": 0, "failed": 0}
    )
    for r in filtered:
        uname = r.triggered_by_username or r.triggered_by_name or "unknown"
        entry = user_map[uname]
        entry["name"] = r.triggered_by_name or uname
        entry["username"] = r.triggered_by_username or ""
        entry["total"] += 1
        if r.status == ExecutionStatus.SUCCEEDED:
            entry["succeeded"] += 1
        elif r.status == ExecutionStatus.FAILED:
            entry["failed"] += 1

    max_user_total = max((v["total"] for v in user_map.values()), default=1)
    user_breakdown = []
    for _, info in sorted(user_map.items(), key=lambda kv: (-kv[1]["total"], kv[0]))[:8]:
        u_comp = info["succeeded"] + info["failed"]
        user_breakdown.append(
            {
                "name": info["name"],
                "username": info["username"],
                "total": info["total"],
                "succeeded": info["succeeded"],
                "failed": info["failed"],
                "pass_rate": round((info["succeeded"] / u_comp) * 100.0, 1) if u_comp > 0 else 0.0,
                "pct_of_max": round((info["total"] / max_user_total) * 100.0, 1),
            }
        )

    # Duration histogram buckets
    buckets = [
        ("< 1s", 0, 1000),
        ("1s – 5s", 1000, 5000),
        ("5s – 30s", 5000, 30000),
        ("30s+", 30000, 10**12),
    ]
    bucket_counts = []
    max_bucket = 1
    raw_bucket_vals = []
    for label, lo, hi in buckets:
        cnt = sum(1 for d in durations if lo <= d < hi)
        raw_bucket_vals.append((label, cnt))
        if cnt > max_bucket:
            max_bucket = cnt
    for label, cnt in raw_bucket_vals:
        bucket_counts.append(
            {
                "label": label,
                "count": cnt,
                "pct": round((cnt / len(durations)) * 100.0, 1) if durations else 0.0,
                "bar_pct": round((cnt / max_bucket) * 100.0, 1) if durations else 0.0,
            }
        )

    return {
        "days": clean_days,
        "total": total,
        "succeeded": succeeded,
        "failed": failed,
        "active": active,
        "queued": queued,
        "running": running,
        "completed": completed,
        "success_rate": success_rate,
        "avg_duration_ms": avg_duration_ms,
        "p95_duration_ms": p95_duration_ms,
        "avg_clone_ms": avg_clone_ms,
        "cleanup_verified_count": cleanup_verified_count,
        "cleanup_rate": cleanup_rate,
        "total_steps": total_steps,
        "status_breakdown": status_breakdown,
        "daily_series": daily_series,
        "daily_max": max_daily,
        "event_breakdown": event_breakdown,
        "repo_breakdown": repo_breakdown,
        "user_breakdown": user_breakdown,
        "duration_buckets": bucket_counts,
    }
