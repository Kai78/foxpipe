"""Repository pipeline discovery, parsing, and execution powered by firecow/gitlab-ci-local."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

import yaml

from app.config import PROJECT_ROOT, AppConfig
from app.logging_config import get_logger
from app.models import PipelineStepResult
from app.variables_service import mask_command_args, mask_secrets_in_text

FOXPIPE_GENERATED_CI_PREFIX = ".gitlab-ci-local.foxpipe"
_SKIP_SCAN_DIRS = {
    ".git",
    ".gitlab-ci-local",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
}
_GITLAB_RESERVED_KEYS = {
    "stages",
    "variables",
    "image",
    "services",
    "before_script",
    "after_script",
    "cache",
    "include",
    "default",
    "workflow",
    "pages",
}
_NOISE_STDERR_PREFIXES = (
    "Unable to retrieve default remote branch",
    "Command failed with exit code ",
    "fatal: ref refs/remotes/origin/HEAD",
    "fatal: not a git repository",
    "Stopping at filesystem boundary",
    "Using fallback git ",
    "error: No such remote ",
)


@dataclass(slots=True)
class PipelineStepSpec:
    """Single executable job/step resolved via gitlab-ci-local or fallback defaults."""

    name: str
    command: str
    stage: str = ""
    when: str = "on_success"
    allow_failure: bool = False
    config_file: str = ""
    job_name: str = ""
    exec_file: str = ""
    exec_cwd: str = ""


@dataclass
class _JobRuntimeState:
    spec: PipelineStepSpec
    step_index: int
    match_name: str
    started_monotonic: float = 0.0
    stdout_lines: list[str] | None = None
    stderr_lines: list[str] | None = None
    commands: list[str] | None = None
    finished: bool = False
    result: PipelineStepResult | None = None

    def __post_init__(self) -> None:
        if self.stdout_lines is None:
            self.stdout_lines = []
        if self.stderr_lines is None:
            self.stderr_lines = []
        if self.commands is None:
            self.commands = []


def resolve_gitlab_ci_local_bin(config: AppConfig) -> str:
    """Locate the gitlab-ci-local CLI binary from config, node_modules, or PATH."""
    configured = (config.pipeline.gitlab_ci_local_bin or "").strip()
    if configured:
        candidate = Path(configured)
        if not candidate.is_absolute():
            candidate = (PROJECT_ROOT / candidate).resolve()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
        found = shutil.which(configured)
        if found:
            return found
        raise FileNotFoundError(
            f"Configured gitlab-ci-local binary not found or not executable: {configured}"
        )

    local_bin = PROJECT_ROOT / "node_modules" / ".bin" / "gitlab-ci-local"
    if local_bin.is_file() and os.access(local_bin, os.X_OK):
        return str(local_bin)

    system_bin = shutil.which("gitlab-ci-local")
    if system_bin:
        return system_bin

    raise FileNotFoundError(
        "gitlab-ci-local CLI was not found in node_modules/.bin or PATH. Install gitlab-ci-local or set pipeline.gitlab_ci_local_bin."
    )


def validate_gitlab_ci_local_bin(raw_bin: str) -> str:
    """Validate an optional custom path or command name for gitlab-ci-local."""
    cleaned = (raw_bin or "").strip()
    if not cleaned:
        return ""
    candidate = Path(cleaned)
    if not candidate.is_absolute():
        candidate = (PROJECT_ROOT / candidate).resolve()
    if candidate.is_file() and os.access(candidate, os.X_OK):
        return cleaned
    found = shutil.which(cleaned)
    if found:
        return cleaned
    raise ValueError(
        f"Configured gitlab-ci-local path was not found or is not executable: {cleaned}"
    )


def get_gitlab_ci_local_status(config: AppConfig) -> dict[str, Any]:
    """Return configured mode, resolved path, and availability status for gitlab-ci-local."""
    configured = (config.pipeline.gitlab_ci_local_bin or "").strip()
    try:
        resolved = resolve_gitlab_ci_local_bin(config)
        return {
            "configured_path": configured,
            "resolved_path": resolved,
            "found": True,
            "mode": "custom" if configured else "auto",
            "error": "",
        }
    except FileNotFoundError as exc:
        return {
            "configured_path": configured,
            "resolved_path": "",
            "found": False,
            "mode": "custom" if configured else "auto",
            "error": str(exc),
        }


def _ensure_rsync_shim() -> Path:
    """Ensure executable app/bin/rsync shim exists for slim containers without system rsync."""
    shim_dir = (PROJECT_ROOT / "app" / "bin").resolve()
    shim_bin = shim_dir / "rsync"
    source_py = (PROJECT_ROOT / "app" / "rsync_shim.py").resolve()
    needs_write = (not shim_bin.is_file()) or shim_bin.stat().st_size == 0
    if needs_write and source_py.is_file():
        shim_dir.mkdir(parents=True, exist_ok=True)
        shim_bin.write_text(source_py.read_text(encoding="utf-8"), encoding="utf-8")
        os.chmod(shim_bin, 0o755)
    elif shim_bin.is_file() and not os.access(shim_bin, os.X_OK):
        os.chmod(shim_bin, 0o755)
    return shim_dir


def _has_container_runtime() -> bool:
    return bool(shutil.which("docker") or shutil.which("podman"))


def _build_exec_env(
    workspace_dir: Path,
    gitlab_env: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build subprocess environment with webhook variables and bundled rsync fallback if needed."""
    exec_env = os.environ.copy()
    if gitlab_env:
        for key, value in gitlab_env.items():
            if value is not None:
                exec_env[str(key)] = str(value).replace("\x00", "")
    if extra_env:
        for key, value in extra_env.items():
            if value is not None:
                exec_env[str(key)] = str(value).replace("\x00", "")
    exec_env["PIPELINE_WORKSPACE_DIR"] = str(workspace_dir)

    shim_dir = str(_ensure_rsync_shim())
    current_path = exec_env.get("PATH", "")
    if shutil.which("rsync", path=current_path) is None:
        parts = [p for p in current_path.split(os.pathsep) if p]
        if shim_dir not in parts:
            exec_env["PATH"] = f"{shim_dir}{os.pathsep}{current_path}" if current_path else shim_dir

    # Suppress predefined CI variable override warnings for webhook-supplied CI_* / GITLAB_* vars
    all_keys = set(gitlab_env or {}) | set(extra_env or {})
    predefined_overrides = [k for k in all_keys if k.startswith("CI_") or k.startswith("GITLAB_")]
    if predefined_overrides:
        existing = [x.strip() for x in exec_env.get("GCL_IGNORE_PREDEFINED_VARS", "").split(",") if x.strip()]
        merged = sorted(set(existing) | set(predefined_overrides))
        exec_env["GCL_IGNORE_PREDEFINED_VARS"] = ",".join(merged)

    return exec_env


def _build_variable_args(gitlab_env: dict[str, str] | None) -> list[str]:
    """Convert exported webhook variables into --variable=KEY=VALUE CLI flags for gitlab-ci-local."""
    if not gitlab_env:
        return []
    args: list[str] = []
    for key, value in gitlab_env.items():
        clean_key = str(key).strip()
        if not clean_key:
            continue
        clean_val = str(value if value is not None else "").replace("\x00", "")
        if clean_key.startswith("CI_") and clean_val == "":
            continue
        args.append(f"--variable={clean_key}={clean_val}")
    return args


def _build_executor_args(config: AppConfig) -> list[str]:
    """Translate foxpipe executor and isolation settings into gitlab-ci-local CLI flags."""
    args: list[str] = []
    mode = (config.pipeline.executor or "shell").strip().lower()
    if mode == "shell" or (mode == "auto" and not _has_container_runtime()):
        args.append("--force-shell-executor")
    args.append("--shell-isolation" if config.pipeline.shell_isolation else "--no-shell-isolation")
    return args


def _ensure_git_repo_for_gitlab_ci_local(workspace_dir: Path) -> None:
    """Ensure workspace_dir is a valid git repository so gitlab-ci-local's git ls-files check succeeds."""
    if (workspace_dir / ".git").exists():
        return
    subprocess.run(["git", "init", "-q"], cwd=str(workspace_dir), check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.name", "foxpipe"], cwd=str(workspace_dir), check=True, capture_output=True, text=True)
    subprocess.run(["git", "config", "user.email", "foxpipe@localhost"], cwd=str(workspace_dir), check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "-A"], cwd=str(workspace_dir), check=False, capture_output=True, text=True)
    subprocess.run(
        ["git", "commit", "--allow-empty", "-q", "-m", "Initialize ephemeral workspace"],
        cwd=str(workspace_dir),
        check=False,
        capture_output=True,
        text=True,
    )


def _format_script_preview(script_val: Any, fallback_job_name: str) -> str:
    """Extract a readable command summary from a GitLab CI job's script section."""
    if isinstance(script_val, list):
        lines = [str(item).strip() for item in script_val if str(item).strip()]
        if lines:
            return " && ".join(lines)
    elif isinstance(script_val, str) and script_val.strip():
        return script_val.strip()
    return f"gitlab-ci-local {fallback_job_name}"


def _extract_legacy_step_list(raw_data: Any) -> list[PipelineStepSpec]:
    """Extract legacy foxpipe steps/scripts/pipeline list definitions if present."""
    if not isinstance(raw_data, dict):
        return []
    raw_steps = raw_data.get("steps") or raw_data.get("scripts") or raw_data.get("pipeline")
    if not isinstance(raw_steps, list):
        return []

    steps: list[PipelineStepSpec] = []
    for index, item in enumerate(raw_steps, start=1):
        if isinstance(item, str) and item.strip():
            steps.append(PipelineStepSpec(name=f"Step {index}", command=item.strip()))
        elif isinstance(item, dict):
            cmd = item.get("command") or item.get("run") or item.get("script")
            if isinstance(cmd, list):
                cmd_str = " && ".join(str(line).strip() for line in cmd if str(line).strip())
            else:
                cmd_str = str(cmd or "").strip()
            if cmd_str:
                step_name = str(item.get("name") or f"Step {index}").strip()
                steps.append(PipelineStepSpec(name=step_name, command=cmd_str))
    return steps


def _write_generated_gitlab_ci_yaml(
    target_dir: Path,
    steps: list[PipelineStepSpec],
    suffix: str = "",
) -> str:
    """Materialize sequential steps into a valid .gitlab-ci.yml compatible file for gitlab-ci-local."""
    stages: list[str] = []
    payload: dict[str, Any] = {}
    used_names: set[str] = set()

    gen_filename = f"{FOXPIPE_GENERATED_CI_PREFIX}{suffix}.yml"
    for idx, step in enumerate(steps, start=1):
        stage_name = f"step_{idx}"
        stages.append(stage_name)

        raw_name = (step.job_name or step.name).strip() or f"Step {idx}"
        if raw_name in _GITLAB_RESERVED_KEYS or raw_name.startswith(".") or raw_name in used_names:
            raw_name = f"step_{idx}_{raw_name}"
        used_names.add(raw_name)
        step.name = raw_name
        step.job_name = raw_name
        step.stage = stage_name
        step.exec_file = gen_filename
        if not step.config_file:
            step.config_file = gen_filename

        payload[raw_name] = {
            "stage": stage_name,
            "script": [step.command.strip()],
        }

    doc: dict[str, Any] = {"stages": stages, **payload}
    target = target_dir / gen_filename
    target.write_text(yaml.safe_dump(doc, sort_keys=False, default_flow_style=False), encoding="utf-8")
    return gen_filename


def _extract_json_array(raw_stdout: str) -> list[dict[str, Any]]:
    """Extract the JSON job array emitted by gitlab-ci-local --list-json."""
    text = raw_stdout.strip()
    if not text:
        return []
    decoder = json.JSONDecoder()
    candidates: list[int] = []
    for match in re.finditer(r"(?m)^\[", text):
        candidates.append(match.start())
    pos = text.find("[")
    while pos != -1:
        if pos not in candidates:
            candidates.append(pos)
        pos = text.find("[", pos + 1)

    for start_idx in candidates:
        try:
            parsed, _ = decoder.raw_decode(text, start_idx)
            if isinstance(parsed, list) and (
                not parsed or all(isinstance(item, dict) and "name" in item for item in parsed)
            ):
                return parsed
        except json.JSONDecodeError:
            continue
    return []


def _strip_leading_rel_prefix(value: str) -> str:
    clean = value.strip()
    while clean.startswith("./"):
        clean = clean[2:]
    return clean.lstrip("/")


def _find_matching_files(
    workspace_dir: Path,
    filename: str,
    discover_subdirectories: bool,
) -> list[str]:
    """Locate matching CI config files at root and optionally across subdirectories."""
    clean_name = _strip_leading_rel_prefix(filename)
    if not clean_name:
        return []

    workspace_resolved = workspace_dir.resolve()
    if "/" in clean_name:
        candidate = (workspace_dir / clean_name).resolve()
        if candidate.is_relative_to(workspace_resolved) and candidate.is_file():
            return [candidate.relative_to(workspace_resolved).as_posix()]
        return []

    matches: list[str] = []
    root_candidate = (workspace_dir / clean_name).resolve()
    if root_candidate.is_relative_to(workspace_resolved) and root_candidate.is_file():
        matches.append(clean_name)

    if not discover_subdirectories:
        return matches

    sub_matches: list[str] = []
    for root, dirs, files in os.walk(workspace_dir):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_SCAN_DIRS and not d.startswith(".gitlab-ci-local"))
        rel_root = Path(root).resolve().relative_to(workspace_resolved)
        if rel_root == Path("."):
            continue
        if clean_name in files:
            candidate = (Path(root) / clean_name).resolve()
            if (
                candidate.is_relative_to(workspace_resolved)
                and candidate.is_file()
                and not candidate.name.startswith(FOXPIPE_GENERATED_CI_PREFIX)
            ):
                sub_matches.append(candidate.relative_to(workspace_resolved).as_posix())

    matches.extend(sorted(sub_matches))
    return matches


def _extract_local_includes(raw_data: Any, base_dir: Path, workspace_resolved: Path) -> set[str]:
    """Identify local CI files explicitly included by another CI config to avoid double execution."""
    if not isinstance(raw_data, dict):
        return set()
    raw_include = raw_data.get("include")
    if raw_include is None:
        return set()

    entries = raw_include if isinstance(raw_include, list) else [raw_include]
    included: set[str] = set()
    for item in entries:
        local_ref = ""
        if isinstance(item, str):
            trimmed = item.strip()
            if trimmed and not trimmed.startswith(("http://", "https://")):
                local_ref = trimmed
        elif isinstance(item, dict) and isinstance(item.get("local"), str):
            local_ref = item["local"].strip()
        if not local_ref:
            continue

        rel_clean = _strip_leading_rel_prefix(local_ref)
        for candidate_base in (workspace_resolved, base_dir):
            resolved = (candidate_base / rel_clean).resolve()
            if resolved.is_relative_to(workspace_resolved) and resolved.is_file():
                included.add(resolved.relative_to(workspace_resolved).as_posix())
                break
    return included


def _filter_by_changed_files(
    discovered_files: list[str],
    changed_files: list[str],
) -> list[str]:
    """Keep only CI files whose directory (or the CI file itself) overlaps changed_files."""
    if not discovered_files or not changed_files:
        return discovered_files

    norm_changed = [_strip_leading_rel_prefix(cf) for cf in changed_files if cf and cf.strip()]
    if not norm_changed:
        return discovered_files

    subdir_prefixes = [
        Path(path).parent.as_posix()
        for path in discovered_files
        if Path(path).parent.as_posix() != "."
    ]

    selected: list[str] = []
    for ci_path in discovered_files:
        if ci_path in norm_changed:
            selected.append(ci_path)
            continue
        ci_dir = Path(ci_path).parent.as_posix()
        if ci_dir == ".":
            # Root CI runs if a root-level file changed OR a changed file isn't owned by any subdir CI
            has_unowned_change = any(
                ("/" not in cf) or not any(cf == sub or cf.startswith(f"{sub}/") for sub in subdir_prefixes)
                for cf in norm_changed
            )
            if has_unowned_change:
                selected.append(ci_path)
        else:
            if any(cf == ci_dir or cf.startswith(f"{ci_dir}/") for cf in norm_changed):
                selected.append(ci_path)
    return selected


def _parse_with_gitlab_ci_local(
    run_cwd: Path,
    ci_exec_file: str,
    display_config_file: str,
    exec_cwd_rel: str,
    config: AppConfig,
    gitlab_env: dict[str, str] | None = None,
    raw_yaml_dict: dict[str, Any] | None = None,
    command_overrides: dict[str, str] | None = None,
    secret_values: list[str] | None = None,
) -> list[PipelineStepSpec]:
    """Invoke `gitlab-ci-local --list-json` to resolve stages, rules, extends, and jobs."""
    gcl_bin = resolve_gitlab_ci_local_bin(config)
    extra_vars = {"CI_CONFIG_PATH": display_config_file}
    ci_dir = Path(display_config_file).parent.as_posix()
    if ci_dir != ".":
        extra_vars["FOXPIPE_CI_DIR"] = ci_dir

    merged_var_dict = dict(gitlab_env or {})
    merged_var_dict.update(extra_vars)
    exec_env = _build_exec_env(run_cwd, gitlab_env, extra_vars)
    cmd = [
        gcl_bin,
        "--file",
        ci_exec_file,
        "--list-json",
        "--no-color",
        *_build_variable_args(merged_var_dict),
    ]
    proc = subprocess.run(
        cmd,
        cwd=str(run_cwd),
        env=exec_env,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=max(15, min(120, config.pipeline.step_timeout_seconds)),
    )
    if proc.returncode != 0:
        detail = mask_secrets_in_text((proc.stderr or proc.stdout or "").strip(), secret_values)
        raise RuntimeError(
            f"gitlab-ci-local failed to parse '{display_config_file}' (exit {proc.returncode}): {detail}"
        )

    jobs = _extract_json_array(proc.stdout)
    steps: list[PipelineStepSpec] = []
    for job in jobs:
        if not isinstance(job, dict):
            continue
        when_val = str(job.get("when") or "on_success").strip().lower()
        if when_val == "never":
            continue
        job_name = str(job.get("name") or "").strip()
        if not job_name:
            continue
        stage_name = str(job.get("stage") or "").strip()
        allow_failure = bool(job.get("allow_failure", False))
        cmd_preview = (command_overrides or {}).get(job_name)
        if not cmd_preview and isinstance(raw_yaml_dict, dict):
            job_block = raw_yaml_dict.get(job_name)
            if isinstance(job_block, dict):
                cmd_preview = _format_script_preview(job_block.get("script"), job_name)
        steps.append(
            PipelineStepSpec(
                name=job_name,
                job_name=job_name,
                command=cmd_preview or f"gitlab-ci-local {job_name}",
                stage=stage_name,
                when=when_val,
                allow_failure=allow_failure,
                config_file=display_config_file,
                exec_file=ci_exec_file,
                exec_cwd=exec_cwd_rel,
            )
        )
    return steps


def load_repository_pipeline_steps(
    workspace_dir: Path,
    config: AppConfig,
    gitlab_env: dict[str, str] | None = None,
    changed_files: list[str] | None = None,
    secret_values: list[str] | None = None,
) -> tuple[list[PipelineStepSpec], str]:
    """Discover and parse one or more repository CI configs via gitlab-ci-local (with default_scripts fallback)."""
    workspace_resolved = workspace_dir.resolve()
    discover_subdirs = bool(getattr(config.pipeline, "discover_subdirectories", True))
    candidates = [config.pipeline.repo_config_filename, *config.pipeline.fallback_config_filenames]

    discovered_files: list[str] = []
    for filename in candidates:
        found = _find_matching_files(workspace_dir, filename, discover_subdirectories=discover_subdirs)
        if found:
            discovered_files = found
            break

    if discovered_files:
        # Read raw YAML and deduplicate files already included via `include: local:`
        parsed_yaml_map: dict[str, Any] = {}
        included_targets: set[str] = set()
        for rel_path in discovered_files:
            file_path = workspace_dir / rel_path
            raw_text = file_path.read_text(encoding="utf-8", errors="replace")
            raw_data = yaml.safe_load(raw_text)
            parsed_yaml_map[rel_path] = raw_data
            included_targets.update(_extract_local_includes(raw_data, file_path.parent.resolve(), workspace_resolved))

        effective_files = [
            rel_path for rel_path in discovered_files if rel_path not in included_targets
        ] or discovered_files

        if bool(getattr(config.pipeline, "only_changed_directories", False)) and changed_files and len(effective_files) > 1:
            effective_files = _filter_by_changed_files(effective_files, changed_files)
            if not effective_files:
                return [], "filtered (no matching changed CI directories)"

        subdir_cwd_mode = getattr(config.pipeline, "subdir_cwd_mode", "repo_root")
        all_file_steps: list[PipelineStepSpec] = []
        used_sources: list[str] = []

        for file_idx, rel_path in enumerate(effective_files):
            raw_data = parsed_yaml_map.get(rel_path)
            rel_parent = Path(rel_path).parent.as_posix()
            if subdir_cwd_mode == "file_dir" and rel_parent != ".":
                run_cwd = (workspace_dir / rel_parent).resolve()
                exec_cwd_rel = rel_parent
                rel_exec_target = Path(rel_path).name
            else:
                run_cwd = workspace_dir
                exec_cwd_rel = ""
                rel_exec_target = rel_path

            legacy_steps = _extract_legacy_step_list(raw_data)
            if legacy_steps:
                for st in legacy_steps:
                    st.config_file = rel_path
                    st.exec_cwd = exec_cwd_rel
                gen_file = _write_generated_gitlab_ci_yaml(
                    run_cwd,
                    legacy_steps,
                    suffix=f".{file_idx}" if len(effective_files) > 1 else "",
                )
                overrides = {s.job_name or s.name: s.command for s in legacy_steps}
                parsed_steps = _parse_with_gitlab_ci_local(
                    run_cwd=run_cwd,
                    ci_exec_file=gen_file,
                    display_config_file=rel_path,
                    exec_cwd_rel=exec_cwd_rel,
                    config=config,
                    gitlab_env=gitlab_env,
                    command_overrides=overrides,
                    secret_values=secret_values,
                )
            elif isinstance(raw_data, dict):
                parsed_steps = _parse_with_gitlab_ci_local(
                    run_cwd=run_cwd,
                    ci_exec_file=rel_exec_target,
                    display_config_file=rel_path,
                    exec_cwd_rel=exec_cwd_rel,
                    config=config,
                    gitlab_env=gitlab_env,
                    raw_yaml_dict=raw_data,
                    secret_values=secret_values,
                )
            else:
                parsed_steps = []

            if parsed_steps:
                all_file_steps.extend(parsed_steps)
                used_sources.append(rel_path)

        if all_file_steps:
            if len(used_sources) > 1:
                for spec in all_file_steps:
                    ci_dir = Path(spec.config_file).parent.as_posix()
                    dir_label = "root" if ci_dir == "." else ci_dir
                    raw_name = spec.job_name or spec.name
                    spec.job_name = raw_name
                    spec.name = f"{dir_label}: {raw_name}"
            return all_file_steps, ", ".join(used_sources)

    # Fallback: materialize configured default_scripts and parse via gitlab-ci-local
    fallback_specs = [
        PipelineStepSpec(name=item.name, job_name=item.name, command=item.command)
        for item in config.pipeline.default_scripts
        if item.command.strip()
    ]
    if not fallback_specs:
        return [], "config.yaml (default_scripts)"

    gen_file = _write_generated_gitlab_ci_yaml(workspace_dir, fallback_specs)
    overrides = {s.job_name or s.name: s.command for s in fallback_specs}
    parsed_fallback = _parse_with_gitlab_ci_local(
        run_cwd=workspace_dir,
        ci_exec_file=gen_file,
        display_config_file="config.yaml (default_scripts)",
        exec_cwd_rel="",
        config=config,
        gitlab_env=gitlab_env,
        command_overrides=overrides,
        secret_values=secret_values,
    )
    return parsed_fallback, "config.yaml (default_scripts)"


def _is_noisy_git_fallback_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if any(stripped.startswith(prefix) for prefix in _NOISE_STDERR_PREFIXES):
        return True
    if stripped.startswith("PASS ") or stripped.startswith("FAIL "):
        return True
    if stripped.startswith("> "):
        return True
    return False


def build_gitlab_ci_local_command(
    gcl_bin: str,
    exec_file: str,
    config: AppConfig,
    merged_vars: dict[str, str],
    state_dir: str = "",
    only_job_name: str = "",
    manual_job_names: list[str] | None = None,
    include_needs: bool = False,
) -> list[str]:
    """Build the exact gitlab-ci-local CLI argument vector used to run a pipeline or single job."""
    cmd = [
        gcl_bin,
        "--file",
        exec_file,
        "--no-color",
        *_build_executor_args(config),
        *_build_variable_args(merged_vars),
    ]
    if state_dir:
        cmd.append(f"--state-dir={state_dir}")
    for manual_job in (manual_job_names or []):
        cleaned_manual = str(manual_job or "").strip()
        if cleaned_manual:
            cmd.extend(["--manual", cleaned_manual])
    if only_job_name.strip():
        if include_needs:
            cmd.append("--needs")
        cmd.append(only_job_name.strip())
    return cmd


def format_cli_command(cmd: list[str], exec_cwd_rel: str = "") -> str:
    """Format a command vector into a multi-line, copy-ready shell command."""
    if not cmd:
        return ""

    lines: list[str] = []
    if exec_cwd_rel and exec_cwd_rel != ".":
        lines.append(f"cd {shlex.quote(exec_cwd_rel)} &&")

    tokens = [shlex.quote(str(part)) for part in cmd]
    head = tokens[0]
    i = 1
    current_tokens = [head]
    while i < len(tokens):
        tok = tokens[i]
        raw_tok = str(cmd[i])
        # Group pair flags (--file <arg>, --variable <K=V>) cleanly on readable lines
        if raw_tok in {"--file", "--variable"} and i + 1 < len(tokens):
            pair = f"{tok} {tokens[i + 1]}"
            if raw_tok == "--variable":
                lines.append(" ".join(current_tokens))
                current_tokens = [f"  {pair}"]
            else:
                current_tokens.append(pair)
            i += 2
            continue

        if raw_tok.startswith("--state-dir="):
            lines.append(" ".join(current_tokens))
            current_tokens = [f"  {tok}"]
        else:
            current_tokens.append(tok)
        i += 1

    if current_tokens:
        lines.append(" ".join(current_tokens))

    if len(lines) == 1:
        return lines[0]

    formatted_lines: list[str] = []
    for idx, line in enumerate(lines):
        if idx < len(lines) - 1:
            if line.endswith("&&"):
                formatted_lines.append(f"{line} \\")
            else:
                formatted_lines.append(f"{line} \\")
        else:
            formatted_lines.append(line)
    return "\n".join(formatted_lines)


def execute_pipeline_steps(
    workspace_dir: Path,
    steps: list[PipelineStepSpec],
    gitlab_env: dict[str, str],
    config: AppConfig,
    execution_id: str,
    on_output: Callable[[str, str], None] | None = None,
    on_step_complete: Callable[[list[PipelineStepResult]], None] | None = None,
    on_step_start: Callable[[int, PipelineStepSpec], None] | None = None,
    on_command: Callable[[dict[str, Any]], None] | None = None,
    secret_keys: set[str] | None = None,
    secret_values: list[str] | None = None,
    cancel_event: threading.Event | None = None,
    only_job_name: str = "",
    manual_job_names: list[str] | None = None,
) -> tuple[list[PipelineStepResult], bool, str]:
    """Execute one or more gitlab-ci-local pipelines sequentially with unified live log streaming."""
    logger = get_logger()
    if not steps:
        return [], True, ""

    _ensure_git_repo_for_gitlab_ci_local(workspace_dir)
    gcl_bin = resolve_gitlab_ci_local_bin(config)

    # Group steps cleanly by (exec_file / config_file, exec_cwd) preserving global 1-based step_index
    indexed_steps = [(idx, spec) for idx, spec in enumerate(steps, start=1)]
    groups: list[tuple[str, str, str, list[tuple[int, PipelineStepSpec]]]] = []

    has_explicit_exec_files = all(bool(spec.exec_file or spec.config_file) for spec in steps)
    if not has_explicit_exec_files:
        # Direct caller passed manual PipelineStepSpec objects (e.g. unit test) -> materialize one generated CI file
        gen_file = _write_generated_gitlab_ci_yaml(workspace_dir, steps)
        groups.append((gen_file, gen_file, "", indexed_steps))
    else:
        grouped_map: dict[tuple[str, str, str], list[tuple[int, PipelineStepSpec]]] = {}
        for item in indexed_steps:
            _, spec = item
            exec_file = spec.exec_file or spec.config_file
            display_file = spec.config_file or exec_file
            exec_cwd = spec.exec_cwd or ""
            key = (exec_file, display_file, exec_cwd)
            grouped_map.setdefault(key, []).append(item)
        for (exec_file, display_file, exec_cwd), items in grouped_map.items():
            groups.append((exec_file, display_file, exec_cwd, items))

    all_results: list[PipelineStepResult] = []
    multi_group = len(groups) > 1
    total_steps = len(steps)
    manual_set = {str(m).strip() for m in (manual_job_names or []) if str(m).strip()}

    for group_idx, (exec_file, display_file, exec_cwd_rel, group_items) in enumerate(groups):
        if cancel_event is not None and cancel_event.is_set():
            return all_results, False, "Pipeline execution canceled."

        if not only_job_name:
            runnable_items = [
                (idx, spec)
                for idx, spec in group_items
                if spec.when != "manual" or (spec.job_name or spec.name) in manual_set
            ]
            if not runnable_items:
                if on_output is not None:
                    on_output(
                        "system",
                        f"Skipping automatic execution for '{display_file}' ({len(group_items)} manual confirmation job(s)).",
                    )
                continue
        else:
            runnable_items = group_items

        run_cwd = (workspace_dir / exec_cwd_rel).resolve() if exec_cwd_rel else workspace_dir
        if not (run_cwd / exec_file).is_file():
            group_specs = [spec for _, spec in runnable_items]
            exec_file = _write_generated_gitlab_ci_yaml(
                run_cwd,
                group_specs,
                suffix=f".{group_idx}" if multi_group else "",
            )

        if multi_group and on_output is not None:
            on_output(
                "system",
                f"--- Executing CI definition '{display_file}' ({group_idx + 1}/{len(groups)}, {len(runnable_items)} job(s)) ---",
            )

        extra_vars = {"CI_CONFIG_PATH": display_file}
        ci_dir = Path(display_file).parent.as_posix()
        if ci_dir != ".":
            extra_vars["FOXPIPE_CI_DIR"] = ci_dir

        merged_vars = dict(gitlab_env)
        merged_vars.update(extra_vars)
        exec_env = _build_exec_env(run_cwd, gitlab_env, extra_vars)

        state_dir_arg = f".gitlab-ci-local/run_{group_idx}" if (multi_group and not exec_cwd_rel) else ""
        cmd = build_gitlab_ci_local_command(
            gcl_bin=gcl_bin,
            exec_file=exec_file,
            config=config,
            merged_vars=merged_vars,
            state_dir=state_dir_arg,
            only_job_name=only_job_name,
            manual_job_names=manual_job_names,
        )
        if on_command is not None:
            masked_cmd = mask_command_args(cmd, secret_keys=secret_keys, secret_values=secret_values)
            on_command(
                {
                    "config_file": display_file,
                    "exec_file": exec_file,
                    "cwd": exec_cwd_rel or ".",
                    "cmd": masked_cmd,
                    "one_line": " ".join(shlex.quote(str(part)) for part in masked_cmd),
                    "formatted": format_cli_command(masked_cmd, exec_cwd_rel=exec_cwd_rel),
                }
            )

        logger.info(
            "[%s] Starting gitlab-ci-local (%s, cwd=%s, executor=%s, shell_isolation=%s, jobs=%d)",
            execution_id,
            exec_file,
            exec_cwd_rel or ".",
            config.pipeline.executor,
            config.pipeline.shell_isolation,
            len(runnable_items),
        )

        group_results, group_ok, group_err = _execute_single_gcl_group(
            run_cwd=run_cwd,
            cmd=cmd,
            exec_env=exec_env,
            group_items=runnable_items,
            total_steps=total_steps,
            prior_results=all_results,
            step_timeout_seconds=config.pipeline.step_timeout_seconds,
            execution_id=execution_id,
            on_output=on_output,
            on_step_start=on_step_start,
            on_step_complete=on_step_complete,
            secret_values=secret_values,
            cancel_event=cancel_event,
        )
        all_results.extend(group_results)
        if not group_ok:
            return all_results, False, group_err

    logger.info("[%s] gitlab-ci-local finished %d job(s) across %d CI file(s).", execution_id, len(all_results), len(groups))
    return all_results, True, ""


def _execute_single_gcl_group(
    run_cwd: Path,
    cmd: list[str],
    exec_env: dict[str, str],
    group_items: list[tuple[int, PipelineStepSpec]],
    total_steps: int,
    prior_results: list[PipelineStepResult],
    step_timeout_seconds: int,
    execution_id: str,
    on_output: Callable[[str, str], None] | None,
    on_step_start: Callable[[int, PipelineStepSpec], None] | None,
    on_step_complete: Callable[[list[PipelineStepResult]], None] | None,
    secret_values: list[str] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[list[PipelineStepResult], bool, str]:
    """Run one gitlab-ci-local invocation and stream per-job output and completion."""
    logger = get_logger()
    state_lock = threading.Lock()
    job_states: dict[str, _JobRuntimeState] = {}
    for step_idx, spec in group_items:
        match_name = (spec.job_name or spec.name).strip()
        job_states[match_name] = _JobRuntimeState(
            spec=spec,
            step_index=step_idx,
            match_name=match_name,
        )

    job_names_desc = sorted(job_states.keys(), key=len, reverse=True)
    raw_stderr_tail: list[str] = []

    def _ordered_group_results() -> list[PipelineStepResult]:
        return [
            st.result
            for st in sorted(job_states.values(), key=lambda item: item.step_index)
            if st.result is not None
        ]

    def _match_job_line(line: str) -> tuple[str, str] | None:
        for name in job_names_desc:
            if line.startswith(name + " "):
                rest = line[len(name) :].lstrip(" ")
                return name, rest
        return None

    def _handle_line(stream_source: str, raw_line: str) -> None:
        line = mask_secrets_in_text(raw_line.rstrip("\r\n"), secret_values)
        if not line:
            return

        matched = _match_job_line(line)
        if matched is None:
            if stream_source == "stderr":
                raw_stderr_tail.append(line)
                if len(raw_stderr_tail) > 50:
                    del raw_stderr_tail[0]
            if not _is_noisy_git_fallback_line(line) and on_output is not None:
                on_output("system", line)
            return

        match_name, rest = matched
        with state_lock:
            job = job_states[match_name]
            step_idx = job.step_index
            spec = job.spec

            if re.match(r"^starting\s+\S+\s+\((.+)\)$", rest):
                job.started_monotonic = time.monotonic()
                logger.info(
                    "[%s] Running job %d/%d: '%s' (config=%s, stage=%s)",
                    execution_id,
                    step_idx,
                    total_steps,
                    spec.name,
                    spec.config_file or ".gitlab-ci.yml",
                    spec.stage or "default",
                )
                if on_step_start is not None:
                    on_step_start(step_idx, spec)
                if on_output is not None:
                    stage_suffix = f" [{spec.stage}]" if spec.stage else ""
                    on_output("step", f"Step {step_idx}/{total_steps}: {spec.name}{stage_suffix}")
                return

            if rest.startswith("$ "):
                cmd_text = rest[2:].strip()
                if cmd_text and job.commands is not None:
                    job.commands.append(cmd_text)
                if on_output is not None:
                    on_output("cmd", rest)
                return

            if rest.startswith("> "):
                text = rest[2:]
                if stream_source == "stderr":
                    assert job.stderr_lines is not None
                    job.stderr_lines.append(text + "\n")
                    if on_output is not None:
                        on_output("stderr", text)
                else:
                    assert job.stdout_lines is not None
                    job.stdout_lines.append(text + "\n")
                    if on_output is not None:
                        on_output("stdout", text)
                return

            fail_match = re.match(r"^finished in\s+.+?\s+FAIL(?:\s+(\d+))?\s*$", rest)
            if fail_match and not job.finished:
                exit_code = int(fail_match.group(1) or 1)
                duration_ms = int((time.monotonic() - (job.started_monotonic or time.monotonic())) * 1000)
                job.finished = True
                job.result = PipelineStepResult(
                    step_index=step_idx,
                    name=spec.name,
                    command=mask_secrets_in_text(" && ".join(job.commands) if job.commands else spec.command, secret_values),
                    exit_code=exit_code,
                    stdout=_truncate_output(mask_secrets_in_text("".join(job.stdout_lines or []), secret_values)),
                    stderr=_truncate_output(mask_secrets_in_text("".join(job.stderr_lines or []), secret_values)),
                    duration_ms=duration_ms,
                    status="failed",
                    stage=spec.stage,
                    config_file=spec.config_file,
                    job_name=spec.job_name or spec.name,
                    exec_file=spec.exec_file or spec.config_file,
                    exec_cwd=spec.exec_cwd,
                    when=spec.when,
                    allow_failure=spec.allow_failure,
                )
                snapshot = [*prior_results, *_ordered_group_results()]
                if on_step_complete is not None:
                    on_step_complete(snapshot)
                if on_output is not None:
                    on_output("error", f"Step '{spec.name}' exited with code {exit_code} ({duration_ms} ms).")
                return

            if re.match(r"^finished in\s+", rest) and not job.finished:
                duration_ms = int((time.monotonic() - (job.started_monotonic or time.monotonic())) * 1000)
                job.finished = True
                job.result = PipelineStepResult(
                    step_index=step_idx,
                    name=spec.name,
                    command=mask_secrets_in_text(" && ".join(job.commands) if job.commands else spec.command, secret_values),
                    exit_code=0,
                    stdout=_truncate_output(mask_secrets_in_text("".join(job.stdout_lines or []), secret_values)),
                    stderr=_truncate_output(mask_secrets_in_text("".join(job.stderr_lines or []), secret_values)),
                    duration_ms=duration_ms,
                    status="succeeded",
                    stage=spec.stage,
                    config_file=spec.config_file,
                    job_name=spec.job_name or spec.name,
                    exec_file=spec.exec_file or spec.config_file,
                    exec_cwd=spec.exec_cwd,
                    when=spec.when,
                    allow_failure=spec.allow_failure,
                )
                snapshot = [*prior_results, *_ordered_group_results()]
                if on_step_complete is not None:
                    on_step_complete(snapshot)
                if on_output is not None:
                    on_output("system", f"Step '{spec.name}' exited with code 0 ({duration_ms} ms).")
                return

            if on_output is not None:
                on_output("system", f"[{spec.name}] {rest}")

    def _pump_stream(pipe: Any, stream_source: str) -> None:
        if pipe is None:
            return
        try:
            for line in iter(pipe.readline, ""):
                _handle_line(stream_source, line)
        finally:
            try:
                pipe.close()
            except OSError:
                pass

    proc = subprocess.Popen(
        cmd,
        cwd=str(run_cwd),
        env=exec_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
        errors="replace",
    )

    t_out = threading.Thread(target=_pump_stream, args=(proc.stdout, "stdout"), daemon=True)
    t_err = threading.Thread(target=_pump_stream, args=(proc.stderr, "stderr"), daemon=True)
    t_out.start()
    t_err.start()

    group_timeout = max(30, step_timeout_seconds * max(1, len(group_items)))
    deadline = time.monotonic() + group_timeout
    canceled = False
    returncode = 0
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                canceled = True
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=2)
                except OSError:
                    pass
                break
            ret = proc.poll()
            if ret is not None:
                returncode = ret
                break
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(cmd, group_timeout)
            time.sleep(0.05)
        t_out.join(timeout=5)
        t_err.join(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        timeout_note = f"Pipeline timed out after {group_timeout}s."
        if on_output is not None:
            on_output("error", timeout_note)
        with state_lock:
            for st in sorted(job_states.values(), key=lambda item: item.step_index):
                if st.started_monotonic > 0 and not st.finished:
                    st.finished = True
                    st.result = PipelineStepResult(
                        step_index=st.step_index,
                        name=st.spec.name,
                        command=" && ".join(st.commands) if st.commands else st.spec.command,
                        exit_code=124,
                        stdout=_truncate_output("".join(st.stdout_lines or [])),
                        stderr=_truncate_output("".join(st.stderr_lines or []) + "\n" + timeout_note),
                        duration_ms=int((time.monotonic() - st.started_monotonic) * 1000),
                        status="failed",
                        stage=st.spec.stage,
                        config_file=st.spec.config_file,
                        job_name=st.spec.job_name or st.spec.name,
                        exec_file=st.spec.exec_file or st.spec.config_file,
                        exec_cwd=st.spec.exec_cwd,
                        when=st.spec.when,
                        allow_failure=st.spec.allow_failure,
                    )
            group_results = _ordered_group_results()
        if on_step_complete is not None and group_results:
            on_step_complete([*prior_results, *group_results])
        logger.error("[%s] %s", execution_id, timeout_note)
        return group_results, False, timeout_note

    if canceled:
        cancel_note = "Step canceled by operator."
        if on_output is not None:
            on_output("error", cancel_note)
        with state_lock:
            for st in sorted(job_states.values(), key=lambda item: item.step_index):
                if st.started_monotonic > 0 and not st.finished:
                    st.finished = True
                    existing_err = "".join(st.stderr_lines or [])
                    combined_err = f"{existing_err}\n{cancel_note}".strip()
                    st.result = PipelineStepResult(
                        step_index=st.step_index,
                        name=st.spec.name,
                        command=mask_secrets_in_text(" && ".join(st.commands) if st.commands else st.spec.command, secret_values),
                        exit_code=130,
                        stdout=_truncate_output(mask_secrets_in_text("".join(st.stdout_lines or []), secret_values)),
                        stderr=_truncate_output(mask_secrets_in_text(combined_err, secret_values)),
                        duration_ms=int((time.monotonic() - st.started_monotonic) * 1000),
                        status="canceled",
                        stage=st.spec.stage,
                        config_file=st.spec.config_file,
                        job_name=st.spec.job_name or st.spec.name,
                        exec_file=st.spec.exec_file or st.spec.config_file,
                        exec_cwd=st.spec.exec_cwd,
                        when=st.spec.when,
                        allow_failure=st.spec.allow_failure,
                    )
            group_results = _ordered_group_results()
        if on_step_complete is not None and group_results:
            on_step_complete([*prior_results, *group_results])
        logger.info("[%s] Pipeline execution canceled.", execution_id)
        return group_results, False, cancel_note

    with state_lock:
        group_results = _ordered_group_results()
        blocking_failures = [
            res
            for res in group_results
            if res.status == "failed"
            and not job_states[next(
                k for k, v in job_states.items() if v.step_index == res.step_index
            )].spec.allow_failure
        ]

    if returncode == 0 and not blocking_failures:
        return group_results, True, ""

    if blocking_failures:
        first_fail = blocking_failures[0]
        err_msg = f"Step '{first_fail.name}' failed with exit code {first_fail.exit_code}."
    else:
        filtered_err = [line for line in raw_stderr_tail if not _is_noisy_git_fallback_line(line)]
        detail = filtered_err[-1] if filtered_err else f"gitlab-ci-local exited with code {returncode}."
        err_msg = mask_secrets_in_text(f"gitlab-ci-local failed (exit {returncode}): {detail}", secret_values)

    logger.error("[%s] %s", execution_id, err_msg)
    return group_results, False, err_msg


def _job_requires_upstream_needs(
    run_cwd: Path,
    exec_file: str,
    target_job: str,
    gcl_bin: str,
    merged_vars: dict[str, str],
    exec_env: dict[str, str],
    timeout_seconds: int,
) -> bool:
    """Return True if target_job declares explicit `needs` or `dependencies` requiring upstream jobs."""
    ci_path = run_cwd / exec_file
    raw_data: Any = None
    try:
        if ci_path.is_file():
            raw_data = yaml.safe_load(ci_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        raw_data = None

    has_inheritance = False
    if isinstance(raw_data, dict):
        has_inheritance = "include" in raw_data
        job_cfg = raw_data.get(target_job)
        if isinstance(job_cfg, dict):
            if job_cfg.get("needs") or job_cfg.get("dependencies"):
                return True
            if "extends" in job_cfg:
                has_inheritance = True
        elif target_job not in raw_data:
            has_inheritance = True

    if not has_inheritance:
        return False

    try:
        proc = subprocess.run(
            [
                gcl_bin,
                "--file",
                exec_file,
                "--list-json",
                "--no-color",
                *_build_variable_args(merged_vars),
            ],
            cwd=str(run_cwd),
            env=exec_env,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=max(10, min(60, int(timeout_seconds or 30))),
        )
        if proc.returncode == 0:
            for item in _extract_json_array(proc.stdout):
                if isinstance(item, dict) and str(item.get("name") or "").strip() == target_job:
                    return bool(item.get("needs"))
    except Exception:
        pass
    return False


def execute_single_pipeline_step(
    workspace_dir: Path,
    step_dict: dict[str, Any],
    gitlab_env: dict[str, str],
    config: AppConfig,
    execution_id: str,
    on_output: Callable[[str, str], None] | None = None,
    on_command: Callable[[dict[str, Any]], None] | None = None,
    secret_keys: set[str] | None = None,
    secret_values: list[str] | None = None,
    cancel_event: threading.Event | None = None,
) -> tuple[PipelineStepResult | None, bool, str]:
    """Execute a single step from an existing ExecutionRecord inside a cloned workspace."""
    _ensure_git_repo_for_gitlab_ci_local(workspace_dir)
    gcl_bin = resolve_gitlab_ci_local_bin(config)

    step_index = int(step_dict.get("step_index") or 1)
    display_name = str(step_dict.get("name") or f"Step {step_index}").strip()
    raw_job_name = str(step_dict.get("job_name") or "").strip()
    config_file = str(step_dict.get("config_file") or "").strip()
    exec_file = str(step_dict.get("exec_file") or config_file or "").strip()
    exec_cwd_rel = str(step_dict.get("exec_cwd") or "").strip()
    when_val = str(step_dict.get("when") or "on_success").strip().lower()
    command_str = str(step_dict.get("command") or "").strip()
    stage_name = str(step_dict.get("stage") or "").strip()
    allow_failure = bool(step_dict.get("allow_failure", False))

    if not raw_job_name:
        if config_file and ": " in display_name:
            raw_job_name = display_name.split(": ", 1)[1].strip()
        else:
            raw_job_name = display_name

    run_cwd = (workspace_dir / exec_cwd_rel).resolve() if exec_cwd_rel else workspace_dir
    use_synthetic = (
        not exec_file
        or exec_file.startswith(FOXPIPE_GENERATED_CI_PREFIX)
        or exec_file == "config.yaml (default_scripts)"
        or not (run_cwd / exec_file).is_file()
    )

    spec = PipelineStepSpec(
        name=display_name,
        command=command_str or f"gitlab-ci-local {raw_job_name}",
        stage=stage_name,
        when=when_val,
        allow_failure=allow_failure,
        config_file=config_file,
        job_name=raw_job_name,
        exec_file=exec_file,
        exec_cwd=exec_cwd_rel,
    )

    manual_jobs: list[str] = []
    if use_synthetic:
        synth_spec = PipelineStepSpec(
            name=display_name,
            command=command_str or "echo 'No command defined'",
            stage=stage_name or f"step_{step_index}",
            when="on_success",
            allow_failure=allow_failure,
            config_file=config_file or f"{FOXPIPE_GENERATED_CI_PREFIX}.step.yml",
            job_name=raw_job_name,
            exec_cwd=exec_cwd_rel,
        )
        exec_file = _write_generated_gitlab_ci_yaml(run_cwd, [synth_spec], suffix=f".step_{step_index}")
        spec.job_name = synth_spec.job_name
        spec.exec_file = exec_file
        target_job = synth_spec.job_name
    else:
        target_job = raw_job_name
        if when_val == "manual":
            manual_jobs = [target_job]

    display_cfg = config_file or exec_file
    extra_vars = {"CI_CONFIG_PATH": display_cfg}
    ci_dir = Path(display_cfg).parent.as_posix()
    if ci_dir != ".":
        extra_vars["FOXPIPE_CI_DIR"] = ci_dir

    merged_vars = dict(gitlab_env)
    merged_vars.update(extra_vars)
    exec_env = _build_exec_env(run_cwd, gitlab_env, extra_vars)

    include_needs = False
    if not use_synthetic:
        include_needs = _job_requires_upstream_needs(
            run_cwd=run_cwd,
            exec_file=exec_file,
            target_job=target_job,
            gcl_bin=gcl_bin,
            merged_vars=merged_vars,
            exec_env=exec_env,
            timeout_seconds=config.pipeline.step_timeout_seconds,
        )

    cmd = build_gitlab_ci_local_command(
        gcl_bin=gcl_bin,
        exec_file=exec_file,
        config=config,
        merged_vars=merged_vars,
        only_job_name=target_job,
        manual_job_names=manual_jobs,
        include_needs=include_needs,
    )
    if on_command is not None:
        masked_cmd = mask_command_args(cmd, secret_keys=secret_keys, secret_values=secret_values)
        on_command(
            {
                "config_file": display_cfg,
                "exec_file": exec_file,
                "cwd": exec_cwd_rel or ".",
                "cmd": masked_cmd,
                "one_line": " ".join(shlex.quote(str(part)) for part in masked_cmd),
                "formatted": format_cli_command(masked_cmd, exec_cwd_rel=exec_cwd_rel),
            }
        )

    results, ok, err_msg = _execute_single_gcl_group(
        run_cwd=run_cwd,
        cmd=cmd,
        exec_env=exec_env,
        group_items=[(step_index, spec)],
        total_steps=step_index,
        prior_results=[],
        step_timeout_seconds=config.pipeline.step_timeout_seconds,
        execution_id=execution_id,
        on_output=on_output,
        on_step_start=None,
        on_step_complete=None,
        secret_values=secret_values,
        cancel_event=cancel_event,
    )
    return (results[0] if results else None), ok, err_msg


def step_results_to_dicts(results: list[PipelineStepResult]) -> list[dict[str, Any]]:
    """Serialize PipelineStepResult items cleanly for JSON/SQLite storage."""
    return [asdict(item) for item in results]


def _truncate_output(text: str, max_chars: int = 32_768) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + "\n... [output truncated to 32 KB]"
