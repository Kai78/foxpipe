"""Standalone Python 3.11 entry point for foxpipe."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_ROOT_DIR = Path(__file__).resolve().parent
_PY_DEPS_DIR = _ROOT_DIR / ".py_deps"
if _PY_DEPS_DIR.is_dir():
    _deps_str = str(_PY_DEPS_DIR)
    if _deps_str not in sys.path:
        sys.path.insert(0, _deps_str)
    _existing_pp = os.environ.get("PYTHONPATH", "")
    _pp_parts = [p for p in _existing_pp.split(os.pathsep) if p]
    if _deps_str not in _pp_parts:
        os.environ["PYTHONPATH"] = os.pathsep.join([_deps_str, *_pp_parts])

import uvicorn

from app.config import load_config


def main() -> None:
    """Start Uvicorn using server host and port from config.yaml (with env overrides)."""
    cfg = load_config()
    port = int(os.environ.get("PYTHON_PORT") or os.environ.get("RUNNER_PORT") or cfg.server.port)
    host = os.environ.get("PYTHON_HOST") or os.environ.get("RUNNER_HOST") or cfg.server.host
    forwarded_allow_ips = os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1")
    uvicorn.run(
        "app.main:app",
        host=host,
        port=port,
        workers=cfg.server.workers,
        log_level=cfg.logging.level.lower(),
        proxy_headers=True,
        forwarded_allow_ips=forwarded_allow_ips,
    )


if __name__ == "__main__":
    main()
