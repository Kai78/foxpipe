#!/usr/bin/env python3.11
"""Pure-Python rsync fallback shim for gitlab-ci-local in slim container environments."""

from __future__ import annotations

import fnmatch
import os
import shutil
import sys


def _read_exclude_file(path: str, excludes: list[str]) -> None:
    if not os.path.isfile(path):
        return
    with open(path, encoding="utf-8", errors="ignore") as handle:
        for raw in handle:
            line = raw.strip()
            if line and not line.startswith("#"):
                excludes.append(line)


def _strip_dot_slash(value: str) -> str:
    while value.startswith("./"):
        value = value[2:]
    return value.lstrip("/")


def _is_excluded(rel_posix: str, abs_path: str, dst: str, excludes: list[str]) -> bool:
    rel_clean = _strip_dot_slash(rel_posix)
    if abs_path:
        norm_abs = os.path.abspath(abs_path)
        if norm_abs == dst or norm_abs.startswith(dst + os.sep):
            return True
    for pat in excludes:
        p = pat.lstrip("/")
        if p.endswith("/**"):
            base = p[:-3].rstrip("/")
            if rel_clean == base or rel_clean.startswith(base + "/"):
                return True
        p = p.rstrip("/")
        if not p:
            continue
        if (
            rel_clean == p
            or rel_clean.startswith(p + "/")
            or fnmatch.fnmatch(rel_clean, p)
            or fnmatch.fnmatch(os.path.basename(rel_clean), p)
        ):
            return True
    return False


def _copy_entry(src_path: str, dst_path: str) -> None:
    os.makedirs(os.path.dirname(dst_path), exist_ok=True)
    if os.path.islink(src_path):
        if os.path.lexists(dst_path):
            os.unlink(dst_path)
        os.symlink(os.readlink(src_path), dst_path)
    else:
        shutil.copy2(src_path, dst_path)


def main() -> int:
    excludes: list[str] = []
    files_from: str | None = None
    delete_mode = False
    positional: list[str] = []

    args = sys.argv[1:]
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg == "--exclude-from" and idx + 1 < len(args):
            _read_exclude_file(args[idx + 1], excludes)
            idx += 2
        elif arg.startswith("--exclude-from="):
            _read_exclude_file(arg.split("=", 1)[1], excludes)
            idx += 1
        elif arg == "--exclude" and idx + 1 < len(args):
            excludes.append(args[idx + 1])
            idx += 2
        elif arg.startswith("--exclude="):
            excludes.append(arg.split("=", 1)[1])
            idx += 1
        elif arg == "--files-from" and idx + 1 < len(args):
            files_from = args[idx + 1]
            idx += 2
        elif arg.startswith("--files-from="):
            files_from = arg.split("=", 1)[1]
            idx += 1
        elif arg in {"--delete", "--delete-excluded"}:
            delete_mode = True
            idx += 1
        elif arg.startswith("-"):
            idx += 1
        else:
            positional.append(arg)
            idx += 1

    if len(positional) < 2:
        return 0

    src = os.path.abspath(positional[0])
    dst = os.path.abspath(positional[1])

    if files_from is not None:
        os.makedirs(dst, exist_ok=True)
        if os.path.isfile(files_from):
            with open(files_from, encoding="utf-8", errors="ignore") as handle:
                entries = [line.strip() for line in handle if line.strip()]
            for entry in entries:
                rel_entry = _strip_dot_slash(entry).rstrip("/")
                if not rel_entry:
                    continue
                s_root = os.path.join(src, rel_entry)
                if _is_excluded(rel_entry, s_root, dst, excludes):
                    continue
                if os.path.isdir(s_root) and not os.path.islink(s_root):
                    for root, dirs, files in os.walk(s_root):
                        rel_root = os.path.relpath(root, src)
                        rel_root_p = "" if rel_root == "." else rel_root.replace(os.sep, "/")
                        kept_dirs: list[str] = []
                        for d in dirs:
                            rel_d = f"{rel_root_p}/{d}" if rel_root_p else d
                            if not _is_excluded(rel_d, os.path.join(src, rel_d), dst, excludes):
                                kept_dirs.append(d)
                                os.makedirs(os.path.join(dst, rel_d), exist_ok=True)
                        dirs[:] = kept_dirs
                        for fn in files:
                            rel_f = f"{rel_root_p}/{fn}" if rel_root_p else fn
                            sp = os.path.join(root, fn)
                            if not _is_excluded(rel_f, sp, dst, excludes):
                                _copy_entry(sp, os.path.join(dst, rel_f))
                elif os.path.lexists(s_root):
                    _copy_entry(s_root, os.path.join(dst, rel_entry))
        return 0

    if delete_mode and os.path.exists(dst):
        shutil.rmtree(dst)
    os.makedirs(dst, exist_ok=True)

    for root, dirs, files in os.walk(src):
        rel_root = os.path.relpath(root, src)
        rel_root_p = "" if rel_root == "." else rel_root.replace(os.sep, "/")
        kept_dirs = []
        for d in dirs:
            rel_d = f"{rel_root_p}/{d}" if rel_root_p else d
            if not _is_excluded(rel_d, os.path.join(src, rel_d), dst, excludes):
                kept_dirs.append(d)
                os.makedirs(os.path.join(dst, rel_d), exist_ok=True)
        dirs[:] = kept_dirs
        for fn in files:
            rel_f = f"{rel_root_p}/{fn}" if rel_root_p else fn
            sp = os.path.join(root, fn)
            if not _is_excluded(rel_f, sp, dst, excludes):
                _copy_entry(sp, os.path.join(dst, rel_f))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
