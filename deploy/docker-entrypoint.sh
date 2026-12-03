#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/app"
CONFIG_FILE="${RUNNER_CONFIG_PATH:-${APP_DIR}/config.yaml}"
CONFIG_DIR="$(dirname "${CONFIG_FILE}")"
WORK_DIR="${RUNNER_WORK_DIR:-/tmp/gitlab_pipeline_workspaces}"

mkdir -p \
  "${CONFIG_DIR}" \
  "${APP_DIR}/data" \
  "${APP_DIR}/logs" \
  "${APP_DIR}/keys" \
  "${APP_DIR}/app/static/branding" \
  "${WORK_DIR}"

if [[ ! -f "${CONFIG_FILE}" && -f "${APP_DIR}/config.example.yaml" ]]; then
  cp "${APP_DIR}/config.example.yaml" "${CONFIG_FILE}"
fi

chmod 700 "${APP_DIR}/keys" 2>/dev/null || true

if [[ "$(id -u)" -eq 0 ]]; then
  chown -R foxpipe:foxpipe \
    "${APP_DIR}/data" \
    "${APP_DIR}/logs" \
    "${APP_DIR}/keys" \
    "${APP_DIR}/app/static/branding" \
    "${WORK_DIR}" 2>/dev/null || true

  if [[ "${CONFIG_DIR}" != "${APP_DIR}" ]]; then
    chown -R foxpipe:foxpipe "${CONFIG_DIR}" 2>/dev/null || true
  elif [[ -f "${CONFIG_FILE}" ]]; then
    chown foxpipe:foxpipe "${CONFIG_FILE}" 2>/dev/null || true
  fi

  exec gosu foxpipe "$@"
fi

exec "$@"
