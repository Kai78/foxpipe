"""Encrypted pipeline secrets and custom environment variable management."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import uuid
from typing import Any

from app.models import ExecutionRecord, PipelineVariableRecord

MASKED_PLACEHOLDER = "[MASKED]"
UI_SECRET_MASK = "••••••••••••"
ENV_NAME_PATTERN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
MAX_VALUE_BYTES = 32_768
MAX_DESCRIPTION_LEN = 255
MIN_SECRET_LENGTH = 4

RESERVED_ENV_NAMES = frozenset(
    {
        "PATH",
        "HOME",
        "SHELL",
        "IFS",
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONSTARTUP",
        "NODE_OPTIONS",
        "NODE_PATH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_EXEC_PATH",
        "GIT_TEMPLATE_DIR",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_OBJECT_DIRECTORY",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "BASH_ENV",
        "ENV",
        "CDPATH",
        "TMPDIR",
        "TEMP",
        "TMP",
        "GCL_IGNORE_PREDEFINED_VARS",
        "SESSION_SECRET_KEY",
        "ADMIN_PASSCODE",
        "RUNNER_DB_PASSWORD",
        "LDAP_BIND_PASSWORD",
        "FOXPIPE_SECRETS_KEY",
    }
)

RESERVED_ENV_PREFIXES = (
    "DYLD_",
    "GIT_CONFIG_",
    "PIPELINE_",
    "FOXPIPE_",
)

_MASTER_KEY_SETTING = "pipeline_secrets_master_key"


def validate_variable_name(raw_name: str) -> str:
    """Validate an environment variable identifier against shell-safe rules and dangerous blocklists."""
    cleaned = (raw_name or "").strip()
    if not cleaned:
        raise ValueError("Variable name is required.")
    if not ENV_NAME_PATTERN.match(cleaned):
        raise ValueError(
            "Variable name must start with a letter or underscore and contain only letters, digits, and underscores (max 128 chars)."
        )
    upper = cleaned.upper()
    if upper in RESERVED_ENV_NAMES or any(upper.startswith(prefix) for prefix in RESERVED_ENV_PREFIXES):
        raise ValueError(
            f"Variable name '{cleaned}' is reserved or unsafe to override for pipeline execution."
        )
    return cleaned


def _derive_master_keys(repository: Any) -> tuple[bytes, bytes]:
    """Resolve or provision the master secret key and derive independent encryption + MAC subkeys."""
    raw_secret = os.environ.get("FOXPIPE_SECRETS_KEY", "").strip()
    if not raw_secret:
        persisted = repository.get_auth_setting(_MASTER_KEY_SETTING)
        if persisted and persisted.strip():
            raw_secret = persisted.strip()
        else:
            raw_secret = secrets.token_urlsafe(48)
            repository.set_auth_setting(_MASTER_KEY_SETTING, raw_secret)

    raw_bytes = raw_secret.encode("utf-8")
    enc_key = hashlib.sha256(b"foxpipe-secrets-enc-v1:" + raw_bytes).digest()
    mac_key = hashlib.sha256(b"foxpipe-secrets-mac-v1:" + raw_bytes).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic SHA-256 counter-mode keystream for XOR encryption."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_secret(plaintext: str, repository: Any) -> str:
    """Encrypt a sensitive pipeline secret using Encrypt-then-MAC (SHA-256 CTR + HMAC-SHA256)."""
    enc_key, mac_key = _derive_master_keys(repository)
    nonce = secrets.token_bytes(16)
    plain_bytes = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(plain_bytes))
    ciphertext = bytes(a ^ b for a, b in zip(plain_bytes, stream))
    mac = hmac.new(mac_key, b"v1:" + nonce + ciphertext, hashlib.sha256).digest()
    return (
        "enc:v1:"
        + base64.urlsafe_b64encode(nonce).decode("ascii")
        + ":"
        + base64.urlsafe_b64encode(mac).decode("ascii")
        + ":"
        + base64.urlsafe_b64encode(ciphertext).decode("ascii")
    )


def decrypt_secret(stored_value: str, repository: Any) -> str:
    """Verify integrity and decrypt a stored secret envelope."""
    if not stored_value:
        return ""
    if not stored_value.startswith("enc:v1:"):
        return stored_value
    parts = stored_value.split(":")
    if len(parts) != 5:
        raise ValueError("Corrupted encrypted secret payload.")
    _, _, nonce_b64, mac_b64, ct_b64 = parts
    try:
        nonce = base64.urlsafe_b64decode(nonce_b64.encode("ascii"))
        mac = base64.urlsafe_b64decode(mac_b64.encode("ascii"))
        ciphertext = base64.urlsafe_b64decode(ct_b64.encode("ascii"))
    except Exception as exc:
        raise ValueError("Malformed encrypted secret encoding.") from exc

    enc_key, mac_key = _derive_master_keys(repository)
    expected_mac = hmac.new(mac_key, b"v1:" + nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Secret integrity verification failed.")
    stream = _keystream(enc_key, nonce, len(ciphertext))
    plain_bytes = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return plain_bytes.decode("utf-8")


def save_pipeline_variable(
    repository: Any,
    *,
    repository_id: str,
    name: str,
    value: str,
    is_secret: bool,
    description: str,
    updated_by: str,
) -> PipelineVariableRecord:
    """Validate, optionally encrypt, and persist a global or repository-scoped variable/secret."""
    clean_name = validate_variable_name(name)
    clean_desc = (description or "").strip()[:MAX_DESCRIPTION_LEN]

    if "\x00" in value:
        raise ValueError("Variable values cannot contain null bytes.")
    if len(value.encode("utf-8")) > MAX_VALUE_BYTES:
        raise ValueError("Variable value exceeds the 32 KB limit.")

    existing = repository.get_pipeline_variable(repository_id, clean_name)

    if is_secret:
        if not value:
            raise ValueError("Secret value cannot be empty.")
        if len(value) < MIN_SECRET_LENGTH:
            raise ValueError(f"Secret value must be at least {MIN_SECRET_LENGTH} characters long.")
        stored_value = encrypt_secret(value, repository)
    else:
        stored_value = value

    now = ExecutionRecord.utc_now_iso()
    record = PipelineVariableRecord(
        id=existing.id if existing else f"var-{uuid.uuid4().hex[:10]}",
        repository_id=repository_id,
        name=clean_name,
        value=stored_value,
        is_secret=bool(is_secret),
        description=clean_desc,
        updated_by=updated_by.strip(),
        created_at=existing.created_at if existing else now,
        updated_at=now,
    )
    repository.upsert_pipeline_variable(record)
    return record


def resolve_execution_variables(
    repository: Any,
    repository_id: str,
    base_env: dict[str, str],
) -> tuple[dict[str, str], dict[str, str], set[str], list[str]]:
    """
    Merge base webhook env + Global (custom vars & secrets) + Repo (custom vars & secrets).

    Precedence: base_env < Global Custom < Global Secret < Repo Custom < Repo Secret.
    Returns (runtime_env, audit_env, secret_keys, secret_values_desc).
    """
    runtime_env = dict(base_env)
    secret_keys: set[str] = set()
    active_secrets_by_key: dict[str, str] = {}

    global_vars = repository.list_pipeline_variables("")
    repo_vars = repository.list_pipeline_variables(repository_id) if repository_id else []

    # Sort each tier so non-secrets apply before secrets within the same scope, and repo overrides global.
    ordered_layers = [
        sorted(global_vars, key=lambda v: (1 if v.is_secret else 0, v.name)),
        sorted(repo_vars, key=lambda v: (1 if v.is_secret else 0, v.name)),
    ]

    for layer in ordered_layers:
        for var in layer:
            if var.is_secret:
                plain_val = decrypt_secret(var.value, repository)
                runtime_env[var.name] = plain_val
                secret_keys.add(var.name)
                if plain_val:
                    active_secrets_by_key[var.name] = plain_val
            else:
                runtime_env[var.name] = var.value
                # If a repository defines a non-secret variable with the same key as a global secret,
                # stop tracking that key as a secret for this repository run.
                secret_keys.discard(var.name)
                active_secrets_by_key.pop(var.name, None)

    secret_values_desc = sorted(
        {val for val in active_secrets_by_key.values() if val},
        key=len,
        reverse=True,
    )

    audit_env: dict[str, str] = {}
    for k, v in runtime_env.items():
        if k in secret_keys:
            audit_env[k] = MASKED_PLACEHOLDER
        else:
            audit_env[k] = mask_secrets_in_text(str(v), secret_values_desc)

    return runtime_env, audit_env, secret_keys, secret_values_desc


def mask_secrets_in_text(text: str, secret_values: list[str] | set[str] | None) -> str:
    """Scrub all secret literal values (longest first) from text, replacing them with [MASKED]."""
    if not text or not secret_values:
        return text
    ordered = sorted({val for val in secret_values if val}, key=len, reverse=True)
    result = text
    for secret_val in ordered:
        if secret_val in result:
            result = result.replace(secret_val, MASKED_PLACEHOLDER)
    return result


def mask_command_args(
    cmd: list[str],
    secret_keys: set[str] | None = None,
    secret_values: list[str] | set[str] | None = None,
) -> list[str]:
    """Return a copy of a gitlab-ci-local CLI vector with secret --variable values redacted."""
    keys = secret_keys or set()
    masked: list[str] = []
    redact_next_kv = False

    for part in cmd:
        s = str(part)
        if redact_next_kv:
            redact_next_kv = False
            if "=" in s:
                k, _v = s.split("=", 1)
                if k in keys:
                    masked.append(f"{k}={MASKED_PLACEHOLDER}")
                    continue
            masked.append(mask_secrets_in_text(s, secret_values))
            continue

        if s == "--variable":
            redact_next_kv = True
            masked.append(s)
            continue

        if s.startswith("--variable="):
            kv = s[len("--variable=") :]
            if "=" in kv:
                k, _v = kv.split("=", 1)
                if k in keys:
                    masked.append(f"--variable={k}={MASKED_PLACEHOLDER}")
                    continue

        masked.append(mask_secrets_in_text(s, secret_values))
    return masked


def serialize_variables_for_ui(
    variables: list[PipelineVariableRecord],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Split variables into (secrets_view, custom_vars_view) without ever exposing secret values."""
    secrets_view: list[dict[str, Any]] = []
    custom_vars_view: list[dict[str, Any]] = []

    for var in sorted(variables, key=lambda v: v.name.lower()):
        if var.is_secret:
            secrets_view.append(
                {
                    "id": var.id,
                    "name": var.name,
                    "masked_preview": UI_SECRET_MASK,
                    "description": var.description,
                    "updated_by": var.updated_by,
                    "created_at": var.created_at,
                    "updated_at": var.updated_at,
                }
            )
        else:
            custom_vars_view.append(
                {
                    "id": var.id,
                    "name": var.name,
                    "value": var.value,
                    "description": var.description,
                    "updated_by": var.updated_by,
                    "created_at": var.created_at,
                    "updated_at": var.updated_at,
                }
            )
    return secrets_view, custom_vars_view
