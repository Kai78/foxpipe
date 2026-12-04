# Configuration, Security & Storage

Runtime settings are stored in `config.yaml` (see `config.example.yaml`) and can also be edited live from **Configuration & Security** (`/config`) in the dashboard.

![Configuration and Security console](images/configuration.png)

---

## `config.yaml` Sections

- **`server`**: `host`, `port`, `app_title`, `workers`
- **`webhook`**: `secret_token`, `allowed_events`, `allowed_repo_hosts`, `enable_local_simulator`, `listen_webhooks`, `listen_local_hooks`
- **`ssh`**: `private_key_path`, `known_hosts_path`, `strict_host_key_checking`, `clone_timeout_seconds`, `clone_depth`
- **`pipeline`**: `temp_base_dir`, `repo_config_filename` (`.gitlab-ci.yml`), `fallback_config_filenames`, `executor` (`shell`, `auto`, `docker`), `shell_isolation`, `gitlab_ci_local_bin`, `discover_subdirectories`, `only_changed_directories`, `subdir_cwd_mode`, `default_scripts`, `step_timeout_seconds`, `max_background_workers`, `secure_cleanup`
- **`database`**: SQLite (`sqlite_path`, `allowed_dir`, `wal_mode`), PostgreSQL, or MariaDB / MySQL connection settings
- **`logging`**: `log_file`, `level`, `max_bytes`, `backup_count`
- **`auth`**: session age (`session_max_age_seconds`), `allow_local_fallback`, and LDAP / Active Directory settings (`direct_bind` or `search_bind`)
- **`branding`**: `brand_name`, `logo_path`, `login_subtitle`

---

## Environment Variables

`foxpipe` supports environment overrides for encryption keys, secrets, network binding, reverse proxy headers, and database selection:

| Variable | Description |
| :--- | :--- |
| `SESSION_SECRET_KEY` | Persistent HMAC signing key for dashboard sessions and CSRF tokens (`openssl rand -hex 32`) |
| `FOXPIPE_SECRETS_KEY` | Master key used to encrypt/decrypt stored pipeline secrets (auto-generated if omitted) |
| `GITLAB_WEBHOOK_SECRET` | Overrides `webhook.secret_token` in `config.yaml` |
| `LDAP_BIND_PASSWORD` | Service account password referenced by `auth.ldap.bind_password_env` |
| `RUNNER_DB_PASSWORD` | External database password referenced by `database.password_env` |
| `RUNNER_DB_ENGINE` | Optional override for `database.engine` (`sqlite`, `postgresql`, `mariadb`) |
| `RUNNER_DB_PATH` | Optional override for the SQLite database file path |
| `PYTHON_HOST` / `RUNNER_HOST` | Bind host override (defaults to `server.host`) |
| `PYTHON_PORT` / `RUNNER_PORT` | Bind port override (defaults to `server.port`) |
| `FORWARDED_ALLOW_IPS` | Trusted reverse proxy IPs for `X-Forwarded-*` headers |
| `RUNNER_CONFIG_PATH` | Custom path to `config.yaml` (must end in `.yaml` or `.yml`) |

---

## Secrets & Custom Variables

- Define global secrets and custom environment variables under **Configuration -> Secrets & Variables**, or override them per repository under **Repositories -> \<repo\> -> Secrets & Variables**.
- Secrets are encrypted at rest with Encrypt-then-MAC (`FOXPIPE_SECRETS_KEY`), write-only in the UI, and automatically scrubbed (`[MASKED]`) from execution logs, step previews, and API responses.

---

## Storage Backends

The audit store supports **SQLite** (with WAL mode enabled by default), **PostgreSQL**, and **MariaDB / MySQL**. SQLite is ideal for single-node deployments, while PostgreSQL or MariaDB is recommended for multi-user or externalized production setups. You can configure and test external database connections from **Configuration -> Storage & Logging**.

---

## Authentication & RBAC

- **First-Run Onboarding:** When `auth.enabled` is `true` and no local users exist yet, `/login` prompts you to create the initial administrator passcode.
- **Local Accounts & LDAP:** Supports salted `scrypt` local user accounts and corporate LDAP / Active Directory authentication (`direct_bind` or `search_bind`, with optional group filtering via `allowed_group_dn`).
- **Per-Repository Roles:** Assign local users to individual repositories with `viewer`, `operator`, `maintainer`, or `admin` permissions.

---

## Production Security Checklist

Before exposing `foxpipe` in production:

1. Set persistent `SESSION_SECRET_KEY`, `FOXPIPE_SECRETS_KEY`, and webhook secret tokens.
2. Restrict `webhook.allowed_repo_hosts` to trusted Git hosts.
3. Enforce `ssh.strict_host_key_checking: "yes"` with populated `keys/known_hosts` and strict permissions (`0700` on `keys/`, `0600` on private keys).
4. Terminate TLS at a reverse proxy (Nginx, Caddy, or Traefik), scope `FORWARDED_ALLOW_IPS`, and keep `config.yaml` and environment files readable only by the service user.
