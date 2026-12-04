# Dashboard, Architecture & API Reference

## Dashboard Views

| Route | View | Description |
| :--- | :--- | :--- |
| `/` | **Executions** | KPI summary, status/repo/event filters, worker queue monitor, and collapsible live SSE log stream |
| `/executions/{id}` | **Execution Detail** | Interactive pipeline step cards (**Confirm**, **Cancel**, **Rerun**, **Set to OK**), CLI command preview, live logs, changed files, commits, and variables |
| `/repositories` | **Repositories** | Repository cards, search, default repository selection, and **Register Repository** modal |
| `/repositories/{id}` | **Repository Workspace** | File & Directory Explorer, per-repo executions, statistics, secrets & variables, webhooks/local hooks, RBAC, and config overrides |
| `/statistics` | **Visual Statistics** | Daily execution volume, pass-rate donut chart, event breakdown, duration buckets, top repos, and trigger authors |
| `/webhooks/debugger` | **Webhook Debugger** | Event/host validation diagnostics and syntax-highlighted raw JSON payloads with search and export |
| `/logs` | **Audit Logs** | Filterable, copyable view of the rotating `foxpipe.log` |
| `/config` | **Configuration** | Branding, local users & LDAP, webhook listeners, SSH key generation, worker pool, secrets, and database settings |
| `/login` | **Sign In** | First-run admin setup, local sign-in, or LDAP authentication |

### Execution Detail & Interactive Step Controls

Inspect every step's status, restored `needs` artifacts, reconstructed `gitlab-ci-local` CLI command, and live or archived output. Operators can confirm manual jobs (`when: manual`), rerun individual steps, cancel active jobs, or mark a step OK.

![Execution detail view](images/execution-detail.png)

### Visual Statistics & Webhook Debugger

Track pass rates, duration distributions, and repository throughput on `/statistics`, and troubleshoot incoming webhook headers or raw JSON payloads on `/webhooks/debugger`.

![Visual Statistics dashboard](images/statistics.png)

![Webhook Debugger view](images/webhook-debugger.png)

---

## Architecture

```text
GitLab Webhook / Local Git Hook
              |
              v
+-----------------------------+
| foxpipe Receiver & Auth     |
| (X-Gitlab-Token + filters)  |
+-----------------------------+
              |
              v
+-----------------------------+
| SSH / Local Git Clone       |
| + changed-files inspection  |
+-----------------------------+
              |
              v
+-----------------------------+
| Resolve Pipeline YAML       |
| (.gitlab-ci.yml / fallbacks)|
+-----------------------------+
              |
              v
+-----------------------------+
| Bounded Worker Pool         |
| (gitlab-ci-local + secrets) |
+-----------------------------+
              |
              v
+-----------------------------+
| SQL Audit Store + Live SSE  |
| + Web Dashboard / JSON API  |
+-----------------------------+
```

---

## API Overview

| Method & Path | Description |
| :--- | :--- |
| `POST /webhook/gitlab` *(also `/api/webhook/gitlab`)* | Global GitLab webhook receiver |
| `POST /webhook/gitlab/{repo_slug}` *(also `/api/webhook/gitlab/{repo_slug}`)* | Per-repository GitLab webhook receiver |
| `POST /hooks/local`, `POST /hooks/local/{repo_slug}` *(also `/api/hooks/local*`)* | Local Git hook receivers |
| `POST /api/webhook/simulate` | Trigger an end-to-end simulated local pipeline run (authenticated) |
| `GET /api/executions` | List pipeline executions |
| `GET /api/executions/{execution_id}` | Fetch execution details and step results |
| `POST /api/executions/{execution_id}/rerun` | Re-run a full execution with its original configuration |
| `POST /api/executions/{execution_id}/steps/{step_index}/action` | Perform a step action (`confirm`, `cancel`, `rerun`, `set_ok`) |
| `GET /api/executions/{execution_id}/stream` | Server-Sent Events (SSE) stream for live logs |
| `GET /api/repositories` & `GET /api/repositories/{repo_id}/tree` | Repository listing and Git tree/blob browsing |
| `GET /api/queue` & `GET /api/recent-activity` | Worker queue snapshot and recent activity feed |
| `GET /api/health` | Service health check |

---

## Project Structure

```text
.
├── app/                # FastAPI backend, routers, worker pool, runners, Jinja2 templates & static assets
├── deploy/             # Linux systemd unit, installer script, env template, and Nginx config
├── docs/               # Modular documentation guides and UI screenshots
├── src/                # Tailwind CSS source entry (src/index.css)
├── tests/              # Unit, integration, and end-to-end pytest suite
├── config.example.yaml # Sample runtime configuration
├── docker-compose.yml  # Docker Compose service & volume definition
├── Dockerfile          # Multi-stage container build
├── package.json        # Node dependencies (gitlab-ci-local, Tailwind CLI, Vite/Express wrapper)
├── requirements.txt    # Python 3.11 dependencies
├── run.py              # FastAPI/Uvicorn entry point
└── server.ts           # Node.js dev/bootstrap proxy server
```
