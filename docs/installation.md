# Installation & Deployment

`foxpipe` can be run locally for development, packaged in Docker / Docker Compose, or installed natively on Linux as a `systemd` service.

## Requirements

- **Python** 3.11+
- **Node.js** 20+ & npm (for `gitlab-ci-local`, Tailwind CSS CLI build, and optional `npm run dev` proxy)
- **Git**
- **OpenSSH client** (`ssh`, `ssh-keygen`)
- **`rsync`** (optional on host; container includes `rsync` and the app falls back to a built-in Python shim)
- Linux or another Unix-like environment with `/bin/bash`

---

## Local Development Setup

```bash
git clone https://github.com/Kai78/foxpipe.git
cd foxpipe

python3.11 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

npm install

cp config.example.yaml config.yaml
cp .env.example .env

mkdir -p data logs keys
chmod 700 keys
```

### Build the Tailwind CSS Bundle

Build the minified stylesheet before starting the app so the UI renders identically in standalone web browsers and inside Google AI Studio:

```bash
npx @tailwindcss/cli -i ./src/index.css -o ./app/static/css/styles.css --minify
```

> **Note:** `app/templates/base.html` and `app/templates/login.html` load `/static/css/styles.css` directly. Whenever you modify templates or `src/index.css`, re-run the `@tailwindcss/cli` command above (or `npm run build`) so browser views stay in sync.

### Start the Server

- **Via Node.js / Express bootstrap proxy (port `3000`)**:

  ```bash
  npm run dev
  ```

  `npm run dev` runs `server.ts`, ensures `app/static/css/styles.css` exists, launches the Python 3.11 FastAPI backend (`run.py`), waits for `/api/health`, and proxies traffic on port `3000`.

- **Directly via FastAPI / Uvicorn (`run.py`)**:

  ```bash
  python run.py
  ```

  Make sure you have already built `app/static/css/styles.css` with `npx @tailwindcss/cli -i ./src/index.css -o ./app/static/css/styles.css --minify` first.

---

## Run with Docker

The multi-stage `Dockerfile` compiles the Tailwind CSS bundle, bundles `gitlab-ci-local`, `git`, `openssh-client`, and `rsync`, runs FastAPI on Python 3.11, and automatically seeds `config.yaml` from `config.example.yaml` on first start.

### Prerequisites

- Docker Engine (24+ recommended)
- Docker Compose v2 (`docker compose`)

### Option 1: Docker Compose (Recommended)

1. Clone the repository and create a `.env` file with persistent keys:

   ```bash
   git clone https://github.com/Kai78/foxpipe.git
   cd foxpipe

   cat <<EOF > .env
   FOXPIPE_PORT=8090
   SESSION_SECRET_KEY=$(openssl rand -hex 32)
   FOXPIPE_SECRETS_KEY=$(openssl rand -hex 32)
   # GITLAB_WEBHOOK_SECRET=replace-with-your-gitlab-webhook-secret
   # LDAP_BIND_PASSWORD=replace-with-ldap-password
   # RUNNER_DB_PASSWORD=replace-with-db-password
   EOF
   ```

2. Build and start the container in the background:

   ```bash
   docker compose up -d --build
   ```

3. Verify container health and open `http://localhost:8090`:

   ```bash
   docker compose ps
   curl -fsS http://127.0.0.1:8090/api/health
   ```

#### Persistent Volumes

`docker-compose.yml` mounts local directories so state survives container rebuilds and upgrades:

| Host Path | Container Path | Purpose |
| :--- | :--- | :--- |
| `./config` | `/app/config` | `config.yaml` (via `RUNNER_CONFIG_PATH=/app/config/config.yaml`) |
| `./data` | `/app/data` | SQLite audit database and local simulator repositories |
| `./logs` | `/app/logs` | Rotating `foxpipe.log` files |
| `./keys` | `/app/keys` | SSH private keys and `known_hosts` |
| `./branding` | `/app/app/static/branding` | Custom uploaded logos |

#### Common Docker Compose Commands

```bash
# Stream container logs
docker compose logs -f foxpipe

# Restart after editing ./config/config.yaml or .env
docker compose restart foxpipe

# Rebuild and update after pulling new changes
docker compose up -d --build

# Stop and remove the container (preserves local volume directories)
docker compose down
```

### Option 2: Standalone Docker

```bash
docker build -t foxpipe:latest .

mkdir -p config data logs keys branding

docker run -d \
  --name foxpipe \
  --restart unless-stopped \
  -p 8090:8090 \
  -e SESSION_SECRET_KEY="$(openssl rand -hex 32)" \
  -e FOXPIPE_SECRETS_KEY="$(openssl rand -hex 32)" \
  -e RUNNER_CONFIG_PATH=/app/config/config.yaml \
  -v "$(pwd)/config:/app/config" \
  -v "$(pwd)/data:/app/data" \
  -v "$(pwd)/logs:/app/logs" \
  -v "$(pwd)/keys:/app/keys" \
  -v "$(pwd)/branding:/app/app/static/branding" \
  foxpipe:latest
```

> **Reverse proxy note:** When running behind Nginx, Traefik, or Caddy, scope `FORWARDED_ALLOW_IPS` in `.env` or `docker-compose.yml` to your proxy IP or subnet instead of `*`.

---

## Run as a Linux `systemd` Service

The `deploy/` directory provides an automated installer (`deploy/install-systemd.sh`), environment template (`deploy/runner.env.example`), unit file (`deploy/foxpipe.service`), and Nginx reverse proxy example (`deploy/nginx.foxpipe.conf.example`).

### Option 1: Automated Installation

```bash
sudo bash deploy/install-systemd.sh
```

The script runs idempotently: it creates the `foxpipe` system user, installs the application under `/opt/foxpipe`, preserves runtime data on upgrades, sets up a Python virtual environment, generates `/etc/foxpipe/runner.env` if needed, installs `foxpipe.service`, and starts the service.

### Option 2: Manual `systemd` Setup

```bash
npm install
npx @tailwindcss/cli -i ./src/index.css -o ./app/static/css/styles.css --minify

sudo useradd --system --home-dir /opt/foxpipe --shell /usr/sbin/nologin foxpipe
sudo mkdir -p /opt/foxpipe /etc/foxpipe
sudo cp -a . /opt/foxpipe/

sudo python3.11 -m venv /opt/foxpipe/.venv
sudo /opt/foxpipe/.venv/bin/pip install -r /opt/foxpipe/requirements.txt

sudo cp deploy/runner.env.example /etc/foxpipe/runner.env
sudo cp deploy/foxpipe.service /etc/systemd/system/foxpipe.service

sudo chown root:foxpipe /etc/foxpipe/runner.env
sudo chmod 0640 /etc/foxpipe/runner.env
sudo chown -R foxpipe:foxpipe /opt/foxpipe

sudo systemctl daemon-reload
sudo systemctl enable --now foxpipe.service
```

### Service Management & Paths

```bash
sudo systemctl status foxpipe
sudo journalctl -u foxpipe -f
sudo systemctl restart foxpipe
curl -s http://127.0.0.1:8090/api/health
```

- **Install dir:** `/opt/foxpipe`
- **Env file:** `/etc/foxpipe/runner.env`
- **Service name:** `foxpipe`
- **System user:** `foxpipe`
- **Reverse proxy:** Adapt `deploy/nginx.foxpipe.conf.example` and keep the Python backend bound to `127.0.0.1`.
