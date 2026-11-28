# Running as a Linux `systemd` Service

On Linux, the entire application (webhook ingestion, SSH GitLab cloner, background pipeline worker, SQLite audit store, and Jinja2 + Tailwind CSS dashboard) runs directly from Python 3.11 (`run.py` -> `app.main:app`) without needing Node.js at runtime once `app/static/css/styles.css` is built.

## Option 1: Automated Installation (Recommended)

From the project root on your Linux server (requires Python >= 3.11, `git`, `openssh-client`, and `systemd`):

```bash
sudo bash deploy/install-systemd.sh
```

This script idempotently performs the following steps:
1. Creates a dedicated unprivileged system account (`foxpipe`).
2. Copies the application to `/opt/foxpipe` (preserving existing `config.yaml`, `data/`, `logs/`, `keys/`, and uploaded branding logos on upgrades).
3. Sets up `/opt/foxpipe/.venv` and installs `requirements.txt`.
4. Generates a persistent `SESSION_SECRET_KEY` in `/etc/foxpipe/runner.env` (`0640`).
5. Installs `/etc/systemd/system/foxpipe.service`, runs `systemctl daemon-reload`, enables the service at boot, and starts it.

## Option 2: Manual `systemd` Setup

1. Build the Tailwind CSS bundle once (if `app/static/css/styles.css` is not already present):
   ```bash
   npm ci && npm run build
   ```
2. Create the system user and install directory:
   ```bash
   sudo useradd --system --home-dir /opt/foxpipe --shell /usr/sbin/nologin foxpipe
   sudo mkdir -p /opt/foxpipe /etc/foxpipe
   sudo cp -a . /opt/foxpipe/
   sudo python3.11 -m venv /opt/foxpipe/.venv
   sudo /opt/foxpipe/.venv/bin/pip install -r /opt/foxpipe/requirements.txt
   ```
3. Configure secrets & environment overrides:
   ```bash
   sudo cp deploy/runner.env.example /etc/foxpipe/runner.env
   # Edit SESSION_SECRET_KEY (e.g. openssl rand -hex 32), PYTHON_HOST, PYTHON_PORT, and optional LDAP/webhook secrets
   sudo chown root:foxpipe /etc/foxpipe/runner.env
   sudo chmod 0640 /etc/foxpipe/runner.env
   sudo chown -R foxpipe:foxpipe /opt/foxpipe
   ```
4. Install and start the unit:
   ```bash
   sudo cp deploy/foxpipe.service /etc/systemd/system/foxpipe.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now foxpipe.service
   ```

## Managing & Verifying the Service

```bash
# Check service status
sudo systemctl status foxpipe

# Stream live systemd journal logs
sudo journalctl -u foxpipe -f

# Restart after editing /etc/foxpipe/runner.env or config.yaml manually
sudo systemctl restart foxpipe

# Health check
curl -s http://127.0.0.1:8090/api/health
```

## Optional HTTPS Reverse Proxy (Nginx)

If you want to expose the dashboard and GitLab webhook endpoint over HTTPS (`443`), set `PYTHON_HOST="127.0.0.1"` in `/etc/foxpipe/runner.env` and adapt `deploy/nginx.foxpipe.conf.example`.
