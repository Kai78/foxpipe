import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express from 'express';

const EXTERNAL_PORT = Number(process.env.DEFAULT_APP_PORT || 3000);
const PYTHON_HOST = '127.0.0.1';
const PYTHON_PORT = 8090;
const PY_DEPS_DIR = path.resolve(process.cwd(), '.py_deps');

let pythonProcess: ChildProcess | null = null;
let pythonExitedError: string | null = null;

function buildPythonEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (fs.existsSync(PY_DEPS_DIR)) {
    const existing = env.PYTHONPATH ? env.PYTHONPATH.split(path.delimiter).filter(Boolean) : [];
    if (!existing.includes(PY_DEPS_DIR)) {
      env.PYTHONPATH = [PY_DEPS_DIR, ...existing].join(path.delimiter);
    }
  }
  return env;
}

function stopStalePythonProcesses(): void {
  try {
    spawnSync('pkill', ['-TERM', '-f', '[r]un\\.py'], { stdio: 'ignore' });
    const deadline = Date.now() + 4000;
    while (Date.now() < deadline) {
      const check = spawnSync('pgrep', ['-f', '[r]un\\.py'], { stdio: 'ignore' });
      if (check.status !== 0) {
        return;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
    }
    spawnSync('pkill', ['-KILL', '-f', '[r]un\\.py'], { stdio: 'ignore' });
  } catch {
    // ignore if pkill is unavailable or no matching process exists
  }
}

function ensurePipAvailable(bin: string): boolean {
  const pipCheck = spawnSync(bin, ['-m', 'pip', '--version'], { stdio: 'ignore' });
  if (pipCheck.status === 0) return true;

  console.log('pip missing for Python; bootstrapping via get-pip.py...');
  const bootstrap = spawnSync(
    bin,
    [
      '-c',
      "import urllib.request, subprocess, sys, os; p='/tmp/get-pip.py'; urllib.request.urlretrieve('https://bootstrap.pypa.io/get-pip.py', p); rc=subprocess.call([sys.executable, p, '--break-system-packages', '-q']); os.remove(p) if os.path.exists(p) else None; sys.exit(rc)",
    ],
    { stdio: 'inherit' },
  );
  return bootstrap.status === 0;
}

function resolvePythonBin(): string {
  const candidates = ['.venv/bin/python', 'python3.11', 'python3'];
  const pyEnv = buildPythonEnv();
  const importCheck =
    'from fastapi import FastAPI; from pydantic import BaseModel; import uvicorn, yaml, ldap3, itsdangerous, multipart, jinja2';
  for (const bin of candidates) {
    const check = spawnSync(bin, ['-c', importCheck], {
      env: pyEnv,
      stdio: 'ignore',
    });
    if (check.status === 0) {
      return bin;
    }
  }

  console.log('Python dependencies missing or incomplete; reinstalling into .py_deps from requirements.txt...');
  const installerBin = 'python3.11';
  if (!ensurePipAvailable(installerBin)) {
    throw new Error('Failed to bootstrap pip for python3.11.');
  }
  fs.rmSync(PY_DEPS_DIR, { recursive: true, force: true });
  fs.mkdirSync(PY_DEPS_DIR, { recursive: true });
  const install = spawnSync(
    installerBin,
    ['-m', 'pip', 'install', '--break-system-packages', '--upgrade', '-q', '--target', PY_DEPS_DIR, '-r', 'requirements.txt'],
    { stdio: 'inherit' },
  );
  if (install.status !== 0) {
    throw new Error(`pip install failed with exit code ${install.status}`);
  }
  return installerBin;
}

function startPythonServer(): ChildProcess {
  stopStalePythonProcesses();
  pythonExitedError = null;
  const pythonBin = resolvePythonBin();
  const childEnv: NodeJS.ProcessEnv = {
    ...buildPythonEnv(),
    PYTHON_HOST,
    PYTHON_PORT: String(PYTHON_PORT),
  };
  if (childEnv.RUNNER_CONFIG_PATH === '/etc/foxpipe') delete childEnv.RUNNER_CONFIG_PATH;
  if (childEnv.RUNNER_DB_PATH === '/var/foxpipe') delete childEnv.RUNNER_DB_PATH;
  if (childEnv.ADMIN_PASSCODE === '12345') delete childEnv.ADMIN_PASSCODE;
  if (childEnv.LDAP_BIND_PASSWORD === '12345') delete childEnv.LDAP_BIND_PASSWORD;

  const child = spawn(pythonBin, ['run.py'], {
    env: childEnv,
    stdio: 'inherit',
  });

  child.on('exit', (code, signal) => {
    if (code !== null && code !== 0) {
      pythonExitedError = `Python 3.11 server exited with code ${code}`;
      console.error(pythonExitedError);
    } else if (signal) {
      pythonExitedError = `Python 3.11 server terminated by signal ${signal}`;
      console.log(pythonExitedError);
    }
  });

  return child;
}

async function waitForPythonHealth(timeoutMs = 25000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pythonExitedError) {
      throw new Error(pythonExitedError);
    }
    try {
      const ok = await new Promise<boolean>((resolve) => {
        const req = http.get(
          { host: PYTHON_HOST, port: PYTHON_PORT, path: '/api/health', timeout: 1000 },
          (res) => {
            res.resume();
            resolve(res.statusCode === 200);
          },
        );
        req.on('error', () => resolve(false));
        req.on('timeout', () => {
          req.destroy();
          resolve(false);
        });
      });
      if (ok) return;
    } catch {
      // retry until healthy
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error('Timed out waiting for Python 3.11 FastAPI server.');
}

function collectFilesRecursive(dirPath: string): string[] {
  if (!fs.existsSync(dirPath)) return [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  const results: string[] = [];
  for (const entry of entries) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursive(full));
    } else if (entry.isFile()) {
      results.push(full);
    }
  }
  return results;
}

function ensureStylesheetBuilt(): void {
  const stylesPath = path.resolve(process.cwd(), 'app/static/css/styles.css');
  const cssInputs = [
    path.resolve(process.cwd(), 'src/index.css'),
    path.resolve(process.cwd(), 'vite.config.ts'),
    ...collectFilesRecursive(path.resolve(process.cwd(), 'app/templates')),
    ...collectFilesRecursive(path.resolve(process.cwd(), 'app/static/js')),
  ];
  let needsBuild = !fs.existsSync(stylesPath);
  if (!needsBuild) {
    const stylesMtime = fs.statSync(stylesPath).mtimeMs;
    needsBuild = cssInputs.some((p) => fs.existsSync(p) && fs.statSync(p).mtimeMs > stylesMtime);
  }
  if (!needsBuild) return;

  console.log('Building Tailwind CSS bundle (app/static/css/styles.css)...');
  const viteBin = path.resolve(process.cwd(), 'node_modules/.bin/vite');
  const cmd = fs.existsSync(viteBin) ? viteBin : 'npx';
  const args = fs.existsSync(viteBin) ? ['build'] : ['vite', 'build'];
  const build = spawnSync(cmd, args, { stdio: 'inherit' });
  if (build.status !== 0) {
    console.warn(`Tailwind CSS build exited with status ${build.status ?? 'unknown'}.`);
  }
}

async function bootstrap() {
  ensureStylesheetBuilt();
  pythonProcess = startPythonServer();
  await waitForPythonHealth();

  const app = express();

  const HOP_BY_HOP_HEADERS = new Set([
    'connection',
    'upgrade',
    'keep-alive',
    'proxy-authenticate',
    'proxy-authorization',
    'proxy-connection',
    'te',
    'trailers',
    'transfer-encoding',
  ]);

  app.use((req, res) => {
    const forwardHeaders: http.OutgoingHttpHeaders = {};
    for (const [key, value] of Object.entries(req.headers)) {
      const lower = key.toLowerCase();
      if (!HOP_BY_HOP_HEADERS.has(lower) && value !== undefined) {
        forwardHeaders[key] = value;
      }
    }
    forwardHeaders.host = `${PYTHON_HOST}:${PYTHON_PORT}`;
    if (!forwardHeaders['x-forwarded-host'] && req.headers.host) {
      forwardHeaders['x-forwarded-host'] = req.headers.host;
    }

    const proxyReq = http.request(
      {
        host: PYTHON_HOST,
        port: PYTHON_PORT,
        path: req.originalUrl,
        method: req.method,
        headers: forwardHeaders,
      },
      (proxyRes) => {
        res.status(proxyRes.statusCode || 502);
        for (const [key, value] of Object.entries(proxyRes.headers)) {
          const lower = key.toLowerCase();
          if (!HOP_BY_HOP_HEADERS.has(lower) && value !== undefined) {
            res.setHeader(key, value);
          }
        }
        proxyRes.pipe(res);
      },
    );

    proxyReq.on('error', (err) => {
      if (!res.headersSent) {
        res.status(502).json({ error: 'Python backend unavailable', detail: err.message });
      }
    });

    req.pipe(proxyReq);
  });

  const server = app.listen(EXTERNAL_PORT, '0.0.0.0', () => {
    console.log(`Proxy listening on http://0.0.0.0:${EXTERNAL_PORT} -> Python 3.11 http://${PYTHON_HOST}:${PYTHON_PORT}`);
  });

  const shutdown = () => {
    server.close();
    if (pythonProcess && !pythonProcess.killed) {
      pythonProcess.kill('SIGTERM');
    }
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

bootstrap().catch((err) => {
  console.error('Failed to start server:', err);
  if (pythonProcess && !pythonProcess.killed) {
    pythonProcess.kill('SIGTERM');
  }
  process.exit(1);
});
