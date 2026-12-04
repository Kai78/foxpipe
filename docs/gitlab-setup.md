# Connecting GitLab, Local Git Hooks & Pipelines

This guide covers connecting GitLab projects or local Git repositories to `foxpipe`, setting up SSH deploy keys, and writing `.gitlab-ci.yml` or fallback pipeline definitions.

---

## 1. Set Up an SSH Deploy Key

1. Open `foxpipe` and navigate to **Configuration -> SSH Keys**.
2. Click **Generate Ed25519 SSH Key** (or place an existing key at `ssh.private_key_path`, default `keys/id_ed25519`) and copy the displayed public key.
3. In GitLab, open your target repository and go to **Settings -> Repository -> Deploy keys** (or add the key to a dedicated machine user under **User Settings -> SSH Keys**).
4. Paste the public key, give it a title such as `foxpipe-runner`, and save it (read-only access is sufficient for cloning).
5. Verify `ssh.strict_host_key_checking` in `foxpipe`:
   - `accept-new` *(default)*: automatically trusts and records the GitLab host key in `keys/known_hosts` on the first clone.
   - `yes`: requires the GitLab host key to already exist in `keys/known_hosts` (recommended for strict production environments).

---

## 2. Register the Repository in `foxpipe`

While the global `/webhook/gitlab` endpoint works out of the box, registering each project in **Repositories** unlocks a dedicated webhook slug, per-repository secret, event filter, interactive file explorer, repository-scoped variables/secrets, and user permissions.

![Repository workspace with file explorer](images/repositories.png)

1. Open **Repositories** in `foxpipe` and click **Register Repository**.
2. Fill in:
   - **Repository Name:** Display name for the project.
   - **Slug (webhook path):** URL-safe identifier used for `/webhook/gitlab/{repo_slug}` (auto-generated from the name if omitted).
   - **Git Repository URL:** Repository SSH URL from GitLab (for example, `git@gitlab.example.com:group/my-service.git`) or local bare path.
   - **Default Branch:** Usually `main` or `master`.
   - **Webhook Secret Token:** Dedicated shared secret for this repository (recommended).
3. After registering, `foxpipe` displays direct links in the banner and sidebar to:
   - **Configure Webhook** (`/repositories/{id}?tab=webhooks`)
   - **Configure Repo SSH Keys** (`/repositories/{id}?tab=config#ssh-overrides`)
   - **Global SSH Deploy Key** (`/config?section=ssh`)
4. In the **Webhooks & Debugger** tab, configure:
   - **Allowed GitLab Events** (`Push Hook`, `Tag Push Hook`, `Merge Request Hook`, `System Hook`)
   - **Allowed Git Hosts Override** (for example, `gitlab.example.com`)
   - **Listener Mode** (HTTP webhooks, local Git hooks, or both)

---

## 3. Configure the Webhook in GitLab

1. In your GitLab project, go to **Settings -> Webhooks** (or **Admin Area -> System Hooks** for instance-wide events) and click **Add new webhook**.
2. Enter the **URL** pointing to your `foxpipe` instance:
   - **Per-repository endpoint (recommended):**

     ```text
     https://foxpipe.example.com/webhook/gitlab/<repo_slug>
     ```

   - **Global endpoint:**

     ```text
     https://foxpipe.example.com/webhook/gitlab
     ```

   *(Both routes are also available under the `/api/webhook/gitlab` prefix.)*
3. Enter the **Secret token** matching either the repository's webhook secret or the global `webhook.secret_token` / `GITLAB_WEBHOOK_SECRET`.
4. Under **Trigger**, select the events to forward (**Push events**, **Tag push events**, **Merge request events**) matching your allowed events in `foxpipe`.
5. Keep **Enable SSL verification** enabled when terminating TLS on a reverse proxy.
6. Save the webhook, click **Test -> Push events** in GitLab, and inspect the delivery in **Executions** or **Webhook Debugger** (`/webhooks/debugger`).

---

## 4. Local Git Hooks

For repositories hosted on the same machine, `foxpipe` exposes local hook endpoints at `/hooks/local` and `/hooks/local/{repo_slug}` (as well as `/api/hooks/local*`):

- Open **Repositories -> \<repo\> -> Webhooks & Debugger -> Local Git Hooks Setup** to install or inspect `post-receive` (for `git push`) and `post-commit` (for local commits) hook scripts.
- Hook events queue and run through the exact same worker pool, secret masking, and audit trail as HTTP webhooks.

---

## 5. GitLab Network Notes

- If self-hosted GitLab and `foxpipe` run on the same internal network, allow outbound webhook requests to local/private addresses in GitLab under **Admin Area -> Settings -> Network -> Outbound requests**.
- Set `webhook.allowed_repo_hosts` in `foxpipe` (for example, `["gitlab.example.com"]`) so only repositories from trusted GitLab instances can be cloned.

---

## Pipeline Configuration in Target Repositories

By default, `foxpipe` inspects the cloned repository for `.gitlab-ci.yml` and falls back to `.pipeline.yml`, `.gitlab-pipeline.yml`, or `pipeline.yml` (plus optional monorepo subdirectory discovery). Pipelines are parsed and executed via `gitlab-ci-local`. If no pipeline file is found, `foxpipe` runs the `pipeline.default_scripts` configured in `config.yaml`.

When rerunning an individual failed step, `foxpipe` automatically detects declared `needs` or `dependencies` (including via `extends` or `include`) so upstream build artifacts are restored into the workspace before re-executing the step.

### Minimal `.gitlab-ci.yml` Example

```yaml
stages:
  - verify
  - test

verify_checkout:
  stage: verify
  script:
    - echo "Branch $CI_COMMIT_BRANCH ($CI_COMMIT_SHORT_SHA)"
    - echo "Changed files ($GITLAB_CHANGED_FILES_COUNT): $GITLAB_CHANGED_FILES"
    - mkdir -p .ci-build && echo "ok" > .ci-build/manifest.txt
  artifacts:
    paths:
      - .ci-build/

unit_tests:
  stage: test
  needs:
    - verify_checkout
  script:
    - cat .ci-build/manifest.txt
    - pytest -q
```

### Simple Fallback `steps:` Format

`foxpipe` also supports simple `steps:` lists in fallback YAML files:

```yaml
steps:
  - name: "Inspect workspace"
    command: "pwd && ls -la"

  - name: "Run tests"
    command: "pytest -q"
```

### Injected Environment Variables

Every step receives:
- Standard `CI_*` variables (`CI_COMMIT_BRANCH`, `CI_COMMIT_TAG`, `CI_COMMIT_SHA`, `CI_COMMIT_SHORT_SHA`, `CI_PROJECT_PATH`, etc.)
- `GITLAB_*` metadata (`GITLAB_EVENT`, `GITLAB_CHANGED_FILES`, `GITLAB_CHANGED_FILES_COUNT`, `GITLAB_USER_EMAIL`, merge request variables, and flattened `GITLAB_RAW_*` fields)
- Configured global and repository-scoped secrets and custom variables
