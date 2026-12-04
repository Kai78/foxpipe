/**
 * Interactive Repository File Browser component.
 * Consumes GET /api/repositories and GET /api/repositories/{repo_id}/tree
 * using safe DOM node construction (no unsafe HTML injection).
 */
(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";

  function makeSvgIcon(kind, cls) {
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", cls || "w-4 h-4 shrink-0");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");

    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("stroke-linecap", "round");
    path.setAttribute("stroke-linejoin", "round");

    if (kind === "folder") {
      path.setAttribute(
        "d",
        "M2.25 12.75V12A2.25 2.25 0 014.5 9.75h15A2.25 2.25 0 0121.75 12v.75m-8.69-6.44l-2.12-2.12a1.5 1.5 0 00-1.061-.44H4.5A2.25 2.25 0 002.25 6v12a2.25 2.25 0 002.25 2.25h15A2.25 2.25 0 0021.75 18V9a2.25 2.25 0 00-2.25-2.25h-5.379a1.5 1.5 0 01-1.06-.44z"
      );
    } else if (kind === "download") {
      path.setAttribute(
        "d",
        "M3 16.5v2.25A2.25 2.25 0 005.25 21h13.5A2.25 2.25 0 0021 18.75V16.5M16.5 12L12 16.5m0 0L7.5 12m4.5 4.5V3"
      );
    } else if (kind === "back") {
      path.setAttribute("d", "M9 15L3 9m0 0l6-6M3 9h12a6 6 0 010 12h-3");
    } else {
      path.setAttribute(
        "d",
        "M19.5 14.25v-2.625a3.375 3.375 0 00-3.375-3.375h-1.5A1.125 1.125 0 0113.5 7.125v-1.5a3.375 3.375 0 00-3.375-3.375H8.25m2.25 0H5.625c-.621 0-1.125.504-1.125 1.125v17.25c0 .621.504 1.125 1.125 1.125h12.75c.621 0 1.125-.504 1.125-1.125V11.25a9 9 0 00-9-9z"
      );
    }
    svg.appendChild(path);
    return svg;
  }

  function createRepoFileBrowser(root) {
    if (!root || root.dataset.initialized === "1") return null;
    root.dataset.initialized = "1";

    let repoId = root.dataset.repoId || "";
    let repoName = root.dataset.repoName || "";
    let activeRef = root.dataset.initialRef || "";
    let activePath = root.dataset.initialPath || "";
    const syncHistory = root.dataset.syncHistory === "1";
    let lastEntries = [];
    let currentFilter = "";
    let abortCtrl = null;

    const el = (role) => root.querySelector(`[data-browser-role="${role}"]`);

    const repoSelect = el("repo-select");
    const refSelect = el("ref-select");
    const filterInput = el("entry-filter");
    const loadingBar = el("loading-indicator");
    const errorBox = el("error-box");
    const breadcrumbsWrap = el("breadcrumbs");
    const commitBar = el("commit-bar");
    const treeSection = el("tree-section");
    const treeBody = el("tree-tbody");
    const treeEmpty = el("tree-empty");
    const blobSection = el("blob-section");
    const readmeSection = el("readme-section");
    const openWorkspaceLink = el("open-workspace-link");
    const syncForm = el("sync-form");

    function setError(msg) {
      if (!errorBox) return;
      if (!msg) {
        errorBox.textContent = "";
        errorBox.classList.add("hidden");
      } else {
        errorBox.textContent = msg;
        errorBox.classList.remove("hidden");
      }
    }

    function setLoading(isLoading) {
      if (!loadingBar) return;
      loadingBar.classList.toggle("hidden", !isLoading);
    }

    function syncActiveRepoCard() {
      if (!repoId) return;
      document.querySelectorAll("[data-repo-card]").forEach((card) => {
        const isCurrent = card.getAttribute("data-repo-card") === repoId;
        const isDefault = card.getAttribute("data-repo-default") === "1";
        card.classList.toggle("ring-1", isCurrent);
        card.classList.toggle("ring-blue-500/40", isCurrent);
        card.classList.toggle("border-blue-500", isCurrent);
        card.classList.toggle("dark:border-blue-500", isCurrent);
        if (!isCurrent) {
          card.classList.toggle("border-blue-400", isDefault);
          card.classList.toggle("dark:border-blue-600", isDefault);
          card.classList.toggle("border-slate-200", !isDefault);
          card.classList.toggle("dark:border-slate-800", !isDefault);
        } else {
          card.classList.remove("border-slate-200", "dark:border-slate-800", "border-blue-400", "dark:border-blue-600");
        }
      });

      document.querySelectorAll("[data-repo-files-btn]").forEach((btn) => {
        const isCurrent = btn.getAttribute("data-repo-files-btn") === repoId;
        btn.setAttribute("aria-pressed", isCurrent ? "true" : "false");
        btn.classList.toggle("text-white", isCurrent);
        btn.classList.toggle("bg-slate-900", isCurrent);
        btn.classList.toggle("dark:bg-blue-600", isCurrent);
        btn.classList.toggle("hover:bg-slate-800", isCurrent);
        btn.classList.toggle("dark:hover:bg-blue-700", isCurrent);
        btn.classList.toggle("text-slate-700", !isCurrent);
        btn.classList.toggle("dark:text-slate-200", !isCurrent);
        btn.classList.toggle("bg-white", !isCurrent);
        btn.classList.toggle("dark:bg-slate-800", !isCurrent);
        btn.classList.toggle("border", !isCurrent);
        btn.classList.toggle("border-slate-300", !isCurrent);
        btn.classList.toggle("dark:border-slate-700", !isCurrent);
        btn.classList.toggle("hover:bg-slate-50", !isCurrent);
        btn.classList.toggle("dark:hover:bg-slate-700", !isCurrent);
      });
    }

    function clearOutputForSwitchOrError(keepTreeSection) {
      lastEntries = [];
      if (treeBody) treeBody.textContent = "";
      if (treeEmpty) treeEmpty.classList.add("hidden");
      if (treeSection && !keepTreeSection) treeSection.classList.add("hidden");
      if (blobSection) {
        blobSection.textContent = "";
        blobSection.classList.add("hidden");
      }
      if (readmeSection) {
        readmeSection.textContent = "";
        readmeSection.classList.add("hidden");
      }
      renderCommitBar(null);
      renderBreadcrumbs([], "");
    }

    function resetRepoContext(nextRepoId, nextRepoName) {
      repoId = nextRepoId || "";
      repoName = nextRepoName || repoId;
      activeRef = "";
      activePath = "";
      currentFilter = "";
      if (filterInput) {
        filterInput.value = "";
        filterInput.classList.remove("hidden");
      }
      if (refSelect) {
        refSelect.textContent = "";
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "Loading refs...";
        refSelect.appendChild(opt);
      }
      if (openWorkspaceLink && repoId) {
        openWorkspaceLink.href = `/repositories/${encodeURIComponent(repoId)}?tab=files`;
      }
      clearOutputForSwitchOrError(false);
      syncActiveRepoCard();
    }

    function updateBrowserUrl(pushHistory) {
      if (!syncHistory || !repoId) return;
      const params = new URLSearchParams();
      params.set("tab", "files");
      if (activeRef) params.set("ref", activeRef);
      if (activePath) params.set("path", activePath);
      const nextUrl = `/repositories/${encodeURIComponent(repoId)}?${params.toString()}`;
      try {
        if (pushHistory) {
          window.history.pushState({ repoId, ref: activeRef, path: activePath }, "", nextUrl);
        } else {
          window.history.replaceState({ repoId, ref: activeRef, path: activePath }, "", nextUrl);
        }
      } catch (_err) {}
    }

    function renderRefSelect(branches, tags, currentRef) {
      if (!refSelect) return;
      refSelect.textContent = "";

      const bList = Array.isArray(branches) ? branches : [];
      const tList = Array.isArray(tags) ? tags : [];

      if (bList.length > 0) {
        const grp = document.createElement("optgroup");
        grp.label = "Branches";
        for (const b of bList) {
          const opt = document.createElement("option");
          opt.value = b.name;
          opt.textContent = `${b.name}${b.sha ? ` (${b.sha})` : ""}`;
          if (b.name === currentRef) opt.selected = true;
          grp.appendChild(opt);
        }
        refSelect.appendChild(grp);
      }

      if (tList.length > 0) {
        const grp = document.createElement("optgroup");
        grp.label = "Tags";
        for (const t of tList) {
          const opt = document.createElement("option");
          opt.value = t.name;
          opt.textContent = `tag: ${t.name}${t.sha ? ` (${t.sha})` : ""}`;
          if (t.name === currentRef) opt.selected = true;
          grp.appendChild(opt);
        }
        refSelect.appendChild(grp);
      }

      if (bList.length === 0 && tList.length === 0) {
        const opt = document.createElement("option");
        opt.value = currentRef || "HEAD";
        opt.textContent = currentRef || "HEAD";
        opt.selected = true;
        refSelect.appendChild(opt);
      }
    }

    function renderCommitBar(commit) {
      if (!commitBar) return;
      commitBar.textContent = "";
      if (!commit || !commit.short_sha) {
        commitBar.classList.add("hidden");
        return;
      }
      commitBar.classList.remove("hidden");

      const left = document.createElement("div");
      left.className = "flex items-center gap-2.5 min-w-0";

      const shaBadge = document.createElement("span");
      shaBadge.className =
        "font-mono tabular-nums text-xs font-semibold px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 shrink-0";
      shaBadge.textContent = commit.short_sha;

      const subj = document.createElement("span");
      subj.className = "text-xs font-medium text-slate-900 dark:text-slate-100 truncate";
      subj.textContent = commit.subject || "(no commit message)";

      left.appendChild(shaBadge);
      left.appendChild(subj);

      const right = document.createElement("div");
      right.className = "flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono shrink-0";
      if (commit.author) {
        const authorEl = document.createElement("span");
        authorEl.textContent = commit.author;
        right.appendChild(authorEl);
      }
      if (commit.date) {
        const dot = document.createElement("span");
        dot.setAttribute("aria-hidden", "true");
        dot.textContent = "·";
        const dateEl = document.createElement("span");
        dateEl.className = "tabular-nums";
        dateEl.textContent = commit.date.slice(0, 19).replace("T", " ");
        right.appendChild(dot);
        right.appendChild(dateEl);
      }

      commitBar.appendChild(left);
      commitBar.appendChild(right);
    }

    function renderBreadcrumbs(crumbs, currentSubpath) {
      if (!breadcrumbsWrap) return;
      breadcrumbsWrap.textContent = "";

      const rootBtn = document.createElement("button");
      rootBtn.type = "button";
      rootBtn.className =
        "font-mono text-xs font-semibold text-blue-700 dark:text-blue-400 hover:underline px-1.5 py-0.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800";
      rootBtn.textContent = repoName || "root";
      rootBtn.addEventListener("click", () => navigate(activeRef, ""));
      breadcrumbsWrap.appendChild(rootBtn);

      const list = Array.isArray(crumbs) ? crumbs : [];
      list.forEach((crumb, idx) => {
        const sep = document.createElement("span");
        sep.className = "text-slate-400 dark:text-slate-600 font-mono text-xs select-none";
        sep.textContent = "/";
        breadcrumbsWrap.appendChild(sep);

        const isLast = idx === list.length - 1 && crumb.path === currentSubpath;
        if (isLast) {
          const span = document.createElement("span");
          span.className = "font-mono text-xs font-semibold text-slate-900 dark:text-slate-100 px-1";
          span.textContent = crumb.name;
          breadcrumbsWrap.appendChild(span);
        } else {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className =
            "font-mono text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline px-1.5 py-0.5 rounded hover:bg-slate-100 dark:hover:bg-slate-800";
          btn.textContent = crumb.name;
          btn.addEventListener("click", () => navigate(activeRef, crumb.path));
          breadcrumbsWrap.appendChild(btn);
        }
      });
    }

    function renderTreeEntries(entries, currentSubpath) {
      if (!treeBody) return;
      treeBody.textContent = "";

      const q = (currentFilter || "").trim().toLowerCase();
      const filtered = (Array.isArray(entries) ? entries : []).filter((entry) => {
        if (!q) return true;
        return (entry.name || "").toLowerCase().includes(q) || (entry.path || "").toLowerCase().includes(q);
      });

      const frag = document.createDocumentFragment();

      if (currentSubpath) {
        const parentPath = currentSubpath.includes("/")
          ? currentSubpath.slice(0, currentSubpath.lastIndexOf("/"))
          : "";
        const tr = document.createElement("tr");
        tr.className = "hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer";
        tr.addEventListener("click", () => navigate(activeRef, parentPath));

        const td = document.createElement("td");
        td.colSpan = 4;
        td.className = "py-2.5 px-4";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "inline-flex items-center gap-2 text-xs font-mono font-medium text-blue-700 dark:text-blue-400 hover:underline";
        btn.appendChild(makeSvgIcon("back", "w-3.5 h-3.5 text-slate-400"));
        const txt = document.createElement("span");
        txt.textContent = "..";
        btn.appendChild(txt);
        td.appendChild(btn);
        tr.appendChild(td);
        frag.appendChild(tr);
      }

      for (const entry of filtered) {
        const tr = document.createElement("tr");
        tr.className = "hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors";

        // Col 1: Icon + Name
        const tdName = document.createElement("td");
        tdName.className = "py-2.5 px-4";
        const nameWrap = document.createElement("div");
        nameWrap.className = "flex items-center gap-2.5 w-full min-w-0";

        if (entry.type === "tree") {
          nameWrap.appendChild(makeSvgIcon("folder", "w-4 h-4 text-blue-600 dark:text-blue-400 shrink-0"));
        } else {
          nameWrap.appendChild(makeSvgIcon("file", "w-4 h-4 text-slate-400 dark:text-slate-500 shrink-0"));
        }

        const linkBtn = document.createElement("button");
        linkBtn.type = "button";
        linkBtn.className =
          entry.type === "tree"
            ? "min-w-0 text-sm font-medium text-slate-900 dark:text-slate-100 hover:text-blue-700 dark:hover:text-blue-400 hover:underline text-left truncate"
            : "min-w-0 text-sm text-slate-800 dark:text-slate-200 hover:text-blue-700 dark:hover:text-blue-400 hover:underline text-left truncate font-mono";
        linkBtn.textContent = entry.name + (entry.type === "tree" ? "/" : "");
        linkBtn.addEventListener("click", () => navigate(activeRef, entry.path));
        nameWrap.appendChild(linkBtn);

        if (entry.is_ci_config) {
          const ciNote = document.createElement("span");
          ciNote.className =
            "font-mono text-[11px] font-medium px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-900 shrink-0";
          ciNote.textContent = "CI config";
          nameWrap.appendChild(ciNote);
        }
        tdName.appendChild(nameWrap);

        // Col 2: Mode
        const tdMode = document.createElement("td");
        tdMode.className = "py-2.5 px-4 font-mono tabular-nums text-xs text-slate-400 dark:text-slate-500 hidden sm:table-cell whitespace-nowrap";
        tdMode.textContent = entry.mode || "—";

        // Col 3: Size
        const tdSize = document.createElement("td");
        tdSize.className = "py-2.5 px-4 text-right font-mono tabular-nums text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap";
        tdSize.textContent = entry.type === "tree" ? "folder" : entry.size_human || "—";

        // Col 4: Action (raw download or open)
        const tdAct = document.createElement("td");
        tdAct.className = "py-2.5 px-4 text-right whitespace-nowrap";
        if (entry.type === "blob") {
          const rawLink = document.createElement("a");
          rawLink.href = `/repositories/${encodeURIComponent(repoId)}/raw?ref=${encodeURIComponent(activeRef)}&path=${encodeURIComponent(entry.path)}`;
          rawLink.className =
            "inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors";
          rawLink.title = `Download ${entry.name}`;
          rawLink.appendChild(makeSvgIcon("download", "w-3.5 h-3.5"));
          const rawSpan = document.createElement("span");
          rawSpan.textContent = "Raw";
          rawLink.appendChild(rawSpan);
          tdAct.appendChild(rawLink);
        } else {
          const openBtn = document.createElement("button");
          openBtn.type = "button";
          openBtn.className = "text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0";
          openBtn.textContent = "Open";
          openBtn.addEventListener("click", () => navigate(activeRef, entry.path));
          tdAct.appendChild(openBtn);
        }

        tr.appendChild(tdName);
        tr.appendChild(tdMode);
        tr.appendChild(tdSize);
        tr.appendChild(tdAct);
        frag.appendChild(tr);
      }

      treeBody.appendChild(frag);
      if (treeEmpty) {
        treeEmpty.classList.toggle("hidden", filtered.length > 0 || Boolean(currentSubpath && !q));
      }
    }

    function renderBlobView(file) {
      if (!blobSection) return;
      blobSection.textContent = "";
      if (!file) {
        blobSection.classList.add("hidden");
        return;
      }
      blobSection.classList.remove("hidden");

      const card = document.createElement("div");
      card.className = "flex-1 min-h-0 flex flex-col bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden";

      // Header bar
      const header = document.createElement("div");
      header.className = "shrink-0 px-4 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2";

      const meta = document.createElement("div");
      meta.className = "flex flex-wrap items-center gap-2 min-w-0";
      const fileTitle = document.createElement("span");
      fileTitle.className = "font-mono text-xs sm:text-sm font-semibold text-slate-900 dark:text-slate-100 truncate";
      fileTitle.textContent = file.path || file.name;
      meta.appendChild(fileTitle);

      const stats = document.createElement("span");
      stats.className = "font-mono tabular-nums text-xs text-slate-500 dark:text-slate-400";
      stats.textContent = `${file.line_count || 0} lines · ${file.size_human || "0 B"}`;
      meta.appendChild(stats);

      if (file.is_ci_config) {
        const ciTag = document.createElement("span");
        ciTag.className =
          "font-mono text-[11px] font-medium px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/60 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-900";
        ciTag.textContent = "CI pipeline config";
        meta.appendChild(ciTag);
      }

      const actions = document.createElement("div");
      actions.className = "flex flex-wrap items-center gap-2 shrink-0";

      const parentPath = (file.path || "").includes("/")
        ? file.path.slice(0, file.path.lastIndexOf("/"))
        : "";
      const backBtn = document.createElement("button");
      backBtn.type = "button";
      backBtn.className =
        "px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0";
      backBtn.textContent = "Back to Folder";
      backBtn.addEventListener("click", () => navigate(activeRef, parentPath));
      actions.appendChild(backBtn);

      if (!file.is_binary) {
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className =
          "px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 rounded-md transition-colors whitespace-nowrap shrink-0";
        copyBtn.textContent = "Copy";
        copyBtn.addEventListener("click", async () => {
          if (window.foxpipeCopyText) {
            await window.foxpipeCopyText(file.content || "", copyBtn);
          }
        });
        actions.appendChild(copyBtn);
      }

      const rawA = document.createElement("a");
      rawA.href = `/repositories/${encodeURIComponent(repoId)}/raw?ref=${encodeURIComponent(activeRef)}&path=${encodeURIComponent(file.path)}`;
      rawA.className =
        "inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-white bg-slate-900 dark:bg-blue-600 hover:bg-slate-800 dark:hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0";
      rawA.appendChild(makeSvgIcon("download", "w-3.5 h-3.5"));
      const rawTxt = document.createElement("span");
      rawTxt.textContent = "Download Raw";
      rawA.appendChild(rawTxt);
      actions.appendChild(rawA);

      header.appendChild(meta);
      header.appendChild(actions);
      card.appendChild(header);

      if (file.truncated) {
        const truncNotice = document.createElement("div");
        truncNotice.className = "shrink-0 px-4 py-2 bg-amber-50 dark:bg-amber-950/50 border-b border-amber-200 dark:border-amber-900 text-xs text-amber-800 dark:text-amber-200";
        truncNotice.textContent = "File exceeds preview limit (512 KB). Showing initial slice — use Download Raw for the full file.";
        card.appendChild(truncNotice);
      }

      const body = document.createElement("div");
      if (file.is_binary) {
        body.className = "flex-1 min-h-0 flex items-center justify-center p-6 text-center text-sm text-slate-500 dark:text-slate-400";
        body.textContent = `Binary file (${file.size_human}). Preview unavailable — use Download Raw to inspect locally.`;
      } else {
        body.className = "flex-1 min-h-0 bg-slate-50 dark:bg-slate-950 p-4 overflow-auto";
        const pre = document.createElement("pre");
        pre.className = "font-mono text-xs leading-relaxed m-0";
        const code = document.createElement("code");
        code.className = `language-${file.language || "plaintext"}`;
        code.textContent = file.content || "";
        pre.appendChild(code);
        body.appendChild(pre);
        if (window.hljs && typeof window.hljs.highlightElement === "function") {
          window.hljs.highlightElement(code);
        }
      }
      card.appendChild(body);
      blobSection.appendChild(card);
    }

    function renderReadmeCard(readme) {
      if (!readmeSection) return;
      readmeSection.textContent = "";
      if (!readme || readme.is_binary) {
        readmeSection.classList.add("hidden");
        return;
      }
      readmeSection.classList.remove("hidden");

      const card = document.createElement("div");
      card.className = "flex flex-col max-h-44 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden";

      const hdr = document.createElement("div");
      hdr.className = "shrink-0 px-4 py-2 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between";
      const title = document.createElement("h3");
      title.className = "font-mono text-xs sm:text-sm font-semibold text-slate-900 dark:text-slate-100";
      title.textContent = readme.name || "README";
      const openBtn = document.createElement("button");
      openBtn.type = "button";
      openBtn.className = "text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline";
      openBtn.textContent = "Open file";
      openBtn.addEventListener("click", () => navigate(activeRef, readme.path));
      hdr.appendChild(title);
      hdr.appendChild(openBtn);
      card.appendChild(hdr);

      const body = document.createElement("div");
      body.className = "flex-1 min-h-0 p-3.5 bg-slate-50/60 dark:bg-slate-950/60 overflow-auto";
      const pre = document.createElement("pre");
      pre.className = "font-mono text-xs leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre-wrap m-0";
      pre.textContent = readme.content || "";
      body.appendChild(pre);
      card.appendChild(body);
      readmeSection.appendChild(card);
    }

    function applyTreePayload(data, pushHistory) {
      if (!data) return;
      activeRef = data.active_ref || activeRef;
      activePath = data.subpath || "";
      lastEntries = Array.isArray(data.entries) ? data.entries : [];

      renderRefSelect(data.branches, data.tags, activeRef);
      renderCommitBar(data.active_commit);
      renderBreadcrumbs(data.breadcrumbs, activePath);

      if (syncForm) {
        const refInput = syncForm.querySelector('input[name="ref"]');
        const pathInput = syncForm.querySelector('input[name="path"]');
        if (refInput) refInput.value = activeRef;
        if (pathInput) pathInput.value = activePath;
      }
      if (openWorkspaceLink && repoId) {
        const p = new URLSearchParams({ tab: "files" });
        if (activeRef) p.set("ref", activeRef);
        if (activePath) p.set("path", activePath);
        openWorkspaceLink.href = `/repositories/${encodeURIComponent(repoId)}?${p.toString()}`;
      }

      if (data.kind === "blob") {
        if (treeSection) treeSection.classList.add("hidden");
        if (filterInput) filterInput.classList.add("hidden");
        renderBlobView(data.file);
        renderReadmeCard(null);
      } else {
        if (treeSection) treeSection.classList.remove("hidden");
        if (filterInput) filterInput.classList.remove("hidden");
        renderBlobView(null);
        renderTreeEntries(lastEntries, activePath);
        renderReadmeCard(data.readme);
      }

      updateBrowserUrl(pushHistory);
    }

    async function navigate(ref, path, options) {
      const opts = options || {};
      if (!repoId) return;
      if (abortCtrl) {
        try {
          abortCtrl.abort();
        } catch (_err) {}
      }
      abortCtrl = new AbortController();
      setError("");
      setLoading(true);

      const params = new URLSearchParams();
      if (ref) params.set("ref", ref);
      if (path) params.set("path", path);

      try {
        const url = `/api/repositories/${encodeURIComponent(repoId)}/tree?${params.toString()}`;
        const res = await fetch(url, {
          headers: { Accept: "application/json" },
          signal: abortCtrl.signal,
        });
        const payload = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(payload.detail || `Failed to load repository files (HTTP ${res.status})`);
        }
        if (opts.clearFilter && filterInput) {
          filterInput.value = "";
          currentFilter = "";
        }
        applyTreePayload(payload, opts.pushHistory !== false);
      } catch (err) {
        if (err && err.name === "AbortError") return;
        clearOutputForSwitchOrError(false);
        setError(err && err.message ? err.message : "Unable to load repository directory tree.");
      } finally {
        setLoading(false);
      }
    }

    async function loadRepositoriesList() {
      if (!repoSelect) return;
      try {
        const res = await fetch("/api/repositories", { headers: { Accept: "application/json" } });
        if (!res.ok) return;
        const data = await res.json();
        const repos = Array.isArray(data.repositories) ? data.repositories : [];
        if (repos.length === 0) return;

        const preferredDefaultId =
          data.default_repository_id ||
          (repos.find((r) => r.is_default) || {}).id ||
          "";

        const hasCurrent = Boolean(repoId && repos.some((r) => r.id === repoId));
        const targetRepo = hasCurrent
          ? repos.find((r) => r.id === repoId)
          : repos.find((r) => r.id === preferredDefaultId) || repos[0];

        repoSelect.textContent = "";
        for (const r of repos) {
          const opt = document.createElement("option");
          opt.value = r.id;
          opt.textContent = `${r.name} (${r.namespace || r.slug})${r.is_default ? " (Default)" : ""}`;
          opt.dataset.name = r.name;
          if (targetRepo && r.id === targetRepo.id) opt.selected = true;
          repoSelect.appendChild(opt);
        }

        if (!hasCurrent && targetRepo) {
          resetRepoContext(targetRepo.id, targetRepo.name);
          navigate("", "", { pushHistory: false, clearFilter: true });
        } else if (targetRepo) {
          repoName = targetRepo.name;
          syncActiveRepoCard();
        }
      } catch (_err) {}
    }

    if (repoSelect) {
      repoSelect.addEventListener("change", () => {
        const selectedOpt = repoSelect.options[repoSelect.selectedIndex];
        const nextId = repoSelect.value;
        const nextName = (selectedOpt && selectedOpt.dataset.name) || (selectedOpt && selectedOpt.textContent) || nextId;
        resetRepoContext(nextId, nextName);
        navigate("", "", { pushHistory: false, clearFilter: true });
      });
    }

    if (refSelect) {
      refSelect.addEventListener("change", () => {
        navigate(refSelect.value, activePath, { pushHistory: true });
      });
    }

    if (filterInput) {
      filterInput.addEventListener("input", () => {
        currentFilter = filterInput.value || "";
        renderTreeEntries(lastEntries, activePath);
      });
    }

    // Highlight any SSR code block on initial paint before first API call
    root.querySelectorAll("pre code[class*='language-']").forEach((block) => {
      if (window.hljs && typeof window.hljs.highlightElement === "function") {
        window.hljs.highlightElement(block);
      }
    });

    // Hydrate from SSR payload if embedded, or fetch live from backend API
    const ssrScript = el("ssr-payload");
    const hasSsrError = root.dataset.ssrError === "1";
    if (ssrScript && ssrScript.textContent && ssrScript.textContent.trim()) {
      try {
        const initialData = JSON.parse(ssrScript.textContent);
        applyTreePayload(initialData, false);
      } catch (_err) {}
    } else if (hasSsrError) {
      syncActiveRepoCard();
      clearOutputForSwitchOrError(false);
    } else if (repoId) {
      syncActiveRepoCard();
      navigate(activeRef, activePath, { pushHistory: false });
    }

    if (repoSelect && root.dataset.autoloadRepos === "1") {
      loadRepositoriesList();
    }

    if (syncHistory) {
      window.addEventListener("popstate", (ev) => {
        const st = ev.state;
        if (st && st.repoId === repoId) {
          navigate(st.ref || "", st.path || "", { pushHistory: false });
        }
      });
    }

    return {
      selectRepository(nextRepoId, nextRepoName) {
        if (!nextRepoId) return;
        resetRepoContext(nextRepoId, nextRepoName);
        if (repoSelect) repoSelect.value = nextRepoId;
        navigate("", "", { pushHistory: false, clearFilter: true });
      },
      navigate,
    };
  }

  window.FoxpipeRepoFileBrowser = {
    instances: {},
    initAll() {
      document.querySelectorAll("[data-repo-file-browser]").forEach((root) => {
        const inst = createRepoFileBrowser(root);
        if (inst && root.id) {
          window.FoxpipeRepoFileBrowser.instances[root.id] = inst;
        }
      });
    },
  };

  document.addEventListener("DOMContentLoaded", () => {
    window.FoxpipeRepoFileBrowser.initAll();
  });
})();
