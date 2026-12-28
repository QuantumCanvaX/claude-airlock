(function () {
  const CIRCUMFERENCE = 2 * Math.PI * 26; // 163.36
  let appState = null;
  let expandedIDs = new Set();
  let settingsOpen = false;
  let draft = null;
  let revealURL = false;
  let showManualForm = false;
  let probingExit = false;
  let probeMsg = "";
  let probeIsErr = false;

  // Dual transport bridge: native WebView2 Bind OR HTTP loopback fallback
  async function invoke(method, payload) {
    const fn = window["airlock_" + method];
    if (typeof fn === "function") {
      const res = await fn(payload === undefined ? "" : JSON.stringify(payload));
      return typeof res === "string" && res ? JSON.parse(res) : res;
    }
    const token = new URLSearchParams(window.location.search).get("token") || "";
    const resp = await fetch("/api/" + method, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Airlock-Token": token
      },
      body: JSON.stringify(payload === undefined ? {} : payload)
    });
    if (!resp.ok) throw new Error("RPC failed: " + resp.status);
    return await resp.json();
  }

  function esc(str) {
    return String(str || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatTitleHTML(title) {
    const safe = esc(title);
    const idx = safe.indexOf("***.");
    if (idx >= 0) {
      return safe.slice(0, idx) + `<span class="mono">${safe.slice(idx)}</span>`;
    }
    return safe;
  }

  function maskSubURL(raw) {
    if (!raw) return "";
    try {
      const u = new URL(raw);
      const host = u.hostname.replace(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/, (m, a, b, c, d) => {
        if (a === "127" || a === "10" || (a === "192" && b === "168")) return m;
        return `***.***.${c}.${d}`;
      });
      const port = u.port ? ":" + u.port : "";
      let path = u.pathname || "";
      if (!path || path === "/") {
        path = u.search ? "/?***" : "";
      } else {
        const seg = path.replace(/^\/+|\/+$/g, "");
        path = "/" + (seg.length > 4 ? seg.slice(0, 4) : "") + "***";
      }
      return `${u.protocol}//${host}${port}${path}`;
    } catch {
      return raw.slice(0, 18) + "***";
    }
  }

  function applyTheme(mode) {
    document.documentElement.setAttribute("data-theme", mode === "dark" ? "dark" : "light");
    document.getElementById("btn-theme-light").classList.toggle("active", mode !== "dark");
    document.getElementById("btn-theme-dark").classList.toggle("active", mode === "dark");
  }

  function render() {
    if (!appState) return;
    const s = appState;
    applyTheme(s.config.themeMode);

    document.getElementById("app-version").textContent = s.isPortable ? `v${s.version} · 绿色版` : `v${s.version} · WIN`;
    const subEl = document.getElementById("settings-storage-sub");
    if (subEl) {
      subEl.textContent = s.isPortable
        ? "绿色便携模式：全部配置、日志与缓存仅存当前目录 .\\data\\（不写 AppData / 注册表），订阅地址自动脱敏。"
        : "配置以当前用户独占 ACL 仅存本机 %LOCALAPPDATA%\\ClaudeAirlock，订阅地址自动脱敏。";
    }

    const items = s.items || [];
    const total = items.length;
    const passed = items.filter(i => i.status === "passed").length;
    const failed = items.filter(i => i.status === "failed").length;
    const completed = passed + failed;
    const allPassed = total > 0 && passed === total;
    const isRunning = (s.activeSessions || []).length > 0;

    // Radar color & progress
    let ringColor = "var(--text-tertiary)";
    if (s.isChecking) ringColor = "var(--brand-glacier)";
    else if (allPassed) ringColor = "var(--emerald)";
    else if (failed > 0) ringColor = "var(--crimson)";

    const frac = s.isChecking ? Math.max(0.08, total ? completed / total : 0) : (total ? passed / total : 0);
    const ring = document.getElementById("radar-progress");
    ring.style.stroke = ringColor;
    ring.style.strokeDashoffset = String(CIRCUMFERENCE * (1 - frac));
    document.getElementById("radar-halo").style.backgroundColor = ringColor;
    const numEl = document.getElementById("radar-passed");
    numEl.textContent = String(passed);
    numEl.style.color = ringColor;
    document.getElementById("radar-total").textContent = `OF ${total}`;

    let pillText = "待命", headline = "准备就绪", subline = "点击重检刷新状态";
    if (s.isChecking) {
      pillText = "正在检测"; headline = "核验代理与环境..."; subline = "逐项执行 Fail-Closed 核验";
    } else if (isRunning) {
      pillText = "门禁守护中"; headline = `${s.activeSessions.length} 个受管会话`; subline = "每 15s 同链路复查护航";
    } else if (allPassed) {
      pillText = "全绿就绪"; headline = "通道纯净可启动"; subline = "零泄漏通过 · 随时启动";
    } else if (failed > 0) {
      pillText = `${failed} 项已拦截`; headline = "已拦截防直连"; subline = "请先处理右侧标红项";
    }

    const pill = document.getElementById("radar-pill");
    pill.style.color = ringColor;
    pill.style.background = `color-mix(in srgb, ${ringColor} 13%, transparent)`;
    document.getElementById("radar-pill-dot").style.background = ringColor;
    document.getElementById("radar-pill-text").textContent = pillText;
    document.getElementById("radar-headline").textContent = headline;
    document.getElementById("radar-subline").textContent = subline;

    document.getElementById("segment-bar").innerHTML = items.map(it =>
      `<div class="segment-pill ${esc(it.status)}"></div>`
    ).join("");

    // Telemetry tiles
    document.getElementById("tele-ip").textContent = s.exitIPDisplay || "未配置";
    document.getElementById("tele-region").textContent = s.exitRegionDisplay || "--";
    document.getElementById("tele-node").textContent = s.nodeDisplay || "待核验";
    document.getElementById("tele-latency").textContent = s.latencyDisplay || "--";

    // Target mode
    const isCLI = s.config.launchTarget === "cli";
    document.getElementById("target-desktop").classList.toggle("selected", !isCLI);
    document.getElementById("target-cli").classList.toggle("selected", isCLI);
    document.getElementById("check-desktop").style.display = isCLI ? "none" : "inline-flex";
    document.getElementById("check-cli").style.display = isCLI ? "inline-flex" : "none";
    document.getElementById("workdir-btn").style.display = isCLI ? "flex" : "none";
    document.getElementById("workdir-path").textContent = s.displayWorkdir || "~";

    // Dual lock strip
    const lockBtn = document.getElementById("dual-lock-btn");
    lockBtn.classList.toggle("locked", !!s.isOriginalLocked);
    lockBtn.classList.toggle("unlocked", !s.isOriginalLocked);
    document.getElementById("lock-title").textContent = s.isOriginalLocked ? "双端已强制锁定" : "点击锁定双端入口";
    document.getElementById("lock-sub").textContent = s.isOriginalLocked ? "桌面端与 CLI 均禁止直连" : "防止绕过安全门禁裸奔";
    document.getElementById("lock-action").textContent = s.isOriginalLocked ? "切换 ↕" : "锁定 →";

    // Primary CTA & Shutdown
    const launchBtn = document.getElementById("primary-launch-btn");
    launchBtn.disabled = !s.canSafeLaunch;
    document.getElementById("launch-label").textContent = s.launchButtonTitle || "安全打开";

    const shutBtn = document.getElementById("safe-shutdown-btn");
    shutBtn.style.display = isRunning ? "flex" : "none";
    document.getElementById("shutdown-label").textContent =
      (s.activeSessions || []).length > 1 ? `全部安全关闭（${s.activeSessions.length}）` : "安全关闭";

    // Utility bar
    document.getElementById("stage-heading").textContent = total >= 9 ? "九重安全门禁核验" : "八重安全门禁核验";
    document.getElementById("recheck-btn").disabled = s.isChecking || isRunning;

    // Status Banner
    const bannerWrap = document.getElementById("banner-wrap");
    if (isRunning) {
      bannerWrap.style.display = "block";
      const pills = s.activeSessions.map(sess => {
        const tag = sess.target === "desktop" ? "桌面端" : (sess.folderName || "终端");
        return `<span class="session-pill mono">
          <span>${esc(tag)} · ${sess.pid}</span>
          <button class="session-close" title="单独关闭此会话" onclick="window.uiCloseSession('${esc(sess.id)}')">✕</button>
        </span>`;
      }).join("");
      bannerWrap.innerHTML = `<div class="banner running">
        <div class="running-head">
          <span class="running-dot"></span>
          <span class="banner-title">共享门禁守护中 · ${s.activeSessions.length} 个受管会话</span>
          <span class="running-meta mono">复查 ${esc(s.lastCheckAt || "--")} · ${esc(s.lastVerifiedIP || s.exitIPDisplay)}</span>
        </div>
        <div class="session-pills">${pills}</div>
      </div>`;
    } else if (s.alertReason) {
      bannerWrap.style.display = "block";
      bannerWrap.innerHTML = `<div class="banner alert">
        <span style="font-size:16px;color:var(--crimson);">🛡️</span>
        <div style="flex:1;min-width:0;">
          <div class="banner-title crimson">守护异常警报（${esc(s.alertAt || "")}）— 已自动终止 Claude</div>
          <div class="banner-desc" style="color:var(--text-primary);">${esc(s.alertReason)}</div>
        </div>
      </div>`;
    } else if (s.lastErrorBanner) {
      bannerWrap.style.display = "block";
      bannerWrap.innerHTML = `<div class="banner alert">
        <span style="font-size:15px;color:var(--crimson);">✖</span>
        <div class="banner-title crimson" style="flex:1;font-weight:600;">${esc(s.lastErrorBanner)}</div>
      </div>`;
    } else if (!s.isSetupComplete) {
      bannerWrap.style.display = "block";
      bannerWrap.innerHTML = `<div class="banner onboarding">
        <div class="banner-icon-box">✨</div>
        <div style="flex:1;min-width:0;">
          <div class="banner-title">首次使用？2 步完成安全门禁配置</div>
          <div class="banner-desc">在设置中一键读取当前 Clash 代理出口 IP，并勾选允许的订阅白名单即可就绪</div>
        </div>
        <button class="banner-cta" onclick="window.uiOpenSettings()">立即配置 →</button>
      </div>`;
    } else {
      bannerWrap.style.display = "none";
      bannerWrap.innerHTML = "";
    }

    // Checklist rows
    const listEl = document.getElementById("checklist-card");
    listEl.innerHTML = items.map(it => {
      const exp = expandedIDs.has(it.id);
      const isFailed = it.status === "failed";
      const badgeInner = it.status === "passed" ? "✓" : (it.status === "failed" ? "✕" : "");
      let actionsHTML = "";
      if (isFailed && (it.manualURL || it.allowsManualConfirm || it.actionLabel)) {
        const btns = [];
        if (it.manualURL) {
          btns.push(`<button class="action-pill glacier" onclick="event.stopPropagation();window.uiOpenExternal('${esc(it.manualURL)}')">🌐 打开网页核验</button>`);
        }
        if (it.allowsManualConfirm) {
          btns.push(`<button class="action-pill amber" onclick="event.stopPropagation();window.uiManualConfirm(${it.id})">✓ 我已核验，本次放行</button>`);
        }
        if (it.actionLabel && it.actionKind === "install-firewall") {
          btns.push(`<button class="action-pill teal" onclick="event.stopPropagation();window.uiInstallFirewall()">🛡️ ${esc(it.actionLabel)}</button>`);
        }
        actionsHTML = `<div class="inline-actions">${btns.join("")}</div>`;
      }

      return `<div class="check-row ${isFailed ? "failed" : ""} ${exp ? "expanded" : ""}" onclick="window.uiToggleExpand(${it.id})">
        <div class="check-left">
          <span class="check-num mono">${String(it.id).padStart(2, "0")}</span>
          <span class="status-badge ${esc(it.status)}">${badgeInner}</span>
        </div>
        <div class="check-body">
          <div class="check-top">
            <span class="check-title">${formatTitleHTML(it.title)}</span>
            <span class="check-spacer"></span>
            ${it.measuredValue ? `<span class="measured-badge mono" title="${esc(it.measuredValue)}">${esc(it.measuredValue)}</span>` : ""}
            <span class="check-chevron">›</span>
          </div>
          <div class="check-detail">${esc(it.detail)}</div>
          ${actionsHTML}
        </div>
      </div>`;
    }).join("");

    // Footer
    document.getElementById("footer-dot").classList.toggle("active", isRunning);
    document.getElementById("footer-gate-text").textContent =
      isRunning ? "门禁 127.0.0.1:17897 激活中" : "本地门禁端口 127.0.0.1:17897 就绪";
    const allExp = total > 0 && expandedIDs.size === total;
    document.getElementById("expand-all-label").textContent = allExp ? "收起全部详情" : "展开全部详情";
  }

  // --- Settings Modal Rendering ---
  function renderSettings() {
    if (!draft || !appState) return;
    document.getElementById("settings-overlay").classList.toggle("open", settingsOpen);
    if (!settingsOpen) return;

    document.getElementById("set-theme-light").classList.toggle("selected", draft.themeMode !== "dark");
    document.getElementById("set-theme-dark").classList.toggle("selected", draft.themeMode === "dark");

    document.getElementById("in-expected-ip").value = draft.expectedIP || "";
    document.getElementById("in-expected-country").value = draft.expectedCountry || "";
    document.getElementById("in-min-score").value = String(Math.round(draft.minScore || 85));
    document.getElementById("in-max-latency").value = String(draft.maxLatencyMs || 6000);

    const probeBtn = document.getElementById("btn-probe-exit");
    probeBtn.disabled = probingExit;
    probeBtn.textContent = probingExit ? "⏳ 探测中..." : "✨ 读取当前代理出口";

    const msgEl = document.getElementById("setup-probe-msg");
    if (probeMsg) {
      msgEl.style.display = "block";
      msgEl.className = "probe-msg " + (probeIsErr ? "err" : "ok");
      msgEl.textContent = (probeIsErr ? "⚠️ " : "✓ ") + probeMsg;
    } else {
      msgEl.style.display = "none";
    }

    const allowed = draft.allowedProfiles || [];
    const pill = document.getElementById("sub-count-pill");
    pill.className = "sub-count-pill " + (allowed.length > 0 ? "ok" : "warn");
    pill.textContent = allowed.length > 0 ? `● 已允许 ${allowed.length} 个订阅` : "● 未配置订阅（默认拦截）";

    const avail = appState.availableProfiles || [];
    const hasCurrent = avail.some(p => p.isCurrent);
    document.getElementById("btn-quick-current").style.display = (allowed.length === 0 && hasCurrent) ? "inline-flex" : "none";
    document.getElementById("btn-reveal-url").textContent = revealURL ? "🙈 隐藏地址" : "👁 显示地址";

    const matchesProfile = (entry, p) => {
      const eu = (entry.url || "").trim().replace(/\/+$/, "").toLowerCase();
      const pu = (p.url || "").trim().replace(/\/+$/, "").toLowerCase();
      if (eu) return pu !== "" && eu === pu;
      return (entry.uid || "").trim() !== "" && entry.uid === p.uid;
    };

    const clashList = document.getElementById("clash-sub-list");
    if (avail.length > 0) {
      clashList.innerHTML = `<div class="field-label" style="margin-bottom:2px;">从 Clash 已导入订阅多选</div>` + avail.map((p, idx) => {
        const selected = allowed.some(e => matchesProfile(e, p));
        const subline = p.url ? (revealURL ? p.url : maskSubURL(p.url)) : (p.host ? `按服务器匹配：${p.host}` : "按 UID 匹配");
        return `<button class="sub-item ${selected ? "selected" : ""}" onclick="window.uiToggleClashProfile(${idx})">
          <span class="sub-checkbox">${selected ? "✓" : ""}</span>
          <div class="sub-item-info">
            <div class="sub-item-top">
              <span class="sub-item-name">${esc(p.name || ("UID: " + p.uid))}</span>
              ${p.isCurrent ? `<span class="sub-cur-tag">当前使用</span>` : ""}
              ${p.uid ? `<span class="sub-uid mono">${esc(p.uid)}</span>` : ""}
            </div>
            <div class="sub-url mono">${esc(subline)}</div>
          </div>
          ${selected ? `<span class="sub-allowed-badge">已允许</span>` : ""}
        </button>`;
      }).join("");
    } else {
      clashList.innerHTML = `<div style="padding:7px 9px;border-radius:8.5px;background:var(--card-subtle);font-size:10.5px;color:var(--text-secondary);">未读取到本地 Clash 订阅列表，可直接在下方手动添加多个订阅</div>`;
    }

    const manualEntries = allowed.filter(e => !avail.some(p => matchesProfile(e, p)));
    const manualList = document.getElementById("manual-sub-list");
    if (manualEntries.length > 0) {
      manualList.innerHTML = `<div class="field-label" style="margin-top:3px;">手动添加的白名单订阅</div>` + manualEntries.map(e => {
        const subline = e.url ? (revealURL ? e.url : maskSubURL(e.url)) : (e.host || e.uid || "手动条目");
        return `<div class="sub-item selected" style="cursor:default;">
          <span class="sub-checkbox">✓</span>
          <div class="sub-item-info">
            <div class="sub-item-name">${esc(e.name || e.host || e.uid || "自定义订阅")}</div>
            <div class="sub-url mono">${esc(subline)}</div>
          </div>
          <button class="session-close" title="移除" onclick="window.uiRemoveAllowed('${esc(e.id)}')">✕</button>
        </div>`;
      }).join("");
    } else {
      manualList.innerHTML = "";
    }

    document.getElementById("manual-sub-form").style.display = showManualForm ? "flex" : "none";
    document.getElementById("btn-show-manual").style.display = showManualForm ? "none" : "block";

    document.getElementById("sw-global").classList.toggle("on", !!draft.requireGlobalMode);
    document.getElementById("sw-firewall").classList.toggle("on", !!draft.requireFirewall);

    document.querySelectorAll("#term-seg .seg-btn").forEach(btn => {
      btn.classList.toggle("active", btn.getAttribute("data-val") === (draft.terminalChoice || "auto"));
    });
  }

  function syncDraftInputs() {
    if (!draft) return;
    draft.expectedIP = document.getElementById("in-expected-ip").value.trim();
    draft.expectedCountry = document.getElementById("in-expected-country").value.trim().toUpperCase();
    const sc = parseFloat(document.getElementById("in-min-score").value);
    if (!isNaN(sc) && sc >= 0 && sc <= 100) draft.minScore = sc;
    const lat = parseInt(document.getElementById("in-max-latency").value, 10);
    if (!isNaN(lat) && lat >= 200 && lat <= 60000) draft.maxLatencyMs = lat;
  }

  // --- Global UI Handlers ---
  window.__airlockPushState = function (next) {
    appState = next;
    render();
    if (settingsOpen) renderSettings();
  };

  window.uiSetTheme = async (mode) => {
    appState = await invoke("setTheme", { mode });
    render();
  };
  window.uiSelectTarget = async (target) => {
    appState = await invoke("setLaunchTarget", { target });
    render();
  };
  window.uiChooseWorkdir = async () => {
    appState = await invoke("chooseWorkdir", {});
    render();
  };
  window.uiStartChecks = async () => {
    appState = await invoke("startChecks", {});
    render();
  };
  window.uiSafeLaunch = async () => {
    appState = await invoke("safeLaunch", {});
    render();
  };
  window.uiSafeShutdown = async () => {
    appState = await invoke("safeShutdown", {});
    render();
  };
  window.uiCloseSession = async (id) => {
    appState = await invoke("closeSession", { id });
    render();
  };
  window.uiToggleLock = async () => {
    appState = await invoke("toggleLock", {});
    render();
  };
  window.uiManualConfirm = async (id) => {
    appState = await invoke("manualConfirm", { id });
    render();
  };
  window.uiInstallFirewall = async () => {
    appState = await invoke("installFirewall", {});
    render();
  };
  window.uiOpenLog = async () => { await invoke("openLog", {}); };
  window.uiOpenExternal = async (url) => { await invoke("openExternal", { url }); };

  window.uiToggleExpand = (id) => {
    if (expandedIDs.has(id)) expandedIDs.delete(id); else expandedIDs.add(id);
    render();
  };
  window.uiToggleExpandAll = () => {
    const items = (appState && appState.items) || [];
    if (expandedIDs.size === items.length) expandedIDs.clear();
    else items.forEach(i => expandedIDs.add(i.id));
    render();
  };

  window.uiOpenSettings = async () => {
    appState = await invoke("refreshProfiles", {});
    draft = JSON.parse(JSON.stringify(appState.config));
    if (!Array.isArray(draft.allowedProfiles)) draft.allowedProfiles = [];
    revealURL = false;
    probeMsg = "";
    probeIsErr = false;
    showManualForm = (appState.availableProfiles || []).length === 0 && draft.allowedProfiles.length === 0;
    settingsOpen = true;
    renderSettings();
  };

  window.uiCloseSettings = () => {
    settingsOpen = false;
    renderSettings();
  };

  window.uiDraftTheme = (mode) => {
    syncDraftInputs();
    draft.themeMode = mode;
    renderSettings();
  };

  window.uiDraftTerm = (val) => {
    syncDraftInputs();
    draft.terminalChoice = val;
    renderSettings();
  };

  window.uiToggleDraftSwitch = (key) => {
    syncDraftInputs();
    draft[key] = !draft[key];
    renderSettings();
  };

  window.uiToggleRevealURL = () => {
    syncDraftInputs();
    revealURL = !revealURL;
    renderSettings();
  };

  window.uiRefreshProfiles = async () => {
    syncDraftInputs();
    appState = await invoke("refreshProfiles", {});
    renderSettings();
  };

  window.uiProbeExitInSettings = async () => {
    if (probingExit) return;
    syncDraftInputs();
    probingExit = true;
    probeMsg = "";
    renderSettings();
    try {
      const res = await invoke("probeExitForSetup", { draft });
      if (res.ok) {
        draft.expectedIP = res.ip;
        draft.expectedCountry = res.country;
        probeIsErr = false;
        probeMsg = res.message;
      } else {
        probeIsErr = true;
        probeMsg = res.error || "读取出口失败";
      }
    } catch (e) {
      probeIsErr = true;
      probeMsg = String(e);
    } finally {
      probingExit = false;
      renderSettings();
    }
  };

  window.uiToggleClashProfile = (idx) => {
    syncDraftInputs();
    const p = (appState.availableProfiles || [])[idx];
    if (!p) return;
    const norm = (s) => (s || "").trim().replace(/\/+$/, "").toLowerCase();
    const existsIdx = draft.allowedProfiles.findIndex(e => {
      if (norm(e.url)) return norm(p.url) && norm(e.url) === norm(p.url);
      return e.uid && e.uid === p.uid;
    });
    if (existsIdx >= 0) {
      draft.allowedProfiles.splice(existsIdx, 1);
    } else {
      draft.allowedProfiles.push({ id: "sub-" + Date.now() + "-" + idx, url: p.url || "", host: p.host || "", name: p.name || "", uid: p.uid || "" });
    }
    renderSettings();
  };

  window.uiAddCurrentSub = () => {
    const idx = (appState.availableProfiles || []).findIndex(p => p.isCurrent);
    if (idx >= 0) window.uiToggleClashProfile(idx);
  };

  window.uiShowManualForm = () => {
    syncDraftInputs();
    showManualForm = true;
    renderSettings();
  };

  window.uiHideManualForm = () => {
    showManualForm = false;
    renderSettings();
  };

  window.uiCommitManualSub = () => {
    syncDraftInputs();
    const u = document.getElementById("man-url").value.trim();
    const n = document.getElementById("man-name").value.trim();
    const uidOrHost = document.getElementById("man-uid").value.trim();
    if (!u && !n && !uidOrHost) return;
    let host = "", uid = "";
    if (u) {
      try { host = new URL(u).hostname; } catch {}
    }
    if (uidOrHost.includes(".")) host = host || uidOrHost;
    else uid = uidOrHost;
    draft.allowedProfiles.push({ id: "man-" + Date.now(), url: u, host, name: n, uid });
    document.getElementById("man-url").value = "";
    document.getElementById("man-name").value = "";
    document.getElementById("man-uid").value = "";
    showManualForm = false;
    renderSettings();
  };

  window.uiRemoveAllowed = (id) => {
    syncDraftInputs();
    draft.allowedProfiles = draft.allowedProfiles.filter(e => e.id !== id);
    renderSettings();
  };

  window.uiSaveSettings = async () => {
    syncDraftInputs();
    if (showManualForm) window.uiCommitManualSub();
    settingsOpen = false;
    renderSettings();
    appState = await invoke("saveConfig", draft);
    render();
  };

  // Keyboard shortcuts (Windows native Ctrl+Enter, Ctrl+R, Ctrl+,, Esc)
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && settingsOpen) {
      window.uiCloseSettings();
      return;
    }
    if (e.ctrlKey && e.key === "Enter" && !settingsOpen && appState && appState.canSafeLaunch) {
      e.preventDefault();
      window.uiSafeLaunch();
    } else if (e.ctrlKey && (e.key === "r" || e.key === "R") && !settingsOpen) {
      e.preventDefault();
      window.uiStartChecks();
    } else if (e.ctrlKey && e.key === ",") {
      e.preventDefault();
      if (!settingsOpen) window.uiOpenSettings();
    }
  });

  // Bootstrapping
  async function init() {
    try {
      appState = await invoke("getState", {});
      if (window.location.hash.includes("dark")) {
        appState = await invoke("setTheme", { mode: "dark" });
      }
      render();
      if (window.location.hash.includes("settings")) {
        await window.uiOpenSettings();
      }
      // If running in HTTP fallback / preview mode, subscribe to SSE state pushes
      if (typeof window.airlock_getState !== "function" && !window.location.hash.includes("nosse")) {
        const token = new URLSearchParams(window.location.search).get("token") || "";
        const es = new EventSource("/api/events?token=" + encodeURIComponent(token));
        es.onmessage = (ev) => {
          try {
            window.__airlockPushState(JSON.parse(ev.data));
          } catch {}
        };
      }
    } catch (err) {
      console.error("Airlock init error:", err);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
