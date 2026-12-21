import { listen } from "@tauri-apps/api/event";
import { ShieldAlert } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { AppHeaderStrip } from "./components/AppHeaderStrip";
import { AppRail } from "./components/AppRail";
import { AuditDrawer } from "./components/AuditDrawer";
import { ClosePromptDialog } from "./components/ClosePromptDialog";
import { runViewTransition } from "./components/Controls";
import { EventsView, PermissionsDeepView } from "./components/DeepDiveViews";
import { DonutPanel } from "./components/DonutPanel";
import { OutboundIpPanel } from "./components/OutboundIpPanel";
import { PermissionsPanel } from "./components/PermissionsPanel";
import { SettingsDialog } from "./components/SettingsDialog";
import { TopBar } from "./components/TopBar";
import { TreemapPanel } from "./components/TreemapPanel";
import { I18nProvider, useI18n, type LangCode } from "./i18n";
import { localizeBackendError } from "./lib/localizeBackend";
import { api, isTauriRuntime } from "./lib/tauriApi";
import type {
  AppDetail,
  AppSummary,
  AuditRule,
  CloseBehavior,
  StartupEntry,
  SystemStatus,
  ViewTab,
} from "./types";

interface Toast {
  id: number;
  text: string;
  isError?: boolean;
}

function getSystemScheme(): "light" | "dark" {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function readStoredScheme(): "light" | "dark" | null {
  try {
    const v = localStorage.getItem("color-scheme");
    return v === "light" || v === "dark" ? v : null;
  } catch {
    return null;
  }
}

function applySchemeMeta(stored: "light" | "dark" | null) {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", stored ?? "light dark");
  }
}

function KeepEyeShell() {
  const { setLang, t } = useI18n();
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [apps, setApps] = useState<AppSummary[]>([]);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [detail, setDetail] = useState<AppDetail | null>(null);
  const [activeTab, setActiveTab] = useState<ViewTab>(() => {
    const tab = new URLSearchParams(window.location.search).get("tab") as ViewTab | null;
    return tab && ["overview", "paths", "events", "network", "permissions"].includes(tab)
      ? tab
      : "overview";
  });
  const [hours, setHours] = useState<number>(24);
  const [search, setSearch] = useState("");
  const [includeSystem, setIncludeSystem] = useState(false);
  const [auditOpen, setAuditOpen] = useState(false);
  const [auditRules, setAuditRules] = useState<AuditRule[]>([]);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [closePromptOpen, setClosePromptOpen] = useState(false);
  const [closeBehavior, setCloseBehavior] = useState<CloseBehavior>("ask");
  const [scopeInput, setScopeInput] = useState("");
  const [busyNetApps, setBusyNetApps] = useState<Record<string, boolean>>({});
  const [busyIps, setBusyIps] = useState<Record<string, boolean>>({});
  const [storedScheme, setStoredScheme] = useState<"light" | "dark" | null>(() =>
    typeof window !== "undefined" ? readStoredScheme() : null
  );
  const [toasts, setToasts] = useState<Toast[]>([]);

  const pushToast = useCallback(
    (text: string, isError = false) => {
      const id = Date.now() + Math.random();
      const display = isError ? localizeBackendError(text, t) : text;
      setToasts((prev) => [...prev.slice(-2), { id, text: display, isError }]);
      setTimeout(() => {
        setToasts((prev) => prev.filter((item) => item.id !== id));
      }, 3200);
    },
    [t]
  );

  const refreshAll = useCallback(async () => {
    try {
      const [st, list] = await Promise.all([
        api.getSystemStatus(),
        api.listApps(hours, includeSystem),
      ]);
      setStatus(st);
      setApps(list);
      setSelectedKey((prev) => {
        if (prev && list.some((a) => a.app_key === prev)) return prev;
        return list[0]?.app_key ?? null;
      });
    } catch (err) {
      pushToast(String(err), true);
    }
  }, [hours, includeSystem, pushToast]);

  const refreshDetail = useCallback(
    async (key: string | null) => {
      if (!key) {
        setDetail(null);
        return;
      }
      try {
        const d = await api.getAppDetail(key, hours);
        setDetail(d);
      } catch {
        // App may have been cleared
      }
    },
    [hours]
  );

  // Load persisted close behavior & URL query overrides for QA
  useEffect(() => {
    api.getAppSettings().then((s) => setCloseBehavior(s.close_behavior)).catch(() => {});

    const params = new URLSearchParams(window.location.search);
    const theme = params.get("theme");
    if (theme === "dark" || theme === "light") {
      applySchemeMeta(theme);
    }
    const langParam = params.get("lang") as LangCode | null;
    if (langParam && ["zh-CN", "zh-TW", "en", "ja", "ko", "de", "fr", "es"].includes(langParam)) {
      setLang(langParam);
    }
    if (params.get("dialog") === "settings") {
      setSettingsOpen(true);
    }
  }, []);

  // Cross-tab theme sync (never remove stored override on matchMedia change)
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === "color-scheme") {
        const next = readStoredScheme();
        setStoredScheme(next);
        applySchemeMeta(next);
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  // Sync native system tray menu labels with active language
  useEffect(() => {
    void api.setTrayLabels(t.trayShow, t.trayTogglePause, t.trayQuit).catch(() => {});
  }, [t.trayShow, t.trayTogglePause, t.trayQuit]);

  // Listen to native close request when close_behavior === "ask"
  useEffect(() => {
    if (!isTauriRuntime) return;
    let unlisten: (() => void) | undefined;
    listen("keepeye://close-requested", () => {
      setClosePromptOpen(true);
    })
      .then((fn) => {
        unlisten = fn;
        void api.markFrontendReady();
      })
      .catch(() => {});
    return () => {
      if (unlisten) unlisten();
    };
  }, []);

  useEffect(() => {
    void refreshAll();
    const timer = setInterval(() => void refreshAll(), 2500);
    return () => clearInterval(timer);
  }, [refreshAll]);

  useEffect(() => {
    void refreshDetail(selectedKey);
    if (!selectedKey) return;
    const timer = setInterval(() => void refreshDetail(selectedKey), 2500);
    return () => clearInterval(timer);
  }, [selectedKey, refreshDetail]);

  const handleToggleTheme = () => {
    const sys = getSystemScheme();
    const rendered = storedScheme ?? sys;
    const target: "light" | "dark" = rendered === "dark" ? "light" : "dark";
    const nextStored = target === sys ? null : target;
    try {
      if (nextStored === null) localStorage.removeItem("color-scheme");
      else localStorage.setItem("color-scheme", nextStored);
    } catch {
      // ignore
    }
    setStoredScheme(nextStored);
    applySchemeMeta(nextStored);
  };

  const handleThemePref = (pref: "system" | "light" | "dark") => {
    const nextStored = pref === "system" ? null : pref;
    try {
      if (nextStored === null) localStorage.removeItem("color-scheme");
      else localStorage.setItem("color-scheme", nextStored);
    } catch {
      // ignore
    }
    setStoredScheme(nextStored);
    applySchemeMeta(nextStored);
  };

  const handleChangeCloseBehavior = async (next: CloseBehavior) => {
    try {
      const updated = await api.setCloseBehavior(next);
      setCloseBehavior(updated.close_behavior);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleCloseAction = async (action: "tray" | "exit", remember: boolean) => {
    setClosePromptOpen(false);
    if (remember) setCloseBehavior(action);
    try {
      await api.performCloseAction(action, remember);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const openAuditDrawer = async () => {
    try {
      const rules = await api.listAuditRules(false);
      setAuditRules(rules);
      setAuditOpen(true);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleTabChange = (next: ViewTab) => runViewTransition(() => setActiveTab(next));

  const handleTogglePause = async () => {
    const next = !status?.is_paused;
    try {
      await api.setMonitoringPaused(next);
      await refreshAll();
      pushToast(next ? t.pause : t.resume);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleElevate = async () => {
    try {
      await api.relaunchAsAdmin();
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleTogglePin = async () => {
    if (!detail) return;
    try {
      await api.setAppPinned(detail.summary.app_key, !detail.summary.pinned);
      await Promise.all([refreshAll(), refreshDetail(detail.summary.app_key)]);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleToggleNetBlock = async (blocked: boolean) => {
    if (!detail) return;
    const key = detail.summary.app_key;
    if (busyNetApps[key]) return;
    setBusyNetApps((prev) => ({ ...prev, [key]: true }));
    try {
      await api.setAppNetworkBlocked(key, blocked);
      await Promise.all([refreshAll(), refreshDetail(key)]);
      pushToast(blocked ? `${detail.summary.name} · ${t.blocked}` : `${detail.summary.name} · OK`);
    } catch (err) {
      pushToast(String(err), true);
    } finally {
      setBusyNetApps((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  };

  const handleToggleIpBlock = async (ip: string, blocked: boolean) => {
    if (!detail) return;
    const appKey = detail.summary.app_key;
    const ipKey = `${appKey}:${ip}`;
    if (busyIps[ipKey]) return;
    setBusyIps((prev) => ({ ...prev, [ipKey]: true }));
    try {
      await api.setIpBlocked(appKey, ip, blocked);
      await Promise.all([refreshAll(), refreshDetail(appKey)]);
      pushToast(blocked ? `${ip} · ${t.blocked}` : `${ip} · OK`);
    } catch (err) {
      pushToast(String(err), true);
    } finally {
      setBusyIps((prev) => {
        const next = { ...prev };
        delete next[ipKey];
        return next;
      });
    }
  };

  const handleToggleStartup = async (entry: StartupEntry, enable: boolean) => {
    if (!detail) return;
    try {
      await api.toggleStartupEntry(detail.summary.app_key, entry, enable);
      await Promise.all([refreshAll(), refreshDetail(detail.summary.app_key)]);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleTogglePrivacy = async (capability: string, allow: boolean) => {
    try {
      await api.togglePrivacyCapability(capability, allow);
      await refreshAll();
      if (selectedKey) await refreshDetail(selectedKey);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleOpenPrivacyUri = async (uri: string) => {
    try {
      await api.openPrivacySettings(uri);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleToggleSuspend = async () => {
    if (!detail) return;
    const next = !detail.summary.is_suspended;
    try {
      await api.suspendOrResumeApp(detail.summary.app_key, next);
      await Promise.all([refreshAll(), refreshDetail(detail.summary.app_key)]);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleTerminate = async () => {
    if (!detail) return;
    try {
      await api.terminateApp(detail.summary.app_key);
      await Promise.all([refreshAll(), refreshDetail(detail.summary.app_key)]);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleRestoreRule = async (ruleId: string) => {
    try {
      await api.restoreAuditRule(ruleId);
      const rules = await api.listAuditRules(false);
      setAuditRules(rules);
      await refreshAll();
      if (selectedKey) await refreshDetail(selectedKey);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleRestoreAll = async () => {
    try {
      await api.restoreAllAuditRules();
      const rules = await api.listAuditRules(false);
      setAuditRules(rules);
      await refreshAll();
      if (selectedKey) await refreshDetail(selectedKey);
      pushToast(t.restoreAll);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleClearHistory = async () => {
    try {
      await api.clearMonitoringHistory();
      await refreshAll();
      if (selectedKey) await refreshDetail(selectedKey);
      pushToast(t.clearHistory);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleAddAllowedScope = async (dirPrefix: string) => {
    if (!detail || !dirPrefix.trim()) return;
    try {
      await api.addAppAllowedScope(detail.summary.app_key, dirPrefix.trim());
      setScopeInput("");
      await refreshDetail(detail.summary.app_key);
      pushToast(`${t.scopeAddBtn}: ${dirPrefix.trim()}`);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const handleRemoveAllowedScope = async (dirPrefix: string) => {
    if (!detail) return;
    try {
      await api.removeAppAllowedScope(detail.summary.app_key, dirPrefix);
      await refreshDetail(detail.summary.app_key);
    } catch (err) {
      pushToast(String(err), true);
    }
  };

  const hasHighAnomaly = detail?.anomalies.some((a) => a.severity === "high") ?? false;
  const activeNetBusy = detail ? Boolean(busyNetApps[detail.summary.app_key]) : false;
  const activeBusyIps: Record<string, boolean> = {};
  if (detail) {
    const prefix = `${detail.summary.app_key}:`;
    for (const [k, v] of Object.entries(busyIps)) {
      if (v && k.startsWith(prefix)) {
        activeBusyIps[k.slice(prefix.length)] = true;
      }
    }
  }

  return (
    <div className="app-shell">
      <TopBar
        status={status}
        activeTab={activeTab}
        onTabChange={handleTabChange}
        hours={hours}
        onHoursChange={setHours}
        onTogglePause={() => void handleTogglePause()}
        onToggleTheme={handleToggleTheme}
        onOpenAudit={() => void openAuditDrawer()}
        onOpenSettings={() => setSettingsOpen(true)}
        onElevate={() => void handleElevate()}
      />

      <div className="workspace-body">
        <AppRail
          apps={apps}
          selectedKey={selectedKey}
          search={search}
          includeSystem={includeSystem}
          onSearchChange={setSearch}
          onSelect={(key) => runViewTransition(() => setSelectedKey(key))}
          onToggleSystem={() => setIncludeSystem((v) => !v)}
        />

        <main className="stage" aria-label={t.brandTitle}>
          {!detail ? (
            <section className="panel empty-state" style={{ flex: 1 }}>
              <strong style={{ fontSize: 15, color: "var(--ink-primary)" }}>
                {t.waitingApps}
              </strong>
            </section>
          ) : (
            <>
              <AppHeaderStrip
                detail={detail}
                netBusy={activeNetBusy}
                onTogglePin={() => void handleTogglePin()}
                onToggleNetBlock={(b) => void handleToggleNetBlock(b)}
                onToggleSuspend={() => void handleToggleSuspend()}
              />

              {activeTab === "overview" && (detail.anomalies?.length ?? 0) > 0 && (
                <div
                  className={`anomaly-strip${hasHighAnomaly ? "" : " warn"}`}
                  role="region"
                  aria-label={t.anomalyBannerTitle}
                >
                  <div className="anomaly-items">
                    <ShieldAlert
                      size={16}
                      style={{ color: hasHighAnomaly ? "var(--blocked)" : "var(--warning)", flexShrink: 0 }}
                      aria-hidden="true"
                    />
                    <span style={{ fontWeight: 600 }}>{t.anomalyBannerTitle}</span>
                    {detail.anomalies.slice(0, 3).map((a) => (
                      <span
                        key={a.rule_code}
                        className={`anomaly-item ${a.severity === "high" ? "high" : "warn"} tabular-nums`}
                        title={a.sample_target}
                      >
                        {t.ruleLabels[a.rule_code] ?? a.rule_code} ({a.hit_count})
                      </span>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="panel-action-link"
                    onClick={() => handleTabChange("events")}
                  >
                    {t.anomalyViewEvents}
                  </button>
                </div>
              )}

              {activeTab === "overview" && (
                <>
                  <div className="overview-row-top">
                    <TreemapPanel
                      buckets={detail.path_buckets}
                      isEtwActive={Boolean(status?.etw_active)}
                      onDrillDown={() => handleTabChange("paths")}
                    />
                    <DonutPanel
                      breakdown={detail.op_breakdown}
                      outboundIps={detail.outbound_ips}
                      hours={hours}
                    />
                  </div>
                  <div className="overview-row-bottom">
                    <OutboundIpPanel
                      ips={detail.outbound_ips}
                      busyIps={activeBusyIps}
                      onToggleBlockIp={(ip, b) => void handleToggleIpBlock(ip, b)}
                    />
                    <PermissionsPanel
                      detail={detail}
                      netBusy={activeNetBusy}
                      onToggleNetBlock={(b) => void handleToggleNetBlock(b)}
                      onToggleFirstStartup={(enable) => {
                        const first = detail.permissions.startup_entries[0];
                        if (first) void handleToggleStartup(first, enable);
                      }}
                      onOpenPermissionsTab={() => handleTabChange("permissions")}
                      onRestoreAll={() => void handleRestoreAll()}
                      onConfirmTerminate={() => void handleTerminate()}
                    />
                  </div>
                </>
              )}

              {activeTab === "paths" && (
                <>
                  <TreemapPanel
                    buckets={detail.path_buckets}
                    isEtwActive={Boolean(status?.etw_active)}
                    expanded
                    onAddAllowedScope={(dir) => void handleAddAllowedScope(dir)}
                  />
                  <section className="panel" aria-label={t.scopePolicyTitle}>
                    <div className="panel-header">
                      <h2 className="panel-title">{t.scopePolicyTitle}</h2>
                    </div>
                    <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
                      <div>
                        <div className="perm-sub" style={{ marginBottom: 6 }}>{t.scopeAutoLabel}</div>
                        <div className="scope-chip-list">
                          {(detail.scope_policy?.auto_allowed_roots ?? []).length === 0 ? (
                            <span style={{ color: "var(--ink-muted)", fontSize: 13 }}>—</span>
                          ) : (
                            detail.scope_policy.auto_allowed_roots.map((root) => (
                              <span key={root} className="scope-chip mono" title={root}>
                                {root}
                              </span>
                            ))
                          )}
                        </div>
                      </div>
                      <div>
                        <div className="perm-sub" style={{ marginBottom: 6 }}>{t.scopeUserLabel}</div>
                        <div className="scope-chip-list" style={{ marginBottom: 8 }}>
                          {(detail.scope_policy?.user_allowed_roots ?? []).length === 0 ? (
                            <span style={{ color: "var(--ink-muted)", fontSize: 13 }}>—</span>
                          ) : (
                            detail.scope_policy.user_allowed_roots.map((root) => (
                              <span key={root} className="scope-chip user mono" title={root}>
                                {root}
                                <button
                                  type="button"
                                  className="scope-chip-remove"
                                  aria-label={`${t.removeLabel} ${root}`}
                                  onClick={() => void handleRemoveAllowedScope(root)}
                                >
                                  ×
                                </button>
                              </span>
                            ))
                          )}
                        </div>
                        <form
                          style={{ display: "flex", gap: 8, maxWidth: 520 }}
                          onSubmit={(e) => {
                            e.preventDefault();
                            void handleAddAllowedScope(scopeInput);
                          }}
                        >
                          <input
                            type="text"
                            className="scope-input"
                            style={{ flex: 1 }}
                            value={scopeInput}
                            onChange={(e) => setScopeInput(e.target.value)}
                            placeholder={t.scopeAddPlaceholder}
                            aria-label={t.scopeAddPlaceholder}
                          />
                          <button type="submit" className="tactile-btn">
                            {t.scopeAddBtn}
                          </button>
                        </form>
                      </div>
                    </div>
                  </section>
                </>
              )}

              {activeTab === "events" && (
                <EventsView
                  detail={detail}
                  onAddAllowedScope={(dir) => void handleAddAllowedScope(dir)}
                />
              )}

              {activeTab === "network" && (
                <OutboundIpPanel
                  ips={detail.outbound_ips}
                  busyIps={activeBusyIps}
                  onToggleBlockIp={(ip, b) => void handleToggleIpBlock(ip, b)}
                  expanded
                />
              )}

              {activeTab === "permissions" && (
                <PermissionsDeepView
                  detail={detail}
                  netBusy={activeNetBusy}
                  onToggleNetBlock={(b) => void handleToggleNetBlock(b)}
                  onToggleStartup={(e, en) => void handleToggleStartup(e, en)}
                  onTogglePrivacy={(c, a) => void handleTogglePrivacy(c, a)}
                  onOpenPrivacyUri={(uri) => void handleOpenPrivacyUri(uri)}
                  onRestoreAll={() => void handleRestoreAll()}
                />
              )}
            </>
          )}
        </main>
      </div>

      <AuditDrawer
        open={auditOpen}
        rules={auditRules}
        dbSizeBytes={status?.db_size_bytes ?? 0}
        onClose={() => setAuditOpen(false)}
        onRestoreRule={(id) => void handleRestoreRule(id)}
        onRestoreAll={() => void handleRestoreAll()}
        onClearHistory={() => void handleClearHistory()}
      />

      <SettingsDialog
        open={settingsOpen}
        closeBehavior={closeBehavior}
        themePref={storedScheme ?? "system"}
        onClose={() => setSettingsOpen(false)}
        onChangeCloseBehavior={(b) => void handleChangeCloseBehavior(b)}
        onChangeThemePref={handleThemePref}
      />

      <ClosePromptDialog
        open={closePromptOpen}
        onCancel={() => setClosePromptOpen(false)}
        onAction={(action, remember) => void handleCloseAction(action, remember)}
      />

      {toasts.length > 0 && (
        <div className="toast-stack" role="status" aria-live="polite">
          {toasts.map((item) => (
            <div key={item.id} className={`toast-item${item.isError ? " error" : ""}`}>
              {item.text}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <KeepEyeShell />
    </I18nProvider>
  );
}
