import { FileText, Globe, Moon, Pause, Play, Settings, Sun } from "lucide-react";
import { LANGUAGE_OPTIONS, useI18n, type LangPref } from "../i18n";
import { localizeEtwError } from "../lib/localizeBackend";
import type { SystemStatus, ViewTab } from "../types";
import { LivingTabs, type TabOption } from "./LivingTabs";

interface TopBarProps {
  status: SystemStatus | null;
  activeTab: ViewTab;
  onTabChange: (tab: ViewTab) => void;
  hours: number;
  onHoursChange: (hours: number) => void;
  onTogglePause: () => void;
  onToggleTheme: () => void;
  onOpenAudit: () => void;
  onOpenSettings: () => void;
  onElevate: () => void;
}

export function TopBar({
  status,
  activeTab,
  onTabChange,
  hours,
  onHoursChange,
  onTogglePause,
  onToggleTheme,
  onOpenAudit,
  onOpenSettings,
  onElevate,
}: TopBarProps) {
  const { lang, langPref, setLangPref, t } = useI18n();
  const activeLangOption = LANGUAGE_OPTIONS.find((opt) => opt.code === lang);
  const activeLangLabel = activeLangOption?.shortLabel ?? "EN";
  const isEtw = Boolean(status?.etw_active);
  const isPaused = Boolean(status?.is_paused);
  const ruleCount = status?.active_rule_count ?? 0;

  const tabOptions: TabOption<ViewTab>[] = [
    { value: "overview", label: t.tabOverview },
    { value: "paths", label: t.tabPaths },
    { value: "events", label: t.tabEvents },
    { value: "network", label: t.tabNetwork },
    { value: "permissions", label: t.tabPermissions },
  ];

  return (
    <header className="topbar">
      <div className="topbar-left">
        <div className="brand" title="KeepEye on your software" aria-label="KeepEye on your software">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <circle cx="12" cy="12" r="8.5" stroke="currentColor" strokeWidth="1.75" />
            <circle cx="12" cy="12" r="3.5" stroke="var(--accent)" strokeWidth="1.75" />
            <path d="M12 2V5M12 19V22M2 12H5M19 12H22" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" />
          </svg>
          <span>{t.brandTitle}</span>
        </div>

        {isEtw ? (
          <span className="mode-badge etw" title={t.modeEtw}>
            <span className="mode-dot" aria-hidden="true" />
            {t.modeEtw}
          </span>
        ) : (
          <button
            type="button"
            className="mode-badge readonly"
            onClick={onElevate}
            title={localizeEtwError(status?.etw_error, t)}
          >
            <span className="mode-dot" aria-hidden="true" />
            {t.modeReadonly}
          </button>
        )}
      </div>

      <LivingTabs
        options={tabOptions}
        value={activeTab}
        onChange={onTabChange}
        ariaLabel={t.tabOverview}
      />

      <div className="topbar-right">
        <div className="lang-picker" title={`${t.settingsLang}: ${activeLangOption?.label ?? "English"}`}>
          <Globe size={14} className="lang-picker-icon" aria-hidden="true" />
          <select
            className="lang-select"
            aria-label={t.settingsLang}
            value={langPref}
            onChange={(e) => setLangPref(e.target.value as LangPref)}
          >
            <option value="auto">
              {t.langAuto} · {activeLangLabel}
            </option>
            {LANGUAGE_OPTIONS.map((opt) => (
              <option key={opt.code} value={opt.code}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <select
          className="time-select tabular-nums"
          aria-label={t.timeWindowLabel}
          value={hours}
          onChange={(e) => onHoursChange(Number(e.target.value))}
        >
          <option value={1}>{t.hour1}</option>
          <option value={24}>{t.hour24}</option>
          <option value={168}>{t.day7}</option>
        </select>

        <button
          type="button"
          className={`icon-btn${isPaused ? " active" : ""}`}
          onClick={onTogglePause}
          aria-label={isPaused ? t.resume : t.pause}
          title={isPaused ? t.resume : t.pause}
        >
          {isPaused ? <Play size={15} /> : <Pause size={15} />}
        </button>

        <button
          type="button"
          className="icon-btn"
          onClick={onToggleTheme}
          aria-label={t.themeToggle}
          title={t.themeToggle}
        >
          <span className="theme-icon-to-dark">
            <Moon size={15} />
          </span>
          <span className="theme-icon-to-light">
            <Sun size={15} />
          </span>
        </button>

        <button
          type="button"
          className="icon-btn"
          onClick={onOpenAudit}
          aria-label={t.auditTitle}
          title={t.auditTitle}
        >
          <FileText size={15} />
          {ruleCount > 0 && <span className="rule-count-pill tabular-nums">{ruleCount}</span>}
        </button>

        <button
          type="button"
          className="icon-btn"
          onClick={onOpenSettings}
          aria-label={t.settings}
          title={t.settings}
        >
          <Settings size={15} />
        </button>
      </div>
    </header>
  );
}
