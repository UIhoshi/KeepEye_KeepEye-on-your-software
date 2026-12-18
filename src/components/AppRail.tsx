import { Pin, Search } from "lucide-react";
import { useLayoutEffect, useMemo, useRef } from "react";
import { useI18n } from "../i18n";
import { formatCount, glyphColorFor, glyphInitial } from "../lib/format";
import type { AppSummary } from "../types";
import { captureFlipPositions, playFlipAnimation } from "./Controls";

interface AppRailProps {
  apps: AppSummary[];
  selectedKey: string | null;
  search: string;
  includeSystem: boolean;
  onSearchChange: (v: string) => void;
  onSelect: (appKey: string) => void;
  onToggleSystem: () => void;
}

export function AppRail({
  apps,
  selectedKey,
  search,
  includeSystem,
  onSearchChange,
  onSelect,
  onToggleSystem,
}: AppRailProps) {
  const { t } = useI18n();
  const listRef = useRef<HTMLDivElement>(null);
  const flipCache = useRef<Map<string, DOMRect>>(new Map());

  const { pinnedApps, otherApps } = useMemo(() => {
    const q = search.trim().toLowerCase();
    const filtered = q
      ? apps.filter(
          (a) =>
            a.name.toLowerCase().includes(q) ||
            a.exe_path.toLowerCase().includes(q) ||
            (a.components ?? []).some((c) => c.toLowerCase().includes(q))
        )
      : apps;
    return {
      pinnedApps: filtered.filter((a) => a.pinned),
      otherApps: filtered.filter((a) => !a.pinned),
    };
  }, [apps, search]);

  useLayoutEffect(() => {
    playFlipAnimation(listRef.current, flipCache.current);
    flipCache.current = captureFlipPositions(listRef.current);
  }, [pinnedApps.map((a) => a.app_key).join(","), otherApps.map((a) => a.app_key).join(",")]);

  const renderItem = (app: AppSummary) => {
    const selected = app.app_key === selectedKey;
    return (
      <button
        key={app.app_key}
        data-flip-id={app.app_key}
        type="button"
        className={`app-item${selected ? " selected" : ""}`}
        onClick={() => onSelect(app.app_key)}
        aria-current={selected ? "true" : undefined}
      >
        <span
          className="app-glyph"
          style={{ backgroundColor: glyphColorFor(app.name) }}
          aria-hidden="true"
        >
          {glyphInitial(app.name)}
        </span>
        <span className="app-item-main">
          <span className="app-item-name" style={{ display: "block" }}>
            {app.name}
          </span>
          <span className="app-item-meta tabular-nums">
            <span>{formatCount(app.total_events)} {t.eventsUnit}</span>
            {(app.components?.length ?? 0) > 1 && (
              <span>· {app.components.length} {t.componentsUnit}</span>
            )}
            {app.is_net_blocked && <span className="status-blocked-inline">{t.blocked}</span>}
            {app.is_suspended && <span style={{ color: "var(--warning)" }}>{t.suspended}</span>}
          </span>
        </span>
        {app.pinned && (
          <Pin size={13} style={{ color: "var(--ink-muted)", flexShrink: 0 }} aria-hidden="true" />
        )}
      </button>
    );
  };

  return (
    <aside className="app-rail" aria-label={t.allAppsSection}>
      <div className="rail-search-wrap">
        <div className="search-box">
          <Search size={14} aria-hidden="true" />
          <input
            type="search"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={t.searchPlaceholder}
            aria-label={t.searchPlaceholder}
          />
        </div>
      </div>

      <div ref={listRef} className="rail-list">
        {pinnedApps.length > 0 && (
          <div>
            <div className="rail-section-label">{t.pinnedSection}</div>
            {pinnedApps.map(renderItem)}
          </div>
        )}

        <div>
          <div className="rail-section-label">{t.allAppsSection}</div>
          {otherApps.length > 0 ? (
            otherApps.map(renderItem)
          ) : (
            <div className="empty-state" style={{ minHeight: 80 }}>
              {search ? t.noMatchApps : t.waitingApps}
            </div>
          )}
        </div>
      </div>

      <div className="rail-footer">
        <span className="tabular-nums">{t.appCount.replace("{n}", String(apps.length))}</span>
        <button type="button" className="panel-action-link" onClick={onToggleSystem}>
          {includeSystem ? t.hideSys : t.showSys}
        </button>
      </div>
    </aside>
  );
}
