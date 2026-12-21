import { Star } from "lucide-react";
import { useI18n } from "../i18n";
import { glyphColorFor, glyphInitial, splitExePath } from "../lib/format";
import { localizeIntegrityLevel } from "../lib/localizeBackend";
import type { AppDetail } from "../types";
import { SwitchControl } from "./Controls";

interface AppHeaderStripProps {
  detail: AppDetail;
  netBusy?: boolean;
  onTogglePin: () => void;
  onToggleNetBlock: (blocked: boolean) => void;
  onToggleSuspend: () => void;
}

export function AppHeaderStrip({
  detail,
  netBusy = false,
  onTogglePin,
  onToggleNetBlock,
  onToggleSuspend,
}: AppHeaderStripProps) {
  const { t } = useI18n();
  const { summary, permissions } = detail;
  const { head, tail } = splitExePath(summary.exe_path, t.unknownPath);
  const pidLabel = summary.pids.length > 0 ? `PID ${summary.pids[0]}` : t.notRunning;
  const compCount = summary.components?.length ?? 0;
  const compTooltip = (summary.components ?? [])
    .map((p) => p.split("\\").pop() ?? p)
    .join(", ");

  return (
    <section className="panel app-header" aria-label={t.selectedAppInfo}>
      <div className="app-header-left">
        <span
          className="app-glyph lg"
          style={{ backgroundColor: glyphColorFor(summary.name) }}
          aria-hidden="true"
        >
          {glyphInitial(summary.name)}
        </span>

        <div className="app-header-info">
          <div className="app-header-title-row">
            <h1 className="app-title">{summary.name}</h1>
            {summary.is_net_blocked && (
              <span className="sensitive-tag">· {t.blocked}</span>
            )}
            {summary.is_suspended && (
              <span style={{ color: "var(--warning)", fontSize: 13, fontWeight: 500 }}>
                · {t.suspended}
              </span>
            )}
          </div>
          <div className="app-submeta">
            <span className="exe-path mono" title={summary.exe_path}>
              <span>{head}</span>
              {tail}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums" style={{ flexShrink: 0 }}>{pidLabel}</span>
            {(compCount > 1 || summary.pids.length > 1) && (
              <>
                <span aria-hidden="true">·</span>
                <span
                  className="tabular-nums"
                  style={{ flexShrink: 0 }}
                  title={compTooltip}
                >
                  {compCount} {t.componentsUnit} / {summary.pids.length} {t.processesUnit}
                </span>
              </>
            )}
            <span aria-hidden="true">·</span>
            <span style={{ flexShrink: 0, color: permissions.is_elevated ? "var(--warning)" : "var(--ink-muted)" }}>
              {localizeIntegrityLevel(permissions.integrity_level, t)}
            </span>
          </div>
        </div>
      </div>

      <div className="app-header-actions">
        <button
          type="button"
          className={`tactile-btn${summary.pinned ? " pinned" : ""}`}
          onClick={onTogglePin}
          aria-pressed={summary.pinned}
        >
          <Star size={14} fill={summary.pinned ? "currentColor" : "none"} aria-hidden="true" />
          {summary.pinned ? t.pinned : t.pin}
        </button>

        <SwitchControl
          checked={summary.is_net_blocked}
          onChange={onToggleNetBlock}
          dangerOn
          disabled={permissions.is_protected || netBusy}
          ariaLabel={t.blockNet}
          label={t.blockNet}
        />

        <button
          type="button"
          className="tactile-btn"
          disabled={!summary.is_running || permissions.is_protected}
          onClick={onToggleSuspend}
        >
          {summary.is_suspended ? t.resumeProc : t.suspendProc}
        </button>
      </div>
    </section>
  );
}
