import { AlertTriangle, ExternalLink, Eye, ShieldAlert, X } from "lucide-react";
import { useRef, useState } from "react";
import { useI18n } from "../i18n";
import {
  dirOfPath,
  formatDurationMs,
  formatTimePrecise,
  opTypeLabel,
} from "../lib/format";
import {
  localizeBackendDetail,
  localizeCategory,
  localizeIntegrityLevel,
  localizeNetWarning,
  localizePermissionName,
  localizePrivacyCap,
} from "../lib/localizeBackend";
import type {
  AppDetail,
  PermissionInvocation,
  StartupEntry,
  TimelineEvent,
} from "../types";
import { SwitchControl } from "./Controls";

type EventFilter = "all" | "sensitive" | "file" | "registry" | "network" | "process";

interface EventsViewProps {
  detail: AppDetail;
  onAddAllowedScope: (dirPrefix: string) => void;
}

const OUT_OF_SCOPE_RULES = new Set([
  "cross_app_data_access",
  "user_personal_area_access",
  "out_of_scope_drive_access",
]);

export function EventsView({ detail, onAddAllowedScope }: EventsViewProps) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<EventFilter>("all");
  const [query, setQuery] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<TimelineEvent | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);

  const q = query.trim().toLowerCase();
  const rows = detail.recent_events.filter((ev) => {
    if (filter === "sensitive" && !ev.is_sensitive) return false;
    if (filter === "file" && ev.op_type !== "file_read" && ev.op_type !== "file_write") return false;
    if (filter === "registry" && ev.op_type !== "registry") return false;
    if (filter === "network" && ev.op_type !== "network") return false;
    if (filter === "process" && ev.op_type !== "process") return false;
    if (q) {
      const locDetail = localizeBackendDetail(ev.detail, t).toLowerCase();
      return (
        ev.target.toLowerCase().includes(q) ||
        ev.detail.toLowerCase().includes(q) ||
        locDetail.includes(q) ||
        (ev.rule_code?.toLowerCase().includes(q) ?? false) ||
        (ev.exe_path?.toLowerCase().includes(q) ?? false)
      );
    }
    return true;
  });

  const openDetail = (ev: TimelineEvent) => {
    setSelectedEvent(ev);
    dialogRef.current?.showModal();
  };

  const handleDialogClose = () => {
    const dlg = dialogRef.current;
    if (dlg) dlg.returnValue = "";
  };

  const filterChips: { key: EventFilter; label: string }[] = [
    { key: "all", label: t.filterAll },
    { key: "sensitive", label: t.onlySensitive },
    { key: "file", label: t.filterFile },
    { key: "registry", label: t.filterRegistry },
    { key: "network", label: t.filterNetwork },
    { key: "process", label: t.filterProcess },
  ];

  return (
    <section className="panel" aria-label={t.tabEvents}>
      <div className="panel-header" style={{ flexWrap: "wrap", gap: 10 }}>
        <h2 className="panel-title">{t.tabEvents}</h2>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <div className="filter-chips" role="group" aria-label={t.tabEvents}>
            {filterChips.map((chip) => (
              <button
                key={chip.key}
                type="button"
                className={`filter-chip${filter === chip.key ? " active" : ""}`}
                aria-pressed={filter === chip.key}
                onClick={() => setFilter(chip.key)}
              >
                {chip.label}
              </button>
            ))}
          </div>
          <input
            type="search"
            className="scope-input"
            style={{ width: 180, height: 28 }}
            placeholder={t.searchPlaceholder}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label={t.searchPlaceholder}
          />
        </div>
      </div>

      {rows.length === 0 ? (
        <div className="empty-state">
          <span>{filter === "all" && !q ? t.waitingApps : "—"}</span>
        </div>
      ) : (
        <div tabIndex={0} role="region" aria-label={t.tabEvents} className="table-wrapper">
          <table className="ql-table">
            <thead>
              <tr>
                <th style={{ width: "21%" }}>{t.colTimeMs}</th>
                <th style={{ width: "11%" }}>{t.colType}</th>
                <th style={{ width: "37%" }}>{t.colTarget}</th>
                <th style={{ width: "8%" }}>{t.colPid}</th>
                <th style={{ width: "15%" }}>{t.colDetail}</th>
                <th className="col-action" style={{ width: "8%" }}>{t.viewDetail}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((ev) => {
                const detailText = localizeBackendDetail(ev.detail, t);
                return (
                <tr key={ev.id}>
                  <td className="tabular-nums mono" title={formatTimePrecise(ev.ts_ms || ev.ts * 1000)}>
                    {formatTimePrecise(ev.ts_ms || ev.ts * 1000)}
                  </td>
                  <td>
                    <span className={ev.is_sensitive ? "sensitive-tag" : ""}>
                      {opTypeLabel(ev.op_type, t)}
                    </span>
                  </td>
                  <td className="mono" title={ev.target}>{ev.target}</td>
                  <td className="tabular-nums">{ev.pid}</td>
                  <td
                    title={detailText}
                    style={{ color: ev.is_sensitive ? "var(--blocked)" : "var(--ink-secondary)" }}
                  >
                    {detailText}
                  </td>
                  <td className="col-action">
                    <button
                      type="button"
                      className="panel-action-link"
                      aria-label={`${t.viewDetail} ${ev.target}`}
                      onClick={() => openDetail(ev)}
                    >
                      <Eye size={14} aria-hidden="true" />
                    </button>
                  </td>
                </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      <dialog
        ref={dialogRef}
        className="ql-dialog"
        aria-labelledby="event-detail-title"
        onClose={handleDialogClose}
      >
        <div className="dialog-header">
          <h1 id="event-detail-title" className="dialog-title">{t.detailTitle}</h1>
          <button
            type="button"
            className="icon-btn"
            aria-label={t.close}
            onClick={() => dialogRef.current?.close()}
          >
            <X size={15} aria-hidden="true" />
          </button>
        </div>
        {selectedEvent && (
          <div className="dialog-body detail-kv-list">
            <div className="detail-kv">
              <span className="detail-k">{t.fieldTime}</span>
              <span className="detail-v mono tabular-nums">
                {formatTimePrecise(selectedEvent.ts_ms || selectedEvent.ts * 1000)}
              </span>
            </div>
            <div className="detail-kv">
              <span className="detail-k">{t.fieldType}</span>
              <span className="detail-v">{opTypeLabel(selectedEvent.op_type, t)}</span>
            </div>
            <div className="detail-kv">
              <span className="detail-k">{t.colPid}</span>
              <span className="detail-v tabular-nums">{selectedEvent.pid}</span>
            </div>
            <div className="detail-kv">
              <span className="detail-k">{t.fieldComponent}</span>
              <span className="detail-v mono" style={{ wordBreak: "break-all" }}>
                {selectedEvent.exe_path || detail.summary.exe_path || "—"}
              </span>
            </div>
            <div className="detail-kv">
              <span className="detail-k">{t.fieldTarget}</span>
              <span className="detail-v mono" style={{ wordBreak: "break-all" }}>
                {selectedEvent.target}
              </span>
            </div>
            <div className="detail-kv">
              <span className="detail-k">{t.fieldDetail}</span>
              <span
                className="detail-v"
                style={{ color: selectedEvent.is_sensitive ? "var(--blocked)" : "var(--ink-primary)" }}
              >
                {localizeBackendDetail(selectedEvent.detail, t)}
              </span>
            </div>
            {selectedEvent.rule_code && (
              <div className="detail-kv">
                <span className="detail-k">{t.fieldRule}</span>
                <span className="detail-v sensitive-tag">
                  {t.ruleLabels[selectedEvent.rule_code] ?? selectedEvent.rule_code}
                </span>
              </div>
            )}
          </div>
        )}
        <form method="dialog" className="dialog-footer">
          {selectedEvent?.rule_code && OUT_OF_SCOPE_RULES.has(selectedEvent.rule_code) && (
            <button
              type="button"
              className="tactile-btn"
              onClick={() => {
                onAddAllowedScope(dirOfPath(selectedEvent.target));
                dialogRef.current?.close();
              }}
            >
              {t.allowScopeBtn}
            </button>
          )}
          <button type="submit" value="close" className="tactile-btn primary" autoFocus>
            {t.close}
          </button>
        </form>
      </dialog>
    </section>
  );
}

interface PermissionsDeepViewProps {
  detail: AppDetail;
  netBusy?: boolean;
  onToggleNetBlock: (blocked: boolean) => void;
  onToggleStartup: (entry: StartupEntry, enable: boolean) => void;
  onTogglePrivacy: (capability: string, allow: boolean) => void;
  onOpenPrivacyUri: (uri: string) => void;
  onRestoreAll: () => void;
}

export function PermissionsDeepView({
  detail,
  netBusy = false,
  onToggleNetBlock,
  onToggleStartup,
  onTogglePrivacy,
  onOpenPrivacyUri,
  onRestoreAll,
}: PermissionsDeepViewProps) {
  const { t } = useI18n();
  const { summary, permissions } = detail;
  const invocations = detail.permission_invocations ?? [];
  const [selectedInv, setSelectedInv] = useState<PermissionInvocation | null>(null);
  const invDialogRef = useRef<HTMLDialogElement>(null);

  const openInvDetail = (inv: PermissionInvocation) => {
    setSelectedInv(inv);
    invDialogRef.current?.showModal();
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {(permissions.net_warnings?.length ?? 0) > 0 && (
        <div className="anomaly-strip warn" role="region" aria-label={t.netWarningsTitle}>
          <div className="anomaly-items" style={{ flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6, fontWeight: 600 }}>
              <AlertTriangle size={15} style={{ color: "var(--warning)" }} aria-hidden="true" />
              {t.netWarningsTitle}
            </div>
            {permissions.net_warnings.map((w, i) => (
              <div key={i} style={{ fontSize: 13, color: "var(--ink-secondary)" }}>
                · {localizeNetWarning(w, t)}
              </div>
            ))}
          </div>
        </div>
      )}

      <section className="panel" aria-label={t.permNetwork}>
        <div className="panel-header">
          <h2 className="panel-title">{t.permNetwork} · {t.permToken}</h2>
          <button type="button" className="panel-action-link danger" onClick={onRestoreAll}>
            {t.restoreAll}
          </button>
        </div>

        <div className="perm-list">
          <div className="perm-row">
            <div>
              <div className="perm-title">{t.blockNet}</div>
              <div className="perm-sub mono" title={summary.exe_path}>
                {summary.exe_path || "—"}
              </div>
              {(permissions.components?.length ?? 0) > 1 && (
                <div className="perm-sub mono" style={{ marginTop: 4 }}>
                  {permissions.components.length} {t.componentsUnit}:{" "}
                  {permissions.components.map((c) => c.split("\\").pop() ?? c).join(" · ")}
                </div>
              )}
            </div>
            <SwitchControl
              checked={permissions.net_blocked}
              dangerOn
              disabled={permissions.is_protected || netBusy}
              ariaLabel={t.blockNet}
              label={permissions.net_blocked ? t.blocked : "OK"}
              onChange={onToggleNetBlock}
            />
          </div>

          <div className="perm-row">
            <div>
              <div className="perm-title">{t.permToken}</div>
              <div className="perm-sub">
                {localizeIntegrityLevel(permissions.integrity_level, t)}
                {permissions.privileges.length > 0
                  ? ` · ${permissions.privileges.join(", ")}`
                  : ""}
              </div>
            </div>
            {permissions.is_elevated && (
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "var(--warning)", fontSize: 13 }}>
                <ShieldAlert size={15} aria-hidden="true" />
                {t.adminBadge}
              </span>
            )}
          </div>
        </div>
      </section>

      <section className="panel" aria-label={t.permStartup}>
        <div className="panel-header">
          <h2 className="panel-title">{t.permStartup}</h2>
          <span style={{ fontSize: 13, color: "var(--ink-muted)" }} className="tabular-nums">
            {permissions.startup_entries.length}
          </span>
        </div>

        {permissions.startup_entries.length === 0 ? (
          <div className="empty-state" style={{ minHeight: 96 }}>
            <span>—</span>
          </div>
        ) : (
          <div className="perm-list">
            {permissions.startup_entries.map((entry) => (
              <div key={entry.id} className="perm-row">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="perm-title">{entry.name}</div>
                  <div className="perm-sub mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }} title={entry.command}>
                    {entry.source} · {entry.command}
                  </div>
                </div>
                <SwitchControl
                  checked={entry.enabled}
                  ariaLabel={entry.name}
                  onChange={(enable) => onToggleStartup(entry, enable)}
                />
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="panel" aria-label={t.servicesTitle}>
        <div className="panel-header">
          <h2 className="panel-title">{t.servicesTitle}</h2>
          <span style={{ fontSize: 13, color: "var(--ink-muted)" }} className="tabular-nums">
            {permissions.services?.length ?? 0}
          </span>
        </div>

        {(permissions.services?.length ?? 0) === 0 ? (
          <div className="empty-state" style={{ minHeight: 96 }}>
            <span>{t.servicesEmpty}</span>
          </div>
        ) : (
          <div className="perm-list">
            {permissions.services.map((svc) => (
              <div key={svc.name} className="perm-row">
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="perm-title">
                    {svc.display_name}{" "}
                    <span
                      style={{
                        fontSize: 13,
                        fontWeight: 500,
                        color: svc.kind === "kernel_driver" ? "var(--blocked)" : "var(--ink-muted)",
                      }}
                    >
                      · {svc.kind === "kernel_driver" ? t.kernelDriver : t.backgroundService} ({svc.start_type})
                    </span>
                  </div>
                  <div className="perm-sub mono" style={{ overflow: "hidden", textOverflow: "ellipsis" }} title={svc.image_path}>
                    {svc.image_path}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="panel" aria-label={t.permPrivacy}>
        <div className="panel-header">
          <h2 className="panel-title">{t.permPrivacy}</h2>
        </div>

        <div className="perm-list">
          {permissions.privacy_capabilities.map((cap) => {
            const capLabel = localizePrivacyCap(cap.capability, cap.label, t);
            return (
            <div key={cap.capability} className="perm-row">
              <div>
                <div className="perm-title">
                  {capLabel}{" "}
                  {cap.in_use && (
                    <span className="sensitive-tag" style={{ marginLeft: 6 }}>
                      · {t.inUse}
                    </span>
                  )}
                </div>
                <div className="perm-sub mono tabular-nums">
                  {cap.last_used_start_ms
                    ? formatTimePrecise(cap.last_used_start_ms)
                    : cap.last_used_start
                      ? formatTimePrecise(cap.last_used_start * 1000)
                      : "—"}
                  {cap.last_used_stop_ms && cap.last_used_stop_ms >= (cap.last_used_start_ms ?? 0)
                    ? ` → ${formatTimePrecise(cap.last_used_stop_ms)} (${formatDurationMs(cap.last_used_stop_ms - (cap.last_used_start_ms ?? cap.last_used_stop_ms))})`
                    : ""}
                </div>
              </div>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                <button
                  type="button"
                  className="panel-action-link"
                  onClick={() => onOpenPrivacyUri(cap.settings_uri)}
                  title={t.windowsPrivacySettings}
                >
                  <ExternalLink size={14} aria-hidden="true" />
                </button>
                <SwitchControl
                  checked={cap.global_allowed}
                  ariaLabel={capLabel}
                  onChange={(allow) => onTogglePrivacy(cap.capability, allow)}
                />
              </div>
            </div>
            );
          })}
        </div>
      </section>

      <section className="panel" aria-label={t.invocationsTitle}>
        <div className="panel-header">
          <h2 className="panel-title">{t.invocationsTitle}</h2>
          <span style={{ fontSize: 13, color: "var(--ink-muted)" }} className="tabular-nums">
            {invocations.length}
          </span>
        </div>

        {invocations.length === 0 ? (
          <div className="empty-state" style={{ minHeight: 96 }}>
            <span>{t.invocationsEmpty}</span>
          </div>
        ) : (
          <div tabIndex={0} role="region" aria-label={t.invocationsTitle} className="table-wrapper">
            <table className="ql-table">
              <thead>
                <tr>
                  <th style={{ width: "22%" }}>{t.colTimeMs}</th>
                  <th style={{ width: "18%" }}>{t.colPermission}</th>
                  <th style={{ width: "28%" }}>{t.colTargetComponent}</th>
                  <th style={{ width: "22%" }}>{t.colDurationStatus}</th>
                  <th className="col-action" style={{ width: "10%" }}>{t.viewDetail}</th>
                </tr>
              </thead>
              <tbody>
                {invocations.map((inv) => {
                  const permLabel = localizePermissionName(inv.permission_name, t);
                  const targetLabel =
                    inv.category === "privacy"
                      ? localizePrivacyCap(inv.permission_name, inv.target, t)
                      : inv.target || inv.exe_path || "—";
                  return (
                  <tr key={inv.id}>
                    <td className="mono tabular-nums">{formatTimePrecise(inv.started_at_ms)}</td>
                    <td>
                      <span className={inv.severity === "high" ? "sensitive-tag" : ""}>
                        {permLabel}
                      </span>
                    </td>
                    <td className="mono" title={targetLabel}>
                      {targetLabel}
                    </td>
                    <td className="tabular-nums">
                      {inv.status === "active" ? (
                        <span className="sensitive-tag">{t.inUse}</span>
                      ) : inv.duration_ms != null && inv.duration_ms > 0 ? (
                        `${formatDurationMs(inv.duration_ms)} · ${t.completed}`
                      ) : (
                        t.recorded
                      )}
                    </td>
                    <td className="col-action">
                      <button
                        type="button"
                        className="panel-action-link"
                        aria-label={`${t.viewDetail} ${permLabel}`}
                        onClick={() => openInvDetail(inv)}
                      >
                        <Eye size={14} aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <dialog
          ref={invDialogRef}
          className="ql-dialog"
          aria-labelledby="inv-detail-title"
          onClose={() => {
            if (invDialogRef.current) invDialogRef.current.returnValue = "";
          }}
        >
          <div className="dialog-header">
            <h1 id="inv-detail-title" className="dialog-title">{t.detailTitle}</h1>
            <button
              type="button"
              className="icon-btn"
              aria-label={t.close}
              onClick={() => invDialogRef.current?.close()}
            >
              <X size={15} aria-hidden="true" />
            </button>
          </div>
          {selectedInv && (
            <div className="dialog-body detail-kv-list">
              <div className="detail-kv">
                <span className="detail-k">{t.fieldPermission}</span>
                <span className="detail-v">
                  {localizePermissionName(selectedInv.permission_name, t)}
                </span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldCategory}</span>
                <span className="detail-v">{localizeCategory(selectedInv.category, t)}</span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldStarted}</span>
                <span className="detail-v mono tabular-nums">
                  {formatTimePrecise(selectedInv.started_at_ms)}
                </span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldEnded}</span>
                <span className="detail-v mono tabular-nums">
                  {selectedInv.ended_at_ms ? formatTimePrecise(selectedInv.ended_at_ms) : "—"}
                </span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldDuration}</span>
                <span className="detail-v tabular-nums">
                  {selectedInv.status === "active"
                    ? t.inUse
                    : formatDurationMs(selectedInv.duration_ms)}
                </span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldComponent}</span>
                <span className="detail-v mono" style={{ wordBreak: "break-all" }}>
                  {selectedInv.exe_path || "—"}
                </span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldTarget}</span>
                <span className="detail-v mono" style={{ wordBreak: "break-all" }}>
                  {selectedInv.category === "privacy"
                    ? localizePrivacyCap(selectedInv.permission_name, selectedInv.target, t)
                    : selectedInv.target || "—"}
                </span>
              </div>
              <div className="detail-kv">
                <span className="detail-k">{t.fieldDetail}</span>
                <span className="detail-v">{localizeBackendDetail(selectedInv.detail, t)}</span>
              </div>
            </div>
          )}
          <form method="dialog" className="dialog-footer">
            <button type="submit" value="close" className="tactile-btn primary" autoFocus>
              {t.close}
            </button>
          </form>
        </dialog>
      </section>
    </div>
  );
}
