import { ExternalLink, ShieldAlert } from "lucide-react";
import { useState } from "react";
import { useI18n } from "../i18n";
import { formatTimeShort, opTypeLabel } from "../lib/format";
import type { AppDetail, StartupEntry } from "../types";
import { SwitchControl } from "./Controls";

interface EventsViewProps {
  detail: AppDetail;
}

export function EventsView({ detail }: EventsViewProps) {
  const { t } = useI18n();
  const [onlySensitive, setOnlySensitive] = useState(false);
  const rows = onlySensitive
    ? detail.recent_events.filter((e) => e.is_sensitive)
    : detail.recent_events;

  return (
    <section className="panel" aria-label={t.tabEvents}>
      <div className="panel-header">
        <h2 className="panel-title">{t.tabEvents}</h2>
        <SwitchControl
          checked={onlySensitive}
          onChange={setOnlySensitive}
          ariaLabel={t.onlySensitive}
          label={t.onlySensitive}
        />
      </div>

      {rows.length === 0 ? (
        <div className="empty-state">
          <span>{onlySensitive ? "—" : t.waitingApps}</span>
        </div>
      ) : (
        <div tabIndex={0} role="region" aria-label={t.tabEvents} className="table-wrapper">
          <table className="ql-table">
            <thead>
              <tr>
                <th style={{ width: "12%" }}>Time</th>
                <th style={{ width: "13%" }}>Type</th>
                <th style={{ width: "47%" }}>Target</th>
                <th style={{ width: "10%" }}>PID</th>
                <th style={{ width: "18%" }}>Detail</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((ev) => (
                <tr key={ev.id}>
                  <td className="tabular-nums mono">{formatTimeShort(ev.ts)}</td>
                  <td>
                    <span className={ev.is_sensitive ? "sensitive-tag" : ""}>
                      {opTypeLabel(ev.op_type)}
                    </span>
                  </td>
                  <td className="mono" title={ev.target}>{ev.target}</td>
                  <td className="tabular-nums">{ev.pid}</td>
                  <td style={{ color: ev.is_sensitive ? "var(--blocked)" : "var(--ink-secondary)" }}>
                    {ev.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

interface PermissionsDeepViewProps {
  detail: AppDetail;
  onToggleNetBlock: (blocked: boolean) => void;
  onToggleStartup: (entry: StartupEntry, enable: boolean) => void;
  onTogglePrivacy: (capability: string, allow: boolean) => void;
  onOpenPrivacyUri: (uri: string) => void;
  onRestoreAll: () => void;
}

export function PermissionsDeepView({
  detail,
  onToggleNetBlock,
  onToggleStartup,
  onTogglePrivacy,
  onOpenPrivacyUri,
  onRestoreAll,
}: PermissionsDeepViewProps) {
  const { t } = useI18n();
  const { summary, permissions } = detail;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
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
              disabled={permissions.is_protected}
              ariaLabel={t.blockNet}
              label={permissions.net_blocked ? t.blocked : "OK"}
              onChange={onToggleNetBlock}
            />
          </div>

          <div className="perm-row">
            <div>
              <div className="perm-title">{t.permToken}</div>
              <div className="perm-sub">
                {permissions.integrity_level}
                {permissions.privileges.length > 0
                  ? ` · ${permissions.privileges.join(", ")}`
                  : ""}
              </div>
            </div>
            {permissions.is_elevated && (
              <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "var(--warning)", fontSize: 13 }}>
                <ShieldAlert size={15} aria-hidden="true" />
                Admin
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
          {permissions.privacy_capabilities.map((cap) => (
            <div key={cap.capability} className="perm-row">
              <div>
                <div className="perm-title">{cap.label}</div>
                <div className="perm-sub">
                  {cap.last_used_start ? formatTimeShort(cap.last_used_start) : "—"}
                </div>
              </div>
              <div style={{ display: "inline-flex", alignItems: "center", gap: 10 }}>
                <button
                  type="button"
                  className="panel-action-link"
                  onClick={() => onOpenPrivacyUri(cap.settings_uri)}
                  title="Windows Privacy Settings"
                >
                  <ExternalLink size={14} aria-hidden="true" />
                </button>
                <SwitchControl
                  checked={cap.global_allowed}
                  ariaLabel={cap.label}
                  onChange={(allow) => onTogglePrivacy(cap.capability, allow)}
                />
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
