import { useI18n } from "../i18n";
import { formatBytes, formatCount } from "../lib/format";
import type { OutboundIpEntry } from "../types";
import { SwitchControl } from "./Controls";

interface OutboundIpPanelProps {
  ips: OutboundIpEntry[];
  busyIps?: Record<string, boolean>;
  onToggleBlockIp: (ip: string, blocked: boolean) => void;
  expanded?: boolean;
}

export function OutboundIpPanel({
  ips,
  busyIps,
  onToggleBlockIp,
  expanded = false,
}: OutboundIpPanelProps) {
  const { t } = useI18n();
  const shown = expanded ? ips : ips.slice(0, 5);

  return (
    <section className="panel" aria-label={t.outboundTitle}>
      <div className="panel-header">
        <h2 className="panel-title">{t.outboundTitle}</h2>
        <span style={{ fontSize: 13, color: "var(--ink-muted)" }} className="tabular-nums">
          {ips.length} {t.targetsUnit}
        </span>
      </div>

      {shown.length === 0 ? (
        <div className="empty-state">
          <span>—</span>
        </div>
      ) : (
        <div
          tabIndex={0}
          role="region"
          aria-label={t.outboundTitle}
          className="table-wrapper"
        >
          <table className="ql-table">
            <thead>
              <tr>
                <th style={{ width: expanded ? "28%" : "34%" }}>{t.colIpPort}</th>
                <th style={{ width: expanded ? "28%" : "31%" }}>{t.colDomain}</th>
                {expanded && <th style={{ width: "10%" }}>{t.colBytes}</th>}
                <th className="col-num" style={{ width: expanded ? "12%" : "13%" }}>{t.colCount}</th>
                <th className="col-action" style={{ width: expanded ? "22%" : "22%" }}>{t.colStatusBlock}</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((entry) => (
                <tr key={`${entry.remote_ip}:${entry.remote_port}:${entry.protocol}`}>
                  <td className="mono" title={`${entry.protocol} ${entry.remote_ip}:${entry.remote_port}`}>
                    {entry.remote_ip}:{entry.remote_port}
                  </td>
                  <td
                    title={entry.domain ?? t.unresolvedDomain}
                    style={{ color: entry.domain ? "var(--ink-secondary)" : "var(--ink-muted)" }}
                  >
                    {entry.domain ?? t.unresolvedDomain}
                  </td>
                  {expanded && <td className="tabular-nums">{formatBytes(entry.bytes)}</td>}
                  <td className="col-num">{formatCount(entry.count)}</td>
                  <td className="col-action">
                    <div style={{ display: "inline-flex", alignItems: "center", justifyContent: "flex-end", gap: 8 }}>
                      {entry.is_blocked && <span className="sensitive-tag">{t.blocked}</span>}
                      <SwitchControl
                        checked={entry.is_blocked}
                        dangerOn
                        disabled={Boolean(busyIps?.[entry.remote_ip])}
                        ariaLabel={entry.remote_ip}
                        onChange={(blocked) => onToggleBlockIp(entry.remote_ip, blocked)}
                      />
                    </div>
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
