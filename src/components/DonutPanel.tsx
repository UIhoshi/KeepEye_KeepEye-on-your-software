import { useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { formatCount, timeWindowLabel } from "../lib/format";
import type { OperationBreakdown, OutboundIpEntry } from "../types";
import { NumberTicker } from "./Controls";
import { LivingTabs } from "./LivingTabs";

interface Slice {
  label: string;
  value: number;
  pct: number;
  color: string;
}

interface DonutPanelProps {
  breakdown: OperationBreakdown;
  outboundIps: OutboundIpEntry[];
  hours: number;
}

const SLICE_COLORS = ["#335C81", "#2B7A78", "#C2842D", "#C9342C", "#8B93A1"];

export function DonutPanel({ breakdown, outboundIps, hours }: DonutPanelProps) {
  const { t } = useI18n();
  const [mode, setMode] = useState<"ops" | "net">("ops");

  const { total, slices } = useMemo(() => {
    if (mode === "ops") {
      const raw = [
        { label: t.fileRead, value: breakdown.file_read, color: "#335C81" },
        { label: t.fileWrite, value: breakdown.file_write, color: "#2B7A78" },
        { label: t.registry, value: breakdown.registry, color: "#C2842D" },
        { label: t.network, value: breakdown.network, color: "#C9342C" },
      ];
      if (breakdown.process > 0) {
        raw.push({ label: t.process, value: breakdown.process, color: "#8B93A1" });
      }
      const sum = raw.reduce((s, r) => s + r.value, 0);
      return {
        total: sum,
        slices: raw.map((r) => ({
          ...r,
          pct: sum > 0 ? Math.round((r.value / sum) * 100) : 0,
        })) as Slice[],
      };
    }

    const top = outboundIps.slice(0, 4).map((ip, idx) => ({
      label: ip.domain ?? `${ip.remote_ip}:${ip.remote_port}`,
      value: ip.count,
      color: SLICE_COLORS[idx % SLICE_COLORS.length],
    }));
    const restCount = outboundIps.slice(4).reduce((s, i) => s + i.count, 0);
    if (restCount > 0) {
      top.push({ label: t.otherTargets, value: restCount, color: "#8B93A1" });
    }
    const sum = top.reduce((s, r) => s + r.value, 0);
    return {
      total: sum,
      slices: top.map((r) => ({
        ...r,
        pct: sum > 0 ? Math.round((r.value / sum) * 100) : 0,
      })) as Slice[],
    };
  }, [mode, breakdown, outboundIps, t]);

  const radius = 68;
  const stroke = 20;
  const circumference = 2 * Math.PI * radius;

  let offset = 0;

  return (
    <section className="panel" aria-label={t.donutTitle}>
      <div className="panel-header">
        <h2 className="panel-title">{t.donutTitle}</h2>
        <LivingTabs
          compact
          ariaLabel={t.donutTitle}
          value={mode}
          onChange={setMode}
          options={[
            { value: "ops", label: t.donutByOps },
            { value: "net", label: t.donutByNet },
          ]}
        />
      </div>

      {total === 0 ? (
        <div className="empty-state">
          <span>{mode === "ops" ? t.noActivityStats : t.noOutboundRecords}</span>
        </div>
      ) : (
        <div className="donut-layout">
          <div className="donut-svg-wrap">
            <svg
              width="176"
              height="176"
              viewBox="0 0 176 176"
              role="img"
              aria-label={t.donutSummaryAria.replace("{total}", formatCount(total))}
            >
              <circle
                cx="88"
                cy="88"
                r={radius}
                fill="none"
                stroke="var(--bg-track)"
                strokeWidth={stroke}
              />
              <g transform="rotate(-90 88 88)">
                {slices
                  .filter((s) => s.value > 0)
                  .map((s) => {
                    const seg = (s.value / total) * circumference;
                    const gap = Math.min(3, seg * 0.15);
                    const dash = Math.max(0.5, seg - gap);
                    const currentOffset = offset;
                    offset += seg;
                    return (
                      <circle
                        key={s.label}
                        cx="88"
                        cy="88"
                        r={radius}
                        fill="none"
                        stroke={s.color}
                        strokeWidth={stroke}
                        strokeDasharray={`${dash} ${circumference}`}
                        strokeDashoffset={-currentOffset}
                        style={{ transition: "stroke-dasharray 320ms cubic-bezier(0.22,1,0.36,1)" }}
                      >
                        <title>{`${s.label}: ${formatCount(s.value)} (${s.pct}%)`}</title>
                      </circle>
                    );
                  })}
              </g>
            </svg>
            <div className="donut-center">
              <span className="donut-total">
                <NumberTicker value={total} />
              </span>
              <span className="donut-sub">{timeWindowLabel(hours, t)}</span>
            </div>
          </div>

          <div className="donut-legend" aria-label={t.donutLegendAria}>
            {slices.map((s) => (
              <div key={s.label} className="donut-legend-row">
                <span className="donut-legend-label" title={s.label}>
                  <span
                    className="legend-swatch"
                    style={{ backgroundColor: s.color }}
                    aria-hidden="true"
                  />
                  <span style={{ overflow: "hidden", textOverflow: "ellipsis", maxWidth: 120 }}>
                    {s.label}
                  </span>
                </span>
                <span className="donut-legend-pct tabular-nums">{s.pct}%</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
