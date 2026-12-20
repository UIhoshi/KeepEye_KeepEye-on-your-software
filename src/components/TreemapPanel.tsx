import { useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { formatBytes, formatCount } from "../lib/format";
import {
  localizeBackendDetail,
  localizeSensitiveReason,
  localizeShortLabel,
} from "../lib/localizeBackend";
import type { PathBucket } from "../types";

interface RectItem {
  bucket: PathBucket;
  x: number;
  y: number;
  w: number;
  h: number;
  pct: number;
  color: string;
}

const VIZ_COLORS = [
  "#335C81", // Steel Slate
  "#2B7A78", // Teal Mineral
  "#C2842D", // Muted Ochre
  "#8B93A1", // Warm Pewter
  "#4A6FA5",
  "#52796F",
];

/** Clean recursive slice-and-dice squarified treemap layout (zero extra deps). */
function computeTreemap(buckets: PathBucket[], width: number, height: number): RectItem[] {
  const items = buckets
    .filter((b) => b.total_count > 0)
    .sort((a, b) => b.total_count - a.total_count)
    .slice(0, 12);
  const total = items.reduce((s, i) => s + i.total_count, 0);
  if (total === 0 || items.length === 0) return [];

  const out: RectItem[] = [];
  const gap = 4;

  const layoutSlice = (
    slice: PathBucket[],
    x: number,
    y: number,
    w: number,
    h: number,
    colorOffset: number
  ) => {
    if (slice.length === 0 || w <= 2 || h <= 2) return;
    if (slice.length === 1) {
      const b = slice[0];
      out.push({
        bucket: b,
        x: x + gap / 2,
        y: y + gap / 2,
        w: Math.max(0, w - gap),
        h: Math.max(0, h - gap),
        pct: Math.round((b.total_count / total) * 100),
        color: VIZ_COLORS[colorOffset % VIZ_COLORS.length],
      });
      return;
    }

    const sliceTotal = slice.reduce((s, b) => s + b.total_count, 0);
    let acc = 0;
    let split = 1;
    for (let i = 0; i < slice.length - 1; i++) {
      acc += slice[i].total_count;
      split = i + 1;
      if (acc >= sliceTotal * 0.48) break;
    }
    const left = slice.slice(0, split);
    const right = slice.slice(split);
    const ratio = acc / sliceTotal;

    if (w >= h) {
      const lw = w * ratio;
      layoutSlice(left, x, y, lw, h, colorOffset);
      layoutSlice(right, x + lw, y, w - lw, h, colorOffset + left.length);
    } else {
      const lh = h * ratio;
      layoutSlice(left, x, y, w, lh, colorOffset);
      layoutSlice(right, x, y + lh, w, h - lh, colorOffset + left.length);
    }
  };

  layoutSlice(items, 0, 0, width, height, 0);
  return out;
}

interface TreemapPanelProps {
  buckets: PathBucket[];
  onDrillDown?: () => void;
  expanded?: boolean;
  isEtwActive?: boolean;
  onAddAllowedScope?: (dirPrefix: string) => void;
}

export function TreemapPanel({
  buckets,
  onDrillDown,
  expanded = false,
  isEtwActive = true,
  onAddAllowedScope,
}: TreemapPanelProps) {
  const { t } = useI18n();
  const [tableMode, setTableMode] = useState(false);
  const [hovered, setHovered] = useState<PathBucket | null>(null);

  const svgW = expanded ? 920 : 560;
  const svgH = expanded ? 320 : 244;

  const rects = useMemo(
    () => computeTreemap(buckets, svgW, svgH),
    [buckets, svgW, svgH]
  );

  const totalAll = buckets.reduce((s, b) => s + b.total_count, 0) || 1;

  return (
    <section className="panel" aria-label={t.treemapTitle}>
      <div className="panel-header">
        <h2 className="panel-title">{t.treemapTitle}</h2>
        <button
          type="button"
          className="panel-action-link"
          onClick={() => setTableMode((v) => !v)}
          aria-pressed={tableMode}
        >
          {tableMode ? t.treemapModeChart : t.treemapModeTable}
        </button>
      </div>

      {buckets.length === 0 ? (
        <div className="empty-state">
          <span>{t.noPathRecords}</span>
          <span>{t.noPathRecordsHint}</span>
        </div>
      ) : tableMode ? (
        <div
          tabIndex={0}
          role="region"
          aria-label={t.treemapTableAria}
          className="table-wrapper"
        >
          <table className="ql-table">
            <thead>
              <tr>
                <th style={{ width: "44%" }}>{t.colDirPath}</th>
                <th className="col-num" style={{ width: "16%" }}>{t.colRead}</th>
                <th className="col-num" style={{ width: "14%" }}>{t.colWrite}</th>
                <th className="col-num" style={{ width: "12%" }}>{t.colShare}</th>
                <th className="col-num" style={{ width: "14%" }}>{t.colHint}</th>
              </tr>
            </thead>
            <tbody>
              {buckets.slice(0, expanded ? 60 : 8).map((b) => (
                <tr key={b.dir_path}>
                  <td className="mono" title={b.dir_path}>{b.dir_path}</td>
                  <td className="col-num">{formatCount(b.read_count)}</td>
                  <td className="col-num">{formatCount(b.write_count)}</td>
                  <td className="col-num">{Math.round((b.total_count / totalAll) * 100)}%</td>
                  <td className="col-num">
                    {b.is_out_of_scope ? (
                      <div style={{ display: "inline-flex", alignItems: "center", gap: 6, justifyContent: "flex-end" }}>
                        <span
                          className="sensitive-tag"
                          title={b.out_of_scope_reason ? localizeBackendDetail(b.out_of_scope_reason, t) : ""}
                        >
                          {t.outOfScopeTag}
                        </span>
                        {onAddAllowedScope && (
                          <button
                            type="button"
                            className="panel-action-link"
                            onClick={() => onAddAllowedScope(b.dir_path)}
                            title={t.allowScopeBtn}
                          >
                            +
                          </button>
                        )}
                      </div>
                    ) : b.is_sensitive ? (
                      <span className="sensitive-tag">
                        {b.sensitive_reason ? localizeSensitiveReason(b.sensitive_reason, t) : t.sensitiveTag}
                      </span>
                    ) : (
                      <span style={{ color: "var(--ink-muted)" }}>{t.normalTag}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          <svg
            viewBox={`0 0 ${svgW} ${svgH}`}
            className="treemap-svg"
            style={{ height: svgH }}
            role="img"
            aria-label={t.treemapChartAria.replace("{n}", String(buckets.length))}
          >
            {rects.map((item) => {
              const { bucket, x, y, w, h, pct, color } = item;
              const isSens = bucket.is_sensitive || bucket.is_out_of_scope;
              const label = localizeShortLabel(bucket.short_label, t);
              const fill = isSens ? "var(--blocked-tint)" : color;
              const stroke = isSens ? "var(--blocked)" : "transparent";
              const textColor = isSens ? "var(--blocked)" : "#FFFFFF";
              const canShowLabel = w >= 66 && h >= 42;
              const canShowPct = w >= 36 && h >= 32;
              const tileAria =
                t.treemapTileAria
                  .replace("{label}", label)
                  .replace("{pct}", String(pct))
                  .replace("{count}", String(bucket.total_count)) +
                (isSens ? t.treemapTileSensitiveSuffix : "");
              return (
                <g
                  key={bucket.dir_path}
                  className="treemap-tile"
                  tabIndex={0}
                  role="button"
                  aria-label={tileAria}
                  onMouseEnter={() => setHovered(bucket)}
                  onMouseLeave={() => setHovered(null)}
                  onFocus={() => setHovered(bucket)}
                  onBlur={() => setHovered(null)}
                  onClick={onDrillDown}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onDrillDown?.();
                    }
                  }}
                >
                  <rect
                    x={x}
                    y={y}
                    width={w}
                    height={h}
                    rx={6}
                    ry={6}
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={isSens ? 2 : 0}
                  />
                  {canShowLabel && (
                    <text
                      x={x + 11}
                      y={y + 22}
                      fill={textColor}
                      fontSize="13.5"
                      fontWeight={isSens ? "600" : "500"}
                    >
                      {label.length > Math.floor((w - 20) / 8.5)
                        ? `${label.slice(0, Math.max(4, Math.floor((w - 26) / 8.5)))}…`
                        : label}
                    </text>
                  )}
                  {canShowPct && (
                    <text
                      x={x + 11}
                      y={y + (canShowLabel ? 42 : 24)}
                      fill={textColor}
                      fillOpacity={isSens ? 1 : 0.92}
                      fontSize="13"
                      fontWeight="500"
                    >
                      {pct}%
                    </text>
                  )}
                  {!canShowLabel && w >= 44 && h >= 54 && (
                    <text
                      x={x + 11}
                      y={y + 44}
                      fill={textColor}
                      fillOpacity={0.9}
                      fontSize="13"
                      fontWeight="500"
                    >
                      {label.slice(0, 4)}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>
          <div className="treemap-tooltip mono tabular-nums" aria-live="polite">
            {hovered
              ? `${hovered.dir_path} · ${formatCount(hovered.total_count)} (${formatBytes(hovered.bytes)})${hovered.is_out_of_scope ? ` · ⚠ ${hovered.out_of_scope_reason ? localizeBackendDetail(hovered.out_of_scope_reason, t) : t.outOfScopeTag}` : hovered.is_sensitive ? ` · ⚠ ${hovered.sensitive_reason ? localizeSensitiveReason(hovered.sensitive_reason, t) : ""}` : ""}`
              : isEtwActive
                ? t.treemapHintEtw
                : t.treemapHintBasic}
          </div>
        </>
      )}
    </section>
  );
}
