import type { Messages } from "../i18n";

export function formatCount(n: number): string {
  return n.toLocaleString("en-US");
}

export function formatBytes(bytes: number): string {
  if (bytes <= 0) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatTimeShort(ts: number): string {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatTimePrecise(tsMs: number): string {
  if (!tsMs) return "—";
  const d = new Date(tsMs);
  const pad = (n: number, len = 2) => String(n).padStart(len, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms == null) return "—";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(2)} s`;
  const min = Math.floor(ms / 60_000);
  const sec = ((ms % 60_000) / 1000).toFixed(1);
  return `${min}m ${sec}s`;
}

export function dirOfPath(fullPath: string): string {
  const cleaned = fullPath.trim().replace(/\//g, "\\");
  const idx = cleaned.lastIndexOf("\\");
  if (idx > 2) return cleaned.slice(0, idx);
  return cleaned;
}

export function splitExePath(
  fullPath: string,
  unknownLabel = "Unknown path"
): { head: string; tail: string } {
  if (!fullPath) return { head: unknownLabel, tail: "" };
  const idx = fullPath.toLowerCase().lastIndexOf(".exe");
  if (idx > 0 && idx + 4 === fullPath.length) {
    return { head: fullPath.slice(0, idx), tail: fullPath.slice(idx) };
  }
  return { head: fullPath, tail: "" };
}

const GLYPH_PALETTE = [
  "#1D5BFF",
  "#14805A",
  "#335C81",
  "#2B7A78",
  "#B86B0A",
  "#4F46E5",
  "#575D6B",
];

export function glyphColorFor(name: string): string {
  let hash = 0;
  for (let i = 0; i < name.length; i++) {
    hash = (hash * 31 + name.charCodeAt(i)) | 0;
  }
  return GLYPH_PALETTE[Math.abs(hash) % GLYPH_PALETTE.length];
}

export function glyphInitial(name: string): string {
  const clean = name.replace(/\.exe$/i, "").trim();
  return clean.slice(0, 1).toUpperCase() || "?";
}

export function timeWindowLabel(hours: number, t: Messages): string {
  if (hours === 1) return t.window1h;
  if (hours === 168) return t.window7d;
  return t.window24h;
}

export function ruleTypeLabel(ruleType: string, t: Messages): string {
  return t.ruleTypes[ruleType] ?? ruleType;
}

export function opTypeLabel(opType: string, t: Messages): string {
  switch (opType) {
    case "file_read":
      return t.fileRead;
    case "file_write":
      return t.fileWrite;
    case "registry":
      return t.registry;
    case "network":
      return t.network;
    case "process":
      return t.process;
    default:
      return opType;
  }
}
