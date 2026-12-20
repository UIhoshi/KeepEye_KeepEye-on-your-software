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
  return d.toLocaleTimeString("zh-CN", {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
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

export function splitExePath(fullPath: string): { head: string; tail: string } {
  if (!fullPath) return { head: "路径未知", tail: "" };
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

export function timeWindowLabel(hours: number): string {
  if (hours === 1) return "近 1 小时";
  if (hours === 168) return "近 7 天";
  return "近 24 小时";
}

export function ruleTypeLabel(ruleType: string): string {
  switch (ruleType) {
    case "firewall_app":
      return "整程序禁网";
    case "firewall_ip":
      return "单 IP 屏蔽";
    case "startup_reg":
      return "自启注册表";
    case "startup_folder":
      return "启动文件夹";
    case "scheduled_task":
      return "计划任务";
    case "privacy_cap":
      return "隐私权限";
    default:
      return ruleType;
  }
}

export function opTypeLabel(opType: string): string {
  switch (opType) {
    case "file_read":
      return "文件读取";
    case "file_write":
      return "文件写入";
    case "registry":
      return "注册表";
    case "network":
      return "外联通信";
    case "process":
      return "子进程";
    default:
      return opType;
  }
}
