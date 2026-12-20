import type { IntegrityKey, Messages } from "../i18n";

const INTEGRITY_MAP: Record<string, IntegrityKey> = {
  // Canonical English
  untrusted: "untrusted",
  low: "low",
  "low integrity": "low",
  medium: "standard",
  standard: "standard",
  "standard user": "standard",
  high: "admin",
  admin: "admin",
  administrator: "admin",
  elevated: "admin",
  system: "system",
  // Legacy Chinese SQLite values
  不可信: "untrusted",
  低完整性: "low",
  标准: "standard",
  标准权限: "standard",
  管理员: "admin",
  管理员权限: "admin",
  系统级权限: "system",
};

const PRIVACY_LABEL_TO_KEY: Record<string, string> = {
  // Canonical English
  camera: "webcam",
  webcam: "webcam",
  microphone: "microphone",
  location: "location",
  "broad file system access": "broadFileSystemAccess",
  "documents library": "documentsLibrary",
  "pictures library": "picturesLibrary",
  "videos library": "videosLibrary",
  contacts: "contacts",
  calendar: "appointments",
  "screen capture": "graphicsCaptureProgrammatic",
  bluetooth: "bluetoothSync",
  radios: "radios",
  // Legacy Chinese
  摄像头: "webcam",
  麦克风: "microphone",
  位置信息: "location",
  广泛文件系统访问: "broadFileSystemAccess",
  文档库: "documentsLibrary",
  图片库: "picturesLibrary",
  视频库: "videosLibrary",
  通讯录: "contacts",
  日历日程: "appointments",
  屏幕捕获: "graphicsCaptureProgrammatic",
  蓝牙设备: "bluetoothSync",
  无线电控制: "radios",
};

const SENSITIVE_REASON_MAP: Record<string, keyof Messages["sensitiveReasons"]> = {
  // Canonical English
  "ssh key directory": "ssh",
  "cloud credentials directory": "cloud_creds",
  "gpg private key directory": "gpg",
  "system credential vault": "cred_vault",
  "browser passwords or cookies": "browser_creds",
  "sensitive system registry": "high_reg",
  "startup run registry key": "startup_reg",
  "personal documents folder": "documents",
  "desktop folder": "desktop",
  // Legacy Chinese
  "ssh 密钥目录": "ssh",
  云端凭据目录: "cloud_creds",
  "gpg 私钥目录": "gpg",
  系统凭据保险库: "cred_vault",
  "浏览器密码或 cookie": "browser_creds",
  高敏系统注册表: "high_reg",
  开机自启注册表项: "startup_reg",
  开机自启项: "startup_reg",
  个人文档目录: "documents",
  桌面文件目录: "desktop",
};

export function localizeIntegrityLevel(raw: string, t: Messages): string {
  const key = INTEGRITY_MAP[raw.trim().toLowerCase()];
  return key ? t.integrityLevels[key] : raw;
}

export function localizePrivacyCap(capability: string, fallbackLabel: string, t: Messages): string {
  if (capability && capability in t.privacyCaps) {
    return t.privacyCaps[capability];
  }
  const byLabel = PRIVACY_LABEL_TO_KEY[fallbackLabel.trim().toLowerCase()];
  if (byLabel && byLabel in t.privacyCaps) {
    return t.privacyCaps[byLabel];
  }
  return fallbackLabel;
}

export function localizePermissionName(name: string, t: Messages): string {
  if (name in t.ruleLabels) return t.ruleLabels[name];
  if (name in t.privacyCaps) return t.privacyCaps[name];
  const byLabel = PRIVACY_LABEL_TO_KEY[name.trim().toLowerCase()];
  if (byLabel && byLabel in t.privacyCaps) return t.privacyCaps[byLabel];
  return name;
}

export function localizeSensitiveReason(raw: string, t: Messages): string {
  const key = SENSITIVE_REASON_MAP[raw.trim().toLowerCase()];
  return key ? t.sensitiveReasons[key] : raw;
}

export function localizeShortLabel(raw: string, t: Messages): string {
  const trimmed = raw.trim();
  const low = trimmed.toLowerCase();
  if (low === "unknown location" || trimmed === "未知位置") {
    return t.backendDetails.unknownLocation;
  }
  if (low === "ssh / credentials" || trimmed === "SSH / 凭据目录") {
    return t.backendDetails.sshCredDir;
  }
  return raw;
}

function fmt(template: string, vars: Record<string, string | number>): string {
  return template.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ""));
}

function localizeCapText(capRaw: string, t: Messages): string {
  const trimmed = capRaw.trim();
  if (trimmed in t.privacyCaps) return t.privacyCaps[trimmed];
  const key = PRIVACY_LABEL_TO_KEY[trimmed.toLowerCase()];
  if (key && key in t.privacyCaps) return t.privacyCaps[key];
  return trimmed;
}

function localizeSingleDetail(raw: string, t: Messages): string {
  const s = raw.trim();
  if (!s) return s;
  const low = s.toLowerCase();
  const bd = t.backendDetails;

  // Exact matches (canonical English + legacy Chinese)
  if (low === "file read" || s === "读取文件") return bd.fileRead;
  if (low === "file write" || s === "写入文件") return bd.fileWrite;
  if (low === "registry read" || s === "读取注册表") return bd.regRead;
  if (low === "registry write" || s === "修改注册表") return bd.regWrite;
  if (low === "spawned child process" || s === "启动子进程") return bd.spawnChild;
  if (low === "spawned system recon process" || s === "拉起系统侦察子进程") return bd.reconChild;
  if (low === "sensitive read" || s === "敏感读取") return bd.sensRead;
  if (low === "sensitive write" || s === "敏感写入") return bd.sensWrite;
  if (low === "sensitive registry read" || s === "敏感注册表读取") return bd.sensRegRead;
  if (low === "sensitive registry write" || s === "敏感注册表写入") return bd.sensRegWrite;
  if (s === "调用结束" || low === "ended" || low === "invocation ended") return bd.privacyEnded;

  // Sensitive reason exact fallback
  const sensKey = SENSITIVE_REASON_MAP[low];
  if (sensKey) return t.sensitiveReasons[sensKey];

  // Network protocol details
  let m = s.match(/^([A-Za-z0-9]+)\s+(?:outbound|外联通信)$/i);
  if (m) return fmt(bd.netOutbound, { proto: m[1].toUpperCase() });

  m = s.match(/^([A-Za-z0-9]+)\s+(?:active outbound|活跃外联连接)$/i);
  if (m) return fmt(bd.netActive, { proto: m[1].toUpperCase() });

  // I/O delta / baseline
  m = s.match(/^(?:Cumulative I\/O|累计 I\/O)\s*\+(\d+)\s*(?:read|读)\s*\/\s*\+(\d+)\s*(?:write|写)$/i);
  if (m) return fmt(bd.ioDelta, { r: m[1], w: m[2] });

  m = s.match(/^(?:Baseline snapshot \(total|基线快照（累计)\s*(\d+)\s*(?:read|读)\s*\/\s*(\d+)\s*(?:write|写)(?:\)|）)$/i);
  if (m) return fmt(bd.ioBaseline, { r: m[1], w: m[2] });

  // Privacy invocations
  m = s.match(/^(?:Using\s+|正在调用)(.+)$/i);
  if (m) return fmt(bd.privacyActive, { cap: localizeCapText(m[1], t) });

  m = s.match(/^(?:Accessed\s+|调用)(.+?)\s*(?:\(packaged app\)|\(打包应用\)|（打包应用）)$/i);
  if (m) return fmt(bd.privacyCalledPackaged, { cap: localizeCapText(m[1], t) });

  m = s.match(/^(?:Accessed\s+|调用)(.+)$/i);
  if (m) return fmt(bd.privacyCalled, { cap: localizeCapText(m[1], t) });

  // Out-of-scope reasons (canonical English + legacy Chinese)
  m = s.match(/^(?:Out-of-scope access to another app's data|跨区访问其他软件或凭据目录|跨区访问其他软件数据目录)\s*\(([^)]+)\)$/i);
  if (m) return fmt(bd.oosCrossAppData, { target: m[1] });

  m = s.match(/^(?:Out-of-scope access to another app directory|跨区访问其他软件目录)\s*\(([^)]+)\)$/i);
  if (m) return fmt(bd.oosCrossApp, { target: m[1] });

  m = s.match(/^(?:Out-of-scope access to personal folder|超出归属区访问个人目录)\s*\(([^)]+)\)$/i);
  if (m) return fmt(bd.oosPersonal, { target: m[1] });

  m = s.match(/^(?:Out-of-scope access to user config\/credentials|超出归属区访问用户配置凭据)\s*\(([^)]+)\)$/i);
  if (m) return fmt(bd.oosUserConfig, { target: m[1] });

  m = s.match(/^(?:Out-of-scope cross-drive access|跨盘符访问非归属区域)\s*\(([^)]+)\)$/i);
  if (m) return fmt(bd.oosDrive, { target: m[1] });

  return raw;
}

export function localizeBackendDetail(raw: string, t: Messages): string {
  if (!raw) return raw;
  // Support compound strings like "File read · SSH key directory" or "读取文件 · SSH 密钥目录"
  if (raw.includes(" · ")) {
    return raw
      .split(" · ")
      .map((part) => localizeSingleDetail(part, t))
      .join(" · ");
  }
  return localizeSingleDetail(raw, t);
}

function localizeProfileName(raw: string, t: Messages): string {
  const s = raw.trim();
  const low = s.toLowerCase();
  if (low === "domain" || s === "域网络" || s === "域") return t.netWarnings.profileDomain;
  if (low === "private" || s === "专用网络" || s === "专用") return t.netWarnings.profilePrivate;
  if (low === "public" || s === "公用网络" || s === "公用") return t.netWarnings.profilePublic;
  return s;
}

export function localizeNetWarning(raw: string, t: Messages): string {
  const s = raw.trim();
  let m = s.match(/^Windows Firewall profile "([^"]+)" is disabled/i)
    ?? s.match(/^Windows 防火墙「([^」]+)」配置档已关闭/);
  if (m) return fmt(t.netWarnings.fwDisabled, { profile: localizeProfileName(m[1], t) });

  m = s.match(/^Firewall profile "([^"]+)" excludes interfaces \(([^)]+)\)/i)
    ?? s.match(/^防火墙「([^」]+)」存在排除网卡 \(([^)]+)\)/);
  if (m) return fmt(t.netWarnings.fwExcluded, { profile: localizeProfileName(m[1], t), ifaces: m[2] });

  if (/System HTTP\/local proxy is enabled/i.test(s) || s.includes("检测到系统已启用本地/HTTP 代理")) {
    return t.netWarnings.sysProxy;
  }
  if (/local loopback connections/i.test(s) || s.includes("该软件存在本机回环连接")) {
    return t.netWarnings.loopback;
  }
  return raw;
}

export function localizeEtwError(raw: string | null | undefined, t: Messages): string {
  if (!raw) return t.modeReadonly;
  const s = raw.trim();
  if (/not running as administrator/i.test(s) || s.includes("当前未以管理员权限运行")) {
    return t.etwErrors.notAdmin;
  }
  const m = s.match(/(?:error|错误码)\s*(\d+)/i);
  if (m) return fmt(t.etwErrors.startFailed, { code: m[1] });
  if (/non-Windows/i.test(s) || s.includes("非 Windows 平台不支持 ETW")) {
    return t.etwErrors.unsupported;
  }
  if (/ETW status unavailable/i.test(s) || s.includes("ETW 状态不可用")) {
    return t.etwErrors.unavailable;
  }
  return raw;
}

export function localizeAppName(raw: string, t: Messages): string {
  const trimmed = raw.trim();
  if (trimmed === "System Privacy Policy" || trimmed === "系统隐私全局策略") {
    return t.globalPrivacyPolicy;
  }
  return raw;
}

export function localizeCategory(raw: string, t: Messages): string {
  const low = raw.trim().toLowerCase();
  if (low === "privacy") return t.categoryPrivacy;
  if (low === "boundary") return t.categoryBoundary;
  return raw;
}

export function localizeBackendError(raw: string, t: Messages): string {
  const s = raw.trim();
  const low = s.toLowerCase();
  const e = t.backendErrors;
  if (low.includes("uac") || s.includes("取消或未能请求管理员权限")) return e.uacCancelled;
  if (low.includes("protected system") || s.includes("受保护的系统核心进程")) return e.protectedProcess;
  if (low.includes("not currently running") || s.includes("当前程序未在运行")) return e.appNotRunning;
  if (low.includes("app record not found") || low.includes("app not found") || s.includes("未找到该应用")) return e.appNotFound;
  if (low.includes("permission rule") || low.includes("rule record not found") || s.includes("未找到对应权限规则")) return e.ruleNotFound;
  if (low.includes("invalid ip") || s.includes("无效的 IP 地址")) return e.invalidIp;
  if (low.includes("invalid scheduled task") || s.includes("计划任务名称非法")) return e.invalidTask;
  if (low.includes("must be an absolute path with a drive letter") || s.includes("白名单目录必须是带盘符的绝对路径")) return e.invalidDir;
  if (low.includes("executable path") || low.includes("program path") || s.includes("程序路径") || s.includes("目录路径非法")) return e.invalidPath;
  if (low.includes("unsupported privacy capability") || s.includes("不支持的隐私权限项")) return e.unsupportedCap;
  if (low.includes("allowlist") || low.includes("settings uri") || s.includes("非允许列表内的系统设置 URI")) return e.unsupportedUri;
  if (low.includes("terminate") || low.includes("end process") || s.includes("结束进程失败")) return e.terminateFailed;
  if (low.includes("process action failed") || s.includes("操作失败（目标进程")) return e.processActionFailed;
  if (low.includes("firewall") || low.includes("block ip") || s.includes("防火墙") || s.includes("屏蔽 IP")) return e.firewallFailed;
  if (low.includes("registry") || s.includes("注册表")) return e.registryFailed;
  if (low.includes("startup") || low.includes("scheduled task") || s.includes("启动") || s.includes("计划任务")) return e.startupFailed;
  if (low.includes("database") || low.includes("sqlite") || s.includes("数据库")) return e.dbError;
  if (low.includes("administrator") || s.includes("管理员权限")) return e.adminRequired;
  return raw;
}
