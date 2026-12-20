import { invoke } from "@tauri-apps/api/core";
import type {
  AppDetail,
  AppSettings,
  AppSummary,
  AuditRule,
  CloseBehavior,
  PermissionInvocation,
  StartupEntry,
  SystemStatus,
} from "../types";

export const isTauriRuntime =
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

// ─── Browser-Only Visual QA Preview State (never used inside Tauri desktop) ───
const nowSec = () => Math.floor(Date.now() / 1000);

const previewApps: AppSummary[] = [
  {
    app_key: "cloudsync",
    name: "CloudSync.exe",
    exe_path: "C:\\Users\\App\\Local\\CloudSync\\CloudSync.exe",
    pids: [4812],
    components: ["C:\\Users\\App\\Local\\CloudSync\\CloudSync.exe"],
    is_running: true,
    pinned: true,
    is_system: false,
    total_events: 12480,
    file_reads: 7987,
    file_writes: 1747,
    registry_ops: 1498,
    net_events: 1248,
    is_net_blocked: false,
    is_elevated_proc: false,
    integrity_level: "Standard",
    is_suspended: false,
    last_seen: nowSec(),
  },
  {
    app_key: "wechat",
    name: "WeChat",
    exe_path: "C:\\Program Files\\Tencent\\WeChat\\WeChat.exe",
    pids: [9120, 9244, 9308],
    components: [
      "C:\\Program Files\\Tencent\\WeChat\\WeChat.exe",
      "C:\\Users\\App\\AppData\\Roaming\\Tencent\\WeChat\\XPlugin\\WeChatAppEx.exe",
      "C:\\Users\\App\\AppData\\Roaming\\Tencent\\WeChat\\XPlugin\\WeChatOCR.exe",
    ],
    is_running: true,
    pinned: true,
    is_system: false,
    total_events: 4812,
    file_reads: 2900,
    file_writes: 812,
    registry_ops: 450,
    net_events: 650,
    is_net_blocked: false,
    is_elevated_proc: false,
    integrity_level: "Standard",
    is_suspended: false,
    last_seen: nowSec(),
  },
  {
    app_key: "updater",
    name: "Updater.exe",
    exe_path: "C:\\ProgramData\\Vendor\\Updater.exe",
    pids: [3304],
    components: ["C:\\ProgramData\\Vendor\\Updater.exe"],
    is_running: true,
    pinned: true,
    is_system: false,
    total_events: 930,
    file_reads: 420,
    file_writes: 120,
    registry_ops: 180,
    net_events: 210,
    is_net_blocked: true,
    is_elevated_proc: true,
    integrity_level: "Admin",
    is_suspended: false,
    last_seen: nowSec(),
  },
  {
    app_key: "chrome",
    name: "Chrome.exe",
    exe_path: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
    pids: [11204, 11280],
    components: ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"],
    is_running: true,
    pinned: false,
    is_system: false,
    total_events: 6120,
    file_reads: 3500,
    file_writes: 920,
    registry_ops: 540,
    net_events: 1160,
    is_net_blocked: false,
    is_elevated_proc: false,
    integrity_level: "Standard",
    is_suspended: false,
    last_seen: nowSec(),
  },
  {
    app_key: "figma",
    name: "Figma.exe",
    exe_path: "C:\\Users\\App\\Local\\Figma\\Figma.exe",
    pids: [7402],
    components: ["C:\\Users\\App\\Local\\Figma\\Figma.exe"],
    is_running: true,
    pinned: false,
    is_system: false,
    total_events: 3450,
    file_reads: 1980,
    file_writes: 540,
    registry_ops: 260,
    net_events: 670,
    is_net_blocked: false,
    is_elevated_proc: false,
    integrity_level: "Standard",
    is_suspended: false,
    last_seen: nowSec(),
  },
  {
    app_key: "spotify",
    name: "Spotify.exe",
    exe_path: "C:\\Users\\App\\Roaming\\Spotify\\Spotify.exe",
    pids: [6190],
    components: ["C:\\Users\\App\\Roaming\\Spotify\\Spotify.exe"],
    is_running: true,
    pinned: false,
    is_system: false,
    total_events: 1890,
    file_reads: 1020,
    file_writes: 310,
    registry_ops: 140,
    net_events: 420,
    is_net_blocked: false,
    is_elevated_proc: false,
    integrity_level: "Standard",
    is_suspended: false,
    last_seen: nowSec(),
  },
  {
    app_key: "notion",
    name: "Notion.exe",
    exe_path: "C:\\Users\\App\\Local\\Programs\\Notion\\Notion.exe",
    pids: [8544],
    components: ["C:\\Users\\App\\Local\\Programs\\Notion\\Notion.exe"],
    is_running: true,
    pinned: false,
    is_system: false,
    total_events: 1140,
    file_reads: 610,
    file_writes: 190,
    registry_ops: 110,
    net_events: 230,
    is_net_blocked: false,
    is_elevated_proc: false,
    integrity_level: "Standard",
    is_suspended: false,
    last_seen: nowSec(),
  },
];

let previewPaused = false;
let previewCloseBehavior: CloseBehavior = "ask";
const previewBlockedIps = new Set<string>(["cloudsync|185.199.108.153"]);
const previewRules: AuditRule[] = [
  {
    id: "fw_ip_cloudsync_185",
    app_key: "cloudsync",
    app_name: "CloudSync.exe",
    exe_path: "C:\\Users\\App\\Local\\CloudSync\\CloudSync.exe",
    rule_type: "firewall_ip",
    target: "185.199.108.153",
    rule_name: "KeepEye_BlockIP_9a31c2e4d1b0",
    original_value: "allow",
    active: true,
    created_at: nowSec() - 1800,
  },
  {
    id: "fw_app_updater",
    app_key: "updater",
    app_name: "Updater.exe",
    exe_path: "C:\\ProgramData\\Vendor\\Updater.exe",
    rule_type: "firewall_app",
    target: "C:\\ProgramData\\Vendor\\Updater.exe",
    rule_name: "KeepEye_BlockApp_552211aa88bb",
    original_value: "allow",
    active: true,
    created_at: nowSec() - 7200,
  },
];
const previewStartupDisabled = new Set<string>(["HKCU:CloudSyncAgent"]);

function makePreviewDetail(appKey: string): AppDetail {
  const s = previewApps.find((a) => a.app_key === appKey) ?? previewApps[0];
  const scale = s.total_events / 12480;
  const r = (n: number) => Math.max(1, Math.round(n * scale));
  const startup: StartupEntry[] = [
    {
      id: `HKCU:${s.name.replace(".exe", "")}Agent`,
      source: "hkcu_run",
      name: `${s.name.replace(".exe", "")}Agent`,
      command: `"${s.exe_path}" --background`,
      enabled: !previewStartupDisabled.has(`HKCU:${s.name.replace(".exe", "")}Agent`),
      rule_id: previewStartupDisabled.has(`HKCU:${s.name.replace(".exe", "")}Agent`) ? "startup_reg_demo" : null,
    },
  ];
  return {
    summary: { ...s },
    path_buckets: [
      {
        dir_path: `C:\\Users\\App\\AppData\\Roaming\\${s.name.replace(".exe", "")}`,
        short_label: "AppData\\Roaming",
        read_count: r(4380),
        write_count: r(862),
        registry_count: 0,
        total_count: r(5242),
        bytes: r(18400000),
        is_sensitive: false,
        sensitive_reason: null,
        is_out_of_scope: false,
        out_of_scope_reason: null,
      },
      {
        dir_path: "C:\\Users\\App\\Documents",
        short_label: "Documents",
        read_count: r(2496),
        write_count: r(499),
        registry_count: 0,
        total_count: r(2995),
        bytes: r(9600000),
        is_sensitive: false,
        sensitive_reason: null,
        is_out_of_scope: true,
        out_of_scope_reason: "Out-of-scope access to personal folder (documents)",
      },
      {
        dir_path: `C:\\ProgramData\\${s.name.replace(".exe", "")}`,
        short_label: "ProgramData",
        read_count: r(1480),
        write_count: r(320),
        registry_count: r(446),
        total_count: r(2246),
        bytes: r(4200000),
        is_sensitive: false,
        sensitive_reason: null,
        is_out_of_scope: false,
        out_of_scope_reason: null,
      },
      {
        dir_path: "C:\\Users\\App\\.ssh",
        short_label: "SSH / Credentials",
        read_count: r(1120),
        write_count: r(128),
        registry_count: 0,
        total_count: r(1248),
        bytes: r(24800),
        is_sensitive: true,
        sensitive_reason: "SSH key directory",
        is_out_of_scope: true,
        out_of_scope_reason: "Out-of-scope access to another app's data (.ssh)",
      },
      {
        dir_path: "C:\\Users\\App\\AppData\\Local\\Temp",
        short_label: "Temp",
        read_count: r(420),
        write_count: r(329),
        registry_count: 0,
        total_count: r(749),
        bytes: r(1920000),
        is_sensitive: false,
        sensitive_reason: null,
        is_out_of_scope: false,
        out_of_scope_reason: null,
      },
    ],
    op_breakdown: {
      file_read: s.file_reads,
      file_write: s.file_writes,
      registry: s.registry_ops,
      network: s.net_events,
      process: 0,
      total: s.total_events,
    },
    outbound_ips: [
      {
        remote_ip: "104.18.24.19",
        remote_port: 443,
        protocol: "TCP",
        domain: "api.cloudsync.example",
        count: r(642),
        bytes: r(4820000),
        is_active: true,
        is_blocked: previewBlockedIps.has(`${s.app_key}|104.18.24.19`),
        last_seen: nowSec() - 12,
        scope: "public",
      },
      {
        remote_ip: "52.94.236.248",
        remote_port: 443,
        protocol: "TCP",
        domain: "s3-sync.example",
        count: r(318),
        bytes: r(19200000),
        is_active: true,
        is_blocked: previewBlockedIps.has(`${s.app_key}|52.94.236.248`),
        last_seen: nowSec() - 40,
        scope: "public",
      },
      {
        remote_ip: "185.199.108.153",
        remote_port: 443,
        protocol: "TCP",
        domain: "telemetry.example",
        count: r(184),
        bytes: r(124000),
        is_active: false,
        is_blocked: previewBlockedIps.has(`${s.app_key}|185.199.108.153`),
        last_seen: nowSec() - 180,
        scope: "public",
      },
      {
        remote_ip: "172.217.160.110",
        remote_port: 443,
        protocol: "TCP",
        domain: null,
        count: r(46),
        bytes: r(38000),
        is_active: true,
        is_blocked: previewBlockedIps.has(`${s.app_key}|172.217.160.110`),
        last_seen: nowSec() - 260,
        scope: "public",
      },
    ],
    recent_events: [
      {
        id: 1,
        ts: nowSec() - 5,
        ts_ms: Date.now() - 5123,
        pid: s.pids[0] ?? 4812,
        exe_path: s.exe_path,
        op_type: "file_read",
        target: "C:\\Users\\App\\.ssh\\config",
        detail: "File read · SSH key directory",
        is_sensitive: true,
        rule_code: "credential_access",
      },
      {
        id: 2,
        ts: nowSec() - 14,
        ts_ms: Date.now() - 14284,
        pid: s.pids[0] ?? 4812,
        exe_path: s.exe_path,
        op_type: "network",
        target: "104.18.24.19:443",
        detail: "TCP → api.cloudsync.example",
        is_sensitive: false,
        rule_code: null,
      },
      {
        id: 3,
        ts: nowSec() - 29,
        ts_ms: Date.now() - 29640,
        pid: s.pids[0] ?? 4812,
        exe_path: s.exe_path,
        op_type: "file_write",
        target: `C:\\Users\\App\\AppData\\Roaming\\${s.name.replace(".exe", "")}\\sync.db`,
        detail: "File write",
        is_sensitive: false,
        rule_code: null,
      },
      {
        id: 4,
        ts: nowSec() - 48,
        ts_ms: Date.now() - 48102,
        pid: s.pids[0] ?? 4812,
        exe_path: s.exe_path,
        op_type: "registry",
        target: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        detail: "Registry read · Startup Run registry key",
        is_sensitive: true,
        rule_code: "startup_registry_write",
      },
    ],
    permission_invocations: [
      {
        id: 101,
        app_key: s.app_key,
        exe_path: s.exe_path,
        category: "privacy",
        permission_name: "broadFileSystemAccess",
        target: "Broad File System Access",
        started_at_ms: Date.now() - 3600_120,
        ended_at_ms: Date.now() - 3500_005,
        duration_ms: 100_115,
        status: "completed",
        severity: "info",
        detail: "Accessed Broad File System Access",
      },
      {
        id: 102,
        app_key: s.app_key,
        exe_path: s.exe_path,
        category: "boundary",
        permission_name: "cross_app_data_access",
        target: "C:\\Users\\App\\.ssh\\config",
        started_at_ms: Date.now() - 5123,
        ended_at_ms: Date.now() - 5123,
        duration_ms: 0,
        status: "recorded",
        severity: "high",
        detail: "Out-of-scope access to another app's data (.ssh)",
      },
    ],
    anomalies: s.app_key === "wechat" || s.app_key === "cloudsync"
      ? [
          {
            rule_code: "installed_apps_scan",
            severity: "warn",
            sample_target: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            hit_count: 3,
            first_seen: nowSec() - 900,
            last_seen: nowSec() - 40,
          },
          {
            rule_code: "credential_access",
            severity: "high",
            sample_target: "C:\\Users\\App\\.ssh\\config",
            hit_count: 2,
            first_seen: nowSec() - 300,
            last_seen: nowSec() - 15,
          },
        ]
      : [],
    scope_policy: {
      auto_allowed_roots: [
        `C:\\Users\\App\\AppData\\Roaming\\${s.name.replace(".exe", "")}`,
        `C:\\Users\\App\\AppData\\Local\\${s.name.replace(".exe", "")}`,
      ],
      user_allowed_roots: [],
    },
    permissions: {
      app_key: s.app_key,
      net_blocked: s.is_net_blocked,
      net_rule_id: s.is_net_blocked ? `fw_app_${s.app_key}` : null,
      blocked_ips: Array.from(previewBlockedIps)
        .filter((k) => k.startsWith(`${s.app_key}|`))
        .map((k) => k.split("|")[1]),
      startup_entries: startup,
      privacy_capabilities: [
        { capability: "webcam", label: "Camera", global_allowed: true, last_used_start: null, last_used_stop: null, last_used_start_ms: null, last_used_stop_ms: null, in_use: false, settings_uri: "ms-settings:privacy-webcam", can_toggle: true },
        { capability: "microphone", label: "Microphone", global_allowed: true, last_used_start: null, last_used_stop: null, last_used_start_ms: null, last_used_stop_ms: null, in_use: false, settings_uri: "ms-settings:privacy-microphone", can_toggle: true },
        { capability: "location", label: "Location", global_allowed: false, last_used_start: null, last_used_stop: null, last_used_start_ms: null, last_used_stop_ms: null, in_use: false, settings_uri: "ms-settings:privacy-location", can_toggle: true },
        { capability: "broadFileSystemAccess", label: "Broad File System Access", global_allowed: true, last_used_start: nowSec() - 3600, last_used_stop: nowSec() - 3500, last_used_start_ms: Date.now() - 3600_120, last_used_stop_ms: Date.now() - 3500_005, in_use: false, settings_uri: "ms-settings:privacy-broadfilesystemaccess", can_toggle: true },
      ],
      services: [],
      is_elevated: s.is_elevated_proc,
      integrity_level: s.integrity_level,
      privileges: s.is_elevated_proc ? ["SeDebugPrivilege", "SeBackupPrivilege"] : [],
      is_suspended: s.is_suspended,
      active_pids: s.pids,
      components: s.components,
      is_protected: false,
      net_warnings: [],
    },
  };
}

export const api = {
  async getSystemStatus(): Promise<SystemStatus> {
    if (isTauriRuntime) return invoke("get_system_status");
    return {
      is_elevated: true,
      etw_active: true,
      etw_error: null,
      is_paused: previewPaused,
      active_rule_count: previewRules.filter((r) => r.active).length,
      db_size_bytes: 2_457_600,
      monitored_app_count: previewApps.length,
      uptime_secs: 420,
    };
  },

  async listApps(hours: number, includeSystem: boolean): Promise<AppSummary[]> {
    if (isTauriRuntime) return invoke("list_apps", { hours, includeSystem });
    return [...previewApps]
      .filter((a) => includeSystem || !a.is_system)
      .sort((a, b) => Number(b.pinned) - Number(a.pinned) || b.total_events - a.total_events);
  },

  async getAppDetail(appKey: string, hours: number): Promise<AppDetail> {
    if (isTauriRuntime) return invoke("get_app_detail", { appKey, hours });
    return makePreviewDetail(appKey);
  },

  async setAppPinned(appKey: string, pinned: boolean): Promise<void> {
    if (isTauriRuntime) return invoke("set_app_pinned", { appKey, pinned });
    const target = previewApps.find((a) => a.app_key === appKey);
    if (target) target.pinned = pinned;
  },

  async setMonitoringPaused(paused: boolean): Promise<boolean> {
    if (isTauriRuntime) return invoke("set_monitoring_paused", { paused });
    previewPaused = paused;
    return paused;
  },

  async clearMonitoringHistory(): Promise<void> {
    if (isTauriRuntime) return invoke("clear_monitoring_history");
  },

  async setAppNetworkBlocked(appKey: string, blocked: boolean): Promise<boolean> {
    if (isTauriRuntime) return invoke("set_app_network_blocked", { appKey, blocked });
    const target = previewApps.find((a) => a.app_key === appKey);
    if (target) target.is_net_blocked = blocked;
    const rid = `fw_app_${appKey}`;
    const existing = previewRules.find((r) => r.id === rid);
    if (blocked) {
      if (existing) existing.active = true;
      else if (target) {
        previewRules.unshift({
          id: rid,
          app_key: appKey,
          app_name: target.name,
          exe_path: target.exe_path,
          rule_type: "firewall_app",
          target: target.exe_path,
          rule_name: `KeepEye_BlockApp_${appKey}`,
          original_value: "allow",
          active: true,
          created_at: nowSec(),
        });
      }
    } else if (existing) {
      existing.active = false;
    }
    return blocked;
  },

  async setIpBlocked(appKey: string, remoteIp: string, blocked: boolean): Promise<boolean> {
    if (isTauriRuntime) return invoke("set_ip_blocked", { appKey, remoteIp, blocked });
    const key = `${appKey}|${remoteIp}`;
    const rid = `fw_ip_${appKey}_${remoteIp}`;
    if (blocked) {
      previewBlockedIps.add(key);
      if (!previewRules.find((r) => r.id === rid)) {
        previewRules.unshift({
          id: rid,
          app_key: appKey,
          app_name: previewApps.find((a) => a.app_key === appKey)?.name ?? appKey,
          exe_path: "",
          rule_type: "firewall_ip",
          target: remoteIp,
          rule_name: `KeepEye_BlockIP_${remoteIp}`,
          original_value: "allow",
          active: true,
          created_at: nowSec(),
        });
      } else {
        const r = previewRules.find((x) => x.id === rid)!;
        r.active = true;
      }
    } else {
      previewBlockedIps.delete(key);
      const r = previewRules.find((x) => x.id === rid || (x.app_key === appKey && x.target === remoteIp));
      if (r) r.active = false;
    }
    return blocked;
  },

  async toggleStartupEntry(appKey: string, entry: StartupEntry, enable: boolean): Promise<void> {
    if (isTauriRuntime) return invoke("toggle_startup_entry", { appKey, entry, enable });
    if (enable) previewStartupDisabled.delete(entry.id);
    else previewStartupDisabled.add(entry.id);
  },

  async togglePrivacyCapability(capability: string, allow: boolean): Promise<void> {
    if (isTauriRuntime) return invoke("toggle_privacy_capability", { capability, allow });
  },

  async openPrivacySettings(uri: string): Promise<void> {
    if (isTauriRuntime) return invoke("open_privacy_settings", { uri });
  },

  async suspendOrResumeApp(appKey: string, suspend: boolean): Promise<boolean> {
    if (isTauriRuntime) return invoke("suspend_or_resume_app", { appKey, suspend });
    const target = previewApps.find((a) => a.app_key === appKey);
    if (target) target.is_suspended = suspend;
    return suspend;
  },

  async terminateApp(appKey: string): Promise<number> {
    if (isTauriRuntime) return invoke("terminate_app", { appKey });
    return 1;
  },

  async listAuditRules(activeOnly: boolean): Promise<AuditRule[]> {
    if (isTauriRuntime) return invoke("list_audit_rules", { activeOnly });
    return previewRules.filter((r) => !activeOnly || r.active);
  },

  async restoreAuditRule(ruleId: string): Promise<void> {
    if (isTauriRuntime) return invoke("restore_audit_rule", { ruleId });
    const r = previewRules.find((x) => x.id === ruleId);
    if (r) {
      r.active = false;
      if (r.rule_type === "firewall_app") {
        const a = previewApps.find((x) => x.app_key === r.app_key);
        if (a) a.is_net_blocked = false;
      } else if (r.rule_type === "firewall_ip") {
        previewBlockedIps.delete(`${r.app_key}|${r.target}`);
      }
    }
  },

  async restoreAllAuditRules(): Promise<number> {
    if (isTauriRuntime) return invoke("restore_all_audit_rules");
    let count = 0;
    for (const r of previewRules) {
      if (r.active) {
        r.active = false;
        count++;
      }
    }
    previewBlockedIps.clear();
    for (const a of previewApps) a.is_net_blocked = false;
    return count;
  },

  async relaunchAsAdmin(): Promise<void> {
    if (isTauriRuntime) return invoke("relaunch_as_admin");
  },

  async getAppSettings(): Promise<AppSettings> {
    if (isTauriRuntime) return invoke("get_app_settings");
    return { close_behavior: previewCloseBehavior };
  },

  async setCloseBehavior(behavior: CloseBehavior): Promise<AppSettings> {
    if (isTauriRuntime) return invoke("set_close_behavior", { behavior });
    previewCloseBehavior = behavior;
    return { close_behavior: behavior };
  },

  async performCloseAction(action: "tray" | "exit", remember: boolean): Promise<void> {
    if (isTauriRuntime) return invoke("perform_close_action", { action, remember });
    if (remember) previewCloseBehavior = action;
  },

  async markFrontendReady(): Promise<void> {
    if (isTauriRuntime) return invoke("mark_frontend_ready");
  },

  async setTrayLabels(show: string, toggle: string, quit: string): Promise<void> {
    if (isTauriRuntime) return invoke("set_tray_labels", { show, toggle, quit });
  },

  async getPermissionInvocations(appKey: string, hours = 24, limit = 200): Promise<PermissionInvocation[]> {
    if (isTauriRuntime) return invoke("get_permission_invocations", { appKey, hours, limit });
    return [];
  },

  async addAppAllowedScope(appKey: string, dirPrefix: string): Promise<string[]> {
    if (isTauriRuntime) return invoke("add_app_allowed_scope", { appKey, dirPrefix });
    return [dirPrefix];
  },

  async removeAppAllowedScope(appKey: string, dirPrefix: string): Promise<string[]> {
    if (isTauriRuntime) return invoke("remove_app_allowed_scope", { appKey, dirPrefix });
    return [];
  },
};
