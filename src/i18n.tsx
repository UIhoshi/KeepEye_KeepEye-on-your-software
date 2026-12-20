import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

export type LangCode = "zh-CN" | "zh-TW" | "en" | "ja" | "ko" | "de" | "fr" | "es";
export type LangPref = "auto" | LangCode;

export const LANGUAGE_OPTIONS: { code: LangCode; label: string; shortLabel: string }[] = [
  { code: "en", label: "English", shortLabel: "EN" },
  { code: "zh-CN", label: "简体中文", shortLabel: "简中" },
  { code: "zh-TW", label: "繁體中文", shortLabel: "繁中" },
  { code: "ja", label: "日本語", shortLabel: "日本語" },
  { code: "ko", label: "한국어", shortLabel: "한국어" },
  { code: "de", label: "Deutsch", shortLabel: "DE" },
  { code: "fr", label: "Français", shortLabel: "FR" },
  { code: "es", label: "Español", shortLabel: "ES" },
];

export interface Messages {
  brandTitle: string;
  modeEtw: string;
  modeReadonly: string;
  tabOverview: string;
  tabPaths: string;
  tabEvents: string;
  tabNetwork: string;
  tabPermissions: string;
  hour1: string;
  hour24: string;
  day7: string;
  pause: string;
  resume: string;
  themeToggle: string;
  settings: string;
  auditTitle: string;
  searchPlaceholder: string;
  pinnedSection: string;
  allAppsSection: string;
  waitingApps: string;
  noMatchApps: string;
  appCount: string;
  showSys: string;
  hideSys: string;
  eventsUnit: string;
  componentsUnit: string;
  processesUnit: string;
  blocked: string;
  suspended: string;
  pin: string;
  pinned: string;
  blockNet: string;
  suspendProc: string;
  resumeProc: string;
  treemapTitle: string;
  treemapModeTable: string;
  treemapModeChart: string;
  treemapHintEtw: string;
  treemapHintBasic: string;
  donutTitle: string;
  donutByOps: string;
  donutByNet: string;
  fileRead: string;
  fileWrite: string;
  registry: string;
  network: string;
  process: string;
  outboundTitle: string;
  targetsUnit: string;
  colIpPort: string;
  colDomain: string;
  colBytes: string;
  colCount: string;
  colStatusBlock: string;
  unresolvedDomain: string;
  permTitle: string;
  restoreAll: string;
  permNetwork: string;
  permStartup: string;
  permPrivacy: string;
  permToken: string;
  manage: string;
  terminate: string;
  cancel: string;
  confirmTerminate: string;
  settingsTitle: string;
  settingsLang: string;
  langAuto: string;
  settingsClose: string;
  closeAsk: string;
  closeTray: string;
  closeExit: string;
  settingsTheme: string;
  themeSystem: string;
  themeLight: string;
  themeDark: string;
  close: string;
  closePromptTitle: string;
  closePromptDesc: string;
  closePromptRemember: string;
  closePromptTray: string;
  closePromptExit: string;
  anomalyBannerTitle: string;
  anomalyViewEvents: string;
  anomalyHitTimes: string;
  servicesTitle: string;
  servicesEmpty: string;
  kernelDriver: string;
  backgroundService: string;
  clearHistory: string;
  restore: string;
  rulesActive: string;
  onlySensitive: string;
  invocationsTitle: string;
  invocationsEmpty: string;
  inUse: string;
  completed: string;
  recorded: string;
  viewDetail: string;
  detailTitle: string;
  filterAll: string;
  filterFile: string;
  filterRegistry: string;
  filterNetwork: string;
  filterProcess: string;
  outOfScopeTag: string;
  scopePolicyTitle: string;
  scopeAutoLabel: string;
  scopeUserLabel: string;
  scopeAddPlaceholder: string;
  scopeAddBtn: string;
  allowScopeBtn: string;
  netWarningsTitle: string;
  ruleLabels: Record<string, string>;
}

const zhCN: Messages = {
  brandTitle: "KeepEye",
  modeEtw: "完整监控 · ETW",
  modeReadonly: "基础只读 · 提权",
  tabOverview: "总览视图",
  tabPaths: "读取位置",
  tabEvents: "操作记录",
  tabNetwork: "外联 IP",
  tabPermissions: "权限控制",
  hour1: "1小时",
  hour24: "24小时",
  day7: "7天",
  pause: "暂停监控采集",
  resume: "恢复监控采集",
  themeToggle: "切换浅色或深色主题",
  settings: "设定",
  auditTitle: "可逆规则审计与本地数据",
  searchPlaceholder: "搜索软件或进程...",
  pinnedSection: "聚焦关注",
  allAppsSection: "全部第三方软件",
  waitingApps: "等待采集进程数据...",
  noMatchApps: "无匹配软件",
  appCount: "共 {n} 个软件",
  showSys: "显示系统进程",
  hideSys: "隐藏系统进程",
  eventsUnit: "次",
  componentsUnit: "组件",
  processesUnit: "进程",
  blocked: "已禁网",
  suspended: "已挂起",
  pin: "关注",
  pinned: "已关注",
  blockNet: "禁止联网",
  suspendProc: "挂起进程",
  resumeProc: "恢复进程",
  treemapTitle: "高频读取位置（区块图）",
  treemapModeTable: "表格视图",
  treemapModeChart: "区块图",
  treemapHintEtw: "悬停或聚焦区块可查看完整路径 · 点击进入读取位置详情",
  treemapHintBasic: "基础模式显示已加载组件目录与累计 I/O · 提权开启 ETW 可追踪具体读写文件",
  donutTitle: "操作与外联分布",
  donutByOps: "按操作",
  donutByNet: "按外联",
  fileRead: "文件读取",
  fileWrite: "文件写入",
  registry: "注册表",
  network: "外联通信",
  process: "子进程",
  outboundTitle: "外联 IP 通信",
  targetsUnit: "个目标",
  colIpPort: "IP : 端口",
  colDomain: "本机解析域名",
  colBytes: "流量",
  colCount: "次数",
  colStatusBlock: "状态 / 屏蔽",
  unresolvedDomain: "未解析域名",
  permTitle: "权限盘点与一键禁用",
  restoreAll: "一键还原全部",
  permNetwork: "出站联网权限",
  permStartup: "开机自启 / 计划任务",
  permPrivacy: "Windows 隐私权限",
  permToken: "运行提权与进程控制",
  manage: "管理",
  terminate: "结束",
  cancel: "取消",
  confirmTerminate: "确认结束",
  settingsTitle: "设定",
  settingsLang: "界面语言",
  langAuto: "跟随系统",
  settingsClose: "点击关闭按钮时",
  closeAsk: "每次询问",
  closeTray: "缩小到托盘",
  closeExit: "直接退出",
  settingsTheme: "外观主题",
  themeSystem: "跟随系统",
  themeLight: "浅色",
  themeDark: "深色",
  close: "关闭",
  closePromptTitle: "关闭 KeepEye",
  closePromptDesc: "你希望将窗口缩小到系统托盘继续静默监控，还是直接退出程序？",
  closePromptRemember: "记住我的选择（可在设定中随时更改）",
  closePromptTray: "缩小到托盘",
  closePromptExit: "直接退出",
  anomalyBannerTitle: "检测到越界行为事实",
  anomalyViewEvents: "查看操作记录",
  anomalyHitTimes: "次",
  servicesTitle: "关联后台服务与内核驱动",
  servicesEmpty: "未发现关联的 Windows 服务或内核驱动",
  kernelDriver: "内核驱动",
  backgroundService: "后台服务",
  clearHistory: "清空监控历史",
  restore: "还原",
  rulesActive: "当前生效规则",
  onlySensitive: "仅看敏感操作",
  invocationsTitle: "权限调用逐次记录",
  invocationsEmpty: "暂无精确权限调用记录",
  inUse: "调用中",
  completed: "已结束",
  recorded: "已记录",
  viewDetail: "查看",
  detailTitle: "单次调用详情",
  filterAll: "全部",
  filterFile: "文件",
  filterRegistry: "注册表",
  filterNetwork: "外联",
  filterProcess: "子进程",
  outOfScopeTag: "越区",
  scopePolicyTitle: "软件合法归属区域（越区检测基准）",
  scopeAutoLabel: "自动推导区域",
  scopeUserLabel: "自定义允许区域",
  scopeAddPlaceholder: "输入绝对目录路径，例如 D:\\Projects",
  scopeAddBtn: "添加",
  allowScopeBtn: "将所在目录加入合法区域",
  netWarningsTitle: "禁网生效环境提醒",
  ruleLabels: {
    installed_apps_scan: "扫描已安装软件列表",
    hardware_fingerprint: "读取硬件/系统唯一指纹",
    browser_data_access: "跨界读取浏览器数据/Cookie",
    credential_access: "访问密钥或凭据目录",
    startup_registry_write: "写入开机自启注册表",
    recon_child_process: "拉起系统侦察命令",
    telemetry_domain: "连接遥测/埋点域名",
    cross_app_data_access: "越区访问其他软件数据目录",
    user_personal_area_access: "越区访问个人文件/配置目录",
    out_of_scope_drive_access: "跨盘符访问非归属区域",
  },
};

const zhTW: Messages = {
  ...zhCN,
  brandTitle: "KeepEye",
  modeEtw: "完整監控 · ETW",
  modeReadonly: "基礎唯讀 · 提權",
  tabOverview: "總覽檢視",
  tabPaths: "讀取位置",
  tabEvents: "操作記錄",
  tabNetwork: "外連 IP",
  tabPermissions: "權限控制",
  hour1: "1小時",
  hour24: "24小時",
  day7: "7天",
  pause: "暫停監控採集",
  resume: "恢復監控採集",
  themeToggle: "切換淺色或深色主題",
  settings: "設定",
  auditTitle: "可逆規則稽核與本機資料",
  searchPlaceholder: "搜尋軟體或行程...",
  pinnedSection: "聚焦關注",
  allAppsSection: "全部第三方軟體",
  waitingApps: "等待採集行程資料...",
  noMatchApps: "無符合軟體",
  appCount: "共 {n} 個軟體",
  showSys: "顯示系統行程",
  hideSys: "隱藏系統行程",
  componentsUnit: "元件",
  processesUnit: "行程",
  blocked: "已禁網",
  suspended: "已暫停",
  pin: "關注",
  pinned: "已關注",
  blockNet: "禁止聯網",
  suspendProc: "暫停行程",
  resumeProc: "恢復行程",
  treemapTitle: "高頻讀取位置（區塊圖）",
  treemapModeTable: "表格檢視",
  treemapModeChart: "區塊圖",
  treemapHintEtw: "懸停或聚焦區塊可檢視完整路徑 · 點擊進入讀取位置詳情",
  treemapHintBasic: "基礎模式顯示已載入元件目錄與累計 I/O · 提權開啟 ETW 可追蹤具體讀寫檔案",
  donutTitle: "操作與外連分佈",
  donutByOps: "按操作",
  donutByNet: "按外連",
  fileRead: "檔案讀取",
  fileWrite: "檔案寫入",
  registry: "登錄檔",
  network: "外連通訊",
  process: "子行程",
  outboundTitle: "外連 IP 通訊",
  targetsUnit: "個目標",
  colDomain: "本機解析網域",
  colBytes: "流量",
  colCount: "次數",
  colStatusBlock: "狀態 / 封鎖",
  unresolvedDomain: "未解析網域",
  permTitle: "權限盤點與一鍵停用",
  restoreAll: "一鍵還原全部",
  permNetwork: "出站聯網權限",
  permStartup: "開機自啟 / 排程工作",
  permPrivacy: "Windows 隱私權限",
  permToken: "執行提權與行程控制",
  manage: "管理",
  terminate: "結束",
  cancel: "取消",
  confirmTerminate: "確認結束",
  settingsTitle: "設定",
  settingsLang: "介面語言",
  langAuto: "跟隨系統",
  settingsClose: "點擊關閉按鈕時",
  closeAsk: "每次詢問",
  closeTray: "縮小到系統匣",
  closeExit: "直接結束",
  settingsTheme: "外觀主題",
  themeSystem: "跟隨系統",
  themeLight: "淺色",
  themeDark: "深色",
  close: "關閉",
  closePromptTitle: "關閉 KeepEye",
  closePromptDesc: "您希望將視窗縮小到系統匣繼續背景監控，還是直接結束程式？",
  closePromptRemember: "記住我的選擇（可在設定中隨時變更）",
  closePromptTray: "縮小到系統匣",
  closePromptExit: "直接結束",
  anomalyBannerTitle: "偵測到越界行為事實",
  anomalyViewEvents: "檢視操作記錄",
  servicesTitle: "關聯背景服務與核心驅動",
  servicesEmpty: "未發現關聯的 Windows 服務或核心驅動",
  kernelDriver: "核心驅動",
  backgroundService: "背景服務",
  clearHistory: "清空監控歷史",
  restore: "還原",
  rulesActive: "目前生效規則",
  onlySensitive: "僅看敏感操作",
  invocationsTitle: "權限呼叫逐次記錄",
  invocationsEmpty: "暫無精確權限呼叫記錄",
  inUse: "呼叫中",
  completed: "已結束",
  recorded: "已記錄",
  viewDetail: "檢視",
  detailTitle: "單次呼叫詳情",
  filterAll: "全部",
  filterFile: "檔案",
  filterRegistry: "登錄檔",
  filterNetwork: "外連",
  filterProcess: "子行程",
  outOfScopeTag: "越區",
  scopePolicyTitle: "軟體合法歸屬區域（越區偵測基準）",
  scopeAutoLabel: "自動推導區域",
  scopeUserLabel: "自訂允許區域",
  scopeAddPlaceholder: "輸入絕對目錄路徑，例如 D:\\Projects",
  scopeAddBtn: "新增",
  allowScopeBtn: "將所在目錄加入合法區域",
  netWarningsTitle: "禁網生效環境提醒",
  ruleLabels: {
    installed_apps_scan: "掃描已安裝軟體清單",
    hardware_fingerprint: "讀取硬體/系統唯一指紋",
    browser_data_access: "跨界讀取瀏覽器資料/Cookie",
    credential_access: "存取金鑰或憑證目錄",
    startup_registry_write: "寫入開機自啟登錄檔",
    recon_child_process: "啟動系統偵察命令",
    telemetry_domain: "連線遙測/埋點網域",
    cross_app_data_access: "越區存取其他軟體資料目錄",
    user_personal_area_access: "越區存取個人檔案/設定目錄",
    out_of_scope_drive_access: "跨磁碟存取非歸屬區域",
  },
};

const en: Messages = {
  brandTitle: "KeepEye",
  modeEtw: "Full · ETW",
  modeReadonly: "Basic · Elevate",
  tabOverview: "Overview",
  tabPaths: "Paths",
  tabEvents: "Events",
  tabNetwork: "Outbound IPs",
  tabPermissions: "Permissions",
  hour1: "1h",
  hour24: "24h",
  day7: "7d",
  pause: "Pause monitoring",
  resume: "Resume monitoring",
  themeToggle: "Toggle light or dark theme",
  settings: "Settings",
  auditTitle: "Reversible Rules & Local Data",
  searchPlaceholder: "Search apps or processes...",
  pinnedSection: "Pinned",
  allAppsSection: "Third-Party Apps",
  waitingApps: "Scanning running processes...",
  noMatchApps: "No matching apps",
  appCount: "{n} apps",
  showSys: "Show system",
  hideSys: "Hide system",
  eventsUnit: "events",
  componentsUnit: "components",
  processesUnit: "procs",
  blocked: "Blocked",
  suspended: "Suspended",
  pin: "Pin",
  pinned: "Pinned",
  blockNet: "Block network",
  suspendProc: "Suspend",
  resumeProc: "Resume",
  treemapTitle: "Frequent Locations (Treemap)",
  treemapModeTable: "Table view",
  treemapModeChart: "Treemap",
  treemapHintEtw: "Hover or focus a block to inspect path · Click for details",
  treemapHintBasic: "Basic mode shows loaded module folders & cumulative I/O · Elevate for live ETW paths",
  donutTitle: "Activity & Network Mix",
  donutByOps: "By ops",
  donutByNet: "By target",
  fileRead: "File reads",
  fileWrite: "File writes",
  registry: "Registry",
  network: "Network",
  process: "Child procs",
  outboundTitle: "Outbound IP Connections",
  targetsUnit: "targets",
  colIpPort: "IP : Port",
  colDomain: "Local DNS Domain",
  colBytes: "Traffic",
  colCount: "Count",
  colStatusBlock: "Status / Block",
  unresolvedDomain: "Unresolved",
  permTitle: "Permissions & Controls",
  restoreAll: "Restore all",
  permNetwork: "Outbound Network",
  permStartup: "Startup / Scheduled Tasks",
  permPrivacy: "Windows Privacy",
  permToken: "Elevation & Process",
  manage: "Manage",
  terminate: "End",
  cancel: "Cancel",
  confirmTerminate: "End Process",
  settingsTitle: "Settings",
  settingsLang: "Language",
  langAuto: "Auto (System)",
  settingsClose: "When closing window",
  closeAsk: "Always ask",
  closeTray: "Minimize to tray",
  closeExit: "Exit app",
  settingsTheme: "Appearance",
  themeSystem: "System",
  themeLight: "Light",
  themeDark: "Dark",
  close: "Close",
  closePromptTitle: "Close KeepEye",
  closePromptDesc: "Minimize to the system tray to keep monitoring silently, or exit immediately?",
  closePromptRemember: "Remember my choice (changeable anytime in Settings)",
  closePromptTray: "Minimize to tray",
  closePromptExit: "Exit",
  anomalyBannerTitle: "Boundary-crossing events detected",
  anomalyViewEvents: "View events",
  anomalyHitTimes: "hits",
  servicesTitle: "Associated Services & Kernel Drivers",
  servicesEmpty: "No associated Windows services or kernel drivers found",
  kernelDriver: "Kernel driver",
  backgroundService: "Service",
  clearHistory: "Clear history",
  restore: "Restore",
  rulesActive: "Active rules",
  onlySensitive: "Sensitive only",
  invocationsTitle: "Per-Invocation Permission History",
  invocationsEmpty: "No exact permission invocations recorded yet",
  inUse: "In use",
  completed: "Ended",
  recorded: "Recorded",
  viewDetail: "Inspect",
  detailTitle: "Invocation Details",
  filterAll: "All",
  filterFile: "Files",
  filterRegistry: "Registry",
  filterNetwork: "Network",
  filterProcess: "Process",
  outOfScopeTag: "Out of scope",
  scopePolicyTitle: "Allowed Home Scope (Out-of-Scope Baseline)",
  scopeAutoLabel: "Auto-inferred roots",
  scopeUserLabel: "Custom allowed roots",
  scopeAddPlaceholder: "Absolute path, e.g. D:\\Projects",
  scopeAddBtn: "Add",
  allowScopeBtn: "Trust parent directory",
  netWarningsTitle: "Firewall Enforcement Notice",
  ruleLabels: {
    installed_apps_scan: "Scanned installed software list",
    hardware_fingerprint: "Read hardware/system fingerprint",
    browser_data_access: "Cross-app browser data/cookie access",
    credential_access: "Accessed keys or credential store",
    startup_registry_write: "Modified startup Run registry",
    recon_child_process: "Spawned system recon command",
    telemetry_domain: "Contacted telemetry domain",
    cross_app_data_access: "Out-of-scope access to another app's data",
    user_personal_area_access: "Out-of-scope access to personal area",
    out_of_scope_drive_access: "Out-of-scope cross-drive access",
  },
};

const ja: Messages = {
  ...en,
  brandTitle: "KeepEye",
  modeEtw: "完全監視 · ETW",
  modeReadonly: "基本読取 · 昇格",
  tabOverview: "概要",
  tabPaths: "参照パス",
  tabEvents: "操作履歴",
  tabNetwork: "外部 IP",
  tabPermissions: "権限管理",
  hour1: "1時間",
  hour24: "24時間",
  day7: "7日間",
  settings: "設定",
  searchPlaceholder: "アプリやプロセスを検索...",
  pinnedSection: "注目リスト",
  allAppsSection: "サードパーティ製アプリ",
  appCount: "{n} 件のアプリ",
  showSys: "システム表示",
  hideSys: "システム非表示",
  blocked: "通信遮断",
  suspended: "一時停止",
  pin: "ピン留め",
  pinned: "注目中",
  blockNet: "通信を遮断",
  suspendProc: "一時停止",
  resumeProc: "再開",
  treemapTitle: "高頻度アクセス位置（ツリーマップ）",
  treemapModeTable: "表ビュー",
  treemapModeChart: "ツリーマップ",
  donutTitle: "操作・通信の分布",
  donutByOps: "操作別",
  donutByNet: "通信先別",
  fileRead: "ファイル読取",
  fileWrite: "ファイル書込",
  registry: "レジストリ",
  network: "外部通信",
  process: "子プロセス",
  outboundTitle: "外部 IP 通信",
  unresolvedDomain: "未解決ドメイン",
  permTitle: "権限とワンクリック制御",
  restoreAll: "すべて復元",
  permNetwork: "送信ネットワーク権限",
  permStartup: "自動起動 / タスク",
  permPrivacy: "Windows プライバシー",
  permToken: "昇格状態・プロセス制御",
  manage: "管理",
  terminate: "終了",
  cancel: "キャンセル",
  confirmTerminate: "強制終了",
  settingsTitle: "設定",
  settingsLang: "表示言語",
  langAuto: "システム自動",
  settingsClose: "閉じるボタンの動作",
  closeAsk: "毎回確認",
  closeTray: "トレイに最小化",
  closeExit: "そのまま終了",
  settingsTheme: "テーマ",
  themeSystem: "システムに従う",
  themeLight: "ライト",
  themeDark: "ダーク",
  close: "閉じる",
  closePromptTitle: "KeepEye を閉じる",
  closePromptDesc: "システムトレイに最小化して監視を続けますか？それとも終了しますか？",
  closePromptRemember: "選択を記憶する（設定でいつでも変更可能）",
  closePromptTray: "トレイに最小化",
  closePromptExit: "終了",
  anomalyBannerTitle: "境界越えの挙動を検出",
  anomalyViewEvents: "操作履歴を見る",
  servicesTitle: "関連サービスとカーネルドライバ",
  kernelDriver: "カーネルドライバ",
  backgroundService: "サービス",
  clearHistory: "履歴を消去",
  restore: "復元",
  onlySensitive: "要注意のみ",
  ruleLabels: {
    installed_apps_scan: "インストール済みアプリ一覧の走査",
    hardware_fingerprint: "ハードウェア識別子の読取",
    browser_data_access: "ブラウザデータ/Cookieへの越境アクセス",
    credential_access: "鍵・認証情報ディレクトリへのアクセス",
    startup_registry_write: "自動起動レジストリへの書込",
    recon_child_process: "偵察コマンドの起動",
    telemetry_domain: "テレメトリ通信先への接続",
    cross_app_data_access: "他アプリのデータ領域への越境アクセス",
    user_personal_area_access: "個人フォルダ・設定領域への越境アクセス",
    out_of_scope_drive_access: "許可外ドライブへの越境アクセス",
  },
};

const ko: Messages = {
  ...en,
  brandTitle: "KeepEye",
  modeEtw: "전체 감시 · ETW",
  modeReadonly: "기본 읽기 · 권한 상승",
  tabOverview: "요약",
  tabPaths: "접근 경로",
  tabEvents: "활동 기록",
  tabNetwork: "외부 IP",
  tabPermissions: "권한 제어",
  hour1: "1시간",
  hour24: "24시간",
  day7: "7일",
  settings: "설정",
  searchPlaceholder: "앱 또는 프로세스 검색...",
  pinnedSection: "고정됨",
  allAppsSection: "타사 앱",
  appCount: "앱 {n}개",
  showSys: "시스템 표시",
  hideSys: "시스템 숨김",
  blocked: "차단됨",
  suspended: "일시 중지",
  pin: "고정",
  pinned: "고정됨",
  blockNet: "네트워크 차단",
  suspendProc: "일시 중지",
  resumeProc: "재개",
  treemapTitle: "자주 읽는 위치 (트리맵)",
  treemapModeTable: "표 보기",
  treemapModeChart: "트리맵",
  donutTitle: "작업 및 통신 분포",
  donutByOps: "작업별",
  donutByNet: "대상별",
  fileRead: "파일 읽기",
  fileWrite: "파일 쓰기",
  registry: "레지스트리",
  network: "외부 통신",
  process: "자식 프로세스",
  outboundTitle: "외부 IP 통신",
  unresolvedDomain: "미확인 도메인",
  permTitle: "권한 점검 및 차단",
  restoreAll: "모두 복원",
  permNetwork: "아웃바운드 네트워크",
  permStartup: "시작 프로그램 / 작업",
  permPrivacy: "Windows 개인정보",
  permToken: "권한 및 프로세스",
  manage: "관리",
  terminate: "종료",
  cancel: "취소",
  confirmTerminate: "프로세스 종료",
  settingsTitle: "설정",
  settingsLang: "언어",
  langAuto: "시스템 자동",
  settingsClose: "창 닫기 동작",
  closeAsk: "매번 묻기",
  closeTray: "트레이로 최소화",
  closeExit: "바로 종료",
  settingsTheme: "테마",
  themeSystem: "시스템",
  themeLight: "라이트",
  themeDark: "다크",
  close: "닫기",
  closePromptTitle: "KeepEye 닫기",
  closePromptDesc: "시스템 트레이로 최소화하여 계속 감시할까요, 아니면 바로 종료할까요?",
  closePromptRemember: "선택 기억 (설정에서 언제든 변경 가능)",
  closePromptTray: "트레이로 최소화",
  closePromptExit: "종료",
  anomalyBannerTitle: "경계 이탈 동작 감지됨",
  anomalyViewEvents: "기록 보기",
  servicesTitle: "관련 서비스 및 커널 드라이버",
  kernelDriver: "커널 드라이버",
  backgroundService: "서비스",
  clearHistory: "기록 지우기",
  restore: "복원",
  onlySensitive: "민감 항목만",
  ruleLabels: {
    installed_apps_scan: "설치된 앱 목록 스캔",
    hardware_fingerprint: "하드웨어 식별자 조회",
    browser_data_access: "브라우저 데이터/쿠키 교차 접근",
    credential_access: "키/자격 증명 폴더 접근",
    startup_registry_write: "시작 레지스트리 수정",
    recon_child_process: "시스템 조회 명령 실행",
    telemetry_domain: "텔레메트리 도메인 통신",
    cross_app_data_access: "다른 앱 데이터 영역 교차 접근",
    user_personal_area_access: "개인 영역/설정 교차 접근",
    out_of_scope_drive_access: "허용되지 않은 드라이브 접근",
  },
};

const de: Messages = {
  ...en,
  modeEtw: "Voll · ETW",
  modeReadonly: "Basis · Admin",
  tabOverview: "Übersicht",
  tabPaths: "Pfade",
  tabEvents: "Ereignisse",
  tabNetwork: "Externe IPs",
  tabPermissions: "Rechte",
  hour1: "1 Std.",
  hour24: "24 Std.",
  day7: "7 Tg.",
  settings: "Einstellungen",
  searchPlaceholder: "App oder Prozess suchen...",
  pinnedSection: "Angeheftet",
  allAppsSection: "Drittanbieter-Apps",
  appCount: "{n} Apps",
  blocked: "Blockiert",
  pin: "Anheften",
  pinned: "Angeheftet",
  blockNet: "Netz blockieren",
  suspendProc: "Pausieren",
  resumeProc: "Fortsetzen",
  treemapTitle: "Häufige Speicherorte (Treemap)",
  treemapModeTable: "Tabelle",
  donutTitle: "Aktivitäts- & Netzverteilung",
  fileRead: "Dateilesen",
  fileWrite: "Dateischreiben",
  registry: "Registrierung",
  network: "Netzwerk",
  outboundTitle: "Ausgehende IP-Verbindungen",
  unresolvedDomain: "Nicht aufgelöst",
  permTitle: "Berechtigungen & Sperren",
  restoreAll: "Alle zurücksetzen",
  manage: "Verwalten",
  terminate: "Beenden",
  cancel: "Abbrechen",
  settingsTitle: "Einstellungen",
  settingsLang: "Sprache",
  langAuto: "Auto (System)",
  settingsClose: "Beim Schließen des Fensters",
  closeAsk: "Immer fragen",
  closeTray: "In Tray minimieren",
  closeExit: "App beenden",
  settingsTheme: "Design",
  themeSystem: "System",
  themeLight: "Hell",
  themeDark: "Dunkel",
  close: "Schließen",
  closePromptTitle: "KeepEye schließen",
  closePromptDesc: "In den Infobereich minimieren oder sofort beenden?",
  closePromptRemember: "Auswahl merken (jederzeit in Einstellungen änderbar)",
  closePromptTray: "In Tray minimieren",
  closePromptExit: "Beenden",
  anomalyBannerTitle: "Grenzüberschreitendes Verhalten erkannt",
  servicesTitle: "Dienste & Kernel-Treiber",
  clearHistory: "Verlauf löschen",
  restore: "Zurücksetzen",
  onlySensitive: "Nur sensibel",
};

const fr: Messages = {
  ...en,
  modeEtw: "Complet · ETW",
  modeReadonly: "Base · Élever",
  tabOverview: "Aperçu",
  tabPaths: "Chemins",
  tabEvents: "Événements",
  tabNetwork: "IP sortantes",
  tabPermissions: "Permissions",
  hour1: "1 h",
  hour24: "24 h",
  day7: "7 j",
  settings: "Paramètres",
  searchPlaceholder: "Rechercher une app...",
  pinnedSection: "Épinglées",
  allAppsSection: "Apps tierces",
  appCount: "{n} apps",
  blocked: "Bloqué",
  pin: "Épingler",
  pinned: "Épinglée",
  blockNet: "Couper réseau",
  suspendProc: "Suspendre",
  resumeProc: "Reprendre",
  treemapTitle: "Emplacements fréquents",
  treemapModeTable: "Tableau",
  donutTitle: "Répartition activité / réseau",
  fileRead: "Lectures",
  fileWrite: "Écritures",
  registry: "Registre",
  network: "Réseau",
  outboundTitle: "Connexions IP sortantes",
  unresolvedDomain: "Non résolu",
  permTitle: "Permissions & contrôles",
  restoreAll: "Tout restaurer",
  manage: "Gérer",
  terminate: "Arrêter",
  cancel: "Annuler",
  settingsTitle: "Paramètres",
  settingsLang: "Langue",
  langAuto: "Auto (Système)",
  settingsClose: "À la fermeture",
  closeAsk: "Toujours demander",
  closeTray: "Réduire dans la zone",
  closeExit: "Quitter",
  settingsTheme: "Apparence",
  themeSystem: "Système",
  themeLight: "Clair",
  themeDark: "Sombre",
  close: "Fermer",
  closePromptTitle: "Fermer KeepEye",
  closePromptDesc: "Réduire dans la zone de notification ou quitter l'application ?",
  closePromptRemember: "Mémoriser mon choix (modifiable dans Paramètres)",
  closePromptTray: "Réduire",
  closePromptExit: "Quitter",
  anomalyBannerTitle: "Comportement hors périmètre détecté",
  servicesTitle: "Services & pilotes noyau",
  clearHistory: "Effacer l'historique",
  restore: "Restaurer",
  onlySensitive: "Sensibles uniquement",
};

const es: Messages = {
  ...en,
  modeEtw: "Completo · ETW",
  modeReadonly: "Básico · Elevar",
  tabOverview: "Resumen",
  tabPaths: "Rutas",
  tabEvents: "Eventos",
  tabNetwork: "IP salientes",
  tabPermissions: "Permisos",
  hour1: "1 h",
  hour24: "24 h",
  day7: "7 d",
  settings: "Ajustes",
  searchPlaceholder: "Buscar app o proceso...",
  pinnedSection: "Fijadas",
  allAppsSection: "Apps de terceros",
  appCount: "{n} apps",
  blocked: "Bloqueado",
  pin: "Fijar",
  pinned: "Fijada",
  blockNet: "Bloquear red",
  suspendProc: "Suspender",
  resumeProc: "Reanudar",
  treemapTitle: "Ubicaciones frecuentes",
  treemapModeTable: "Tabla",
  donutTitle: "Distribución de actividad",
  fileRead: "Lecturas",
  fileWrite: "Escrituras",
  registry: "Registro",
  network: "Red",
  outboundTitle: "Conexiones IP salientes",
  unresolvedDomain: "Sin resolver",
  permTitle: "Permisos y controles",
  restoreAll: "Restaurar todo",
  manage: "Gestionar",
  terminate: "Terminar",
  cancel: "Cancelar",
  settingsTitle: "Ajustes",
  settingsLang: "Idioma",
  langAuto: "Auto (Sistema)",
  settingsClose: "Al cerrar la ventana",
  closeAsk: "Preguntar siempre",
  closeTray: "Minimizar a bandeja",
  closeExit: "Salir",
  settingsTheme: "Apariencia",
  themeSystem: "Sistema",
  themeLight: "Claro",
  themeDark: "Oscuro",
  close: "Cerrar",
  closePromptTitle: "Cerrar KeepEye",
  closePromptDesc: "¿Minimizar a la bandeja del sistema o salir de la aplicación?",
  closePromptRemember: "Recordar mi elección (cambiable en Ajustes)",
  closePromptTray: "Minimizar",
  closePromptExit: "Salir",
  anomalyBannerTitle: "Comportamiento fuera de límites detectado",
  servicesTitle: "Servicios y controladores",
  clearHistory: "Borrar historial",
  restore: "Restaurar",
  onlySensitive: "Solo sensibles",
};

const DICT: Record<LangCode, Messages> = {
  "zh-CN": zhCN,
  "zh-TW": zhTW,
  en,
  ja,
  ko,
  de,
  fr,
  es,
};

function matchLangTag(raw: string): LangCode | null {
  const tag = raw.trim().toLowerCase().replace(/_/g, "-");
  if (!tag) return null;
  if (tag.startsWith("zh")) {
    if (
      tag.includes("hant") ||
      tag.startsWith("zh-tw") ||
      tag.startsWith("zh-hk") ||
      tag.startsWith("zh-mo")
    ) {
      return "zh-TW";
    }
    return "zh-CN";
  }
  if (tag.startsWith("ja")) return "ja";
  if (tag.startsWith("ko")) return "ko";
  if (tag.startsWith("de")) return "de";
  if (tag.startsWith("fr")) return "fr";
  if (tag.startsWith("es")) return "es";
  if (tag.startsWith("en")) return "en";
  return null;
}

export function detectSystemLang(): LangCode {
  if (typeof navigator === "undefined") return "en";
  const candidates: string[] = [];
  if (Array.isArray(navigator.languages)) candidates.push(...navigator.languages);
  if (navigator.language) candidates.push(navigator.language);
  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale;
    if (intlLocale) candidates.push(intlLocale);
  } catch {
    // ignore Intl errors
  }
  for (const tag of candidates) {
    const matched = matchLangTag(tag);
    if (matched) return matched;
  }
  return "en";
}

function readInitialLangPref(): LangPref {
  try {
    const saved = (localStorage.getItem("keepeye-lang") ??
      localStorage.getItem("ql-lang")) as LangPref | null;
    if (saved === "auto" || (saved && saved in DICT)) {
      return saved;
    }
  } catch {
    // ignore storage errors
  }
  return "auto";
}

interface I18nCtx {
  lang: LangCode;
  langPref: LangPref;
  setLang: (code: LangPref) => void;
  setLangPref: (code: LangPref) => void;
  t: Messages;
}

const I18nContext = createContext<I18nCtx>({
  lang: "en",
  langPref: "auto",
  setLang: () => {},
  setLangPref: () => {},
  t: en,
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [langPref, setLangPrefState] = useState<LangPref>(() =>
    typeof window !== "undefined" ? readInitialLangPref() : "auto"
  );
  const [systemLang, setSystemLang] = useState<LangCode>(() =>
    typeof window !== "undefined" ? detectSystemLang() : "en"
  );

  useEffect(() => {
    const onLanguageChange = () => {
      setSystemLang(detectSystemLang());
    };
    window.addEventListener("languagechange", onLanguageChange);
    return () => window.removeEventListener("languagechange", onLanguageChange);
  }, []);

  const lang: LangCode = langPref === "auto" ? systemLang : langPref;

  const setLangPref = (code: LangPref) => {
    setLangPrefState(code);
    try {
      localStorage.setItem("keepeye-lang", code);
      localStorage.removeItem("ql-lang");
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  return (
    <I18nContext.Provider
      value={{ lang, langPref, setLang: setLangPref, setLangPref, t: DICT[lang] }}
    >
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n() {
  return useContext(I18nContext);
}
