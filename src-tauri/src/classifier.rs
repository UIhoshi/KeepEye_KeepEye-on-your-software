use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

const WINDOWS_SYSTEM_NAMES: &[&str] = &[
    "system",
    "[system process]",
    "idle",
    "system idle process",
    "registry",
    "memory compression",
    "svchost.exe",
    "csrss.exe",
    "dwm.exe",
    "lsass.exe",
    "services.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "fontdrvhost.exe",
    "runtimebroker.exe",
    "searchhost.exe",
    "searchindexer.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "ctfmon.exe",
    "conhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "wmiprvse.exe",
    "dllhost.exe",
    "backgroundtaskhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "dashost.exe",
    "wlanext.exe",
    "lsaiso.exe",
    "smartscreen.exe",
    "useroobebroker.exe",
    "applicationframehost.exe",
    "lockapp.exe",
    "wudfhost.exe",
    "systemsettings.exe",
    "widgets.exe",
    "widgetservice.exe",
    "keepeye.exe",
    "keepeye",
    "quietlens.exe",
    "quietlens",
];

const CRITICAL_PROTECTED_NAMES: &[&str] = &[
    "system",
    "idle",
    "system idle process",
    "registry",
    "memory compression",
    "csrss.exe",
    "lsass.exe",
    "smss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "svchost.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "keepeye.exe",
    "keepeye",
    "quietlens.exe",
    "quietlens",
];

const GENERIC_SHELL_PARENTS: &[&str] = &[
    "explorer.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wt.exe",
    "windowsterminal.exe",
    "services.exe",
    "svchost.exe",
    "conhost.exe",
    "wininit.exe",
    "winlogon.exe",
    "sihost.exe",
    "taskhostw.exe",
    "system",
    "idle",
    "system idle process",
];

const GENERIC_PRODUCT_NAMES: &[&str] = &[
    "microsoft® windows® operating system",
    "microsoft windows operating system",
    "windows operating system",
    "electron",
    "chromium",
    "node.js",
    "nodejs",
    "python",
    "java(tm) platform se binary",
    "application",
    "updater",
    "installer",
    "setup",
    "launcher",
    "todo",
    "product name",
    "company",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppIdentity {
    pub app_key: String,
    pub display_name: String,
    pub is_system: bool,
}

fn known_suite_match(lower_name: &str, lower_path: &str, lower_product: &str) -> Option<&'static str> {
    if lower_name.starts_with("wechat")
        || lower_name.starts_with("weixin")
        || lower_path.contains(r"\tencent\wechat\")
        || lower_path.contains(r"\tencent\weixin\")
        || lower_path.contains(r"\xwechat\")
        || lower_product == "wechat"
        || lower_product == "weixin"
        || lower_product == "微信"
    {
        return Some("WeChat");
    }
    if lower_name == "qq.exe"
        || lower_name.starts_with("qqnt")
        || lower_name.starts_with("tim.exe")
        || lower_path.contains(r"\tencent\qq\")
        || lower_path.contains(r"\tencent\qqnt\")
    {
        return Some("QQ");
    }
    if lower_name == "chrome.exe"
        || lower_path.contains(r"\google\chrome\")
        || lower_product == "google chrome"
    {
        return Some("Google Chrome");
    }
    if lower_name == "msedge.exe"
        || lower_path.contains(r"\microsoft\edge\application\")
        || lower_product == "microsoft edge"
    {
        return Some("Microsoft Edge");
    }
    if lower_name == "firefox.exe" || lower_path.contains(r"\mozilla firefox\") {
        return Some("Firefox");
    }
    if lower_name == "steam.exe"
        || lower_name.starts_with("steamwebhelper")
        || lower_name.starts_with("steamservice")
        || lower_path.contains(r"\steam\")
    {
        return Some("Steam");
    }
    if lower_name == "code.exe"
        || lower_path.contains(r"\microsoft vs code\")
        || lower_product == "visual studio code"
    {
        return Some("Visual Studio Code");
    }
    if lower_name.starts_with("dingtalk")
        || lower_path.contains(r"\dingding\")
        || lower_path.contains(r"\dingtalk\")
    {
        return Some("DingTalk");
    }
    if lower_name.starts_with("feishu")
        || lower_name.starts_with("lark")
        || lower_name.contains("larkshell")
        || lower_name.contains("larkwebview")
        || lower_name.contains("larkhelper")
        || lower_name.contains("feishuhelper")
        || lower_path.contains(r"\feishu\")
        || lower_path.contains(r"\lark\")
        || lower_path.contains(r"\larkshell\")
        || lower_path.contains(r"\bytedance\lark\")
        || lower_path.contains(r"\bytedance\feishu\")
    {
        return Some("Feishu");
    }
    if lower_name.starts_with("wps")
        || lower_name.starts_with("ksolaunch")
        || lower_path.contains(r"\kingsoft\wps office\")
    {
        return Some("WPS Office");
    }
    if lower_name.starts_with("baidunetdisk")
        || lower_path.contains(r"\baidu\baidunetdisk\")
    {
        return Some("BaiduNetdisk");
    }
    if lower_name.starts_with("discord") || lower_path.contains(r"\discord\") {
        return Some("Discord");
    }
    if lower_name == "telegram.exe" || lower_path.contains(r"\telegram desktop\") {
        return Some("Telegram");
    }
    if lower_name.starts_with("spotify") || lower_path.contains(r"\spotify\") {
        return Some("Spotify");
    }
    if lower_name.starts_with("notion") || lower_path.contains(r"\programs\notion\") {
        return Some("Notion");
    }
    if lower_name.starts_with("figma") || lower_path.contains(r"\figma\") {
        return Some("Figma");
    }
    if lower_name.starts_with("obsidian") || lower_path.contains(r"\obsidian\") {
        return Some("Obsidian");
    }
    if lower_name == "cursor.exe" || lower_path.contains(r"\programs\cursor\") {
        return Some("Cursor");
    }
    if lower_name == "windsurf.exe" || lower_path.contains(r"\programs\windsurf\") {
        return Some("Windsurf");
    }
    if lower_name.starts_with("antigravity") || lower_path.contains(r"\programs\antigravity\") {
        return Some("Antigravity");
    }
    None
}

fn clean_product_name(raw: &str) -> Option<String> {
    let mut s = raw.trim().replace('\0', "");
    if s.len() < 2 {
        return None;
    }
    // Strip trailing "(64-bit)" / "(32-bit)" / " x64" / version numbers
    for suffix in [" (64-bit)", " (32-bit)", " x64", " x86", " win64"] {
        if s.to_ascii_lowercase().ends_with(suffix) {
            s.truncate(s.len() - suffix.len());
            s = s.trim().to_string();
        }
    }
    // Remove trailing " v1.2.3" style suffix
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() >= 2 {
        let last = parts[parts.len() - 1].trim_start_matches('v');
        if !last.is_empty() && last.chars().all(|c| c.is_ascii_digit() || c == '.') {
            s = parts[..parts.len() - 1].join(" ");
        }
    }
    let low = s.to_ascii_lowercase();
    if s.len() < 2 || GENERIC_PRODUCT_NAMES.iter().any(|&g| g == low) {
        return None;
    }
    Some(s)
}

pub fn install_root_for(exe_path: &str) -> Option<(String, String)> {
    let cleaned = exe_path.trim().replace('/', "\\");
    let parts: Vec<&str> = cleaned.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() < 4 {
        return None;
    }
    let p1 = parts[1].to_ascii_lowercase();
    // Skip generic shared locations where unrelated standalone tools live
    if matches!(p1.as_str(), "windows") {
        return None;
    }
    if p1 == "program files" || p1 == "program files (x86)" {
        let p2 = parts[2].to_ascii_lowercase();
        let skip_vendors = matches!(p2.as_str(), "common files" | "windowsapps" | "internet explorer");
        if skip_vendors {
            return None;
        }
        // Program Files\<Vendor>\<Product>\... vs Program Files\<Product>\...
        let take = if parts.len() >= 5
            && matches!(
                p2.as_str(),
                "google" | "microsoft" | "tencent" | "adobe" | "jetbrains" | "mozilla" | "valve" | "baidu" | "kingsoft" | "bytedance"
            )
        {
            4
        } else {
            3
        };
        let root = parts[..take].join("\\");
        let label = parts[take - 1].to_string();
        return Some((root.to_ascii_lowercase(), label));
    }
    if p1 == "programdata" && parts.len() >= 4 {
        let p2 = parts[2].to_ascii_lowercase();
        if matches!(p2.as_str(), "microsoft" | "package cache") {
            return None;
        }
        let root = parts[..3].join("\\");
        return Some((root.to_ascii_lowercase(), parts[2].to_string()));
    }
    if p1 == "users" && parts.len() >= 6 && parts[3].eq_ignore_ascii_case("appdata") {
        let kind = parts[4].to_ascii_lowercase();
        let p5 = parts[5].to_ascii_lowercase();
        if kind == "local" && p5 == "programs" && parts.len() >= 8 {
            let root = parts[..7].join("\\");
            return Some((root.to_ascii_lowercase(), parts[6].to_string()));
        }
        if kind == "local"
            && (p5.starts_with("lark") || p5.starts_with("feishu"))
            && parts.len() >= 7
        {
            let root = parts[..6].join("\\");
            return Some((root.to_ascii_lowercase(), parts[5].to_string()));
        }
        if matches!(kind.as_str(), "local" | "roaming")
            && !matches!(p5.as_str(), "temp" | "microsoft" | "packages" | "programs")
            && parts.len() >= 7
        {
            let root = parts[..6].join("\\");
            return Some((root.to_ascii_lowercase(), parts[5].to_string()));
        }
    }
    None
}

pub fn app_key_for_seed(seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    hex::encode(&digest[..8])
}

pub fn resolve_app_identity(
    name: &str,
    exe_path: &str,
    product_name: Option<&str>,
    _company_name: Option<&str>,
) -> AppIdentity {
    let is_system = is_windows_system_process(name, exe_path);
    let lower_name = name.trim().to_ascii_lowercase();
    let lower_path = exe_path.trim().to_ascii_lowercase().replace('/', "\\");
    let cleaned_prod = product_name.and_then(clean_product_name);
    let lower_prod = cleaned_prod
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();

    // System processes keep their own clean executable identity so they don't collapse together
    if is_system {
        let seed = if !lower_path.is_empty() {
            lower_path
        } else {
            format!("sys:{}", lower_name)
        };
        return AppIdentity {
            app_key: app_key_for_seed(&seed),
            display_name: name.trim().to_string(),
            is_system: true,
        };
    }

    // Tier 1: Known multi-process software suites (e.g. WeChat, Chrome, VS Code)
    if let Some(suite_name) = known_suite_match(&lower_name, &lower_path, &lower_prod) {
        return AppIdentity {
            app_key: app_key_for_seed(&format!("suite:known:{}", suite_name.to_ascii_lowercase())),
            display_name: suite_name.to_string(),
            is_system: false,
        };
    }

    // Tier 2: Clean PE ProductName from Windows Version Info
    if let Some(prod) = cleaned_prod {
        return AppIdentity {
            app_key: app_key_for_seed(&format!("suite:pe:{}", prod.to_ascii_lowercase())),
            display_name: prod,
            is_system: false,
        };
    }

    // Tier 3: Shared install root directory
    if let Some((root_key, root_label)) = install_root_for(exe_path) {
        return AppIdentity {
            app_key: app_key_for_seed(&format!("suite:dir:{}", root_key)),
            display_name: root_label,
            is_system: false,
        };
    }

    // Tier 4: Standalone executable fallback
    let seed = if !lower_path.is_empty() {
        lower_path
    } else {
        format!("name:{}", lower_name)
    };
    AppIdentity {
        app_key: app_key_for_seed(&seed),
        display_name: name.trim().to_string(),
        is_system: false,
    }
}

pub fn is_generic_shell_parent(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    GENERIC_SHELL_PARENTS.iter().any(|&p| p == lower)
}

pub fn is_helper_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "helper",
        "worker",
        "plugin",
        "renderer",
        "ocr",
        "player",
        "utility",
        "crashpad",
        "crashhandler",
        "updater",
        "update",
        "webview",
        "appex",
        "subproc",
        "service",
        "daemon",
        "agent",
        "broker",
        "cef",
        "gpu",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
}

pub fn pick_primary_exe(display_name: &str, current: &str, candidate: &str) -> String {
    if current.trim().is_empty() {
        return candidate.to_string();
    }
    if candidate.trim().is_empty() {
        return current.to_string();
    }
    let norm = |s: &str| {
        s.to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect::<String>()
    };
    let stem = |p: &str| {
        Path::new(p)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string()
    };
    let d = norm(display_name);
    let cur_exact = norm(&stem(current)) == d;
    let cand_exact = norm(&stem(candidate)) == d;
    if cand_exact && !cur_exact {
        return candidate.to_string();
    }
    if cur_exact && !cand_exact {
        return current.to_string();
    }
    let cur_helper = is_helper_process_name(&stem(current));
    let cand_helper = is_helper_process_name(&stem(candidate));
    if cur_helper && !cand_helper {
        return candidate.to_string();
    }
    if cand_helper && !cur_helper {
        return current.to_string();
    }
    if candidate.len() < current.len() {
        candidate.to_string()
    } else {
        current.to_string()
    }
}

pub fn deterministic_rule_name(prefix: &str, seed: &str) -> String {
    let digest = Sha256::digest(seed.as_bytes());
    format!("KeepEye_{}_{}", prefix, hex::encode(&digest[..6]))
}

pub fn is_windows_system_process(name: &str, exe_path: &str) -> bool {
    let lower_name = name.trim().to_ascii_lowercase();
    if WINDOWS_SYSTEM_NAMES.iter().any(|&n| n == lower_name) {
        return true;
    }
    let lower_path = exe_path.trim().to_ascii_lowercase().replace('/', "\\");
    if lower_path.is_empty() {
        return lower_name == "system" || lower_name == "registry";
    }
    if lower_path.contains("\\windows\\system32\\")
        || lower_path.contains("\\windows\\syswow64\\")
        || lower_path.contains("\\windows\\systemapps\\")
        || lower_path.contains("\\windows\\winsxs\\")
        || lower_path.contains("\\windows\\servicing\\")
    {
        return !lower_name.ends_with("notepad.exe")
            && !lower_name.ends_with("calc.exe")
            && !lower_name.ends_with("cmd.exe")
            && !lower_name.ends_with("powershell.exe");
    }
    false
}

pub fn is_critical_protected_process(pid: u32, name: &str) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }
    let lower = name.trim().to_ascii_lowercase();
    CRITICAL_PROTECTED_NAMES.iter().any(|&n| n == lower)
}

pub fn normalize_nt_device_path(raw: &str, device_map: &HashMap<String, String>) -> String {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped = if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix(r"\??\") {
        rest
    } else if let Some(rest) = trimmed.strip_prefix(r"?\") {
        rest
    } else {
        trimmed
    };
    let lower = stripped.to_ascii_lowercase();
    for (nt_prefix, drive_letter) in device_map {
        let p_low = nt_prefix.to_ascii_lowercase();
        if lower.starts_with(&p_low) {
            let suffix = &stripped[nt_prefix.len()..];
            if suffix.is_empty() || suffix.starts_with('\\') {
                return format!("{}{}", drive_letter, suffix);
            }
        }
    }
    stripped.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnomalyMatch {
    pub rule_code: &'static str,
    pub severity: &'static str,
}

fn is_browser_app(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    matches!(
        low.as_str(),
        "google chrome" | "chrome" | "chrome.exe" | "microsoft edge" | "msedge.exe" | "firefox" | "firefox.exe" | "brave" | "brave.exe" | "opera" | "opera.exe"
    )
}

/// Detects low-frequency boundary-crossing behaviors that high-volume normal I/O hides.
pub fn classify_boundary_anomaly(
    op_type: &str,
    app_name: &str,
    target: &str,
    is_write: bool,
) -> Option<AnomalyMatch> {
    let low = target.trim().to_ascii_lowercase().replace('/', "\\");
    if low.is_empty() {
        return None;
    }

    match op_type {
        "registry" => {
            if is_write
                && (low.contains(r"\currentversion\run")
                    || low.contains(r"\currentversion\runonce"))
            {
                return Some(AnomalyMatch {
                    rule_code: "startup_registry_write",
                    severity: "high",
                });
            }
            if low.contains(r"\currentversion\uninstall") {
                return Some(AnomalyMatch {
                    rule_code: "installed_apps_scan",
                    severity: "warn",
                });
            }
            if low.contains(r"\cryptography\machineguid")
                || low.contains(r"\hardware\description\system\bios")
                || low.contains(r"\services\disk\enum")
                || low.contains(r"\windows nt\currentversion\productid")
            {
                return Some(AnomalyMatch {
                    rule_code: "hardware_fingerprint",
                    severity: "warn",
                });
            }
            None
        }
        "file_read" | "file_write" => {
            if low.contains(r"\.ssh")
                || low.contains(r"\.aws")
                || low.contains(r"\.azure")
                || low.contains(r"\.kube")
                || low.contains(r"\.gnupg")
                || low.contains(r"\microsoft\credentials")
                || low.contains(r"\microsoft\protect")
                || low.contains(r"\microsoft\vault")
            {
                return Some(AnomalyMatch {
                    rule_code: "credential_access",
                    severity: "high",
                });
            }
            if !is_browser_app(app_name)
                && (low.contains(r"\google\chrome\user data")
                    || low.contains(r"\microsoft\edge\user data")
                    || low.contains(r"\mozilla\firefox\profiles"))
                && (low.contains("login data")
                    || low.contains("cookies")
                    || low.contains("history")
                    || low.contains("bookmarks")
                    || low.contains("local state")
                    || low.contains("web data")
                    || low.contains("key4.db")
                    || low.contains("logins.json"))
            {
                return Some(AnomalyMatch {
                    rule_code: "browser_data_access",
                    severity: "high",
                });
            }
            None
        }
        "process" => {
            let base = Path::new(&low)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(&low);
            if matches!(
                base,
                "wmic.exe"
                    | "tasklist.exe"
                    | "systeminfo.exe"
                    | "powershell.exe"
                    | "cmd.exe"
                    | "reg.exe"
                    | "sc.exe"
                    | "netstat.exe"
            ) {
                return Some(AnomalyMatch {
                    rule_code: "recon_child_process",
                    severity: "warn",
                });
            }
            None
        }
        "network" => {
            if low.contains("telemetry.")
                || low.contains("beacon.")
                || low.contains("metrics.")
                || low.contains("analytics.")
                || low.contains("report.")
                || low.contains("tracking.")
                || low.contains("log-upload")
            {
                return Some(AnomalyMatch {
                    rule_code: "telemetry_domain",
                    severity: "info",
                });
            }
            None
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutOfScopeMatch {
    pub rule_code: &'static str,
    pub severity: &'static str,
    pub reason: String,
}

fn norm_win_dir(p: &str) -> String {
    p.trim()
        .trim_matches('"')
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string()
}

fn path_starts_with_dir(path_low: &str, dir_low: &str) -> bool {
    if dir_low.is_empty() {
        return false;
    }
    if path_low == dir_low {
        return true;
    }
    if path_low.starts_with(dir_low) {
        return path_low.as_bytes().get(dir_low.len()) == Some(&b'\\');
    }
    false
}

fn is_shared_user_dir(dir_low: &str) -> bool {
    let parts: Vec<&str> = dir_low.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() == 4 && parts[1] == "users" {
        return matches!(
            parts[3],
            "desktop" | "downloads" | "documents" | "pictures" | "videos" | "music" | "onedrive"
        );
    }
    false
}

fn extract_user_profile_from_paths(exe_paths: &[String]) -> Option<String> {
    if let Some(up) = std::env::var_os("USERPROFILE") {
        let s = norm_win_dir(&up.to_string_lossy());
        if !s.is_empty() {
            return Some(s);
        }
    }
    for exe in exe_paths {
        let norm = norm_win_dir(exe);
        let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
        if parts.len() >= 3 && parts[1].eq_ignore_ascii_case("users") {
            return Some(parts[..3].join("\\"));
        }
    }
    None
}

fn normalized_brand_tokens(app_name: &str, exe_paths: &[String]) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut push_tok = |raw: &str| {
        let t = raw
            .trim()
            .trim_end_matches(".exe")
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect::<String>();
        if t.len() >= 3
            && !matches!(
                t.as_str(),
                "exe" | "app" | "bin" | "win" | "x64" | "x86" | "program" | "files" | "local" | "roaming" | "users" | "application" | "microsoft" | "windows"
            )
            && !tokens.contains(&t)
        {
            tokens.push(t);
        }
    };

    push_tok(app_name);
    for w in app_name.split_whitespace() {
        push_tok(w);
    }
    let low_name = app_name.to_ascii_lowercase();
    if low_name.contains("wechat") || low_name.contains("weixin") {
        push_tok("tencent");
        push_tok("wechat");
        push_tok("xwechat");
    } else if low_name.contains("feishu") || low_name.contains("lark") {
        push_tok("lark");
        push_tok("larkshell");
        push_tok("feishu");
        push_tok("bytedance");
    } else if low_name.contains("chrome") {
        push_tok("google");
        push_tok("chrome");
    } else if low_name.contains("edge") {
        push_tok("edge");
    } else if low_name.contains("code") && low_name.contains("visual studio") {
        push_tok("code");
        push_tok("vscode");
    } else if low_name == "qq" || low_name == "qq.exe" {
        push_tok("tencent");
        push_tok("qqnt");
    }

    for exe in exe_paths {
        if let Some((root, label)) = install_root_for(exe) {
            push_tok(&label);
            let parts: Vec<&str> = root.split('\\').filter(|s| !s.is_empty()).collect();
            if parts.len() >= 4 && (parts[1] == "program files" || parts[1] == "program files (x86)") {
                push_tok(parts[2]);
            }
        }
    }
    tokens
}

pub fn derive_auto_allowed_roots(app_name: &str, exe_paths: &[String]) -> Vec<String> {
    let mut roots: Vec<String> = Vec::new();
    let mut add_root = |raw: String| {
        let norm = norm_win_dir(&raw);
        if norm.len() < 4 {
            return;
        }
        let low = norm.to_ascii_lowercase();
        if is_shared_user_dir(&low) {
            return;
        }
        if !roots.iter().any(|r| r.eq_ignore_ascii_case(&norm)) {
            roots.push(norm);
        }
    };

    for exe in exe_paths {
        let norm = norm_win_dir(exe);
        if let Some((root, _)) = install_root_for(&norm) {
            // Preserve casing from original exe path prefix
            let len = root.len().min(norm.len());
            if norm.is_char_boundary(len) {
                add_root(norm[..len].to_string());
            } else {
                add_root(root);
            }
        } else if let Some(parent) = Path::new(&norm).parent() {
            let p_str = parent.to_string_lossy().to_string();
            let p_low = p_str.to_ascii_lowercase();
            if !is_shared_user_dir(&p_low)
                && !p_low.ends_with(r"\windows\system32")
                && !p_low.ends_with(r"\windows\syswow64")
            {
                add_root(p_str);
            }
        }
    }

    let tokens = normalized_brand_tokens(app_name, exe_paths);
    let user_profile = extract_user_profile_from_paths(exe_paths);

    // Known suite data locations
    let low_name = app_name.to_ascii_lowercase();
    if let Some(ref up) = user_profile {
        if low_name.contains("wechat") || low_name.contains("weixin") {
            add_root(format!(r"{}\AppData\Roaming\Tencent\WeChat", up));
            add_root(format!(r"{}\AppData\Local\Tencent\WeChat", up));
            add_root(format!(r"{}\Documents\WeChat Files", up));
            add_root(format!(r"{}\Documents\xwechat_files", up));
        } else if low_name.contains("feishu") || low_name.contains("lark") {
            add_root(format!(r"{}\AppData\Roaming\LarkShell", up));
            add_root(format!(r"{}\AppData\Local\LarkShell", up));
            add_root(format!(r"{}\AppData\Roaming\Lark", up));
            add_root(format!(r"{}\AppData\Local\Lark", up));
            add_root(format!(r"{}\AppData\Roaming\Feishu", up));
            add_root(format!(r"{}\AppData\Local\Feishu", up));
            add_root(format!(r"{}\AppData\Roaming\ByteDance", up));
        } else if low_name.contains("chrome") {
            add_root(format!(r"{}\AppData\Local\Google\Chrome", up));
        } else if low_name.contains("edge") {
            add_root(format!(r"{}\AppData\Local\Microsoft\Edge", up));
        } else if low_name.contains("visual studio code") || low_name == "code.exe" {
            add_root(format!(r"{}\AppData\Roaming\Code", up));
            add_root(format!(r"{}\.vscode", up));
        } else if low_name == "qq" || low_name == "qq.exe" {
            add_root(format!(r"{}\AppData\Roaming\Tencent\QQ", up));
            add_root(format!(r"{}\Documents\Tencent Files", up));
        }

        // Token-matched folders under AppData\Roaming, AppData\Local, AppData\LocalLow, ProgramData
        let mut bases = vec![
            format!(r"{}\AppData\Roaming", up),
            format!(r"{}\AppData\Local", up),
            format!(r"{}\AppData\LocalLow", up),
        ];
        if let Some(pd) = std::env::var_os("PROGRAMDATA") {
            bases.push(norm_win_dir(&pd.to_string_lossy()));
        } else {
            bases.push(r"C:\ProgramData".to_string());
        }
        for tok in &tokens {
            if tok.len() >= 3 && !matches!(tok.as_str(), "google" | "microsoft" | "tencent" | "bytedance") {
                for base in &bases {
                    add_root(format!(r"{}\{}", base, tok));
                }
            }
        }
    }

    roots.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));
    roots.truncate(24);
    roots
}

fn is_benign_shared_runtime_path(low: &str) -> bool {
    if low.starts_with(r"\registry\")
        || low.starts_with("hkcu\\")
        || low.starts_with("hklm\\")
        || low.starts_with("hkcr\\")
    {
        return true;
    }
    const SHARED_FRAGMENTS: &[&str] = &[
        r"\windows\system32",
        r"\windows\syswow64",
        r"\windows\winsxs",
        r"\windows\fonts",
        r"\windows\globalization",
        r"\windows\microsoft.net",
        r"\windows\temp",
        r"\windows\apppatch",
        r"\windows\rescache",
        r"\windows\assembly",
        r"\windows\systemresources",
        r"\windows\cursors",
        r"\program files\common files",
        r"\program files (x86)\common files",
        r"\program files (x86)\microsoft\edgewebview",
        r"\programdata\microsoft\crypto",
        r"\programdata\microsoft\windows\caches",
        r"\appdata\local\temp",
        r"\appdata\local\microsoft\windows\caches",
        r"\appdata\local\microsoft\windows\inetcache",
        r"\appdata\local\microsoft\windows\webcache",
        r"\appdata\local\microsoft\windows\explorer",
        r"\appdata\local\d3dscache",
        r"\appdata\local\nvidia",
        r"\appdata\local\intel",
        r"\appdata\local\amd",
        r"\appdata\local\crashdumps",
        r"\appdata\local\fontconfig",
        r"\appdata\local\iconcache",
        r"\ntuser.dat",
        r"\desktop.ini",
        r"\thumbs.db",
    ];
    SHARED_FRAGMENTS.iter().any(|f| low.contains(f))
}

fn is_shared_vendor_folder(name_low: &str) -> bool {
    matches!(
        name_low,
        "microsoft" | "nvidia" | "nvidia corporation" | "intel" | "amd" | "edgewebview" | "crashdumps" | "d3dscache" | "temp" | "packages" | "programs" | "common files" | "windowsapps" | "package cache" | "connecteddevicesplatform" | "comms" | "peerdistrepub" | "publishers"
    )
}

pub fn classify_out_of_scope_access(
    app_name: &str,
    exe_paths: &[String],
    user_allowed_roots: &[String],
    target_path: &str,
    is_write: bool,
) -> Option<OutOfScopeMatch> {
    let norm_target = norm_win_dir(target_path);
    if norm_target.len() < 4 {
        return None;
    }
    let low = norm_target.to_ascii_lowercase();

    // Only inspect absolute drive-letter paths
    let bytes = low.as_bytes();
    if !(bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\') {
        return None;
    }
    if is_benign_shared_runtime_path(&low) {
        return None;
    }

    let auto_roots = derive_auto_allowed_roots(app_name, exe_paths);
    for r in auto_roots.iter().chain(user_allowed_roots.iter()) {
        let r_low = norm_win_dir(r).to_ascii_lowercase();
        if path_starts_with_dir(&low, &r_low) {
            return None;
        }
    }

    // Match brand tokens inside AppData/ProgramData/Program Files vendor subdirs
    let brand_tokens = normalized_brand_tokens(app_name, exe_paths);
    let parts: Vec<&str> = low.split('\\').filter(|s| !s.is_empty()).collect();

    // 1. Cross-app data access (AppData\Roaming\<Other>, AppData\Local\<Other>, ProgramData\<Other>, Program Files\<Other>)
    if parts.len() >= 6 && parts[1] == "users" && parts[3] == "appdata" && matches!(parts[4], "roaming" | "local" | "locallow") {
        let folder_idx = if parts[4] == "local" && parts[5] == "programs" { 6 } else { 5 };
        if let Some(&other_folder) = parts.get(folder_idx) {
            let matches_self = brand_tokens.iter().any(|t| other_folder.contains(t));
            if !matches_self && !is_shared_vendor_folder(other_folder) {
                return Some(OutOfScopeMatch {
                    rule_code: "cross_app_data_access",
                    severity: "high",
                    reason: format!("Out-of-scope access to another app's data ({})", other_folder),
                });
            }
        }
    }
    if parts.len() >= 3 && matches!(parts[1], "programdata" | "program files" | "program files (x86)") {
        let other_folder = parts[2];
        let matches_self = brand_tokens.iter().any(|t| other_folder.contains(t));
        if !matches_self && !is_shared_vendor_folder(other_folder) {
            return Some(OutOfScopeMatch {
                rule_code: "cross_app_data_access",
                severity: "high",
                reason: format!("Out-of-scope access to another app directory ({})", other_folder),
            });
        }
    }

    // 2. Personal user area / sensitive dotfiles outside allowed scope
    if parts.len() >= 4 && parts[1] == "users" {
        let sub = parts[3];
        if matches!(sub, "desktop" | "documents" | "downloads" | "pictures" | "videos" | "music" | "onedrive") {
            let sev = if is_write { "high" } else { "warn" };
            return Some(OutOfScopeMatch {
                rule_code: "user_personal_area_access",
                severity: sev,
                reason: format!("Out-of-scope access to personal folder ({})", sub),
            });
        }
        if matches!(sub, ".gitconfig" | ".npmrc" | ".env" | ".pypirc" | ".netrc" | ".docker") {
            return Some(OutOfScopeMatch {
                rule_code: "user_personal_area_access",
                severity: "high",
                reason: format!("Out-of-scope access to user config/credentials ({})", sub),
            });
        }
    }

    // 3. Cross-drive access outside install drive and allowed roots
    if !exe_paths.is_empty() {
        let target_drive = bytes[0];
        let own_drives: Vec<u8> = exe_paths
            .iter()
            .filter_map(|p| {
                let b = p.trim().to_ascii_lowercase().into_bytes();
                (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then_some(b[0])
            })
            .collect();
        if !own_drives.is_empty() && !own_drives.contains(&target_drive) && target_drive != b'c' {
            return Some(OutOfScopeMatch {
                rule_code: "out_of_scope_drive_access",
                severity: "warn",
                reason: format!("Out-of-scope cross-drive access ({}:\\)", (target_drive as char).to_ascii_uppercase()),
            });
        }
    }

    None
}

pub fn validate_scope_dir(dir_path: &str) -> Result<String, String> {
    let norm = norm_win_dir(dir_path);
    if norm.len() < 4 || norm.contains('\0') || norm.contains('\r') || norm.contains('\n') {
        return Err("Invalid directory path".to_string());
    }
    let bytes = norm.as_bytes();
    if !(bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\') {
        return Err("Allowed directory must be an absolute path with a drive letter".to_string());
    }
    Ok(norm)
}

pub fn classify_sensitive_path(path: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase().replace('/', "\\");
    if lower.contains(r"\.ssh") {
        return Some("SSH key directory".to_string());
    }
    if lower.contains(r"\.aws") || lower.contains(r"\.azure") || lower.contains(r"\.kube") {
        return Some("Cloud credentials directory".to_string());
    }
    if lower.contains(r"\.gnupg") {
        return Some("GPG private key directory".to_string());
    }
    if lower.contains(r"\windows\credentials")
        || lower.contains(r"\microsoft\credentials")
        || lower.contains(r"\microsoft\protect")
        || lower.contains(r"\microsoft\vault")
    {
        return Some("System credential vault".to_string());
    }
    if (lower.contains(r"\google\chrome\user data")
        || lower.contains(r"\microsoft\edge\user data")
        || lower.contains(r"\mozilla\firefox\profiles"))
        && (lower.contains("login data")
            || lower.contains("cookies")
            || lower.contains("local state")
            || lower.contains("key4.db")
            || lower.contains("logins.json"))
    {
        return Some("Browser passwords or cookies".to_string());
    }
    if lower.contains(r"\system\currentcontrolset\control\sam")
        || lower.contains(r"\hklm\sam")
        || lower.contains(r"\hklm\security")
        || lower.contains(r"\registry\machine\sam")
        || lower.contains(r"\registry\machine\security")
    {
        return Some("Sensitive system registry".to_string());
    }
    if lower.contains(r"\currentversion\run") {
        return Some("Startup Run registry key".to_string());
    }
    if lower.contains(r"\documents\") || lower.ends_with(r"\documents") {
        return Some("Personal documents folder".to_string());
    }
    if lower.contains(r"\desktop\") || lower.ends_with(r"\desktop") {
        return Some("Desktop folder".to_string());
    }
    None
}

pub fn bucket_directory(path: &str) -> (String, String) {
    let cleaned = path.trim().replace('/', "\\");
    if cleaned.is_empty() {
        return ("Unknown location".to_string(), "Unknown location".to_string());
    }

    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with(r"\registry\")
        || lower.starts_with("hkcu\\")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcr\\")
    {
        let normalized = if lower.starts_with(r"\registry\machine\") {
            format!("HKLM\\{}", &cleaned[r"\registry\machine\".len()..])
        } else if lower.starts_with(r"\registry\user\") {
            let rest = &cleaned[r"\registry\user\".len()..];
            if let Some(pos) = rest.find('\\') {
                format!("HKCU\\{}", &rest[pos + 1..])
            } else {
                "HKCU".to_string()
            }
        } else {
            cleaned.clone()
        };
        let parts: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
        let take = parts.len().min(3);
        let dir = parts[..take].join("\\");
        let short = if parts.len() >= 2 {
            format!("{}\\{}", parts[0], parts[1])
        } else {
            dir.clone()
        };
        return (dir, short);
    }

    let parts: Vec<&str> = cleaned.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return (cleaned.clone(), cleaned);
    }

    if parts.len() >= 4 && parts[1].eq_ignore_ascii_case("users") {
        let sub = parts[3].to_ascii_lowercase();
        if sub == "appdata" && parts.len() >= 5 {
            let kind = parts[4];
            if kind.eq_ignore_ascii_case("local")
                && parts.len() >= 6
                && parts[5].eq_ignore_ascii_case("temp")
            {
                let dir = parts[..6].join("\\");
                return (dir, "Temp".to_string());
            }
            let take = parts.len().min(6);
            let dir = parts[..take].join("\\");
            let short = if parts.len() >= 6 {
                format!("AppData\\{}\\{}", kind, parts[5])
            } else {
                format!("AppData\\{}", kind)
            };
            return (dir, short);
        }
        if sub.starts_with('.') {
            let dir = parts[..4].join("\\");
            return (dir, format!("~\\{}", parts[3]));
        }
        let take = parts.len().min(4);
        let dir = parts[..take].join("\\");
        return (dir, parts[3].to_string());
    }

    let take = parts.len().min(3);
    let dir = parts[..take].join("\\");
    let short = if parts.len() >= 2 {
        if parts[1].eq_ignore_ascii_case("programdata") && parts.len() >= 3 {
            format!("ProgramData\\{}", parts[2])
        } else {
            parts[1..take].join("\\")
        }
    } else {
        dir.clone()
    };
    (dir, short)
}

/// Locale-independent offline parser for `ipconfig /displaydns` output.
/// Resolves both direct A/AAAA records and CNAME alias chains (e.g. `i1.hdslb.com -> cdn -> IP`).
pub fn parse_ipconfig_displaydns(output: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut cname_to_alias: HashMap<String, String> = HashMap::new();
    let mut current_domain: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some((key, val)) = line.split_once(':') {
            let key_low = key.trim().to_ascii_lowercase();
            let val_trim = val.trim().trim_end_matches('.');
            if key_low.starts_with("record name") || key.contains("记录名称") {
                if val_trim.contains('.') && val_trim.parse::<IpAddr>().is_err() {
                    current_domain = Some(val_trim.to_string());
                } else {
                    current_domain = None;
                }
                continue;
            }
            if key_low.starts_with("cname record") || key.contains("cname") {
                if let Some(alias) = &current_domain {
                    if val_trim.contains('.') && val_trim.parse::<IpAddr>().is_err() {
                        let root_alias = cname_to_alias
                            .get(&alias.to_ascii_lowercase())
                            .cloned()
                            .unwrap_or_else(|| alias.clone());
                        cname_to_alias.insert(val_trim.to_ascii_lowercase(), root_alias);
                    }
                }
                continue;
            }
            if (key_low.starts_with("a (") || key_low.starts_with("aaaa") || key.contains("记录"))
                && !key_low.contains("cname")
            {
                if let (Some(dom), Ok(ip)) = (&current_domain, val_trim.parse::<IpAddr>()) {
                    let friendly = cname_to_alias
                        .get(&dom.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or_else(|| dom.clone());
                    map.entry(ip.to_string()).or_insert(friendly);
                }
            }
        }
    }
    map
}

pub fn classify_ip_scope(ip_str: &str) -> &'static str {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return "public";
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() {
                "loopback"
            } else if v4.is_private() || v4.is_link_local() {
                "lan"
            } else {
                "public"
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() {
                "loopback"
            } else {
                let segs = v6.segments();
                if (segs[0] & 0xfe00) == 0xfc00 || (segs[0] & 0xffc0) == 0xfe80 {
                    "lan"
                } else {
                    "public"
                }
            }
        }
    }
}

pub fn validate_ip_addr(ip_str: &str) -> Result<String, String> {
    let trimmed = ip_str.trim();
    let ip: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("Invalid IP address: {}", trimmed))?;
    if ip.is_unspecified() {
        return Err("Refused to block unspecified address (0.0.0.0 / ::)".to_string());
    }
    Ok(ip.to_string())
}

pub fn validate_exe_path(exe_path: &str) -> Result<String, String> {
    let trimmed = exe_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("Program path is empty; cannot create firewall rule".to_string());
    }
    if trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('"')
    {
        return Err("Program path contains invalid characters".to_string());
    }
    let p = Path::new(trimmed);
    if !p.is_absolute() {
        return Err("Program path must be an absolute path".to_string());
    }
    if !trimmed.to_ascii_lowercase().ends_with(".exe") {
        return Err("Firewall rules can only be applied to .exe executables".to_string());
    }
    let file_name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if is_critical_protected_process(1000, &file_name) {
        return Err(format!("Refused to block protected system process: {}", file_name));
    }
    Ok(trimmed.to_string())
}

pub fn validate_task_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('\\')
        || trimmed.contains('\0')
        || trimmed.contains('\r')
        || trimmed.contains('\n')
        || trimmed.contains('"')
    {
        return Err("Invalid scheduled task name".to_string());
    }
    Ok(trimmed.to_string())
}

pub fn extract_exe_from_command(command: &str) -> Option<String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return Some(rest[..end].to_string());
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(pos) = lower.find(".exe") {
        return Some(trimmed[..pos + 4].trim().to_string());
    }
    trimmed.split_whitespace().next().map(|s| s.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_wechat_components_into_one_suite() {
        let a = resolve_app_identity("WeChat.exe", r"C:\Program Files\Tencent\WeChat\WeChat.exe", Some("WeChat"), Some("Tencent"));
        let b = resolve_app_identity("WeChatAppEx.exe", r"C:\Users\Alice\AppData\Roaming\Tencent\WeChat\XPlugin\Plugins\RadiumWMPF\WeChatAppEx.exe", None, None);
        let c = resolve_app_identity("WeChatOCR.exe", r"C:\Users\Alice\AppData\Roaming\Tencent\WeChat\XPlugin\WeChatOCR.exe", None, None);
        let d = resolve_app_identity("WeChatPlayer.exe", r"C:\Program Files\Tencent\WeChat\WeChatPlayer.exe", None, None);

        assert_eq!(a.display_name, "WeChat");
        assert_eq!(a.app_key, b.app_key);
        assert_eq!(a.app_key, c.app_key);
        assert_eq!(a.app_key, d.app_key);
    }

    #[test]
    fn keeps_unrelated_desktop_tools_separate() {
        let a = resolve_app_identity("ToolA.exe", r"C:\Users\Alice\Desktop\ToolA.exe", None, None);
        let b = resolve_app_identity("ToolB.exe", r"C:\Users\Alice\Desktop\ToolB.exe", None, None);
        assert_ne!(a.app_key, b.app_key);
    }

    #[test]
    fn picks_main_exe_over_helper() {
        let chosen = pick_primary_exe(
            "WeChat",
            r"C:\Users\A\AppData\Roaming\Tencent\WeChat\WeChatAppEx.exe",
            r"C:\Program Files\Tencent\WeChat\WeChat.exe",
        );
        assert_eq!(chosen, r"C:\Program Files\Tencent\WeChat\WeChat.exe");
    }

    #[test]
    fn parses_english_and_chinese_displaydns() {
        let sample = "\
    i1.hdslb.com
    ----------------------------------------
    Record Name . . . . . : i1.hdslb.com
    CNAME Record  . . . . : i0.hdslb.com.cdn20.com

    Record Name . . . . . : i0.hdslb.com.cdn20.com
    A (Host) Record . . . : 138.113.153.218

    api.example.com
    ----------------------------------------
    Record Name . . . . . : api.example.com
    A (Host) Record . . . : 104.18.24.19

    weixin.qq.com
    ----------------------------------------
    记录名称 . . . . . . . : weixin.qq.com
    A (主机) 记录 . . . . : 101.91.37.24
    AAAA 记录 . . . . . . : 2409:8c20:101::1
";
        let map = parse_ipconfig_displaydns(sample);
        assert_eq!(map.get("138.113.153.218").map(String::as_str), Some("i1.hdslb.com"));
        assert_eq!(map.get("104.18.24.19").map(String::as_str), Some("api.example.com"));
        assert_eq!(map.get("101.91.37.24").map(String::as_str), Some("weixin.qq.com"));
        assert_eq!(map.get("2409:8c20:101::1").map(String::as_str), Some("weixin.qq.com"));
    }

    #[test]
    fn filters_windows_system_processes() {
        assert!(is_windows_system_process("svchost.exe", r"C:\Windows\System32\svchost.exe"));
        assert!(is_windows_system_process("[System Process]", ""));
        assert!(is_windows_system_process("WUDFHost.exe", ""));
        assert!(is_windows_system_process("KeepEye.exe", r"C:\Apps\KeepEye.exe"));
        assert!(is_windows_system_process("QuietLens.exe", r"C:\Apps\QuietLens.exe"));
        assert!(!is_windows_system_process("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert!(!is_windows_system_process("CloudSync.exe", r"C:\Users\Demo\AppData\Local\CloudSync\CloudSync.exe"));
    }

    #[test]
    fn protects_critical_processes() {
        assert!(is_critical_protected_process(0, "Idle"));
        assert!(is_critical_protected_process(4, "System"));
        assert!(is_critical_protected_process(800, "lsass.exe"));
        assert!(is_critical_protected_process(900, "explorer.exe"));
        assert!(!is_critical_protected_process(4812, "CloudSync.exe"));
    }

    #[test]
    fn normalizes_nt_device_paths() {
        let mut map = HashMap::new();
        map.insert(r"\Device\HarddiskVolume3".to_string(), "C:".to_string());
        assert_eq!(
            normalize_nt_device_path(r"\Device\HarddiskVolume3\Users\Alice\test.txt", &map),
            r"C:\Users\Alice\test.txt"
        );
        assert_eq!(
            normalize_nt_device_path(r"\\?\C:\Temp\a.log", &map),
            r"C:\Temp\a.log"
        );
        assert_eq!(
            normalize_nt_device_path(r"?\C:\Windows\System32", &map),
            r"C:\Windows\System32"
        );
    }

    #[test]
    fn detects_sensitive_paths() {
        assert!(classify_sensitive_path(r"C:\Users\Alice\.ssh\id_rsa").is_some());
        assert!(classify_sensitive_path(r"C:\Users\Alice\AppData\Local\Google\Chrome\User Data\Default\Login Data").is_some());
        assert!(classify_sensitive_path(r"C:\Users\Alice\Documents\finance.xlsx").is_some());
        assert!(classify_sensitive_path(r"C:\Users\Alice\AppData\Local\Temp\cache.tmp").is_none());
    }

    #[test]
    fn buckets_paths_cleanly() {
        let (dir, short) = bucket_directory(r"C:\Users\Alice\AppData\Roaming\CloudSync\db\index.dat");
        assert_eq!(dir, r"C:\Users\Alice\AppData\Roaming\CloudSync");
        assert_eq!(short, r"AppData\Roaming\CloudSync");

        let (dir2, short2) = bucket_directory(r"\REGISTRY\USER\S-1-5-21-123\Software\Microsoft\Run");
        assert_eq!(dir2, r"HKCU\Software\Microsoft");
        assert_eq!(short2, r"HKCU\Software");
    }

    #[test]
    fn validates_inputs_strictly() {
        assert!(validate_ip_addr("185.199.108.153").is_ok());
        assert!(validate_ip_addr("0.0.0.0").is_err());
        assert!(validate_ip_addr("1.2.3.4 && calc").is_err());
        assert!(validate_exe_path(r"C:\Apps\CloudSync.exe").is_ok());
        assert!(validate_exe_path(r"C:\Windows\System32\svchost.exe").is_err());
        assert!(validate_exe_path(r"relative\app.exe").is_err());
        assert!(validate_exe_path("C:\\Apps\\bad\"name.exe").is_err());
        assert!(validate_task_name(r"\MyVendor\Updater").is_ok());
        assert!(validate_task_name("NoLeadingSlash").is_err());
    }

    #[test]
    fn detects_boundary_anomalies_without_browser_false_positive() {
        assert_eq!(
            classify_boundary_anomaly("registry", "WeChat", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", false).unwrap().rule_code,
            "installed_apps_scan"
        );
        assert_eq!(
            classify_boundary_anomaly("registry", "WeChat", r"HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid", false).unwrap().rule_code,
            "hardware_fingerprint"
        );
        assert_eq!(
            classify_boundary_anomaly("file_read", "WeChat", r"C:\Users\A\AppData\Local\Google\Chrome\User Data\Default\Cookies", false).unwrap().rule_code,
            "browser_data_access"
        );
        assert!(classify_boundary_anomaly("file_read", "Google Chrome", r"C:\Users\A\AppData\Local\Google\Chrome\User Data\Default\Cookies", false).is_none());
        assert_eq!(
            classify_boundary_anomaly("process", "WeChat", r"C:\Windows\System32\wmic.exe", false).unwrap().rule_code,
            "recon_child_process"
        );
        assert_eq!(
            classify_boundary_anomaly("registry", "Updater", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", true).unwrap().rule_code,
            "startup_registry_write"
        );
        assert_eq!(
            classify_boundary_anomaly("network", "CloudSync", "telemetry.example.com", false).unwrap().rule_code,
            "telemetry_domain"
        );
    }

    #[test]
    fn extracts_exe_from_run_commands() {
        assert_eq!(
            extract_exe_from_command(r#""C:\Program Files\App\foo.exe" --minimized"#),
            Some(r"C:\Program Files\App\foo.exe".to_string())
        );
        assert_eq!(
            extract_exe_from_command(r"C:\Tools\sync.exe /bg"),
            Some(r"C:\Tools\sync.exe".to_string())
        );
    }

    #[test]
    fn groups_lark_components_into_feishu_suite() {
        let a = resolve_app_identity("Lark.exe", r"C:\Users\Alice\AppData\Local\Lark\Lark.exe", Some("Lark"), Some("ByteDance"));
        let b = resolve_app_identity("LarkShell.exe", r"C:\Users\Alice\AppData\Local\Lark\app\LarkShell.exe", None, None);
        let c = resolve_app_identity("larkwebview.exe", r"C:\Users\Alice\AppData\Local\LarkShell\sdk\larkwebview.exe", None, None);
        assert_eq!(a.display_name, "Feishu");
        assert_eq!(a.app_key, b.app_key);
        assert_eq!(a.app_key, c.app_key);
        let root = install_root_for(r"C:\Users\Alice\AppData\Local\Lark\app\LarkShell.exe");
        assert!(root.is_some());
    }

    #[test]
    fn detects_out_of_scope_access_and_respects_allowlist() {
        let exes = vec![r"C:\Program Files\AcmeApp\Acme.exe".to_string()];
        // Own install dir -> allowed
        assert!(classify_out_of_scope_access("Acme", &exes, &[], r"C:\Program Files\AcmeApp\data\cfg.json", false).is_none());
        // Shared Windows runtime -> allowed
        assert!(classify_out_of_scope_access("Acme", &exes, &[], r"C:\Windows\System32\kernel32.dll", false).is_none());
        // Cross-app data access -> high
        let cross = classify_out_of_scope_access("Acme", &exes, &[], r"C:\Users\Alice\AppData\Roaming\Telegram Desktop\tdata\key_datas", false).unwrap();
        assert_eq!(cross.rule_code, "cross_app_data_access");
        assert_eq!(cross.severity, "high");
        // User personal area read -> warn, write -> high
        let doc_r = classify_out_of_scope_access("Acme", &exes, &[], r"C:\Users\Alice\Documents\secret.xlsx", false).unwrap();
        assert_eq!(doc_r.rule_code, "user_personal_area_access");
        assert_eq!(doc_r.severity, "warn");
        let doc_w = classify_out_of_scope_access("Acme", &exes, &[], r"C:\Users\Alice\Documents\secret.xlsx", true).unwrap();
        assert_eq!(doc_w.severity, "high");
        // Cross-drive access -> warn
        let drv = classify_out_of_scope_access("Acme", &exes, &[], r"D:\Work\private.db", false).unwrap();
        assert_eq!(drv.rule_code, "out_of_scope_drive_access");
        // User allowlist suppresses alert
        let allowed = vec![r"D:\Work".to_string()];
        assert!(classify_out_of_scope_access("Acme", &exes, &allowed, r"D:\Work\private.db", false).is_none());
    }
}
