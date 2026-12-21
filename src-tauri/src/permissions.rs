use crate::classifier::{
    deterministic_rule_name, extract_exe_from_command, install_root_for,
    is_critical_protected_process, normalize_nt_device_path, validate_exe_path, validate_ip_addr,
    validate_task_name,
};
use crate::models::{AuditRule, PrivacyCapability, ServiceEntry, StartupEntry};
use crate::storage::Store;
use crate::win_telemetry;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const PRIVACY_CAPABILITIES: &[(&str, &str, &str)] = &[
    ("webcam", "Camera", "ms-settings:privacy-webcam"),
    ("microphone", "Microphone", "ms-settings:privacy-microphone"),
    ("location", "Location", "ms-settings:privacy-location"),
    ("broadFileSystemAccess", "Broad File System Access", "ms-settings:privacy-broadfilesystemaccess"),
    ("documentsLibrary", "Documents Library", "ms-settings:privacy-documents"),
    ("picturesLibrary", "Pictures Library", "ms-settings:privacy-pictures"),
    ("videosLibrary", "Videos Library", "ms-settings:privacy-videos"),
    ("contacts", "Contacts", "ms-settings:privacy-contacts"),
    ("appointments", "Calendar", "ms-settings:privacy-calendar"),
    ("graphicsCaptureProgrammatic", "Screen Capture", "ms-settings:privacy-graphicscaptureprogrammatic"),
    ("bluetoothSync", "Bluetooth", "ms-settings:privacy-radios"),
    ("radios", "Radios", "ms-settings:privacy-radios"),
];

#[derive(Debug, Clone)]
pub struct ConsentStoreUsage {
    pub capability: String,
    pub label: String,
    pub exe_path: String,
    pub display_name: String,
    pub is_packaged: bool,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub in_use: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistryBackup {
    hive: String,
    subkey: String,
    value_name: String,
    value_data: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct StartupFileBackup {
    original_path: String,
    backup_path: String,
}

fn hidden_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

pub fn canonicalize_exe_for_firewall(exe_path: &str) -> Option<String> {
    let trimmed = exe_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return None;
    }
    let resolved = std::fs::canonicalize(trimmed)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| trimmed.to_string());
    let empty_map = HashMap::new();
    let cleaned = normalize_nt_device_path(&resolved, &empty_map);
    validate_exe_path(&cleaned).ok()
}

fn collect_exes_recursive(dir: &Path, depth: usize, max_depth: usize, out: &mut Vec<String>, seen: &mut HashSet<String>) {
    if depth > max_depth || out.len() >= 32 {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        if out.len() >= 32 {
            break;
        }
        let path = ent.path();
        if path.is_dir() {
            let name_low = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if matches!(name_low.as_str(), "locales" | "resources" | "cache" | "logs" | "crashpad" | "temp") {
                continue;
            }
            collect_exes_recursive(&path, depth + 1, max_depth, out, seen);
        } else if path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(false) {
            let s = path.to_string_lossy().to_string();
            let s_low = s.to_ascii_lowercase();
            if s_low.contains("unins") || s_low.contains("uninstall") {
                continue;
            }
            if let Some(valid) = canonicalize_exe_for_firewall(&s) {
                if seen.insert(valid.to_ascii_lowercase()) {
                    out.push(valid);
                }
            }
        }
    }
}

pub fn expand_app_exe_targets(app_name: &str, exe_paths: &[String], live_pids: &[u32]) -> Vec<String> {
    let mut targets = Vec::new();
    let mut seen = HashSet::new();

    for p in exe_paths {
        if let Some(valid) = canonicalize_exe_for_firewall(p) {
            if seen.insert(valid.to_ascii_lowercase()) {
                targets.push(valid);
            }
        }
    }
    for p in win_telemetry::query_exe_paths_for_pids(live_pids) {
        if let Some(valid) = canonicalize_exe_for_firewall(&p) {
            if seen.insert(valid.to_ascii_lowercase()) {
                targets.push(valid);
            }
        }
    }
    let svc_seed = targets.clone();
    for svc in list_services_for_app(app_name, &svc_seed) {
        if let Some(exe) = extract_exe_from_command(&svc.image_path) {
            if let Some(valid) = canonicalize_exe_for_firewall(&exe) {
                if seen.insert(valid.to_ascii_lowercase()) {
                    targets.push(valid);
                }
            }
        }
    }

    // Recursively discover sibling/helper .exe binaries inside dedicated app install roots
    let mut scanned_roots = HashSet::new();
    let snapshot = targets.clone();
    for exe in &snapshot {
        if let Some((root_low, _)) = install_root_for(exe) {
            if root_low.contains(r"\windows\")
                || root_low.ends_with(r"\desktop")
                || root_low.ends_with(r"\downloads")
                || root_low.ends_with(r"\temp")
                || root_low.ends_with(r"\program files")
                || root_low.ends_with(r"\program files (x86)")
            {
                continue;
            }
            if scanned_roots.insert(root_low.clone()) {
                collect_exes_recursive(Path::new(&root_low), 0, 4, &mut targets, &mut seen);
            }
        }
    }

    targets
}

fn validate_keepeye_rule_prefix(rule_name: &str) -> Result<(), String> {
    if !rule_name.starts_with("KeepEye_") && !rule_name.starts_with("QuietLens_") {
        return Err("Refused to delete firewall rule not created by KeepEye".to_string());
    }
    Ok(())
}

#[cfg(windows)]
struct ComGuard {
    should_uninit: bool,
}

#[cfg(windows)]
impl ComGuard {
    fn init_mta() -> Result<Self, String> {
        use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, S_FALSE, S_OK};
        use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr == S_OK || hr == S_FALSE {
            Ok(Self { should_uninit: true })
        } else if hr == RPC_E_CHANGED_MODE {
            Ok(Self { should_uninit: false })
        } else {
            Err(format!("Failed to initialize COM for firewall API: {:?}", hr))
        }
    }
}

#[cfg(windows)]
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe { windows::Win32::System::Com::CoUninitialize() };
        }
    }
}

#[cfg(windows)]
struct FirewallSession {
    rules: windows::Win32::NetworkManagement::WindowsFirewall::INetFwRules,
    _com: ComGuard,
}

#[cfg(windows)]
impl FirewallSession {
    fn open() -> Result<Self, String> {
        use windows::Win32::NetworkManagement::WindowsFirewall::{INetFwPolicy2, NetFwPolicy2};
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};

        let com = ComGuard::init_mta()?;
        let policy: INetFwPolicy2 = unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_ALL) }
            .map_err(|e| format!("Failed to invoke firewall policy COM interface: {}", e))?;
        let rules = unsafe { policy.Rules() }
            .map_err(|e| format!("Failed to access firewall rules collection: {}", e))?;
        Ok(Self { rules, _com: com })
    }

    fn remove_rule(&self, rule_name: &str) -> Result<(), String> {
        validate_keepeye_rule_prefix(rule_name)?;
        use windows::core::BSTR;
        use windows::Win32::Foundation::E_ACCESSDENIED;

        let name_bstr = BSTR::from(rule_name);
        for _ in 0..4 {
            let exists = unsafe { self.rules.Item(&name_bstr) }.is_ok();
            if !exists {
                break;
            }
            if let Err(e) = unsafe { self.rules.Remove(&name_bstr) } {
                if e.code() == E_ACCESSDENIED {
                    return Err("Failed to remove firewall rule (administrator privileges required)".to_string());
                }
                return Err(format!("Failed to remove firewall rule: {}", e));
            }
        }
        Ok(())
    }

    fn add_block_rule(
        &self,
        rule_name: &str,
        valid_exe: Option<&str>,
        remote_ip: Option<&str>,
        dir: &str,
        description: &str,
    ) -> Result<(), String> {
        use windows::core::BSTR;
        use windows::Win32::Foundation::{E_ACCESSDENIED, VARIANT_TRUE};
        use windows::Win32::NetworkManagement::WindowsFirewall::{
            INetFwRule, NetFwRule, NET_FW_ACTION_BLOCK, NET_FW_IP_PROTOCOL_ANY,
            NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT,
        };
        use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_ALL};

        self.remove_rule(rule_name)?;

        let rule: INetFwRule = unsafe { CoCreateInstance(&NetFwRule, None, CLSCTX_ALL) }
            .map_err(|e| format!("Failed to allocate firewall rule object: {}", e))?;

        unsafe {
            rule.SetName(&BSTR::from(rule_name))
                .map_err(|e| format!("Failed to set rule name: {}", e))?;
            rule.SetDescription(&BSTR::from(description))
                .map_err(|e| format!("Failed to set rule description: {}", e))?;
            rule.SetGrouping(&BSTR::from("KeepEye"))
                .map_err(|e| format!("Failed to set rule grouping: {}", e))?;
            if let Some(exe) = valid_exe {
                rule.SetApplicationName(&BSTR::from(exe))
                    .map_err(|e| format!("Failed to set rule application: {}", e))?;
            }
            if let Some(ip) = remote_ip {
                rule.SetRemoteAddresses(&BSTR::from(ip))
                    .map_err(|e| format!("Failed to set rule remote IP: {}", e))?;
            }
            rule.SetProtocol(NET_FW_IP_PROTOCOL_ANY.0)
                .map_err(|e| format!("Failed to set rule protocol: {}", e))?;
            rule.SetDirection(if dir == "in" {
                NET_FW_RULE_DIR_IN
            } else {
                NET_FW_RULE_DIR_OUT
            })
            .map_err(|e| format!("Failed to set rule direction: {}", e))?;
            rule.SetAction(NET_FW_ACTION_BLOCK)
                .map_err(|e| format!("Failed to set rule action: {}", e))?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)
                .map_err(|e| format!("Failed to set rule profiles: {}", e))?;
            rule.SetInterfaceTypes(&BSTR::from("All"))
                .map_err(|e| format!("Failed to set rule interface types: {}", e))?;
            rule.SetEnabled(VARIANT_TRUE)
                .map_err(|e| format!("Failed to enable rule: {}", e))?;

            if let Err(e) = self.rules.Add(&rule) {
                if e.code() == E_ACCESSDENIED {
                    return Err("Failed to create firewall rule (administrator privileges required)".to_string());
                }
                return Err(format!("Failed to add firewall rule: {}", e));
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
struct FirewallSession;

#[cfg(not(windows))]
impl FirewallSession {
    fn open() -> Result<Self, String> {
        Err("Windows Firewall COM API is only supported on Windows".to_string())
    }

    fn remove_rule(&self, rule_name: &str) -> Result<(), String> {
        validate_keepeye_rule_prefix(rule_name)?;
        Err("Windows Firewall COM API is only supported on Windows".to_string())
    }

    fn add_block_rule(
        &self,
        _rule_name: &str,
        _valid_exe: Option<&str>,
        _remote_ip: Option<&str>,
        _dir: &str,
        _description: &str,
    ) -> Result<(), String> {
        Err("Windows Firewall COM API is only supported on Windows".to_string())
    }
}

fn add_bidirectional_block_rule(
    fw: &FirewallSession,
    app_key: &str,
    app_name: &str,
    valid_exe: &str,
    remote_ip: Option<&str>,
    rule_type: &str,
    created_out: &mut Vec<AuditRule>,
) -> Result<(), String> {
    let mut last_err = String::new();
    let mut created = 0usize;
    let now = Utc::now().timestamp();

    for (dir, dir_tag) in [("out", "Out"), ("in", "In")] {
        let seed = if let Some(ip) = remote_ip {
            format!("{}:{}:{}:{}", app_key, ip, valid_exe.to_ascii_lowercase(), dir)
        } else {
            format!("{}:{}:{}", app_key, valid_exe.to_ascii_lowercase(), dir)
        };
        let prefix = if remote_ip.is_some() {
            format!("BlockIP{}", dir_tag)
        } else {
            format!("BlockApp{}", dir_tag)
        };
        let rule_name = deterministic_rule_name(&prefix, &seed);
        let rule_id = if remote_ip.is_some() {
            format!("fw_ip_{}_{}", app_key, deterministic_rule_name(dir_tag, &seed))
        } else {
            format!("fw_app_{}_{}", app_key, deterministic_rule_name(dir_tag, &seed))
        };

        if let Err(e) = fw.add_block_rule(
            &rule_name,
            Some(valid_exe),
            remote_ip,
            dir,
            "KeepEye reversible bidirectional block rule",
        ) {
            last_err = e;
            continue;
        }

        created_out.push(AuditRule {
            id: rule_id,
            app_key: app_key.to_string(),
            app_name: app_name.to_string(),
            exe_path: valid_exe.to_string(),
            rule_type: rule_type.to_string(),
            target: remote_ip.unwrap_or(valid_exe).to_string(),
            rule_name,
            original_value: "allow".to_string(),
            active: true,
            created_at: now,
        });
        created += 1;
    }

    if created == 0 {
        return Err(last_err);
    }
    Ok(())
}

pub fn set_app_network_blocked(
    store: &Store,
    app_key: &str,
    app_name: &str,
    exe_paths: &[String],
    live_pids: &[u32],
    blocked: bool,
) -> Result<bool, String> {
    let fw = FirewallSession::open()?;

    if !blocked {
        let active_rules = store.list_active_rules_for_app_type(app_key, "firewall_app")?;
        if active_rules.is_empty() {
            let legacy_name = deterministic_rule_name("BlockApp", app_key);
            let _ = fw.remove_rule(&legacy_name);
            return Ok(false);
        }
        let mut removed_ids = Vec::with_capacity(active_rules.len());
        for rule in active_rules {
            let _ = fw.remove_rule(&rule.rule_name);
            removed_ids.push(rule.id);
        }
        store.mark_audit_rules_inactive_batch(&removed_ids)?;
        return Ok(false);
    }

    let targets = expand_app_exe_targets(app_name, exe_paths, live_pids);
    if targets.is_empty() {
        return Err("No configurable .exe component paths found".to_string());
    }

    let mut created_rules = Vec::with_capacity(targets.len() * 2);
    let mut last_err = String::new();
    for valid_exe in targets {
        if let Err(e) = add_bidirectional_block_rule(
            &fw,
            app_key,
            app_name,
            &valid_exe,
            None,
            "firewall_app",
            &mut created_rules,
        ) {
            last_err = e;
        }
    }

    if created_rules.is_empty() {
        return Err(format!("Failed to create firewall rule (administrator privileges required): {}", last_err));
    }

    store.upsert_audit_rules_batch(&created_rules)?;

    // Immediately terminate existing established TCP connections (e.g. Lark WebSocket/TLS sessions)
    let _ = win_telemetry::terminate_tcp_connections_for_pids(live_pids, None);
    Ok(true)
}

pub fn ensure_blocked_components_covered(
    store: &Store,
    app_key: &str,
    app_name: &str,
    live_exes: &[String],
    live_pids: &[u32],
    has_external_tcp: bool,
) {
    let Ok(existing) = store.list_active_rules_for_app_type(app_key, "firewall_app") else {
        return;
    };
    if existing.is_empty() {
        return;
    }
    let covered: HashSet<String> = existing
        .iter()
        .map(|r| r.target.to_ascii_lowercase())
        .collect();
    let uncovered: Vec<String> = live_exes
        .iter()
        .filter_map(|exe| canonicalize_exe_for_firewall(exe))
        .filter(|valid| !covered.contains(&valid.to_ascii_lowercase()))
        .collect();

    if !uncovered.is_empty() {
        if let Ok(fw) = FirewallSession::open() {
            let mut created_rules = Vec::with_capacity(uncovered.len() * 2);
            for valid in uncovered {
                let _ = add_bidirectional_block_rule(
                    &fw,
                    app_key,
                    app_name,
                    &valid,
                    None,
                    "firewall_app",
                    &mut created_rules,
                );
            }
            if !created_rules.is_empty() {
                let _ = store.upsert_audit_rules_batch(&created_rules);
            }
        }
    }

    if has_external_tcp {
        let _ = win_telemetry::terminate_tcp_connections_for_pids(live_pids, None);
    }
}

pub fn set_ip_blocked(
    store: &Store,
    app_key: &str,
    app_name: &str,
    exe_paths: &[String],
    live_pids: &[u32],
    remote_ip: &str,
    blocked: bool,
) -> Result<bool, String> {
    let valid_ip = validate_ip_addr(remote_ip)?;
    let fw = FirewallSession::open()?;

    if blocked {
        let targets = expand_app_exe_targets(app_name, exe_paths, live_pids);
        let mut created_rules = Vec::new();
        let mut last_err = String::new();
        if !targets.is_empty() {
            for valid_exe in &targets {
                if let Err(e) = add_bidirectional_block_rule(
                    &fw,
                    app_key,
                    app_name,
                    valid_exe,
                    Some(&valid_ip),
                    "firewall_ip",
                    &mut created_rules,
                ) {
                    last_err = e;
                }
            }
        } else {
            let now = Utc::now().timestamp();
            for (dir, dir_tag) in [("out", "Out"), ("in", "In")] {
                let seed = format!("{}:{}:{}", app_key, valid_ip, dir);
                let rule_name = deterministic_rule_name(&format!("BlockIP{}", dir_tag), &seed);
                let rule_id = format!("fw_ip_{}_{}", app_key, deterministic_rule_name(dir_tag, &seed));
                match fw.add_block_rule(
                    &rule_name,
                    None,
                    Some(&valid_ip),
                    dir,
                    "KeepEye reversible IP block rule",
                ) {
                    Ok(()) => {
                        created_rules.push(AuditRule {
                            id: rule_id,
                            app_key: app_key.to_string(),
                            app_name: app_name.to_string(),
                            exe_path: String::new(),
                            rule_type: "firewall_ip".to_string(),
                            target: valid_ip.clone(),
                            rule_name,
                            original_value: "allow".to_string(),
                            active: true,
                            created_at: now,
                        });
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
        }
        if created_rules.is_empty() {
            return Err(format!("Failed to block IP (administrator privileges required): {}", last_err));
        }
        store.upsert_audit_rules_batch(&created_rules)?;
        let _ = win_telemetry::terminate_tcp_connections_for_pids(live_pids, Some(&valid_ip));
        Ok(true)
    } else {
        let active_rules = store.list_active_rules_for_app_type(app_key, "firewall_ip")?;
        let mut removed_ids = Vec::new();
        for rule in active_rules {
            if rule.target.eq_ignore_ascii_case(&valid_ip) {
                let _ = fw.remove_rule(&rule.rule_name);
                removed_ids.push(rule.id);
            }
        }
        if removed_ids.is_empty() {
            let legacy_name = deterministic_rule_name("BlockIP", &format!("{}:{}", app_key, valid_ip));
            let legacy_id = format!("fw_ip_{}_{}", app_key, valid_ip.replace(':', "_"));
            let _ = fw.remove_rule(&legacy_name);
            let _ = store.mark_audit_rule_inactive(&legacy_id);
        } else {
            store.mark_audit_rules_inactive_batch(&removed_ids)?;
        }
        Ok(false)
    }
}

static NET_DIAG_CACHE: std::sync::OnceLock<std::sync::Mutex<(std::time::Instant, Vec<String>)>> =
    std::sync::OnceLock::new();

pub fn diagnose_network_blocking(active_ips: &HashSet<(String, u16, String)>) -> Vec<String> {
    let mut warnings = {
        let cell = NET_DIAG_CACHE.get_or_init(|| {
            std::sync::Mutex::new((
                std::time::Instant::now() - std::time::Duration::from_secs(60),
                Vec::new(),
            ))
        });
        let mut guard = match cell.lock() {
            Ok(g) => g,
            Err(_) => return Vec::new(),
        };
        if guard.0.elapsed() >= std::time::Duration::from_secs(15) {
            let mut sys_warnings = Vec::new();
            #[cfg(windows)]
            {
                let profiles = [
                    ("DomainProfile", "Domain"),
                    ("StandardProfile", "Private"),
                    ("PublicProfile", "Public"),
                ];
                for (key_name, label) in profiles {
                    let sub = format!(
                        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{}",
                        key_name
                    );
                    if read_reg_u32(true, &sub, "EnableFirewall") == Some(0) {
                        sys_warnings.push(format!("Windows Firewall profile \"{}\" is disabled; blocking rules may not take effect", label));
                    }
                    if let Some(ex) = read_reg_string(true, &sub, "ExcludedInterfaces")
                        .or_else(|| read_reg_string(true, &sub, "DisabledInterfaceAliases"))
                    {
                        if !ex.trim().is_empty() && !ex.trim().eq_ignore_ascii_case("NotConfigured") {
                            sys_warnings.push(format!("Firewall profile \"{}\" excludes interfaces ({}); traffic may bypass blocking", label, ex.trim()));
                        }
                    }
                }
                if read_reg_u32(
                    false,
                    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                    "ProxyEnable",
                ) == Some(1)
                {
                    sys_warnings.push("System HTTP/local proxy is enabled; proxied loopback traffic may bypass per-app firewall rules".to_string());
                }
            }
            guard.1 = sys_warnings;
            guard.0 = std::time::Instant::now();
        }
        guard.1.clone()
    };

    let has_loopback = active_ips
        .iter()
        .any(|(ip, _, _)| ip == "127.0.0.1" || ip == "::1");
    if has_loopback {
        warnings.push("App has local loopback connections (127.0.0.1/::1); proxy/TUN forwarding may bypass standard firewall rules".to_string());
    }
    warnings
}

fn remove_firewall_rule_by_name(fw: &FirewallSession, rule_name: &str) -> Result<(), String> {
    fw.remove_rule(rule_name)
}

pub fn list_startup_entries_for_app(
    store: &Store,
    app_key: &str,
    app_name: &str,
    exe_paths: &[String],
) -> Vec<StartupEntry> {
    let mut entries = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    let lower_exes: Vec<String> = exe_paths.iter().map(|e| e.to_ascii_lowercase()).collect();
    let lower_basenames: Vec<String> = exe_paths
        .iter()
        .filter_map(|e| Path::new(e).file_name().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()))
        .collect();
    let lower_name = app_name.to_ascii_lowercase();
    let matches_app = |cmd: &str| -> bool {
        let extracted = extract_exe_from_command(cmd)
            .unwrap_or_else(|| cmd.to_string())
            .to_ascii_lowercase();
        lower_exes.iter().any(|le| !le.is_empty() && extracted == *le)
            || lower_basenames.iter().any(|bn| {
                !bn.is_empty() && (extracted.ends_with(&format!("\\{}", bn)) || extracted == *bn)
            })
            || (!lower_name.is_empty()
                && (extracted.ends_with(&format!("\\{}.exe", lower_name))
                    || extracted.contains(&format!("\\{}\\", lower_name))))
    };

    #[cfg(windows)]
    {
        for (hive_name, is_hklm) in [("HKCU", false), ("HKLM", true)] {
            let subkey = r"Software\Microsoft\Windows\CurrentVersion\Run";
            for (val_name, val_data) in read_reg_string_values(is_hklm, subkey) {
                if matches_app(&val_data) {
                    let source = if is_hklm { "hklm_run" } else { "hkcu_run" };
                    let id = format!("{}:{}", hive_name, val_name);
                    if seen_ids.insert(id.clone()) {
                        entries.push(StartupEntry {
                            id,
                            source: source.to_string(),
                            name: val_name,
                            command: val_data,
                            enabled: true,
                            rule_id: None,
                        });
                    }
                }
            }
        }

        if let Some(appdata) = std::env::var_os("APPDATA") {
            let dir = PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(rd) = std::fs::read_dir(&dir) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().to_string();
                    let f_low = fname.to_ascii_lowercase();
                    let stem = lower_name.trim_end_matches(".exe");
                    if !stem.is_empty() && f_low.contains(stem) {
                        let id = format!("folder:{}", ent.path().to_string_lossy());
                        if seen_ids.insert(id.clone()) {
                            entries.push(StartupEntry {
                                id,
                                source: "startup_folder".to_string(),
                                name: fname,
                                command: ent.path().to_string_lossy().to_string(),
                                enabled: true,
                                rule_id: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // Include any disabled startup entries recorded by KeepEye for this app
    if let Ok(rules) = store.list_audit_rules(true) {
        for r in rules {
            if r.app_key == app_key
                && matches!(
                    r.rule_type.as_str(),
                    "startup_reg" | "startup_folder" | "scheduled_task"
                )
            {
                let source = match r.rule_type.as_str() {
                    "startup_reg" => {
                        if r.target.starts_with("HKLM") {
                            "hklm_run"
                        } else {
                            "hkcu_run"
                        }
                    }
                    "startup_folder" => "startup_folder",
                    _ => "scheduled_task",
                };
                entries.push(StartupEntry {
                    id: r.target.clone(),
                    source: source.to_string(),
                    name: r.rule_name.clone(),
                    command: r.original_value.clone(),
                    enabled: false,
                    rule_id: Some(r.id),
                });
            }
        }
    }

    entries
}

pub fn toggle_startup_entry(
    store: &Store,
    app_key: &str,
    app_name: &str,
    exe_path: &str,
    entry: &StartupEntry,
    enable: bool,
) -> Result<(), String> {
    if enable {
        if let Some(ref rid) = entry.rule_id {
            return restore_audit_rule(store, rid);
        }
        return Ok(());
    }

    match entry.source.as_str() {
        "hkcu_run" | "hklm_run" => {
            let is_hklm = entry.source == "hklm_run";
            let subkey = r"Software\Microsoft\Windows\CurrentVersion\Run";
            let backup = RegistryBackup {
                hive: if is_hklm { "HKLM" } else { "HKCU" }.to_string(),
                subkey: subkey.to_string(),
                value_name: entry.name.clone(),
                value_data: entry.command.clone(),
            };
            #[cfg(windows)]
            delete_reg_value(is_hklm, subkey, &entry.name)?;
            let id = format!("startup_reg_{}", deterministic_rule_name("Run", &entry.id));
            store.upsert_audit_rule(&AuditRule {
                id,
                app_key: app_key.to_string(),
                app_name: app_name.to_string(),
                exe_path: exe_path.to_string(),
                rule_type: "startup_reg".to_string(),
                target: entry.id.clone(),
                rule_name: entry.name.clone(),
                original_value: serde_json::to_string(&backup).unwrap_or_default(),
                active: true,
                created_at: Utc::now().timestamp(),
            })?;
            Ok(())
        }
        "startup_folder" => {
            let src = PathBuf::from(&entry.command);
            if !src.exists() {
                return Err("Startup folder entry no longer exists".to_string());
            }
            let backup_dir = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join("KeepEye")
                .join("disabled_startup");
            std::fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
            let dst = backup_dir.join(
                src.file_name()
                    .ok_or_else(|| "Invalid startup file name".to_string())?,
            );
            std::fs::rename(&src, &dst).map_err(|e| format!("Failed to move startup entry: {}", e))?;
            let backup = StartupFileBackup {
                original_path: src.to_string_lossy().to_string(),
                backup_path: dst.to_string_lossy().to_string(),
            };
            let id = format!("startup_dir_{}", deterministic_rule_name("Dir", &entry.id));
            store.upsert_audit_rule(&AuditRule {
                id,
                app_key: app_key.to_string(),
                app_name: app_name.to_string(),
                exe_path: exe_path.to_string(),
                rule_type: "startup_folder".to_string(),
                target: entry.id.clone(),
                rule_name: entry.name.clone(),
                original_value: serde_json::to_string(&backup).unwrap_or_default(),
                active: true,
                created_at: Utc::now().timestamp(),
            })?;
            Ok(())
        }
        "scheduled_task" => {
            let valid = validate_task_name(&entry.name)?;
            let out = hidden_cmd("schtasks")
                .args(["/Change", "/TN", &valid, "/DISABLE"])
                .output()
                .map_err(|e| format!("Failed to disable scheduled task: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "Failed to disable scheduled task: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            let id = format!("task_{}", deterministic_rule_name("Task", &valid));
            store.upsert_audit_rule(&AuditRule {
                id,
                app_key: app_key.to_string(),
                app_name: app_name.to_string(),
                exe_path: exe_path.to_string(),
                rule_type: "scheduled_task".to_string(),
                target: valid.clone(),
                rule_name: valid,
                original_value: "enabled".to_string(),
                active: true,
                created_at: Utc::now().timestamp(),
            })?;
            Ok(())
        }
        _ => Err("Unsupported startup entry type".to_string()),
    }
}

pub fn list_privacy_capabilities_for_app(exe_paths: &[String]) -> Vec<PrivacyCapability> {
    let mut caps = Vec::new();
    for &(cap, label, uri) in PRIVACY_CAPABILITIES {
        let mut global_allowed = true;
        let mut last_start_ms: Option<i64> = None;
        let mut last_stop_ms: Option<i64> = None;

        #[cfg(windows)]
        {
            let base = format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
                cap
            );
            if let Some(val) = read_reg_string(false, &base, "Value") {
                global_allowed = !val.eq_ignore_ascii_case("Deny");
            }
            for exe_path in exe_paths {
                let encoded_exe = exe_path.replace('\\', "#").replace('/', "#");
                if !encoded_exe.is_empty() {
                    let np_key = format!(r"{}\NonPackaged\{}", base, encoded_exe);
                    if let Some(ft) = read_reg_u64(false, &np_key, "LastUsedTimeStart") {
                        let ts_ms = filetime_to_unix_ms(ft);
                        if ts_ms > last_start_ms {
                            last_start_ms = ts_ms;
                            last_stop_ms = read_reg_u64(false, &np_key, "LastUsedTimeStop")
                                .and_then(filetime_to_unix_ms);
                        }
                    }
                }
            }
        }

        let in_use = match (last_start_ms, last_stop_ms) {
            (Some(s), None) => s > 0,
            (Some(s), Some(e)) => e < s,
            _ => false,
        };

        caps.push(PrivacyCapability {
            capability: cap.to_string(),
            label: label.to_string(),
            global_allowed,
            last_used_start: last_start_ms.map(|ms| ms / 1000),
            last_used_stop: last_stop_ms.map(|ms| ms / 1000),
            last_used_start_ms: last_start_ms,
            last_used_stop_ms: last_stop_ms,
            in_use,
            settings_uri: uri.to_string(),
            can_toggle: true,
        });
    }
    caps
}

pub fn snapshot_all_privacy_usages() -> Vec<ConsentStoreUsage> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        for &(cap, label, _) in PRIVACY_CAPABILITIES {
            let base = format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
                cap
            );
            // NonPackaged Win32 executables
            let np_base = format!(r"{}\NonPackaged", base);
            for sub in enum_reg_subkeys(false, &np_base) {
                let np_key = format!(r"{}\{}", np_base, sub);
                if let Some(start_ft) = read_reg_u64(false, &np_key, "LastUsedTimeStart") {
                    if let Some(started_at_ms) = filetime_to_unix_ms(start_ft) {
                        let stop_ft = read_reg_u64(false, &np_key, "LastUsedTimeStop").unwrap_or(0);
                        let ended_at_ms = filetime_to_unix_ms(stop_ft).filter(|&e| e >= started_at_ms);
                        let exe_path = sub.replace('#', "\\");
                        let display_name = Path::new(&exe_path)
                            .file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or(&sub)
                            .to_string();
                        out.push(ConsentStoreUsage {
                            capability: cap.to_string(),
                            label: label.to_string(),
                            exe_path,
                            display_name,
                            is_packaged: false,
                            started_at_ms,
                            ended_at_ms,
                            in_use: ended_at_ms.is_none(),
                        });
                    }
                }
            }
            // Packaged UWP/Store apps
            for sub in enum_reg_subkeys(false, &base) {
                if sub.eq_ignore_ascii_case("NonPackaged") {
                    continue;
                }
                let pkg_key = format!(r"{}\{}", base, sub);
                if let Some(start_ft) = read_reg_u64(false, &pkg_key, "LastUsedTimeStart") {
                    if let Some(started_at_ms) = filetime_to_unix_ms(start_ft) {
                        let stop_ft = read_reg_u64(false, &pkg_key, "LastUsedTimeStop").unwrap_or(0);
                        let ended_at_ms = filetime_to_unix_ms(stop_ft).filter(|&e| e >= started_at_ms);
                        let display_name = sub.split('_').next().unwrap_or(&sub).to_string();
                        out.push(ConsentStoreUsage {
                            capability: cap.to_string(),
                            label: label.to_string(),
                            exe_path: format!("pkg:{}", sub),
                            display_name,
                            is_packaged: true,
                            started_at_ms,
                            ended_at_ms,
                            in_use: ended_at_ms.is_none(),
                        });
                    }
                }
            }
        }
    }
    out
}

pub fn toggle_privacy_capability(
    store: &Store,
    capability: &str,
    allow: bool,
) -> Result<(), String> {
    let Some(&(cap, label, _)) = PRIVACY_CAPABILITIES.iter().find(|&&(c, _, _)| c == capability) else {
        return Err("Unsupported privacy capability".to_string());
    };
    let subkey = format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
        cap
    );
    #[cfg(windows)]
    let prev = read_reg_string(false, &subkey, "Value").unwrap_or_else(|| "Allow".to_string());
    #[cfg(not(windows))]
    let prev = "Allow".to_string();

    let new_val = if allow { "Allow" } else { "Deny" };
    #[cfg(windows)]
    write_reg_string(false, &subkey, "Value", new_val)?;

    let rule_id = format!("privacy_{}", cap);
    if !allow {
        store.upsert_audit_rule(&AuditRule {
            id: rule_id,
            app_key: "*".to_string(),
            app_name: "System Privacy Policy".to_string(),
            exe_path: String::new(),
            rule_type: "privacy_cap".to_string(),
            target: cap.to_string(),
            rule_name: format!("{} ({})", label, cap),
            original_value: prev,
            active: true,
            created_at: Utc::now().timestamp(),
        })?;
    } else {
        store.mark_audit_rule_inactive(&rule_id)?;
    }
    Ok(())
}

pub fn open_privacy_settings(uri: &str) -> Result<(), String> {
    if !PRIVACY_CAPABILITIES.iter().any(|&(_, _, allowed)| allowed == uri) {
        return Err("Refused to open non-allowlisted system settings URI".to_string());
    }
    #[cfg(windows)]
    unsafe {
        use windows::core::PCWSTR;
        use windows::Win32::UI::Shell::ShellExecuteW;
        use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let uri_w: Vec<u16> = uri.encode_utf16().chain(Some(0)).collect();
        let verb: Vec<u16> = "open".encode_utf16().chain(Some(0)).collect();
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(uri_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
    }
    Ok(())
}

pub fn suspend_or_resume_pids(pids: &[u32], name: &str, suspend: bool) -> Result<usize, String> {
    if pids.is_empty() {
        return Err("App is not currently running".to_string());
    }
    let mut touched = 0usize;
    for &pid in pids {
        if is_critical_protected_process(pid, name) {
            return Err(format!("Refused to modify protected system process: {}", name));
        }
        #[cfg(windows)]
        unsafe {
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
            use windows::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

            let Ok(h) = OpenProcess(PROCESS_SUSPEND_RESUME, false, pid) else {
                continue;
            };
            let ntdll: Vec<u16> = "ntdll.dll".encode_utf16().chain(Some(0)).collect();
            if let Ok(module) = LoadLibraryW(windows::core::PCWSTR(ntdll.as_ptr())) {
                let fn_name = if suspend {
                    windows::core::s!("NtSuspendProcess")
                } else {
                    windows::core::s!("NtResumeProcess")
                };
                if let Some(addr) = GetProcAddress(module, fn_name) {
                    let f: extern "system" fn(windows::Win32::Foundation::HANDLE) -> i32 =
                        std::mem::transmute(addr);
                    if f(h) == 0 {
                        touched += 1;
                    }
                }
            }
            let _ = CloseHandle(h);
        }
    }
    if touched == 0 {
        return Err("Process action failed (administrator privileges may be required)".to_string());
    }
    Ok(touched)
}

pub fn terminate_pids(pids: &[u32], name: &str) -> Result<usize, String> {
    if pids.is_empty() {
        return Err("App is not currently running".to_string());
    }
    let mut killed = 0usize;
    for &pid in pids {
        if is_critical_protected_process(pid, name) {
            return Err(format!("Refused to terminate protected system process: {}", name));
        }
        #[cfg(windows)]
        unsafe {
            use windows::Win32::Foundation::CloseHandle;
            use windows::Win32::System::Threading::{
                OpenProcess, TerminateProcess, PROCESS_TERMINATE,
            };
            if let Ok(h) = OpenProcess(PROCESS_TERMINATE, false, pid) {
                if TerminateProcess(h, 1).is_ok() {
                    killed += 1;
                }
                let _ = CloseHandle(h);
            }
        }
    }
    if killed == 0 {
        return Err("Failed to end process (administrator privileges required or process exited)".to_string());
    }
    Ok(killed)
}

fn restore_audit_rule_inner(
    store: &Store,
    rule_id: &str,
    fw_session: &mut Option<FirewallSession>,
) -> Result<(), String> {
    let Some(rule) = store.get_audit_rule(rule_id)? else {
        return Err("Permission rule record not found".to_string());
    };
    if !rule.active {
        return Ok(());
    }

    match rule.rule_type.as_str() {
        "firewall_app" | "firewall_ip" => {
            if fw_session.is_none() {
                *fw_session = Some(FirewallSession::open()?);
            }
            if let Some(ref fw) = fw_session {
                remove_firewall_rule_by_name(fw, &rule.rule_name)?;
            }
        }
        "startup_reg" => {
            let backup: RegistryBackup = serde_json::from_str(&rule.original_value)
                .map_err(|e| format!("Failed to parse startup backup: {}", e))?;
            #[cfg(windows)]
            write_reg_string(
                backup.hive.eq_ignore_ascii_case("HKLM"),
                &backup.subkey,
                &backup.value_name,
                &backup.value_data,
            )?;
        }
        "startup_folder" => {
            let backup: StartupFileBackup = serde_json::from_str(&rule.original_value)
                .map_err(|e| format!("Failed to parse startup file backup: {}", e))?;
            if Path::new(&backup.backup_path).exists() {
                std::fs::rename(&backup.backup_path, &backup.original_path)
                    .map_err(|e| format!("Failed to restore startup file: {}", e))?;
            }
        }
        "scheduled_task" => {
            let valid = validate_task_name(&rule.target)?;
            let out = hidden_cmd("schtasks")
                .args(["/Change", "/TN", &valid, "/ENABLE"])
                .output()
                .map_err(|e| format!("Failed to restore scheduled task: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "Failed to restore scheduled task: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
        }
        "privacy_cap" => {
            let subkey = format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\{}",
                rule.target
            );
            #[cfg(windows)]
            write_reg_string(false, &subkey, "Value", &rule.original_value)?;
        }
        _ => {}
    }

    store.mark_audit_rule_inactive(&rule.id)?;
    Ok(())
}

pub fn restore_audit_rule(store: &Store, rule_id: &str) -> Result<(), String> {
    let mut fw_session = None;
    restore_audit_rule_inner(store, rule_id, &mut fw_session)
}

pub fn restore_all_audit_rules(store: &Store) -> Result<usize, String> {
    let rules = store.list_audit_rules(true)?;
    let mut fw_session = None;
    let mut restored = 0usize;
    let mut errors = Vec::new();
    for r in rules {
        match restore_audit_rule_inner(store, &r.id, &mut fw_session) {
            Ok(()) => restored += 1,
            Err(e) => errors.push(format!("{}: {}", r.rule_name, e)),
        }
    }
    if !errors.is_empty() && restored == 0 {
        return Err(errors.join("；"));
    }
    Ok(restored)
}

static SERVICES_CACHE: std::sync::OnceLock<std::sync::Mutex<(std::time::Instant, Vec<ServiceEntry>)>> =
    std::sync::OnceLock::new();

pub fn list_services_for_app(app_name: &str, exe_paths: &[String]) -> Vec<ServiceEntry> {
    #[cfg(not(windows))]
    {
        let _ = (app_name, exe_paths);
        return Vec::new();
    }

    #[cfg(windows)]
    {
        let all = {
            let cell = SERVICES_CACHE.get_or_init(|| {
                std::sync::Mutex::new((
                    std::time::Instant::now() - std::time::Duration::from_secs(120),
                    Vec::new(),
                ))
            });
            let mut guard = match cell.lock() {
                Ok(g) => g,
                Err(_) => return Vec::new(),
            };
            if guard.0.elapsed() >= std::time::Duration::from_secs(60) {
                guard.1 = enumerate_windows_services();
                guard.0 = std::time::Instant::now();
            }
            guard.1.clone()
        };

        let dirs: Vec<String> = exe_paths
            .iter()
            .filter_map(|p| Path::new(p).parent().map(|d| d.to_string_lossy().to_ascii_lowercase()))
            .filter(|d| d.len() > 10 && !d.ends_with(r"\windows\system32"))
            .collect();
        let basenames: Vec<String> = exe_paths
            .iter()
            .filter_map(|p| Path::new(p).file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
            .collect();
        let brand = app_name
            .trim()
            .trim_end_matches(".exe")
            .to_ascii_lowercase();

        all.into_iter()
            .filter(|s| {
                let img = s.image_path.to_ascii_lowercase().replace('/', "\\");
                if img.is_empty() {
                    return false;
                }
                if img.contains(r"\windows\system32\drivers\")
                    && !basenames.iter().any(|b| img.contains(b))
                {
                    return false;
                }
                dirs.iter().any(|d| img.contains(d))
                    || basenames.iter().any(|b| img.contains(b))
                    || (brand.len() >= 4
                        && !matches!(brand.as_str(), "microsoft" | "windows" | "google" | "system")
                        && (img.contains(&brand)
                            || s.display_name.to_ascii_lowercase().contains(&brand)))
            })
            .take(20)
            .collect()
    }
}

#[cfg(windows)]
fn enumerate_windows_services() -> Vec<ServiceEntry> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    };

    let mut out = Vec::new();
    let root_sub: Vec<u16> = r"SYSTEM\CurrentControlSet\Services"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
        let mut hroot = HKEY::default();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(root_sub.as_ptr()), 0, KEY_READ, &mut hroot).is_err() {
            return out;
        }
        let mut idx = 0u32;
        while idx < 1500 {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let err = RegEnumKeyExW(
                hroot,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if err.is_err() {
                break;
            }
            let svc_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{}", svc_name);
            let svc_type = read_reg_u32(true, &subkey, "Type").unwrap_or(0);
            let kind = if svc_type == 1 || svc_type == 2 {
                "kernel_driver"
            } else if svc_type == 16 || svc_type == 32 {
                "service"
            } else {
                idx += 1;
                continue;
            };
            let image_path = read_reg_string(true, &subkey, "ImagePath").unwrap_or_default();
            if !image_path.is_empty() {
                let display_name = read_reg_string(true, &subkey, "DisplayName")
                    .filter(|s| !s.starts_with('@'))
                    .unwrap_or_else(|| svc_name.clone());
                let start = match read_reg_u32(true, &subkey, "Start").unwrap_or(4) {
                    0 => "boot",
                    1 => "system",
                    2 => "auto",
                    3 => "manual",
                    _ => "disabled",
                };
                out.push(ServiceEntry {
                    name: svc_name,
                    display_name,
                    image_path,
                    kind: kind.to_string(),
                    start_type: start.to_string(),
                });
            }
            idx += 1;
        }
        let _ = RegCloseKey(hroot);
    }
    out
}

#[cfg(windows)]
fn read_reg_u32(is_hklm: bool, subkey: &str, value_name: &str) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_VALUE_TYPE,
    };
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let mut buf = [0u8; 4];
        let mut len = buf.len() as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if ok && len == 4 {
            Some(u32::from_le_bytes(buf))
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn filetime_to_unix_ms(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    // Windows FILETIME epoch: 1601-01-01 in 100ns ticks
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ft <= EPOCH_DIFF_100NS {
        return None;
    }
    Some(((ft - EPOCH_DIFF_100NS) / 10_000) as i64)
}

#[cfg(windows)]
fn enum_reg_subkeys(is_hklm: bool, subkey: &str) -> Vec<String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ,
    };
    let mut out = Vec::new();
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return out;
        }
        let mut idx = 0u32;
        while idx < 512 {
            let mut name_buf = [0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let err = RegEnumKeyExW(
                hkey,
                idx,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if err.is_err() {
                break;
            }
            out.push(String::from_utf16_lossy(&name_buf[..name_len as usize]));
            idx += 1;
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(windows)]
fn read_reg_string_values(is_hklm: bool, subkey: &str) -> Vec<(String, String)> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_SZ, REG_VALUE_TYPE,
    };
    let mut out = Vec::new();
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return out;
        }
        let mut idx = 0u32;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let mut data_buf = [0u8; 2048];
            let mut data_len = data_buf.len() as u32;
            let mut val_type = REG_VALUE_TYPE::default();
            let err = RegEnumValueW(
                hkey,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                Some(&mut val_type.0),
                Some(data_buf.as_mut_ptr()),
                Some(&mut data_len),
            );
            if err.is_err() {
                break;
            }
            if val_type == REG_SZ {
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let words: Vec<u16> = data_buf[..data_len as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&w| w != 0)
                    .collect();
                let val = String::from_utf16_lossy(&words);
                out.push((name, val));
            }
            idx += 1;
        }
        let _ = RegCloseKey(hkey);
    }
    out
}

#[cfg(windows)]
fn read_reg_string(is_hklm: bool, subkey: &str, value_name: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_VALUE_TYPE,
    };
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let mut buf = [0u8; 512];
        let mut len = buf.len() as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if !ok {
            return None;
        }
        let words: Vec<u16> = buf[..len as usize]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&w| w != 0)
            .collect();
        Some(String::from_utf16_lossy(&words))
    }
}

#[cfg(windows)]
fn read_reg_u64(is_hklm: bool, subkey: &str, value_name: &str) -> Option<u64> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_VALUE_TYPE,
    };
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let mut buf = [0u8; 8];
        let mut len = buf.len() as u32;
        let mut ty = REG_VALUE_TYPE::default();
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(val_w.as_ptr()),
            None,
            Some(&mut ty),
            Some(buf.as_mut_ptr()),
            Some(&mut len),
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        if ok && len == 8 {
            Some(u64::from_le_bytes(buf))
        } else {
            None
        }
    }
}

#[cfg(windows)]
fn write_reg_string(is_hklm: bool, subkey: &str, value_name: &str, data: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    let data_w: Vec<u16> = data.encode_utf16().chain(Some(0)).collect();
    let bytes: &[u8] =
        unsafe { std::slice::from_raw_parts(data_w.as_ptr() as *const u8, data_w.len() * 2) };
    unsafe {
        let mut hkey = HKEY::default();
        let err = RegCreateKeyExW(
            root,
            PCWSTR(sub_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if err.is_err() {
            return Err("Failed to write registry key (administrator privileges may be required)".to_string());
        }
        let set_err = RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_SZ, Some(bytes));
        let _ = RegCloseKey(hkey);
        if set_err.is_err() {
            return Err("Failed to set registry value".to_string());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn delete_reg_value(is_hklm: bool, subkey: &str, value_name: &str) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_SET_VALUE,
    };
    let root: HKEY = if is_hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER };
    let sub_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let val_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(sub_w.as_ptr()), 0, KEY_SET_VALUE, &mut hkey).is_err() {
            return Err("Failed to open registry key (administrator privileges may be required)".to_string());
        }
        let del = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
        let _ = RegCloseKey(hkey);
        if del.is_err() {
            return Err("Failed to delete startup registry value".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_prefix_guard_only_allows_keepeye_and_legacy_quietlens() {
        assert!(validate_keepeye_rule_prefix("KeepEye_BlockAppOut_1234").is_ok());
        assert!(validate_keepeye_rule_prefix("QuietLens_BlockApp_5678").is_ok());
        assert!(validate_keepeye_rule_prefix("Windows Defender Firewall Rule").is_err());
        assert!(validate_keepeye_rule_prefix("").is_err());
    }
}
