use crate::classifier::{
    deterministic_rule_name, extract_exe_from_command, is_critical_protected_process,
    validate_exe_path, validate_ip_addr, validate_task_name,
};
use crate::models::{AuditRule, PrivacyCapability, ServiceEntry, StartupEntry};
use crate::storage::Store;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const PRIVACY_CAPABILITIES: &[(&str, &str, &str)] = &[
    ("webcam", "摄像头", "ms-settings:privacy-webcam"),
    ("microphone", "麦克风", "ms-settings:privacy-microphone"),
    ("location", "位置信息", "ms-settings:privacy-location"),
    ("broadFileSystemAccess", "广泛文件系统访问", "ms-settings:privacy-broadfilesystemaccess"),
    ("documentsLibrary", "文档库", "ms-settings:privacy-documents"),
    ("picturesLibrary", "图片库", "ms-settings:privacy-pictures"),
];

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

pub fn set_app_network_blocked(
    store: &Store,
    app_key: &str,
    app_name: &str,
    exe_paths: &[String],
    blocked: bool,
) -> Result<bool, String> {
    if !blocked {
        let active_rules = store.list_active_rules_for_app_type(app_key, "firewall_app")?;
        if active_rules.is_empty() {
            let legacy_name = deterministic_rule_name("BlockApp", app_key);
            let _ = remove_firewall_rule_by_name(&legacy_name);
            return Ok(false);
        }
        for rule in active_rules {
            let _ = remove_firewall_rule_by_name(&rule.rule_name);
            let _ = store.mark_audit_rule_inactive(&rule.id);
        }
        return Ok(false);
    }

    let mut targets = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for p in exe_paths {
        if let Ok(valid) = validate_exe_path(p) {
            if seen.insert(valid.to_ascii_lowercase()) {
                targets.push(valid);
            }
        }
    }
    if targets.is_empty() {
        return Err("没有可配置的 .exe 组件路径".to_string());
    }

    let mut created = 0usize;
    let mut last_err = String::new();
    for valid_exe in targets {
        let seed = format!("{}:{}", app_key, valid_exe.to_ascii_lowercase());
        let rule_name = deterministic_rule_name("BlockApp", &seed);
        let rule_id = format!("fw_app_{}_{}", app_key, deterministic_rule_name("C", &seed));

        let _ = hidden_cmd("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)])
            .output();
        let out = hidden_cmd("netsh")
            .args([
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={}", rule_name),
                "dir=out",
                "action=block",
                &format!("program={}", valid_exe),
                "enable=yes",
                "profile=any",
                "description=KeepEye reversible outbound block rule",
            ])
            .output()
            .map_err(|e| format!("调用防火墙失败: {}", e))?;

        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr);
            let fallback = String::from_utf8_lossy(&out.stdout);
            last_err = format!("{} {}", msg.trim(), fallback.trim());
            continue;
        }

        store.upsert_audit_rule(&AuditRule {
            id: rule_id,
            app_key: app_key.to_string(),
            app_name: app_name.to_string(),
            exe_path: valid_exe.clone(),
            rule_type: "firewall_app".to_string(),
            target: valid_exe,
            rule_name,
            original_value: "allow".to_string(),
            active: true,
            created_at: Utc::now().timestamp(),
        })?;
        created += 1;
    }

    if created == 0 {
        return Err(format!("创建防火墙规则失败（需要管理员权限）: {}", last_err));
    }
    Ok(true)
}

pub fn set_ip_blocked(
    store: &Store,
    app_key: &str,
    app_name: &str,
    exe_path: &str,
    remote_ip: &str,
    blocked: bool,
) -> Result<bool, String> {
    let valid_ip = validate_ip_addr(remote_ip)?;
    let rule_name = deterministic_rule_name("BlockIP", &format!("{}:{}", app_key, valid_ip));
    let rule_id = format!("fw_ip_{}_{}", app_key, valid_ip.replace(':', "_"));

    if blocked {
        let mut args = vec![
            "advfirewall".to_string(),
            "firewall".to_string(),
            "add".to_string(),
            "rule".to_string(),
            format!("name={}", rule_name),
            "dir=out".to_string(),
            "action=block".to_string(),
            format!("remoteip={}", valid_ip),
            "enable=yes".to_string(),
            "profile=any".to_string(),
            "description=KeepEye reversible IP block rule".to_string(),
        ];
        if let Ok(valid_exe) = validate_exe_path(exe_path) {
            args.push(format!("program={}", valid_exe));
        }
        let _ = hidden_cmd("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", &format!("name={}", rule_name)])
            .output();
        let out = hidden_cmd("netsh")
            .args(&args)
            .output()
            .map_err(|e| format!("调用防火墙失败: {}", e))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stdout);
            return Err(format!("屏蔽 IP 失败（需要管理员权限）: {}", msg.trim()));
        }

        store.upsert_audit_rule(&AuditRule {
            id: rule_id,
            app_key: app_key.to_string(),
            app_name: app_name.to_string(),
            exe_path: exe_path.to_string(),
            rule_type: "firewall_ip".to_string(),
            target: valid_ip,
            rule_name,
            original_value: "allow".to_string(),
            active: true,
            created_at: Utc::now().timestamp(),
        })?;
        Ok(true)
    } else {
        remove_firewall_rule_by_name(&rule_name)?;
        store.mark_audit_rule_inactive(&rule_id)?;
        Ok(false)
    }
}

fn remove_firewall_rule_by_name(rule_name: &str) -> Result<(), String> {
    if !rule_name.starts_with("KeepEye_") && !rule_name.starts_with("QuietLens_") {
        return Err("拒绝删除非 KeepEye 创建的防火墙规则".to_string());
    }
    let out = hidden_cmd("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={}", rule_name),
        ])
        .output()
        .map_err(|e| format!("移除防火墙规则失败: {}", e))?;
    if !out.status.success() {
        let txt = String::from_utf8_lossy(&out.stdout);
        // Ignore "no rules match" when already deleted manually
        if !txt.to_ascii_lowercase().contains("no rules match") && !txt.contains("没有与指定标准相匹配的规则") {
            return Err(format!("移除防火墙规则失败: {}", txt.trim()));
        }
    }
    Ok(())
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
                return Err("启动文件夹条目已不存在".to_string());
            }
            let backup_dir = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
                .join("KeepEye")
                .join("disabled_startup");
            std::fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
            let dst = backup_dir.join(
                src.file_name()
                    .ok_or_else(|| "无效启动文件名".to_string())?,
            );
            std::fs::rename(&src, &dst).map_err(|e| format!("移动启动项失败: {}", e))?;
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
                .map_err(|e| format!("禁用计划任务失败: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "禁用计划任务失败: {}",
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
        _ => Err("不支持的启动项类型".to_string()),
    }
}

pub fn list_privacy_capabilities_for_app(exe_paths: &[String]) -> Vec<PrivacyCapability> {
    let mut caps = Vec::new();
    for &(cap, label, uri) in PRIVACY_CAPABILITIES {
        let mut global_allowed = true;
        let mut last_start: Option<i64> = None;
        let mut last_stop: Option<i64> = None;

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
                        let ts = filetime_to_unix(ft);
                        if ts > last_start {
                            last_start = ts;
                        }
                    }
                    if let Some(ft) = read_reg_u64(false, &np_key, "LastUsedTimeStop") {
                        let ts = filetime_to_unix(ft);
                        if ts > last_stop {
                            last_stop = ts;
                        }
                    }
                }
            }
        }

        caps.push(PrivacyCapability {
            capability: cap.to_string(),
            label: label.to_string(),
            global_allowed,
            last_used_start: last_start,
            last_used_stop: last_stop,
            settings_uri: uri.to_string(),
            can_toggle: true,
        });
    }
    caps
}

pub fn toggle_privacy_capability(
    store: &Store,
    capability: &str,
    allow: bool,
) -> Result<(), String> {
    let Some(&(cap, label, _)) = PRIVACY_CAPABILITIES.iter().find(|&&(c, _, _)| c == capability) else {
        return Err("不支持的隐私权限项".to_string());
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
            app_name: "系统隐私全局策略".to_string(),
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
        return Err("拒绝打开非允许列表内的系统设置 URI".to_string());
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
        return Err("当前程序未在运行".to_string());
    }
    let mut touched = 0usize;
    for &pid in pids {
        if is_critical_protected_process(pid, name) {
            return Err(format!("已拒绝操作受保护的系统核心进程: {}", name));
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
        return Err("操作失败（目标进程可能需要管理员权限）".to_string());
    }
    Ok(touched)
}

pub fn terminate_pids(pids: &[u32], name: &str) -> Result<usize, String> {
    if pids.is_empty() {
        return Err("当前程序未在运行".to_string());
    }
    let mut killed = 0usize;
    for &pid in pids {
        if is_critical_protected_process(pid, name) {
            return Err(format!("已拒绝结束受保护的系统核心进程: {}", name));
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
        return Err("结束进程失败（需要管理员权限或进程已退出）".to_string());
    }
    Ok(killed)
}

pub fn restore_audit_rule(store: &Store, rule_id: &str) -> Result<(), String> {
    let Some(rule) = store.get_audit_rule(rule_id)? else {
        return Err("未找到对应权限规则记录".to_string());
    };
    if !rule.active {
        return Ok(());
    }

    match rule.rule_type.as_str() {
        "firewall_app" | "firewall_ip" => {
            remove_firewall_rule_by_name(&rule.rule_name)?;
        }
        "startup_reg" => {
            let backup: RegistryBackup = serde_json::from_str(&rule.original_value)
                .map_err(|e| format!("解析启动项备份失败: {}", e))?;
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
                .map_err(|e| format!("解析启动文件备份失败: {}", e))?;
            if Path::new(&backup.backup_path).exists() {
                std::fs::rename(&backup.backup_path, &backup.original_path)
                    .map_err(|e| format!("还原启动文件失败: {}", e))?;
            }
        }
        "scheduled_task" => {
            let valid = validate_task_name(&rule.target)?;
            let out = hidden_cmd("schtasks")
                .args(["/Change", "/TN", &valid, "/ENABLE"])
                .output()
                .map_err(|e| format!("恢复计划任务失败: {}", e))?;
            if !out.status.success() {
                return Err(format!(
                    "恢复计划任务失败: {}",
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

pub fn restore_all_audit_rules(store: &Store) -> Result<usize, String> {
    let rules = store.list_audit_rules(true)?;
    let mut restored = 0usize;
    let mut errors = Vec::new();
    for r in rules {
        match restore_audit_rule(store, &r.id) {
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
fn filetime_to_unix(ft: u64) -> Option<i64> {
    if ft == 0 {
        return None;
    }
    // Windows FILETIME epoch: 1601-01-01 in 100ns ticks
    const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    if ft <= EPOCH_DIFF_100NS {
        return None;
    }
    Some(((ft - EPOCH_DIFF_100NS) / 10_000_000) as i64)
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
            return Err("写入注册表失败（可能需要管理员权限）".to_string());
        }
        let set_err = RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), 0, REG_SZ, Some(bytes));
        let _ = RegCloseKey(hkey);
        if set_err.is_err() {
            return Err("设置注册表键值失败".to_string());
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
            return Err("打开注册表项失败（可能需要管理员权限）".to_string());
        }
        let del = RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr()));
        let _ = RegCloseKey(hkey);
        if del.is_err() {
            return Err("删除启动项键值失败".to_string());
        }
    }
    Ok(())
}
