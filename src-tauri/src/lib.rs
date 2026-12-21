mod classifier;
mod etw;
mod models;
mod permissions;
mod storage;
mod win_telemetry;

use chrono::Utc;
use classifier::{
    classify_boundary_anomaly, classify_out_of_scope_access, classify_sensitive_path,
    derive_auto_allowed_roots, is_critical_protected_process, is_generic_shell_parent,
    is_helper_process_name, normalize_nt_device_path, pick_primary_exe, resolve_app_identity,
    AppIdentity,
};
use etw::EtwHandle;
use models::{
    AppDetail, AppSettings, AppSummary, AuditRule, PermissionInvocation, PermissionSnapshot,
    ProcessInfo, RawTelemetryEvent, ScopePolicy, StartupEntry, SystemStatus,
};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use storage::{Store, TelemetryBatch};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, RunEvent, State, WindowEvent,
};

struct LiveRuntime {
    running_pids: HashMap<String, Vec<u32>>,
    app_meta: HashMap<String, (String, String, bool, String, Vec<String>)>,
    active_ips: HashMap<String, HashSet<(String, u16, String)>>,
    dns_cache: HashMap<String, String>,
    prev_io: HashMap<u32, (u64, u64, u64, u64)>,
    suspended_apps: HashSet<String>,
}

struct AppState {
    store: Arc<Store>,
    runtime: Arc<RwLock<LiveRuntime>>,
    is_elevated: bool,
    is_paused: Arc<AtomicBool>,
    frontend_ready: Arc<AtomicBool>,
    tray_items: Mutex<Option<(MenuItem<tauri::Wry>, MenuItem<tauri::Wry>, MenuItem<tauri::Wry>)>>,
    etw: Mutex<EtwHandle>,
    started_at: Instant,
}

fn integrity_rank(level: &str) -> u8 {
    match level.trim() {
        "System" | "系统级权限" => 4,
        "Admin" | "Administrator" | "High" | "管理员权限" => 3,
        "Standard" | "Standard User" | "Medium" | "标准权限" | "标准" => 2,
        "Low" | "Low Integrity" | "低完整性" => 1,
        _ => 0,
    }
}

/// Resolves each running process into a unified software suite identity,
/// then applies parent-child inheritance (max depth 5) for helper/plugin child processes.
fn resolve_process_suites(procs: &[ProcessInfo]) -> HashMap<u32, AppIdentity> {
    let by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    let mut base: HashMap<u32, AppIdentity> = HashMap::with_capacity(procs.len());
    for p in procs {
        let id = resolve_app_identity(
            &p.name,
            &p.exe_path,
            p.product_name.as_deref(),
            p.company_name.as_deref(),
        );
        base.insert(p.pid, id);
    }

    let mut resolved = HashMap::with_capacity(procs.len());
    for p in procs {
        let own = base[&p.pid].clone();
        if own.is_system {
            resolved.insert(p.pid, own);
            continue;
        }
        let mut chosen = own.clone();
        let mut cur_ppid = p.parent_pid;
        for _ in 0..5 {
            let Some(parent) = by_pid.get(&cur_ppid) else {
                break;
            };
            if parent.pid <= 4 || parent.pid == p.pid || is_generic_shell_parent(&parent.name) {
                break;
            }
            if let Some(parent_id) = base.get(&parent.pid) {
                if !parent_id.is_system {
                    let same_company = match (&p.company_name, &parent.company_name) {
                        (Some(a), Some(b)) if !a.is_empty() && !b.is_empty() => {
                            a.eq_ignore_ascii_case(b)
                        }
                        _ => false,
                    };
                    if is_helper_process_name(&p.name) || same_company || parent_id.app_key == chosen.app_key {
                        chosen = parent_id.clone();
                    }
                }
            }
            cur_ppid = parent.parent_pid;
        }
        resolved.insert(p.pid, chosen);
    }
    resolved
}

fn spawn_collector(
    store: Arc<Store>,
    runtime: Arc<RwLock<LiveRuntime>>,
    is_paused: Arc<AtomicBool>,
    is_elevated: bool,
) -> EtwHandle {
    let device_map = win_telemetry::build_dos_device_map();
    let (tx, rx) = sync_channel::<RawTelemetryEvent>(8192);

    let etw_handle = if is_elevated {
        etw::start_etw(tx)
    } else {
        EtwHandle::inactive("Not running as administrator; operating in basic read-only monitoring mode".to_string())
    };
    let etw_is_active = etw_handle.active;

    std::thread::Builder::new()
        .name("keepeye-collector".into())
        .spawn(move || {
            let mut rx_opt = if etw_is_active { Some(rx) } else { None };
            let mut pid_to_app: HashMap<u32, (String, String, String)> = HashMap::new();
            let mut last_poll = Instant::now() - Duration::from_secs(10);
            let mut last_dns_poll = Instant::now() - Duration::from_secs(30);
            let mut last_flush = Instant::now() - Duration::from_secs(5);
            let mut last_prune = Instant::now();

            let mut scanned_module_pids: HashSet<u32> = HashSet::new();
            let mut seen_conns: HashSet<(String, String, u16, String)> = HashSet::new();
            let mut io_seeded_apps: HashSet<String> = HashSet::new();

            let mut path_acc: HashMap<(String, String), (u64, u64, u64, u64, Option<String>)> = HashMap::new();
            let mut net_acc: HashMap<(String, String, u16, String), (String, u64, u64)> = HashMap::new();
            let mut anomaly_acc: HashMap<(String, String), (String, String, u64)> = HashMap::new();
            let mut event_buf: Vec<(String, i64, u32, String, String, String, String, bool, Option<String>)> = Vec::new();
            let mut perm_inv_acc: Vec<(String, String, String, String, String, i64, Option<i64>, Option<i64>, String, String, String)> = Vec::new();
            let mut perm_inv_throttle: HashMap<(String, String, String), i64> = HashMap::new();
            let mut last_consent_state: HashMap<(String, String, String), (i64, Option<i64>)> = HashMap::new();
            let mut allowed_scopes_cache: HashMap<String, Vec<String>> = store.list_all_allowed_scopes();
            let mut last_scope_refresh = Instant::now();
            let mut apps_touched: HashMap<String, (String, String, HashSet<String>, bool, bool, String, i64)> = HashMap::new();

            loop {
                let mut disconnected = false;
                if let Some(ref rx_chan) = rx_opt {
                    match rx_chan.recv_timeout(Duration::from_millis(250)) {
                        Ok(first) => {
                            let mut queue = vec![first];
                            while queue.len() < 1024 {
                                match rx_chan.try_recv() {
                                    Ok(ev) => queue.push(ev),
                                    Err(_) => break,
                                }
                            }
                            if !is_paused.load(Ordering::Relaxed) {
                                let now_ms = Utc::now().timestamp_millis();
                                let dns_snap = runtime
                                    .read()
                                    .map(|r| r.dns_cache.clone())
                                    .unwrap_or_default();
                                for ev in queue {
                                    match ev {
                                        RawTelemetryEvent::DnsResolution { domain, ip } => {
                                            if let Ok(mut rt) = runtime.write() {
                                                if rt.dns_cache.len() > 8192 {
                                                    rt.dns_cache.clear();
                                                }
                                                rt.dns_cache.insert(ip, domain);
                                            }
                                        }
                                        RawTelemetryEvent::FileOp { ts_ms, pid, is_write, path, bytes } => {
                                            if let Some((app_key, app_name, pid_exe)) = pid_to_app.get(&pid) {
                                                let norm = normalize_nt_device_path(&path, &device_map);
                                                if !norm.is_empty() {
                                                    let op_kind = if is_write { "file_write" } else { "file_read" };
                                                    let mut matched_rule: Option<String> = None;
                                                    let mut matched_sev: Option<&str> = None;
                                                    let mut oos_reason: Option<String> = None;

                                                    if let Some(m) = classify_boundary_anomaly(op_kind, app_name, &norm, is_write) {
                                                        matched_rule = Some(m.rule_code.to_string());
                                                        matched_sev = Some(m.severity);
                                                        let a = anomaly_acc
                                                            .entry((app_key.clone(), m.rule_code.to_string()))
                                                            .or_insert_with(|| (m.severity.to_string(), norm.clone(), 0));
                                                        a.1 = norm.clone();
                                                        a.2 += 1;
                                                    } else {
                                                        let exe_list = apps_touched
                                                            .get(app_key)
                                                            .map(|t| t.2.iter().cloned().collect::<Vec<_>>())
                                                            .unwrap_or_else(|| if pid_exe.is_empty() { Vec::new() } else { vec![pid_exe.clone()] });
                                                        let user_roots = allowed_scopes_cache
                                                            .get(app_key)
                                                            .map(|v| v.as_slice())
                                                            .unwrap_or(&[]);
                                                        if let Some(oos) = classify_out_of_scope_access(app_name, &exe_list, user_roots, &norm, is_write) {
                                                            matched_rule = Some(oos.rule_code.to_string());
                                                            matched_sev = Some(oos.severity);
                                                            oos_reason = Some(oos.reason.clone());
                                                            let a = anomaly_acc
                                                                .entry((app_key.clone(), oos.rule_code.to_string()))
                                                                .or_insert_with(|| (oos.severity.to_string(), norm.clone(), 0));
                                                            a.1 = norm.clone();
                                                            a.2 += 1;
                                                        }
                                                    }

                                                    let entry = path_acc
                                                        .entry((app_key.clone(), norm.clone()))
                                                        .or_default();
                                                    if is_write {
                                                        entry.1 += 1;
                                                    } else {
                                                        entry.0 += 1;
                                                    }
                                                    entry.3 += bytes;
                                                    if entry.4.is_none() && oos_reason.is_some() {
                                                        entry.4 = oos_reason.clone();
                                                    }

                                                    let is_sens = matched_rule.is_some() || classify_sensitive_path(&norm).is_some();
                                                    if let (Some(ref rc), Some(sev)) = (&matched_rule, matched_sev) {
                                                        let tkey = (app_key.clone(), rc.clone(), norm.clone());
                                                        let should_log = perm_inv_throttle
                                                            .get(&tkey)
                                                            .map(|&last| ts_ms - last >= 60_000)
                                                            .unwrap_or(true);
                                                        if should_log && perm_inv_acc.len() < 120 {
                                                            if perm_inv_throttle.len() > 2048 {
                                                                perm_inv_throttle.clear();
                                                            }
                                                            perm_inv_throttle.insert(tkey, ts_ms);
                                                            perm_inv_acc.push((
                                                                app_key.clone(),
                                                                pid_exe.clone(),
                                                                "boundary".to_string(),
                                                                rc.clone(),
                                                                norm.clone(),
                                                                ts_ms,
                                                                Some(ts_ms),
                                                                Some(0),
                                                                "recorded".to_string(),
                                                                sev.to_string(),
                                                                oos_reason.clone().unwrap_or_else(|| if is_write { "Sensitive write".to_string() } else { "Sensitive read".to_string() }),
                                                            ));
                                                        }
                                                    }
                                                    if (is_sens || event_buf.len() < 140) && event_buf.len() < 320 {
                                                        let detail = oos_reason.unwrap_or_else(|| if is_write { "File write".to_string() } else { "File read".to_string() });
                                                        event_buf.push((
                                                            app_key.clone(),
                                                            ts_ms,
                                                            pid,
                                                            pid_exe.clone(),
                                                            op_kind.to_string(),
                                                            norm,
                                                            detail,
                                                            is_sens,
                                                            matched_rule,
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                        RawTelemetryEvent::RegistryOp { ts_ms, pid, key_path, is_write } => {
                                            if let Some((app_key, app_name, pid_exe)) = pid_to_app.get(&pid) {
                                                let mut matched_rule: Option<String> = None;
                                                let mut matched_sev: Option<&str> = None;
                                                if let Some(m) = classify_boundary_anomaly("registry", app_name, &key_path, is_write) {
                                                    matched_rule = Some(m.rule_code.to_string());
                                                    matched_sev = Some(m.severity);
                                                    let a = anomaly_acc
                                                        .entry((app_key.clone(), m.rule_code.to_string()))
                                                        .or_insert_with(|| (m.severity.to_string(), key_path.clone(), 0));
                                                    a.1 = key_path.clone();
                                                    a.2 += 1;
                                                }
                                                let entry = path_acc
                                                    .entry((app_key.clone(), key_path.clone()))
                                                    .or_default();
                                                entry.2 += 1;
                                                let is_sens = matched_rule.is_some() || classify_sensitive_path(&key_path).is_some();
                                                if let (Some(ref rc), Some(sev)) = (&matched_rule, matched_sev) {
                                                    let tkey = (app_key.clone(), rc.clone(), key_path.clone());
                                                    let should_log = perm_inv_throttle
                                                        .get(&tkey)
                                                        .map(|&last| ts_ms - last >= 60_000)
                                                        .unwrap_or(true);
                                                    if should_log && perm_inv_acc.len() < 120 {
                                                        perm_inv_throttle.insert(tkey, ts_ms);
                                                        perm_inv_acc.push((
                                                            app_key.clone(),
                                                            pid_exe.clone(),
                                                            "boundary".to_string(),
                                                            rc.clone(),
                                                            key_path.clone(),
                                                            ts_ms,
                                                            Some(ts_ms),
                                                            Some(0),
                                                            "recorded".to_string(),
                                                            sev.to_string(),
                                                            if is_write { "Sensitive registry write".to_string() } else { "Sensitive registry read".to_string() },
                                                        ));
                                                    }
                                                }
                                                if (is_sens || event_buf.len() < 140) && event_buf.len() < 320 {
                                                    event_buf.push((
                                                        app_key.clone(),
                                                        ts_ms,
                                                        pid,
                                                        pid_exe.clone(),
                                                        "registry".to_string(),
                                                        key_path,
                                                        if is_write { "Registry write" } else { "Registry read" }.to_string(),
                                                        is_sens,
                                                        matched_rule,
                                                    ));
                                                }
                                            }
                                        }
                                        RawTelemetryEvent::NetworkOp {
                                            ts_ms,
                                            pid,
                                            remote_ip,
                                            remote_port,
                                            protocol,
                                            bytes,
                                        } => {
                                            if let Some((app_key, app_name, pid_exe)) = pid_to_app.get(&pid) {
                                                let domain = dns_snap.get(&remote_ip).cloned().unwrap_or_default();
                                                let mut matched_rule: Option<String> = None;
                                                if !domain.is_empty() {
                                                    if let Some(m) = classify_boundary_anomaly("network", app_name, &domain, false) {
                                                        matched_rule = Some(m.rule_code.to_string());
                                                        let a = anomaly_acc
                                                            .entry((app_key.clone(), m.rule_code.to_string()))
                                                            .or_insert_with(|| (m.severity.to_string(), domain.clone(), 0));
                                                        a.1 = domain.clone();
                                                        a.2 += 1;
                                                    }
                                                }
                                                let entry = net_acc
                                                    .entry((app_key.clone(), remote_ip.clone(), remote_port, protocol.to_string()))
                                                    .or_insert_with(|| (domain.clone(), 0, 0));
                                                if entry.0.is_empty() && !domain.is_empty() {
                                                    entry.0 = domain.clone();
                                                }
                                                entry.1 += 1;
                                                entry.2 += bytes;
                                                if event_buf.len() < 320 {
                                                    event_buf.push((
                                                        app_key.clone(),
                                                        ts_ms,
                                                        pid,
                                                        pid_exe.clone(),
                                                        "network".to_string(),
                                                        format!("{}:{}", remote_ip, remote_port),
                                                        if domain.is_empty() {
                                                            format!("{} outbound", protocol)
                                                        } else {
                                                            format!("{} → {}", protocol, domain)
                                                        },
                                                        false,
                                                        matched_rule,
                                                    ));
                                                }
                                            }
                                        }
                                        RawTelemetryEvent::ProcessStart { ts_ms, pid, parent_pid, image_name } => {
                                            if let Some((app_key, app_name, pid_exe)) = pid_to_app.get(&parent_pid) {
                                                let norm = normalize_nt_device_path(&image_name, &device_map);
                                                let mut matched_rule: Option<String> = None;
                                                let mut is_sens = false;
                                                if let Some(m) = classify_boundary_anomaly("process", app_name, &norm, false) {
                                                    matched_rule = Some(m.rule_code.to_string());
                                                    is_sens = true;
                                                    let a = anomaly_acc
                                                        .entry((app_key.clone(), m.rule_code.to_string()))
                                                        .or_insert_with(|| (m.severity.to_string(), norm.clone(), 0));
                                                    a.1 = norm.clone();
                                                    a.2 += 1;
                                                    if perm_inv_acc.len() < 120 {
                                                        perm_inv_acc.push((
                                                            app_key.clone(),
                                                            pid_exe.clone(),
                                                            "boundary".to_string(),
                                                            m.rule_code.to_string(),
                                                            norm.clone(),
                                                            ts_ms,
                                                            Some(ts_ms),
                                                            Some(0),
                                                            "recorded".to_string(),
                                                            m.severity.to_string(),
                                                            "Spawned system recon process".to_string(),
                                                        ));
                                                    }
                                                }
                                                if event_buf.len() < 320 {
                                                    event_buf.push((
                                                        app_key.clone(),
                                                        ts_ms,
                                                        pid,
                                                        pid_exe.clone(),
                                                        "process".to_string(),
                                                        norm,
                                                        "Spawned child process".to_string(),
                                                        is_sens,
                                                        matched_rule,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                                let _ = now_ms;
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            disconnected = true;
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(250));
                }
                if disconnected {
                    rx_opt = None;
                }

                // Refresh local offline DNS cache every 10 seconds (and immediately on first poll)
                if last_dns_poll.elapsed() >= Duration::from_secs(10) && !is_paused.load(Ordering::Relaxed) {
                    last_dns_poll = Instant::now();
                    let fresh_dns = win_telemetry::read_local_dns_cache();
                    if !fresh_dns.is_empty() {
                        if let Ok(mut rt) = runtime.write() {
                            if rt.dns_cache.len() > 8192 {
                                rt.dns_cache.clear();
                            }
                            for (ip, dom) in fresh_dns {
                                rt.dns_cache.entry(ip).or_insert(dom);
                            }
                        }
                    }
                }

                // Refresh user-configured allowed scopes every 10s
                if last_scope_refresh.elapsed() >= Duration::from_secs(10) {
                    last_scope_refresh = Instant::now();
                    allowed_scopes_cache = store.list_all_allowed_scopes();
                }

                // Periodic Win32 snapshot (runs in both normal and elevated modes!)
                if last_poll.elapsed() >= Duration::from_secs(2) && !is_paused.load(Ordering::Relaxed) {
                    last_poll = Instant::now();
                    let now = Utc::now().timestamp();
                    let now_ms = Utc::now().timestamp_millis();
                    let procs = win_telemetry::snapshot_processes();
                    let conns = win_telemetry::snapshot_active_connections();
                    let suite_map = resolve_process_suites(&procs);

                    let mut new_running: HashMap<String, Vec<u32>> = HashMap::new();
                    let mut new_meta: HashMap<String, (String, String, bool, String, Vec<String>)> = HashMap::new();
                    let mut new_pid_map: HashMap<u32, (String, String, String)> = HashMap::new();
                    let mut prev_io_updates: HashMap<u32, (u64, u64, u64, u64)> = HashMap::new();
                    let mut live_pids: HashSet<u32> = HashSet::new();

                    let old_io = runtime
                        .read()
                        .map(|r| r.prev_io.clone())
                        .unwrap_or_default();

                    for p in &procs {
                        live_pids.insert(p.pid);
                        let id = suite_map[&p.pid].clone();
                        let key = id.app_key.clone();

                        new_running.entry(key.clone()).or_default().push(p.pid);
                        new_pid_map.insert(p.pid, (key.clone(), id.display_name.clone(), p.exe_path.clone()));

                        // Merge metadata (highest elevation / integrity / union privileges)
                        let meta_entry = new_meta
                            .entry(key.clone())
                            .or_insert_with(|| {
                                (
                                    id.display_name.clone(),
                                    p.exe_path.clone(),
                                    p.is_elevated,
                                    p.integrity_level.clone(),
                                    Vec::new(),
                                )
                            });
                        meta_entry.1 = pick_primary_exe(&id.display_name, &meta_entry.1, &p.exe_path);
                        meta_entry.2 |= p.is_elevated;
                        if integrity_rank(&p.integrity_level) > integrity_rank(&meta_entry.3) {
                            meta_entry.3 = p.integrity_level.clone();
                        }
                        for pr in &p.privileges {
                            if !meta_entry.4.contains(pr) {
                                meta_entry.4.push(pr.clone());
                            }
                        }

                        // Merge touched app record with all component exe paths
                        let touched = apps_touched.entry(key.clone()).or_insert_with(|| {
                            (
                                id.display_name.clone(),
                                p.exe_path.clone(),
                                HashSet::new(),
                                id.is_system,
                                p.is_elevated,
                                p.integrity_level.clone(),
                                now,
                            )
                        });
                        touched.1 = pick_primary_exe(&id.display_name, &touched.1, &p.exe_path);
                        if !p.exe_path.is_empty() {
                            touched.2.insert(p.exe_path.clone());
                        }
                        touched.4 |= p.is_elevated;
                        if integrity_rank(&p.integrity_level) > integrity_rank(&touched.5) {
                            touched.5 = p.integrity_level.clone();
                        }
                        touched.6 = now;

                        if !id.is_system && !p.exe_path.is_empty() && !etw_is_active {
                            // Normal-mode only: module directory scan & I/O delta/baseline so overview fills instantly
                            // without double-counting against real-time ETW file paths in Admin mode.
                            if scanned_module_pids.insert(p.pid) {
                                for dir in win_telemetry::snapshot_process_module_dirs(p.pid) {
                                    let entry = path_acc.entry((key.clone(), dir)).or_default();
                                    entry.0 += 1;
                                }
                            }

                            if let Some(&(pr, pw, prb, pwb)) = old_io.get(&p.pid) {
                                let dr = p.read_ops.saturating_sub(pr);
                                let dw = p.write_ops.saturating_sub(pw);
                                let drb = p.read_bytes.saturating_sub(prb);
                                let dwb = p.write_bytes.saturating_sub(pwb);
                                if dr > 0 || dw > 0 {
                                    let entry = path_acc
                                        .entry((key.clone(), p.exe_path.clone()))
                                        .or_default();
                                    entry.0 += dr.min(500);
                                    entry.1 += dw.min(500);
                                    entry.3 += drb + dwb;
                                    if event_buf.len() < 320 {
                                        event_buf.push((
                                            key.clone(),
                                            now_ms,
                                            p.pid,
                                            p.exe_path.clone(),
                                            if dw > dr { "file_write" } else { "file_read" }.to_string(),
                                            p.exe_path.clone(),
                                            format!("Cumulative I/O +{} read / +{} write", dr, dw),
                                            false,
                                            None,
                                        ));
                                    }
                                }
                            } else if (p.read_ops > 0 || p.write_ops > 0) && io_seeded_apps.insert(format!("{}:{}", key, p.pid)) {
                                let init_r = p.read_ops.min(240);
                                let init_w = p.write_ops.min(120);
                                let entry = path_acc
                                    .entry((key.clone(), p.exe_path.clone()))
                                    .or_default();
                                entry.0 += init_r;
                                entry.1 += init_w;
                                entry.3 += p.read_bytes.min(50 * 1024 * 1024) + p.write_bytes.min(20 * 1024 * 1024);
                                if event_buf.len() < 320 {
                                    event_buf.push((
                                        key.clone(),
                                        now_ms,
                                        p.pid,
                                        p.exe_path.clone(),
                                        "file_read".to_string(),
                                        p.exe_path.clone(),
                                        format!("Baseline snapshot (total {} read / {} write)", p.read_ops, p.write_ops),
                                        false,
                                        None,
                                    ));
                                }
                            }
                            prev_io_updates.insert(p.pid, (p.read_ops, p.write_ops, p.read_bytes, p.write_bytes));
                        }
                    }

                    scanned_module_pids.retain(|pid| live_pids.contains(pid));
                    io_seeded_apps.retain(|k| {
                        k.split(':')
                            .nth(1)
                            .and_then(|s| s.parse::<u32>().ok())
                            .map(|pid| live_pids.contains(&pid))
                            .unwrap_or(false)
                    });

                    let mut new_active_ips: HashMap<String, HashSet<(String, u16, String)>> = HashMap::new();
                    let mut apps_with_external_tcp: HashSet<String> = HashSet::new();
                    if let Ok(mut rt) = runtime.write() {
                        for c in conns {
                            if let Some((app_key, _, _)) = new_pid_map.get(&c.pid) {
                                if c.remote_ip != "127.0.0.1" && c.remote_ip != "::1" {
                                    apps_with_external_tcp.insert(app_key.clone());
                                }
                                new_active_ips
                                    .entry(app_key.clone())
                                    .or_default()
                                    .insert((c.remote_ip.clone(), c.remote_port, c.protocol.to_string()));
                                let dom = rt.dns_cache.get(&c.remote_ip).cloned().unwrap_or_default();
                                let entry = net_acc
                                    .entry((app_key.clone(), c.remote_ip.clone(), c.remote_port, c.protocol.to_string()))
                                    .or_insert_with(|| (dom.clone(), 0, 0));
                                if entry.0.is_empty() && !dom.is_empty() {
                                    entry.0 = dom.clone();
                                }
                                entry.1 += 1;

                                // Emit timeline event for newly observed TCP connections even in normal mode
                                if seen_conns.insert((app_key.clone(), c.remote_ip.clone(), c.remote_port, c.protocol.to_string()))
                                    && event_buf.len() < 320
                                {
                                    let pid_exe = new_pid_map
                                        .get(&c.pid)
                                        .map(|m| m.2.clone())
                                        .unwrap_or_default();
                                    event_buf.push((
                                        app_key.clone(),
                                        now_ms,
                                        c.pid,
                                        pid_exe,
                                        "network".to_string(),
                                        format!("{}:{}", c.remote_ip, c.remote_port),
                                        if dom.is_empty() {
                                            format!("{} active outbound", c.protocol)
                                        } else {
                                            format!("{} → {}", c.protocol, dom)
                                        },
                                        false,
                                        None,
                                    ));
                                }
                            }
                        }
                        rt.running_pids = new_running.clone();
                        rt.app_meta = new_meta;
                        rt.active_ips = new_active_ips;
                        rt.prev_io = prev_io_updates;
                    }
                    pid_to_app = new_pid_map;

                    // Keep newly spawned helper .exes of blocked apps covered & kill persistent sockets
                    if is_elevated {
                        let blocked_keys = store.list_active_blocked_app_keys();
                        for app_key in blocked_keys {
                            if let Some(pids) = new_running.get(&app_key) {
                                if let Some(touched) = apps_touched.get(&app_key) {
                                    let exes: Vec<String> = touched.2.iter().cloned().collect();
                                    let has_ext = apps_with_external_tcp.contains(&app_key);
                                    permissions::ensure_blocked_components_covered(
                                        &store,
                                        &app_key,
                                        &touched.0,
                                        &exes,
                                        pids,
                                        has_ext,
                                    );
                                }
                            }
                        }
                    }

                    // Capture every ConsentStore privacy capability invocation (with exact ms start/stop)
                    for usage in permissions::snapshot_all_privacy_usages() {
                        let id = resolve_app_identity(&usage.display_name, &usage.exe_path, None, None);
                        let state_key = (id.app_key.clone(), usage.capability.clone(), usage.exe_path.clone());
                        let cur_state = (usage.started_at_ms, usage.ended_at_ms);
                        let changed = last_consent_state
                            .get(&state_key)
                            .map(|prev| *prev != cur_state)
                            .unwrap_or(true);
                        if changed {
                            last_consent_state.insert(state_key, cur_state);
                            let dur_ms = usage.ended_at_ms.map(|e| e.saturating_sub(usage.started_at_ms));
                            let status = if usage.in_use { "active" } else { "completed" };
                            let detail = if usage.in_use {
                                format!("Using {}", usage.label)
                            } else {
                                format!("Accessed {}{}", usage.label, if usage.is_packaged { " (packaged app)" } else { "" })
                            };
                            perm_inv_acc.push((
                                id.app_key,
                                usage.exe_path,
                                "privacy".to_string(),
                                usage.capability,
                                usage.label,
                                usage.started_at_ms,
                                usage.ended_at_ms,
                                dur_ms,
                                status.to_string(),
                                if usage.in_use { "warn".to_string() } else { "info".to_string() },
                                detail,
                            ));
                        }
                    }
                }

                // Flush aggregated batch every 1.5s to SQLite
                if last_flush.elapsed() >= Duration::from_millis(1500)
                    && (!apps_touched.is_empty()
                        || !path_acc.is_empty()
                        || !net_acc.is_empty()
                        || !event_buf.is_empty()
                        || !anomaly_acc.is_empty()
                        || !perm_inv_acc.is_empty())
                {
                    last_flush = Instant::now();
                    let batch = TelemetryBatch {
                        apps: apps_touched
                            .drain()
                            .map(|(k, v)| {
                                let comps: Vec<String> = v.2.into_iter().collect();
                                (k, v.0, v.1, comps, v.3, v.4, v.5, v.6)
                            })
                            .collect(),
                        path_aggs: path_acc
                            .drain()
                            .map(|((k, p), v)| (k, p, v.0, v.1, v.2, v.3, v.4))
                            .collect(),
                        net_aggs: net_acc
                            .drain()
                            .map(|((k, ip, port, proto), v)| (k, ip, port, proto, v.0, v.1, v.2))
                            .collect(),
                        events: std::mem::take(&mut event_buf),
                        anomalies: anomaly_acc
                            .drain()
                            .map(|((k, code), v)| (k, code, v.0, v.1, v.2))
                            .collect(),
                        perm_invocations: std::mem::take(&mut perm_inv_acc),
                    };
                    let _ = store.flush_batch(&batch);
                }

                if last_prune.elapsed() >= Duration::from_secs(3600) {
                    last_prune = Instant::now();
                    let _ = store.prune_older_than_7d();
                }
            }
        })
        .ok();

    etw_handle
}

#[tauri::command]
fn get_system_status(state: State<'_, AppState>) -> Result<SystemStatus, String> {
    let (etw_active, etw_error) = state
        .etw
        .lock()
        .map(|h| (h.active, h.error.clone()))
        .unwrap_or((false, Some("ETW status unavailable".to_string())));
    let monitored_app_count = state
        .runtime
        .read()
        .map(|r| r.running_pids.len())
        .unwrap_or(0);
    Ok(SystemStatus {
        is_elevated: state.is_elevated,
        etw_active,
        etw_error,
        is_paused: state.is_paused.load(Ordering::Relaxed),
        active_rule_count: state.store.active_rule_count(),
        db_size_bytes: state.store.db_size_bytes(),
        monitored_app_count,
        uptime_secs: state.started_at.elapsed().as_secs(),
    })
}

#[tauri::command]
fn list_apps(
    state: State<'_, AppState>,
    hours: Option<i64>,
    include_system: Option<bool>,
) -> Result<Vec<AppSummary>, String> {
    let h = hours.unwrap_or(24).clamp(1, 168);
    let inc = include_system.unwrap_or(false);
    let (pids, suspended) = state
        .runtime
        .read()
        .map(|r| (r.running_pids.clone(), r.suspended_apps.clone()))
        .unwrap_or_default();
    state.store.list_apps(h, inc, &pids, &suspended)
}

#[tauri::command]
async fn get_app_detail(
    state: State<'_, AppState>,
    app_key: String,
    hours: Option<i64>,
) -> Result<AppDetail, String> {
    let store = state.store.clone();
    let runtime = state.runtime.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let h = hours.unwrap_or(24).clamp(1, 168);
        let row = store
            .get_app_row(&app_key)?
            .ok_or_else(|| "App record not found".to_string())?;
        let (name, exe_path, mut components, is_system, pinned, is_elevated_proc, integrity_level, last_seen) = row;
        if components.is_empty() && !exe_path.is_empty() {
            components.push(exe_path.clone());
        }

        let (pids, active_ips, privileges, suspended) = runtime
            .read()
            .map(|r| {
                let pids = r.running_pids.get(&app_key).cloned().unwrap_or_default();
                let aips = r.active_ips.get(&app_key).cloned().unwrap_or_default();
                let privs = r
                    .app_meta
                    .get(&app_key)
                    .map(|m| m.4.clone())
                    .unwrap_or_default();
                let susp = r.suspended_apps.contains(&app_key);
                (pids, aips, privs, susp)
            })
            .unwrap_or_default();

        let (path_buckets, op_breakdown) = store.get_path_buckets(&app_key, h)?;
        let outbound_ips = store.get_outbound_ips(&app_key, h, &active_ips)?;
        let recent_events = store.get_recent_events(&app_key, h, 300)?;
        let permission_invocations = store.get_permission_invocations(&app_key, h, 200)?;
        let anomalies = store.get_anomalies(&app_key, h)?;
        let auto_allowed_roots = derive_auto_allowed_roots(&name, &components);
        let user_allowed_roots = store.get_app_allowed_scopes(&app_key).unwrap_or_default();
        let net_warnings = permissions::diagnose_network_blocking(&active_ips);

        let net_rule_id = store.find_active_rule_id_for_type(&app_key, "firewall_app");
        let blocked_ips: Vec<String> = outbound_ips
            .iter()
            .filter(|i| i.is_blocked)
            .map(|i| i.remote_ip.clone())
            .collect();
        let startup_entries =
            permissions::list_startup_entries_for_app(&store, &app_key, &name, &components);
        let privacy_capabilities = permissions::list_privacy_capabilities_for_app(&components);
        let services = permissions::list_services_for_app(&name, &components);

        let is_protected = pids
            .iter()
            .any(|&pid| is_critical_protected_process(pid, &name))
            || is_critical_protected_process(1000, &name);

        let summary = AppSummary {
            app_key: app_key.clone(),
            name,
            exe_path,
            pids: pids.clone(),
            components: components.clone(),
            is_running: !pids.is_empty(),
            pinned,
            is_system,
            total_events: op_breakdown.total,
            file_reads: op_breakdown.file_read,
            file_writes: op_breakdown.file_write,
            registry_ops: op_breakdown.registry,
            net_events: op_breakdown.network,
            is_net_blocked: net_rule_id.is_some(),
            is_elevated_proc,
            integrity_level: integrity_level.clone(),
            is_suspended: suspended,
            last_seen,
        };

        let permissions = PermissionSnapshot {
            app_key,
            net_blocked: net_rule_id.is_some(),
            net_rule_id,
            blocked_ips,
            startup_entries,
            privacy_capabilities,
            services,
            is_elevated: is_elevated_proc,
            integrity_level,
            privileges,
            is_suspended: suspended,
            active_pids: pids,
            components,
            is_protected,
            net_warnings,
        };

        Ok(AppDetail {
            summary,
            path_buckets,
            op_breakdown,
            outbound_ips,
            recent_events,
            permission_invocations,
            anomalies,
            scope_policy: ScopePolicy {
                auto_allowed_roots,
                user_allowed_roots,
            },
            permissions,
        })
    })
    .await
    .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
fn set_app_pinned(state: State<'_, AppState>, app_key: String, pinned: bool) -> Result<(), String> {
    state.store.set_app_pinned(&app_key, pinned)
}

#[tauri::command]
fn set_monitoring_paused(state: State<'_, AppState>, paused: bool) -> Result<bool, String> {
    state.is_paused.store(paused, Ordering::Relaxed);
    Ok(paused)
}

#[tauri::command]
fn clear_monitoring_history(state: State<'_, AppState>) -> Result<(), String> {
    state.store.clear_monitoring_history()
}

#[tauri::command]
async fn set_app_network_blocked(
    state: State<'_, AppState>,
    app_key: String,
    blocked: bool,
) -> Result<bool, String> {
    let store = state.store.clone();
    let runtime = state.runtime.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (name, exe_path, mut components, ..) = store
            .get_app_row(&app_key)?
            .ok_or_else(|| "App record not found".to_string())?;
        if components.is_empty() && !exe_path.is_empty() {
            components.push(exe_path);
        }
        let live_pids = runtime
            .read()
            .ok()
            .and_then(|r| r.running_pids.get(&app_key).cloned())
            .unwrap_or_default();
        permissions::set_app_network_blocked(&store, &app_key, &name, &components, &live_pids, blocked)
    })
    .await
    .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
async fn set_ip_blocked(
    state: State<'_, AppState>,
    app_key: String,
    remote_ip: String,
    blocked: bool,
) -> Result<bool, String> {
    let store = state.store.clone();
    let runtime = state.runtime.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (name, exe_path, mut components, ..) = store
            .get_app_row(&app_key)?
            .ok_or_else(|| "App record not found".to_string())?;
        if components.is_empty() && !exe_path.is_empty() {
            components.push(exe_path);
        }
        let live_pids = runtime
            .read()
            .ok()
            .and_then(|r| r.running_pids.get(&app_key).cloned())
            .unwrap_or_default();
        permissions::set_ip_blocked(&store, &app_key, &name, &components, &live_pids, &remote_ip, blocked)
    })
    .await
    .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
fn get_permission_invocations(
    state: State<'_, AppState>,
    app_key: String,
    hours: Option<i64>,
    limit: Option<i64>,
) -> Result<Vec<PermissionInvocation>, String> {
    state
        .store
        .get_permission_invocations(&app_key, hours.unwrap_or(24).clamp(1, 168), limit.unwrap_or(200))
}

#[tauri::command]
fn add_app_allowed_scope(
    state: State<'_, AppState>,
    app_key: String,
    dir_prefix: String,
) -> Result<Vec<String>, String> {
    state.store.add_app_allowed_scope(&app_key, &dir_prefix)
}

#[tauri::command]
fn remove_app_allowed_scope(
    state: State<'_, AppState>,
    app_key: String,
    dir_prefix: String,
) -> Result<Vec<String>, String> {
    state.store.remove_app_allowed_scope(&app_key, &dir_prefix)
}

#[tauri::command]
async fn toggle_startup_entry(
    state: State<'_, AppState>,
    app_key: String,
    entry: StartupEntry,
    enable: bool,
) -> Result<(), String> {
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (name, exe_path, ..) = store
            .get_app_row(&app_key)?
            .ok_or_else(|| "App record not found".to_string())?;
        permissions::toggle_startup_entry(&store, &app_key, &name, &exe_path, &entry, enable)
    })
    .await
    .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
fn toggle_privacy_capability(
    state: State<'_, AppState>,
    capability: String,
    allow: bool,
) -> Result<(), String> {
    permissions::toggle_privacy_capability(&state.store, &capability, allow)
}

#[tauri::command]
fn open_privacy_settings(uri: String) -> Result<(), String> {
    permissions::open_privacy_settings(&uri)
}

#[tauri::command]
fn suspend_or_resume_app(
    state: State<'_, AppState>,
    app_key: String,
    suspend: bool,
) -> Result<bool, String> {
    let (name, ..) = state
        .store
        .get_app_row(&app_key)?
        .ok_or_else(|| "App record not found".to_string())?;
    let pids = state
        .runtime
        .read()
        .ok()
        .and_then(|r| r.running_pids.get(&app_key).cloned())
        .unwrap_or_default();
    permissions::suspend_or_resume_pids(&pids, &name, suspend)?;
    if let Ok(mut rt) = state.runtime.write() {
        if suspend {
            rt.suspended_apps.insert(app_key);
        } else {
            rt.suspended_apps.remove(&app_key);
        }
    }
    Ok(suspend)
}

#[tauri::command]
fn terminate_app(state: State<'_, AppState>, app_key: String) -> Result<usize, String> {
    let (name, ..) = state
        .store
        .get_app_row(&app_key)?
        .ok_or_else(|| "App record not found".to_string())?;
    let pids = state
        .runtime
        .read()
        .ok()
        .and_then(|r| r.running_pids.get(&app_key).cloned())
        .unwrap_or_default();
    let killed = permissions::terminate_pids(&pids, &name)?;
    if let Ok(mut rt) = state.runtime.write() {
        rt.suspended_apps.remove(&app_key);
    }
    Ok(killed)
}

#[tauri::command]
fn list_audit_rules(state: State<'_, AppState>, active_only: Option<bool>) -> Result<Vec<AuditRule>, String> {
    state.store.list_audit_rules(active_only.unwrap_or(false))
}

#[tauri::command]
async fn restore_audit_rule(state: State<'_, AppState>, rule_id: String) -> Result<(), String> {
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || permissions::restore_audit_rule(&store, &rule_id))
        .await
        .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
async fn restore_all_audit_rules(state: State<'_, AppState>) -> Result<usize, String> {
    let store = state.store.clone();
    tauri::async_runtime::spawn_blocking(move || permissions::restore_all_audit_rules(&store))
        .await
        .map_err(|e| format!("Task join error: {}", e))?
}

#[tauri::command]
fn relaunch_as_admin() -> Result<(), String> {
    win_telemetry::relaunch_as_admin()?;
    std::process::exit(0);
}

#[tauri::command]
fn get_app_settings(state: State<'_, AppState>) -> AppSettings {
    let close_behavior = state
        .store
        .get_meta("close_behavior")
        .filter(|s| matches!(s.as_str(), "ask" | "tray" | "exit"))
        .unwrap_or_else(|| "ask".to_string());
    AppSettings { close_behavior }
}

#[tauri::command]
fn set_close_behavior(state: State<'_, AppState>, behavior: String) -> Result<AppSettings, String> {
    if !matches!(behavior.as_str(), "ask" | "tray" | "exit") {
        return Err("Invalid close behavior setting".to_string());
    }
    state.store.set_meta("close_behavior", &behavior)?;
    Ok(AppSettings {
        close_behavior: behavior,
    })
}

#[tauri::command]
fn mark_frontend_ready(state: State<'_, AppState>) {
    state.frontend_ready.store(true, Ordering::Relaxed);
}

#[tauri::command]
fn set_tray_labels(
    state: State<'_, AppState>,
    show: String,
    toggle: String,
    quit: String,
) -> Result<(), String> {
    if let Ok(guard) = state.tray_items.lock() {
        if let Some((show_item, toggle_item, quit_item)) = guard.as_ref() {
            let _ = show_item.set_text(show);
            let _ = toggle_item.set_text(toggle);
            let _ = quit_item.set_text(quit);
        }
    }
    Ok(())
}

#[tauri::command]
fn perform_close_action(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    action: String,
    remember: bool,
) -> Result<(), String> {
    if !matches!(action.as_str(), "tray" | "exit") {
        return Err("Invalid close action".to_string());
    }
    if remember {
        state.store.set_meta("close_behavior", &action)?;
    }
    if action == "tray" {
        if let Some(w) = app.get_webview_window("main") {
            let _ = w.hide();
        }
    } else {
        if let Ok(h) = state.etw.lock() {
            h.stop();
        }
        app.exit(0);
    }
    Ok(())
}

pub fn build_webview2_zero_outbound_args() -> String {
    [
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-domain-reliability",
        "--disable-sync",
        "--disable-breakpad",
        "--disable-crash-reporter",
        "--disable-metrics",
        "--disable-metrics-reporting",
        "--disable-variations-seed-fetch",
        "--disable-default-apps",
        "--disable-extensions",
        "--no-first-run",
        "--no-pings",
        "--disable-client-side-phishing-detection",
        "--disable-features=msSmartScreenProtection,msEdgeTelemetry,msEdgeWebView2Telemetry,msECS,msEdgeOnDemandUpdate,msEdgeCollections,msEdgeShoppingAssistant,msEdgeSidebarV2,AutofillServerCommunication,OptimizationHints,MediaRouter,Translate",
        "--host-resolver-rules=\"MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE ::1, EXCLUDE tauri.localhost, EXCLUDE ipc.localhost\"",
    ]
    .join(" ")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // Hard-disable all WebView2 background networking, telemetry, SmartScreen, and external DNS resolution
    std::env::set_var(
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        build_webview2_zero_outbound_args(),
    );

    let store = Arc::new(Store::open_default().expect("Failed to initialize local SQLite database"));
    let _ = store.prune_older_than_7d();

    let is_elevated = win_telemetry::is_current_process_elevated();
    let is_paused = Arc::new(AtomicBool::new(false));
    let frontend_ready = Arc::new(AtomicBool::new(false));
    let runtime = Arc::new(RwLock::new(LiveRuntime {
        running_pids: HashMap::new(),
        app_meta: HashMap::new(),
        active_ips: HashMap::new(),
        dns_cache: HashMap::new(),
        prev_io: HashMap::new(),
        suspended_apps: HashSet::new(),
    }));

    let etw_handle = spawn_collector(store.clone(), runtime.clone(), is_paused.clone(), is_elevated);
    let state = AppState {
        store,
        runtime,
        is_elevated,
        is_paused,
        frontend_ready,
        tray_items: Mutex::new(None),
        etw: Mutex::new(etw_handle),
        started_at: Instant::now(),
    };

    let app = tauri::Builder::default()
        .manage(state)
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "Open KeepEye", true, None::<&str>)?;
            let toggle_item = MenuItem::with_id(app, "toggle_pause", "Pause / Resume Monitoring", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Exit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &toggle_item, &quit_item])?;
            if let Ok(mut guard) = app.state::<AppState>().tray_items.lock() {
                *guard = Some((show_item.clone(), toggle_item.clone(), quit_item.clone()));
            }

            let mut builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("KeepEye — KeepEye on your software")
                .on_menu_event(|app, ev| match ev.id().as_ref() {
                    "show" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "toggle_pause" => {
                        let st = app.state::<AppState>();
                        let cur = st.is_paused.load(Ordering::Relaxed);
                        st.is_paused.store(!cur, Ordering::Relaxed);
                    }
                    "quit" => {
                        if let Ok(h) = app.state::<AppState>().etw.lock() {
                            h.stop();
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(w) = tray.app_handle().get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                builder = builder.icon(icon.clone());
            }
            let _ = builder.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let st = window.app_handle().state::<AppState>();
                let behavior = st
                    .store
                    .get_meta("close_behavior")
                    .unwrap_or_else(|| "ask".to_string());
                match behavior.as_str() {
                    "tray" => {
                        api.prevent_close();
                        let _ = window.hide();
                    }
                    "exit" => {
                        if let Ok(h) = st.etw.lock() {
                            h.stop();
                        }
                    }
                    _ => {
                        if st.frontend_ready.load(Ordering::Relaxed) {
                            api.prevent_close();
                            let _ = window.emit("keepeye://close-requested", ());
                        } else if let Ok(h) = st.etw.lock() {
                            h.stop();
                        }
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_system_status,
            list_apps,
            get_app_detail,
            set_app_pinned,
            set_monitoring_paused,
            clear_monitoring_history,
            set_app_network_blocked,
            set_ip_blocked,
            toggle_startup_entry,
            toggle_privacy_capability,
            open_privacy_settings,
            suspend_or_resume_app,
            terminate_app,
            list_audit_rules,
            restore_audit_rule,
            restore_all_audit_rules,
            relaunch_as_admin,
            get_app_settings,
            set_close_behavior,
            perform_close_action,
            mark_frontend_ready,
            set_tray_labels,
            get_permission_invocations,
            add_app_allowed_scope,
            remove_app_allowed_scope,
        ])
        .build(tauri::generate_context!())
        .expect("Failed to build KeepEye application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            if let Ok(h) = app_handle.state::<AppState>().etw.lock() {
                h.stop();
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webview2_args_block_external_networking_and_preserve_tauri_ipc() {
        let args = build_webview2_zero_outbound_args();
        assert!(args.contains("--disable-background-networking"));
        assert!(args.contains("--disable-component-update"));
        assert!(args.contains("--disable-metrics"));
        assert!(args.contains("--disable-metrics-reporting"));
        assert!(args.contains("MAP * ~NOTFOUND"));
        assert!(args.contains("EXCLUDE tauri.localhost"));
        assert!(args.contains("EXCLUDE ipc.localhost"));
    }

    #[test]
    fn integrity_rank_supports_english_and_legacy_chinese() {
        assert_eq!(integrity_rank("System"), 4);
        assert_eq!(integrity_rank("系统级权限"), 4);
        assert_eq!(integrity_rank("Admin"), 3);
        assert_eq!(integrity_rank("管理员权限"), 3);
        assert_eq!(integrity_rank("Standard"), 2);
        assert_eq!(integrity_rank("标准权限"), 2);
        assert_eq!(integrity_rank("标准"), 2);
        assert_eq!(integrity_rank("Low"), 1);
        assert_eq!(integrity_rank("低完整性"), 1);
        assert_eq!(integrity_rank("Untrusted"), 0);
    }
}
