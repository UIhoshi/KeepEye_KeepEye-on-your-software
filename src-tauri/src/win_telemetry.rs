use crate::classifier::parse_ipconfig_displaydns;
use crate::models::ProcessInfo;
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::Command;
use std::sync::{Mutex, OnceLock};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
use windows::{
    core::{PCWSTR, PWSTR},
    Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, HANDLE, LUID},
    Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, SetTcpEntry, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_LH,
        MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_DELETE_TCB, MIB_UDP6TABLE_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    },
    Win32::Networking::WinSock::{AF_INET, AF_INET6},
    Win32::Security::{
        GetTokenInformation, LookupPrivilegeNameW, TokenElevation, TokenIntegrityLevel,
        TokenPrivileges, SE_PRIVILEGE_ENABLED, TOKEN_ELEVATION, TOKEN_MANDATORY_LABEL,
        TOKEN_PRIVILEGES, TOKEN_QUERY,
    },
    Win32::Storage::FileSystem::QueryDosDeviceW,
    Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
        MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
    },
    Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW},
    Win32::System::Threading::{
        GetCurrentProcess, GetProcessIoCounters, OpenProcess, OpenProcessToken,
        QueryFullProcessImageNameW, IO_COUNTERS, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    },
    Win32::UI::Shell::ShellExecuteW,
    Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL,
};

#[derive(Debug, Clone)]
pub struct ActiveNetConn {
    pub pid: u32,
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: &'static str,
}

static PE_INFO_CACHE: OnceLock<Mutex<HashMap<String, (Option<String>, Option<String>)>>> =
    OnceLock::new();

#[cfg(windows)]
pub fn is_current_process_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut size = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_current_process_elevated() -> bool {
    false
}

#[cfg(windows)]
pub fn relaunch_as_admin() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Failed to locate current executable: {}", e))?;
    let exe_w: Vec<u16> = exe.to_string_lossy().encode_utf16().chain(Some(0)).collect();
    let verb: Vec<u16> = "runas".encode_utf16().chain(Some(0)).collect();
    unsafe {
        let res = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        );
        if (res.0 as isize) <= 32 {
            return Err("UAC elevation was cancelled or denied".to_string());
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn relaunch_as_admin() -> Result<(), String> {
    Err("Elevation is only supported on Windows".to_string())
}

#[cfg(windows)]
pub fn build_dos_device_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut buf = [0u16; 1024];
    for c in b'A'..=b'Z' {
        let drive = format!("{}:", c as char);
        let drive_w: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut buf)) };
        if len > 0 {
            let s = String::from_utf16_lossy(&buf[..len as usize]);
            if let Some(first) = s.split('\0').find(|x| !x.is_empty()) {
                map.insert(first.to_string(), drive);
            }
        }
    }
    map
}

#[cfg(not(windows))]
pub fn build_dos_device_map() -> HashMap<String, String> {
    HashMap::new()
}

/// Reads PE ProductName and CompanyName via version.dll (cached per exe_path).
#[cfg(windows)]
pub fn read_pe_product_info(exe_path: &str) -> (Option<String>, Option<String>) {
    if exe_path.trim().is_empty() {
        return (None, None);
    }
    let key = exe_path.to_ascii_lowercase();
    let cache = PE_INFO_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(g) = cache.lock() {
        if let Some(hit) = g.get(&key) {
            return hit.clone();
        }
    }

    let result = unsafe { read_pe_info_uncached(exe_path) };

    if let Ok(mut g) = cache.lock() {
        if g.len() > 2048 {
            g.clear();
        }
        g.insert(key, result.clone());
    }
    result
}

#[cfg(windows)]
unsafe fn read_pe_info_uncached(exe_path: &str) -> (Option<String>, Option<String>) {
    let dll_w: Vec<u16> = "version.dll".encode_utf16().chain(Some(0)).collect();
    let Ok(module) = LoadLibraryW(PCWSTR(dll_w.as_ptr())) else {
        return (None, None);
    };
    let Some(p_size) = GetProcAddress(module, windows::core::s!("GetFileVersionInfoSizeW")) else {
        return (None, None);
    };
    let Some(p_get) = GetProcAddress(module, windows::core::s!("GetFileVersionInfoW")) else {
        return (None, None);
    };
    let Some(p_query) = GetProcAddress(module, windows::core::s!("VerQueryValueW")) else {
        return (None, None);
    };

    type FnGetSize = unsafe extern "system" fn(*const u16, *mut u32) -> u32;
    type FnGetInfo = unsafe extern "system" fn(*const u16, u32, u32, *mut u8) -> i32;
    type FnQuery = unsafe extern "system" fn(*const u8, *const u16, *mut *mut u8, *mut u32) -> i32;

    let get_size: FnGetSize = std::mem::transmute(p_size);
    let get_info: FnGetInfo = std::mem::transmute(p_get);
    let query_val: FnQuery = std::mem::transmute(p_query);

    let path_w: Vec<u16> = exe_path.encode_utf16().chain(Some(0)).collect();
    let mut handle = 0u32;
    let size = get_size(path_w.as_ptr(), &mut handle);
    if size == 0 || size > 1_048_576 {
        return (None, None);
    }
    let mut buf = vec![0u8; size as usize];
    if get_info(path_w.as_ptr(), handle, size, buf.as_mut_ptr()) == 0 {
        return (None, None);
    }

    // Collect language-codepage translation candidates
    let mut langs = Vec::<(u16, u16)>::new();
    let tr_sub: Vec<u16> = r"\VarFileInfo\Translation".encode_utf16().chain(Some(0)).collect();
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let mut len = 0u32;
    if query_val(buf.as_ptr(), tr_sub.as_ptr(), &mut ptr, &mut len) != 0 && !ptr.is_null() && len >= 4 {
        let count = (len as usize / 4).min(8);
        for i in 0..count {
            let lang = u16::from_le_bytes([*ptr.add(i * 4), *ptr.add(i * 4 + 1)]);
            let cp = u16::from_le_bytes([*ptr.add(i * 4 + 2), *ptr.add(i * 4 + 3)]);
            langs.push((lang, cp));
        }
    }
    // Common fallbacks: US English, Simplified Chinese, Neutral
    langs.push((0x0409, 0x04B0));
    langs.push((0x0804, 0x04B0));
    langs.push((0x0000, 0x04B0));

    let query_string = |field: &str| -> Option<String> {
        for &(lang, cp) in &langs {
            let sub = format!(r"\StringFileInfo\{:04x}{:04x}\{}", lang, cp, field);
            let sub_w: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
            let mut val_ptr: *mut u8 = std::ptr::null_mut();
            let mut val_len = 0u32;
            if query_val(buf.as_ptr(), sub_w.as_ptr(), &mut val_ptr, &mut val_len) != 0
                && !val_ptr.is_null()
                && val_len > 1
            {
                let words = std::slice::from_raw_parts(val_ptr as *const u16, val_len as usize);
                let s: String = String::from_utf16_lossy(words)
                    .trim_matches('\0')
                    .trim()
                    .to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    };

    (query_string("ProductName"), query_string("CompanyName"))
}

#[cfg(not(windows))]
pub fn read_pe_product_info(_exe_path: &str) -> (Option<String>, Option<String>) {
    (None, None)
}

/// Enumerates unique non-Windows-System32 directories of DLLs/plugins loaded by a process.
/// Works without Administrator privileges for the user's own running software.
#[cfg(windows)]
pub fn snapshot_process_module_dirs(pid: u32) -> Vec<String> {
    let mut dirs = HashSet::new();
    if pid <= 4 {
        return Vec::new();
    }
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) else {
            return Vec::new();
        };
        let mut entry = MODULEENTRY32W {
            dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if Module32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExePath
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExePath.len());
                if len > 0 {
                    let full = String::from_utf16_lossy(&entry.szExePath[..len]);
                    let lower = full.to_ascii_lowercase().replace('/', "\\");
                    if !lower.contains(r"\windows\system32\")
                        && !lower.contains(r"\windows\syswow64\")
                        && !lower.contains(r"\windows\winsxs\")
                    {
                        if let Some(parent) = Path::new(&full).parent() {
                            let dir_str = parent.to_string_lossy().to_string();
                            if !dir_str.is_empty() {
                                dirs.insert(dir_str);
                                if dirs.len() >= 16 {
                                    break;
                                }
                            }
                        }
                    }
                }
                if Module32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    dirs.into_iter().collect()
}

#[cfg(not(windows))]
pub fn snapshot_process_module_dirs(_pid: u32) -> Vec<String> {
    Vec::new()
}

#[cfg(windows)]
pub fn snapshot_processes() -> Vec<ProcessInfo> {
    let mut result = Vec::new();
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return result;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                let pid = entry.th32ProcessID;
                let mut info = ProcessInfo {
                    pid,
                    parent_pid: entry.th32ParentProcessID,
                    name,
                    integrity_level: "Standard".to_string(),
                    ..Default::default()
                };

                if pid > 4 {
                    if let Ok(proc_h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                        let mut path_buf = [0u16; 1024];
                        let mut path_len = path_buf.len() as u32;
                        if QueryFullProcessImageNameW(
                            proc_h,
                            PROCESS_NAME_WIN32,
                            PWSTR(path_buf.as_mut_ptr()),
                            &mut path_len,
                        )
                        .is_ok()
                        {
                            info.exe_path =
                                String::from_utf16_lossy(&path_buf[..path_len as usize]);
                        }

                        let mut io = IO_COUNTERS::default();
                        if GetProcessIoCounters(proc_h, &mut io).is_ok() {
                            info.read_ops = io.ReadOperationCount;
                            info.write_ops = io.WriteOperationCount;
                            info.read_bytes = io.ReadTransferCount;
                            info.write_bytes = io.WriteTransferCount;
                        }

                        inspect_process_token(proc_h, &mut info);
                        let _ = CloseHandle(proc_h);
                    }
                }

                if !info.exe_path.is_empty() {
                    let (prod, comp) = read_pe_product_info(&info.exe_path);
                    info.product_name = prod;
                    info.company_name = comp;
                }

                result.push(info);
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    result
}

#[cfg(windows)]
unsafe fn inspect_process_token(proc_h: HANDLE, info: &mut ProcessInfo) {
    let mut token = HANDLE::default();
    if OpenProcessToken(proc_h, TOKEN_QUERY, &mut token).is_err() {
        return;
    }

    let mut elev = TOKEN_ELEVATION::default();
    let mut size = 0u32;
    if GetTokenInformation(
        token,
        TokenElevation,
        Some(&mut elev as *mut _ as *mut _),
        std::mem::size_of::<TOKEN_ELEVATION>() as u32,
        &mut size,
    )
    .is_ok()
    {
        info.is_elevated = elev.TokenIsElevated != 0;
    }

    let mut il_buf = vec![0u8; 128];
    let mut il_size = 0u32;
    if GetTokenInformation(
        token,
        TokenIntegrityLevel,
        Some(il_buf.as_mut_ptr() as *mut _),
        il_buf.len() as u32,
        &mut il_size,
    )
    .is_ok()
    {
        let label = &*(il_buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        if !label.Label.Sid.0.is_null() {
            let sid_ptr = label.Label.Sid.0 as *const u8;
            let sub_count = *sid_ptr.add(1) as usize;
            if sub_count > 0 {
                let rid_ptr = sid_ptr.add(8 + (sub_count - 1) * 4) as *const u32;
                let rid = *rid_ptr;
                info.integrity_level = match rid {
                    0..=0x0FFF => "Untrusted".to_string(),
                    0x1000..=0x1FFF => "Low".to_string(),
                    0x2000..=0x2FFF => "Standard".to_string(),
                    0x3000..=0x3FFF => "Admin".to_string(),
                    _ => "System".to_string(),
                };
            }
        }
    } else if info.is_elevated {
        info.integrity_level = "Admin".to_string();
    }

    let mut priv_size = 0u32;
    let _ = GetTokenInformation(token, TokenPrivileges, None, 0, &mut priv_size);
    if priv_size > 0 && priv_size <= 16_384 {
        let mut buf = vec![0u8; priv_size as usize];
        if GetTokenInformation(
            token,
            TokenPrivileges,
            Some(buf.as_mut_ptr() as *mut _),
            priv_size,
            &mut priv_size,
        )
        .is_ok()
        {
            let tp = &*(buf.as_ptr() as *const TOKEN_PRIVILEGES);
            let count = tp.PrivilegeCount as usize;
            let first = tp.Privileges.as_ptr();
            const WATCHED: &[&str] = &[
                "SeDebugPrivilege",
                "SeBackupPrivilege",
                "SeRestorePrivilege",
                "SeLoadDriverPrivilege",
                "SeTakeOwnershipPrivilege",
                "SeImpersonatePrivilege",
                "SeSecurityPrivilege",
                "SeSystemEnvironmentPrivilege",
            ];
            for i in 0..count {
                let attr = (*first.add(i)).Attributes;
                if (attr & SE_PRIVILEGE_ENABLED).0 != 0 {
                    let luid: LUID = (*first.add(i)).Luid;
                    let mut name_buf = [0u16; 128];
                    let mut name_len = name_buf.len() as u32;
                    if LookupPrivilegeNameW(
                        PCWSTR::null(),
                        &luid,
                        PWSTR(name_buf.as_mut_ptr()),
                        &mut name_len,
                    )
                    .is_ok()
                    {
                        let pname = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                        if WATCHED.iter().any(|&w| w == pname) {
                            info.privileges.push(pname);
                        }
                    }
                }
            }
        }
    }

    let _ = CloseHandle(token);
}

#[cfg(windows)]
pub fn snapshot_active_connections() -> Vec<ActiveNetConn> {
    let mut conns = Vec::new();
    unsafe {
        // TCP IPv4
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size > 0 {
            let mut buf = vec![0u8; size as usize + 64];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let ip_v4 = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                    let port = u16::from_be(row.dwRemotePort as u16);
                    if port == 0 || ip_v4.is_unspecified() {
                        continue;
                    }
                    conns.push(ActiveNetConn {
                        pid: row.dwOwningPid,
                        remote_ip: ip_v4.to_string(),
                        remote_port: port,
                        protocol: "TCP",
                    });
                }
            }
        }

        // TCP IPv6
        let mut size6 = 0u32;
        let _ = GetExtendedTcpTable(None, &mut size6, false, AF_INET6.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size6 > 0 {
            let mut buf = vec![0u8; size6 as usize + 64];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for row in rows {
                    let ip_v6 = Ipv6Addr::from(row.ucRemoteAddr);
                    let port = u16::from_be(row.dwRemotePort as u16);
                    if port == 0 || ip_v6.is_unspecified() {
                        continue;
                    }
                    conns.push(ActiveNetConn {
                        pid: row.dwOwningPid,
                        remote_ip: ip_v6.to_string(),
                        remote_port: port,
                        protocol: "TCP",
                    });
                }
            }
        }

        let _ = (MIB_UDPTABLE_OWNER_PID::default(), MIB_UDP6TABLE_OWNER_PID::default(), UDP_TABLE_OWNER_PID, ERROR_INSUFFICIENT_BUFFER);
    }
    conns
}

/// Terminates already-established IPv4 TCP connections belonging to the specified PIDs
/// by sending MIB_TCP_STATE_DELETE_TCB via SetTcpEntry (closes persistent WebSocket/TLS channels).
/// Skips loopback connections unless remote_ip_filter explicitly targets them.
#[cfg(windows)]
pub fn terminate_tcp_connections_for_pids(pids: &[u32], remote_ip_filter: Option<&str>) -> usize {
    if pids.is_empty() {
        return 0;
    }
    let pid_set: HashSet<u32> = pids.iter().copied().collect();
    let mut killed = 0usize;
    unsafe {
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize + 64];
        if GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut _),
            &mut size,
            false,
            AF_INET.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != 0
        {
            return 0;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
        for row in rows {
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            let remote_ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
            let rport = u16::from_be(row.dwRemotePort as u16);
            if rport == 0 || remote_ip.is_unspecified() {
                continue;
            }
            if let Some(filter) = remote_ip_filter {
                if !remote_ip.to_string().eq_ignore_ascii_case(filter) {
                    continue;
                }
            } else if remote_ip.is_loopback() {
                continue;
            }
            let mut tcp_row = MIB_TCPROW_LH::default();
            tcp_row.Anonymous.dwState = MIB_TCP_STATE_DELETE_TCB.0 as u32;
            tcp_row.dwLocalAddr = row.dwLocalAddr;
            tcp_row.dwLocalPort = row.dwLocalPort;
            tcp_row.dwRemoteAddr = row.dwRemoteAddr;
            tcp_row.dwRemotePort = row.dwRemotePort;
            if SetTcpEntry(&tcp_row) == 0 {
                killed += 1;
            }
        }
    }
    killed
}

#[cfg(not(windows))]
pub fn terminate_tcp_connections_for_pids(_pids: &[u32], _remote_ip_filter: Option<&str>) -> usize {
    0
}

#[cfg(windows)]
pub fn query_exe_paths_for_pids(pids: &[u32]) -> Vec<String> {
    let mut paths = Vec::new();
    let mut seen = HashSet::new();
    unsafe {
        for &pid in pids {
            if pid <= 4 {
                continue;
            }
            if let Ok(proc_h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                let mut path_buf = [0u16; 1024];
                let mut path_len = path_buf.len() as u32;
                if QueryFullProcessImageNameW(
                    proc_h,
                    PROCESS_NAME_WIN32,
                    PWSTR(path_buf.as_mut_ptr()),
                    &mut path_len,
                )
                .is_ok()
                {
                    let p = String::from_utf16_lossy(&path_buf[..path_len as usize]);
                    if !p.is_empty() && seen.insert(p.to_ascii_lowercase()) {
                        paths.push(p);
                    }
                }
                let _ = CloseHandle(proc_h);
            }
        }
    }
    paths
}

#[cfg(not(windows))]
pub fn query_exe_paths_for_pids(_pids: &[u32]) -> Vec<String> {
    Vec::new()
}

/// Reads the local Windows DNS resolver cache completely offline via `ipconfig /displaydns`.
/// Never sends any DNS query over the network, and works in non-elevated normal mode.
#[cfg(windows)]
pub fn read_local_dns_cache() -> HashMap<String, String> {
    let Ok(out) = Command::new("ipconfig")
        .arg("/displaydns")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return HashMap::new();
    };
    if !out.status.success() {
        return HashMap::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ipconfig_displaydns(&text)
}

#[cfg(not(windows))]
pub fn snapshot_processes() -> Vec<ProcessInfo> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn snapshot_active_connections() -> Vec<ActiveNetConn> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn read_local_dns_cache() -> HashMap<String, String> {
    HashMap::new()
}
