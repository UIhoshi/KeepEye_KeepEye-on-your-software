use crate::models::RawTelemetryEvent;
use chrono::Utc;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::Arc;

#[cfg(windows)]
use std::collections::HashMap;
#[cfg(windows)]
use std::sync::OnceLock;
#[cfg(windows)]
use windows::{
    core::{GUID, PCWSTR, PWSTR},
    Win32::Foundation::{ERROR_SUCCESS, WIN32_ERROR},
    Win32::System::Diagnostics::Etw::{
        CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
        TdhGetProperty, TdhGetPropertySize, CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
        EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
        PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, PROPERTY_DATA_DESCRIPTOR,
        TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
    },
    Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL},
};

const SESSION_NAME: &str = "KeepEye-ETW-Session";

// Well-known Windows ETW Provider GUIDs
const PROVIDER_KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const PROVIDER_KERNEL_REGISTRY: GUID = GUID::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
const PROVIDER_KERNEL_NETWORK: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);
const PROVIDER_KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const PROVIDER_DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);

#[cfg(windows)]
static ETW_TX: OnceLock<std::sync::Mutex<Option<SyncSender<RawTelemetryEvent>>>> = OnceLock::new();
#[cfg(windows)]
static ETW_STOP_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();
#[cfg(windows)]
static FILE_OBJ_MAP: OnceLock<std::sync::Mutex<HashMap<u64, String>>> = OnceLock::new();
#[cfg(windows)]
static REG_KEY_MAP: OnceLock<std::sync::Mutex<HashMap<u64, String>>> = OnceLock::new();

pub struct EtwHandle {
    pub active: bool,
    pub error: Option<String>,
    stop_flag: Arc<AtomicBool>,
}

impl EtwHandle {
    pub fn inactive(reason: String) -> Self {
        Self {
            active: false,
            error: Some(reason),
            stop_flag: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        #[cfg(windows)]
        stop_existing_session();
    }
}

#[cfg(windows)]
fn session_name_wide() -> Vec<u16> {
    SESSION_NAME.encode_utf16().chain(Some(0)).collect()
}

#[cfg(windows)]
fn allocate_properties(name_bytes: usize) -> Vec<u8> {
    let total = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + name_bytes + 512;
    let mut buf = vec![0u8; total];
    let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1;
    props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    buf
}

#[cfg(windows)]
fn stop_existing_session() {
    let name_w = session_name_wide();
    let mut buf = allocate_properties(name_w.len() * 2);
    let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    let _ = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE { Value: 0 },
            PCWSTR(name_w.as_ptr()),
            props,
            EVENT_TRACE_CONTROL_STOP,
        )
    };
}

#[cfg(windows)]
pub fn start_etw(tx: SyncSender<RawTelemetryEvent>) -> EtwHandle {
    let stop_flag = Arc::new(AtomicBool::new(false));
    let _ = ETW_STOP_FLAG.set(stop_flag.clone());
    if let Some(m) = ETW_TX.get() {
        if let Ok(mut g) = m.lock() {
            *g = Some(tx);
        }
    } else {
        let _ = ETW_TX.set(std::sync::Mutex::new(Some(tx)));
    }

    stop_existing_session();

    let name_w = session_name_wide();
    let mut buf = allocate_properties(name_w.len() * 2);
    let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };

    let start_err: WIN32_ERROR = unsafe {
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.BufferSize = 64;
        props.MinimumBuffers = 8;
        props.MaximumBuffers = 32;
        props.FlushTimer = 1;
        StartTraceW(&mut session_handle, PCWSTR(name_w.as_ptr()), props)
    };

    if start_err != ERROR_SUCCESS {
        return EtwHandle::inactive(format!(
            "Failed to start ETW session (error {}), falling back to basic monitoring",
            start_err.0
        ));
    }

    let enable = |guid: &GUID, keywords: u64, level: u8| {
        let params = ENABLE_TRACE_PARAMETERS {
            Version: 2,
            ..Default::default()
        };
        unsafe {
            let _ = EnableTraceEx2(
                session_handle,
                guid,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                level,
                keywords,
                0,
                0,
                Some(&params),
            );
        }
    };

    enable(&PROVIDER_KERNEL_FILE, 0x13F0, TRACE_LEVEL_INFORMATION as u8);
    enable(&PROVIDER_KERNEL_REGISTRY, 0x2F00, TRACE_LEVEL_INFORMATION as u8);
    enable(&PROVIDER_KERNEL_NETWORK, 0x830, TRACE_LEVEL_INFORMATION as u8);
    enable(&PROVIDER_KERNEL_PROCESS, 0x10, TRACE_LEVEL_INFORMATION as u8);
    enable(&PROVIDER_DNS_CLIENT, 0x1000_0000_0000_0000, TRACE_LEVEL_INFORMATION as u8);

    let stop_clone = stop_flag.clone();
    std::thread::Builder::new()
        .name("keepeye-etw".into())
        .spawn(move || unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
            let mut log_name = session_name_wide();
            let mut logfile = EVENT_TRACE_LOGFILEW::default();
            logfile.LoggerName = PWSTR(log_name.as_mut_ptr());
            logfile.Anonymous1.ProcessTraceMode =
                PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(event_record_callback);

            let trace_handle = OpenTraceW(&mut logfile);
            if trace_handle.Value != u64::MAX {
                let handles = [trace_handle];
                let _ = ProcessTrace(&handles, None, None);
                let _ = CloseTrace(trace_handle);
            }
            stop_clone.store(true, Ordering::Relaxed);
        })
        .ok();

    EtwHandle {
        active: true,
        error: None,
        stop_flag,
    }
}

/// Safe Windows TDH property reader (handles any Windows 10/11 build schema offsets).
#[cfg(windows)]
unsafe fn tdh_get_bytes(record: *const EVENT_RECORD, prop_name: &str) -> Option<Vec<u8>> {
    let name_w: Vec<u16> = prop_name.encode_utf16().chain(Some(0)).collect();
    let desc = [PROPERTY_DATA_DESCRIPTOR {
        PropertyName: name_w.as_ptr() as u64,
        ArrayIndex: u32::MAX,
        Reserved: 0,
    }];
    let mut size = 0u32;
    if TdhGetPropertySize(record, None, &desc, &mut size) != 0 || size == 0 || size > 4096 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    if TdhGetProperty(record, None, &desc, &mut buf) != 0 {
        return None;
    }
    Some(buf)
}

#[cfg(windows)]
unsafe fn tdh_get_u64(record: *const EVENT_RECORD, prop_name: &str) -> Option<u64> {
    let bytes = tdh_get_bytes(record, prop_name)?;
    match bytes.len() {
        8 => Some(u64::from_le_bytes(bytes.try_into().ok()?)),
        4 => Some(u32::from_le_bytes(bytes.try_into().ok()?) as u64),
        _ => None,
    }
}

#[cfg(windows)]
unsafe fn tdh_get_u32(record: *const EVENT_RECORD, prop_name: &str) -> Option<u32> {
    let bytes = tdh_get_bytes(record, prop_name)?;
    if bytes.len() >= 4 {
        Some(u32::from_le_bytes(bytes[..4].try_into().ok()?))
    } else {
        None
    }
}

#[cfg(windows)]
unsafe fn tdh_get_string(record: *const EVENT_RECORD, prop_name: &str) -> Option<String> {
    let bytes = tdh_get_bytes(record, prop_name)?;
    if bytes.len() < 2 {
        return None;
    }
    let words: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&w| w != 0)
        .collect();
    if words.is_empty() {
        return None;
    }
    let s = String::from_utf16_lossy(&words).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn filetime_i64_to_unix_ms(ft: i64) -> i64 {
    const EPOCH_DIFF_100NS: i64 = 116_444_736_000_000_000;
    if ft > EPOCH_DIFF_100NS {
        (ft - EPOCH_DIFF_100NS) / 10_000
    } else {
        Utc::now().timestamp_millis()
    }
}

#[cfg(windows)]
unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    if let Some(flag) = ETW_STOP_FLAG.get() {
        if flag.load(Ordering::Relaxed) {
            return;
        }
    }
    let rec = &*record;
    let pid = rec.EventHeader.ProcessId;
    if pid <= 4 {
        return;
    }
    let data_ptr = rec.UserData as *const u8;
    let data_len = rec.UserDataLength as usize;
    if data_ptr.is_null() || data_len == 0 {
        return;
    }
    let ts_ms = filetime_i64_to_unix_ms(rec.EventHeader.TimeStamp);
    let data = std::slice::from_raw_parts(data_ptr, data_len);
    let provider = rec.EventHeader.ProviderId;
    let event_id = rec.EventHeader.EventDescriptor.Id;

    let maybe_ev = if provider == PROVIDER_KERNEL_FILE {
        parse_file_event(record, ts_ms, pid, event_id, data)
    } else if provider == PROVIDER_KERNEL_REGISTRY {
        parse_registry_event(record, ts_ms, pid, event_id)
    } else if provider == PROVIDER_KERNEL_NETWORK {
        parse_network_event(ts_ms, pid, event_id, data)
    } else if provider == PROVIDER_KERNEL_PROCESS {
        parse_process_event(record, ts_ms, event_id, data)
    } else if provider == PROVIDER_DNS_CLIENT {
        parse_dns_event(record, event_id)
    } else {
        None
    };

    if let Some(ev) = maybe_ev {
        if let Some(cell) = ETW_TX.get() {
            if let Ok(guard) = cell.try_lock() {
                if let Some(ref tx) = *guard {
                    let _ = tx.try_send(ev);
                }
            }
        }
    }
}

#[cfg(windows)]
fn extract_utf16_path(data: &[u8], offset: usize) -> Option<String> {
    if offset + 6 > data.len() {
        return None;
    }
    let max_words = (data.len() - offset) / 2;
    let mut words = Vec::with_capacity(max_words.min(260));
    for i in 0..max_words.min(520) {
        let idx = offset + i * 2;
        let w = u16::from_le_bytes([data[idx], data[idx + 1]]);
        if w == 0 {
            break;
        }
        words.push(w);
    }
    if words.len() >= 4 {
        let s = String::from_utf16_lossy(&words);
        if s.contains('\\') && s.chars().all(|c| !c.is_control()) {
            return Some(s);
        }
    }
    None
}

#[cfg(windows)]
unsafe fn parse_file_event(
    record: *const EVENT_RECORD,
    ts_ms: i64,
    pid: u32,
    event_id: u16,
    data: &[u8],
) -> Option<RawTelemetryEvent> {
    let fobj_map = FILE_OBJ_MAP.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let fobj = tdh_get_u64(record, "FileObject")
        .or_else(|| tdh_get_u64(record, "FileKey"))
        .or_else(|| {
            if data.len() >= 8 {
                Some(u64::from_le_bytes(data[0..8].try_into().ok()?))
            } else {
                None
            }
        });

    if matches!(event_id, 11 | 14) {
        if let Some(obj) = fobj {
            if let Ok(mut g) = fobj_map.try_lock() {
                g.remove(&obj);
            }
        }
        return None;
    }

    if matches!(event_id, 10 | 12 | 26 | 30 | 32 | 35) {
        let found_path = tdh_get_string(record, "FileName")
            .or_else(|| tdh_get_string(record, "OpenPath"))
            .or_else(|| {
                for &off in &[32usize, 40, 24, 36, 48] {
                    if let Some(p) = extract_utf16_path(data, off) {
                        if p.starts_with(r"\Device\") || p.starts_with(r"\??\") || (p.len() > 3 && p.as_bytes()[1] == b':') {
                            return Some(p);
                        }
                    }
                }
                None
            });
        if let Some(path) = found_path {
            if let Some(obj) = fobj {
                if obj != 0 {
                    if let Ok(mut g) = fobj_map.try_lock() {
                        if g.len() > 32_768 {
                            g.clear();
                        }
                        g.insert(obj, path.clone());
                    }
                }
            }
            if matches!(event_id, 10 | 32 | 35) {
                return None;
            }
            return Some(RawTelemetryEvent::FileOp {
                ts_ms,
                pid,
                is_write: matches!(event_id, 26 | 30),
                path,
                bytes: 0,
            });
        }
        return None;
    }

    if matches!(event_id, 15 | 16) {
        let resolved = fobj.and_then(|obj| {
            fobj_map.try_lock().ok().and_then(|g| g.get(&obj).cloned())
        });
        if let Some(path) = resolved {
            let bytes = tdh_get_u32(record, "IoSize").unwrap_or(0) as u64;
            return Some(RawTelemetryEvent::FileOp {
                ts_ms,
                pid,
                is_write: event_id == 16,
                path,
                bytes,
            });
        }
    }
    None
}

#[cfg(windows)]
unsafe fn parse_registry_event(
    record: *const EVENT_RECORD,
    ts_ms: i64,
    pid: u32,
    event_id: u16,
) -> Option<RawTelemetryEvent> {
    // Kernel-Registry: Create(1), Open(2), Delete(3), Query(4), SetValue(5), DeleteValue(6), QueryValue(7), Close(13)
    let reg_map = REG_KEY_MAP.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let key_obj = tdh_get_u64(record, "KeyObject");
    if event_id == 13 {
        if let Some(obj) = key_obj {
            if let Ok(mut g) = reg_map.try_lock() {
                g.remove(&obj);
            }
        }
        return None;
    }

    if !matches!(event_id, 1 | 2 | 5 | 6 | 7) {
        return None;
    }

    let base_obj = tdh_get_u64(record, "BaseObject");
    let rel_name = tdh_get_string(record, "RelativeName")
        .or_else(|| tdh_get_string(record, "KeyName"));
    let val_name = tdh_get_string(record, "ValueName");

    let base_path = base_obj.and_then(|b| reg_map.try_lock().ok().and_then(|g| g.get(&b).cloned()));
    let mut full_path = match (base_path, rel_name) {
        (Some(b), Some(r)) if !r.starts_with('\\') => format!(r"{}\{}", b.trim_end_matches('\\'), r),
        (_, Some(r)) => r,
        (Some(b), None) => b,
        _ => return None,
    };

    if matches!(event_id, 1 | 2) {
        if let Some(obj) = key_obj {
            if obj != 0 {
                if let Ok(mut g) = reg_map.try_lock() {
                    if g.len() > 32_768 {
                        g.clear();
                    }
                    g.insert(obj, full_path.clone());
                }
            }
        }
    }

    if let Some(vn) = val_name {
        if !vn.is_empty() && !full_path.to_ascii_lowercase().ends_with(&vn.to_ascii_lowercase()) {
            full_path = format!(r"{}\{}", full_path.trim_end_matches('\\'), vn);
        }
    }

    if full_path.len() < 4 {
        return None;
    }
    Some(RawTelemetryEvent::RegistryOp {
        ts_ms,
        pid,
        key_path: full_path,
        is_write: matches!(event_id, 1 | 5 | 6),
    })
}

#[cfg(windows)]
fn parse_network_event(ts_ms: i64, pid: u32, event_id: u16, data: &[u8]) -> Option<RawTelemetryEvent> {
    match event_id {
        10 | 11 | 12 | 42 | 43 => {
            if data.len() < 20 {
                return None;
            }
            let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
            let daddr = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
            let dport = u16::from_be_bytes([data[16], data[17]]);
            if dport == 0 || daddr.is_unspecified() {
                return None;
            }
            Some(RawTelemetryEvent::NetworkOp {
                ts_ms,
                pid,
                remote_ip: daddr.to_string(),
                remote_port: dport,
                protocol: if event_id >= 42 { "UDP" } else { "TCP" },
                bytes: size,
            })
        }
        26 | 27 | 28 | 58 | 59 => {
            if data.len() < 44 {
                return None;
            }
            let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[8..24]);
            let daddr = Ipv6Addr::from(octets);
            let dport = u16::from_be_bytes([data[40], data[41]]);
            if dport == 0 || daddr.is_unspecified() {
                return None;
            }
            Some(RawTelemetryEvent::NetworkOp {
                ts_ms,
                pid,
                remote_ip: daddr.to_string(),
                remote_port: dport,
                protocol: if event_id >= 58 { "UDP" } else { "TCP" },
                bytes: size,
            })
        }
        _ => None,
    }
}

#[cfg(windows)]
unsafe fn parse_process_event(
    record: *const EVENT_RECORD,
    ts_ms: i64,
    event_id: u16,
    data: &[u8],
) -> Option<RawTelemetryEvent> {
    if event_id != 1 {
        return None;
    }
    let child_pid = tdh_get_u32(record, "ProcessID")
        .or_else(|| (data.len() >= 4).then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]])))?;
    let parent_pid = tdh_get_u32(record, "ParentProcessID")
        .or_else(|| (data.len() >= 20).then(|| u32::from_le_bytes([data[16], data[17], data[18], data[19]])))
        .unwrap_or(0);
    let image = tdh_get_string(record, "ImageName")
        .or_else(|| extract_utf16_path(data, 60))
        .or_else(|| extract_utf16_path(data, 56))
        .unwrap_or_default();
    if child_pid <= 4 {
        return None;
    }
    Some(RawTelemetryEvent::ProcessStart {
        ts_ms,
        pid: child_pid,
        parent_pid,
        image_name: image,
    })
}

#[cfg(windows)]
unsafe fn parse_dns_event(record: *const EVENT_RECORD, event_id: u16) -> Option<RawTelemetryEvent> {
    if !matches!(event_id, 3008 | 3020) {
        return None;
    }
    let domain = tdh_get_string(record, "QueryName")?
        .trim_end_matches('.')
        .to_string();
    let results = tdh_get_string(record, "QueryResults")?;
    if !domain.contains('.') {
        return None;
    }
    for segment in results.split(';') {
        let cand = segment.trim().trim_start_matches("type: 5 ").trim();
        if let Ok(ip) = cand.parse::<std::net::IpAddr>() {
            return Some(RawTelemetryEvent::DnsResolution {
                domain,
                ip: ip.to_string(),
            });
        }
    }
    None
}

#[cfg(not(windows))]
pub fn start_etw(_tx: SyncSender<RawTelemetryEvent>) -> EtwHandle {
    EtwHandle::inactive("ETW is not supported on non-Windows platforms".to_string())
}
