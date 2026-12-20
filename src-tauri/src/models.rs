use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStatus {
    pub is_elevated: bool,
    pub etw_active: bool,
    pub etw_error: Option<String>,
    pub is_paused: bool,
    pub active_rule_count: usize,
    pub db_size_bytes: u64,
    pub monitored_app_count: usize,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSummary {
    pub app_key: String,
    pub name: String,
    pub exe_path: String,
    pub pids: Vec<u32>,
    pub components: Vec<String>,
    pub is_running: bool,
    pub pinned: bool,
    pub is_system: bool,
    pub total_events: u64,
    pub file_reads: u64,
    pub file_writes: u64,
    pub registry_ops: u64,
    pub net_events: u64,
    pub is_net_blocked: bool,
    pub is_elevated_proc: bool,
    pub integrity_level: String,
    pub is_suspended: bool,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PathBucket {
    pub dir_path: String,
    pub short_label: String,
    pub read_count: u64,
    pub write_count: u64,
    pub registry_count: u64,
    pub total_count: u64,
    pub bytes: u64,
    pub is_sensitive: bool,
    pub sensitive_reason: Option<String>,
    pub is_out_of_scope: bool,
    pub out_of_scope_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperationBreakdown {
    pub file_read: u64,
    pub file_write: u64,
    pub registry: u64,
    pub network: u64,
    pub process: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboundIpEntry {
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub domain: Option<String>,
    pub count: u64,
    pub bytes: u64,
    pub is_active: bool,
    pub is_blocked: bool,
    pub last_seen: i64,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub id: i64,
    pub ts: i64,
    pub ts_ms: i64,
    pub pid: u32,
    pub exe_path: String,
    pub op_type: String,
    pub target: String,
    pub detail: String,
    pub is_sensitive: bool,
    pub rule_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub id: String,
    pub source: String,
    pub name: String,
    pub command: String,
    pub enabled: bool,
    pub rule_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyCapability {
    pub capability: String,
    pub label: String,
    pub global_allowed: bool,
    pub last_used_start: Option<i64>,
    pub last_used_stop: Option<i64>,
    pub last_used_start_ms: Option<i64>,
    pub last_used_stop_ms: Option<i64>,
    pub in_use: bool,
    pub settings_uri: String,
    pub can_toggle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionInvocation {
    pub id: i64,
    pub app_key: String,
    pub exe_path: String,
    pub category: String,
    pub permission_name: String,
    pub target: String,
    pub started_at_ms: i64,
    pub ended_at_ms: Option<i64>,
    pub duration_ms: Option<i64>,
    pub status: String,
    pub severity: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScopePolicy {
    pub auto_allowed_roots: Vec<String>,
    pub user_allowed_roots: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BoundaryAnomaly {
    pub rule_code: String,
    pub severity: String,
    pub sample_target: String,
    pub hit_count: u64,
    pub first_seen: i64,
    pub last_seen: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub image_path: String,
    pub kind: String,
    pub start_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub close_behavior: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionSnapshot {
    pub app_key: String,
    pub net_blocked: bool,
    pub net_rule_id: Option<String>,
    pub blocked_ips: Vec<String>,
    pub startup_entries: Vec<StartupEntry>,
    pub privacy_capabilities: Vec<PrivacyCapability>,
    pub services: Vec<ServiceEntry>,
    pub is_elevated: bool,
    pub integrity_level: String,
    pub privileges: Vec<String>,
    pub is_suspended: bool,
    pub active_pids: Vec<u32>,
    pub components: Vec<String>,
    pub is_protected: bool,
    pub net_warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppDetail {
    pub summary: AppSummary,
    pub path_buckets: Vec<PathBucket>,
    pub op_breakdown: OperationBreakdown,
    pub outbound_ips: Vec<OutboundIpEntry>,
    pub recent_events: Vec<TimelineEvent>,
    pub permission_invocations: Vec<PermissionInvocation>,
    pub anomalies: Vec<BoundaryAnomaly>,
    pub scope_policy: ScopePolicy,
    pub permissions: PermissionSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRule {
    pub id: String,
    pub app_key: String,
    pub app_name: String,
    pub exe_path: String,
    pub rule_type: String,
    pub target: String,
    pub rule_name: String,
    pub original_value: String,
    pub active: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone)]
pub enum RawTelemetryEvent {
    FileOp {
        ts_ms: i64,
        pid: u32,
        is_write: bool,
        path: String,
        bytes: u64,
    },
    RegistryOp {
        ts_ms: i64,
        pid: u32,
        key_path: String,
        is_write: bool,
    },
    NetworkOp {
        ts_ms: i64,
        pid: u32,
        remote_ip: String,
        remote_port: u16,
        protocol: &'static str,
        bytes: u64,
    },
    ProcessStart {
        ts_ms: i64,
        pid: u32,
        parent_pid: u32,
        image_name: String,
    },
    DnsResolution {
        domain: String,
        ip: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    pub exe_path: String,
    pub product_name: Option<String>,
    pub company_name: Option<String>,
    pub is_elevated: bool,
    pub integrity_level: String,
    pub privileges: Vec<String>,
    pub read_ops: u64,
    pub write_ops: u64,
    pub read_bytes: u64,
    pub write_bytes: u64,
}
