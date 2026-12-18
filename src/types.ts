export type ViewTab = "overview" | "paths" | "events" | "network" | "permissions";
export type CloseBehavior = "ask" | "tray" | "exit";

export interface BoundaryAnomaly {
  rule_code: string;
  severity: "high" | "warn" | "info" | string;
  sample_target: string;
  hit_count: number;
  first_seen: number;
  last_seen: number;
}

export interface ServiceEntry {
  name: string;
  display_name: string;
  image_path: string;
  kind: "kernel_driver" | "service" | string;
  start_type: string;
}

export interface AppSettings {
  close_behavior: CloseBehavior;
}

export interface SystemStatus {
  is_elevated: boolean;
  etw_active: boolean;
  etw_error: string | null;
  is_paused: boolean;
  active_rule_count: number;
  db_size_bytes: number;
  monitored_app_count: number;
  uptime_secs: number;
}

export interface AppSummary {
  app_key: string;
  name: string;
  exe_path: string;
  pids: number[];
  components: string[];
  is_running: boolean;
  pinned: boolean;
  is_system: boolean;
  total_events: number;
  file_reads: number;
  file_writes: number;
  registry_ops: number;
  net_events: number;
  is_net_blocked: boolean;
  is_elevated_proc: boolean;
  integrity_level: string;
  is_suspended: boolean;
  last_seen: number;
}

export interface PathBucket {
  dir_path: string;
  short_label: string;
  read_count: number;
  write_count: number;
  registry_count: number;
  total_count: number;
  bytes: number;
  is_sensitive: boolean;
  sensitive_reason: string | null;
}

export interface OperationBreakdown {
  file_read: number;
  file_write: number;
  registry: number;
  network: number;
  process: number;
  total: number;
}

export interface OutboundIpEntry {
  remote_ip: string;
  remote_port: number;
  protocol: string;
  domain: string | null;
  count: number;
  bytes: number;
  is_active: boolean;
  is_blocked: boolean;
  last_seen: number;
  scope: "public" | "lan" | "loopback" | string;
}

export interface TimelineEvent {
  id: number;
  ts: number;
  pid: number;
  op_type: string;
  target: string;
  detail: string;
  is_sensitive: boolean;
}

export interface StartupEntry {
  id: string;
  source: string;
  name: string;
  command: string;
  enabled: boolean;
  rule_id: string | null;
}

export interface PrivacyCapability {
  capability: string;
  label: string;
  global_allowed: boolean;
  last_used_start: number | null;
  last_used_stop: number | null;
  settings_uri: string;
  can_toggle: boolean;
}

export interface PermissionSnapshot {
  app_key: string;
  net_blocked: boolean;
  net_rule_id: string | null;
  blocked_ips: string[];
  startup_entries: StartupEntry[];
  privacy_capabilities: PrivacyCapability[];
  services: ServiceEntry[];
  is_elevated: boolean;
  integrity_level: string;
  privileges: string[];
  is_suspended: boolean;
  active_pids: number[];
  components: string[];
  is_protected: boolean;
}

export interface AppDetail {
  summary: AppSummary;
  path_buckets: PathBucket[];
  op_breakdown: OperationBreakdown;
  outbound_ips: OutboundIpEntry[];
  recent_events: TimelineEvent[];
  anomalies: BoundaryAnomaly[];
  permissions: PermissionSnapshot;
}

export interface AuditRule {
  id: string;
  app_key: string;
  app_name: string;
  exe_path: string;
  rule_type: string;
  target: string;
  rule_name: string;
  original_value: string;
  active: boolean;
  created_at: number;
}
