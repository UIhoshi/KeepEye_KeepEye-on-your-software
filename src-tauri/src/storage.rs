use crate::classifier::{
    bucket_directory, classify_ip_scope, classify_sensitive_path, pick_primary_exe,
    validate_scope_dir,
};
use crate::models::{
    AppSummary, AuditRule, BoundaryAnomaly, OperationBreakdown, OutboundIpEntry, PathBucket,
    PermissionInvocation, TimelineEvent,
};
use chrono::Utc;
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const RETENTION_SECS: i64 = 7 * 24 * 3600;
const MAX_RECENT_EVENTS_PER_APP: i64 = 1000;
const CURRENT_SCHEMA_VERSION: &str = "2";

#[derive(Debug, Default)]
pub struct TelemetryBatch {
    pub apps: Vec<(String, String, String, Vec<String>, bool, bool, String, i64)>, // key, name, exe, components, is_sys, elevated, integrity, last_seen
    pub path_aggs: Vec<(String, String, u64, u64, u64, u64, Option<String>)>, // app_key, path, r, w, reg, bytes, out_of_scope_reason
    pub net_aggs: Vec<(String, String, u16, String, String, u64, u64)>,
    pub events: Vec<(String, i64, u32, String, String, String, String, bool, Option<String>)>, // app_key, ts_ms, pid, exe_path, op_type, target, detail, is_sensitive, rule_code
    pub anomalies: Vec<(String, String, String, String, u64)>,
    pub perm_invocations: Vec<(String, String, String, String, String, i64, Option<i64>, Option<i64>, String, String, String)>, // app_key, exe_path, category, permission_name, target, started_at_ms, ended_at_ms, duration_ms, status, severity, detail
}

pub struct Store {
    conn: Mutex<Connection>,
    db_path: PathBuf,
}

pub type AppDbRow = (String, String, Vec<String>, bool, bool, bool, String, i64);

fn merge_components_json(display_name: &str, existing_json: &str, incoming: &[String]) -> (String, String) {
    let mut list: Vec<String> = serde_json::from_str(existing_json).unwrap_or_default();
    let mut seen: HashSet<String> = list.iter().map(|s| s.to_ascii_lowercase()).collect();
    for item in incoming {
        let trimmed = item.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            list.push(trimmed.to_string());
        }
    }
    list.sort_by(|a, b| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()));
    let mut primary = list.first().cloned().unwrap_or_default();
    for cand in &list {
        primary = pick_primary_exe(display_name, &primary, cand);
    }
    (primary, serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string()))
}

impl Store {
    pub fn open_default() -> Result<Self, String> {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("KeepEye");
        let new_db = dir.join("keepeye.db");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Failed to create data directory: {}", e))?;

        // Seamlessly migrate legacy QuietLens database if KeepEye DB does not yet exist
        if !new_db.exists() {
            let legacy_dir = base.join("QuietLens");
            let legacy_db = legacy_dir.join("quietlens.db");
            if legacy_db.exists() {
                let _ = std::fs::copy(&legacy_db, &new_db);
                for suffix in ["-wal", "-shm"] {
                    let src = legacy_dir.join(format!("quietlens.db{}", suffix));
                    let dst = dir.join(format!("keepeye.db{}", suffix));
                    if src.exists() {
                        let _ = std::fs::copy(&src, &dst);
                    }
                }
            }
        }

        Self::open_at(new_db)
    }

    pub fn open_at<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let db_path = path.as_ref().to_path_buf();
        let conn = Connection::open(&db_path).map_err(|e| format!("Failed to open SQLite database: {}", e))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;

             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS apps (
                 app_key TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 exe_path TEXT NOT NULL,
                 components_json TEXT NOT NULL DEFAULT '[]',
                 is_system INTEGER NOT NULL DEFAULT 0,
                 pinned INTEGER NOT NULL DEFAULT 0,
                 is_elevated INTEGER NOT NULL DEFAULT 0,
                 integrity_level TEXT NOT NULL DEFAULT 'Standard',
                 last_seen INTEGER NOT NULL
             );

             CREATE TABLE IF NOT EXISTS path_agg_hourly (
                 app_key TEXT NOT NULL,
                 hour_bucket INTEGER NOT NULL,
                 dir_path TEXT NOT NULL,
                 short_label TEXT NOT NULL,
                 read_count INTEGER NOT NULL DEFAULT 0,
                 write_count INTEGER NOT NULL DEFAULT 0,
                 registry_count INTEGER NOT NULL DEFAULT 0,
                 bytes INTEGER NOT NULL DEFAULT 0,
                 is_sensitive INTEGER NOT NULL DEFAULT 0,
                 sensitive_reason TEXT,
                 PRIMARY KEY (app_key, hour_bucket, dir_path)
             );

             CREATE TABLE IF NOT EXISTS net_agg_hourly (
                 app_key TEXT NOT NULL,
                 hour_bucket INTEGER NOT NULL,
                 remote_ip TEXT NOT NULL,
                 remote_port INTEGER NOT NULL,
                 protocol TEXT NOT NULL,
                 domain TEXT,
                 conn_count INTEGER NOT NULL DEFAULT 0,
                 bytes INTEGER NOT NULL DEFAULT 0,
                 last_seen INTEGER NOT NULL,
                 PRIMARY KEY (app_key, hour_bucket, remote_ip, remote_port, protocol)
             );

             CREATE TABLE IF NOT EXISTS recent_events (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 app_key TEXT NOT NULL,
                 ts INTEGER NOT NULL,
                 pid INTEGER NOT NULL,
                 op_type TEXT NOT NULL,
                 target TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 is_sensitive INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_recent_events_app_ts ON recent_events(app_key, ts DESC);

             CREATE TABLE IF NOT EXISTS audit_rules (
                 id TEXT PRIMARY KEY,
                 app_key TEXT NOT NULL,
                 app_name TEXT NOT NULL,
                 exe_path TEXT NOT NULL,
                 rule_type TEXT NOT NULL,
                 target TEXT NOT NULL,
                 rule_name TEXT NOT NULL,
                 original_value TEXT NOT NULL,
                 active INTEGER NOT NULL DEFAULT 1,
                 created_at INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_audit_rules_active ON audit_rules(active, app_key);

             CREATE TABLE IF NOT EXISTS boundary_anomalies (
                 app_key TEXT NOT NULL,
                 rule_code TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 sample_target TEXT NOT NULL,
                 hit_count INTEGER NOT NULL DEFAULT 0,
                 first_seen INTEGER NOT NULL,
                 last_seen INTEGER NOT NULL,
                 PRIMARY KEY (app_key, rule_code)
             );

             CREATE TABLE IF NOT EXISTS permission_invocations (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 app_key TEXT NOT NULL,
                 exe_path TEXT NOT NULL DEFAULT '',
                 category TEXT NOT NULL,
                 permission_name TEXT NOT NULL,
                 target TEXT NOT NULL DEFAULT '',
                 started_at_ms INTEGER NOT NULL,
                 ended_at_ms INTEGER,
                 duration_ms INTEGER,
                 status TEXT NOT NULL DEFAULT 'completed',
                 severity TEXT NOT NULL DEFAULT 'info',
                 detail TEXT NOT NULL DEFAULT ''
             );
             CREATE UNIQUE INDEX IF NOT EXISTS idx_perm_inv_dedup
                 ON permission_invocations(app_key, permission_name, started_at_ms, exe_path);
             CREATE INDEX IF NOT EXISTS idx_perm_inv_app_ts
                 ON permission_invocations(app_key, started_at_ms DESC);

             CREATE TABLE IF NOT EXISTS app_allowed_scopes (
                 app_key TEXT NOT NULL,
                 dir_prefix TEXT NOT NULL,
                 created_at INTEGER NOT NULL,
                 PRIMARY KEY (app_key, dir_prefix)
             );",
        )
        .map_err(|e| format!("Failed to initialize database schema: {}", e))?;

        // Safe non-destructive upgrade path for existing databases
        for sql in [
            "ALTER TABLE apps ADD COLUMN components_json TEXT NOT NULL DEFAULT '[]'",
            "ALTER TABLE recent_events ADD COLUMN ts_ms INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE recent_events ADD COLUMN exe_path TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE recent_events ADD COLUMN rule_code TEXT",
            "ALTER TABLE path_agg_hourly ADD COLUMN is_out_of_scope INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE path_agg_hourly ADD COLUMN out_of_scope_reason TEXT",
        ] {
            let _ = conn.execute(sql, []);
        }

        let cur_ver: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()
            .unwrap_or(None);

        if cur_ver.as_deref() != Some(CURRENT_SCHEMA_VERSION) {
            // Reset stale un-grouped v1 telemetry rows while strictly preserving audit_rules
            conn.execute_batch(
                "DELETE FROM path_agg_hourly;
                 DELETE FROM net_agg_hourly;
                 DELETE FROM recent_events;
                 DELETE FROM apps;",
            )
            .map_err(|e| format!("Failed to migrate database to v2: {}", e))?;
            conn.execute(
                "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![CURRENT_SCHEMA_VERSION],
            )
            .map_err(|e| format!("Failed to write database schema version: {}", e))?;
        }

        Ok(Self {
            conn: Mutex::new(conn),
            db_path,
        })
    }

    pub fn db_size_bytes(&self) -> u64 {
        std::fs::metadata(&self.db_path)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    pub fn flush_batch(&self, batch: &TelemetryBatch) -> Result<(), String> {
        let now = Utc::now().timestamp();
        let hour = (now / 3600) * 3600;
        let mut conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let tx = conn.transaction().map_err(|e| e.to_string())?;

        for (key, name, exe, components, is_sys, elevated, integrity, last_seen) in &batch.apps {
            let existing: Option<(String, String)> = tx
                .query_row(
                    "SELECT exe_path, components_json FROM apps WHERE app_key = ?1",
                    params![key],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| e.to_string())?;

            let mut all_incoming = components.clone();
            if !exe.trim().is_empty() {
                all_incoming.push(exe.clone());
            }
            if let Some((old_exe, old_json)) = existing {
                if !old_exe.trim().is_empty() {
                    all_incoming.push(old_exe.clone());
                }
                let (primary_exe, merged_json) =
                    merge_components_json(name, &old_json, &all_incoming);
                let final_exe = pick_primary_exe(name, &old_exe, &primary_exe);
                tx.execute(
                    "UPDATE apps SET name = ?2, exe_path = ?3, components_json = ?4,
                                     is_elevated = MAX(is_elevated, ?5), integrity_level = ?6, last_seen = ?7
                     WHERE app_key = ?1",
                    params![
                        key,
                        name,
                        final_exe,
                        merged_json,
                        *elevated as i32,
                        integrity,
                        last_seen
                    ],
                )
                .map_err(|e| e.to_string())?;
            } else {
                let (primary_exe, merged_json) = merge_components_json(name, "[]", &all_incoming);
                let final_exe = if primary_exe.is_empty() { exe.clone() } else { primary_exe };
                tx.execute(
                    "INSERT INTO apps (app_key, name, exe_path, components_json, is_system, is_elevated, integrity_level, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                    params![
                        key,
                        name,
                        final_exe,
                        merged_json,
                        *is_sys as i32,
                        *elevated as i32,
                        integrity,
                        last_seen
                    ],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO path_agg_hourly
                        (app_key, hour_bucket, dir_path, short_label, read_count, write_count, registry_count, bytes, is_sensitive, sensitive_reason, is_out_of_scope, out_of_scope_reason)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     ON CONFLICT(app_key, hour_bucket, dir_path) DO UPDATE SET
                         read_count = path_agg_hourly.read_count + excluded.read_count,
                         write_count = path_agg_hourly.write_count + excluded.write_count,
                         registry_count = path_agg_hourly.registry_count + excluded.registry_count,
                         bytes = path_agg_hourly.bytes + excluded.bytes,
                         is_out_of_scope = MAX(path_agg_hourly.is_out_of_scope, excluded.is_out_of_scope),
                         out_of_scope_reason = COALESCE(excluded.out_of_scope_reason, path_agg_hourly.out_of_scope_reason)",
                )
                .map_err(|e| e.to_string())?;
            for (app_key, path, r, w, reg, bytes, oos_reason) in &batch.path_aggs {
                let (dir_path, short_label) = bucket_directory(path);
                let sensitive = classify_sensitive_path(path);
                stmt.execute(params![
                    app_key,
                    hour,
                    dir_path,
                    short_label,
                    *r as i64,
                    *w as i64,
                    *reg as i64,
                    *bytes as i64,
                    sensitive.is_some() as i32,
                    sensitive,
                    oos_reason.is_some() as i32,
                    oos_reason
                ])
                .map_err(|e| e.to_string())?;
            }
        }

        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO net_agg_hourly
                        (app_key, hour_bucket, remote_ip, remote_port, protocol, domain, conn_count, bytes, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, NULLIF(?6, ''), ?7, ?8, ?9)
                     ON CONFLICT(app_key, hour_bucket, remote_ip, remote_port, protocol) DO UPDATE SET
                         domain = COALESCE(NULLIF(excluded.domain, ''), net_agg_hourly.domain),
                         conn_count = net_agg_hourly.conn_count + excluded.conn_count,
                         bytes = net_agg_hourly.bytes + excluded.bytes,
                         last_seen = excluded.last_seen",
                )
                .map_err(|e| e.to_string())?;
            for (app_key, ip, port, proto, domain, count, bytes) in &batch.net_aggs {
                stmt.execute(params![
                    app_key,
                    hour,
                    ip,
                    *port as i32,
                    proto,
                    domain,
                    *count as i64,
                    *bytes as i64,
                    now
                ])
                .map_err(|e| e.to_string())?;
            }
        }

        if !batch.events.is_empty() {
            let mut touched_apps = HashSet::new();
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO recent_events (app_key, ts, ts_ms, pid, exe_path, op_type, target, detail, is_sensitive, rule_code)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .map_err(|e| e.to_string())?;
            for (app_key, ts_ms, pid, exe_path, op, target, detail, sensitive, rule_code) in &batch.events {
                touched_apps.insert(app_key.as_str());
                let ts_sec = ts_ms / 1000;
                stmt.execute(params![
                    app_key,
                    ts_sec,
                    ts_ms,
                    *pid as i64,
                    exe_path,
                    op,
                    target,
                    detail,
                    *sensitive as i32,
                    rule_code
                ])
                .map_err(|e| e.to_string())?;
            }
            for app_key in touched_apps {
                tx.execute(
                    "DELETE FROM recent_events
                     WHERE app_key = ?1 AND id NOT IN (
                         SELECT id FROM recent_events WHERE app_key = ?1 ORDER BY ts_ms DESC, id DESC LIMIT ?2
                     )",
                    params![app_key, MAX_RECENT_EVENTS_PER_APP],
                )
                .map_err(|e| e.to_string())?;
            }
        }

        if !batch.perm_invocations.is_empty() {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO permission_invocations
                        (app_key, exe_path, category, permission_name, target, started_at_ms, ended_at_ms, duration_ms, status, severity, detail)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                     ON CONFLICT(app_key, permission_name, started_at_ms, exe_path) DO UPDATE SET
                         ended_at_ms = COALESCE(excluded.ended_at_ms, permission_invocations.ended_at_ms),
                         duration_ms = COALESCE(excluded.duration_ms, permission_invocations.duration_ms),
                         status = excluded.status,
                         detail = CASE WHEN excluded.detail != '' THEN excluded.detail ELSE permission_invocations.detail END",
                )
                .map_err(|e| e.to_string())?;
            for (app_key, exe_path, category, perm_name, target, started_ms, ended_ms, dur_ms, status, severity, detail) in &batch.perm_invocations {
                stmt.execute(params![
                    app_key,
                    exe_path,
                    category,
                    perm_name,
                    target,
                    started_ms,
                    ended_ms,
                    dur_ms,
                    status,
                    severity,
                    detail
                ])
                .map_err(|e| e.to_string())?;
            }
        }

        if !batch.anomalies.is_empty() {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO boundary_anomalies (app_key, rule_code, severity, sample_target, hit_count, first_seen, last_seen)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
                     ON CONFLICT(app_key, rule_code) DO UPDATE SET
                         hit_count = boundary_anomalies.hit_count + excluded.hit_count,
                         sample_target = excluded.sample_target,
                         last_seen = excluded.last_seen",
                )
                .map_err(|e| e.to_string())?;
            for (app_key, rule_code, severity, sample_target, count) in &batch.anomalies {
                stmt.execute(params![app_key, rule_code, severity, sample_target, *count as i64, now])
                    .map_err(|e| e.to_string())?;
            }
        }

        tx.commit().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn prune_older_than_7d(&self) -> Result<(), String> {
        let cutoff = Utc::now().timestamp() - RETENTION_SECS;
        let cutoff_ms = cutoff * 1000;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.execute("DELETE FROM path_agg_hourly WHERE hour_bucket < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM net_agg_hourly WHERE hour_bucket < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM recent_events WHERE ts < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM boundary_anomalies WHERE last_seen < ?1", params![cutoff])
            .map_err(|e| e.to_string())?;
        conn.execute("DELETE FROM permission_invocations WHERE started_at_ms < ?1", params![cutoff_ms])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn clear_monitoring_history(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.execute_batch(
            "DELETE FROM path_agg_hourly;
             DELETE FROM net_agg_hourly;
             DELETE FROM recent_events;
             DELETE FROM boundary_anomalies;
             DELETE FROM permission_invocations;",
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_permission_invocations(
        &self,
        app_key: &str,
        hours: i64,
        limit: i64,
    ) -> Result<Vec<PermissionInvocation>, String> {
        let cutoff_ms = (Utc::now().timestamp() - hours.max(1) * 3600) * 1000;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, app_key, exe_path, category, permission_name, target, started_at_ms, ended_at_ms, duration_ms, status, severity, detail
                 FROM permission_invocations
                 WHERE app_key = ?1 AND started_at_ms >= ?2
                 ORDER BY started_at_ms DESC, id DESC
                 LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![app_key, cutoff_ms, limit.clamp(1, 500)], |r| {
                Ok(PermissionInvocation {
                    id: r.get(0)?,
                    app_key: r.get(1)?,
                    exe_path: r.get(2)?,
                    category: r.get(3)?,
                    permission_name: r.get(4)?,
                    target: r.get(5)?,
                    started_at_ms: r.get(6)?,
                    ended_at_ms: r.get(7)?,
                    duration_ms: r.get(8)?,
                    status: r.get(9)?,
                    severity: r.get(10)?,
                    detail: r.get(11)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn get_app_allowed_scopes(&self, app_key: &str) -> Result<Vec<String>, String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let mut stmt = conn
            .prepare("SELECT dir_prefix FROM app_allowed_scopes WHERE app_key = ?1 ORDER BY dir_prefix ASC")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![app_key], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn list_all_allowed_scopes(&self) -> HashMap<String, Vec<String>> {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        if let Ok(conn) = self.conn.lock() {
            if let Ok(mut stmt) = conn.prepare("SELECT app_key, dir_prefix FROM app_allowed_scopes") {
                if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))) {
                    for (k, v) in rows.flatten() {
                        map.entry(k).or_default().push(v);
                    }
                }
            }
        }
        map
    }

    pub fn add_app_allowed_scope(&self, app_key: &str, dir_prefix: &str) -> Result<Vec<String>, String> {
        let valid = validate_scope_dir(dir_prefix)?;
        let now = Utc::now().timestamp();
        {
            let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
            conn.execute(
                "INSERT INTO app_allowed_scopes (app_key, dir_prefix, created_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(app_key, dir_prefix) DO NOTHING",
                params![app_key, valid, now],
            )
            .map_err(|e| e.to_string())?;
            // Clear existing out-of-scope flags for matching dir prefix (with proper SQLite LIKE escaping)
            let escaped = valid
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let like_pat = format!("{}%", escaped);
            let _ = conn.execute(
                "UPDATE path_agg_hourly SET is_out_of_scope = 0, out_of_scope_reason = NULL
                 WHERE app_key = ?1 AND lower(dir_path) LIKE lower(?2) ESCAPE '\\'",
                params![app_key, like_pat],
            );
            let _ = conn.execute(
                "DELETE FROM boundary_anomalies
                 WHERE app_key = ?1 AND rule_code IN ('cross_app_data_access', 'user_personal_area_access', 'out_of_scope_drive_access')
                   AND lower(sample_target) LIKE lower(?2) ESCAPE '\\'",
                params![app_key, like_pat],
            );
        }
        self.get_app_allowed_scopes(app_key)
    }

    pub fn remove_app_allowed_scope(&self, app_key: &str, dir_prefix: &str) -> Result<Vec<String>, String> {
        {
            let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
            conn.execute(
                "DELETE FROM app_allowed_scopes WHERE app_key = ?1 AND dir_prefix = ?2",
                params![app_key, dir_prefix],
            )
            .map_err(|e| e.to_string())?;
        }
        self.get_app_allowed_scopes(app_key)
    }

    pub fn get_meta(&self, key: &str) -> Option<String> {
        self.conn
            .lock()
            .ok()
            .and_then(|c| {
                c.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0))
                    .ok()
            })
    }

    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_anomalies(&self, app_key: &str, hours: i64) -> Result<Vec<BoundaryAnomaly>, String> {
        let cutoff = Utc::now().timestamp() - hours.max(1) * 3600;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT rule_code, severity, sample_target, hit_count, first_seen, last_seen
                 FROM boundary_anomalies
                 WHERE app_key = ?1 AND last_seen >= ?2
                 ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'warn' THEN 1 ELSE 2 END, last_seen DESC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![app_key, cutoff], |r| {
                Ok(BoundaryAnomaly {
                    rule_code: r.get(0)?,
                    severity: r.get(1)?,
                    sample_target: r.get(2)?,
                    hit_count: r.get::<_, i64>(3)? as u64,
                    first_seen: r.get(4)?,
                    last_seen: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn set_app_pinned(&self, app_key: &str, pinned: bool) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.execute(
            "UPDATE apps SET pinned = ?2 WHERE app_key = ?1",
            params![app_key, pinned as i32],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn list_apps(
        &self,
        hours: i64,
        include_system: bool,
        running_pids: &HashMap<String, Vec<u32>>,
        suspended_apps: &HashSet<String>,
    ) -> Result<Vec<AppSummary>, String> {
        let cutoff = Utc::now().timestamp() - hours.max(1) * 3600;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;

        let mut blocked_apps = HashSet::new();
        {
            let mut stmt = conn
                .prepare("SELECT app_key FROM audit_rules WHERE active = 1 AND rule_type = 'firewall_app'")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            for r in rows.flatten() {
                blocked_apps.insert(r);
            }
        }

        let mut path_stats: HashMap<String, (u64, u64, u64)> = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT app_key, COALESCE(SUM(read_count),0), COALESCE(SUM(write_count),0), COALESCE(SUM(registry_count),0)
                     FROM path_agg_hourly WHERE hour_bucket >= ?1 GROUP BY app_key",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![cutoff], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, i64>(3)? as u64,
                    ))
                })
                .map_err(|e| e.to_string())?;
            for row in rows.flatten() {
                path_stats.insert(row.0, (row.1, row.2, row.3));
            }
        }

        let mut net_stats: HashMap<String, u64> = HashMap::new();
        {
            let mut stmt = conn
                .prepare(
                    "SELECT app_key, COALESCE(SUM(conn_count),0)
                     FROM net_agg_hourly WHERE hour_bucket >= ?1 GROUP BY app_key",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![cutoff], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
                })
                .map_err(|e| e.to_string())?;
            for row in rows.flatten() {
                net_stats.insert(row.0, row.1);
            }
        }

        let mut stmt = conn
            .prepare(
                "SELECT app_key, name, exe_path, components_json, is_system, pinned, is_elevated, integrity_level, last_seen
                 FROM apps",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map([], |r| {
                let comps_json: String = r.get(3)?;
                let components: Vec<String> = serde_json::from_str(&comps_json).unwrap_or_default();
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    components,
                    r.get::<_, i32>(4)? != 0,
                    r.get::<_, i32>(5)? != 0,
                    r.get::<_, i32>(6)? != 0,
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut list = Vec::new();
        for item in rows.flatten() {
            let (app_key, name, exe_path, components, is_system, pinned, is_elevated_proc, integrity_level, last_seen) = item;
            if is_system && !include_system && !pinned {
                continue;
            }
            let pids = running_pids.get(&app_key).cloned().unwrap_or_default();
            let is_running = !pids.is_empty();
            let (file_reads, file_writes, registry_ops) = path_stats.get(&app_key).copied().unwrap_or((0, 0, 0));
            let net_events = net_stats.get(&app_key).copied().unwrap_or(0);
            let total_events = file_reads + file_writes + registry_ops + net_events;
            if !is_running && !pinned && last_seen < cutoff && total_events == 0 {
                continue;
            }
            list.push(AppSummary {
                is_net_blocked: blocked_apps.contains(&app_key),
                is_suspended: suspended_apps.contains(&app_key),
                app_key,
                name,
                exe_path,
                pids,
                components,
                is_running,
                pinned,
                is_system,
                total_events,
                file_reads,
                file_writes,
                registry_ops,
                net_events,
                is_elevated_proc,
                integrity_level,
                last_seen,
            });
        }

        list.sort_by(|a, b| {
            b.pinned
                .cmp(&a.pinned)
                .then_with(|| b.is_running.cmp(&a.is_running))
                .then_with(|| b.total_events.cmp(&a.total_events))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });
        Ok(list)
    }

    pub fn get_app_row(&self, app_key: &str) -> Result<Option<AppDbRow>, String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.query_row(
            "SELECT name, exe_path, components_json, is_system, pinned, is_elevated, integrity_level, last_seen
             FROM apps WHERE app_key = ?1",
            params![app_key],
            |r| {
                let comps_json: String = r.get(2)?;
                let components: Vec<String> = serde_json::from_str(&comps_json).unwrap_or_default();
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    components,
                    r.get::<_, i32>(3)? != 0,
                    r.get::<_, i32>(4)? != 0,
                    r.get::<_, i32>(5)? != 0,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn get_path_buckets(&self, app_key: &str, hours: i64) -> Result<(Vec<PathBucket>, OperationBreakdown), String> {
        let cutoff = Utc::now().timestamp() - hours.max(1) * 3600;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;

        let mut stmt = conn
            .prepare(
                "SELECT dir_path, short_label,
                        SUM(read_count), SUM(write_count), SUM(registry_count),
                        SUM(bytes), MAX(is_sensitive), MAX(sensitive_reason),
                        MAX(is_out_of_scope), MAX(out_of_scope_reason)
                 FROM path_agg_hourly
                 WHERE app_key = ?1 AND hour_bucket >= ?2
                 GROUP BY dir_path
                 ORDER BY (SUM(read_count) + SUM(write_count) + SUM(registry_count)) DESC
                 LIMIT 60",
            )
            .map_err(|e| e.to_string())?;

        let mut breakdown = OperationBreakdown::default();
        let rows = stmt
            .query_map(params![app_key, cutoff], |r| {
                let read_count = r.get::<_, i64>(2)? as u64;
                let write_count = r.get::<_, i64>(3)? as u64;
                let registry_count = r.get::<_, i64>(4)? as u64;
                Ok(PathBucket {
                    dir_path: r.get(0)?,
                    short_label: r.get(1)?,
                    read_count,
                    write_count,
                    registry_count,
                    total_count: read_count + write_count + registry_count,
                    bytes: r.get::<_, i64>(5)? as u64,
                    is_sensitive: r.get::<_, i32>(6)? != 0,
                    sensitive_reason: r.get(7)?,
                    is_out_of_scope: r.get::<_, i32>(8)? != 0,
                    out_of_scope_reason: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;

        let mut buckets = Vec::new();
        for b in rows.flatten() {
            breakdown.file_read += b.read_count;
            breakdown.file_write += b.write_count;
            breakdown.registry += b.registry_count;
            buckets.push(b);
        }

        let net_total: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(conn_count), 0) FROM net_agg_hourly WHERE app_key = ?1 AND hour_bucket >= ?2",
                params![app_key, cutoff],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let proc_total: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM recent_events WHERE app_key = ?1 AND ts >= ?2 AND op_type = 'process'",
                params![app_key, cutoff],
                |r| r.get(0),
            )
            .unwrap_or(0);

        breakdown.network = net_total.max(0) as u64;
        breakdown.process = proc_total.max(0) as u64;
        breakdown.total = breakdown.file_read
            + breakdown.file_write
            + breakdown.registry
            + breakdown.network
            + breakdown.process;

        Ok((buckets, breakdown))
    }

    pub fn get_outbound_ips(
        &self,
        app_key: &str,
        hours: i64,
        active_ips: &HashSet<(String, u16, String)>,
    ) -> Result<Vec<OutboundIpEntry>, String> {
        let cutoff = Utc::now().timestamp() - hours.max(1) * 3600;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;

        let mut blocked_ips = HashSet::new();
        {
            let mut stmt = conn
                .prepare("SELECT target FROM audit_rules WHERE active = 1 AND rule_type = 'firewall_ip' AND (app_key = ?1 OR app_key = '*')")
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![app_key], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            for ip in rows.flatten() {
                blocked_ips.insert(ip);
            }
        }

        let mut stmt = conn
            .prepare(
                "SELECT remote_ip, remote_port, protocol, MAX(domain), SUM(conn_count), SUM(bytes), MAX(last_seen)
                 FROM net_agg_hourly
                 WHERE app_key = ?1 AND hour_bucket >= ?2
                 GROUP BY remote_ip, remote_port, protocol
                 ORDER BY SUM(conn_count) DESC, MAX(last_seen) DESC
                 LIMIT 80",
            )
            .map_err(|e| e.to_string())?;

        let rows = stmt
            .query_map(params![app_key, cutoff], |r| {
                let ip: String = r.get(0)?;
                let port = r.get::<_, i32>(1)? as u16;
                let proto: String = r.get(2)?;
                let scope = classify_ip_scope(&ip).to_string();
                Ok(OutboundIpEntry {
                    is_active: active_ips.contains(&(ip.clone(), port, proto.clone())),
                    is_blocked: blocked_ips.contains(&ip),
                    remote_ip: ip,
                    remote_port: port,
                    protocol: proto,
                    domain: r.get(3)?,
                    count: r.get::<_, i64>(4)? as u64,
                    bytes: r.get::<_, i64>(5)? as u64,
                    last_seen: r.get(6)?,
                    scope,
                })
            })
            .map_err(|e| e.to_string())?;

        Ok(rows.flatten().collect())
    }

    pub fn get_recent_events(&self, app_key: &str, hours: i64, limit: i64) -> Result<Vec<TimelineEvent>, String> {
        let cutoff = Utc::now().timestamp() - hours.max(1) * 3600;
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, ts, ts_ms, pid, exe_path, op_type, target, detail, is_sensitive, rule_code
                 FROM recent_events
                 WHERE app_key = ?1 AND ts >= ?2
                 ORDER BY CASE WHEN ts_ms > 0 THEN ts_ms ELSE ts * 1000 END DESC, id DESC
                 LIMIT ?3",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![app_key, cutoff, limit], |r| {
                let ts: i64 = r.get(1)?;
                let raw_ms: i64 = r.get(2)?;
                Ok(TimelineEvent {
                    id: r.get(0)?,
                    ts,
                    ts_ms: if raw_ms > 0 { raw_ms } else { ts * 1000 },
                    pid: r.get::<_, i64>(3)? as u32,
                    exe_path: r.get(4)?,
                    op_type: r.get(5)?,
                    target: r.get(6)?,
                    detail: r.get(7)?,
                    is_sensitive: r.get::<_, i32>(8)? != 0,
                    rule_code: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn upsert_audit_rule(&self, rule: &AuditRule) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.execute(
            "INSERT INTO audit_rules (id, app_key, app_name, exe_path, rule_type, target, rule_name, original_value, active, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                 active = excluded.active,
                 original_value = excluded.original_value,
                 created_at = excluded.created_at",
            params![
                rule.id,
                rule.app_key,
                rule.app_name,
                rule.exe_path,
                rule.rule_type,
                rule.target,
                rule.rule_name,
                rule.original_value,
                rule.active as i32,
                rule.created_at
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn mark_audit_rule_inactive(&self, id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.execute("UPDATE audit_rules SET active = 0 WHERE id = ?1", params![id])
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn get_audit_rule(&self, id: &str) -> Result<Option<AuditRule>, String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        conn.query_row(
            "SELECT id, app_key, app_name, exe_path, rule_type, target, rule_name, original_value, active, created_at
             FROM audit_rules WHERE id = ?1",
            params![id],
            |r| {
                Ok(AuditRule {
                    id: r.get(0)?,
                    app_key: r.get(1)?,
                    app_name: r.get(2)?,
                    exe_path: r.get(3)?,
                    rule_type: r.get(4)?,
                    target: r.get(5)?,
                    rule_name: r.get(6)?,
                    original_value: r.get(7)?,
                    active: r.get::<_, i32>(8)? != 0,
                    created_at: r.get(9)?,
                })
            },
        )
        .optional()
        .map_err(|e| e.to_string())
    }

    pub fn list_audit_rules(&self, active_only: bool) -> Result<Vec<AuditRule>, String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let sql = if active_only {
            "SELECT id, app_key, app_name, exe_path, rule_type, target, rule_name, original_value, active, created_at
             FROM audit_rules WHERE active = 1 ORDER BY created_at DESC"
        } else {
            "SELECT id, app_key, app_name, exe_path, rule_type, target, rule_name, original_value, active, created_at
             FROM audit_rules ORDER BY created_at DESC LIMIT 200"
        };
        let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok(AuditRule {
                    id: r.get(0)?,
                    app_key: r.get(1)?,
                    app_name: r.get(2)?,
                    exe_path: r.get(3)?,
                    rule_type: r.get(4)?,
                    target: r.get(5)?,
                    rule_name: r.get(6)?,
                    original_value: r.get(7)?,
                    active: r.get::<_, i32>(8)? != 0,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn active_rule_count(&self) -> usize {
        self.conn
            .lock()
            .ok()
            .and_then(|c| {
                c.query_row("SELECT COUNT(*) FROM audit_rules WHERE active = 1", [], |r| {
                    r.get::<_, i64>(0)
                })
                .ok()
            })
            .unwrap_or(0) as usize
    }

    pub fn find_active_rule_id_for_type(&self, app_key: &str, rule_type: &str) -> Option<String> {
        self.conn
            .lock()
            .ok()
            .and_then(|c| {
                c.query_row(
                    "SELECT id FROM audit_rules WHERE active = 1 AND app_key = ?1 AND rule_type = ?2 LIMIT 1",
                    params![app_key, rule_type],
                    |r| r.get(0),
                )
                .ok()
            })
    }

    pub fn list_active_rules_for_app_type(&self, app_key: &str, rule_type: &str) -> Result<Vec<AuditRule>, String> {
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT id, app_key, app_name, exe_path, rule_type, target, rule_name, original_value, active, created_at
                 FROM audit_rules WHERE active = 1 AND app_key = ?1 AND rule_type = ?2",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![app_key, rule_type], |r| {
                Ok(AuditRule {
                    id: r.get(0)?,
                    app_key: r.get(1)?,
                    app_name: r.get(2)?,
                    exe_path: r.get(3)?,
                    rule_type: r.get(4)?,
                    target: r.get(5)?,
                    rule_name: r.get(6)?,
                    original_value: r.get(7)?,
                    active: r.get::<_, i32>(8)? != 0,
                    created_at: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        Ok(rows.flatten().collect())
    }

    pub fn upsert_audit_rules_batch(&self, rules: &[AuditRule]) -> Result<(), String> {
        if rules.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO audit_rules (id, app_key, app_name, exe_path, rule_type, target, rule_name, original_value, active, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                     ON CONFLICT(id) DO UPDATE SET
                         active = excluded.active,
                         original_value = excluded.original_value,
                         created_at = excluded.created_at",
                )
                .map_err(|e| e.to_string())?;
            for rule in rules {
                stmt.execute(params![
                    rule.id,
                    rule.app_key,
                    rule.app_name,
                    rule.exe_path,
                    rule.rule_type,
                    rule.target,
                    rule.rule_name,
                    rule.original_value,
                    rule.active as i32,
                    rule.created_at,
                ])
                .map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn mark_audit_rules_inactive_batch(&self, ids: &[String]) -> Result<(), String> {
        if ids.is_empty() {
            return Ok(());
        }
        let conn = self.conn.lock().map_err(|_| "Database lock error".to_string())?;
        let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
        {
            let mut stmt = tx
                .prepare("UPDATE audit_rules SET active = 0 WHERE id = ?1")
                .map_err(|e| e.to_string())?;
            for id in ids {
                stmt.execute(params![id]).map_err(|e| e.to_string())?;
            }
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub fn list_active_blocked_app_keys(&self) -> HashSet<String> {
        let Ok(conn) = self.conn.lock() else {
            return HashSet::new();
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT DISTINCT app_key FROM audit_rules WHERE active = 1 AND rule_type = 'firewall_app'",
        ) else {
            return HashSet::new();
        };
        let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) else {
            return HashSet::new();
        };
        rows.flatten().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "keepeye-test-{}-{}.db",
            tag,
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ))
    }

    #[test]
    fn merges_suite_components_and_preserves_rules_on_clear() {
        let path = temp_path("merge");
        let store = Store::open_at(&path).expect("open temp store");
        let now = Utc::now().timestamp();
        let now_ms = Utc::now().timestamp_millis();
        let batch = TelemetryBatch {
            apps: vec![(
                "wechat_key".into(),
                "WeChat".into(),
                r"C:\Users\A\AppData\Roaming\Tencent\WeChat\WeChatAppEx.exe".into(),
                vec![
                    r"C:\Users\A\AppData\Roaming\Tencent\WeChat\WeChatAppEx.exe".into(),
                    r"C:\Program Files\Tencent\WeChat\WeChat.exe".into(),
                ],
                false,
                false,
                "Standard".into(),
                now,
            )],
            path_aggs: vec![(
                "wechat_key".into(),
                r"C:\Users\Alice\.ssh\config".into(),
                10,
                2,
                0,
                4096,
                Some("Cross-app access".into()),
            )],
            net_aggs: vec![(
                "wechat_key".into(),
                "101.91.37.24".into(),
                443,
                "TCP".into(),
                "weixin.qq.com".into(),
                5,
                2048,
            )],
            events: vec![(
                "wechat_key".into(),
                now_ms,
                4812,
                r"C:\Program Files\Tencent\WeChat\WeChat.exe".into(),
                "file_read".into(),
                r"C:\Users\Alice\.ssh\config".into(),
                "Read".into(),
                true,
                Some("credential_access".into()),
            )],
            anomalies: vec![(
                "wechat_key".into(),
                "credential_access".into(),
                "high".into(),
                r"C:\Users\Alice\.ssh\config".into(),
                2,
            )],
            perm_invocations: vec![(
                "wechat_key".into(),
                r"C:\Program Files\Tencent\WeChat\WeChat.exe".into(),
                "privacy".into(),
                "webcam".into(),
                "Camera".into(),
                now_ms - 5000,
                None,
                None,
                "active".into(),
                "warn".into(),
                "Using Camera".into(),
            )],
        };
        store.flush_batch(&batch).unwrap();
        store.set_app_pinned("wechat_key", true).unwrap();

        // Update same invocation when session ends -> should dedup, not duplicate
        let close_batch = TelemetryBatch {
            perm_invocations: vec![(
                "wechat_key".into(),
                r"C:\Program Files\Tencent\WeChat\WeChat.exe".into(),
                "privacy".into(),
                "webcam".into(),
                "Camera".into(),
                now_ms - 5000,
                Some(now_ms),
                Some(5000),
                "completed".into(),
                "warn".into(),
                "Ended".into(),
            )],
            ..Default::default()
        };
        store.flush_batch(&close_batch).unwrap();
        let invs = store.get_permission_invocations("wechat_key", 24, 50).unwrap();
        assert_eq!(invs.len(), 1);
        assert_eq!(invs[0].status, "completed");
        assert_eq!(invs[0].duration_ms, Some(5000));

        // Scope allowlist add/remove
        let scopes = store.add_app_allowed_scope("wechat_key", r"C:\Users\Alice\.ssh").unwrap();
        assert_eq!(scopes, vec![r"C:\Users\Alice\.ssh".to_string()]);
        let scopes2 = store.remove_app_allowed_scope("wechat_key", r"C:\Users\Alice\.ssh").unwrap();
        assert!(scopes2.is_empty());

        let row = store.get_app_row("wechat_key").unwrap().unwrap();
        assert_eq!(row.1, r"C:\Program Files\Tencent\WeChat\WeChat.exe");
        assert_eq!(row.2.len(), 2);

        store.upsert_audit_rule(&AuditRule {
            id: "r1".into(),
            app_key: "wechat_key".into(),
            app_name: "WeChat".into(),
            exe_path: r"C:\Program Files\Tencent\WeChat\WeChat.exe".into(),
            rule_type: "firewall_app".into(),
            target: r"C:\Program Files\Tencent\WeChat\WeChat.exe".into(),
            rule_name: "KeepEye_BlockApp_test".into(),
            original_value: "allow".into(),
            active: true,
            created_at: now,
        }).unwrap();

        assert_eq!(store.get_anomalies("wechat_key", 24).unwrap().len(), 1);
        store.set_meta("close_behavior", "tray").unwrap();
        assert_eq!(store.get_meta("close_behavior").as_deref(), Some("tray"));

        store.clear_monitoring_history().unwrap();
        assert!(store.get_anomalies("wechat_key", 24).unwrap().is_empty());
        assert_eq!(store.get_meta("close_behavior").as_deref(), Some("tray"));
        let (buckets_after, _) = store.get_path_buckets("wechat_key", 24).unwrap();
        assert!(buckets_after.is_empty());
        assert_eq!(store.active_rule_count(), 1);
        assert!(store.get_app_row("wechat_key").unwrap().unwrap().4); // pinned preserved

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn migrates_v1_db_without_losing_audit_rules() {
        let path = temp_path("migrate");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE apps (
                     app_key TEXT PRIMARY KEY,
                     name TEXT NOT NULL,
                     exe_path TEXT NOT NULL,
                     is_system INTEGER NOT NULL DEFAULT 0,
                     pinned INTEGER NOT NULL DEFAULT 0,
                     is_elevated INTEGER NOT NULL DEFAULT 0,
                     integrity_level TEXT NOT NULL DEFAULT '标准',
                     last_seen INTEGER NOT NULL
                 );
                 CREATE TABLE path_agg_hourly (app_key TEXT, hour_bucket INTEGER, dir_path TEXT, short_label TEXT, read_count INTEGER, write_count INTEGER, registry_count INTEGER, bytes INTEGER, is_sensitive INTEGER, sensitive_reason TEXT);
                 CREATE TABLE net_agg_hourly (app_key TEXT, hour_bucket INTEGER, remote_ip TEXT, remote_port INTEGER, protocol TEXT, domain TEXT, conn_count INTEGER, bytes INTEGER, last_seen INTEGER);
                 CREATE TABLE recent_events (id INTEGER PRIMARY KEY AUTOINCREMENT, app_key TEXT, ts INTEGER, pid INTEGER, op_type TEXT, target TEXT, detail TEXT, is_sensitive INTEGER);
                 CREATE TABLE audit_rules (id TEXT PRIMARY KEY, app_key TEXT, app_name TEXT, exe_path TEXT, rule_type TEXT, target TEXT, rule_name TEXT, original_value TEXT, active INTEGER, created_at INTEGER);
                 INSERT INTO apps VALUES ('old1', 'WeChatAppEx.exe', 'C:\\old.exe', 0, 0, 0, '标准', 100);
                 INSERT INTO audit_rules VALUES ('keep1', 'old1', 'WeChatAppEx.exe', 'C:\\old.exe', 'firewall_app', 'C:\\old.exe', 'QuietLens_BlockApp_keep', 'allow', 1, 100);",
            ).unwrap();
        }
        let store = Store::open_at(&path).unwrap();
        assert!(store.get_app_row("old1").unwrap().is_none());
        assert_eq!(store.active_rule_count(), 1);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn batch_audit_rule_helpers_and_active_blocked_keys() {
        let path = temp_path("batch_rules");
        let store = Store::open_at(&path).unwrap();
        let now = Utc::now().timestamp();
        let rules = vec![
            AuditRule {
                id: "b1".into(),
                app_key: "app_a".into(),
                app_name: "AppA".into(),
                exe_path: r"C:\AppA\a.exe".into(),
                rule_type: "firewall_app".into(),
                target: r"C:\AppA\a.exe".into(),
                rule_name: "KeepEye_BlockAppOut_a".into(),
                original_value: "allow".into(),
                active: true,
                created_at: now,
            },
            AuditRule {
                id: "b2".into(),
                app_key: "app_a".into(),
                app_name: "AppA".into(),
                exe_path: r"C:\AppA\a.exe".into(),
                rule_type: "firewall_app".into(),
                target: r"C:\AppA\a.exe".into(),
                rule_name: "KeepEye_BlockAppIn_a".into(),
                original_value: "allow".into(),
                active: true,
                created_at: now,
            },
            AuditRule {
                id: "b3".into(),
                app_key: "app_b".into(),
                app_name: "AppB".into(),
                exe_path: r"C:\AppB\b.exe".into(),
                rule_type: "firewall_ip".into(),
                target: "1.2.3.4".into(),
                rule_name: "KeepEye_BlockIPOut_b".into(),
                original_value: "allow".into(),
                active: true,
                created_at: now,
            },
        ];
        store.upsert_audit_rules_batch(&rules).unwrap();
        assert_eq!(store.active_rule_count(), 3);
        let blocked = store.list_active_blocked_app_keys();
        assert!(blocked.contains("app_a"));
        assert!(!blocked.contains("app_b"));

        store
            .mark_audit_rules_inactive_batch(&["b1".to_string(), "b2".to_string()])
            .unwrap();
        assert_eq!(store.active_rule_count(), 1);
        assert!(store.list_active_blocked_app_keys().is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
