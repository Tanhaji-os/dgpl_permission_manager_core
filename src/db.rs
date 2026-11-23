use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use chrono::Local;
use rusqlite::{params, Connection, Result as SqlResult};

use crate::types::{
    AccessDecision, AppIdentity, AppPermissionRecord, AuditLogEntry, PermissionState,
    SensorAccessMetadata, SensorStatus, SensorType, SensorUsageRecord,
};

pub const DEFAULT_SYSTEM_DB_PATH: &str = "/var/lib/dgpl/permissions.db";

pub struct DatabaseManager {
    db_path: PathBuf,
}

impl DatabaseManager {
    pub fn new(db_path: PathBuf) -> Self {
        let mgr = Self { db_path };
        mgr.init_db().expect("Failed to initialize DGPL SQLite database");
        mgr
    }

    pub fn default_path() -> PathBuf {
        let system_path = Path::new(DEFAULT_SYSTEM_DB_PATH);
        if let Some(parent) = system_path.parent() {
            let is_writable = if parent.exists() {
                if let Ok(c_path) = std::ffi::CString::new(parent.to_str().unwrap_or("")) {
                    unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
                } else {
                    false
                }
            } else if let Some(grandparent) = parent.parent() {
                if grandparent.exists() {
                    if let Ok(c_path) = std::ffi::CString::new(grandparent.to_str().unwrap_or("")) {
                        unsafe { libc::access(c_path.as_ptr(), libc::W_OK) == 0 }
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else {
                false
            };

            if is_writable {
                let _ = fs::create_dir_all(parent);
                return system_path.to_path_buf();
            }
        }

        let home_opt = std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                unsafe {
                    let uid = libc::getuid();
                    let pw = libc::getpwuid(uid);
                    if !pw.is_null() && !(*pw).pw_dir.is_null() {
                        let c_str = std::ffi::CStr::from_ptr((*pw).pw_dir);
                        c_str.to_str().ok().filter(|s| !s.trim().is_empty()).map(PathBuf::from)
                    } else {
                        None
                    }
                }
            });

        if let Some(home) = home_opt {
            let user_dir = home.join(".config/dgpl");
            let _ = fs::create_dir_all(&user_dir);
            return user_dir.join("permissions.db");
        }

        PathBuf::from("/tmp/dgpl_permissions.db")
    }

    pub fn open_connection(&self) -> SqlResult<Connection> {
        let conn = Connection::open(&self.db_path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(conn)
    }

    fn init_db(&self) -> SqlResult<()> {
        if let Some(parent) = self.db_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let conn = self.open_connection()?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hardware_switches (
                sensor TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                session_override TEXT,
                boot_id TEXT
            );

            CREATE TABLE IF NOT EXISTS apps (
                app_id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                exe_path TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                updated_at_ist TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS permissions (
                app_id TEXT NOT NULL,
                sensor TEXT NOT NULL,
                state_type TEXT NOT NULL,
                token TEXT,
                granted_at INTEGER,
                expires_at INTEGER,
                PRIMARY KEY (app_id, sensor),
                FOREIGN KEY (app_id) REFERENCES apps(app_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS last_used (
                app_id TEXT NOT NULL,
                sensor TEXT NOT NULL,
                last_used_epoch INTEGER NOT NULL,
                last_used_ist TEXT NOT NULL,
                total_access_count INTEGER NOT NULL,
                total_duration_seconds INTEGER NOT NULL,
                PRIMARY KEY (app_id, sensor),
                FOREIGN KEY (app_id) REFERENCES apps(app_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS usage_history (
                session_id TEXT PRIMARY KEY,
                node_id INTEGER NOT NULL,
                app_id TEXT NOT NULL,
                display_name TEXT NOT NULL,
                binary TEXT NOT NULL,
                pid INTEGER NOT NULL,
                sensor TEXT NOT NULL,
                started_at_epoch INTEGER NOT NULL,
                started_at_ist TEXT NOT NULL,
                ended_at_epoch INTEGER,
                ended_at_ist TEXT,
                duration_seconds INTEGER,
                active INTEGER NOT NULL,
                permission_mode TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_ist TEXT NOT NULL,
                app_id TEXT NOT NULL,
                app_name TEXT NOT NULL,
                binary TEXT NOT NULL,
                pid INTEGER NOT NULL,
                sensor TEXT NOT NULL,
                action TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_usage_active ON usage_history(active);
            CREATE INDEX IF NOT EXISTS idx_usage_node ON usage_history(node_id);
            CREATE INDEX IF NOT EXISTS idx_usage_started ON usage_history(started_at_epoch);
            CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(id DESC);
            "#,
        )?;

        // Seed default hardware sensor switches
        for s in &[SensorType::Camera, SensorType::Microphone, SensorType::Location, SensorType::ScreenCast, SensorType::Clipboard, SensorType::Storage] {
            conn.execute(
                "INSERT OR IGNORE INTO hardware_switches (sensor, status, session_override, boot_id) VALUES (?1, 'enabled', NULL, '')",
                params![s.as_str()],
            )?;
        }

        // Seed default clipboard auto-wipe timeout (default: 1800s = 30 minutes)
        let _ = conn.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('clipboard_auto_wipe_secs', '1800')",
            [],
        );

        // Seed default protected storage paths
        let _ = conn.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES ('storage_protected_paths', '~/.ssh,~/.aws,~/.gnupg,~/.config/gh,~/.bashrc,~/.zshrc')",
            [],
        );

        // Handle boot ID check to clear temporary session overrides across system reboots
        let current_boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let stored_boot_id: Option<String> = conn
            .query_row("SELECT value FROM meta WHERE key = 'boot_id'", [], |r| r.get(0))
            .ok();

        if let Some(prev) = stored_boot_id {
            if !current_boot_id.is_empty() && prev != current_boot_id {
                // System rebooted: clear all temporary session overrides
                conn.execute("UPDATE hardware_switches SET session_override = NULL, boot_id = ?1", params![current_boot_id])?;
                conn.execute("UPDATE meta SET value = ?1 WHERE key = 'boot_id'", params![current_boot_id])?;
            }
        } else if !current_boot_id.is_empty() {
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('boot_id', ?1)", params![current_boot_id])?;
            conn.execute("UPDATE hardware_switches SET boot_id = ?1", params![current_boot_id])?;
        }

        // Sanitize leftover active sessions from prior daemon crashes/restarts
        let now = Local::now().timestamp();
        let now_ist = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();
        let mut stmt = conn.prepare("SELECT session_id, started_at_epoch FROM usage_history WHERE active = 1")?;
        let active_rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })?;

        let mut to_close = Vec::new();
        for r in active_rows.flatten() {
            to_close.push(r);
        }
        drop(stmt);

        for (sid, started_epoch) in to_close {
            let duration = (now - started_epoch).max(0);
            conn.execute(
                "UPDATE usage_history SET active = 0, ended_at_epoch = ?1, ended_at_ist = ?2, duration_seconds = ?3 WHERE session_id = ?4",
                params![now, now_ist, duration, sid],
            )?;
        }

        // Auto-migrate legacy permissions.json if present and DB apps is empty
        self.try_migrate_from_legacy_json(&conn)?;

        Ok(())
    }

    fn try_migrate_from_legacy_json(&self, conn: &Connection) -> SqlResult<()> {
        let apps_count: i64 = conn.query_row("SELECT COUNT(*) FROM apps", [], |r| r.get(0))?;
        if apps_count > 0 {
            return Ok(());
        }

        let mut target_json = self.db_path.with_extension("json");
        if !target_json.exists() {
            let bak_path = std::path::PathBuf::from(format!("{}.migrated.bak", target_json.display()));
            if bak_path.exists() {
                target_json = bak_path;
            } else {
                return Ok(());
            }
        }

        if let Ok(content) = fs::read_to_string(&target_json) {
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(&content) {
                // Migrate apps
                if let Some(apps) = data["apps"].as_object() {
                    for (app_id, rec) in apps {
                        let display_name = rec["display_name"].as_str().unwrap_or(app_id);
                        let exe_path = rec["exe_path"].as_str().unwrap_or("unknown");
                        let sha256 = rec["sha256"].as_str().unwrap_or("");
                        let updated_at = rec["updated_at_ist"].as_str().unwrap_or("");

                        conn.execute(
                            "INSERT OR IGNORE INTO apps (app_id, display_name, exe_path, sha256, updated_at_ist) VALUES (?1, ?2, ?3, ?4, ?5)",
                            params![app_id.to_lowercase(), display_name, exe_path, sha256, updated_at],
                        )?;

                        if let Some(perms) = rec["permissions"].as_object() {
                            for (sensor_str, pstate) in perms {
                                let ptype = pstate["type"].as_str().unwrap_or("");
                                let token = pstate["data"]["token"].as_str().unwrap_or("");
                                let granted_at = pstate["data"]["granted_at"].as_i64();
                                let expires_at = pstate["data"]["expires_at"].as_i64();

                                conn.execute(
                                    "INSERT OR REPLACE INTO permissions (app_id, sensor, state_type, token, granted_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                    params![app_id.to_lowercase(), sensor_str.to_lowercase(), ptype, token, granted_at, expires_at],
                                )?;
                            }
                        }
                    }
                }

                // Migrate sensors
                if let Some(sensors) = data["sensors"].as_object() {
                    for (sensor_str, st) in sensors {
                        let status_val = st.as_str().unwrap_or("enabled");
                        conn.execute(
                            "UPDATE hardware_switches SET status = ?1 WHERE sensor = ?2",
                            params![status_val, sensor_str.to_lowercase()],
                        )?;
                    }
                }

                // Backup json if not already backed up
                if target_json.extension().and_then(|e| e.to_str()) == Some("json") {
                    let _ = fs::rename(&target_json, format!("{}.migrated.bak", target_json.display()));
                }
                println!("✅ DGPL SQLite: Successfully migrated legacy permissions.json to SQLite database.");
            }
        }

        Ok(())
    }

    // --- Hardware Sensor Switch Operations ---

    pub fn get_sensor_status(&self, sensor: SensorType) -> SensorStatus {
        let (status, _) = self.get_sensor_status_details(sensor);
        status
    }

    pub fn get_sensor_status_details(&self, sensor: SensorType) -> (SensorStatus, bool) {
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return (SensorStatus::Enabled, false),
        };

        let row: SqlResult<(String, Option<String>)> = conn.query_row(
            "SELECT status, session_override FROM hardware_switches WHERE sensor = ?1",
            params![sensor.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );

        match row {
            Ok((_perm_str, Some(sess_str))) if !sess_str.is_empty() => {
                (SensorStatus::from_str_lossy(&sess_str), true)
            }
            Ok((perm_str, _)) => (SensorStatus::from_str_lossy(&perm_str), false),
            Err(_) => (SensorStatus::Enabled, false),
        }
    }

    pub fn set_sensor_hardware(&self, sensor: SensorType, status: SensorStatus) -> SqlResult<()> {
        let conn = self.open_connection()?;
        conn.execute(
            "UPDATE hardware_switches SET status = ?1, session_override = NULL WHERE sensor = ?2",
            params![status.as_str(), sensor.as_str()],
        )?;
        self.log_event_conn(&conn, "system", "Hardware Sensor Controller", "kernel", 0, sensor, &format!("Hardware sensor permanently set to {:?}", status))?;
        Ok(())
    }

    pub fn set_sensor_hardware_this_time(&self, sensor: SensorType, status: SensorStatus) -> SqlResult<()> {
        let conn = self.open_connection()?;
        let current_boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        conn.execute(
            "UPDATE hardware_switches SET session_override = ?1, boot_id = ?2 WHERE sensor = ?3",
            params![status.as_str(), current_boot_id, sensor.as_str()],
        )?;
        self.log_event_conn(&conn, "system", "Hardware Sensor Controller", "kernel", 0, sensor, &format!("Hardware sensor temporarily set to {:?} for this boot session", status))?;
        Ok(())
    }

    pub fn clear_session_sensor_override(&self, sensor: SensorType) -> SqlResult<()> {
        let conn = self.open_connection()?;
        conn.execute(
            "UPDATE hardware_switches SET session_override = NULL WHERE sensor = ?1",
            params![sensor.as_str()],
        )?;
        self.log_event_conn(&conn, "system", "Hardware Sensor Controller", "kernel", 0, sensor, "Cleared session sensor override (reverted to permanent)")?;
        Ok(())
    }

    // --- Access Evaluation & Permissions ---

    pub fn evaluate_access(&self, app: &AppIdentity, sensor: SensorType) -> AccessDecision {
        // Step 1: Check Level 1 Hardware Switch
        let sensor_status = self.get_sensor_status(sensor);
        if !sensor_status.is_enabled() {
            return AccessDecision::NeedsSensorEnablePrompt {
                sensor,
                app: app.clone(),
            };
        }

        // Step 2: Check Level 2 App Permission
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return AccessDecision::NeedsAppPermissionPrompt { sensor, app: app.clone() },
        };

        let now = Local::now().timestamp();
        let key = app.app_id.to_lowercase();

        let perm_row: SqlResult<(String, Option<String>, Option<i64>, Option<i64>)> = conn.query_row(
            "SELECT state_type, token, granted_at, expires_at FROM permissions WHERE app_id = ?1 AND sensor = ?2",
            params![key, sensor.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        );

        match perm_row {
            Ok((st_type, token, _granted, expires)) => match st_type.as_str() {
                "AllowAlways" => AccessDecision::Allowed,
                "WhileUsingApp" => AccessDecision::Allowed,
                "OneTime" => {
                    let exp = expires.unwrap_or(0);
                    if now < exp {
                        AccessDecision::OneTimeAllowed {
                            token: token.unwrap_or_default(),
                        }
                    } else {
                        AccessDecision::NeedsAppPermissionPrompt {
                            sensor,
                            app: app.clone(),
                        }
                    }
                }
                "Denied" => AccessDecision::Denied {
                    reason: "Explicitly denied in permission ledger".to_string(),
                },
                _ => AccessDecision::NeedsAppPermissionPrompt {
                    sensor,
                    app: app.clone(),
                },
            },
            Err(_) => AccessDecision::NeedsAppPermissionPrompt {
                sensor,
                app: app.clone(),
            },
        }
    }

    pub fn grant_permission(&self, app: &AppIdentity, sensor: SensorType, state: PermissionState) -> SqlResult<()> {
        let conn = self.open_connection()?;
        let key = app.app_id.to_lowercase();
        let now_ist = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();

        conn.execute(
            "INSERT INTO apps (app_id, display_name, exe_path, sha256, updated_at_ist) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(app_id) DO UPDATE SET
                display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE apps.display_name END,
                exe_path = CASE WHEN excluded.exe_path != '' THEN excluded.exe_path ELSE apps.exe_path END,
                sha256 = CASE WHEN excluded.sha256 != '' THEN excluded.sha256 ELSE apps.sha256 END,
                updated_at_ist = excluded.updated_at_ist",
            params![key, app.display_name, app.exe_path, app.sha256, now_ist],
        )?;

        let (st_type, token, granted_at, expires_at) = match state {
            PermissionState::AllowAlways => ("AllowAlways", None, None, None),
            PermissionState::WhileUsingApp => ("WhileUsingApp", None, None, None),
            PermissionState::OneTime { token, granted_at, expires_at } => {
                ("OneTime", Some(token), Some(granted_at), Some(expires_at))
            }
            PermissionState::Denied => ("Denied", None, None, None),
            PermissionState::AskEveryTime => ("AskEveryTime", None, None, None),
        };

        conn.execute(
            "INSERT INTO permissions (app_id, sensor, state_type, token, granted_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(app_id, sensor) DO UPDATE SET
                state_type = excluded.state_type,
                token = excluded.token,
                granted_at = excluded.granted_at,
                expires_at = excluded.expires_at",
            params![key, sensor.as_str(), st_type, token, granted_at, expires_at],
        )?;

        self.log_event_conn(&conn, &app.app_id, &app.display_name, &app.binary_name, app.pid, sensor, &format!("Granted: {}", st_type))?;
        Ok(())
    }

    pub fn revoke_permission(&self, app_id_or_query: &str, sensor: SensorType) -> SqlResult<bool> {
        let conn = self.open_connection()?;
        let mut target_key = app_id_or_query.to_lowercase();

        let exists: i64 = conn.query_row("SELECT COUNT(*) FROM apps WHERE app_id = ?1", params![target_key], |r| r.get(0))?;
        if exists == 0 {
            let resolved = AppIdentity::from_query(app_id_or_query);
            target_key = resolved.app_id.to_lowercase();
        }

        let changes = conn.execute(
            "DELETE FROM permissions WHERE app_id = ?1 AND sensor = ?2",
            params![target_key, sensor.as_str()],
        )?;

        if changes > 0 {
            let app_info: SqlResult<(String, String)> = conn.query_row(
                "SELECT display_name, exe_path FROM apps WHERE app_id = ?1",
                params![target_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            );
            let (disp, exe) = app_info.unwrap_or_else(|_| (target_key.clone(), "unknown".to_string()));
            self.log_event_conn(&conn, &target_key, &disp, &exe, 0, sensor, "Permission Revoked")?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Retrieve effective permission state for an application and sensor.
    /// Invariant: Any unconfigured or new application strictly defaults to `PermissionState::AskEveryTime`.
    pub fn get_permission(&self, app_id: &str, sensor: SensorType) -> PermissionState {
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return PermissionState::AskEveryTime,
        };
        let key = app_id.to_lowercase();
        let perm_row: SqlResult<(String, Option<String>, Option<i64>, Option<i64>)> = conn.query_row(
            "SELECT state_type, token, granted_at, expires_at FROM permissions WHERE app_id = ?1 AND sensor = ?2",
            params![key, sensor.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        );
        match perm_row {
            Ok((st_type, token, granted_at, expires_at)) => match st_type.as_str() {
                "AllowAlways" => PermissionState::AllowAlways,
                "WhileUsingApp" => PermissionState::WhileUsingApp,
                "OneTime" => PermissionState::OneTime {
                    token: token.unwrap_or_default(),
                    granted_at: granted_at.unwrap_or(0),
                    expires_at: expires_at.unwrap_or(0),
                },
                "Denied" => PermissionState::Denied,
                _ => PermissionState::AskEveryTime,
            },
            Err(_) => PermissionState::AskEveryTime, // Default for all new / unconfigured
        }
    }

    pub fn revoke_one_time_token(&self, token: &str) -> SqlResult<bool> {
        let conn = self.open_connection()?;
        let changes = conn.execute(
            "DELETE FROM permissions WHERE state_type = 'OneTime' AND token = ?1",
            params![token],
        )?;
        Ok(changes > 0)
    }

    pub fn cleanup_expired_tokens(&self) -> SqlResult<usize> {
        let conn = self.open_connection()?;
        let now = Local::now().timestamp();
        let changes = conn.execute(
            "DELETE FROM permissions WHERE state_type = 'OneTime' AND expires_at <= ?1",
            params![now],
        )?;
        Ok(changes)
    }

    pub fn deny_all_permissions(&self, app_id: &str) -> SqlResult<()> {
        let conn = self.open_connection()?;
        let key = app_id.to_lowercase();
        let sensors = [
            SensorType::Camera,
            SensorType::Microphone,
            SensorType::Location,
            SensorType::ScreenCast,
            SensorType::Storage,
        ];
        let now = Local::now().timestamp();
        for s in &sensors {
            conn.execute(
                "INSERT INTO permissions (app_id, sensor, state_type, token, granted_at, expires_at)
                 VALUES (?1, ?2, 'Denied', NULL, ?3, NULL)
                 ON CONFLICT(app_id, sensor) DO UPDATE SET
                    state_type = 'Denied',
                    token = NULL,
                    granted_at = ?3,
                    expires_at = NULL",
                params![key, s.as_str(), now],
            )?;
        }
        self.log_event_conn(&conn, &key, &key, "app", 0, SensorType::Microphone, "Denied All Permissions")?;
        Ok(())
    }

    pub fn reset_all_permissions(&self, app_id: &str) -> SqlResult<usize> {
        let conn = self.open_connection()?;
        let key = app_id.to_lowercase();
        let changes = conn.execute(
            "DELETE FROM permissions WHERE app_id = ?1",
            params![key],
        )?;
        self.log_event_conn(&conn, &key, &key, "app", 0, SensorType::Microphone, "Reset All Permissions to Default Ask")?;
        Ok(changes)
    }

    pub fn remove_app(&self, app_id: &str) -> SqlResult<bool> {
        let conn = self.open_connection()?;
        let key = app_id.to_lowercase();
        conn.execute("DELETE FROM permissions WHERE app_id = ?1", params![key])?;
        conn.execute("DELETE FROM last_used WHERE app_id = ?1", params![key])?;
        conn.execute("DELETE FROM usage_history WHERE app_id = ?1", params![key])?;
        let changes = conn.execute("DELETE FROM apps WHERE app_id = ?1", params![key])?;
        self.log_event_conn(&conn, &key, &key, "app", 0, SensorType::Microphone, "Removed App from Ledger")?;
        Ok(changes > 0)
    }

    // --- Stream Lifecycle & Usage History ---

    pub fn record_sensor_stream_start(
        &self,
        node_id: u32,
        app: &AppIdentity,
        sensor: SensorType,
        mode: &str,
    ) -> SqlResult<String> {
        let conn = self.open_connection()?;
        let session_id = uuid::Uuid::new_v4().to_string();
        let now = Local::now().timestamp();
        let now_ist = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();
        let key = app.app_id.to_lowercase();

        // Ensure app exists in apps table
        conn.execute(
            "INSERT OR IGNORE INTO apps (app_id, display_name, exe_path, sha256, updated_at_ist) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![key, app.display_name, app.exe_path, app.sha256, now_ist],
        )?;

        // Insert stream record
        conn.execute(
            r#"INSERT INTO usage_history (
                session_id, node_id, app_id, display_name, binary, pid, sensor,
                started_at_epoch, started_at_ist, ended_at_epoch, ended_at_ist,
                duration_seconds, active, permission_mode
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL, 1, ?10)"#,
            params![
                session_id,
                node_id,
                app.app_id,
                app.display_name,
                app.binary_name,
                app.pid,
                sensor.as_str(),
                now,
                now_ist,
                mode,
            ],
        )?;

        // Update last_used
        conn.execute(
            r#"INSERT INTO last_used (app_id, sensor, last_used_epoch, last_used_ist, total_access_count, total_duration_seconds)
               VALUES (?1, ?2, ?3, ?4, 1, 0)
               ON CONFLICT(app_id, sensor) DO UPDATE SET
                   last_used_epoch = excluded.last_used_epoch,
                   last_used_ist = excluded.last_used_ist,
                   total_access_count = total_access_count + 1"#,
            params![key, sensor.as_str(), now, now_ist],
        )?;

        self.log_event_conn(
            &conn,
            &app.app_id,
            &app.display_name,
            &app.binary_name,
            app.pid,
            sensor,
            &format!("Stream Started (Node {}, Mode: {})", node_id, mode),
        )?;

        Ok(session_id)
    }

    pub fn record_sensor_stream_end(&self, node_id: u32) -> SqlResult<Option<SensorUsageRecord>> {
        let conn = self.open_connection()?;
        let now = Local::now().timestamp();
        let now_ist = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();

        let active_stream: SqlResult<(String, String, String, String, u32, String, i64, String)> = conn.query_row(
            r#"SELECT session_id, app_id, display_name, binary, pid, sensor, started_at_epoch, permission_mode
               FROM usage_history
               WHERE node_id = ?1 AND active = 1
               ORDER BY started_at_epoch DESC LIMIT 1"#,
            params![node_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?)),
        );

        match active_stream {
            Ok((sid, app_id, disp, bin, pid, sensor_str, started_epoch, mode)) => {
                let duration = (now - started_epoch).max(0) as u64;
                let sensor = SensorType::from_str_lossy(&sensor_str);

                conn.execute(
                    "UPDATE usage_history SET active = 0, ended_at_epoch = ?1, ended_at_ist = ?2, duration_seconds = ?3 WHERE session_id = ?4",
                    params![now, now_ist, duration, sid],
                )?;

                // Update last_used total duration
                conn.execute(
                    "UPDATE last_used SET total_duration_seconds = total_duration_seconds + ?1 WHERE app_id = ?2 AND sensor = ?3",
                    params![duration, app_id.to_lowercase(), sensor.as_str()],
                )?;

                // Auto-revoke "OneTime" permission immediately upon stream close to prevent token & permission reuse
                let revoked = conn.execute(
                    "DELETE FROM permissions WHERE app_id = ?1 AND sensor = ?2 AND state_type = 'OneTime'",
                    params![app_id.to_lowercase(), sensor.as_str()],
                )?;
                if revoked > 0 {
                    self.log_event_conn(&conn, &app_id, &disp, &bin, pid, sensor, "One-time permission auto-revoked upon stream close")?;
                }

                self.log_event_conn(
                    &conn,
                    &app_id,
                    &disp,
                    &bin,
                    pid,
                    sensor,
                    &format!("Stream Ended (Node {}, Duration: {}s)", node_id, duration),
                )?;

                Ok(Some(SensorUsageRecord {
                    session_id: sid,
                    node_id,
                    app_id,
                    display_name: disp,
                    binary: bin,
                    pid,
                    sensor,
                    started_at_epoch: started_epoch,
                    started_at_ist: Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string(),
                    ended_at_epoch: Some(now),
                    ended_at_ist: Some(now_ist),
                    duration_seconds: Some(duration),
                    active: false,
                    permission_mode: mode,
                }))
            }
            Err(_) => Ok(None),
        }
    }

    pub fn get_active_streams(&self) -> Vec<SensorUsageRecord> {
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        let mut stmt = match conn.prepare(
            r#"SELECT session_id, node_id, app_id, display_name, binary, pid, sensor,
                      started_at_epoch, started_at_ist, permission_mode
               FROM usage_history
               WHERE active = 1
               ORDER BY started_at_epoch ASC"#
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = stmt.query_map([], |r| {
            let sensor_str: String = r.get(6)?;
            Ok(SensorUsageRecord {
                session_id: r.get(0)?,
                node_id: r.get(1)?,
                app_id: r.get(2)?,
                display_name: r.get(3)?,
                binary: r.get(4)?,
                pid: r.get(5)?,
                sensor: SensorType::from_str_lossy(&sensor_str),
                started_at_epoch: r.get(7)?,
                started_at_ist: r.get(8)?,
                ended_at_epoch: None,
                ended_at_ist: None,
                duration_seconds: None,
                active: true,
                permission_mode: r.get(9)?,
            })
        });

        rows.map(|iter| iter.flatten().collect()).unwrap_or_default()
    }

    pub fn list_usage_history(&self, limit: usize) -> Vec<SensorUsageRecord> {
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        let mut stmt = match conn.prepare(
            r#"SELECT session_id, node_id, app_id, display_name, binary, pid, sensor,
                      started_at_epoch, started_at_ist, ended_at_epoch, ended_at_ist,
                      duration_seconds, active, permission_mode
               FROM usage_history
               ORDER BY started_at_epoch DESC
               LIMIT ?1"#
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = stmt.query_map(params![limit as i64], |r| {
            let sensor_str: String = r.get(6)?;
            let active_int: i32 = r.get(12)?;
            let dur_opt: Option<i64> = r.get(11)?;
            Ok(SensorUsageRecord {
                session_id: r.get(0)?,
                node_id: r.get(1)?,
                app_id: r.get(2)?,
                display_name: r.get(3)?,
                binary: r.get(4)?,
                pid: r.get(5)?,
                sensor: SensorType::from_str_lossy(&sensor_str),
                started_at_epoch: r.get(7)?,
                started_at_ist: r.get(8)?,
                ended_at_epoch: r.get(9)?,
                ended_at_ist: r.get(10)?,
                duration_seconds: dur_opt.map(|d| d as u64),
                active: active_int == 1,
                permission_mode: r.get(13)?,
            })
        });

        rows.map(|iter| iter.flatten().collect()).unwrap_or_default()
    }

    pub fn list_apps(&self) -> HashMap<String, AppPermissionRecord> {
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return HashMap::new(),
        };

        let mut apps_map = HashMap::new();

        let mut app_stmt = match conn.prepare("SELECT app_id, display_name, exe_path, sha256, updated_at_ist FROM apps") {
            Ok(s) => s,
            Err(_) => return apps_map,
        };

        let app_rows = app_stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        });

        for row in app_rows.into_iter().flatten().flatten() {
            let (app_id, display_name, exe_path, sha256, updated_at_ist) = row;
            apps_map.insert(
                app_id.clone(),
                AppPermissionRecord {
                    app_id,
                    display_name,
                    exe_path,
                    sha256,
                    permissions: HashMap::new(),
                    last_used: HashMap::new(),
                    updated_at_ist,
                },
            );
        }

        // Attach permissions
        let mut perm_stmt = match conn.prepare("SELECT app_id, sensor, state_type, token, granted_at, expires_at FROM permissions") {
            Ok(s) => s,
            Err(_) => return apps_map,
        };

        let perm_rows = perm_stmt.query_map([], |r| {
            let app_id: String = r.get(0)?;
            let sensor_str: String = r.get(1)?;
            let st_type: String = r.get(2)?;
            let token: Option<String> = r.get(3)?;
            let granted_at: Option<i64> = r.get(4)?;
            let expires_at: Option<i64> = r.get(5)?;

            let sensor = SensorType::from_str_lossy(&sensor_str);
            let state = match st_type.as_str() {
                "AllowAlways" => PermissionState::AllowAlways,
                "WhileUsingApp" => PermissionState::WhileUsingApp,
                "OneTime" => PermissionState::OneTime {
                    token: token.unwrap_or_default(),
                    granted_at: granted_at.unwrap_or(0),
                    expires_at: expires_at.unwrap_or(0),
                },
                "Denied" => PermissionState::Denied,
                _ => PermissionState::AskEveryTime,
            };

            Ok((app_id, sensor, state))
        });

        for r in perm_rows.into_iter().flatten().flatten() {
            let (app_id, sensor, state) = r;
            if let Some(app_rec) = apps_map.get_mut(&app_id) {
                app_rec.permissions.insert(sensor, state);
            }
        }

        // Attach last_used
        let mut lu_stmt = match conn.prepare("SELECT app_id, sensor, last_used_epoch, last_used_ist, total_access_count, total_duration_seconds FROM last_used") {
            Ok(s) => s,
            Err(_) => return apps_map,
        };

        let lu_rows = lu_stmt.query_map([], |r| {
            let app_id: String = r.get(0)?;
            let sensor_str: String = r.get(1)?;
            let epoch: i64 = r.get(2)?;
            let ist: String = r.get(3)?;
            let count: i64 = r.get(4)?;
            let dur: i64 = r.get(5)?;

            Ok((
                app_id,
                SensorType::from_str_lossy(&sensor_str),
                SensorAccessMetadata {
                    last_used_epoch: epoch,
                    last_used_ist: ist,
                    total_access_count: count as u64,
                    total_duration_seconds: dur as u64,
                },
            ))
        });

        for r in lu_rows.into_iter().flatten().flatten() {
            let (app_id, sensor, meta) = r;
            if let Some(app_rec) = apps_map.get_mut(&app_id) {
                app_rec.last_used.insert(sensor, meta);
            }
        }

        apps_map
    }

    pub fn list_audit_log(&self, limit: usize) -> Vec<AuditLogEntry> {
        let conn = match self.open_connection() {
            Ok(c) => c,
            Err(_) => return Vec::new(),
        };

        let mut stmt = match conn.prepare(
            "SELECT timestamp_ist, app_id, app_name, binary, pid, sensor, action FROM audit_log ORDER BY id DESC LIMIT ?1"
        ) {
            Ok(s) => s,
            Err(_) => return Vec::new(),
        };

        let rows = stmt.query_map(params![limit as i64], |r| {
            let sensor_str: String = r.get(5)?;
            Ok(AuditLogEntry {
                timestamp_ist: r.get(0)?,
                app_id: r.get(1)?,
                app_name: r.get(2)?,
                binary: r.get(3)?,
                pid: r.get(4)?,
                sensor: SensorType::from_str_lossy(&sensor_str),
                action: r.get(6)?,
            })
        });

        rows.map(|iter| iter.flatten().collect()).unwrap_or_default()
    }

    pub fn get_app_last_used(&self, app_id: &str, sensor: SensorType) -> Option<SensorAccessMetadata> {
        let conn = self.open_connection().ok()?;
        conn.query_row(
            "SELECT last_used_epoch, last_used_ist, total_access_count, total_duration_seconds FROM last_used WHERE app_id = ?1 AND sensor = ?2",
            params![app_id.to_lowercase(), sensor.as_str()],
            |r| {
                let epoch: i64 = r.get(0)?;
                let ist: String = r.get(1)?;
                let count: i64 = r.get(2)?;
                let dur: i64 = r.get(3)?;
                Ok(SensorAccessMetadata {
                    last_used_epoch: epoch,
                    last_used_ist: ist,
                    total_access_count: count as u64,
                    total_duration_seconds: dur as u64,
                })
            },
        ).ok()
    }

    fn log_event_conn(
        &self,
        conn: &Connection,
        app_id: &str,
        app_name: &str,
        binary: &str,
        pid: u32,
        sensor: SensorType,
        action: &str,
    ) -> SqlResult<()> {
        let now_ist = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();
        conn.execute(
            "INSERT INTO audit_log (timestamp_ist, app_id, app_name, binary, pid, sensor, action) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![now_ist, app_id, app_name, binary, pid, sensor.as_str(), action],
        )?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Option<String> {
        let conn = self.open_connection().ok()?;
        conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| r.get(0)).ok()
    }

    pub fn set_meta(&self, key: &str, value: &str) -> SqlResult<()> {
        let conn = self.open_connection()?;
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_clipboard_auto_wipe_secs(&self) -> u64 {
        self.get_meta("clipboard_auto_wipe_secs")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(1800) // Default 30 minutes (1800s)
    }

    pub fn set_clipboard_auto_wipe_secs(&self, secs: u64) -> SqlResult<()> {
        self.set_meta("clipboard_auto_wipe_secs", &secs.to_string())
    }

    pub fn get_protected_storage_paths(&self) -> Vec<String> {
        self.get_meta("storage_protected_paths")
            .unwrap_or_else(|| "~/.ssh,~/.aws,~/.gnupg,~/.config/gh,~/.bashrc,~/.zshrc".to_string())
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect()
    }

    pub fn set_protected_storage_paths(&self, paths: &[String]) -> SqlResult<()> {
        let joined = paths.join(",");
        self.set_meta("storage_protected_paths", &joined)
    }

    pub fn add_protected_storage_path(&self, path: &str) -> SqlResult<()> {
        let mut paths = self.get_protected_storage_paths();
        let trimmed = path.trim();
        if !paths.iter().any(|p| p == trimmed) {
            paths.push(trimmed.to_string());
            self.set_protected_storage_paths(&paths)?;
        }
        Ok(())
    }

    pub fn remove_protected_storage_path(&self, path: &str) -> SqlResult<()> {
        let mut paths = self.get_protected_storage_paths();
        let trimmed = path.trim();
        paths.retain(|p| p != trimmed);
        self.set_protected_storage_paths(&paths)
    }
}
