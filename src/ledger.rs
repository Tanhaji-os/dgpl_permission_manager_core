use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::db::DatabaseManager;
use crate::types::{
    AccessDecision, AppIdentity, AppPermissionRecord, AuditLogEntry, PermissionState,
    SensorAccessMetadata, SensorStatus, SensorType, SensorUsageRecord,
};

pub struct PermissionLedger {
    db: Arc<DatabaseManager>,
}

impl PermissionLedger {
    pub fn load_default() -> Self {
        let path = DatabaseManager::default_path();
        Self {
            db: Arc::new(DatabaseManager::new(path)),
        }
    }

    pub fn load_from_path(path: &Path) -> Self {
        Self {
            db: Arc::new(DatabaseManager::new(path.to_path_buf())),
        }
    }

    pub fn resolve_ledger_path() -> PathBuf {
        DatabaseManager::default_path()
    }

    pub fn save(&self) -> Result<(), std::io::Error> {
        // SQLite automatically commits every transaction in WAL mode
        Ok(())
    }

    // --- Level 1: Sensor Level Operations ---

    pub fn get_sensor_status(&self, sensor: SensorType) -> SensorStatus {
        self.db.get_sensor_status(sensor)
    }

    pub fn get_sensor_status_details(&self, sensor: SensorType) -> (SensorStatus, bool) {
        self.db.get_sensor_status_details(sensor)
    }

    pub fn set_sensor_status(&mut self, sensor: SensorType, status: SensorStatus) -> Result<(), std::io::Error> {
        self.db
            .set_sensor_hardware(sensor, status)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn set_session_sensor_status(&mut self, sensor: SensorType, status: SensorStatus) {
        let _ = self.db.set_sensor_hardware_this_time(sensor, status);
    }

    pub fn clear_session_sensor_override(&mut self, sensor: SensorType) {
        let _ = self.db.clear_session_sensor_override(sensor);
    }

    pub fn get_clipboard_auto_wipe_secs(&self) -> u64 {
        self.db.get_clipboard_auto_wipe_secs()
    }

    pub fn set_clipboard_auto_wipe_secs(&mut self, secs: u64) -> Result<(), std::io::Error> {
        self.db
            .set_clipboard_auto_wipe_secs(secs)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn get_protected_storage_paths(&self) -> Vec<String> {
        self.db.get_protected_storage_paths()
    }

    pub fn set_protected_storage_paths(&mut self, paths: &[String]) -> Result<(), std::io::Error> {
        self.db
            .set_protected_storage_paths(paths)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn add_protected_storage_path(&mut self, path: &str) -> Result<(), std::io::Error> {
        self.db
            .add_protected_storage_path(path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn remove_protected_storage_path(&mut self, path: &str) -> Result<(), std::io::Error> {
        self.db
            .remove_protected_storage_path(path)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    // --- Level 2: App Level Operations ---

    pub fn evaluate_access(&mut self, app: &AppIdentity, sensor: SensorType) -> AccessDecision {
        self.db.evaluate_access(app, sensor)
    }

    pub fn grant_permission(
        &mut self,
        app: &AppIdentity,
        sensor: SensorType,
        state: PermissionState,
    ) -> Result<(), std::io::Error> {
        self.db
            .grant_permission(app, sensor, state)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn revoke_permission(&mut self, app_id_or_query: &str, sensor: SensorType) -> Result<bool, std::io::Error> {
        self.db
            .revoke_permission(app_id_or_query, sensor)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn deny_all_permissions(&mut self, app_id: &str) -> Result<(), std::io::Error> {
        self.db
            .deny_all_permissions(app_id)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn reset_all_permissions(&mut self, app_id: &str) -> Result<usize, std::io::Error> {
        self.db
            .reset_all_permissions(app_id)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn remove_app(&mut self, app_id: &str) -> Result<bool, std::io::Error> {
        self.db
            .remove_app(app_id)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
    }

    pub fn get_permission(&self, app_id: &str, sensor: SensorType) -> PermissionState {
        self.db.get_permission(app_id, sensor)
    }

    pub fn revoke_one_time_token(&mut self, token: &str) -> bool {
        self.db.revoke_one_time_token(token).unwrap_or(false)
    }

    pub fn cleanup_expired_tokens(&mut self) -> usize {
        self.db.cleanup_expired_tokens().unwrap_or(0)
    }

    // --- Stream Lifecycle & Usage History Tracking ---

    pub fn record_sensor_stream_start(
        &mut self,
        node_id: u32,
        app: &AppIdentity,
        sensor: SensorType,
        mode: &str,
    ) -> String {
        self.db
            .record_sensor_stream_start(node_id, app, sensor, mode)
            .unwrap_or_default()
    }

    pub fn record_sensor_stream_end(&mut self, node_id: u32) -> Option<SensorUsageRecord> {
        self.db.record_sensor_stream_end(node_id).ok().flatten()
    }

    pub fn get_app_last_used(&self, app_id: &str, sensor: SensorType) -> Option<SensorAccessMetadata> {
        self.db.get_app_last_used(app_id, sensor)
    }

    pub fn get_active_streams(&self) -> Vec<SensorUsageRecord> {
        self.db.get_active_streams()
    }

    pub fn list_usage_history(&self, limit: usize) -> Vec<SensorUsageRecord> {
        self.db.list_usage_history(limit)
    }

    pub fn list_apps(&self) -> HashMap<String, AppPermissionRecord> {
        self.db.list_apps()
    }

    pub fn list_audit_log(&self) -> Vec<AuditLogEntry> {
        self.db.list_audit_log(500)
    }

    pub fn log_event(&mut self, app_id: &str, app_name: &str, binary: &str, pid: u32, sensor: SensorType, action: &str) {
        if let Ok(conn) = self.db.open_connection() {
            let now_ist = chrono::Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();
            let _ = conn.execute(
                "INSERT INTO audit_log (timestamp_ist, app_id, app_name, binary, pid, sensor, action) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![now_ist, app_id, app_name, binary, pid, sensor.as_str(), action],
            );
        }
    }
}
