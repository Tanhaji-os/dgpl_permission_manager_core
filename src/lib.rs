pub mod types;
pub mod db;
pub mod ledger;
pub mod sensor;
pub mod pipewire_broker;
pub mod geoclue_agent;
pub mod lifecycle;
pub mod portal_sync;
pub mod direct_device_interceptor;
pub mod clipboard_guard;
pub mod storage_guard;

pub use types::*;
pub use db::*;
pub use ledger::*;
pub use sensor::*;
pub use pipewire_broker::*;
pub use geoclue_agent::*;
pub use lifecycle::*;
pub use portal_sync::*;
pub use direct_device_interceptor::*;
pub use clipboard_guard::*;
pub use storage_guard::*;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use chrono::Local;

#[derive(Clone)]
pub struct PermissionEngine {
    pub ledger: Arc<Mutex<PermissionLedger>>,
    pub lifecycle: Arc<ProcessLifecycleTracker>,
    active_streams: Arc<Mutex<HashMap<u32, ActiveStreamInfo>>>,
}

impl PermissionEngine {
    pub fn new() -> Self {
        let ledger = Arc::new(Mutex::new(PermissionLedger::load_default()));
        let lifecycle = Arc::new(ProcessLifecycleTracker::new());
        let active_streams = Arc::new(Mutex::new(HashMap::new()));
        Self { ledger, lifecycle, active_streams }
    }

    pub fn from_ledger(ledger: PermissionLedger) -> Self {
        let ledger = Arc::new(Mutex::new(ledger));
        let lifecycle = Arc::new(ProcessLifecycleTracker::new());
        let active_streams = Arc::new(Mutex::new(HashMap::new()));
        Self { ledger, lifecycle, active_streams }
    }

    /// Empirically probe physical privacy sensor hardware across the host
    pub fn probe_sensor_hardware(&self) -> SensorHardwareProfile {
        SensorHardwareController::probe_sensor_hardware()
    }

    /// Enumerate all distinct physical camera devices attached to workstation
    pub fn enumerate_camera_devices(&self) -> Vec<CameraDeviceInfo> {
        SensorHardwareController::enumerate_camera_devices()
    }

    pub fn evaluate_request(&self, pid: u32, sensor: SensorType) -> AccessDecision {
        let app = AppIdentity::from_pid(pid);
        let mut ledger = self.ledger.lock().unwrap();
        ledger.evaluate_access(&app, sensor)
    }

    pub fn grant_one_time(&self, pid: u32, sensor: SensorType, duration_secs: i64) -> String {
        let app = AppIdentity::from_pid(pid);
        let token = self.lifecycle.generate_one_time_token(pid, &app.app_id, &app.binary_name, duration_secs);
        let now = Local::now().timestamp();

        let state = PermissionState::OneTime {
            token: token.clone(),
            granted_at: now,
            expires_at: now + duration_secs,
        };

        let mut ledger = self.ledger.lock().unwrap();
        let _ = ledger.grant_permission(&app, sensor, state);
        token
    }

    pub fn grant_while_using(&self, pid: u32, sensor: SensorType) {
        let app = AppIdentity::from_pid(pid);
        let state = PermissionState::WhileUsingApp;
        let mut ledger = self.ledger.lock().unwrap();
        let _ = ledger.grant_permission(&app, sensor, state);
    }

    pub fn grant_always(&self, pid: u32, sensor: SensorType) {
        let app = AppIdentity::from_pid(pid);
        let state = PermissionState::AllowAlways;
        let mut ledger = self.ledger.lock().unwrap();
        let _ = ledger.grant_permission(&app, sensor, state);
    }

    pub fn deny(&self, pid: u32, sensor: SensorType) {
        let app = AppIdentity::from_pid(pid);
        let state = PermissionState::Denied;
        let mut ledger = self.ledger.lock().unwrap();
        let _ = ledger.grant_permission(&app, sensor, state);
    }

    pub fn grant_by_app_id_or_query(
        &self,
        query: &str,
        sensor: SensorType,
        state: PermissionState,
    ) -> Result<AppIdentity, String> {
        let app = AppIdentity::from_query(query);
        let mut ledger = self.ledger.lock().unwrap();
        ledger.grant_permission(&app, sensor, state)
            .map_err(|e| format!("Failed to grant permission: {}", e))?;
        Ok(app)
    }

    pub fn revoke_by_app_id_or_query(
        &self,
        query: &str,
        sensor: SensorType,
    ) -> Result<bool, std::io::Error> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.revoke_permission(query, sensor)
    }

    pub fn get_permission(&self, app_id: &str, sensor: SensorType) -> PermissionState {
        let ledger = self.ledger.lock().unwrap();
        ledger.get_permission(app_id, sensor)
    }

    pub fn set_sensor_hardware(&self, sensor: SensorType, status: SensorStatus) -> Result<(), String> {
        let enabled = status.is_enabled();

        match sensor {
            SensorType::Camera => SensorHardwareController::set_camera_state(enabled)?,
            SensorType::Microphone => SensorHardwareController::set_microphone_state(enabled)?,
            SensorType::Location => SensorHardwareController::set_location_state(enabled)?,
            SensorType::ScreenCast => SensorHardwareController::set_screencast_state(enabled)?,
            SensorType::Clipboard => SensorHardwareController::set_clipboard_state(enabled)?,
            SensorType::Storage => SensorHardwareController::set_storage_state(enabled)?,
        }

        let mut ledger = self.ledger.lock().unwrap();
        let _ = ledger.set_sensor_status(sensor, status);
        Ok(())
    }

    pub fn toggle_sensor_hardware(&self, sensor: SensorType) -> Result<SensorStatus, String> {
        let current = {
            let ledger = self.ledger.lock().unwrap();
            ledger.get_sensor_status(sensor)
        };

        let new_status = if current.is_enabled() {
            SensorStatus::Disabled
        } else {
            SensorStatus::Enabled
        };

        self.set_sensor_hardware(sensor, new_status)?;
        Ok(new_status)
    }

    pub fn set_sensor_hardware_this_time(&self, sensor: SensorType, status: SensorStatus) -> Result<(), String> {
        let enabled = status.is_enabled();

        match sensor {
            SensorType::Camera => SensorHardwareController::set_camera_state(enabled)?,
            SensorType::Microphone => SensorHardwareController::set_microphone_state(enabled)?,
            SensorType::Location => SensorHardwareController::set_location_state(enabled)?,
            SensorType::ScreenCast => SensorHardwareController::set_screencast_state(enabled)?,
            SensorType::Clipboard => SensorHardwareController::set_clipboard_state(enabled)?,
            SensorType::Storage => SensorHardwareController::set_storage_state(enabled)?,
        }

        let mut ledger = self.ledger.lock().unwrap();
        ledger.set_session_sensor_status(sensor, status);
        Ok(())
    }

    pub fn get_sensor_hardware(&self, sensor: SensorType) -> SensorStatus {
        let ledger = self.ledger.lock().unwrap();
        ledger.get_sensor_status(sensor)
    }

    pub fn get_sensor_status_details(&self, sensor: SensorType) -> (SensorStatus, bool) {
        let ledger = self.ledger.lock().unwrap();
        ledger.get_sensor_status_details(sensor)
    }

    pub fn get_app_last_used(&self, app_id: &str, sensor: SensorType) -> Option<SensorAccessMetadata> {
        let ledger = self.ledger.lock().unwrap();
        ledger.get_app_last_used(app_id, sensor)
    }

    pub fn get_clipboard_auto_wipe_secs(&self) -> u64 {
        let ledger = self.ledger.lock().unwrap();
        ledger.get_clipboard_auto_wipe_secs()
    }

    pub fn set_clipboard_auto_wipe_secs(&self, secs: u64) -> Result<(), String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.set_clipboard_auto_wipe_secs(secs).map_err(|e| e.to_string())
    }

    pub fn get_protected_storage_paths(&self) -> Vec<String> {
        let ledger = self.ledger.lock().unwrap();
        ledger.get_protected_storage_paths()
    }

    pub fn set_protected_storage_paths(&self, paths: &[String]) -> Result<(), String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.set_protected_storage_paths(paths).map_err(|e| e.to_string())
    }

    pub fn add_protected_storage_path(&self, path: &str) -> Result<(), String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.add_protected_storage_path(path).map_err(|e| e.to_string())
    }

    pub fn remove_protected_storage_path(&self, path: &str) -> Result<(), String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.remove_protected_storage_path(path).map_err(|e| e.to_string())
    }

    pub fn record_stream_start(&self, node_id: u32, pid: u32, sensor: SensorType, mode: &str) -> String {
        let app = AppIdentity::from_pid(pid);
        let info = ActiveStreamInfo {
            stream_id: node_id as u64,
            node_id,
            app_name: app.display_name.clone(),
            app_id: app.app_id.clone(),
            pid,
            sensor,
            media_class: format!("Active ({})", mode),
            started_at_ist: Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string(),
        };
        {
            let mut streams = self.active_streams.lock().unwrap();
            streams.insert(node_id, info);
        }
        let mut ledger = self.ledger.lock().unwrap();
        ledger.record_sensor_stream_start(node_id, &app, sensor, mode)
    }

    pub fn record_stream_end(&self, node_id: u32) -> Option<SensorUsageRecord> {
        {
            let mut streams = self.active_streams.lock().unwrap();
            streams.remove(&node_id);
        }
        let mut ledger = self.ledger.lock().unwrap();
        ledger.record_sensor_stream_end(node_id)
    }

    pub fn get_history(&self, limit: usize) -> Vec<SensorUsageRecord> {
        let ledger = self.ledger.lock().unwrap();
        ledger.list_usage_history(limit)
    }

    /// Check if any active stream or direct device is currently accessing the requested sensor
    pub fn is_sensor_in_use(&self, sensor: SensorType) -> bool {
        let streams = self.active_streams.lock().unwrap();
        streams.values().any(|s| s.sensor == sensor)
    }

    /// Count how many concurrent applications or streams are using the requested sensor
    pub fn count_active_streams_for_sensor(&self, sensor: SensorType) -> usize {
        let streams = self.active_streams.lock().unwrap();
        streams.values().filter(|s| s.sensor == sensor).count()
    }

    /// Retrieve the set of all sensors currently in active use across the system
    pub fn get_active_sensors(&self) -> std::collections::HashSet<SensorType> {
        let streams = self.active_streams.lock().unwrap();
        streams.values().map(|s| s.sensor).collect()
    }

    pub fn get_privacy_dot_active(&self) -> (bool, Vec<ActiveStreamInfo>) {
        let mut streams = self.active_streams.lock().unwrap();
        // Prune any streams whose process has died
        let mut dead = Vec::new();
        for (&node_id, info) in streams.iter() {
            if info.pid > 0 && !ProcessLifecycleTracker::is_pid_alive(info.pid) {
                dead.push(node_id);
            }
        }
        for node_id in dead {
            streams.remove(&node_id);
            if let Ok(mut ledger) = self.ledger.try_lock() {
                ledger.record_sensor_stream_end(node_id);
            }
        }

        let mut list: Vec<ActiveStreamInfo> = streams.values().cloned().collect();

        // Fallback for independent CLI processes (e.g. `dgpl-perm status`)
        if list.is_empty() {
            if let Ok(ledger) = self.ledger.try_lock() {
                for record in ledger.get_active_streams() {
                    if record.pid > 0 && ProcessLifecycleTracker::is_pid_alive(record.pid) {
                        list.push(ActiveStreamInfo {
                            stream_id: record.node_id as u64,
                            node_id: record.node_id,
                            app_name: record.display_name,
                            app_id: record.app_id,
                            pid: record.pid,
                            sensor: record.sensor,
                            media_class: format!("Active ({})", record.permission_mode),
                            started_at_ist: record.started_at_ist,
                        });
                    }
                }
            }
        }

        let is_active = !list.is_empty();
        (is_active, list)
    }

    pub fn deny_all_permissions(&self, app_id: &str) -> Result<(), String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.deny_all_permissions(app_id).map_err(|e| e.to_string())
    }

    pub fn is_token_valid(&self, token: &str) -> bool {
        self.lifecycle.is_token_valid(token)
    }

    pub fn consume_one_time_token(&self, token: &str) -> bool {
        self.lifecycle.consume_one_time_token(token)
    }

    pub fn reset_all_permissions(&self, app_id: &str) -> Result<usize, String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.reset_all_permissions(app_id).map_err(|e| e.to_string())
    }

    pub fn remove_app(&self, app_id: &str) -> Result<bool, String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.remove_app(app_id).map_err(|e| e.to_string())
    }
}

impl Default for PermissionEngine {
    fn default() -> Self {
        Self::new()
    }
}
