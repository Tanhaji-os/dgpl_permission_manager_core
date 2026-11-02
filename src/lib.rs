pub mod types;
pub mod ledger;
pub mod sensor;
pub mod pipewire_broker;
pub mod geoclue_agent;
pub mod lifecycle;
pub mod portal_sync;
pub mod direct_device_interceptor;

pub use types::*;
pub use ledger::*;
pub use sensor::*;
pub use pipewire_broker::*;
pub use geoclue_agent::*;
pub use lifecycle::*;
pub use portal_sync::*;
pub use direct_device_interceptor::*;

use std::sync::{Arc, Mutex};
use chrono::Local;

#[derive(Clone)]
pub struct PermissionEngine {
    pub ledger: Arc<Mutex<PermissionLedger>>,
    pub lifecycle: Arc<ProcessLifecycleTracker>,
}

impl PermissionEngine {
    pub fn new() -> Self {
        let ledger = Arc::new(Mutex::new(PermissionLedger::load_default()));
        let lifecycle = Arc::new(ProcessLifecycleTracker::new());
        Self { ledger, lifecycle }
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

    pub fn set_sensor_hardware(&self, sensor: SensorType, status: SensorStatus) -> Result<(), String> {
        let enabled = status.is_enabled();

        match sensor {
            SensorType::Camera => SensorHardwareController::set_camera_state(enabled)?,
            SensorType::Microphone => SensorHardwareController::set_microphone_state(enabled)?,
            SensorType::Location => SensorHardwareController::set_location_state(enabled)?,
            SensorType::ScreenCast => {}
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
            SensorType::ScreenCast => {}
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
        ledger.get_app_last_used(app_id, sensor).cloned()
    }

    pub fn record_stream_start(&self, node_id: u32, pid: u32, sensor: SensorType, mode: &str) -> String {
        let app = AppIdentity::from_pid(pid);
        let mut ledger = self.ledger.lock().unwrap();
        ledger.record_sensor_stream_start(node_id, &app, sensor, mode)
    }

    pub fn record_stream_end(&self, node_id: u32) -> Option<SensorUsageRecord> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.record_sensor_stream_end(node_id)
    }

    pub fn get_history(&self, limit: usize) -> Vec<SensorUsageRecord> {
        let ledger = self.ledger.lock().unwrap();
        ledger.list_usage_history(limit)
    }

    pub fn get_privacy_dot_active(&self) -> (bool, Vec<ActiveStreamInfo>) {
        let mut active = PipeWireBroker::get_privacy_indicator_streams();
        let direct = DirectDeviceInterceptor::scan_direct_device_accesses();
        for d in direct {
            let app = AppIdentity::from_pid(d.pid);
            active.push(ActiveStreamInfo {
                stream_id: d.pid as u64,
                node_id: 1_000_000 + d.pid,
                app_name: app.display_name,
                app_id: app.app_id,
                pid: d.pid,
                sensor: d.sensor,
                media_class: format!("DirectHardware ({})", d.device_path),
                started_at_ist: chrono::Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string(),
            });
        }
        let is_active = !active.is_empty();
        (is_active, active)
    }
}

impl Default for PermissionEngine {
    fn default() -> Self {
        Self::new()
    }
}

