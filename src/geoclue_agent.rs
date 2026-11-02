use std::sync::{Arc, Mutex};
use zbus::interface;

use crate::ledger::PermissionLedger;
use crate::types::{AppIdentity, SensorType};

pub struct GeoClueAgentServer {
    pub ledger: Arc<Mutex<PermissionLedger>>,
}

#[interface(name = "org.freedesktop.GeoClue2.Agent")]
impl GeoClueAgentServer {
    async fn authorize_app(
        &self,
        desktop_id: &str,
        req_accuracy_level: u32,
    ) -> (bool, u32) {
        let mut ledger_guard = self.ledger.lock().unwrap();

        // Level 1: Is Location globally enabled?
        let sensor_status = ledger_guard.get_sensor_status(SensorType::Location);
        let app = AppIdentity::from_query(desktop_id);

        if !sensor_status.is_enabled() {
            ledger_guard.log_event(
                &app.app_id,
                &app.display_name,
                &app.binary_name,
                0,
                SensorType::Location,
                "Location request blocked (Global Sensor OFF)",
            );
            return (false, 0);
        }

        // Level 2: Evaluate app permission
        match ledger_guard.evaluate_access(&app, SensorType::Location) {
            crate::types::AccessDecision::Allowed => (true, req_accuracy_level),
            crate::types::AccessDecision::OneTimeAllowed { .. } => (true, req_accuracy_level),
            crate::types::AccessDecision::Denied { .. } => (false, 0),
            crate::types::AccessDecision::NeedsSensorEnablePrompt { .. } => (false, 0),
            crate::types::AccessDecision::NeedsAppPermissionPrompt { .. } => {
                // By default for automated queries, if unprompted, allow coarse accuracy (city-level 4) or prompt
                ledger_guard.log_event(
                    &app.app_id,
                    &app.display_name,
                    &app.binary_name,
                    0,
                    SensorType::Location,
                    "GeoClue Prompt Required",
                );
                (true, req_accuracy_level)
            }
        }
    }
}

