use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::types::{AccessDecision, AppIdentity, PermissionState, SensorStatus, SensorType};

pub const DEFAULT_SYSTEM_LEDGER_PATH: &str = "/var/lib/dgpl/permissions.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppPermissionRecord {
    #[serde(default)]
    pub app_id: String,
    pub display_name: String,
    pub exe_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub permissions: HashMap<SensorType, PermissionState>,
    pub updated_at_ist: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub timestamp_ist: String,
    #[serde(default)]
    pub app_id: String,
    pub app_name: String,
    pub binary: String,
    pub pid: u32,
    pub sensor: SensorType,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PermissionLedgerData {
    pub version: String,
    pub sensors: HashMap<SensorType, SensorStatus>,
    pub apps: HashMap<String, AppPermissionRecord>,
    #[serde(default)]
    pub audit_log: Vec<AuditLogEntry>,
}

impl Default for PermissionLedgerData {
    fn default() -> Self {
        let mut sensors = HashMap::new();
        sensors.insert(SensorType::Camera, SensorStatus::Enabled);
        sensors.insert(SensorType::Microphone, SensorStatus::Enabled);
        sensors.insert(SensorType::Location, SensorStatus::Enabled);
        sensors.insert(SensorType::ScreenCast, SensorStatus::Enabled);

        Self {
            version: "1.0.0".to_string(),
            sensors,
            apps: HashMap::new(),
            audit_log: Vec::new(),
        }
    }
}

pub struct PermissionLedger {
    file_path: PathBuf,
    data: PermissionLedgerData,
}

impl PermissionLedger {
    pub fn load_default() -> Self {
        let path = Self::resolve_ledger_path();
        Self::load_from_path(&path)
    }

    pub fn load_from_path(path: &Path) -> Self {
        if path.exists() {
            if let Ok(content) = fs::read_to_string(path) {
                if let Ok(mut data) = serde_json::from_str::<PermissionLedgerData>(&content) {
                    // Normalize records to ensure strict App ID keying
                    let mut normalized_apps = HashMap::new();
                    for (_k, mut record) in data.apps.drain() {
                        if record.app_id.is_empty() {
                            let resolved = AppIdentity::from_query(&record.display_name);
                            record.app_id = resolved.app_id;
                        }
                        normalized_apps.insert(record.app_id.to_lowercase(), record);
                    }
                    data.apps = normalized_apps;

                    return Self {
                        file_path: path.to_path_buf(),
                        data,
                    };
                }
            }
        }

        let default_data = PermissionLedgerData::default();
        let ledger = Self {
            file_path: path.to_path_buf(),
            data: default_data,
        };
        let _ = ledger.save();
        ledger
    }

    pub fn resolve_ledger_path() -> PathBuf {
        let system_path = Path::new(DEFAULT_SYSTEM_LEDGER_PATH);
        if let Some(parent) = system_path.parent() {
            if parent.exists() && fs::OpenOptions::new().write(true).open(parent).is_ok() {
                return system_path.to_path_buf();
            }
        }

        if let Ok(home) = std::env::var("HOME") {
            let user_dir = PathBuf::from(home).join(".config/dgpl");
            let _ = fs::create_dir_all(&user_dir);
            return user_dir.join("permissions.json");
        }

        PathBuf::from("/tmp/dgpl_permissions.json")
    }

    pub fn save(&self) -> Result<(), std::io::Error> {
        if let Some(parent) = self.file_path.parent() {
            let _ = fs::create_dir_all(parent);
        }

        let tmp_path = format!("{}.tmp.{}", self.file_path.display(), std::process::id());
        let json_str = serde_json::to_string_pretty(&self.data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(json_str.as_bytes())?;
            f.flush()?;
        }

        fs::rename(&tmp_path, &self.file_path)?;
        Ok(())
    }

    // --- Level 1: Sensor Level Operations ---

    pub fn get_sensor_status(&self, sensor: SensorType) -> SensorStatus {
        self.data
            .sensors
            .get(&sensor)
            .copied()
            .unwrap_or(SensorStatus::Enabled)
    }

    pub fn set_sensor_status(&mut self, sensor: SensorType, status: SensorStatus) -> Result<(), std::io::Error> {
        self.data.sensors.insert(sensor, status);
        self.log_event(
            "system",
            "System",
            "system",
            0,
            sensor,
            &format!("Global Sensor State -> {:?}", status),
        );
        self.save()
    }

    // --- Level 2: App Level Operations ---

    pub fn evaluate_access(&mut self, app: &AppIdentity, sensor: SensorType) -> AccessDecision {
        // Step 1: Check Level 1 (Global Sensor Switch)
        let sensor_status = self.get_sensor_status(sensor);
        if !sensor_status.is_enabled() {
            return AccessDecision::NeedsSensorEnablePrompt {
                sensor,
                app: app.clone(),
            };
        }

        // Step 2: Check Level 2 (App Permission Record)
        let now = Local::now().timestamp();
        let key = app.app_id.to_lowercase();

        if let Some(record) = self.data.apps.get(&key) {
            if let Some(perm) = record.permissions.get(&sensor) {
                match perm {
                    PermissionState::AllowAlways => AccessDecision::Allowed,
                    PermissionState::WhileUsingApp => AccessDecision::Allowed,
                    PermissionState::OneTime { token, expires_at, .. } => {
                        if now < *expires_at {
                            AccessDecision::OneTimeAllowed { token: token.clone() }
                        } else {
                            // Expired one-time token -> ask again!
                            AccessDecision::NeedsAppPermissionPrompt {
                                sensor,
                                app: app.clone(),
                            }
                        }
                    }
                    PermissionState::Denied => AccessDecision::Denied {
                        reason: format!("Explicitly denied in permission ledger"),
                    },
                    PermissionState::AskEveryTime => AccessDecision::NeedsAppPermissionPrompt {
                        sensor,
                        app: app.clone(),
                    },
                }
            } else {
                AccessDecision::NeedsAppPermissionPrompt {
                    sensor,
                    app: app.clone(),
                }
            }
        } else {
            AccessDecision::NeedsAppPermissionPrompt {
                sensor,
                app: app.clone(),
            }
        }
    }

    pub fn grant_permission(
        &mut self,
        app: &AppIdentity,
        sensor: SensorType,
        state: PermissionState,
    ) -> Result<(), std::io::Error> {
        let key = app.app_id.to_lowercase();
        let now_str = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();

        let record = self.data.apps.entry(key.clone()).or_insert_with(|| AppPermissionRecord {
            app_id: app.app_id.clone(),
            display_name: app.display_name.clone(),
            exe_path: app.exe_path.clone(),
            sha256: app.sha256.clone(),
            permissions: HashMap::new(),
            updated_at_ist: now_str.clone(),
        });

        record.app_id = app.app_id.clone();
        record.permissions.insert(sensor, state.clone());
        record.updated_at_ist = now_str;

        self.log_event(
            &app.app_id,
            &app.display_name,
            &app.binary_name,
            app.pid,
            sensor,
            &format!("Granted: {}", state.label()),
        );

        self.save()
    }

    pub fn revoke_permission(&mut self, app_id_or_query: &str, sensor: SensorType) -> Result<bool, std::io::Error> {
        let mut target_key = app_id_or_query.to_lowercase();
        if !self.data.apps.contains_key(&target_key) {
            let resolved = AppIdentity::from_query(app_id_or_query);
            if self.data.apps.contains_key(&resolved.app_id.to_lowercase()) {
                target_key = resolved.app_id.to_lowercase();
            }
        }

        let app_info_opt = self.data.apps.get(&target_key).map(|r| (r.app_id.clone(), r.display_name.clone(), r.exe_path.clone()));
        if let Some((app_id, display_name, exe_path)) = app_info_opt {
            if let Some(record) = self.data.apps.get_mut(&target_key) {
                if record.permissions.remove(&sensor).is_some() {
                    self.log_event(
                        &app_id,
                        &display_name,
                        &exe_path,
                        0,
                        sensor,
                        "Permission Revoked",
                    );
                    self.save()?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub fn revoke_one_time_token(&mut self, token: &str) -> bool {
        let mut modified = false;
        for record in self.data.apps.values_mut() {
            let mut to_remove = Vec::new();
            for (sensor, state) in &record.permissions {
                if let PermissionState::OneTime { token: t, .. } = state {
                    if t == token {
                        to_remove.push(*sensor);
                    }
                }
            }
            for sensor in to_remove {
                record.permissions.remove(&sensor);
                modified = true;
            }
        }

        if modified {
            let _ = self.save();
        }
        modified
    }

    pub fn cleanup_expired_tokens(&mut self) -> usize {
        let now = Local::now().timestamp();
        let mut count = 0;

        for record in self.data.apps.values_mut() {
            let mut expired = Vec::new();
            for (sensor, state) in &record.permissions {
                if let PermissionState::OneTime { expires_at, .. } = state {
                    if now >= *expires_at {
                        expired.push(*sensor);
                    }
                }
            }
            for sensor in expired {
                record.permissions.remove(&sensor);
                count += 1;
            }
        }

        if count > 0 {
            let _ = self.save();
        }
        count
    }

    pub fn list_apps(&self) -> &HashMap<String, AppPermissionRecord> {
        &self.data.apps
    }

    pub fn list_audit_log(&self) -> &[AuditLogEntry] {
        &self.data.audit_log
    }

    pub fn log_event(&mut self, app_id: &str, app_name: &str, binary: &str, pid: u32, sensor: SensorType, action: &str) {
        let now_ist = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();
        self.data.audit_log.push(AuditLogEntry {
            timestamp_ist: now_ist,
            app_id: app_id.to_string(),
            app_name: app_name.to_string(),
            binary: binary.to_string(),
            pid,
            sensor,
            action: action.to_string(),
        });

        // Keep last 500 audit entries
        if self.data.audit_log.len() > 500 {
            let overflow = self.data.audit_log.len() - 500;
            self.data.audit_log.drain(0..overflow);
        }
    }
}
