use std::process::Command;
use chrono::Local;
use serde_json::Value;

use crate::types::{ActiveStreamInfo, AppIdentity, SensorType};

pub struct PipeWireBroker;

#[derive(Debug, Clone)]
pub struct DetectedStream {
    pub node_id: u32,
    pub pid: u32,
    pub app_id: String,
    pub app_name: String,
    pub binary: String,
    pub sensor: SensorType,
    pub media_class: String,
    pub state: String,
}

impl PipeWireBroker {
    pub fn scan_active_streams() -> Vec<DetectedStream> {
        let mut streams = Vec::new();

        let output = match Command::new("pw-dump").output() {
            Ok(o) if o.status.success() => o.stdout,
            _ => return streams,
        };

        let json: Value = match serde_json::from_slice(&output) {
            Ok(v) => v,
            Err(_) => return streams,
        };

        let items = match json.as_array() {
            Some(a) => a,
            None => return streams,
        };

        for item in items {
            let type_str = item["type"].as_str().unwrap_or("");
            if type_str != "PipeWire:Interface:Node" {
                continue;
            }

            let props = &item["info"]["props"];
            let media_class = props["media.class"].as_str().unwrap_or("");

            let sensor_opt = if media_class == "Stream/Input/Audio" {
                Some(SensorType::Microphone)
            } else if media_class == "Stream/Input/Video" {
                Some(SensorType::Camera)
            } else if media_class == "Stream/Output/Video" {
                let app_name = props["application.name"].as_str().unwrap_or("").to_lowercase();
                let binary = props["application.process.binary"].as_str().unwrap_or("").to_lowercase();
                if app_name == "plasmashell" || binary == "plasmashell" || app_name.contains("kwin") || binary.contains("kwin") {
                    None
                } else {
                    Some(SensorType::ScreenCast)
                }
            } else {
                None
            };

            if let Some(sensor) = sensor_opt {
                let node_id = item["id"].as_u64().unwrap_or(0) as u32;
                let state = item["info"]["state"].as_str().unwrap_or("unknown").to_string();

                // Only running streams represent active hardware sensor access!
                // Suspended, idle, or paused streams do not capture frames or audio.
                if state != "running" {
                    continue;
                }

                let pid = props["application.process.id"]
                    .as_u64()
                    .or_else(|| props["application.process.id"].as_str().and_then(|s| s.parse::<u64>().ok()))
                    .unwrap_or(0) as u32;

                // Invariant: skip phantom internal nodes with no process ID (e.g. portal probes, pw-dump)
                if pid == 0 {
                    continue;
                }

                let app_identity = AppIdentity::from_pid(pid);
                let binary_lower = app_identity.binary_name.to_lowercase();
                if crate::direct_device_interceptor::SYSTEM_MANAGERS.contains(&binary_lower.as_str())
                    || binary_lower.starts_with("xdg-desktop-portal")
                {
                    continue;
                }

                let app_id = app_identity.app_id;
                let binary = if !app_identity.binary_name.is_empty() {
                    app_identity.binary_name
                } else {
                    props["application.process.binary"].as_str().unwrap_or("unknown").to_string()
                };

                let app_name = if !app_identity.display_name.is_empty() {
                    app_identity.display_name
                } else {
                    props["application.name"].as_str().unwrap_or(&app_id).to_string()
                };

                streams.push(DetectedStream {
                    node_id,
                    pid,
                    app_id,
                    app_name,
                    binary,
                    sensor,
                    media_class: media_class.to_string(),
                    state,
                });
            }
        }

        streams
    }

    pub fn mute_stream_node(node_id: u32, mute: bool) -> Result<(), String> {
        let mute_json = format!("{{ mute: {} }}", mute);
        let status = Command::new("pw-cli")
            .args(["s", &node_id.to_string(), "Props", &mute_json])
            .status();

        match status {
            Ok(s) if s.success() => Ok(()),
            Ok(s) => Err(format!("pw-cli exited with status: {}", s)),
            Err(e) => Err(format!("Failed to execute pw-cli: {}", e)),
        }
    }

    pub fn get_privacy_indicator_streams() -> Vec<ActiveStreamInfo> {
        let streams = Self::scan_active_streams();
        let now_str = Local::now().format("%Y-%m-%d %H:%M:%S IST").to_string();

        streams
            .into_iter()
            .filter(|s| s.state == "running")
            .map(|s| ActiveStreamInfo {
                stream_id: s.node_id as u64,
                node_id: s.node_id,
                pid: s.pid,
                app_id: s.app_id,
                app_name: s.app_name,
                sensor: s.sensor,
                media_class: s.media_class,
                started_at_ist: now_str.clone(),
            })
            .collect()
    }
}
