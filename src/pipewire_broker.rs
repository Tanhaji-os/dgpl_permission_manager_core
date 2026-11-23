use std::collections::HashMap;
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

#[derive(Debug, Clone)]
struct PipeWireClientMeta {
    pid: u32,
    binary: String,
    name: String,
    app_id: String,
}

impl PipeWireBroker {
    /// Configure runtime execution environment for PipeWire subcommands (pw-dump, pw-cli).
    /// Ensures XDG_RUNTIME_DIR is populated even when invoked from a minimal systemd daemon environment.
    pub fn configure_env(cmd: &mut Command) {
        if std::env::var("XDG_RUNTIME_DIR").is_err() {
            let uid = unsafe { libc::getuid() };
            let runtime_dir = format!("/run/user/{}", uid);
            if std::path::Path::new(&runtime_dir).exists() {
                cmd.env("XDG_RUNTIME_DIR", &runtime_dir);
            }
        }
    }

    pub fn scan_active_streams() -> Vec<DetectedStream> {
        let mut streams = Vec::new();

        let mut cmd = Command::new("pw-dump");
        Self::configure_env(&mut cmd);
        let output = match cmd.output() {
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

        // Pass 1: Index all PipeWire Client objects (client.id -> client metadata)
        let mut client_map: HashMap<u32, PipeWireClientMeta> = HashMap::new();
        for item in items {
            let type_str = item["type"].as_str().unwrap_or("");
            if type_str == "PipeWire:Interface:Client" {
                let client_id = item["id"].as_u64().unwrap_or(0) as u32;
                if client_id == 0 {
                    continue;
                }
                let props = &item["info"]["props"];
                let pid = props["application.process.id"]
                    .as_u64()
                    .or_else(|| props["pipewire.sec.pid"].as_u64())
                    .or_else(|| props["application.process.id"].as_str().and_then(|s| s.parse::<u64>().ok()))
                    .or_else(|| props["pipewire.sec.pid"].as_str().and_then(|s| s.parse::<u64>().ok()))
                    .unwrap_or(0) as u32;

                let binary = props["application.process.binary"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let name = props["application.name"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();
                let app_id = props["application.id"]
                    .as_str()
                    .unwrap_or("")
                    .to_string();

                client_map.insert(client_id, PipeWireClientMeta { pid, binary, name, app_id });
            }
        }

        // Pass 2: Inspect all Stream Nodes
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
                Some(SensorType::ScreenCast)
            } else {
                None
            };

            let sensor = match sensor_opt {
                Some(s) => s,
                None => continue,
            };

            let node_id = item["id"].as_u64().unwrap_or(0) as u32;
            let state = item["info"]["state"].as_str().unwrap_or("unknown").to_string();

            // Accept streams that are running, idle, paused, or creating
            // Only reject destroyed/unlinked/error nodes
            if state == "unlinked" || state == "error" {
                continue;
            }

            // 2-Tier PID Resolution Chain:
            // 1. Direct node application.process.id
            // 2. Direct node pipewire.sec.pid
            // 3. Client metadata via props["client.id"]
            // 4. Client metadata via props["pulse.client.id"]
            let mut pid = props["application.process.id"]
                .as_u64()
                .or_else(|| props["pipewire.sec.pid"].as_u64())
                .or_else(|| props["application.process.id"].as_str().and_then(|s| s.parse::<u64>().ok()))
                .or_else(|| props["pipewire.sec.pid"].as_str().and_then(|s| s.parse::<u64>().ok()))
                .unwrap_or(0) as u32;

            let client_id_opt = props["client.id"]
                .as_u64()
                .or_else(|| props["pulse.client.id"].as_u64())
                .or_else(|| props["client.id"].as_str().and_then(|s| s.parse::<u64>().ok()))
                .map(|id| id as u32);

            let client_meta = client_id_opt.and_then(|cid| client_map.get(&cid));

            if pid == 0 {
                if let Some(meta) = client_meta {
                    pid = meta.pid;
                }
            }

            // Invariant: skip phantom internal nodes with no process ID (e.g. portal probes, pw-dump)
            if pid == 0 {
                continue;
            }

            let app_identity = AppIdentity::from_pid(pid);
            let binary_lower = app_identity.binary_name.to_lowercase();
            let client_bin_lower = client_meta.map(|m| m.binary.to_lowercase()).unwrap_or_default();
            let client_name_lower = client_meta.map(|m| m.name.to_lowercase()).unwrap_or_default();
            let node_name_lower = props["node.name"].as_str().unwrap_or("").to_lowercase();
            let app_name_prop_lower = props["application.name"].as_str().unwrap_or("").to_lowercase();

            // Anti-spoofing verification: strictly verify trusted system path
            let is_trusted_sys_mgr = crate::direct_device_interceptor::DirectDeviceInterceptor::is_trusted_system_manager(&app_identity.exe_path, &binary_lower)
                || crate::direct_device_interceptor::DirectDeviceInterceptor::is_trusted_system_manager(&app_identity.exe_path, &client_bin_lower);

            let is_trusted_portal = app_identity.exe_path.starts_with("/usr/")
                && (binary_lower.starts_with("xdg-desktop-portal") || client_bin_lower.starts_with("xdg-desktop-portal"));

            let is_trusted_compositor = app_identity.exe_path.starts_with("/usr/")
                && (client_name_lower.contains("kwin") || client_name_lower.contains("plasmashell")
                    || app_name_prop_lower.contains("kwin") || app_name_prop_lower.contains("plasmashell")
                    || node_name_lower.contains("kwin"));

            if is_trusted_sys_mgr || is_trusted_portal || is_trusted_compositor {
                continue;
            }

                let mut app_id = app_identity.app_id.clone();
                let mut binary = app_identity.binary_name.clone();
                let mut app_name = app_identity.display_name.clone();

                if binary.is_empty() {
                    binary = props["application.process.binary"]
                        .as_str()
                        .or_else(|| client_meta.map(|m| m.binary.as_str()))
                        .unwrap_or("unknown")
                        .to_string();
                }

                if app_name.is_empty() {
                    app_name = props["application.name"]
                        .as_str()
                        .or_else(|| client_meta.map(|m| m.name.as_str()))
                        .unwrap_or(&binary)
                        .to_string();
                }

                if app_id.is_empty() || app_id == "unknown" {
                    app_id = client_meta
                        .map(|m| m.app_id.clone())
                        .filter(|id| !id.is_empty())
                        .unwrap_or_else(|| binary.clone());
                }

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

        streams
    }

    pub fn mute_stream_node(node_id: u32, mute: bool) -> Result<(), String> {
        let mute_json = format!("{{ mute: {} }}", mute);
        let mut cmd = Command::new("pw-cli");
        Self::configure_env(&mut cmd);
        let status = cmd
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
