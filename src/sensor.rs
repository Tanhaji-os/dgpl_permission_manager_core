use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use crate::types::{SensorStatus, SensorType};

pub struct SensorHardwareController;

impl SensorHardwareController {
    // --- Camera Control ---

    pub fn set_camera_state(enabled: bool) -> Result<(), String> {
        let video_nodes = Self::discover_video_devices();
        let user = std::env::var("USER").unwrap_or_else(|_| "vikas".to_string());

        for node in &video_nodes {
            if enabled {
                // Restore user read/write ACL
                let _ = Command::new("setfacl")
                    .args(["-m", &format!("u:{}:rw", user), node])
                    .status();
            } else {
                // Strip user read/write ACL
                let _ = Command::new("setfacl")
                    .args(["-m", &format!("u:{}:---", user), node])
                    .status();
            }
        }

        Ok(())
    }

    pub fn is_camera_hardware_open() -> bool {
        // Inspect if any process has /dev/video* open via /proc/*/fd
        if let Ok(entries) = fs::read_dir("/dev") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("video") {
                    let path = entry.path();
                    let path_str = path.to_string_lossy();
                    // Check fuser
                    if let Ok(output) = Command::new("fuser").arg(path_str.as_ref()).output() {
                        if !output.stdout.is_empty() {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    pub fn discover_video_devices() -> Vec<String> {
        let mut devices = Vec::new();
        if let Ok(entries) = fs::read_dir("/dev") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("video") {
                    devices.push(format!("/dev/{}", name));
                }
            }
        }
        devices.sort();
        devices
    }

    // --- Microphone Control ---

    pub fn set_microphone_state(enabled: bool) -> Result<(), String> {
        let mute_val = if enabled { "0" } else { "1" };
        let status = Command::new("wpctl")
            .args(["set-mute", "@DEFAULT_AUDIO_SOURCE@", mute_val])
            .status();

        match status {
            Ok(s) if s.success() => Ok(()),
            _ => {
                // Fallback to amixer if wpctl fails
                let amixer_val = if enabled { "cap" } else { "nocap" };
                let _ = Command::new("amixer")
                    .args(["set", "Capture", amixer_val])
                    .status();
                Ok(())
            }
        }
    }

    pub fn is_microphone_muted() -> bool {
        if let Ok(output) = Command::new("wpctl").args(["get-volume", "@DEFAULT_AUDIO_SOURCE@"]).output() {
            let out_str = String::from_utf8_lossy(&output.stdout);
            return out_str.contains("[MUTED]");
        }
        false
    }

    // --- Location Control ---

    pub fn set_location_state(_enabled: bool) -> Result<(), String> {
        // Location is primarily gated via our GeoClue Agent D-Bus service.
        // We can also stop or start the user geoclue tracking agent if needed.
        Ok(())
    }

    // --- Summary Query ---

    pub fn query_all_states() -> HashMap<SensorType, SensorStatus> {
        let mut map = HashMap::new();

        // Mic status from wpctl
        let mic_muted = Self::is_microphone_muted();
        map.insert(
            SensorType::Microphone,
            if mic_muted { SensorStatus::Disabled } else { SensorStatus::Enabled },
        );

        // Camera status from ACL check on /dev/video0 if present
        let cam_enabled = if Path::new("/dev/video0").exists() {
            // Check if user has read access
            match fs::File::open("/dev/video0") {
                Ok(_) => SensorStatus::Enabled,
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => SensorStatus::Disabled,
                Err(_) => SensorStatus::Enabled,
            }
        } else {
            SensorStatus::Enabled
        };
        map.insert(SensorType::Camera, cam_enabled);

        // Defaults for location & screen
        map.insert(SensorType::Location, SensorStatus::Enabled);
        map.insert(SensorType::ScreenCast, SensorStatus::Enabled);

        map
    }
}
