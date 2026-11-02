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

    pub fn discover_alsa_capture_devices() -> Vec<String> {
        let mut devices = Vec::new();
        if let Ok(entries) = fs::read_dir("/dev/snd") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                // Audio capture PCM nodes always end with 'c' (e.g. pcmC2D0c, pcmC3D0c)
                if name.starts_with("pcm") && name.ends_with('c') {
                    devices.push(format!("/dev/snd/{}", name));
                }
            }
        }
        devices.sort();
        devices
    }

    /// Enforces global ALSA configuration redirection so apps attempting raw 'hw:' access are routed to PipeWire
    pub fn enforce_alsa_bypass_protection() {
        if let Ok(home) = std::env::var("HOME") {
            let asound_path = std::path::PathBuf::from(home).join(".asoundrc");
            let config_content = "# DGPL Permission Manager: Anti-Bypass ALSA Redirection\n\
                pcm.hw {\n    type pipewire\n}\n\
                pcm.plughw {\n    type pipewire\n}\n";

            let should_write = if asound_path.exists() {
                fs::read_to_string(&asound_path)
                    .map(|c| !c.contains("pcm.hw"))
                    .unwrap_or(true)
            } else {
                true
            };

            if should_write {
                let _ = fs::write(&asound_path, config_content);
            }
        }
    }

    // --- Microphone Control ---

    pub fn set_microphone_state(enabled: bool) -> Result<(), String> {
        let user = std::env::var("USER").unwrap_or_else(|_| "vikas".to_string());

        // 1. Hardware ALSA capture device node ACL protection
        // When microphone is disabled, revoke user read/write access to raw ALSA capture nodes
        let alsa_nodes = Self::discover_alsa_capture_devices();
        for node in &alsa_nodes {
            let acl_arg = if enabled {
                format!("u:{}:rw", user)
            } else {
                format!("u:{}:---", user)
            };
            let _ = Command::new("setfacl")
                .args(["-m", &acl_arg, node])
                .status();
        }

        // 2. Enforce ALSA redirection in user space
        Self::enforce_alsa_bypass_protection();

        // 3. PipeWire / WirePlumber software source mute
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
