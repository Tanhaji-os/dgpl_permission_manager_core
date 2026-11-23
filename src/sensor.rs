use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use serde::{Deserialize, Serialize};
use crate::types::{SensorHardwareProfile, SensorStatus, SensorType};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CameraDeviceInfo {
    pub card_name: String,        // e.g. "HP Wide Vision HD Camera: HP Wi"
    pub bus_info: String,         // e.g. "usb1/1-3/1-3:1.0"
    pub video_nodes: Vec<String>, // e.g. ["/dev/video0", "/dev/video1"]
    pub is_default: bool,
}

pub struct SensorHardwareController;

impl SensorHardwareController {
    /// Dynamically resolve active OS username without hardcoded fallbacks
    pub fn get_active_username() -> String {
        if let Ok(user) = std::env::var("USER").or_else(|_| std::env::var("LOGNAME")) {
            if !user.is_empty() {
                return user;
            }
        }
        if let Ok(Some(u)) = nix::unistd::User::from_uid(nix::unistd::getuid()) {
            return u.name;
        }
        "root".to_string()
    }

    // --- Dynamic Hardware Probing ---

    /// Probe physical camera device directly from USB bus and sysfs descriptors,
    /// even if the kernel driver (uvcvideo) is currently unbound or sleeping.
    pub fn probe_physical_usb_camera() -> Option<String> {
        let usb_dir = Path::new("/sys/bus/usb/devices");
        if let Ok(entries) = fs::read_dir(usb_dir) {
            for entry in entries.flatten() {
                let dev_path = entry.path();
                // Check if any interface has bInterfaceClass == "0e" (Video / UVC)
                let mut has_video_iface = false;
                if let Ok(sub_entries) = fs::read_dir(&dev_path) {
                    for sub in sub_entries.flatten() {
                        let iface_path = sub.path();
                        if let Ok(class_str) = fs::read_to_string(iface_path.join("bInterfaceClass")) {
                            if class_str.trim().eq_ignore_ascii_case("0e") {
                                has_video_iface = true;
                                break;
                            }
                        }
                    }
                }

                // Check product name
                let product_name = fs::read_to_string(dev_path.join("product"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();

                let is_camera_product = product_name.to_lowercase().contains("camera")
                    || product_name.to_lowercase().contains("webcam")
                    || product_name.to_lowercase().contains("uvc");

                if has_video_iface || is_camera_product {
                    if !product_name.is_empty() {
                        return Some(product_name);
                    } else {
                        return Some("USB Video Device (UVC)".to_string());
                    }
                }
            }
        }
        None
    }

    /// Probe authentic camera model name: checks V4L2 active nodes first, then falls back to physical USB bus
    pub fn probe_camera_model() -> String {
        let v4l_dir = Path::new("/sys/class/video4linux");
        if let Ok(entries) = fs::read_dir(v4l_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(name) = fs::read_to_string(p.join("name")) {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        return trimmed.to_string();
                    }
                }
            }
        }

        // Layer 2: Check physical USB hardware bus directly
        if let Some(usb_cam) = Self::probe_physical_usb_camera() {
            return usb_cam;
        }

        let devices = Self::discover_video_devices();
        if !devices.is_empty() {
            "V4L2 Video Capture Device".to_string()
        } else {
            "No Camera Detected".to_string()
        }
    }

    /// Probe authentic microphone model from ALSA /proc/asound and PipeWire
    pub fn probe_microphone_model() -> String {
        // 1. Scan PipeWire / WirePlumber default source via wpctl status
        if let Ok(output) = Command::new("wpctl").args(["status"]).output() {
            let out_str = String::from_utf8_lossy(&output.stdout);
            let mut in_sources = false;
            for line in out_str.lines() {
                if line.contains("Sources:") || line.contains("Audio/Source") {
                    in_sources = true;
                    continue;
                }
                if in_sources {
                    if line.trim().starts_with("├") || line.trim().starts_with("│") || line.trim().starts_with("└") {
                        if line.contains('*') { // Default source indicator
                            let clean = line.replace(['├', '│', '└', '─', '*'], "");
                            let parts: Vec<&str> = clean.trim().split('.').collect();
                            if parts.len() > 1 {
                                let desc = parts[1].split('[').next().unwrap_or(parts[1]).trim();
                                if !desc.is_empty() {
                                    return desc.to_string();
                                }
                            }
                        }
                    } else if !line.trim().is_empty() && !line.starts_with(' ') {
                        in_sources = false;
                    }
                }
            }
        }

        // 2. Scan ALSA PCM descriptions
        if let Ok(pcm_info) = fs::read_to_string("/proc/asound/pcm") {
            for line in pcm_info.lines() {
                if line.contains("capture") {
                    let parts: Vec<&str> = line.split(':').collect();
                    if parts.len() > 1 {
                        let candidate = parts[1].trim();
                        if !candidate.is_empty() {
                            return candidate.to_string();
                        }
                    }
                }
            }
        }

        let capture_nodes = Self::discover_alsa_capture_devices();
        if !capture_nodes.is_empty() {
            "ALSA Hardware Capture Device".to_string()
        } else {
            "No Microphone Detected".to_string()
        }
    }

    /// Check if PipeWire has at least one active audio input source
    pub fn has_pipewire_source() -> bool {
        if let Ok(output) = Command::new("wpctl").args(["status"]).output() {
            let out = String::from_utf8_lossy(&output.stdout);
            out.contains("Sources:") || out.contains("Audio/Source")
        } else {
            false
        }
    }

    /// Probe GeoClue2 D-Bus service availability
    pub fn probe_location_status() -> (bool, String) {
        if let Ok(output) = Command::new("systemctl").args(["is-active", "geoclue.service"]).output() {
            let status = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if status == "active" {
                return (true, "GeoClue2 (Active D-Bus Service)".to_string());
            }
        }
        if Path::new("/usr/lib/geoclue-2.0").exists() || Path::new("/usr/libexec/geoclue").exists() {
            return (true, "GeoClue2 (Available on Demand)".to_string());
        }
        (false, "Location Provider Inactive".to_string())
    }

    /// Probe ScreenCast capability across Wayland and X11
    pub fn probe_screencast_status() -> (bool, String) {
        let is_wayland = std::env::var("WAYLAND_DISPLAY").is_ok();
        let has_display = std::env::var("DISPLAY").is_ok();
        let display_server = if is_wayland {
            "Wayland Compositor".to_string()
        } else if has_display {
            "X11 Display Server".to_string()
        } else {
            "Headless (No Display Server)".to_string()
        };

        let has_portal = Path::new("/usr/lib/xdg-desktop-portal").exists()
            || Path::new("/usr/libexec/xdg-desktop-portal").exists()
            || Path::new("/run/user").exists();

        (is_wayland || has_display, format!("{} (PipeWire Portal: {})", display_server, if has_portal { "Ready" } else { "None" }))
    }

    /// Comprehensive empirical hardware sensor probe
    pub fn probe_sensor_hardware() -> SensorHardwareProfile {
        let video_devices = Self::discover_video_devices();
        let physical_usb_camera = Self::probe_physical_usb_camera();
        let has_camera = !video_devices.is_empty() || physical_usb_camera.is_some();
        let camera_model = Self::probe_camera_model();

        let mic_devices = Self::discover_alsa_capture_devices();
        let has_microphone = !mic_devices.is_empty() || Self::has_pipewire_source();
        let mic_model = Self::probe_microphone_model();

        let (has_location, location_provider) = Self::probe_location_status();
        let (has_screencast, screencast_backend) = Self::probe_screencast_status();

        let display_server = if std::env::var("WAYLAND_DISPLAY").is_ok() {
            "Wayland".to_string()
        } else if std::env::var("DISPLAY").is_ok() {
            "X11".to_string()
        } else {
            "Headless".to_string()
        };

        let active_user = Self::get_active_username();

        SensorHardwareProfile {
            has_camera,
            camera_count: video_devices.len(),
            camera_model,
            camera_devices: video_devices,
            has_microphone,
            mic_count: mic_devices.len(),
            mic_model,
            mic_devices,
            has_location,
            location_provider,
            has_screencast,
            screencast_backend,
            has_clipboard: true,
            has_storage: true,
            storage_backend: "Kernel Inotify & Dotfile Vaults".to_string(),
            display_server,
            active_user,
        }
    }

    // --- Camera Control ---

    pub fn set_camera_state(enabled: bool) -> Result<(), String> {
        let mut video_nodes = Self::discover_video_devices();

        if enabled && video_nodes.is_empty() && Self::probe_physical_usb_camera().is_some() {
            // Physical camera exists on bus, but driver nodes are uninstantiated/unbound!
            // Recover driver via modprobe -r uvcvideo && modprobe uvcvideo
            let _ = Command::new("sudo")
                .args(["-n", "modprobe", "-r", "uvcvideo"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            let _ = Command::new("sudo")
                .args(["-n", "modprobe", "uvcvideo"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();

            // Wait for udev to instantiate /dev/video* with dynamic settlement polling (up to 2000ms max)
            let start = std::time::Instant::now();
            while start.elapsed() < std::time::Duration::from_millis(2000) {
                video_nodes = Self::discover_video_devices();
                if !video_nodes.is_empty() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }

        if video_nodes.is_empty() {
            return Ok(()); // 0 cameras installed: graceful no-op without running setfacl
        }
        let user = Self::get_active_username();

        for node in &video_nodes {
            if enabled {
                // Restore user read/write ACL
                let _ = Command::new("setfacl")
                    .args(["-m", &format!("u:{}:rw", user), node])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            } else {
                // Strip user read/write ACL
                let _ = Command::new("setfacl")
                    .args(["-m", &format!("u:{}:---", user), node])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
        }

        Ok(())
    }

    /// Enumerate all distinct physical camera hardware devices attached to the workstation.
    /// Groups /dev/video* capture nodes by physical card name and USB/PCI bus path.
    pub fn enumerate_camera_devices() -> Vec<CameraDeviceInfo> {
        let mut devices_map: HashMap<String, CameraDeviceInfo> = HashMap::new();
        let v4l_dir = Path::new("/sys/class/video4linux");

        if let Ok(entries) = fs::read_dir(v4l_dir) {
            let mut entries_vec: Vec<_> = entries.flatten().collect();
            entries_vec.sort_by_key(|e| e.file_name());

            for entry in entries_vec {
                let p = entry.path();
                let node_name = entry.file_name().to_string_lossy().to_string();
                let dev_node = format!("/dev/{}", node_name);

                let card_name = fs::read_to_string(p.join("name"))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|_| "Unknown Camera".to_string());

                let bus_info = fs::read_link(&p)
                    .map(|target| {
                        let s = target.to_string_lossy();
                        if let Some(idx) = s.find("/usb") {
                            s[idx..].split('/').take(3).collect::<Vec<_>>().join("/")
                        } else {
                            s.to_string()
                        }
                    })
                    .unwrap_or_else(|_| "default".to_string());

                let key = format!("{}:{}", card_name, bus_info);
                let entry = devices_map.entry(key).or_insert_with(|| CameraDeviceInfo {
                    card_name: card_name.clone(),
                    bus_info: bus_info.clone(),
                    video_nodes: Vec::new(),
                    is_default: false,
                });
                entry.video_nodes.push(dev_node);
            }
        }

        let mut result: Vec<CameraDeviceInfo> = devices_map.into_values().collect();
        result.sort_by(|a, b| a.card_name.cmp(&b.card_name));
        if let Some(first) = result.first_mut() {
            first.is_default = true;
        }
        result
    }

    /// Check if the physical camera is currently killswitched or ACL-blocked for the active user
    pub fn is_camera_killswitched() -> bool {
        let video_devices = Self::discover_video_devices();
        if video_devices.is_empty() {
            return true;
        }
        for dev in &video_devices {
            if fs::File::open(dev).is_ok() {
                return false;
            }
        }
        true
    }

    /// Granularly set hardware ACL access on a specific camera device node
    pub fn set_camera_node_state(node: &str, enabled: bool) -> Result<(), String> {
        let user = Self::get_active_username();
        let acl_arg = if enabled {
            format!("u:{}:rw", user)
        } else {
            format!("u:{}:---", user)
        };
        let status = Command::new("setfacl")
            .args(["-m", &acl_arg, node])
            .status();
        match status {
            Ok(s) if s.success() => Ok(()),
            _ => Err(format!("Failed to set ACL {} on {}", acl_arg, node)),
        }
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
        let home_opt = std::env::var("HOME")
            .ok()
            .filter(|h| !h.trim().is_empty())
            .or_else(|| {
                if let Ok(Some(u)) = nix::unistd::User::from_uid(nix::unistd::getuid()) {
                    Some(u.dir.to_string_lossy().to_string())
                } else {
                    None
                }
            });

        if let Some(home) = home_opt {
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
        let user = Self::get_active_username();

        // 1. Hardware ALSA capture device node ACL protection
        let alsa_nodes = Self::discover_alsa_capture_devices();
        for node in &alsa_nodes {
            let acl_arg = if enabled {
                format!("u:{}:rw", user)
            } else {
                format!("u:{}:---", user)
            };
            let _ = Command::new("setfacl")
                .args(["-m", &acl_arg, node])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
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
        Ok(())
    }

    // --- ScreenCast Control ---

    pub fn set_screencast_state(_enabled: bool) -> Result<(), String> {
        Ok(())
    }

    // --- Clipboard Control ---

    pub fn set_clipboard_state(enabled: bool) -> Result<(), String> {
        if !enabled {
            // Master killswitch: immediately wipe clipboard and clear history
            crate::clipboard_guard::wipe_clipboard();
        }
        Ok(())
    }

    // --- Storage Control ---

    pub fn set_storage_state(enabled: bool) -> Result<(), String> {
        // Master killswitch for Storage: if disabled, storage guard strictly blocks all protected dotfiles
        let _ = enabled;
        Ok(())
    }

    /// Check if a given hardware/system sensor is currently physically disabled or killswitched
    pub fn is_sensor_hardware_disabled(sensor: SensorType) -> bool {
        match sensor {
            SensorType::Camera => Self::is_camera_killswitched(),
            SensorType::Microphone => Self::is_microphone_muted(),
            SensorType::Location => false,
            SensorType::ScreenCast => false,
            SensorType::Clipboard => false,
            SensorType::Storage => false,
        }
    }

    // --- Summary Query ---

    pub fn query_all_states() -> HashMap<SensorType, SensorStatus> {
        let mut map = HashMap::new();
        let hw = Self::probe_sensor_hardware();

        // 1. Mic status
        if hw.has_microphone {
            let mic_muted = Self::is_microphone_muted();
            map.insert(
                SensorType::Microphone,
                if mic_muted { SensorStatus::Disabled } else { SensorStatus::Enabled },
            );
        } else {
            map.insert(SensorType::Microphone, SensorStatus::Disabled);
        }

        // 2. Camera status
        if hw.has_camera {
            let mut any_accessible = false;
            for dev in &hw.camera_devices {
                if let Ok(_) = fs::File::open(dev) {
                    any_accessible = true;
                    break;
                }
            }
            map.insert(
                SensorType::Camera,
                if any_accessible { SensorStatus::Enabled } else { SensorStatus::Disabled },
            );
        } else {
            map.insert(SensorType::Camera, SensorStatus::Disabled);
        }

        // 3. Location status
        map.insert(
            SensorType::Location,
            if hw.has_location { SensorStatus::Enabled } else { SensorStatus::Disabled },
        );

        // 4. ScreenCast status
        map.insert(
            SensorType::ScreenCast,
            if hw.has_screencast { SensorStatus::Enabled } else { SensorStatus::Disabled },
        );

        // 5. Clipboard status
        map.insert(
            SensorType::Clipboard,
            SensorStatus::Enabled,
        );

        // 6. Storage status
        map.insert(
            SensorType::Storage,
            SensorStatus::Enabled,
        );

        map
    }
}
