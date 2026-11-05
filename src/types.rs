use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppPermissionRecord {
    #[serde(default)]
    pub app_id: String,
    pub display_name: String,
    pub exe_path: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub permissions: HashMap<SensorType, PermissionState>,
    #[serde(default)]
    pub last_used: HashMap<SensorType, SensorAccessMetadata>,
    pub updated_at_ist: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SensorType {
    Camera,
    Microphone,
    Location,
    ScreenCast,
    Clipboard,
    Storage,
}

impl fmt::Display for SensorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SensorType::Camera => write!(f, "Camera"),
            SensorType::Microphone => write!(f, "Microphone"),
            SensorType::Location => write!(f, "Location"),
            SensorType::ScreenCast => write!(f, "ScreenCast"),
            SensorType::Clipboard => write!(f, "Clipboard"),
            SensorType::Storage => write!(f, "Storage"),
        }
    }
}

impl SensorType {
    pub fn as_str(&self) -> &'static str {
        match self {
            SensorType::Camera => "camera",
            SensorType::Microphone => "microphone",
            SensorType::Location => "location",
            SensorType::ScreenCast => "screencast",
            SensorType::Clipboard => "clipboard",
            SensorType::Storage => "storage",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        Self::from_str_loose(s).unwrap_or(SensorType::Microphone)
    }

    pub fn icon(&self) -> &'static str {
        match self {
            SensorType::Camera => "📷",
            SensorType::Microphone => "🎙️",
            SensorType::Location => "📍",
            SensorType::ScreenCast => "🖥️",
            SensorType::Clipboard => "📋",
            SensorType::Storage => "📁",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().trim() {
            "camera" | "cam" | "video" => Some(SensorType::Camera),
            "microphone" | "mic" | "audio" => Some(SensorType::Microphone),
            "location" | "geo" | "gps" => Some(SensorType::Location),
            "screencast" | "screen" | "capture" => Some(SensorType::ScreenCast),
            "clipboard" | "clip" => Some(SensorType::Clipboard),
            "storage" | "store" | "disk" | "fs" | "file" => Some(SensorType::Storage),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SensorStatus {
    Enabled,
    Disabled,
}

impl SensorStatus {
    pub fn is_enabled(&self) -> bool {
        matches!(self, SensorStatus::Enabled)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SensorStatus::Enabled => "enabled",
            SensorStatus::Disabled => "disabled",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        if s.eq_ignore_ascii_case("disabled") || s.eq_ignore_ascii_case("off") {
            SensorStatus::Disabled
        } else {
            SensorStatus::Enabled
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum PermissionState {
    AllowAlways,
    WhileUsingApp,
    OneTime {
        token: String,
        granted_at: i64,
        expires_at: i64,
    },
    Denied,
    AskEveryTime,
}

impl PermissionState {
    pub fn is_allowed(&self, now: i64) -> bool {
        match self {
            PermissionState::AllowAlways => true,
            PermissionState::WhileUsingApp => true,
            PermissionState::OneTime { expires_at, .. } => now < *expires_at,
            PermissionState::Denied => false,
            PermissionState::AskEveryTime => false,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            PermissionState::AllowAlways => "Allow Always",
            PermissionState::WhileUsingApp => "While using the app",
            PermissionState::OneTime { .. } => "Only this time",
            PermissionState::Denied => "Don't allow",
            PermissionState::AskEveryTime => "Ask every time",
        }
    }

    pub fn is_one_time(&self) -> bool {
        matches!(self, PermissionState::OneTime { .. })
    }

    pub fn remaining_seconds(&self, now: i64) -> Option<i64> {
        match self {
            PermissionState::OneTime { expires_at, .. } => {
                let rem = expires_at - now;
                Some(if rem > 0 { rem } else { 0 })
            }
            _ => None,
        }
    }

    pub fn status_badge(&self, now: i64) -> String {
        match self {
            PermissionState::AllowAlways => "Allow Always (Permanent)".to_string(),
            PermissionState::WhileUsingApp => "While using the app (Foreground)".to_string(),
            PermissionState::OneTime { expires_at, .. } => {
                if now < *expires_at {
                    let rem = expires_at - now;
                    format!("Only this time (Active: {}s remaining)", rem)
                } else {
                    "Only this time (Expired)".to_string()
                }
            }
            PermissionState::Denied => "Don't allow (Denied)".to_string(),
            PermissionState::AskEveryTime => "Ask every time".to_string(),
        }
    }
}

/// Metadata tracking historical sensor access per app
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct SensorAccessMetadata {
    #[serde(default)]
    pub last_used_epoch: i64,
    #[serde(default)]
    pub last_used_ist: String,
    #[serde(default)]
    pub total_access_count: u64,
    #[serde(default)]
    pub total_duration_seconds: u64,
}

impl SensorAccessMetadata {
    pub fn relative_time_string(&self, now_epoch: i64) -> String {
        if self.last_used_epoch == 0 {
            return "Never used".to_string();
        }
        let diff = now_epoch - self.last_used_epoch;
        if diff < 0 {
            return "Just now".to_string();
        }
        if diff < 45 {
            "Just now".to_string()
        } else if diff < 60 {
            format!("{}s ago", diff)
        } else if diff < 3600 {
            format!("{}m ago", diff / 60)
        } else if diff < 86400 {
            format!("{}h ago", diff / 3600)
        } else {
            format!("{}d ago", diff / 86400)
        }
    }
}

/// Chronological record of a single sensor access session (Android Privacy Dashboard style)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensorUsageRecord {
    pub session_id: String,
    pub node_id: u32,
    pub app_id: String,
    pub display_name: String,
    pub binary: String,
    pub pid: u32,
    pub sensor: SensorType,
    pub started_at_epoch: i64,
    pub started_at_ist: String,
    pub ended_at_epoch: Option<i64>,
    pub ended_at_ist: Option<String>,
    pub duration_seconds: Option<u64>,
    pub active: bool,
    pub permission_mode: String,
}

impl SensorUsageRecord {
    pub fn formatted_duration(&self, now_epoch: i64) -> String {
        let dur = if let Some(d) = self.duration_seconds {
            d
        } else if self.active {
            (now_epoch - self.started_at_epoch).max(0) as u64
        } else {
            0
        };

        if dur < 60 {
            format!("{}s", dur)
        } else if dur < 3600 {
            format!("{}m {}s", dur / 60, dur % 60)
        } else {
            format!("{}h {}m", dur / 3600, (dur % 3600) / 60)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppIdentity {
    pub app_id: String,           // Primary Key / SSOT: Reverse-DNS or 'bin:/path'
    pub display_name: String,     // Cosmetic human-readable label: "Brave Browser"
    pub binary_name: String,      // Executable filename: "brave"
    pub exe_path: String,         // Canonical absolute realpath: "/usr/bin/brave"
    pub sha256: String,           // SHA-256 binary hash
    pub pid: u32,
    pub cmdline: String,
    pub is_fileless_or_unlinked: bool, // memfd: or (deleted)
    pub is_suspicious_location: bool,  // /tmp, /dev/shm, /var/tmp
}

impl AppIdentity {
    pub fn from_pid(pid: u32) -> Self {
        let raw_exe = std::fs::read_link(format!("/proc/{}/exe", pid))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        let comm = std::fs::read_to_string(format!("/proc/{}/comm", pid))
            .map(|c| c.trim().to_string())
            .unwrap_or_default();

        let is_fileless_or_unlinked = raw_exe.contains("(deleted)") || raw_exe.starts_with("memfd:");
        let is_suspicious_location = raw_exe.starts_with("/tmp/")
            || raw_exe.starts_with("/var/tmp/")
            || raw_exe.starts_with("/dev/shm/")
            || raw_exe.starts_with("/run/user/");

        let cmdline_vec = std::fs::read(format!("/proc/{}/cmdline", pid))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let cmdline = cmdline_vec.join(" ");
        let first_arg = cmdline_vec.first().cloned().unwrap_or_default();

        let (exe_path, binary_name) = if !raw_exe.is_empty() && raw_exe != "unknown" {
            let bin = Path::new(&raw_exe)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| if !comm.is_empty() { comm.clone() } else { format!("pid_{}", pid) });
            (raw_exe, bin)
        } else if !first_arg.is_empty() && (first_arg.starts_with("/usr/bin/") || first_arg.starts_with("/usr/lib/") || first_arg.starts_with("/bin/")) && Path::new(&first_arg).exists() {
            // Authentic capability-masked system binary (e.g. /usr/bin/kwin_wayland)
            let bin = Path::new(&first_arg)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| comm.clone());
            (first_arg, bin)
        } else if !comm.is_empty() {
            (format!("/usr/bin/{}", comm), comm.clone())
        } else {
            ("unknown".to_string(), format!("pid_{}", pid))
        };

        let app_id = if is_fileless_or_unlinked {
            format!("untrusted:memfd_pid_{}", pid)
        } else if is_suspicious_location {
            format!("untrusted:tmp_{}", binary_name)
        } else {
            resolve_app_id(pid, &exe_path, &binary_name)
        };

        let display_name = if is_fileless_or_unlinked {
            format!("⚠️ Fileless / Memory Binary (PID {})", pid)
        } else if is_suspicious_location {
            format!("⚠️ Suspicious Binary [{}] (PID {})", binary_name, pid)
        } else {
            format_display_name(&app_id, &binary_name)
        };

        Self {
            app_id,
            display_name,
            binary_name,
            exe_path,
            sha256: String::new(),
            pid,
            cmdline,
            is_fileless_or_unlinked,
            is_suspicious_location,
        }
    }

    /// Resolve an AppIdentity from a user query (either App ID, binary name, or exe path)
    pub fn from_query(query: &str) -> Self {
        let clean_query = query.trim();

        // 1. If query is an absolute path on filesystem (e.g. /usr/bin/python3.14 or /tmp/malware)
        if clean_query.starts_with('/') {
            let path = std::path::Path::new(clean_query);
            let binary_name = path
                .file_name()
                .map(|f| f.to_string_lossy().to_string())
                .unwrap_or_else(|| clean_query.to_string());
            let app_id = format!("bin:{}", clean_query);
            let display_name = format_display_name(&app_id, &binary_name);
            return Self {
                app_id,
                display_name,
                binary_name,
                exe_path: clean_query.to_string(),
                sha256: String::new(),
                pid: 0,
                cmdline: clean_query.to_string(),
                is_fileless_or_unlinked: false,
                is_suspicious_location: clean_query.starts_with("/tmp") || clean_query.starts_with("/dev/shm"),
            };
        }

        // 2. If query is already an explicit App ID (contains '.' or starts with 'bin:')
        if clean_query.contains('.') || clean_query.starts_with("bin:") {
            let app_id = clean_query.to_string();
            let binary_name = app_id
                .split('.')
                .last()
                .unwrap_or(&app_id)
                .to_lowercase();
            let display_name = format_display_name(&app_id, &binary_name);
            return Self {
                app_id,
                display_name,
                binary_name,
                exe_path: format!("/usr/bin/{}", clean_query),
                sha256: String::new(),
                pid: 0,
                cmdline: clean_query.to_string(),
                is_fileless_or_unlinked: false,
                is_suspicious_location: false,
            };
        }

        // 2. If query is an absolute path (starts with '/')
        if clean_query.starts_with('/') {
            let exe_path = clean_query.to_string();
            let binary_name = Path::new(&exe_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| clean_query.to_string());
            let app_id = resolve_app_id(0, &exe_path, &binary_name);
            let display_name = format_display_name(&app_id, &binary_name);
            let is_fileless_or_unlinked = exe_path.contains("(deleted)") || exe_path.starts_with("memfd:");
            let is_suspicious_location = exe_path.starts_with("/tmp/")
                || exe_path.starts_with("/var/tmp/")
                || exe_path.starts_with("/dev/shm/")
                || exe_path.starts_with("/run/user/");
            return Self {
                app_id,
                display_name,
                binary_name,
                exe_path,
                sha256: String::new(),
                pid: 0,
                cmdline: clean_query.to_string(),
                is_fileless_or_unlinked,
                is_suspicious_location,
            };
        }

        // 3. Loose binary name / executable lookup
        let app_id = resolve_app_id(0, &format!("/usr/bin/{}", clean_query), clean_query);
        let display_name = format_display_name(&app_id, clean_query);

        Self {
            app_id,
            display_name,
            binary_name: clean_query.to_string(),
            exe_path: format!("/usr/bin/{}", clean_query),
            sha256: String::new(),
            pid: 0,
            cmdline: clean_query.to_string(),
            is_fileless_or_unlinked: false,
            is_suspicious_location: false,
        }
    }
}

/// Resolves a canonical Android-style Application ID for Linux processes
pub fn resolve_app_id(pid: u32, exe_path: &str, binary: &str) -> String {
    // 1. Check Flatpak sandbox application ID
    if pid > 0 {
        let flatpak_info_path = format!("/proc/{}/root/.flatpak-info", pid);
        if let Ok(info) = std::fs::read_to_string(&flatpak_info_path) {
            for line in info.lines() {
                if let Some(app_name) = line.strip_prefix("name=") {
                    return app_name.trim().to_string();
                }
            }
        }
    }

    // Security boundary: Only map to well-known reverse-DNS App IDs if exe_path is in standard trusted locations
    // (/usr, /opt, /bin, or default system queries). Untrusted or temp paths (/tmp, /dev/shm, /var/tmp) must be isolated as 'bin:/path'!
    let is_trusted_location = exe_path.starts_with("/usr/")
        || exe_path.starts_with("/opt/")
        || exe_path.starts_with("/bin/")
        || exe_path == "unknown"
        || exe_path.is_empty();

    if is_trusted_location {
        // 2. Canonical well-known application Reverse-DNS mapping
        match binary.to_lowercase().as_str() {
            "brave" | "brave-browser" => return "com.brave.Browser".to_string(),
            "chrome" | "google-chrome" | "google-chrome-stable" => return "com.google.Chrome".to_string(),
            "chromium" => return "org.chromium.Chromium".to_string(),
            "firefox" | "firefox-bin" => return "org.mozilla.firefox".to_string(),
            "zen-bin" | "zen-browser" => return "app.zen_browser.zen".to_string(),
            "floorp" => return "one.ablaze.floorp".to_string(),
            "zoom" | "zoomwebviewhost" => return "us.zoom.Zoom".to_string(),
            "telegram-desktop" | "telegram" => return "org.telegram.desktop".to_string(),
            "discord" | "vesktop" => return "com.discordapp.Discord".to_string(),
            "obs" | "obs64" => return "com.obsproject.Studio".to_string(),
            "vlc" => return "org.videolan.VLC".to_string(),
            "cheese" => return "org.gnome.Cheese".to_string(),
            "kamoso" => return "org.kde.kamoso".to_string(),
            "pw-record" | "pw-cat" => return "org.freedesktop.pipewire.record".to_string(),
            "arecord" => return "org.alsa-project.arecord".to_string(),
            "ffmpeg" => return "org.ffmpeg.cli".to_string(),
            _ => {}
        }

        // 3. Check XDG Desktop file in /usr/share/applications
        let desktop_dirs = [
            "/usr/share/applications",
            "/var/lib/flatpak/exports/share/applications",
        ];

        for dir in &desktop_dirs {
            let candidate = format!("{}/{}.desktop", dir, binary);
            if Path::new(&candidate).exists() {
                return binary.to_string();
            }

            // Search for desktop files containing this binary
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let file_name = entry.file_name().to_string_lossy().to_string();
                    if file_name.ends_with(".desktop") && file_name.to_lowercase().contains(&binary.to_lowercase()) {
                        return file_name.trim_end_matches(".desktop").to_string();
                    }
                }
            }
        }
    }

    // 4. Fallback for native CLI / system binaries / isolated binaries: canonical path ID
    if !exe_path.is_empty() && exe_path != "unknown" {
        format!("bin:{}", exe_path)
    } else {
        format!("bin:/usr/bin/{}", binary)
    }
}

fn format_display_name(app_id: &str, binary: &str) -> String {
    // If App ID is well-known Reverse-DNS, map to pretty brand title
    match app_id {
        "com.brave.Browser" => "Brave Browser".to_string(),
        "com.google.Chrome" => "Google Chrome".to_string(),
        "org.chromium.Chromium" => "Chromium".to_string(),
        "org.mozilla.firefox" => "Firefox".to_string(),
        "app.zen_browser.zen" => "Zen Browser".to_string(),
        "one.ablaze.floorp" => "Floorp Browser".to_string(),
        "us.zoom.Zoom" => "Zoom".to_string(),
        "org.telegram.desktop" => "Telegram".to_string(),
        "com.discordapp.Discord" => "Discord".to_string(),
        "com.obsproject.Studio" => "OBS Studio".to_string(),
        "org.videolan.VLC" => "VLC Media Player".to_string(),
        "org.gnome.Cheese" => "Cheese Camera".to_string(),
        "org.kde.kamoso" => "Kamoso Camera".to_string(),
        "org.freedesktop.pipewire.record" => "PipeWire Audio Recorder".to_string(),
        "org.alsa-project.arecord" => "ALSA Audio Recorder".to_string(),
        "org.ffmpeg.cli" => "FFmpeg Recorder".to_string(),
        _ => {
            if let Some(clean_bin) = app_id.strip_prefix("bin:") {
                let name = Path::new(clean_bin)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| clean_bin.to_string());
                let mut c = name.chars();
                match c.next() {
                    None => String::new(),
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                }
            } else {
                let mut c = binary.chars();
                match c.next() {
                    None => app_id.to_string(),
                    Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessDecision {
    Allowed,
    OneTimeAllowed { token: String },
    Denied { reason: String },
    NeedsSensorEnablePrompt { sensor: SensorType, app: AppIdentity },
    NeedsAppPermissionPrompt { sensor: SensorType, app: AppIdentity },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveStreamInfo {
    pub stream_id: u64,
    pub node_id: u32,
    pub pid: u32,
    pub app_id: String,
    pub app_name: String,
    pub sensor: SensorType,
    pub media_class: String,
    pub started_at_ist: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SensorHardwareProfile {
    pub has_camera: bool,
    pub camera_count: usize,
    pub camera_model: String,
    pub camera_devices: Vec<String>,
    pub has_microphone: bool,
    pub mic_count: usize,
    pub mic_model: String,
    pub mic_devices: Vec<String>,
    pub has_location: bool,
    pub location_provider: String,
    pub has_screencast: bool,
    pub screencast_backend: String,
    pub has_clipboard: bool,
    pub has_storage: bool,
    pub storage_backend: String,
    pub display_server: String,
    pub active_user: String,
}

impl Default for SensorHardwareProfile {
    fn default() -> Self {
        Self {
            has_camera: false,
            camera_count: 0,
            camera_model: "No Camera Detected".to_string(),
            camera_devices: Vec::new(),
            has_microphone: false,
            mic_count: 0,
            mic_model: "No Microphone Detected".to_string(),
            mic_devices: Vec::new(),
            has_location: false,
            location_provider: "None".to_string(),
            has_screencast: false,
            screencast_backend: "None".to_string(),
            has_clipboard: true,
            has_storage: true,
            storage_backend: "Kernel Inotify & Dotfile Vaults".to_string(),
            display_server: "Unknown".to_string(),
            active_user: "root".to_string(),
        }
    }
}
