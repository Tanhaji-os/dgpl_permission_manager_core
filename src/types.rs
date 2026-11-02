use std::fmt;
use std::path::Path;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SensorType {
    Camera,
    Microphone,
    Location,
    ScreenCast,
}

impl fmt::Display for SensorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SensorType::Camera => write!(f, "Camera"),
            SensorType::Microphone => write!(f, "Microphone"),
            SensorType::Location => write!(f, "Location"),
            SensorType::ScreenCast => write!(f, "ScreenCast"),
        }
    }
}

impl SensorType {
    pub fn icon(&self) -> &'static str {
        match self {
            SensorType::Camera => "📷",
            SensorType::Microphone => "🎙️",
            SensorType::Location => "📍",
            SensorType::ScreenCast => "🖥️",
        }
    }

    pub fn from_str_loose(s: &str) -> Option<Self> {
        match s.to_lowercase().trim() {
            "camera" | "cam" | "video" => Some(SensorType::Camera),
            "microphone" | "mic" | "audio" => Some(SensorType::Microphone),
            "location" | "geo" | "gps" => Some(SensorType::Location),
            "screencast" | "screen" | "capture" => Some(SensorType::ScreenCast),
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppIdentity {
    pub binary_name: String,
    pub exe_path: String,
    pub sha256: String,
    pub pid: u32,
    pub cmdline: String,
    pub display_name: String,
}

impl AppIdentity {
    pub fn from_pid(pid: u32) -> Self {
        let exe_path = std::fs::read_link(format!("/proc/{}/exe", pid))
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|_| "unknown".to_string());

        let binary_name = Path::new(&exe_path)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| {
                std::fs::read_to_string(format!("/proc/{}/comm", pid))
                    .map(|c| c.trim().to_string())
                    .unwrap_or_else(|_| format!("pid_{}", pid))
            });

        let cmdline = std::fs::read(format!("/proc/{}/cmdline", pid))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();

        let display_name = format_display_name(&binary_name);

        Self {
            binary_name,
            exe_path,
            sha256: String::new(),
            pid,
            cmdline,
            display_name,
        }
    }
}

fn format_display_name(binary: &str) -> String {
    match binary.to_lowercase().as_str() {
        "brave" | "brave-browser" => "Brave Browser".to_string(),
        "chrome" | "google-chrome" | "google-chrome-stable" => "Google Chrome".to_string(),
        "chromium" => "Chromium".to_string(),
        "firefox" | "firefox-bin" => "Firefox".to_string(),
        "zen-bin" | "zen-browser" => "Zen Browser".to_string(),
        "floorp" => "Floorp Browser".to_string(),
        "zoom" | "zoomwebviewhost" => "Zoom".to_string(),
        "telegram-desktop" | "telegram" => "Telegram".to_string(),
        "discord" | "vesktop" => "Discord".to_string(),
        "obs" | "obs64" => "OBS Studio".to_string(),
        "vlc" => "VLC Media Player".to_string(),
        "cheese" => "Cheese Camera".to_string(),
        "kamoso" => "Kamoso Camera".to_string(),
        "pw-record" | "pw-cat" => "PipeWire Audio Recorder".to_string(),
        "arecord" => "ALSA Audio Recorder".to_string(),
        "ffmpeg" => "FFmpeg Recorder".to_string(),
        _ => {
            let mut c = binary.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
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
    pub app_name: String,
    pub sensor: SensorType,
    pub media_class: String,
    pub started_at_ist: String,
}
