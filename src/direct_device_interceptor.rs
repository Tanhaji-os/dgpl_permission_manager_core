use std::fs;
use crate::types::SensorType;

pub const SYSTEM_MANAGERS: &[&str] = &[
    "pipewire",
    "wireplumber",
    "pipewire-pulse",
    "pipewire-media-session",
    "systemd",
    "systemd-udevd",
    "udevd",
    "dgpl-perm",
    "v4l2-ctl",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectDeviceAccess {
    pub pid: u32,
    pub device_path: String,
    pub sensor: SensorType,
    pub process_name: String,
}

pub struct DirectDeviceInterceptor;

impl DirectDeviceInterceptor {
    /// Scans /proc/*/fd in near real-time for direct hardware opens of /dev/video* and /dev/snd/pcm*c
    pub fn scan_direct_device_accesses() -> Vec<DirectDeviceAccess> {
        let mut results = Vec::new();
        let my_pid = std::process::id();

        let entries = match fs::read_dir("/proc") {
            Ok(e) => e,
            Err(_) => return results,
        };

        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let pid_str = file_name.to_string_lossy();
            let pid: u32 = match pid_str.parse() {
                Ok(p) => p,
                Err(_) => continue,
            };

            // Exclude our own daemon process
            if pid == my_pid {
                continue;
            }

            let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
                .unwrap_or_default()
                .trim()
                .to_string();

            if SYSTEM_MANAGERS.contains(&comm.as_str()) {
                continue;
            }

            let fd_dir = format!("/proc/{}/fd", pid);
            if let Ok(fds) = fs::read_dir(&fd_dir) {
                for fd in fds.flatten() {
                    if let Ok(link) = fs::read_link(fd.path()) {
                        let path_str = link.to_string_lossy();
                        if path_str.starts_with("/dev/video") {
                            results.push(DirectDeviceAccess {
                                pid,
                                device_path: path_str.to_string(),
                                sensor: SensorType::Camera,
                                process_name: comm.clone(),
                            });
                            break;
                        } else if path_str.starts_with("/dev/snd/pcm") && path_str.ends_with('c') {
                            results.push(DirectDeviceAccess {
                                pid,
                                device_path: path_str.to_string(),
                                sensor: SensorType::Microphone,
                                process_name: comm.clone(),
                            });
                            break;
                        }
                    }
                }
            }
        }

        results
    }

    /// Freezes the process with SIGSTOP immediately so it cannot capture video frames or audio buffers
    pub fn freeze_pid(pid: u32) {
        unsafe {
            libc::kill(pid as i32, libc::SIGSTOP);
        }
    }

    /// Resumes the process with SIGCONT once permission is granted by the user
    pub fn unfreeze_pid(pid: u32) {
        unsafe {
            libc::kill(pid as i32, libc::SIGCONT);
        }
    }

    /// Terminates the process with SIGTERM if permission was denied by the user
    pub fn terminate_pid(pid: u32) {
        unsafe {
            libc::kill(pid as i32, libc::SIGTERM);
        }
    }
}
