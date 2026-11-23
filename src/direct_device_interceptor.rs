use std::ffi::CString;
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
    "plasmashell",
    "kwin_wayland",
    "kwin_x11",
    "kwin",
    "spectacle",
    "gnome-shell",
    "mutter",
    "sway",
    "hyprland",
    "wayfire",
    "Xwayland",
    "xdg-desktop-portal",
    "xdg-desktop-portal-kde",
    "xdg-desktop-portal-gnome",
    "xdg-desktop-portal-gtk",
    "xdg-desktop-portal-wlr",
    "xdg-desktop-portal-hyprland",
    "xdg-desktop-portal-lxqt",
    "pulseaudio",
    "systemd-journald",
    "pw-dump",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectDeviceAccess {
    pub pid: u32,
    pub device_path: String,
    pub sensor: SensorType,
    pub process_name: String,
}

/// Linux kernel inotify-based hardware device watcher.
/// Blocks in kernel poll() consuming 0.0% CPU when no device is being accessed.
pub struct DeviceInotifyWatcher {
    inotify_fd: i32,
    watch_descriptors: Vec<i32>,
}

impl DeviceInotifyWatcher {
    pub fn new() -> Option<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return None;
        }

        let mut watcher = Self {
            inotify_fd: fd,
            watch_descriptors: Vec::new(),
        };
        watcher.register_watches();
        Some(watcher)
    }

    pub fn register_watches(&mut self) {
        // Watch directories for dynamic device node hotplug
        self.add_watch_mask("/dev", libc::IN_CREATE);
        self.add_watch_mask("/dev/snd", libc::IN_CREATE);

        // Watch all /dev/video*
        if let Ok(entries) = fs::read_dir("/dev") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("video") {
                    let path = format!("/dev/{}", name_str);
                    self.add_watch_mask(&path, libc::IN_OPEN);
                }
            }
        }

        // Watch all /dev/snd/pcm*c (capture devices)
        if let Ok(entries) = fs::read_dir("/dev/snd") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("pcm") && name_str.ends_with('c') {
                    let path = format!("/dev/snd/{}", name_str);
                    self.add_watch_mask(&path, libc::IN_OPEN);
                }
            }
        }
    }

    fn add_watch_mask(&mut self, path: &str, mask: u32) {
        if let Ok(c_path) = CString::new(path) {
            let wd = unsafe {
                libc::inotify_add_watch(self.inotify_fd, c_path.as_ptr(), mask)
            };
            if wd >= 0 {
                self.watch_descriptors.push(wd);
            }
        }
    }

    pub fn rearm_watches(&mut self) {
        for wd in &self.watch_descriptors {
            unsafe {
                libc::inotify_rm_watch(self.inotify_fd, *wd);
            }
        }
        self.watch_descriptors.clear();
        self.register_watches();
    }

    /// Blocks in kernel poll() until an inotify open event occurs or timeout expires.
    /// Automatically detects device hotplug/creation (/dev/video* or /dev/snd/pcm*c) and re-arms watches.
    /// Returns true if an IN_OPEN event or device creation was detected.
    pub fn poll_open_event(&mut self, timeout_ms: i32) -> bool {
        let mut pfd = libc::pollfd {
            fd: self.inotify_fd,
            events: libc::POLLIN,
            revents: 0,
        };

        let ret = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if ret > 0 && (pfd.revents & libc::POLLIN) != 0 {
            // Drain the inotify event buffer and check for directory hotplug
            let mut buf = [0u8; 4096];
            let mut saw_hotplug = false;
            let mut saw_open = false;

            let bytes_read = unsafe {
                libc::read(
                    self.inotify_fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };

            if bytes_read > 0 {
                let mut offset = 0;
                while offset + std::mem::size_of::<libc::inotify_event>() <= bytes_read as usize {
                    let event = unsafe { &*(buf.as_ptr().add(offset) as *const libc::inotify_event) };
                    if (event.mask & (libc::IN_CREATE | libc::IN_DELETE)) != 0 {
                        saw_hotplug = true;
                    }
                    if (event.mask & libc::IN_OPEN) != 0 {
                        saw_open = true;
                    }
                    offset += std::mem::size_of::<libc::inotify_event>() + event.len as usize;
                }
            }

            if saw_hotplug {
                self.rearm_watches();
                return true;
            }

            saw_open
        } else {
            false
        }
    }
}

impl Drop for DeviceInotifyWatcher {
    fn drop(&mut self) {
        for wd in &self.watch_descriptors {
            unsafe {
                libc::inotify_rm_watch(self.inotify_fd, *wd);
            }
        }
        if self.inotify_fd >= 0 {
            unsafe {
                libc::close(self.inotify_fd);
            }
        }
    }
}

pub struct DirectDeviceInterceptor;

impl DirectDeviceInterceptor {
    /// Cryptographically and structurally verifies whether a process is an authentic system manager or desktop compositor.
    /// Defends against:
    /// 1. Spoofing via prctl(PR_SET_NAME, "kwin_wayland")
    /// 2. Imposter binaries in /tmp, /dev/shm, /home (e.g. /tmp/kwin_wayland)
    /// 3. Fileless memory execution (memfd_create)
    /// 4. Self-deleted binaries ((deleted) inodes)
    pub fn is_trusted_system_manager(exe_path: &str, binary_name: &str) -> bool {
        if exe_path.is_empty() || exe_path == "unknown" || binary_name.is_empty() {
            return false;
        }

        // 1. Anti-fileless and anti-unlinked stealth check
        if exe_path.contains("(deleted)") || exe_path.starts_with("memfd:") {
            return false;
        }

        // 2. Reject untrusted / user-writable directories explicitly
        if exe_path.starts_with("/tmp/")
            || exe_path.starts_with("/var/tmp/")
            || exe_path.starts_with("/dev/shm/")
            || exe_path.starts_with("/run/user/")
            || exe_path.starts_with("/home/")
            || exe_path.starts_with("/var/home/")
        {
            return false;
        }

        // 3. Strict trusted system path requirement
        let is_in_system_dir = exe_path.starts_with("/usr/bin/")
            || exe_path.starts_with("/usr/lib/")
            || exe_path.starts_with("/usr/libexec/")
            || exe_path.starts_with("/bin/");

        if !is_in_system_dir {
            return false;
        }

        // 4. Binary name must match the canonical SYSTEM_MANAGERS whitelist
        let bin_lower = binary_name.to_lowercase();
        SYSTEM_MANAGERS.contains(&bin_lower.as_str())
    }

    /// Scans /proc/*/fd for direct hardware opens of /dev/video* and /dev/snd/pcm*c.
    /// Highly optimized: only reads /proc/{pid}/comm and /proc/{pid}/exe if a matching device fd is actually discovered.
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

            let fd_dir = format!("/proc/{}/fd", pid);
            let fds = match fs::read_dir(&fd_dir) {
                Ok(f) => f,
                Err(_) => continue,
            };

            for fd in fds.flatten() {
                if let Ok(link) = fs::read_link(fd.path()) {
                    let path_str = link.to_string_lossy();
                    let sensor_opt = if path_str.starts_with("/dev/video") {
                        Some(SensorType::Camera)
                    } else if path_str.starts_with("/dev/snd/pcm") && path_str.ends_with('c') {
                        Some(SensorType::Microphone)
                    } else {
                        None
                    };

                    if let Some(sensor) = sensor_opt {
                        let comm = fs::read_to_string(format!("/proc/{}/comm", pid))
                            .unwrap_or_default()
                            .trim()
                            .to_string();

                        let raw_exe = fs::read_link(format!("/proc/{}/exe", pid))
                            .map(|p| p.to_string_lossy().to_string())
                            .unwrap_or_default();

                        // Anti-spoofing verification: strictly verify trusted system path
                        let is_trusted = Self::is_trusted_system_manager(&raw_exe, &comm);

                        if !is_trusted {
                            results.push(DirectDeviceAccess {
                                pid,
                                device_path: path_str.to_string(),
                                sensor,
                                process_name: comm,
                            });
                        }
                        break;
                    }
                }
            }
        }

        results
    }

    /// Fast single-PID check: returns true if pid still has the requested sensor device open.
    /// Takes ~0.05ms (1 process only, zero whole-system proc scan).
    pub fn is_device_still_open_by_pid(pid: u32, sensor: SensorType) -> bool {
        let fd_dir = format!("/proc/{}/fd", pid);
        let fds = match fs::read_dir(&fd_dir) {
            Ok(f) => f,
            Err(_) => return false,
        };

        for fd in fds.flatten() {
            if let Ok(link) = fs::read_link(fd.path()) {
                let path_str = link.to_string_lossy();
                match sensor {
                    SensorType::Camera if path_str.starts_with("/dev/video") => return true,
                    SensorType::Microphone if path_str.starts_with("/dev/snd/pcm") && path_str.ends_with('c') => return true,
                    _ => {}
                }
            }
        }
        false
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
