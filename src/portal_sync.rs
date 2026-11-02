use std::collections::HashMap;
use std::process::Command;

pub struct PortalSync;

impl PortalSync {
    pub fn query_flatpak_device_permissions() -> HashMap<String, String> {
        let mut map = HashMap::new();
        if let Ok(output) = Command::new("flatpak").args(["permission-list", "devices"]).output() {
            let out_str = String::from_utf8_lossy(&output.stdout);
            for line in out_str.lines().skip(1) {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 4 {
                    // Table, Object, App, Permissions
                    let obj = parts[1];
                    let app = parts[2];
                    let perm = parts[3];
                    map.insert(format!("{}:{}", app, obj), perm.to_string());
                }
            }
        }
        map
    }

    pub fn set_flatpak_permission(table: &str, id: &str, app: &str, allow: bool) -> Result<(), String> {
        let perm_str = if allow { "yes" } else { "no" };
        let status = Command::new("flatpak")
            .args(["permission-set", table, id, app, perm_str])
            .status();

        match status {
            Ok(s) if s.success() => Ok(()),
            Ok(s) => Err(format!("flatpak permission-set failed with status: {}", s)),
            Err(e) => Err(format!("Failed to run flatpak: {}", e)),
        }
    }
}

