use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use chrono::Local;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct ActiveOneTimeToken {
    pub token: String,
    pub app_id: String,
    pub pid: u32,
    pub binary: String,
    pub granted_at: i64,
    pub expires_at: i64,
}

#[derive(Default)]
pub struct ProcessLifecycleTracker {
    tokens: Arc<Mutex<HashMap<String, ActiveOneTimeToken>>>,
}

impl ProcessLifecycleTracker {
    pub fn new() -> Self {
        Self {
            tokens: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn is_pid_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        Path::new(&format!("/proc/{}", pid)).exists()
    }

    pub fn generate_one_time_token(&self, pid: u32, app_id: &str, binary: &str, duration_secs: i64) -> String {
        let token = Uuid::new_v4().to_string();
        let now = Local::now().timestamp();
        let expires_at = now + duration_secs;

        let active_token = ActiveOneTimeToken {
            token: token.clone(),
            app_id: app_id.to_string(),
            pid,
            binary: binary.to_string(),
            granted_at: now,
            expires_at,
        };

        let mut lock = self.tokens.lock().unwrap();
        lock.insert(token.clone(), active_token);
        token
    }

    pub fn is_token_valid(&self, token: &str) -> bool {
        let now = Local::now().timestamp();
        let lock = self.tokens.lock().unwrap();
        if let Some(t) = lock.get(token) {
            if now < t.expires_at && Self::is_pid_alive(t.pid) {
                return true;
            }
        }
        false
    }

    /// Atomically validates and consumes a one-time token, invalidating it immediately
    /// to prevent token replay and reuse across distinct access sessions.
    pub fn consume_one_time_token(&self, token: &str) -> bool {
        let now = Local::now().timestamp();
        let mut lock = self.tokens.lock().unwrap();
        if let Some(t) = lock.get(token) {
            if now < t.expires_at && Self::is_pid_alive(t.pid) {
                lock.remove(token);
                return true;
            }
        }
        false
    }

    pub fn revoke_token(&self, token: &str) -> bool {
        let mut lock = self.tokens.lock().unwrap();
        lock.remove(token).is_some()
    }

    pub fn revoke_tokens_for_pid(&self, pid: u32) -> usize {
        let mut lock = self.tokens.lock().unwrap();
        let to_remove: Vec<String> = lock
            .iter()
            .filter(|(_, t)| t.pid == pid)
            .map(|(k, _)| k.clone())
            .collect();

        let count = to_remove.len();
        for k in to_remove {
            lock.remove(&k);
        }
        count
    }

    pub fn cleanup_dead_and_expired(&self) -> usize {
        let now = Local::now().timestamp();
        let mut lock = self.tokens.lock().unwrap();
        let to_remove: Vec<String> = lock
            .iter()
            .filter(|(_, t)| now >= t.expires_at || !Self::is_pid_alive(t.pid))
            .map(|(k, _)| k.clone())
            .collect();

        let count = to_remove.len();
        for k in to_remove {
            lock.remove(&k);
        }
        count
    }
}
