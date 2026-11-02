use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

use dgpl_permission_manager_core::types::*;
use dgpl_permission_manager_core::ledger::PermissionLedger;
use dgpl_permission_manager_core::lifecycle::ProcessLifecycleTracker;

#[test]
fn test_dim1_negative_and_boundary_inputs() {
    // 1. Boundary: Loose sensor parsing
    assert_eq!(SensorType::from_str_loose("cam"), Some(SensorType::Camera));
    assert_eq!(SensorType::from_str_loose("MIC"), Some(SensorType::Microphone));
    assert_eq!(SensorType::from_str_loose("geo"), Some(SensorType::Location));
    assert_eq!(SensorType::from_str_loose("screencast"), Some(SensorType::ScreenCast));
    assert_eq!(SensorType::from_str_loose("invalid_sensor_name"), None);

    // 2. Boundary: Unknown PID identity resolution
    let identity = AppIdentity::from_pid(99999999);
    assert_eq!(identity.pid, 99999999);
    assert!(!identity.binary_name.is_empty());

    // 3. Boundary: Token validation with dead PID
    assert!(!ProcessLifecycleTracker::is_pid_alive(99999999));
    assert!(!ProcessLifecycleTracker::is_pid_alive(0));
}

#[test]
fn test_dim2_idempotency_invariants() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    let app = AppIdentity {
        binary_name: "test-app".to_string(),
        exe_path: "/usr/bin/test-app".to_string(),
        sha256: "dummy-hash".to_string(),
        pid: 1234,
        cmdline: "test-app".to_string(),
        display_name: "Test App".to_string(),
    };

    // Idempotent grant
    ledger.grant_permission(&app, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();
    ledger.grant_permission(&app, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();

    let decision = ledger.evaluate_access(&app, SensorType::Microphone);
    assert_eq!(decision, AccessDecision::Allowed);

    // Idempotent sensor status switch
    ledger.set_sensor_status(SensorType::Camera, SensorStatus::Disabled).unwrap();
    ledger.set_sensor_status(SensorType::Camera, SensorStatus::Disabled).unwrap();
    assert_eq!(ledger.get_sensor_status(SensorType::Camera), SensorStatus::Disabled);

    ledger.set_sensor_status(SensorType::Camera, SensorStatus::Enabled).unwrap();
    assert_eq!(ledger.get_sensor_status(SensorType::Camera), SensorStatus::Enabled);
}

#[test]
fn test_dim3_one_time_token_lifecycle_and_expiration() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());
    let lifecycle = ProcessLifecycleTracker::new();

    let my_pid = std::process::id();
    let token = lifecycle.generate_one_time_token(my_pid, "self-test", 1); // 1-second token

    assert!(lifecycle.is_token_valid(&token));

    let app = AppIdentity {
        binary_name: "self-test".to_string(),
        exe_path: "/bin/self-test".to_string(),
        sha256: "".to_string(),
        pid: my_pid,
        cmdline: "self-test".to_string(),
        display_name: "Self Test".to_string(),
    };

    let now = chrono::Local::now().timestamp();
    ledger.grant_permission(
        &app,
        SensorType::Camera,
        PermissionState::OneTime {
            token: token.clone(),
            granted_at: now,
            expires_at: now + 1,
        },
    ).unwrap();

    // While valid:
    let decision = ledger.evaluate_access(&app, SensorType::Camera);
    assert_eq!(decision, AccessDecision::OneTimeAllowed { token: token.clone() });

    // Wait 1.1s for token to expire
    thread::sleep(Duration::from_millis(1100));

    assert!(!lifecycle.is_token_valid(&token));
    let cleaned = lifecycle.cleanup_dead_and_expired();
    assert_eq!(cleaned, 1);

    // After expiration, access evaluation requires a fresh prompt!
    let decision_after = ledger.evaluate_access(&app, SensorType::Camera);
    match decision_after {
        AccessDecision::NeedsAppPermissionPrompt { sensor, .. } => {
            assert_eq!(sensor, SensorType::Camera);
        }
        other => panic!("Expected NeedsAppPermissionPrompt, got {:?}", other),
    }

    // Ledger cleanup
    let ledger_cleaned = ledger.cleanup_expired_tokens();
    assert_eq!(ledger_cleaned, 1);
}

#[test]
fn test_dim4_level1_and_level2_evaluation_hierarchy() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    let app = AppIdentity {
        binary_name: "brave".to_string(),
        exe_path: "/opt/brave-bin/brave".to_string(),
        sha256: "".to_string(),
        pid: 4000,
        cmdline: "brave".to_string(),
        display_name: "Brave Browser".to_string(),
    };

    // Case A: Level 1 Sensor Disabled -> NeedsSensorEnablePrompt
    ledger.set_sensor_status(SensorType::Camera, SensorStatus::Disabled).unwrap();
    let dec1 = ledger.evaluate_access(&app, SensorType::Camera);
    match dec1 {
        AccessDecision::NeedsSensorEnablePrompt { sensor, .. } => {
            assert_eq!(sensor, SensorType::Camera);
        }
        other => panic!("Expected NeedsSensorEnablePrompt, got {:?}", other),
    }

    // Case B: Level 1 Sensor Enabled, App unprompted -> NeedsAppPermissionPrompt
    ledger.set_sensor_status(SensorType::Camera, SensorStatus::Enabled).unwrap();
    let dec2 = ledger.evaluate_access(&app, SensorType::Camera);
    match dec2 {
        AccessDecision::NeedsAppPermissionPrompt { sensor, .. } => {
            assert_eq!(sensor, SensorType::Camera);
        }
        other => panic!("Expected NeedsAppPermissionPrompt, got {:?}", other),
    }

    // Case C: Denied in ledger
    ledger.grant_permission(&app, SensorType::Camera, PermissionState::Denied).unwrap();
    let dec3 = ledger.evaluate_access(&app, SensorType::Camera);
    match dec3 {
        AccessDecision::Denied { .. } => {}
        other => panic!("Expected Denied, got {:?}", other),
    }

    // Case D: Allowed Always
    ledger.grant_permission(&app, SensorType::Camera, PermissionState::AllowAlways).unwrap();
    let dec4 = ledger.evaluate_access(&app, SensorType::Camera);
    assert_eq!(dec4, AccessDecision::Allowed);
}

#[test]
fn test_dim5_round_trip_serialization_integrity() {
    let tmp_file = NamedTempFile::new().unwrap();
    let path = tmp_file.path().to_path_buf();

    {
        let mut ledger = PermissionLedger::load_from_path(&path);
        let app = AppIdentity {
            binary_name: "zoom".to_string(),
            exe_path: "/opt/zoom/zoom".to_string(),
            sha256: "abc123hash".to_string(),
            pid: 5000,
            cmdline: "zoom".to_string(),
            display_name: "Zoom Workplace".to_string(),
        };

        ledger.grant_permission(&app, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();
        ledger.set_sensor_status(SensorType::ScreenCast, SensorStatus::Disabled).unwrap();
    }

    // Reload from file and verify persistence
    let reloaded = PermissionLedger::load_from_path(&path);
    assert_eq!(reloaded.get_sensor_status(SensorType::ScreenCast), SensorStatus::Disabled);

    let app_query = AppIdentity {
        binary_name: "zoom".to_string(),
        exe_path: "/opt/zoom/zoom".to_string(),
        sha256: "".to_string(),
        pid: 5000,
        cmdline: "".to_string(),
        display_name: "Zoom".to_string(),
    };

    let mut ledger_mut = reloaded;
    let decision = ledger_mut.evaluate_access(&app_query, SensorType::Microphone);
    assert_eq!(decision, AccessDecision::Allowed);
}
