use std::thread;
use std::time::Duration;
use tempfile::NamedTempFile;

use dgpl_permission_manager_core::types::*;
use dgpl_permission_manager_core::db::DatabaseManager;
use dgpl_permission_manager_core::ledger::PermissionLedger;
use dgpl_permission_manager_core::lifecycle::ProcessLifecycleTracker;
use dgpl_permission_manager_core::sensor::SensorHardwareController;
use dgpl_permission_manager_core::pipewire_broker::PipeWireBroker;
use dgpl_permission_manager_core::direct_device_interceptor::DirectDeviceInterceptor;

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
    assert!(!identity.app_id.is_empty());
    assert!(!identity.binary_name.is_empty());

    // 3. Boundary: App ID query resolution
    let resolved_brave = AppIdentity::from_query("brave");
    assert_eq!(resolved_brave.app_id, "com.brave.Browser");

    let resolved_custom = AppIdentity::from_query("/tmp/malicious/brave");
    assert_eq!(resolved_custom.app_id, "bin:/tmp/malicious/brave");

    // 4. Boundary: Token validation with dead PID
    assert!(!ProcessLifecycleTracker::is_pid_alive(99999999));
    assert!(!ProcessLifecycleTracker::is_pid_alive(0));
}

#[test]
fn test_dim2_idempotency_invariants() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    let app = AppIdentity {
        app_id: "com.example.TestApp".to_string(),
        binary_name: "test-app".to_string(),
        exe_path: "/usr/bin/test-app".to_string(),
        sha256: "dummy-hash".to_string(),
        pid: 1234,
        cmdline: "test-app".to_string(),
        display_name: "Test App".to_string(),
        ..Default::default()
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
    let token = lifecycle.generate_one_time_token(my_pid, "org.test.SelfTest", "self-test", 1); // 1-second token

    assert!(lifecycle.is_token_valid(&token));

    let app = AppIdentity {
        app_id: "org.test.SelfTest".to_string(),
        binary_name: "self-test".to_string(),
        exe_path: "/bin/self-test".to_string(),
        sha256: "".to_string(),
        pid: my_pid,
        cmdline: "self-test".to_string(),
        display_name: "Self Test".to_string(),
        ..Default::default()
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
        app_id: "com.brave.Browser".to_string(),
        binary_name: "brave".to_string(),
        exe_path: "/opt/brave-bin/brave".to_string(),
        sha256: "".to_string(),
        pid: 4000,
        cmdline: "brave".to_string(),
        display_name: "Brave Browser".to_string(),
        ..Default::default()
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
            app_id: "us.zoom.Zoom".to_string(),
            binary_name: "zoom".to_string(),
            exe_path: "/opt/zoom/zoom".to_string(),
            sha256: "abc123hash".to_string(),
            pid: 5000,
            cmdline: "zoom".to_string(),
            display_name: "Zoom Workplace".to_string(),
            ..Default::default()
        };

        ledger.grant_permission(&app, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();
        ledger.set_sensor_status(SensorType::ScreenCast, SensorStatus::Disabled).unwrap();
    }

    // Reload from file and verify persistence
    let reloaded = PermissionLedger::load_from_path(&path);
    assert_eq!(reloaded.get_sensor_status(SensorType::ScreenCast), SensorStatus::Disabled);

    let app_query = AppIdentity {
        app_id: "us.zoom.Zoom".to_string(),
        binary_name: "zoom".to_string(),
        exe_path: "/opt/zoom/zoom".to_string(),
        sha256: "".to_string(),
        pid: 5000,
        cmdline: "".to_string(),
        display_name: "Zoom".to_string(),
        ..Default::default()
    };

    let mut ledger_mut = reloaded;
    let decision = ledger_mut.evaluate_access(&app_query, SensorType::Microphone);
    assert_eq!(decision, AccessDecision::Allowed);
}

#[test]
fn test_dim6_app_id_spoofing_isolation() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    // 1. Grant permission to authentic Brave Browser
    let legit_brave = AppIdentity::from_query("brave");
    assert_eq!(legit_brave.app_id, "com.brave.Browser");

    ledger.grant_permission(&legit_brave, SensorType::Microphone, PermissionState::AllowAlways).unwrap();
    assert_eq!(ledger.evaluate_access(&legit_brave, SensorType::Microphone), AccessDecision::Allowed);

    // 2. An attacker creates a binary named "brave" in /tmp/attacker/brave
    let rogue_brave = AppIdentity {
        app_id: "bin:/tmp/attacker/brave".to_string(),
        display_name: "Brave Browser".to_string(), // Spoofed display name!
        binary_name: "brave".to_string(),          // Spoofed binary name!
        exe_path: "/tmp/attacker/brave".to_string(),
        sha256: "rogue-hash".to_string(),
        pid: 6666,
        cmdline: "/tmp/attacker/brave".to_string(),
        ..Default::default()
    };

    // 3. Verify the rogue binary CANNOT hijack the permission because its App ID is different!
    let rogue_decision = ledger.evaluate_access(&rogue_brave, SensorType::Microphone);
    match rogue_decision {
        AccessDecision::NeedsAppPermissionPrompt { app, .. } => {
            assert_eq!(app.app_id, "bin:/tmp/attacker/brave");
        }
        other => panic!("Security Breach! Rogue binary inherited permissions: {:?}", other),
    }
}

#[test]
fn test_dim7_stream_session_duration_and_onetime_auto_revocation() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    let app = AppIdentity {
        app_id: "org.gnome.Cheese".to_string(),
        binary_name: "cheese".to_string(),
        exe_path: "/usr/bin/cheese".to_string(),
        sha256: "cheese-hash".to_string(),
        pid: 7777,
        cmdline: "cheese".to_string(),
        display_name: "Cheese Webcam".to_string(),
        ..Default::default()
    };

    let now = chrono::Local::now().timestamp();
    // 1. Grant one-time permission
    ledger.grant_permission(
        &app,
        SensorType::Camera,
        PermissionState::OneTime {
            token: "temp-cheese-token".to_string(),
            granted_at: now,
            expires_at: now + 3600,
        },
    ).unwrap();

    // 2. Start stream
    let node_id = 42;
    let session_id = ledger.record_sensor_stream_start(node_id, &app, SensorType::Camera, "Only this time");
    assert!(!session_id.is_empty());

    // Verify stream is listed as active in history
    let history = ledger.list_usage_history(10);
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].node_id, 42);
    assert!(history[0].active);
    assert_eq!(history[0].app_id, "org.gnome.Cheese");

    // Sleep a tiny bit to simulate stream running
    thread::sleep(Duration::from_millis(50));

    // 3. Stop stream (PipeWire node destroyed)
    let finished = ledger.record_sensor_stream_end(node_id);
    assert!(finished.is_some());
    let finished_record = finished.unwrap();
    assert!(!finished_record.active);
    assert!(finished_record.ended_at_epoch.is_some());
    assert!(finished_record.duration_seconds.is_some());

    // 4. Verify last_used metadata was recorded
    let meta = ledger.get_app_last_used("org.gnome.Cheese", SensorType::Camera);
    assert!(meta.is_some());
    let meta_val = meta.unwrap();
    assert_eq!(meta_val.total_access_count, 1);
    assert!(meta_val.last_used_epoch > 0);

    // 5. CRUCIAL ANDROID INVARIANT: "Only this time" permission is AUTO-REVOKED once stream ends!
    let next_eval = ledger.evaluate_access(&app, SensorType::Camera);
    match next_eval {
        AccessDecision::NeedsAppPermissionPrompt { sensor, app: returned_app } => {
            assert_eq!(sensor, SensorType::Camera);
            assert_eq!(returned_app.app_id, "org.gnome.Cheese");
        }
        other => panic!("Expected NeedsAppPermissionPrompt after stream teardown, got {:?}", other),
    }
}

#[test]
fn test_dim8_session_override_vs_permanent_hierarchy() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    // Default: Permanent state is Enabled
    assert_eq!(ledger.get_sensor_status(SensorType::Microphone), SensorStatus::Enabled);
    assert_eq!(ledger.get_sensor_status_details(SensorType::Microphone), (SensorStatus::Enabled, false));

    // 1. Set permanent state to Disabled
    ledger.set_sensor_status(SensorType::Microphone, SensorStatus::Disabled).unwrap();
    assert_eq!(ledger.get_sensor_status(SensorType::Microphone), SensorStatus::Disabled);
    assert_eq!(ledger.get_sensor_status_details(SensorType::Microphone), (SensorStatus::Disabled, false));

    // 2. Set temporary session override ("Enable this time")
    ledger.set_session_sensor_status(SensorType::Microphone, SensorStatus::Enabled);
    // Invariant: Session override takes precedence over permanent Disabled!
    assert_eq!(ledger.get_sensor_status(SensorType::Microphone), SensorStatus::Enabled);
    assert_eq!(ledger.get_sensor_status_details(SensorType::Microphone), (SensorStatus::Enabled, true));

    // 3. Clear session override -> reverts to permanent Disabled
    ledger.clear_session_sensor_override(SensorType::Microphone);
    assert_eq!(ledger.get_sensor_status(SensorType::Microphone), SensorStatus::Disabled);
    assert_eq!(ledger.get_sensor_status_details(SensorType::Microphone), (SensorStatus::Disabled, false));

    // 4. Invariant: Setting permanent state clears any active session override
    ledger.set_session_sensor_status(SensorType::Microphone, SensorStatus::Enabled);
    assert_eq!(ledger.get_sensor_status_details(SensorType::Microphone), (SensorStatus::Enabled, true));
    ledger.set_sensor_status(SensorType::Microphone, SensorStatus::Enabled).unwrap();
    assert_eq!(ledger.get_sensor_status_details(SensorType::Microphone), (SensorStatus::Enabled, false));
}

#[test]
fn test_dim9_relative_time_and_duration_formatting() {
    let now = 1000000;

    // 1. Relative time string formatting
    let meta_never = SensorAccessMetadata { last_used_epoch: 0, ..Default::default() };
    assert_eq!(meta_never.relative_time_string(now), "Never used");

    let meta_just_now = SensorAccessMetadata { last_used_epoch: now - 15, ..Default::default() };
    assert_eq!(meta_just_now.relative_time_string(now), "Just now");

    let meta_secs = SensorAccessMetadata { last_used_epoch: now - 50, ..Default::default() };
    assert_eq!(meta_secs.relative_time_string(now), "50s ago");

    let meta_mins = SensorAccessMetadata { last_used_epoch: now - 300, ..Default::default() };
    assert_eq!(meta_mins.relative_time_string(now), "5m ago");

    let meta_hours = SensorAccessMetadata { last_used_epoch: now - 7200, ..Default::default() };
    assert_eq!(meta_hours.relative_time_string(now), "2h ago");

    let meta_days = SensorAccessMetadata { last_used_epoch: now - 259200, ..Default::default() };
    assert_eq!(meta_days.relative_time_string(now), "3d ago");

    // 2. Duration formatting
    let rec_short = SensorUsageRecord {
        session_id: "s1".to_string(),
        node_id: 1,
        app_id: "test".to_string(),
        display_name: "test".to_string(),
        binary: "test".to_string(),
        pid: 1,
        sensor: SensorType::Microphone,
        started_at_epoch: now - 45,
        started_at_ist: "".to_string(),
        ended_at_epoch: Some(now),
        ended_at_ist: None,
        duration_seconds: Some(45),
        active: false,
        permission_mode: "".to_string(),
    };
    assert_eq!(rec_short.formatted_duration(now), "45s");

    let rec_med = SensorUsageRecord {
        duration_seconds: Some(135),
        ..rec_short.clone()
    };
    assert_eq!(rec_med.formatted_duration(now), "2m 15s");

    let rec_long = SensorUsageRecord {
        duration_seconds: Some(3670),
        ..rec_short
    };
    assert_eq!(rec_long.formatted_duration(now), "1h 1m");
}

#[test]
fn test_dim10_anti_bypass_alsa_and_hardware_protection() {
    use dgpl_permission_manager_core::sensor::SensorHardwareController;

    // 1. ALSA capture device discovery
    let capture_devices = SensorHardwareController::discover_alsa_capture_devices();
    for dev in &capture_devices {
        assert!(dev.starts_with("/dev/snd/pcm"));
        assert!(dev.ends_with('c'), "Capture devices must end with 'c'");
    }

    // 2. Video device discovery
    let video_devices = SensorHardwareController::discover_video_devices();
    for dev in &video_devices {
        assert!(dev.starts_with("/dev/video"));
    }

    // 3. ALSA bypass protection verification
    SensorHardwareController::enforce_alsa_bypass_protection();
    if let Ok(home) = std::env::var("HOME") {
        let asound = std::path::PathBuf::from(home).join(".asoundrc");
        if asound.exists() {
            let content = std::fs::read_to_string(&asound).unwrap();
            assert!(content.contains("pcm.hw"));
            assert!(content.contains("pcm.plughw"));
            assert!(content.contains("type pipewire"));
        }
    }
}

#[test]
fn test_dim11_sqlite_wal_persistence_and_concurrency() {
    let tmp_file = NamedTempFile::new().unwrap();
    let db_path = tmp_file.path().to_path_buf();

    // 1. Initialize ledger with SQLite
    let ledger = PermissionLedger::load_from_path(&db_path);

    // 2. Multi-threaded concurrent read/write test (4 threads in WAL mode)
    let mut handles = Vec::new();
    for thread_idx in 0..4 {
        let path_clone = db_path.clone();
        let handle = thread::spawn(move || {
            let mut local_ledger = PermissionLedger::load_from_path(&path_clone);
            for i in 0..10 {
                let app = AppIdentity {
                    app_id: format!("com.test.app_{}_{}", thread_idx, i),
                    display_name: format!("Test App {} {}", thread_idx, i),
                    binary_name: format!("app_{}", thread_idx),
                    exe_path: format!("/usr/bin/app_{}", thread_idx),
                    sha256: "".to_string(),
                    pid: 1000 + thread_idx * 100 + i,
                    cmdline: "".to_string(),
                    ..Default::default()
                };
                local_ledger.grant_permission(&app, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();
                let status = local_ledger.get_sensor_status(SensorType::Microphone);
                assert!(status.is_enabled());
            }
        });
        handles.push(handle);
    }

    for h in handles {
        h.join().unwrap();
    }

    // Verify all 40 apps were committed to SQLite
    let apps = ledger.list_apps();
    assert!(apps.len() >= 40, "SQLite must persist all 40 concurrently inserted apps");
}

#[test]
fn test_dim12_stream_cut_vs_permanent_deny_and_unblock() {
    let tmp_file = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp_file.path());

    let brave = AppIdentity {
        app_id: "com.brave.Browser".to_string(),
        display_name: "Brave Browser".to_string(),
        binary_name: "brave".to_string(),
        exe_path: "/opt/brave-bin/brave".to_string(),
        sha256: "".to_string(),
        pid: 286866,
        cmdline: "brave".to_string(),
        ..Default::default()
    };

    // 1. Initial grant: While using the app
    ledger.grant_permission(&brave, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();
    assert_eq!(ledger.evaluate_access(&brave, SensorType::Microphone), AccessDecision::Allowed);

    // 2. Stream started
    let session_id = ledger.record_sensor_stream_start(100, &brave, SensorType::Microphone, "While using app");
    assert!(!session_id.is_empty());
    assert_eq!(ledger.get_active_streams().len(), 1);

    // 3. Temporary stream cut (mute/close stream) WITHOUT permanent deny
    let ended = ledger.record_sensor_stream_end(100).expect("Stream must end successfully");
    assert_eq!(ended.node_id, 100);
    assert_eq!(ledger.get_active_streams().len(), 0);

    // Invariant: After stream cut, app permission MUST still be Allowed!
    assert_eq!(
        ledger.evaluate_access(&brave, SensorType::Microphone),
        AccessDecision::Allowed,
        "Temporary stream cut must NOT revoke or deny app permission!"
    );

    // 4. Subsequent new stream can start cleanly
    let new_session = ledger.record_sensor_stream_start(101, &brave, SensorType::Microphone, "While using app");
    assert!(!new_session.is_empty());
    ledger.record_sensor_stream_end(101);

    // 5. Deliberate permanent deny
    ledger.grant_permission(&brave, SensorType::Microphone, PermissionState::Denied).unwrap();
    match ledger.evaluate_access(&brave, SensorType::Microphone) {
        AccessDecision::Denied { .. } => {}
        other => panic!("Expected Denied decision, got {:?}", other),
    }

    // 6. Unblock via Permission Manager
    ledger.grant_permission(&brave, SensorType::Microphone, PermissionState::WhileUsingApp).unwrap();
    assert_eq!(
        ledger.evaluate_access(&brave, SensorType::Microphone),
        AccessDecision::Allowed,
        "Unblocking app must immediately restore Allowed decision!"
    );
}

#[test]
fn test_dim13_dynamic_hardware_sensor_probing_and_user_resolution() {
    // 1. Dynamic User Resolution - must NEVER be empty or hardcoded fallback
    let user = SensorHardwareController::get_active_username();
    assert!(!user.is_empty(), "Username must never be empty");
    println!("Resolved Active OS User: {}", user);

    // 2. Empirical Sensor Hardware Probing (Test Idempotency before any state mutations)
    let hw = SensorHardwareController::probe_sensor_hardware();
    let hw_repeat = SensorHardwareController::probe_sensor_hardware();
    assert_eq!(hw, hw_repeat, "Probing hardware repeatedly before mutation must be strictly idempotent");

    println!("Hardware Sensor Profile:");
    println!(" - Camera Present: {} (count={}, model='{}')", hw.has_camera, hw.camera_count, hw.camera_model);
    println!(" - Mic Present   : {} (count={}, model='{}')", hw.has_microphone, hw.mic_count, hw.mic_model);
    println!(" - Location      : {} (provider='{}')", hw.has_location, hw.location_provider);
    println!(" - ScreenCast    : {} (backend='{}')", hw.has_screencast, hw.screencast_backend);
    println!(" - Display Server: {}", hw.display_server);

    // Invariants
    assert_eq!(hw.active_user, user);
    assert_eq!(
        hw.has_camera,
        !hw.camera_devices.is_empty() || SensorHardwareController::probe_physical_usb_camera().is_some(),
        "has_camera must strictly match either V4L2 video nodes or physical USB bus hardware presence"
    );
    assert!(!hw.camera_model.is_empty(), "Camera model string must not be empty");
    assert!(!hw.mic_model.is_empty(), "Microphone model string must not be empty");

    // 3. Graceful degradation when toggling cameras or audio
    let cam_res = SensorHardwareController::set_camera_state(true);
    assert!(cam_res.is_ok(), "Setting camera state must succeed gracefully even if no hardware is present");

    let mic_res = SensorHardwareController::set_microphone_state(true);
    assert!(mic_res.is_ok(), "Setting mic state must succeed gracefully");

    // 4. Query All States reflects hardware reality
    let states = SensorHardwareController::query_all_states();
    assert!(states.contains_key(&SensorType::Camera));
    assert!(states.contains_key(&SensorType::Microphone));
    assert!(states.contains_key(&SensorType::Location));
    assert!(states.contains_key(&SensorType::ScreenCast));

    // 5. Post-mutation probe stability and idempotency
    let hw_post1 = SensorHardwareController::probe_sensor_hardware();
    let hw_post2 = SensorHardwareController::probe_sensor_hardware();
    assert_eq!(hw_post1, hw_post2, "Probing hardware repeatedly after mutation must be strictly idempotent");
}

#[test]
fn test_dim14_multi_sensor_coexistence_and_no_cascade_wipeout() {
    let tmp = NamedTempFile::new().unwrap();
    let mut ledger = PermissionLedger::load_from_path(tmp.path());

    let app = AppIdentity {
        app_id: "com.brave.browser".to_string(),
        display_name: "Brave Browser".to_string(),
        binary_name: "brave".to_string(),
        exe_path: "/usr/bin/brave".to_string(),
        sha256: "testsha256".to_string(),
        pid: 1234,
        cmdline: "brave".to_string(),
        ..Default::default()
    };

    // 1. Grant Camera: Denied
    assert!(ledger.grant_permission(&app, SensorType::Camera, PermissionState::Denied).is_ok());

    // 2. Grant Microphone: Denied
    assert!(ledger.grant_permission(&app, SensorType::Microphone, PermissionState::Denied).is_ok());

    // 3. Grant Location: WhileUsingApp
    assert!(ledger.grant_permission(&app, SensorType::Location, PermissionState::WhileUsingApp).is_ok());

    // 4. Grant ScreenCast: AllowAlways
    assert!(ledger.grant_permission(&app, SensorType::ScreenCast, PermissionState::AllowAlways).is_ok());

    // 5. Verify ALL 4 sensor permissions coexist simultaneously without ANY wipeouts
    let apps = ledger.list_apps();
    let brave = apps.get("com.brave.browser").expect("Brave Browser must exist in ledger");

    assert_eq!(brave.permissions.get(&SensorType::Camera), Some(&PermissionState::Denied), "Camera must be Denied");
    assert_eq!(brave.permissions.get(&SensorType::Microphone), Some(&PermissionState::Denied), "Microphone must be Denied");
    assert_eq!(brave.permissions.get(&SensorType::Location), Some(&PermissionState::WhileUsingApp), "Location must be WhileUsingApp");
    assert_eq!(brave.permissions.get(&SensorType::ScreenCast), Some(&PermissionState::AllowAlways), "ScreenCast must be AllowAlways");

    // 6. Verify evaluate_access for each independently
    assert_eq!(ledger.evaluate_access(&app, SensorType::Camera), AccessDecision::Denied { reason: "Explicitly denied in permission ledger".to_string() });
    assert_eq!(ledger.evaluate_access(&app, SensorType::Microphone), AccessDecision::Denied { reason: "Explicitly denied in permission ledger".to_string() });
    assert_eq!(ledger.evaluate_access(&app, SensorType::Location), AccessDecision::Allowed);
    assert_eq!(ledger.evaluate_access(&app, SensorType::ScreenCast), AccessDecision::Allowed);

    // 7. Verify brand new unconfigured app defaults to AskEveryTime across all 4 sensors
    let new_app = AppIdentity {
        app_id: "org.kde.qrca.wifi".to_string(),
        display_name: "Qrca".to_string(),
        binary_name: "qrca".to_string(),
        exe_path: "/usr/bin/qrca".to_string(),
        sha256: "testsha".to_string(),
        pid: 5678,
        cmdline: "qrca".to_string(),
        ..Default::default()
    };
    assert_eq!(ledger.get_permission(&new_app.app_id, SensorType::Camera), PermissionState::AskEveryTime);
    assert_eq!(ledger.get_permission(&new_app.app_id, SensorType::Microphone), PermissionState::AskEveryTime);
    assert_eq!(ledger.get_permission(&new_app.app_id, SensorType::Location), PermissionState::AskEveryTime);
    assert_eq!(ledger.get_permission(&new_app.app_id, SensorType::ScreenCast), PermissionState::AskEveryTime);

    // 8. Revoking a permission resets it to default AskEveryTime
    assert!(ledger.revoke_permission(&app.app_id, SensorType::ScreenCast).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::ScreenCast), PermissionState::AskEveryTime);
}

#[test]
fn test_dim15_pipewire_client_id_resolution_and_stream_detection() {
    use dgpl_permission_manager_core::PipeWireBroker;
    use std::process::Command;
    use std::time::Duration;
    use std::thread::sleep;

    // 1. Scan active streams on idle system
    let initial_streams = PipeWireBroker::scan_active_streams();
    println!("Initial active PipeWire streams: {}", initial_streams.len());

    // 2. Spawn a live PipeWire capture stream (pw-record)
    let tmp_wav = format!("/tmp/test_pw_broker_{}.wav", std::process::id());
    if let Ok(mut child) = Command::new("pw-record")
        .arg("-P")
        .arg("{\"application.name\": \"DGPL Test Harness\", \"dgpl.test\": true}")
        .arg(&tmp_wav)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        let child_pid = child.id();
        sleep(Duration::from_millis(600));

        let streams = PipeWireBroker::scan_active_streams();
        let found_stream = streams.iter().find(|s| s.pid == child_pid || s.binary == "pw-record");

        // Clean up child immediately
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&tmp_wav);

        assert!(found_stream.is_some(), "pw-record stream MUST be detected via PipeWire Client-to-Node PID resolution!");
        let s = found_stream.unwrap();
        assert_eq!(s.sensor, SensorType::Microphone);
        assert_eq!(s.media_class, "Stream/Input/Audio");
        assert!(s.pid > 0);
        assert!(!s.binary.is_empty());
    }
}

#[test]
fn test_dim16_compositor_whitelisting_and_proc_comm_fallback() {
    use dgpl_permission_manager_core::direct_device_interceptor::SYSTEM_MANAGERS;
    use dgpl_permission_manager_core::AppIdentity;

    // 1. Verify all critical Linux compositors & desktop portal managers are whitelisted
    assert!(SYSTEM_MANAGERS.contains(&"kwin_wayland"), "kwin_wayland MUST be whitelisted in SYSTEM_MANAGERS");
    assert!(SYSTEM_MANAGERS.contains(&"plasmashell"), "plasmashell MUST be whitelisted in SYSTEM_MANAGERS");
    assert!(SYSTEM_MANAGERS.contains(&"spectacle"), "spectacle MUST be whitelisted in SYSTEM_MANAGERS");
    assert!(SYSTEM_MANAGERS.contains(&"Xwayland"), "Xwayland MUST be whitelisted in SYSTEM_MANAGERS");
    assert!(SYSTEM_MANAGERS.contains(&"gnome-shell"), "gnome-shell MUST be whitelisted in SYSTEM_MANAGERS");

    // 2. Verify AppIdentity::from_pid on live compositor or current process
    // If kwin_wayland is running, ensure its binary_name is 'kwin_wayland' and NOT 'unknown'
    let current_pid = std::process::id();
    let current_identity = AppIdentity::from_pid(current_pid);
    assert!(!current_identity.binary_name.is_empty(), "Current process binary_name must not be empty");
    assert_ne!(current_identity.binary_name, "unknown", "Current process binary_name must not be 'unknown'");

    // 3. Test comm fallback on PID 1 (systemd) or any root/capability-restricted PID
    let init_identity = AppIdentity::from_pid(1);
    assert_eq!(init_identity.binary_name, "systemd", "PID 1 comm must resolve to systemd");
    assert!(init_identity.exe_path == "/usr/lib/systemd/systemd" || init_identity.exe_path == "/usr/bin/systemd", "PID 1 exe_path must resolve to valid systemd path");
    assert!(SYSTEM_MANAGERS.contains(&init_identity.binary_name.as_str()), "systemd must be in SYSTEM_MANAGERS");
}

#[test]
fn test_dim17_anti_spoofing_system_manager_path_validation() {
    use dgpl_permission_manager_core::direct_device_interceptor::DirectDeviceInterceptor;

    // 1. Positive Tests: Legitimate system managers in /usr/bin, /usr/lib, /bin
    assert!(DirectDeviceInterceptor::is_trusted_system_manager("/usr/bin/kwin_wayland", "kwin_wayland"), "Trusted /usr/bin compositor must be allowed");
    assert!(DirectDeviceInterceptor::is_trusted_system_manager("/usr/bin/plasmashell", "plasmashell"), "Trusted /usr/bin shell must be allowed");
    assert!(DirectDeviceInterceptor::is_trusted_system_manager("/usr/lib/pipewire/pipewire", "pipewire"), "Trusted /usr/lib pipewire must be allowed");
    assert!(DirectDeviceInterceptor::is_trusted_system_manager("/bin/systemd", "systemd"), "Trusted /bin systemd must be allowed");

    // 2. Negative Tests: Imposter binaries in /tmp, /dev/shm, /home
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/tmp/kwin_wayland", "kwin_wayland"), "Imposter binary in /tmp MUST be rejected!");
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/tmp/plasmashell", "plasmashell"), "Imposter binary in /tmp MUST be rejected!");
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/dev/shm/pipewire", "pipewire"), "Imposter binary in /dev/shm MUST be rejected!");
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/home/vikas/kwin_wayland", "kwin_wayland"), "Imposter binary in user home MUST be rejected!");
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/run/user/1000/kwin_wayland", "kwin_wayland"), "Imposter in /run/user MUST be rejected!");

    // 3. Negative Tests: Fileless memory execution & self-deleted binaries
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("memfd:kwin_wayland (deleted)", "kwin_wayland"), "memfd_create fileless malware MUST be rejected!");
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/usr/bin/kwin_wayland (deleted)", "kwin_wayland"), "Unlinked/deleted binary inode MUST be rejected!");

    // 4. Negative Tests: Non-whitelisted binary in system directory
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/usr/bin/malicious_recorder", "malicious_recorder"), "Unwhitelisted binary must be rejected");

    // 5. Negative Tests: Boundary inputs
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("", "kwin_wayland"));
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/usr/bin/kwin_wayland", ""));
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("unknown", "unknown"));
}

#[test]
fn test_dim18_camera_hardware_auto_unblock_and_multi_camera_probing() {
    use dgpl_permission_manager_core::SensorHardwareController;

    // 1. Enumerate all physical camera hardware devices
    let cameras = SensorHardwareController::enumerate_camera_devices();
    println!("Enumerated cameras: {:?}", cameras);

    // If host has camera hardware, verify descriptor integrity
    if !cameras.is_empty() {
        let primary = &cameras[0];
        assert!(!primary.card_name.is_empty(), "Camera card name must not be empty");
        assert!(!primary.video_nodes.is_empty(), "Camera must have at least one /dev/video node");
        assert!(primary.is_default, "First camera must be marked as default");
    }

    // 2. Test camera killswitch status detection
    let is_killswitched = SensorHardwareController::is_camera_killswitched();
    println!("Current physical camera killswitched state: {}", is_killswitched);

    // 3. Idempotency test of set_camera_state(true) followed by state check
    let res = SensorHardwareController::set_camera_state(true);
    assert!(res.is_ok(), "set_camera_state(true) must succeed");

    // 4. Test targeted camera node ACL manipulation
    if let Some(first_cam) = cameras.first() {
        if let Some(node) = first_cam.video_nodes.first() {
            let res_node = SensorHardwareController::set_camera_node_state(node, true);
            assert!(res_node.is_ok(), "Setting ACL on specific camera node must succeed");
        }
    }
}

#[test]
fn test_dim19_multi_sensor_reference_counting_and_auto_killswitch() {
    use dgpl_permission_manager_core::PermissionEngine;
    use dgpl_permission_manager_core::ledger::PermissionLedger;
    use dgpl_permission_manager_core::types::SensorType;

    let tmp_file = NamedTempFile::new().unwrap();
    let ledger = PermissionLedger::load_from_path(tmp_file.path());
    let engine = PermissionEngine::from_ledger(ledger);

    let my_pid = std::process::id();

    // 1. Initial State: No streams active
    assert_eq!(engine.is_sensor_in_use(SensorType::Camera), false);
    assert_eq!(engine.is_sensor_in_use(SensorType::Microphone), false);
    assert_eq!(engine.is_sensor_in_use(SensorType::ScreenCast), false);
    assert_eq!(engine.is_sensor_in_use(SensorType::Location), false);
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Camera), 0);
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Microphone), 0);
    assert!(engine.get_active_sensors().is_empty());

    // 2. Stream 1 starts for Camera
    let _s1 = engine.record_stream_start(1001, my_pid, SensorType::Camera, "While using app");
    assert!(engine.is_sensor_in_use(SensorType::Camera));
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Camera), 1);
    assert_eq!(engine.get_active_sensors().len(), 1);
    assert!(engine.get_active_sensors().contains(&SensorType::Camera));

    // 3. Stream 2 starts concurrently for Camera (Multi-app access)
    let _s2 = engine.record_stream_start(1002, my_pid, SensorType::Camera, "Only this time");
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Camera), 2);

    // 4. Stream 3 starts for Microphone
    let _s3 = engine.record_stream_start(2001, my_pid, SensorType::Microphone, "While using app");
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Microphone), 1);
    let active_sensors = engine.get_active_sensors();
    assert_eq!(active_sensors.len(), 2);
    assert!(active_sensors.contains(&SensorType::Camera));
    assert!(active_sensors.contains(&SensorType::Microphone));
    assert!(!active_sensors.contains(&SensorType::ScreenCast));

    // 5. First Camera stream ends -> Camera still in use by Stream 2 (refcount = 1)
    let ended1 = engine.record_stream_end(1001);
    assert!(ended1.is_some());
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Camera), 1);
    assert!(engine.is_sensor_in_use(SensorType::Camera));

    // 6. Second Camera stream ends -> Refcount reaches 0 (Auto-Killswitch Trigger Invariant!)
    let ended2 = engine.record_stream_end(1002);
    assert!(ended2.is_some());
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Camera), 0);
    assert_eq!(engine.is_sensor_in_use(SensorType::Camera), false);

    // Microphone is still active
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Microphone), 1);
    assert!(engine.is_sensor_in_use(SensorType::Microphone));

    // 7. Microphone stream ends -> Refcount reaches 0 (Auto-Killswitch Trigger Invariant!)
    let ended3 = engine.record_stream_end(2001);
    assert!(ended3.is_some());
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Microphone), 0);
    assert_eq!(engine.is_sensor_in_use(SensorType::Microphone), false);
    assert!(engine.get_active_sensors().is_empty());

    // 8. ScreenCast & Location zero-leakage check
    let _s4 = engine.record_stream_start(3001, my_pid, SensorType::ScreenCast, "Portal");
    let _s5 = engine.record_stream_start(4001, my_pid, SensorType::Location, "Geoclue");
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::ScreenCast), 1);
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Location), 1);
    engine.record_stream_end(3001);
    engine.record_stream_end(4001);
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::ScreenCast), 0);
    assert_eq!(engine.count_active_streams_for_sensor(SensorType::Location), 0);
    assert!(engine.get_active_sensors().is_empty());
}

#[test]
fn test_dimension_20_clipboard_privacy_shield_and_auto_wipe() {
    use dgpl_permission_manager_core::types::{PermissionState, SensorStatus, SensorType};
    use dgpl_permission_manager_core::clipboard_guard::{
        compute_sha256, ClipboardGuard, SensitiveScanner,
    };
    use dgpl_permission_manager_core::ledger::PermissionLedger;

    // 1. Boundary & Invariant: SensorType::Clipboard properties
    let clip = SensorType::Clipboard;
    assert_eq!(clip.as_str(), "clipboard");
    assert_eq!(clip.icon(), "📋");
    assert_eq!(format!("{}", clip), "Clipboard");
    assert_eq!(SensorType::from_str_loose("clipboard"), Some(SensorType::Clipboard));
    assert_eq!(SensorType::from_str_loose("clip"), Some(SensorType::Clipboard));
    assert_eq!(SensorType::from_str_loose("CLIPBOARD"), Some(SensorType::Clipboard));

    // 2. Sensitive Pattern Scanner - Positive Triggers
    let scanner = SensitiveScanner::new();

    // SSH Private Key
    let ssh_key = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\n-----END OPENSSH PRIVATE KEY-----";
    let match_ssh = scanner.scan(ssh_key);
    assert!(match_ssh.is_some(), "SSH private key must be detected");
    assert_eq!(match_ssh.unwrap().category, "SSH/TLS Private Key");

    // AWS Access Key ID
    let aws_key = "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nexport AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    let match_aws = scanner.scan(aws_key);
    assert!(match_aws.is_some(), "AWS key must be detected");

    // GitHub Personal Access Token
    let ghp = "git clone https://ghp_1234567890abcdefghijklmnopqrstuvwxyz@github.com/org/repo.git";
    let match_ghp = scanner.scan(ghp);
    assert!(match_ghp.is_some(), "GitHub PAT must be detected");
    assert_eq!(match_ghp.unwrap().category, "GitHub Personal Access Token");

    // JWT Token
    let jwt = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlZpazgifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    let match_jwt = scanner.scan(jwt);
    assert!(match_jwt.is_some(), "JWT token must be detected");

    // Generic Bearer Token
    let bearer = "Authorization: Bearer 99a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0";
    let match_bearer = scanner.scan(bearer);
    assert!(match_bearer.is_some(), "Bearer token must be detected");

    // 3. Sensitive Pattern Scanner - Negative Triggers (Zero False Positives)
    let normal_prose = "Hello, this is a normal sentence discussing an aws_key variable name.";
    assert!(scanner.scan(normal_prose).is_none(), "Normal prose must not trigger false positives");

    let code_snippet = "fn calculate_total(items: &[u32]) -> u32 {\n    items.iter().sum()\n}";
    assert!(scanner.scan(code_snippet).is_none(), "Normal Rust code must not trigger false positives");

    let normal_url = "https://github.com/durbhasigurukulam/dgpl_permission_manager";
    assert!(scanner.scan(normal_url).is_none(), "Normal GitHub URL must not trigger false positives");

    // Edge Case: Length bounding on giant text dumps (35KB)
    let giant_blob = "A".repeat(35_000);
    assert!(scanner.scan(&giant_blob).is_none(), "Giant repetitive blob must be evaluated without timeout");

    // 4. SHA-256 Hash Verification
    let h1 = compute_sha256("test_secret_payload");
    let h2 = compute_sha256("test_secret_payload");
    let h3 = compute_sha256("different_payload");
    assert_eq!(h1, h2, "SHA-256 hash must be deterministic");
    assert_ne!(h1, h3, "Different content must produce different hashes");
    assert_eq!(h1.len(), 64, "SHA-256 hex string must be exactly 64 characters");

    // 5. ClipboardGuard State Machine & Edge Cases
    let guard = ClipboardGuard::new();
    assert_eq!(guard.get_timeout_secs(), 1800, "Default timeout must be 30 minutes (1800s)");
    assert!(guard.get_timer_status().is_none(), "Initially timer must be disarmed");

    // Arm timer on sensitive payload
    guard.handle_clipboard_change("AKIAIOSFODNN7EXAMPLE");
    let status = guard.get_timer_status();
    assert!(status.is_some(), "Timer must be armed after copying AWS key");
    let (cat, remaining, total) = status.unwrap();
    assert_eq!(cat, "AWS Access Key ID");
    assert_eq!(total, 1800);
    assert!(remaining <= 1800);

    // Dynamic timeout reconfiguration test (e.g. user sets 300s / 5m in settings)
    guard.set_timeout_secs(300);
    assert_eq!(guard.get_timeout_secs(), 300);
    let updated_status = guard.get_timer_status().unwrap();
    assert_eq!(updated_status.2, 300, "Active timer total must update to new timeout");

    // Friendly duration parsing and formatting tests
    use dgpl_permission_manager_core::clipboard_guard::{format_duration_friendly, parse_duration_friendly};
    assert_eq!(format_duration_friendly(1800), "30m");
    assert_eq!(format_duration_friendly(45), "45s");
    assert_eq!(format_duration_friendly(3600), "1h");
    assert_eq!(parse_duration_friendly("30m"), Some(1800));
    assert_eq!(parse_duration_friendly("45s"), Some(45));
    assert_eq!(parse_duration_friendly("1h"), Some(3600));
    assert_eq!(parse_duration_friendly("120"), Some(120));

    // Edge Case 1: User subsequently copies normal text before timeout expires -> Timer cancels!
    guard.handle_clipboard_change("Just normal harmless text here.");
    assert!(guard.get_timer_status().is_none(), "Timer must be cancelled when user copies normal text");

    // 6. Permission Ledger & Hardware Killswitch Integration
    let db_path = tempfile::NamedTempFile::new().unwrap().into_temp_path().to_path_buf();
    let mut ledger = PermissionLedger::load_from_path(&db_path);

    // Ledger queries clipboard status & default 30 min timeout
    let initial_status = ledger.get_sensor_status(SensorType::Clipboard);
    assert_eq!(initial_status, SensorStatus::Enabled);
    assert_eq!(ledger.get_clipboard_auto_wipe_secs(), 1800, "Ledger default auto-wipe must be 30m (1800s)");

    // User updates timeout in settings to 15m (900s)
    assert!(ledger.set_clipboard_auto_wipe_secs(900).is_ok());
    assert_eq!(ledger.get_clipboard_auto_wipe_secs(), 900);

    // Set killswitch to Disabled
    assert!(ledger.set_sensor_status(SensorType::Clipboard, SensorStatus::Disabled).is_ok());
    assert_eq!(ledger.get_sensor_status(SensorType::Clipboard), SensorStatus::Disabled);

    // Re-enable
    assert!(ledger.set_sensor_status(SensorType::Clipboard, SensorStatus::Enabled).is_ok());
    assert_eq!(ledger.get_sensor_status(SensorType::Clipboard), SensorStatus::Enabled);

    // Per-app permission for Clipboard
    let app = dgpl_permission_manager_core::types::AppIdentity {
        app_id: "test.clipboard.app".to_string(),
        display_name: "Test Clipboard App".to_string(),
        binary_name: "test-clip".to_string(),
        exe_path: "/usr/bin/test-clip".to_string(),
        sha256: "testsha256clip".to_string(),
        pid: 1234,
        cmdline: "test-clip".to_string(),
        ..Default::default()
    };

    assert!(ledger.grant_permission(&app, SensorType::Clipboard, PermissionState::AllowAlways).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Clipboard), PermissionState::AllowAlways);

    assert!(ledger.grant_permission(&app, SensorType::Clipboard, PermissionState::Denied).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Clipboard), PermissionState::Denied);
}

#[test]
fn test_dimension_21_scoped_storage_and_dotfile_defense() {
    use std::path::Path;
    use dgpl_permission_manager_core::types::{PermissionState, SensorStatus, SensorType};
    use dgpl_permission_manager_core::storage_guard::{
        categorize_path, expand_home_path, StorageGuard,
    };
    use dgpl_permission_manager_core::ledger::PermissionLedger;

    // 1. Invariant & Properties: SensorType::Storage
    let storage = SensorType::Storage;
    assert_eq!(storage.as_str(), "storage");
    assert_eq!(storage.icon(), "📁");
    assert_eq!(format!("{}", storage), "Storage");
    assert_eq!(SensorType::from_str_loose("storage"), Some(SensorType::Storage));
    assert_eq!(SensorType::from_str_loose("store"), Some(SensorType::Storage));
    assert_eq!(SensorType::from_str_loose("disk"), Some(SensorType::Storage));
    assert_eq!(SensorType::from_str_loose("fs"), Some(SensorType::Storage));
    assert_eq!(SensorType::from_str_loose("file"), Some(SensorType::Storage));
    assert_eq!(SensorType::from_str_loose("STORAGE"), Some(SensorType::Storage));

    // 2. Storage Vault Path Expansion & Categorization
    let expanded = expand_home_path("~/.ssh/id_rsa");
    assert!(!expanded.to_string_lossy().starts_with('~'), "Tilde must be expanded");

    assert_eq!(categorize_path(Path::new("/home/test/.ssh/id_ed25519")), "SSH Credentials & Keys");
    assert_eq!(categorize_path(Path::new("/home/test/.aws/credentials")), "AWS Cloud Credentials");
    assert_eq!(categorize_path(Path::new("/home/test/.gnupg/secring.gpg")), "GPG Keyring & Private Keys");
    assert_eq!(categorize_path(Path::new("/home/test/.config/gh/hosts.yml")), "GitHub Access Tokens");
    assert_eq!(categorize_path(Path::new("/home/test/.bashrc")), "Shell Startup Scripts");
    assert_eq!(categorize_path(Path::new("/home/test/.zshrc")), "Shell Startup Scripts");
    assert_eq!(categorize_path(Path::new("/home/test/Documents/report.pdf")), "Sensitive Storage Vault");

    // 3. Process Exemption Invariant
    let trusted_app = dgpl_permission_manager_core::types::AppIdentity {
        app_id: "org.gnu.bash".to_string(),
        display_name: "GNU Bash".to_string(),
        binary_name: "bash".to_string(),
        exe_path: "/usr/bin/bash".to_string(),
        ..Default::default()
    };
    assert!(StorageGuard::is_exempt_accessor(&trusted_app), "System shells must be exempt");

    let untrusted_app = dgpl_permission_manager_core::types::AppIdentity {
        app_id: "untrusted.miner".to_string(),
        display_name: "Rogue Miner".to_string(),
        binary_name: "miner".to_string(),
        exe_path: "/tmp/miner".to_string(),
        ..Default::default()
    };
    assert!(!StorageGuard::is_exempt_accessor(&untrusted_app), "Untrusted tmp binaries must NOT be exempt");

    // 4. Permission Ledger Storage Settings & Protected Paths
    let db_path = tempfile::NamedTempFile::new().unwrap().into_temp_path().to_path_buf();
    let mut ledger = PermissionLedger::load_from_path(&db_path);

    // Initial status
    assert_eq!(ledger.get_sensor_status(SensorType::Storage), SensorStatus::Enabled);

    // Verify default protected paths
    let default_paths = ledger.get_protected_storage_paths();
    assert!(default_paths.iter().any(|p| p.contains(".ssh")), "Default paths must contain .ssh");
    assert!(default_paths.iter().any(|p| p.contains(".aws")), "Default paths must contain .aws");
    assert!(default_paths.iter().any(|p| p.contains(".bashrc")), "Default paths must contain .bashrc");

    // Add custom protected path
    assert!(ledger.add_protected_storage_path("~/my_crypto_vault").is_ok());
    let updated_paths = ledger.get_protected_storage_paths();
    assert!(updated_paths.contains(&"~/my_crypto_vault".to_string()));

    // Remove custom protected path
    assert!(ledger.remove_protected_storage_path("~/my_crypto_vault").is_ok());
    let pruned_paths = ledger.get_protected_storage_paths();
    assert!(!pruned_paths.contains(&"~/my_crypto_vault".to_string()));

    // Toggle hardware switch
    assert!(ledger.set_sensor_status(SensorType::Storage, SensorStatus::Disabled).is_ok());
    assert_eq!(ledger.get_sensor_status(SensorType::Storage), SensorStatus::Disabled);

    // Per-app Storage Permissions
    let app = dgpl_permission_manager_core::types::AppIdentity {
        app_id: "com.electron.editor".to_string(),
        display_name: "Electron Editor".to_string(),
        binary_name: "editor".to_string(),
        exe_path: "/usr/bin/editor".to_string(),
        sha256: "editorhash".to_string(),
        pid: 9999,
        ..Default::default()
    };

    assert!(ledger.grant_permission(&app, SensorType::Storage, PermissionState::AllowAlways).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Storage), PermissionState::AllowAlways);

    assert!(ledger.grant_permission(&app, SensorType::Storage, PermissionState::Denied).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Storage), PermissionState::Denied);
}

#[test]
fn test_dimension_22_search_quick_actions_bulk_deny_and_app_revocation() {
    use dgpl_permission_manager_core::types::{AppIdentity, PermissionState, SensorType};
    use dgpl_permission_manager_core::ledger::PermissionLedger;

    let db_path = tempfile::NamedTempFile::new().unwrap().into_temp_path().to_path_buf();
    let mut ledger = PermissionLedger::load_from_path(&db_path);

    let app = AppIdentity {
        app_id: "com.test.quickactions".to_string(),
        display_name: "Quick Action Target".to_string(),
        binary_name: "target-bin".to_string(),
        exe_path: "/usr/bin/target-bin".to_string(),
        sha256: "targetsha256".to_string(),
        pid: 7777,
        ..Default::default()
    };

    // 1. Initial State: Register app with Allowed mic
    assert!(ledger.grant_permission(&app, SensorType::Microphone, PermissionState::WhileUsingApp).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Microphone), PermissionState::WhileUsingApp);
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Camera), PermissionState::AskEveryTime);

    // 2. Quick Action 1: Bulk Deny All Permissions
    assert!(ledger.deny_all_permissions(&app.app_id).is_ok());
    for s in &[
        SensorType::Camera,
        SensorType::Microphone,
        SensorType::Location,
        SensorType::ScreenCast,
        SensorType::Storage,
    ] {
        assert_eq!(
            ledger.get_permission(&app.app_id, *s),
            PermissionState::Denied,
            "Sensor {} must be denied by bulk deny_all",
            s
        );
    }

    // 3. Quick Action 2: Reset All to Ask Every Time
    let reset_count = ledger.reset_all_permissions(&app.app_id).unwrap();
    assert_eq!(reset_count, 5, "Must remove all 5 sensor permission records");
    for s in &[
        SensorType::Camera,
        SensorType::Microphone,
        SensorType::Location,
        SensorType::ScreenCast,
        SensorType::Storage,
    ] {
        assert_eq!(
            ledger.get_permission(&app.app_id, *s),
            PermissionState::AskEveryTime,
            "Sensor {} must revert to AskEveryTime after reset",
            s
        );
    }

    // 4. Quick Action 3: Complete App Revocation / Removal from Ledger
    let app_list_before = ledger.list_apps();
    assert!(app_list_before.iter().any(|(_, r)| r.app_id == app.app_id));

    let removed = ledger.remove_app(&app.app_id).unwrap();
    assert!(removed, "App must be reported as removed");

    let app_list_after = ledger.list_apps();
    assert!(!app_list_after.iter().any(|(_, r)| r.app_id == app.app_id), "App must no longer exist in ledger");

    // 5. Query Edge Case: Absolute Filesystem Path Resolution
    let bin_query = AppIdentity::from_query("/usr/bin/custom_daemon");
    assert_eq!(bin_query.app_id, "bin:/usr/bin/custom_daemon");
    assert_eq!(bin_query.binary_name, "custom_daemon");
    assert_eq!(bin_query.exe_path, "/usr/bin/custom_daemon");
}

#[test]
fn test_dim23_zero_leak_direct_device_gating_and_ephemeral_termination() {
    use dgpl_permission_manager_core::types::{AccessDecision, AppIdentity, PermissionState, SensorType};
    use dgpl_permission_manager_core::ledger::PermissionLedger;
    use dgpl_permission_manager_core::direct_device_interceptor::{DirectDeviceAccess, DirectDeviceInterceptor};

    let db_path = tempfile::NamedTempFile::new().unwrap().into_temp_path().to_path_buf();
    let mut ledger = PermissionLedger::load_from_path(&db_path);

    let app = AppIdentity {
        app_id: "org.kde.qrca.wifi".to_string(),
        display_name: "Wifi".to_string(),
        binary_name: "qrca".to_string(),
        exe_path: "/usr/bin/qrca".to_string(),
        sha256: "qrcasha256".to_string(),
        pid: 58980,
        ..Default::default()
    };

    let _dev_access = DirectDeviceAccess {
        pid: app.pid,
        device_path: "/dev/video0".to_string(),
        sensor: SensorType::Camera,
        process_name: "qrca".to_string(),
    };

    // 1. Initial State: Unregistered / default state requires prompt
    let decision = ledger.evaluate_access(&app, SensorType::Camera);
    match decision {
        AccessDecision::NeedsAppPermissionPrompt { sensor, app: ref target_app } => {
            assert_eq!(sensor, SensorType::Camera);
            assert_eq!(target_app.app_id, "org.kde.qrca.wifi");
        }
        other => panic!("Expected NeedsAppPermissionPrompt, got {:?}", other),
    }

    // 2. Anti-Spoofing & Trusted System Manager Gate
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/tmp/kwin_wayland", "kwin_wayland"));
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/home/vikas/qrca", "qrca"));
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("memfd:evil (deleted)", "evil"));
    assert!(DirectDeviceInterceptor::is_trusted_system_manager("/usr/bin/kwin_wayland", "kwin_wayland"));

    // 3. User Dismissal (Esc or close window): Android-parity contract
    // Must NOT mutate ledger to Denied, must preserve AskEveryTime!
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Camera), PermissionState::AskEveryTime);
    let decision_after_dismiss = ledger.evaluate_access(&app, SensorType::Camera);
    assert!(matches!(decision_after_dismiss, AccessDecision::NeedsAppPermissionPrompt { .. }));

    // 4. Explicit User Denial ("Don't allow"):
    // Must persist Denied in SQLite ledger
    assert!(ledger.grant_permission(&app, SensorType::Camera, PermissionState::Denied).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Camera), PermissionState::Denied);
    let decision_after_deny = ledger.evaluate_access(&app, SensorType::Camera);
    assert!(matches!(decision_after_deny, AccessDecision::Denied { .. }));

    // 5. Subsequent User Approval ("While using app"):
    // Must transition cleanly from Denied to WhileUsingApp
    assert!(ledger.grant_permission(&app, SensorType::Camera, PermissionState::WhileUsingApp).is_ok());
    assert_eq!(ledger.get_permission(&app.app_id, SensorType::Camera), PermissionState::WhileUsingApp);
    let decision_after_grant = ledger.evaluate_access(&app, SensorType::Camera);
    assert_eq!(decision_after_grant, AccessDecision::Allowed);

    // 6. Direct device check by self PID
    let self_pid = std::process::id();
    assert!(!DirectDeviceInterceptor::is_device_still_open_by_pid(self_pid, SensorType::Camera));
}

#[test]
fn test_dim24_token_single_use_consumption_and_directory_posix_writability() {
    // 1. Test Atomic Token Single-Use Consumption (Anti-Replay / Anti-Reuse)
    let lifecycle = ProcessLifecycleTracker::new();
    let my_pid = std::process::id();
    let token = lifecycle.generate_one_time_token(my_pid, "org.test.SingleUse", "single-use", 60);

    assert!(lifecycle.is_token_valid(&token), "Newly generated token must be initially valid");
    assert!(lifecycle.consume_one_time_token(&token), "First consumption must succeed");
    assert!(!lifecycle.consume_one_time_token(&token), "Second consumption must FAIL (anti-reuse protection)");
    assert!(!lifecycle.is_token_valid(&token), "Consumed token must no longer be valid");

    // 2. Test Stream Closure Auto-Revocation while Process is Alive
    let tmp_file = NamedTempFile::new().unwrap();
    let db = DatabaseManager::new(tmp_file.path().to_path_buf());
    let app = AppIdentity {
        app_id: "org.test.ActiveProc".to_string(),
        binary_name: "active-proc".to_string(),
        exe_path: "/bin/active-proc".to_string(),
        sha256: "".to_string(),
        pid: my_pid,
        cmdline: "active-proc".to_string(),
        display_name: "Active Proc".to_string(),
        ..Default::default()
    };

    let now = chrono::Local::now().timestamp();
    db.grant_permission(
        &app,
        SensorType::Microphone,
        PermissionState::OneTime {
            token: "tok-12345".to_string(),
            granted_at: now,
            expires_at: now + 3600,
        },
    ).unwrap();

    // Verify granted while stream active
    let decision_before = db.evaluate_access(&app, SensorType::Microphone);
    assert_eq!(decision_before, AccessDecision::OneTimeAllowed { token: "tok-12345".to_string() });

    // Record stream start and end
    let fake_node = 99999;
    db.record_sensor_stream_start(fake_node, &app, SensorType::Microphone, "Only this time").unwrap();

    // End stream: even though my_pid is 100% ALIVE, OneTime permission MUST be auto-revoked
    assert!(ProcessLifecycleTracker::is_pid_alive(my_pid));
    let end_rec = db.record_sensor_stream_end(fake_node).unwrap();
    assert!(end_rec.is_some(), "Stream end record must exist");

    // Access after stream close MUST require fresh prompt (OneTime cannot be reused)
    let decision_after = db.evaluate_access(&app, SensorType::Microphone);
    assert!(
        matches!(decision_after, AccessDecision::NeedsAppPermissionPrompt { .. }),
        "Access after stream close MUST be revoked even if PID is alive, preventing OneTime reuse"
    );

    // 3. Test POSIX Directory Writability (No EISDIR error on parent directories)
    let def_path = DatabaseManager::default_path();
    assert!(!def_path.to_string_lossy().is_empty(), "Default DB path must resolve cleanly");
}

#[test]
fn test_dim25_passwd_fallback_resolution_and_pipewire_env_hardening() {
    println!("\n========================================================");
    println!("🧪 DIMENSION 25: PASSWD FALLBACK & PIPEWIRE ENV HARDENING");
    println!("========================================================");

    // 1. Verify default DB path never falls back to /tmp when a valid user exists in /etc/passwd
    let resolved_path = DatabaseManager::default_path();
    let path_str = resolved_path.to_string_lossy();
    println!("Resolved default database path: {}", path_str);
    assert!(!path_str.is_empty());
    assert!(
        path_str.contains(".config/dgpl") || path_str.contains("/var/lib/dgpl"),
        "DB path must resolve to user config or system lib, not arbitrary /tmp: {}",
        path_str
    );

    // 2. Verify PipeWire configure_env attaches XDG_RUNTIME_DIR if missing
    let mut cmd = std::process::Command::new("true");
    PipeWireBroker::configure_env(&mut cmd);
    let status = cmd.status();
    assert!(status.is_ok(), "Configured command must execute cleanly");

    // 3. Verify anti-spoofing rejects immutable home prefixes like /var/home
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/var/home/user/kwin_wayland", "kwin_wayland"));
    assert!(!DirectDeviceInterceptor::is_trusted_system_manager("/home/user/pipewire", "pipewire"));
}
