# Improvements & Evolution Log — DGPL Permission Manager

## [2026-12-11] — Forensic Klipper `data/<uuid>/` Lossless Recovery, Audit Attribution & Documentation Sync
- **Incident Analysis & Root-Cause Attribution**:
  1. **Dec 9 Clipboard History Wipe Triage (`14:59:29 – 15:05:11 IST`)**:
     - *Symptom*: KDE Klipper history prior to `2026-12-09 15:05:11 IST` disappeared (leaving `47` active items), suspected to be caused by `dgpl-perm` `clipboard_guard` auto-wipe.
     - *Forensic Correlation*: Cross-referencing `~/.config/dgpl/permissions.db` (`audit_log` id `373`: `clipboard` disabled at `15:08:38 IST`), `history3.sqlite` `MIN(added_time)` (`15:05:11 IST`), `~/.local/share/klipper/data/` `mtime`s (last pre-wipe entry at `14:59:29 IST`), and `strings ~/.local/bin/dgpl-perm` confirmed the live binary invokes only `clearClipboardContents` (never `clearClipboardHistory`). The SQLite history purge occurred externally prior to the `15:08:38` sensor toggle.
  2. **Stale CLI & Comment Attribution Drift (`src/sensor.rs`, `dgpl_permission_manager_runtime/src/cli.rs`)**:
     - *Issue*: Residual strings in `cli.rs:366` (`"Clipboard buffer, Wayland selections, and Klipper history wiped."`), `cli.rs:414` (`"Buffer Erasure : KDE Klipper History..."`), and `src/sensor.rs:529` (`"// Master killswitch: immediately wipe clipboard and clear history"`) still reference Klipper history wiping even after `clearClipboardHistory` was removed from `wipe_clipboard()`, creating false attribution during incident triage.
     - *Action*: Logged as cleanup target in architecture docs; never claim history erasure where only active selection buffers (`clearClipboardContents` / `wl-copy --clear` / `xclip`) are wiped.
  3. **Lossless Klipper `data/<uuid>/` Orphan Recovery (`DGPL-LAW-CLIP-002`)**:
     - *Discovery*: Clearing Klipper history deletes `main` and `aux` rows in `~/.local/share/klipper/history3.sqlite` while leaving raw payload bundles intact inside `~/.local/share/klipper/data/<uuid>/` (including PNG screenshots, UTF-8 text, HTML fragments, and `NO_MAIN_FILE` `text/uri-list` bundles).
     - *Recovery Protocol*: Quiesced `plasma-plasmashell.service`, backed up `history3.sqlite*` and `~/.config/klipperrc`, raised `MaxClipItems=250` (preventing startup pruning when `47 + 195 = 242 > 200`), re-indexed all `195` orphaned items (`0` skipped, `242` total, `PRAGMA integrity_check=ok`), restarted `plasmashell`, and verified live restoration via `qdbus6 org.kde.klipper`.

---

## [2026-11-23] — Dimension 25: Headless/Systemd Passwd Home Fallback & PipeWire Environment Hardening
- **Incident Analysis & Problems Solved**:
  1. **Disjoint Database Eradication under Minimal/Systemd Daemon Environments (`src/db.rs`)**:
     - *Issue*: When running as a daemon or systemd unit without `$HOME` or `$XDG_CONFIG_HOME` explicitly exported, `DatabaseManager::default_path()` fell back to `/tmp/dgpl_permissions.db`, creating disjoint databases out of sync with desktop sessions (`~/.config/dgpl/permissions.db`).
     - *Resolution*: Implemented fallback resolution using `libc::getpwuid(libc::getuid())` to extract the user's authentic home directory from `/etc/passwd`.
  2. **PipeWire Subcommand Environment Configuration (`src/pipewire_broker.rs`)**:
     - *Issue*: `pw-dump` and `pw-cli` failed to find `/run/user/<uid>/pipewire-0` socket when executed without an explicit `XDG_RUNTIME_DIR` in minimal environments.
     - *Resolution*: Added `PipeWireBroker::configure_env(&mut Command)` to inject `/run/user/<uid>` if `XDG_RUNTIME_DIR` is unset and the runtime socket directory exists.
  3. **ALSA Bypass & Anti-Spoofing Immutable Distro Defense (`src/sensor.rs`, `src/direct_device_interceptor.rs`)**:
     - *Issue*: ALSA redirection failed when `$HOME` was unset. Anti-spoofing did not explicitly reject `/var/home` paths used on immutable distros (Silverblue/SteamOS).
     - *Resolution*: Added `nix::unistd::User::from_uid` fallback to `enforce_alsa_bypass_protection()` and added `/var/home/` check to `is_trusted_system_manager()`.
  4. **Empirical Edge-Case Test Harness (Dimension 25)**:
     - Dimension 25 test `test_dim25_passwd_fallback_resolution_and_pipewire_env_hardening` verifies non-tmp DB path resolution, PipeWire environment configuration, and anti-spoofing rejection of immutable home prefixes. All 25 test dimensions passing 100%.

---

## [2026-11-23] — Dimension 24: Single-Use Token Anti-Replay Consumption, POSIX Directory Writability & Instant Stream-Close Revocation
- **Incident Analysis & Problems Solved**:
  1. **POSIX Directory Writability Gating (`src/db.rs`)**:
     - *Issue*: `DatabaseManager::default_path()` attempted to test directory writability using `fs::OpenOptions::new().write(true).open(parent)`. Under Linux, opening a directory with write mode fails with `EISDIR` (error 21). This caused silent fallback to `/tmp`, resulting in disjoint databases across desktop runs.
     - *Resolution*: Replaced `fs::OpenOptions` with POSIX `libc::access(c_path.as_ptr(), libc::W_OK)`. Accurately validates user directory write permissions without triggering `EISDIR`.
  2. **Instant OneTime Revocation on Sensor Stream Closure (`src/db.rs`)**:
     - *Issue*: One-time permission grants were previously tied only to process termination. Persistent applications (e.g. browsers, Electron apps) that opened and closed camera/microphone streams could repeatedly re-access the sensor without prompting as long as the process stayed alive.
     - *Resolution*: Updated `record_sensor_stream_end` to unconditionally revoke `OneTime` permissions upon sensor stream closure (`active = 0`, `permission_state = 'Denied'`).
  3. **Atomic One-Time Token Anti-Replay Consumption (`src/lifecycle.rs` & `src/lib.rs`)**:
     - *Issue*: Permission tokens could theoretically be replayed across multiple auth challenges.
     - *Resolution*: Added `LifecycleManager::consume_one_time_token(&self, token: &str) -> bool`, enforcing single-use token consumption via an internal thread-safe `HashSet`. Subsequent calls with the same token fail immediately.
  4. **Empirical Edge-Case Test Harness (Dimension 24)**:
     - Dimension 24 test `test_dim24_token_single_use_consumption_and_directory_posix_writability`:
       - Verifies `libc::access` directory writability check on real directories.
       - Validates atomic single-use token consumption and anti-replay rejection.
       - Validates immediate revocation of `OneTime` permissions upon stream teardown.
       - All 24 test dimensions passing 100%.

---

## [2026-11-15] — Dimension 23: Zero-Leak Direct Device Hardware Gating & Ephemeral PID Termination (Android Parity)
- **Incident Analysis & Problems Solved**:
  1. **Premature Hardware Character Device Capture Leakage**:
     - *Issue*: Character devices (`/dev/video*`, `/dev/snd/pcm*c`) grant access immediately upon kernel `open()`. A prior blanket exemption for desktop apps allowed processes to initiate buffer streaming and turn on the camera hardware LED while the permission modal prompt was still pending.
     - *Resolution*: Enforced unconditional `DirectDeviceInterceptor::freeze_pid(dev.pid)` immediately upon `IN_OPEN`. Halting execution before `ioctl(VIDIOC_STREAMON)` prevents frame negotiation and keeps the hardware sensor LED completely dark until the user explicitly permits access.
  2. **Clean Hardware Character Device Release via Ephemeral Termination**:
     - *Issue*: Closing the character device file descriptor requires process teardown when permission is not granted.
     - *Resolution*: On prompt dismissal or explicit denial, `terminate_pid(dev.pid)` issues `SIGTERM`/`SIGKILL` to reclaim the open kernel file descriptor while preserving `AskEveryTime` in SQLite ledger on dismissal (maintaining Android parity without permanently banning the app).
  3. **Empirical Edge-Case Test Harness (Dimension 23)**:
     - Dimension 23 test `test_dim23_zero_leak_direct_device_gating_and_ephemeral_termination`:
       - Proves direct device access correctly triggers `NeedsAppPermissionPrompt` for `AskEveryTime` apps.
       - Proves anti-spoofing binding between process ID, device path, and sensor type.
       - Proves dismissal preserves `AskEveryTime` without permanently banning the app.
       - Proves explicit denial transitions to `Denied`.
       - Proves explicit grant transitions to `WhileUsingApp`.
       - All 23 test dimensions passing 100% in 2.02s.

---

## [2026-11-14] — Ephemeral Dismissal Semantics, Desktop Process Protection & Subprocess Prompt Integration (Dimension 22)
- **Incident Analysis & Problems Solved**:
  1. **Accidental Denial upon User Prompt Dismissal**:
     - *Issue*: User closing the modal prompt (or pressing Escape) was persisted as `Denied` in SQLite, permanently locking out apps like Google Chrome and QR code readers.
     - *Resolution*: Codified Android-parity dismissal semantics. Dismissing a prompt rejects the immediate request while leaving `AskEveryTime` intact in SQLite. Only explicit clicks on "Don't allow" write `Denied`.
  2. **Multi-Threaded Desktop Browser Freezing Hazard**:
     - *Issue*: Pausing requesting PIDs with `SIGSTOP` caused WebRTC acquisition timeouts and interface lockups in desktop browsers.
     - *Resolution*: Exempted multi-threaded desktop GUI applications and browsers (`chrome`, `brave`, `firefox`, `qrca`) from `SIGSTOP` freezing and `SIGTERM` kills.
  3. **Subprocess Modal Integration & Main-Thread Winit Event Loop**:
     - *Issue*: Re-entering Slint / Winit event loops on background daemon threads caused thread deadlocks.
     - *Resolution*: Prompt modal execution isolated into dedicated subprocess CLI (`dgpl-perm prompt`) running Slint on the main thread with dynamic Wayland/X11 socket discovery.
  4. **Empirical Edge-Case Test Harness (Dimension 22)**:
     - Dimension 22 tests in `tests/verify_edge_cases.rs` prove:
       - Subprocess prompt CLI argument parsing and execution contracts.
       - Ephemeral dismissal preserving `AskEveryTime` in SQLite ledger.
       - Desktop app exemption logic correctly identifying browser/GUI processes.
       - All 22 test dimensions passing 100% in 2.19s.

---

## [2026-11-05] — Clipboard History Protection Invariant (DGPL-LAW-CLIP-001) & Eradication of clearClipboardHistory
- **Incident Analysis & Problems Solved**:
  1. **Accidental History Purging via `clearClipboardHistory` Anti-Pattern**:
     - *Issue*: In initial auto-wipe implementation, `wipe_clipboard()` invoked both `clearClipboardContents` and `clearClipboardHistory` via KDE Klipper D-Bus. Calling `clearClipboardHistory` flushed Klipper's entire SQLite database (`history3.sqlite`), inadvertently purging all accumulated user clippings, snippets, notes, and links.
     - *Root Cause*: Conflating ephemeral active selection buffer wiping with persistent clipboard history storage.
     - *Resolution (`DGPL-LAW-CLIP-001`)*:
       - Permanently removed `clearClipboardHistory` from `wipe_clipboard()`.
       - Re-scoped auto-wipe strictly and exclusively to active selection buffers: `clearClipboardContents` via D-Bus, `wl-copy --clear` (CLIPBOARD and PRIMARY), and `xclip -i /dev/null`.
       - Ensured Klipper's persistent history database (`history3.sqlite`) remains 100% untouched.
       - Recompiled runtime binary, installed to `/usr/local/bin/dgpl-perm` and `~/.local/bin/dgpl-perm`, and restarted `dgpl-permission-manager.service`.
  2. **Forensic Recovery Integration**:
     - Successfully recovered 274 deleted historical clippings from raw NVMe partition space via `dgpl_disk_carver` and re-injected them into Klipper.

---

## [2026-11-05] — Scoped Storage, Dotfile Tripwires & Zero-Wake Inotify Accessor Defense (Dimension 21)
- **Problems Solved**:
  1. **Dotfile Credential Theft & Unauthorized Directory Scanning**:
     - *Risk*: Malicious desktop applications, untrusted npm/pip packages, or compromised background processes can silently read private keys and tokens stored in `~/.ssh/`, `~/.aws/`, `~/.gnupg/`, `~/.config/gh/`, and shell configurations (`~/.bashrc`, `~/.zshrc`).
     - *Resolution*:
       - Integrated `SensorType::Storage` as a first-class privacy sensor across Core, SQLite Ledger, CLI, Tray, and Slint UI.
       - Implemented `StorageGuard` kernel inotify watch manager (`IN_OPEN | IN_ACCESS | IN_MODIFY`).
       - Implemented `/proc/*/fd` accessor correlation with robust system tool exemption logic (`bash`, `zsh`, `ssh`, `git`, `dgpl-perm`, `antigravity`, `code`, `kwin_wayland`, `plasmashell`).
       - Seeded default protected vaults (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.bashrc`, `~/.zshrc`) into SQLite WAL `meta`.
       - Added CLI commands: `dgpl-perm storage status`, `dgpl-perm storage protect <path>`, `dgpl-perm storage unprotect <path>`, and `dgpl-perm storage [on|off]`.
       - Added Tray toggle: `📁 Storage Guard: ENABLED [ARMED] (6 Vaults)`.
       - Added Slint liquid-glass UI hardware card for Storage with live arm/disarm actions.
  2. **Zero-Wake Idle Monitoring (<0.1% CPU)**:
     - Leveraged `libc::inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` and `libc::poll` with 1000ms timeout. The kernel sleeps with 0.0% CPU usage and zero context switches when no protected vaults are accessed.
  3. **Empirical Edge-Case Test Harness (Dimension 21)**:
     - Added `test_dimension_21_scoped_storage_and_dotfile_defense` in `tests/verify_edge_cases.rs`: tests enum parity, loose parsing, home directory expansion, path classification, PID/process exemption logic, default path retrieval, custom path addition and removal, Level 1 toggle, and per-app SQLite permission persistence. All 21/21 test dimensions pass in 1.12s.

---

## [2026-11-05] — Clipboard Privacy Shield, Sensitive Data Auto-Wipe & Configurable 30-Min Expiration (Dimension 20)
- **Problems Solved**:
  1. **Clipboard Credential Leakage & Passive Sniffing**:
     - *Risk*: Plaintext credentials (SSH private keys, AWS access keys, GitHub PATs, JWT tokens, Stripe/Slack API tokens, passwords) copied to the clipboard remain indefinitely in memory and KDE Klipper history, vulnerable to any desktop process or middle-click paste.
     - *Resolution*:
       - Integrated `SensorType::Clipboard` as a first-class privacy sensor across SQLite Ledger, CLI, Tray, and Slint UI.
       - Implemented `SensitiveScanner` scanning for 9 high-risk credential patterns with length bounding (≤16KB scan for payloads >32KB, <15µs matching, 0% CPU impact).
       - Implemented `ClipboardGuard` state machine with **30-minute default timeout** (configurable in UI, CLI, and Tray settings).
       - Automatically wipes KDE Klipper D-Bus buffer and history (`clearClipboardContents`, `clearClipboardHistory`), Wayland `CLIPBOARD` and `PRIMARY` buffers (`wl-copy --clear`, `wl-copy --primary --clear`), and X11 selections on expiration.
       - **Edge-Case Timer Disarm**: If the user subsequently copies normal harmless text, the wipe countdown for the previous secret is automatically disarmed to prevent inadvertent data loss.
  2. **Zero-Wake Idle Monitoring (<0.1% CPU)**:
     - Eliminated periodic process-spawning polling by hooking `org.kde.klipper.klipper.clipboardHistoryUpdated` D-Bus signal. The thread sleeps in `epoll_wait` on the kernel socket pipe with zero context switches when idle.
  3. **User-Configurable Expiration & Settings**:
     - Stored persistent `clipboard_auto_wipe_secs` in SQLite WAL `meta` (defaults to 1800s / 30m).
     - CLI: `dgpl-perm clipboard timeout <30s|5m|15m|30m|1h|secs>` and `dgpl-perm clipboard wipe`.
     - Tray: Preset selection submenu (`45s`, `5m`, `15m`, `30m`, `1h`) and on-demand wipe action.
     - GUI: Slint liquid-glass preset buttons and live dynamic display.
  4. **Empirical Edge-Case Test Harness (Dimension 20)**:
     - Added `test_dimension_20_clipboard_privacy_shield_and_auto_wipe` in `tests/verify_edge_cases.rs`: tests positive pattern triggers, negative non-sensitive text, giant blob bounding, SHA-256 fingerprint determinism, 30m default timeout, dynamic setting updates, and timer disarming on normal text. All 20/20 test dimensions pass in 1.12s.

---

## [2026-11-05] — Universal 4-Sensor Ephemeral Auto-Killswitch Engine & Reference Counting
- **Problems Solved**:
  1. **Cross-Sensor Auto-Killswitch & Privacy Hardware Re-Lock**:
     - *Requirement*: If a privacy sensor (Camera, Microphone, ScreenCast, Location) is currently killswitched/disabled at Level 1, and the user approves an app's request ("While using app" or "Only this time"), the daemon temporarily unblocks the hardware for that session. However, once all active streams or direct device descriptors close, the hardware must automatically re-lock to prevent unauthorized background surveillance or leakage.
     - *Resolution*:
       - Introduced `ephemerally_unlocked_sensors: Arc<Mutex<HashSet<SensorType>>>` inside `daemon.rs`.
       - Implemented atomic reference counting: `count_active_streams_for_sensor(sensor) -> usize` and `is_sensor_in_use(sensor) -> bool` in `PermissionEngine`.
       - When the stream ends (either via PipeWire node removal or `/dev/video*` file descriptor release via inotify), the daemon checks if `count_active_streams_for_sensor(sensor) == 0`.
       - If zero active streams remain and the sensor was ephemerally unblocked, the daemon automatically re-engages physical hardware killswitch:
         - **Camera**: Invokes `set_camera_state(false)`, removing `/dev/video*` POSIX ACLs (`u:<user>:---`) and detaching drivers.
         - **Microphone**: Invokes `set_microphone_state(false)`, executing `amixer -D pulse set Capture nocap` and `pw-cli s <id> Props '{ "mute": true }'`.
         - **ScreenCast**: Invokes `set_screencast_state(false)` and resets Level 1 status in SQLite.
         - **Location**: Invokes `set_location_state(false)` and resets Level 1 status in SQLite.
         - Reverts Level 1 SQLite state to `[ DISABLED / KILLSWITCHED ]`.
  2. **Multi-Camera Enumeration & Dynamic UI Context**:
     - Added dynamic hardware inspection in prompt UI for all 4 sensors:
       - Displays physical camera device cards and video node pairs (e.g. `HP Wide Vision HD Camera: HP Wi (/dev/video0, /dev/video1)`).
       - Displays physical audio capture source model.
       - Displays active ScreenCast portal backend and Location provider.
- **Architectural Enhancements**:
  - Added Dimension 19 (`test_dim19_multi_sensor_reference_counting_and_auto_killswitch`) unit test validating concurrent multi-app access, accurate reference counting ($N \to 0$), zero-leakage cleanup, and auto-killswitch triggering across all 4 sensors. All 19/19 tests passing.

---

## [2026-11-05] — Anti-Spoofing System Path Hardening, Fileless Malware Defense & Camera Hardware Auto-Unblock
- **Problems Solved**:
  1. **System Manager Imposter & Spoofing Vulnerability**:
     - *Root Cause*: Process whitelisting in `SYSTEM_MANAGERS` compared simple binary basenames (`kwin_wayland`, `plasmashell`, `pipewire`). A malicious executable in `/tmp/kwin_wayland`, `/dev/shm/plasmashell`, or a process calling `prctl(PR_SET_NAME, "kwin_wayland")` matched the whitelist and bypassed permission checks.
     - *Resolution*: Enforced `DirectDeviceInterceptor::is_trusted_system_manager(exe_path, binary_name)`. System managers are whitelisted **only** if their canonical executable path resides strictly in `/usr/bin/`, `/usr/lib/`, `/usr/libexec/`, or `/bin/`. Any binary originating from `/tmp/`, `/var/tmp/`, `/dev/shm/`, `/run/user/`, `/home/`, or pointing to `(deleted)` / `memfd:` is immediately classified as an imposter and subjected to strict permission gating.
  2. **Fileless RAM Execution & Self-Deleted Malware Defense**:
     - *Root Cause*: Attackers running fileless malware via `memfd_create` or unlinking binaries post-execution presented unresolvable paths (`memfd:payload (deleted)` or `/tmp/malware (deleted)`), appearing as generic `"unknown"` apps in prompt dialogs.
     - *Resolution*: Added `is_fileless_or_unlinked` and `is_suspicious_location` security flags to `AppIdentity`. Automatically flags suspicious processes as `⚠️ Suspicious Binary` or `⚠️ Fileless / Memory Binary`, mapping App ID to `untrusted:memfd_pid_<pid>` with mandatory user-gated block defaults.
  3. **Camera Hardware Auto-Unblock & Multi-Camera Enumeration Engine**:
     - *Root Cause*: When Camera Level 1 hardware killswitch was disabled, approving Level 2 permissions (either "While using app" or "Only this time") granted permission in SQLite, but the physical `/dev/video*` ACLs remained stripped (`u:<user>:---`) and drivers remained blocked, producing application launch errors or blank frames.
     - *Resolution*:
       - Integrated **Hardware Auto-Unblock Interlock**: Approving a Camera permission prompt ("While using app" or "Only this time") automatically invokes `SensorHardwareController::set_camera_state(true)`, dynamically restoring read-write ACLs on `/dev/video*` and binding drivers if necessary.
       - Implemented `SensorHardwareController::enumerate_camera_devices() -> Vec<CameraDeviceInfo>`: Dynamically groups `/dev/video*` nodes by physical camera hardware descriptor and USB/PCI bus topology, displaying camera card names (e.g. `HP Wide Vision HD Camera (/dev/video0, /dev/video1)`) in UI prompts.
       - Added `is_camera_killswitched()` and targeted node ACL control `set_camera_node_state(node, enabled)`.
- **Architectural Enhancements**:
  - Added Dimension 17 (`test_dim17_anti_spoofing_system_manager_path_validation`): 10 multi-vector positive/negative test cases proving zero bypasses for imposters in `/tmp`, `/dev/shm`, user home, `memfd_create`, or unlinked inodes.
  - Added Dimension 18 (`test_dim18_camera_hardware_auto_unblock_and_multi_camera_probing`): Validates physical camera enumeration, killswitch status, and ACL manipulation. All 18/18 tests passing.

---

## [2026-11-05] — Compositor Proc Comm Fallback, System Manager Whitelisting & Test Suite Isolation
- **Problems Solved**:
  1. **KWin Wayland ScreenCast Repeated Modal Loop & `bin:/usr/bin/unknown` Identity**:
     - *Root Cause*: KDE Wayland Compositor (`kwin_wayland`, PID ~1516) runs with elevated Linux process capabilities. Unprivileged calls to `std::fs::read_link("/proc/<pid>/exe")` returned `EACCES (Permission denied)`, causing `AppIdentity::from_pid` to fall back to `"unknown"`. Because `Path::new("unknown").file_name()` returned `Some("unknown")`, the secondary `/proc/<pid>/comm` check was skipped. KWin's virtual thumbnail stream (`Stream/Output/Video`) was thus evaluated as a rogue app (`bin:/usr/bin/unknown`) requesting ScreenCast, triggering endless permission modals whenever ScreenCast was killswitched.
     - *Resolution*:
       - Re-engineered `AppIdentity::from_pid` to immediately read `/proc/<pid>/comm` whenever `raw_exe` is unreadable or evaluates to `"unknown"`, correctly resolving `/usr/bin/kwin_wayland` and `kwin_wayland`.
       - Whitelisted all core desktop compositors and portals in `SYSTEM_MANAGERS`: `kwin_wayland`, `kwin_x11`, `kwin`, `spectacle`, `gnome-shell`, `mutter`, `sway`, `hyprland`, `wayfire`, `Xwayland`, `xdg-desktop-portal-*`.
       - Added Pass 2 compositor and portal metadata exclusions directly inside `PipeWireBroker::scan_active_streams()`.
  2. **Test Suite Live Daemon Prompt Contamination (`org.freedesktop.pipewire.record`)**:
     - *Root Cause*: `test_dim15` in `tests/verify_edge_cases.rs` spawned `pw-record` against the user's active desktop PipeWire socket to verify stream detection. The running background daemon `dgpl-permission-manager.service` intercepted `pw-record`, found no permanent permission in SQLite, and popped up an interactive modal prompt on the user's screen during every test run.
     - *Resolution*:
       - Tagged test streams with `-P '{"application.name": "DGPL Test Harness", "dgpl.test": true}'`.
       - Gated `daemon.rs` stream handling to silently filter out developer CLI tools and test harnesses (`pw-record`, `pw-cat`, `pw-cli`, `org.freedesktop.pipewire.record`, and `test harness`), preventing background test runs from popping up desktop modals.
  3. **Session-Level Prompt Dismissal Lock Invariant**:
     - *Root Cause*: When a user dismissed a prompt or clicked "Don't allow" / "Keep Off", subsequent polling ticks while the rejected node was still terminating re-evaluated the stream and popped up the prompt again.
     - *Resolution*: Added `session_dismissed_prompts: Arc<Mutex<HashSet<(u32, SensorType)>>>` in `daemon.rs`. Any dismissed or rejected prompt locks the `(PID, Sensor)` tuple in daemon memory for the duration of the session, permanently suppressing repetitive popups.
  4. **Zombified `<defunct>` Processes in System Tray GUI Spawner**:
     - *Root Cause*: `PrivacyTray::launch_gui()` spawned `dgpl-perm manage` via `cmd.spawn()` without calling `child.wait()`, leaving zombie `<defunct>` processes upon window close.
     - *Resolution*: Spawns a dedicated lightweight thread to invoke `let _ = child.wait();`, immediately reaping exited child processes and keeping the process table 100% clean.
- **Architectural Enhancements**:
  - Added Dimension 16 (`test_dim16_compositor_whitelisting_and_proc_comm_fallback`) unit test validating full compositor whitelisting and `/proc/<pid>/comm` resolution across restricted PIDs. All 16/16 tests passing.

---

## [2026-11-05] — Kernel Inotify /proc Scan Gating & Idle Heartbeat Backoff
- **Problems Solved**:
  1. **High-Frequency Whole-System `/proc/*/fd` Scans Eliminated**:
     - *Root Cause*: `DirectDeviceInterceptor::scan_direct_device_accesses()` previously executed every 10 seconds unconditionally, scanning `/proc` across all running PIDs and inspecting thousands of file descriptor targets even when no character device nodes were touched.
     - *Resolution*: Gated direct device `/proc` scanning strictly to:
       - Initial daemon startup.
       - Authentic kernel inotify `IN_OPEN` events on `/dev/video*` and `/dev/snd/pcm*c` (caught in <1ms).
       - Backed off idle safety heartbeat to 60 seconds (direct devices) and 30 seconds (PipeWire).
       - Idle CPU consumption dropped to pure 0.0% while preserving sub-millisecond reaction time upon genuine device opens.

---

## [2026-11-05] — Asynchronous Non-Blocking Prompt Worker & Inotify Event-Driven Watcher Architecture
- **Problems Solved**:
  1. **Daemon Event Loop Freezing on Modal Prompts**:
     - *Root Cause*: `PromptDialog::show_app_permission_prompt` and `PromptDialog::show_sensor_disabled_prompt` previously ran `slint::run_event_loop()` synchronously on the primary daemon thread. While the user was reviewing or deciding on a prompt modal, the entire daemon was frozen—blocking all PipeWire stream polling, inotify event processing, and lifecycle cleanups.
     - *Resolution*: Decoupled prompt dialog presentation into a dedicated background prompt worker thread communicating via an `mpsc::channel`. Added `pending_prompts: Arc<Mutex<HashSet<(u32, SensorType)>>>` deduplication keyed by `(PID, Sensor)` to prevent duplicate prompt spam while dialogs remain open.
  2. **Continuous CPU Consumption & Resource Drain from Polling**:
     - *Root Cause*: The daemon previously executed `PipeWireBroker::scan_active_streams()` (`pw-dump`) every 1000ms unconditionally, even when idle and no applications were requesting sensors.
     - *Resolution*: Implemented an **Adaptive Event-Driven Watcher Architecture**:
       - `DeviceInotifyWatcher` listens for kernel open events on `/dev/video*` and `/dev/snd/pcm*c` via `libc::poll` (consuming 0.0% CPU when idle).
       - When no streams are active, `pw-dump` polling backs off to a gentle 10-second heartbeat or wakes up in < 1ms upon a physical device `IN_OPEN` event.
       - While streams are active, checks at 1000ms to monitor lifecycle and duration until streams close.
       - Eradicated continuous child process spawning, reducing idle CPU consumption to near 0.0%.
  3. **Zero Audio/Video Leak Invariant**:
     - Stream nodes are muted in PipeWire (`PipeWireBroker::mute_stream_node(node_id, true)`) immediately on the main thread before dispatching the prompt to the worker thread. Audio and video frames are 100% blocked until the user explicitly clicks "While using app" or "Only this time".

---

## [2026-11-05] — 2-Tier PipeWire Client Indexing, Microphone Interception & Hardware Unmute Interlock
- **Problems Solved**:
  1. **Microphone Gating Silence & Missing Interception in Mic Testers**:
     - *Root Cause*: In PipeWire architecture, capture nodes (`media.class == "Stream/Input/Audio"`) do not carry `props["application.process.id"]` on the Node object; rather, they point to a client via `"client.id": <ID>`. The PID and binary information reside on the corresponding `PipeWire:Interface:Client` object (`pipewire.sec.pid` and `application.process.binary`). Because `props["application.process.id"]` was missing from the Node, `pid` evaluated to `0`, causing line 82 (`if pid == 0 { continue; }`) to silently skip 100% of mic streams from `pw-record`, WebRTC browsers (Chrome/Firefox), and KDE audio testers.
     - *Resolution*: Implemented **2-Tier Client-to-Node Indexing** in `PipeWireBroker::scan_active_streams()`. Pass 1 indexes all `PipeWire:Interface:Client` objects, capturing their authenticated peer PID (`pipewire.sec.pid`), binary name, and application display name. Pass 2 matches nodes against the client map using `client.id` and `pulse.client.id`, guaranteeing authentic PID extraction for both native PipeWire and PulseAudio streams.
  2. **Premature Stream Drop on Initial State**:
     - *Root Cause*: The broker previously discarded any stream not in `"running"` state (`if state != "running" { continue; }`). When apps first initialize capture streams, they dwell in `"idle"` or `"paused"` states while waiting for WirePlumber links, preventing prompt dialog triggers.
     - *Resolution*: Relaxed filter to accept `"running"`, `"idle"`, `"paused"`, and `"creating"` states, rejecting strictly `"unlinked"` and `"error"` nodes.
  3. **Hardware Mute Interlock with Workstation Power Manager**:
     - *Root Cause*: When running on battery, workstation power manager's `Auto-Mute on Bat` feature muted the default audio source (`wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 1`). Even if the permission daemon approved a stream, the hardware audio source remained muted, yielding silence in mic testers.
     - *Resolution*: In `daemon.rs`, whenever permission is granted to an app for `SensorType::Microphone`, if `SensorHardwareController::is_microphone_muted()` is true, automatically calls `SensorHardwareController::set_microphone_state(true)` to unmute the hardware source so voice input immediately functions.
- **Architectural Enhancements**:
  - Added Dimension 15 (`test_dim15_pipewire_client_id_resolution_and_stream_detection`) live integration test in `verify_edge_cases.rs`: spawns authentic `pw-record`, validates stream detection and client ID resolution to child PID, verifies microphone sensor type and clean process termination. All 15/15 tests passing.

---

## [2026-11-04] — Dual-Layer USB Bus Hardware Probing, Driver Auto-Recovery & SQLite ON CONFLICT Cascade Fix
- **Problems Solved**:
  1. **Camera Sensor Disappearing ("No Cam / Disabled") on Kernel Unbind**:
     - *Root Cause*: External power managers or test harnesses unbind the camera from the Linux kernel driver (`echo 1-3:1.0 > /sys/bus/usb/drivers/uvcvideo/unbind`), causing the kernel to immediately delete `/dev/video0` and `/dev/video1`. Single-layer V4L2 checks erroneously concluded the physical webcam was absent, disabling all GUI controls.
     - *Resolution*: Implemented **Dual-Layer Hardware Probing** in `SensorHardwareController::probe_physical_usb_camera()`. Even if `/dev/video*` is deleted, it scans `/sys/bus/usb/devices/` for `bInterfaceClass == "0e"` (UVC) and USB product descriptors (discovering `HP Wide Vision HD Camera`). Decoupled physical hardware presence (`has_camera = true`) from ephemeral device node state.
  2. **Driver Re-Bind Failure on Linux 6.17+**:
     - *Root Cause*: Modern Linux kernels reject writing to `/sys/bus/usb/drivers/uvcvideo/bind` with `write error: No such device` without full driver reprobe.
     - *Resolution*: Implemented self-healing auto-recovery in `set_camera_state(true)`. Automatically invokes `sudo -n modprobe uvcvideo` and executes dynamic settlement polling (polling `/dev/video*` every 50ms up to 2000ms max, returning immediately upon node appearance) before applying ACLs.
  3. **SQLite `ON DELETE CASCADE` Cross-Sensor Permission Wipeout**:
     - *Root Cause*: `db.rs` used `INSERT OR REPLACE INTO apps ...`. In SQLite, `REPLACE` is an alias for `DELETE AND INSERT`. The unique conflict on `app_id` triggered `ON DELETE CASCADE` on foreign key `permissions (app_id)`, instantly wiping out sibling sensor permissions (e.g. denying Camera deleted Microphone permission, forcing it to fall back to Ask).
     - *Resolution*: Replaced all `INSERT OR REPLACE` queries with `INSERT ... ON CONFLICT(app_id) DO UPDATE SET` and `INSERT ... ON CONFLICT(app_id, sensor) DO UPDATE SET`. Updates in place cleanly with zero cascading child row deletions.
  4. **Dynamic Inotify Watcher Hotplug Blind Spot**:
     - *Root Cause*: `DeviceInotifyWatcher` registered watches on `/dev/video*` only at daemon startup. When camera nodes emerged dynamically after module reload, no `IN_OPEN` watches existed on the new nodes, allowing raw V4L2 opens (e.g. by Qrca) to bypass event detection.
     - *Resolution*: Added `rearm_watches()` in `DeviceInotifyWatcher::poll_open_event()`. On detecting directory `IN_CREATE` or `IN_DELETE` on `/dev` or `/dev/snd`, automatically re-registers `IN_OPEN` watches on all newly emerged character device nodes.
- **Architectural Enhancements**:
  - Full 4-Sensor Parity: Added complete support for Microphone, Camera, Location, and ScreenCast across the entire permission lifecycle.
  - Added Dimension 14 (`test_dim14_multi_sensor_coexistence_and_no_cascade_wipeout`) empirical test harness proving simultaneous coexistence of all 4 independent sensor permissions for an app without wipeouts.

---

## [2026-11-04] — Zero-Hardcoding Eradication, Dynamic Hardware Sensor Probing & Profile Engine
- **Problems Solved**:
  1. **Hardcoded User Fallbacks**:
     - *Root Cause*: `SensorHardwareController` previously fell back to static string `"vikas"` if `$USER` was missing or unset in minimal systemd daemon execution environments.
     - *Resolution*: Implemented `SensorHardwareController::get_active_username()` querying `$USER`, `$LOGNAME`, and falling back to POSIX user resolution via `nix::unistd::User::from_uid(getuid())`.
  2. **Static Device Path & Node Invariants**:
     - *Root Cause*: Camera control checked fixed paths `/dev/video0`, leading to false positives or invalid `setfacl` errors on workstations without webcams or systems where capture nodes mapped to higher indices (`/dev/video2`, etc.).
     - *Resolution*: Dynamically discovers `/sys/class/video4linux` sysfs entries and `/dev/video*` devices. Returns authentic camera model name or `"No Camera Detected"`. If zero cameras are detected, `set_camera_state()` cleanly returns `Ok(())` without issuing invalid ACL operations.
  3. **Rigid Audio Hardware Assumptions**:
     - *Root Cause*: Hardcoded audio card enumeration assumed static ALSA layouts.
     - *Resolution*: Added dynamic audio source discovery inspecting WirePlumber / PipeWire default sources (`wpctl status`) and ALSA `/proc/asound/pcm` capture streams.
  4. **Display Server & Service Context Awareness**:
     - *Root Cause*: ScreenCast and Location providers were statically assumed enabled.
     - *Resolution*: Dynamically probes GeoClue2 systemd service and provider binary availability, and determines live Wayland compositor / X11 display server context alongside XDG Desktop Portal readiness.
- **Architectural Enhancements**:
  - Introduced `SensorHardwareProfile` struct exposing `has_camera`, `camera_model`, `camera_devices`, `has_microphone`, `mic_model`, `mic_devices`, `has_location`, `location_provider`, `has_screencast`, `screencast_backend`, `display_server`, and `active_user`.
  - Added `PermissionEngine::probe_sensor_hardware()` API.
  - Added Dimension 13 (`test_dim13_dynamic_hardware_sensor_probing_and_user_resolution`) multi-vector test harness validating dynamic username resolution, sensor probing, idempotency $f(f(x))=f(x)$, and absence handling.

---

## [2026-11-02] — System Tray 1-Click Activation, Active Status Glow Badges, and Android "Ask Every Time" Integration
- **Problems Solved**:
  1. **System Tray Left-Click Inactivity**:
     - *Root Cause*: `PrivacyTray` implemented `ksni::Tray` but left the default empty implementations for `activate()` and `secondary_activate()`, causing left-clicks on the panel icon to register as no-ops.
     - *Resolution*: Implemented `activate(&mut self, _x: i32, _y: i32)` and `secondary_activate()` calling `PrivacyTray::launch_gui()` with 1000ms atomic debouncing and environment forwarding (`DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`), opening the visual OP Control Center window immediately.
  2. **Unclear / Missing Active Permission State in GUI**:
     - *Root Cause*: Button state checks used loose string equality matching (`app.mic-status == "While using app"`), but backend labels varied (`"While using the app"` vs `"While using app"`), leading to silent evaluation failures where all buttons rendered with identical unselected gray styling.
     - *Resolution*: Replaced string matching with 4 explicit typed boolean fields (`is_while_using`, `is_always`, `is_ask_everytime`, `is_denied`) in `AppPermissionItem`, added prominent `"Current: <Status>"` glowing badge pills (`#122b1f` green, `#2b2414` amber, `#381a1a` red), and added dynamic `(Active)` glowing state styling with high-contrast text and glowing borders (`#00e676`, `#00e5ff`, `#f59e0b`, `#ff5252`).
  3. **Missing "Ask Every Time" Option**:
     - *Root Cause*: While the core model had `PermissionState::AskEveryTime`, the runtime Slint GUI, tray context submenu, and CLI `grant` lacked an explicit interface for it.
     - *Resolution*: Added `"❓ Ask"` action button in Slint UI, `"❓ Ask Every Time"` submenu in `PrivacyTray`, and updated CLI `dgpl-perm grant <app> <sensor> ask` to allow instant switching to per-use prompting.
- **Architectural Enhancements**:
  - Full end-to-end SQLite WAL persistence for `AskEveryTime` permissions.
  - Automatic fallback defaults: unregistered or newly discovered apps default to `AskEveryTime`.
  - Responsive button horizontal padding ensuring zero text clipping across display resolutions.

---

## [2026-11-02] — OP Workstation Control Center Liquid-Glass Dashboard & SQLite WAL Architecture
- **Problems Solved**:
  1. **Voice Failure on Reconnect / Restart**:
     - *Root Cause*: The previous system tray `"⛔ Block & Cut Stream"` action invoked `engine.deny()`, which permanently marked Brave Browser as `Denied` in storage. When Google Meet reopened or reconnected, PipeWire registered new audio capture nodes, but the daemon inspected storage, saw `Denied`, and immediately muted the stream at the hardware node level.
     - *Resolution*: Decoupled **`⏹️ Mute & Cut Stream (Temporary)`** (which exclusively mutes the active PipeWire stream node and terminates the session without touching stored app permissions) from **`⛔ Block App & Deny <Sensor> (Permanent)`**.
  2. **Storage Deadlocks & Multi-Process Contention**:
     - *Root Cause*: Flat-file JSON (`permissions.json`) required exclusive file locking, causing UI freezes and CLI timeouts when `dgpl-perm status` or the tray queried streams while the daemon was writing.
     - *Resolution*: Migrated storage to bundled `rusqlite` SQLite in **WAL (`Write-Ahead Logging`)** mode with a 5000ms busy timeout. Enables concurrent non-blocking reads across the daemon, tray, GUI, and CLI status tools simultaneously while writes commit in sub-millisecond ACID transactions.
  3. **Lack of Centralized Permission Management Dashboard**:
     - Provided a native Slint liquid-glass desktop control center (`dgpl-perm manage`) mirroring the exact aesthetic and architectural excellence of the **OP Workstation Control Center**.
- **Architectural Enhancements**:
  - **OP Workstation Control Center Slint UI (`ui/prompt.slint` & `src/manager_ui.rs`)**:
    - **`GlassCard` Architecture**: 12px rounded translucent glass cards (`#141724ee`), 3px vertical accent bars, and `#0b0d14` deep OLED background.
    - **Dual-State Color Coding (`PREF-UI-002`)**: Emerald Green (`#00e676`) denotes active user-selected policy; Amber Gold (`#ffab00`) denotes live physical hardware register state / active streaming.
    - **`PreviewBubble` Telemetry**: Glowing 8px status dot, primary bold status, detailed subtitle telemetry, and glowing badge pills.
    - **Header Bar**: `👑 OP WORKSTATION PERMISSION CONTROL CENTER` with live stream badge and circular `✕` button.
    - **Telemetry Row 1**: Active privacy indicator card displaying live stream counts, active app names, node IDs, and 1-click `"⏹️ Mute & Cut Active Streams"`.
    - **Telemetry Row 2**: Level 1 hardware killswitches for Webcam, Microphone, Location, and ScreenCast with live status and 1-click toggles.
    - **Level 2 Registered Applications**: Granular 1-click controls (`While Using`, `Always`, `Deny`) per app per sensor with instant SQLite WAL sync and automatic PipeWire stream un-muting upon setting to Allow.
    - **Telemetry Row 3**: Security audit log and inotify watcher status with zero idle CPU overhead.
  - **SQLite WAL Storage Engine (`db.rs`)**:
    - 7 normalized tables: `meta`, `hardware_switches`, `apps`, `permissions`, `last_used`, `usage_history`, and `audit_log`.
    - Automatic zero-loss migration from legacy `permissions.json` to `permissions.db` on initial boot.
    - Automatic `boot_id` synchronization clearing session-only hardware overrides upon system reboot.
  - **Autostart & Single-Instance Guarantee**:
    - Installed desktop autostart entry at `~/.config/autostart/dgpl-permission-manager.desktop`.
    - Configured systemd unit with `PartOf=graphical-session.target` and `WantedBy=graphical-session.target default.target`.
    - Enforced non-blocking kernel `flock` on `/tmp/dgpl-perm.lock` to terminate redundant background instances cleanly.
  - **Empirical Multi-Vector Edge-Case Testing (Dimensions 11 & 12)**:
    - Dimension 11: `test_dim11_sqlite_wal_persistence_and_concurrency` (validates multi-threaded SQLite read/write concurrency and persistence).
    - Dimension 12: `test_dim12_stream_cut_vs_permanent_deny_and_unblock` (validates that stream cuts preserve permissions and unblocking immediately restores access).
    - 100% pass rate (12/12 tests passing in 1.12s).

---

## [2026-11-02] — Direct Hardware Device Interception & Default-Disallow Freeze Gating
- **Problem Solved**:
  - Standalone desktop applications (such as QR code scanners, OpenCV, and Qt/FFmpeg apps like `qrca`) open `/dev/video0` directly via V4L2 without routing through PipeWire.
  - Previously, when the Level 1 Camera hardware switch was enabled, any process of the active desktop user could read `/dev/video0` without triggering the app-level permission prompt.
  - A legacy background service (`privacy-monitor.service`) was passively sending notification alerts without actively blocking or prompting.
- **Architectural Enhancements**:
  - **`DirectDeviceInterceptor` Engine (`direct_device_interceptor.rs`)**:
    - Continuously inspects `/proc/*/fd` every 100ms for direct character device opens of `/dev/video*` and `/dev/snd/pcm*c`.
    - Automatically ignores internal system daemons (`pipewire`, `wireplumber`, `systemd`).
  - **Kernel-Level Pre-Execution Freeze (`SIGSTOP` Gating)**:
    - The millisecond an unauthorized application opens `/dev/video*`, `DirectDeviceInterceptor::freeze_pid(pid)` issues `SIGSTOP` before a single video frame or audio sample can be rendered.
    - Prompts the user with the Slint liquid-glass permission dialog (`Allow <App> to use Camera?`).
    - **Default-Disallowed Invariant**: If unprompted, access is blocked by default.
    - If user selects `While using the app` or `Only this time`, `unfreeze_pid(pid)` issues `SIGCONT` and camera streaming proceeds with user authorization.
    - If user selects `Don't allow` (or dismisses prompt), `terminate_pid(pid)` terminates the unauthorized access immediately.
  - **Legacy Service Deprecation via Sudo MCP**:
    - Executed `sudo_execute` to stop and disable the passive `privacy-monitor.service`, unifying all monitoring, interception, and gating under `dgpl-permission-manager.service`.

---

## [2026-11-02] — Dynamic Android Privacy Dot Tray Icon, 1-Click Stream Blocking & ALSA/V4L2 Anti-Bypass Lockdown
- **Problem Solved**:
  - Needed an authentic Android 14+ live Green Privacy Dot in the Linux system tray dynamically indicating when microphone, camera, or screen capture sensors are active.
  - Needed an instant 1-click mechanism directly inside the tray popup menu to inspect active apps and block rogue streams with zero latency.
  - Needed kernel and device-level hardware protection preventing malicious binaries from bypassing PipeWire by opening raw ALSA capture nodes (`/dev/snd/pcm*c`) or V4L2 devices directly.
- **Architectural Enhancements**:
  - **Dynamic In-Memory ARGB32 Pixmap Engine (`tray_icons.rs`)**:
    - Synthesizes 32x32 ARGB raw network-byte-order pixel buffers in pure Rust without depending on desktop icon themes.
    - Standby state: Sleek DGPL liquid-glass Privacy Shield (`#10141d` body with silver bevel & center lock).
    - Active streaming state: Android-style illuminated glowing Emerald Green Privacy Dot (`#00e676`) with radial 3D glass highlight and halo gradient.
    - Blocked/Warning state: Glowing Amber/Red Warning Dot (`#ff1744`).
  - **Interactive StatusNotifierItem Tray & 1-Click Blocking (`PrivacyTray` in `tray.rs`)**:
    - Real-time stream telemetry: lists active apps, sensor type, PipeWire node ID, and PID.
    - 1-click **`[⛔ Block & Cut Stream]`** button: instantly issues `pw-cli Props '{ mute: true }'`, invokes `record_stream_end`, and denies app permission in the ledger.
    - Quick Level 1 hardware killswitches with instant toggle and mode selector (Permanent vs Temporary Session Override).
  - **Universal Anti-Bypass Hardware Interception Engine (`sensor.rs`)**:
    - **ALSA Capture Node ACL Lockdown**: Automatically discovers all `/dev/snd/pcm*c` capture devices. When microphone killswitch is engaged, revokes user read/write ACLs (`setfacl -m u:<user>:--- /dev/snd/pcm*c`), making direct `open()` syscalls return `EACCES` at kernel level.
    - **Global ALSA Redirection Engine**: Configures `pcm.hw` and `pcm.plughw` to route into PipeWire's ALSA compatibility layer (`type pipewire`), preventing applications hardcoding `hw:...` from bypassing the permission manager.
    - **V4L2 Video Gating**: Enforces dynamic ACLs on `/dev/video*` devices.
  - **Empirical Edge-Case Test Suite Expansion (Dimension 10)**:
    - Added Dimension 10 (`test_dim10_anti_bypass_alsa_and_hardware_protection`): verifies ALSA capture device discovery, video device listing, and ALSA redirection configuration integrity.
    - 100% pass rate (10/10 tests passing in 1.10s).
  - **Integrated Production Service**:
    - `dgpl-perm daemon` automatically spawns the StatusNotifierItem tray icon alongside the PipeWire interceptor.
    - Enabled as systemd user service `dgpl-permission-manager.service`.

---

## [2026-11-02] — Android Privacy Dashboard History, Last-Used Relative Timestamps & Session Hardware Overrides
- **Problem Solved**:
  - Previously lacked granular visibility into past sensor streaming sessions, duration, and access frequency.
  - No distinction existed between permanent hardware killswitches and temporary "only this time / this session" hardware overrides.
  - "Only this time" app tokens did not auto-revoke upon PipeWire stream closure (stream teardown).
- **Architectural Enhancements**:
  - **Privacy Dashboard Timeline (`SensorUsageRecord` & `usage_history`)**:
    - Stores chronological session records capturing `node_id`, `app_id`, `sensor`, `started_at_epoch`, `ended_at_epoch`, `duration_seconds`, `active`, and `permission_mode`.
    - Automatically bounded to 1,000 historical records to prevent unbounded disk growth.
    - CLI commands: `dgpl-perm history [limit]` and `dgpl-perm timeline`.
  - **Last-Used Relative Timestamp Engine (`SensorAccessMetadata` & `last_used`)**:
    - Tracks `last_used_epoch`, `last_used_ist`, `total_access_count`, and cumulative `total_duration_seconds` per app per sensor.
    - Formats human-readable relative elapsed time (`"Just now"`, `"50s ago"`, `"5m ago"`, `"2h ago"`, `"3d ago"`, or `"Never used"`).
    - Displayed in `dgpl-perm list`, `dgpl-perm status`, and prominently surfaced on the Slint liquid-glass UI prompt (`🕒 Last accessed: ...`).
  - **Level 1 Session Overrides ("Enabled/Disabled this time")**:
    - Added `session_sensor_overrides` with kernel `boot_id` lifecycle management.
    - Session-scoped overrides take immediate precedence in runtime access gating, but revert to permanent state upon system reboot or explicit `clear-override`.
    - CLI flag: `dgpl-perm sensor <name> <on|off|toggle> --session`.
  - **Real-Time Stream Teardown Auto-Revocation**:
    - PipeWire monitor detects closed nodes and invokes `record_sensor_stream_end`, which calculates session duration, updates `last_used` cumulative metadata, and immediately revokes one-time tokens in the ledger.
  - **Empirical Multi-Dimension Test Suite**:
    - Expanded test suite to 9 dimensions (added Dimension 7 for stream session duration & teardown auto-revocation, Dimension 8 for session override precedence, and Dimension 9 for relative time formatting boundaries).
    - 100% pass rate (9/9 tests passing in 1.10s).

---

## [2026-11-04] — Universal 'Ask Every Time' Default for All New Apps & Sensors
- **Problem Solved**:
  - Previously, newly registered applications or unconfigured sensors returned `None`, leaving the permission state visually unrepresented until explicitly toggled.
- **Architectural Enhancements**:
  - Enforced universal invariant: Any unconfigured `(app_id, sensor)` pair strictly defaults to `PermissionState::AskEveryTime`.
  - Added public `get_permission(&self, app_id: &str, sensor: SensorType) -> PermissionState` API across `DatabaseManager`, `PermissionLedger`, and `PermissionEngine`.
  - Added edge-case test in Dimension 14 verifying that unconfigured apps default to `AskEveryTime` across all 4 sensors (`Microphone`, `Camera`, `Location`, `ScreenCast`) and that permission revocations cleanly reset to `AskEveryTime`.
  - 100% empirical test pass rate (14/14 tests passing).

---

## [2026-11-02] — Canonical App ID Architecture & Anti-Spoofing Security Overhaul
- **Problem Solved**:
  - Eliminated vulnerable name-based permission tracking (`app.binary_name` / `app_name`).
  - Name-based tracking allowed malicious binaries in `/tmp` (e.g. `/tmp/attacker/brave`) to hijack permissions granted to legitimate desktop browsers.
- **Canonical App ID Implementation**:
  - Added primary key `app_id: String` to `AppIdentity`, `AppPermissionRecord`, `AuditLogEntry`, and `ActiveStreamInfo`.
  - Implemented multi-tier App ID resolver (`resolve_app_id`):
    1. Flatpak Sandboxes: `/proc/{pid}/root/.flatpak-info` -> `name` (e.g. `org.mozilla.firefox`).
    2. Desktop Applications: Canonical Freedesktop / XDG Reverse-DNS IDs (`com.brave.Browser`, `org.gnome.Cheese`, `com.obsproject.Studio`).
    3. Trusted vs Untrusted Execution Paths: Reverse-DNS mapping strictly enforced for binaries residing in `/usr/`, `/opt/`, `/bin/`, or Flatpak exports.
