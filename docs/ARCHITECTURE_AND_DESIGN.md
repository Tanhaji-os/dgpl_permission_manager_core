# DGPL Permission Manager — Architecture, Design & Security Reference

**Authority**: Durbhasi Gurukulam Private Limited (DGPL)  
**Standard**: `DGPL-LAW-PRIVACY-001` · `DGPL-LAW-TRUTH-001` · `PREF-UI-001` · `PREF-UI-002`  
**Classification**: Enterprise Security & Workstation Runtime Protection  

---

## 1. System Overview & 2-Tier Architecture

DGPL Permission Manager delivers Android 14+ runtime permission semantics to desktop Linux workstations running PipeWire, WirePlumber, and Linux kernel device nodes.

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          USER & GRAPHICAL INTERFACES                         │
│  ┌───────────────────────────────┐        ┌──────────────────────────────┐  │
│  │ OP Permission Control Center  │        │  Dynamic KDE Privacy Dot     │  │
│  │ (Slint Rust Liquid Glass GUI) │        │  (StatusNotifierItem Tray)   │  │
│  └───────────────┬───────────────┘        └──────────────┬───────────────┘  │
└──────────────────┼───────────────────────────────────────┼──────────────────┘
                   │                                       │
                   ▼                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                    TIER 2 RUNTIME DAEMON (dgpl-perm)                        │
│  ┌───────────────────────────────┐        ┌──────────────────────────────┐  │
│  │ Single-Instance Lock Engine   │        │ Native Prompt Dispatcher     │  │
│  │ (Kernel flock /tmp/dgpl-perm) │        │ (Slint Event Loop Manager)   │  │
│  └───────────────┬───────────────┘        └──────────────┬───────────────┘  │
│                  │                                       │                  │
│                  ▼                                       ▼                  │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                   PipeWire & V4L2 Stream Interceptor                  │  │
│  │     (pw-cli continuous stream monitor · node muting & freezing)       │  │
│  └───────────────────────────────────┬───────────────────────────────────┘  │
└──────────────────────────────────────┼──────────────────────────────────────┘
                                       │
                                       ▼
┌─────────────────────────────────────────────────────────────────────────────┐
│                 TIER 1 CORE HUB (dgpl-permission-manager-core)              │
│  ┌───────────────────────────────────────────────────────────────────────┐  │
│  │                     Level 1: Hardware Killswitches                    │  │
│  │  Camera(V4L2) · Mic(PipeWire/ALSA) · Location · Screen · Clip · Vault  │  │
│  └───────────────────────────────────┬───────────────────────────────────┘  │
│                                      │                                       │
│  ┌───────────────────────────────────▼───────────────────────────────────┐  │
│  │               Level 2: Granular Application Access Engine             │  │
│  │    Reverse-DNS App ID Resolver · One-Time Tokens · PID Lifecycles     │  │
│  └───────────────────────────────────┬───────────────────────────────────┘  │
│                                      │                                       │
│  ┌───────────────────────────────────▼───────────────────────────────────┐  │
│  │                    SQLite WAL Persistent Storage                      │  │
│  │  ACID Transactions · Multi-Process Concurrency · 5000ms Busy Timeout  │  │
│  └───────────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Storage Architecture: SQLite WAL Mode

The storage subsystem operates exclusively through bundled `rusqlite` SQLite configured in **WAL (`Write-Ahead Logging`)** mode.

### Database File
- Path: `~/.config/dgpl/permissions.db`
- Companion WAL Files: `permissions.db-wal`, `permissions.db-shm`

### Relational Schema
1. `meta`: Stores system invariant keys (e.g. `boot_id`).
2. `hardware_switches`: Level 1 hardware killswitches (`camera`, `microphone`, `location`, `screencast`), persistent statuses, and ephemeral `session_override` values tied to the active `boot_id`.
3. `apps`: Application master registry keyed by canonical `app_id` (e.g. `com.brave.Browser`).
4. `permissions`: Relational mapping of `(app_id, sensor)` to `state_type` (`AllowAlways`, `WhileUsingApp`, `OneTime`, `Denied`, `AskEveryTime`).
5. `last_used`: Per-app sensor access metadata (`last_used_epoch`, `last_used_ist`, `total_access_count`, `total_duration_seconds`).
6. `usage_history`: Bounded chronological privacy dashboard timeline records (up to 1,000 records).
7. `audit_log`: Security audit trail capturing access evaluations, decisions, and administrative modifications.

---

## 3. Enforcement Hierarchy (2-Level Gating)

Every sensor request evaluates through a strict two-level decision cascade:

```mermaid
flowchart TD
    Req[Application Requests Sensor] --> L1{Level 1: Hardware Switch?}
    L1 -- Disabled / Muted --> BlockHw[Block Stream at Hardware Level]
    L1 -- Session Override Active --> ApplyOverride[Apply Boot-Scoped Override]
    L1 -- Enabled --> L2{Level 2: Application Permission?}
    
    L2 -- Allowed Always / While Using --> AllowStream[Allow Stream & Illuminate Privacy Dot]
    L2 -- OneTime Active & Valid --> AllowStream
    L2 -- Denied --> MuteStream[Mute PipeWire Stream Node]
    L2 -- Not Recorded / Expired --> PreMuteAndPrompt[Pre-Mute Node / SIGSTOP & Async Dispatch to Worker]
    
    PreMuteAndPrompt --> UserDecision{User Action in Prompt Worker}
    UserDecision -- While Using App --> SaveWhileUsing[Save WhileUsingApp in SQLite & Unmute]
    UserDecision -- Only This Time --> GenOneTime[Generate Cryptographic Token & Unmute]
    UserDecision -- Don't Allow --> BlockNode[Mute Stream Node & Save Denied]
```

### 3.1 Adaptive Event-Driven Watcher Architecture (`DGPL-LAW-WATCHER-001`)
Polling all system `/proc/*/fd` entries periodically consumed unnecessary CPU cycles and generated I/O churn during idle periods:
1. **Kernel Inotify Character Device Gating**: `DirectDeviceWatcher` uses `inotify_init1(IN_CLOEXEC | IN_NONBLOCK)` to monitor `/dev/video*` (cameras) and `/dev/snd/pcm*c` (audio capture devices).
2. **0.0% Idle CPU**: The watcher blocks in `libc::poll` without waking userland until an application executes `open()` (`IN_OPEN`), waking the daemon in `<1ms`.
3. **Targeted PID Lookup**: Only when an `IN_OPEN` event occurs does the daemon perform a targeted lookup to identify the accessing process, immediately enforcing stream isolation.

### 3.2 Asynchronous Prompt Worker & Stream Pre-Muting (`DGPL-LAW-UI-DECOUPLE-001`)
1. **Decoupled UI Worker Thread**: Presenting Slint modal prompts (`slint::run_event_loop()`) synchronously on the main thread blocked the daemon event loop, preventing PipeWire event handling. All user interaction is offloaded to a dedicated background prompt worker thread over an `mpsc::channel`.
2. **Instant Pre-Mute Invariant**: Before dispatching the task to the UI worker thread, the daemon immediately executes:
   - For PipeWire streams: `PipeWireBroker::mute_stream_node(node_id, true)`
   - For direct devices: `DirectDeviceInterceptor::freeze_pid(pid)` (`SIGSTOP`)
   Zero audio or video frames can leak to unapproved applications while awaiting user input.

### 3.3 2-Tier PipeWire Client Indexing & Hardware Mute Interlock
1. **Client-to-Node Resolution**: Audio capture streams (`Stream/Input/Audio`) often do not carry process PIDs directly on node properties. The daemon maintains a 2-tier registry:
   - Tracks `PipeWire:Interface:Client` objects, extracting authenticated `pipewire.sec.pid` / `application.process.id`.
   - Maps stream `node.id` back to its owning `client.id`, guaranteeing reliable PID resolution for WebRTC browsers and CLI tools.
2. **Hardware Mute Interlock**: When a user grants microphone access, the daemon checks if the hardware audio source is muted (`SensorHardwareController::is_microphone_muted()`). If muted, it issues `SensorHardwareController::set_microphone_state(true)` (`wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 0`), preventing silent recording failures.

### 3.4 Clipboard Privacy Shield & Klipper History Isolation (`DGPL-LAW-CLIP-001` / `DGPL-LAW-CLIP-002`)
1. **Event-Driven D-Bus Monitoring (`0.0%` Idle CPU)**:
   - Hooks `org.kde.klipper.klipper.clipboardHistoryUpdated` via `busctl --user monitor` (blocking on kernel pipe `epoll_wait` instead of polling).
2. **Sensitive Data Auto-Wipe & Ephemeral-Only Isolation**:
   - Scans copied text (bounded length) for credentials (SSH private keys, AWS/GitHub/Stripe/Slack tokens, JWTs) and arms an auto-wipe timer (default `1800s` / `30m`, persisted in SQLite `meta` key `clipboard_auto_wipe_secs`). Copying normal text disarms any pending timer.
   - `wipe_clipboard()` clears **only active ephemeral selection buffers** (`org.kde.klipper.klipper.clearClipboardContents`, `wl-copy --clear`, `wl-copy --primary --clear`, `xclip -i /dev/null`) and MUST NEVER invoke `clearClipboardHistory`.
   - **Hygiene Note**: Keep user-facing CLI strings (`cli.rs`) and comments (`sensor.rs`) aligned with active-buffer-only wiping so users do not misattribute external Klipper history clears to `dgpl-perm`.
3. **Lossless Klipper `data/<uuid>/` Orphan Recovery Protocol**:
   - When Klipper clears `history3.sqlite` (`main`/`aux`), payload directories inside `~/.local/share/klipper/data/<uuid>/` remain intact with original `mtime`s.
   - Recovery MUST: (a) stop `plasma-plasmashell.service` and back up `history3.sqlite*` + `~/.config/klipperrc`, (b) raise `MaxClipItems` in `klipperrc` above `existing + restored` (preventing Plasma startup pruning), (c) classify PNG, plain/HTML, and `NO_MAIN_FILE` `text/uri-list` bundles into `main`/`aux`, (d) verify `PRAGMA integrity_check=ok`, and (e) restart `plasma-plasmashell.service`.

### 3.5 Scoped Storage & Dotfile Vault Defense (`storage_guard.rs`)
- Monitors sensitive user vaults (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.bashrc`, `~/.zshrc`) via kernel `inotify` tripwires with zero idle polling, correlating accessor PIDs via `/proc/*/fd` and enforcing developer-tool exemptions and Level 2 permission policies.

---

## 4. OP Workstation Control Center Liquid-Glass UI Specification

The manager GUI (`dgpl-perm manage`) is engineered in native Slint Rust conforming to `PREF-UI-001` and `PREF-UI-002`:

1. **`GlassCard` Components**:
   - Translucent `#141724ee` background with 12px rounded borders and `#262c40` edge glow.
   - 3px $\times$ 14px vertical accent indicator bar matching the domain color.
2. **Dual-State Visual Telemetry**:
   - **Emerald Green (`#00e676`)**: User-commanded active policy.
   - **Amber Gold (`#ffab00`)**: Live physical hardware register state / active capturing streams.
   - **Electric Cyan (`#00e5ff`)**: Hardware killswitch controls.
   - **Crimson Red (`#ff5252`)**: Denied or hard-killed state.
3. **`PreviewBubble`**:
   - Floating scrubber indicator bubble with glowing 8px status dot, primary bold status, detailed subtitle telemetry, and glowing badge pills.
4. **Interactive 1-Click Operations**:
   - Instant sensor state toggle (`While Using`, `Always`, `Deny`).
   - Dynamic node un-muting upon granting permission to an app.
   - Temporary stream cut (`⏹️ Mute & Cut Stream`) preserving persistent app permissions.

---

## 5. Root-Cause Learnings & Mistakes Ledger

| Issue / Error Encountered | Root Cause | Architectural Solution |
|---|---|---|
| **Voice Not Working After Stream Cut** | Tray `"Block & Cut Stream"` action invoked `engine.deny(...)`, permanently writing `Denied` to disk. Meet audio nodes created after rejoin were immediately muted. | Decoupled temporary stream cut (`wpctl set-mute <node> 1` + session end) from permanent app permission revocation. Added auto-unmute on allow. |
| **JSON Storage Deadlocks** | Multi-process contention (daemon writing, tray polling, CLI querying status) caused file-lock contention and CLI timeouts. | Migrated to SQLite with Write-Ahead Logging (`journal_mode=WAL`), eliminating concurrency deadlocks across daemon, tray, GUI, and CLI. |
| **V4L2 Character Device Bypass** | Standalone apps (e.g. `qrca`) opened `/dev/video0` directly via V4L2 without routing through PipeWire. | Implemented `DirectDeviceInterceptor` inspecting `/proc/*/fd` every 100ms and issuing kernel `SIGSTOP` before the first frame renders until approved. |
| **Duplicate Tray / Daemon Instances** | Logging into a graphical desktop session spawned duplicate background daemons fighting over D-Bus and PipeWire sockets. | Enforced non-blocking kernel `flock` on `/tmp/dgpl-perm.lock` terminating redundant instances cleanly. |
| **Session Override Stale State** | Temporary "session only" hardware overrides survived system reboots. | Bound session overrides to kernel `boot_id` in SQLite; on launch, mismatching boot IDs automatically clear session overrides to persistent policy. |
| **Unconditional Whole-System `/proc` Scans** | Scanning all PIDs every 10s for open character devices consumed CPU and caused I/O context switching. | Gated direct device scans strictly to kernel inotify `IN_OPEN` events on `/dev/video*` and `/dev/snd/pcm*c`. Idle CPU dropped to 0.0%. |
| **Synchronous Modal Daemon Freeze** | Spawning Slint modal dialogs synchronously on the primary daemon thread stalled PipeWire and inotify loops. | Decoupled modal prompts into a dedicated background worker thread with atomic stream pre-muting and `SIGSTOP` (`DGPL-LAW-UI-DECOUPLE-001`). |
| **PipeWire Client vs Node Dissociation** | Audio capture nodes (`Stream/Input/Audio`) do not carry PID directly, referencing only `client.id`. | Maintained a 2-tier client registry indexing `PipeWire:Interface:Client` objects and resolving authentic peer PID via `client.id`. |
| **Battery Power Auto-Mute Silence** | Workstation power manager battery auto-mute left the master source muted even after stream approval. | Added hardware audio unmute interlock in daemon: granting mic permission automatically calls `SensorHardwareController::set_microphone_state(true)`. |
| **Klipper History Purge & Attribution Drift** | `clearClipboardHistory` wipes `history3.sqlite` (`main`/`aux`) leaving `data/<uuid>/` payloads orphaned; stale `cli.rs`/`sensor.rs` text claiming `"Klipper history wiped"` caused false blame on `dgpl-perm`. Live edits while `plasmashell` runs or `MaxClipItems=200` silently lose restored entries. | Enforced active-buffer-only wiping (`clearClipboardContents`), codified `DGPL-LAW-CLIP-002` (`plasmashell` quiesce + `klipperrc` `MaxClipItems` raise + `data/<uuid>/` re-indexing, `242` items restored losslessly), and flagged stale `cli.rs`/`sensor.rs` strings for cleanup. |

---

## 6. Empirical Test Verification

The core crate includes an exhaustive 25-dimension edge case test suite (`tests/verify_edge_cases.rs`, Dimensions 1–19 baseline + Dimensions 20–25 covering Clipboard Privacy Shield, Scoped Storage Guard, Ephemeral Hardware Freezing, Single-Use Token Anti-Replay, and Headless Systemd Passwd Fallback):
1. **Dimension 1**: Negative & boundary inputs (invalid sensor names, empty App IDs, malformed tokens).
2. **Dimension 2**: Idempotency invariants ($f(f(x)) \equiv f(x)$).
3. **Dimension 3**: One-time token lifecycle & expiration bounds.
4. **Dimension 4**: Level 1 vs Level 2 evaluation hierarchy.
5. **Dimension 5**: Round-trip serialization & schema integrity.
6. **Dimension 6**: App ID spoofing isolation (trusted path validation).
7. **Dimension 7**: Stream session duration & teardown auto-revocation.
8. **Dimension 8**: Session override precedence over permanent policy.
9. **Dimension 9**: Relative time and duration formatting.
10. **Dimension 10**: ALSA & V4L2 anti-bypass hardware device protection.
11. **Dimension 11**: SQLite WAL persistence and multi-thread concurrency.
12. **Dimension 12**: Stream cut vs permanent deny and unblock recovery.
13. **Dimension 13**: Dynamic hardware sensor probing and active OS user resolution.
14. **Dimension 14**: Multi-sensor coexistence and no-cascade wipeout.
15. **Dimension 15**: PipeWire client ID resolution and stream detection.
16. **Dimension 16**: Compositor whitelisting and `/proc/<pid>/comm` fallback.
17. **Dimension 17**: Anti-spoofing system manager path validation (rejecting `/tmp`, `/dev/shm`, `memfd:`, unlinked inodes).
18. **Dimension 18**: Camera hardware auto-unblock and multi-camera hardware enumeration.
19. **Dimension 19**: Universal 4-sensor reference counting ($N \to 0$) and post-session auto-killswitch.

---

## 7. Future Architectural Roadmap

### 7.1 Per-App Outbound Network Firewall & eBPF Socket Interception (Android-Style Data Isolation)
- **Objective**: Bring Android-style per-application network gating to the Linux desktop. Prevent unauthorized background telemetry, data leakage, and unconfined outbound connections from local binaries.
- **Architectural Gating Mechanisms**:
  1. **eBPF `cgroup/sock_ops` & `cgroup/skb`**:
     - Attach eBPF programs to the root or desktop application cgroup hierarchy.
     - Intercept socket connection attempts (`connect()` syscall) at layer 4 before any TCP SYN packet leaves the host network interface.
  2. **Zero-Packet Leak Invariant**:
     - Untrusted or previously unapproved applications have their SYN packets held or dropped while an asynchronous Slint prompt modal queries the user.
     - Prompt displays target IP, reverse DNS hostname, destination port, and executable path.
  3. **Permission Levels**:
     - *Allow Once (Temporary)*: Grants socket creation lease bounded to the active PID session or 1-hour duration.
     - *While Using App*: Allows outbound traffic while the application window is active and focused.
     - *Always Allow / Deny*: Permanent policy written to SQLite database (`network_permissions` table).
  4. **Per-App Bandwidth & Background Metering**:
     - Optional per-app background data restriction mirroring Android mobile data toggles.
