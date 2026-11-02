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
│  │   Camera (V4L2 ACL) · Mic (WirePlumber & ALSA) · Location · Screen    │  │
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
    L2 -- Not Recorded / Expired --> FreezeAndPrompt[Freeze Process / Launch Liquid Glass Prompt]
    
    FreezeAndPrompt --> UserDecision{User Action}
    UserDecision -- While Using App --> SaveWhileUsing[Save WhileUsingApp in SQLite & Unmute]
    UserDecision -- Only This Time --> GenOneTime[Generate Cryptographic Token & Unmute]
    UserDecision -- Don't Allow --> BlockNode[Mute Stream Node & Save Denied]
```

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

---

## 6. Empirical Test Verification

The core crate includes an exhaustive 12-dimension edge case test suite (`tests/verify_edge_cases.rs`):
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
