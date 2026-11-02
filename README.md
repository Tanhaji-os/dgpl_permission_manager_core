# DGPL Permission Manager Core (`dgpl_permission_manager_core`)

Tier 1 Core Library implementing an Android-style 2-level runtime permission management architecture for Linux workstations and enterprise systems.

---

## 🏛️ Architecture Overview

The system enforces privacy and hardware access governance across two distinct evaluation tiers:

```
+-------------------------------------------------------------------------------+
|                             Application Request                               |
|                  (PipeWire stream / V4L2 node / GeoClue / Portal)             |
+---------------------------------------+---------------------------------------+
                                        |
                                        v
+-------------------------------------------------------------------------------+
|                       Level 1: Hardware Sensor Gate                           |
|       Checks global hardware switch status (Enabled / Disabled / HardwareMuted)|
+---------------------------------------+---------------------------------------+
                    |                                       |
             [ Sensor Disabled ]                     [ Sensor Enabled ]
                    |                                       |
                    v                                       v
        +-----------------------+               +-----------------------+
        | Android System Prompt |               |  Level 2: App Gate    |
        |  "Turn on Camera?"    |               |  Checks Ledger Status |
        +-----------------------+               +-----------------------+
                    |                                       |
          +---------+---------+                 +-----------+-----------+
          |                   |                 |           |           |
      [Turn On]          [Keep Off]          [Allowed]  [Prompt]    [Denied]
          |                   |                 |           |           |
          v                   v                 v           v           v
    (Proceed to L2)        (BLOCK)           (PERMIT)    (UI Prompt) (BLOCK)
```

### 1. Level 1: Hardware Sensor Controller
- **Camera (`SensorType::Camera`)**: V4L2 `/dev/video*` POSIX ACL control (`setfacl`) to revoke/restore read-write permissions at kernel boundary.
- **Microphone (`SensorType::Microphone`)**: PipeWire / WirePlumber default audio source hardware-level mute (`wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 1/0`).
- **Location (`SensorType::Location`)**: GeoClue D-Bus policy engine (`/etc/geoclue/geoclue.conf` & GeoClue2 Agent interface).
- **ScreenCast (`SensorType::ScreenCast`)**: XDG Desktop Portal ScreenCast session gating.

### 2. Level 2: App-Level Runtime Permissions
- **Granular Decisions**:
  - `AllowWhileUsing`: Active window / foreground process authorization.
  - `AllowOneTime`: One-shot cryptographic session token bound to active PipeWire node / PID. Auto-revoked upon stream teardown or process termination.
  - `DenyPermanent`: Permanently blocked in ledger.
  - `AllowAlways`: Always granted.
- **PipeWire Stream Interception**:
  - Monitors `Stream/Input/Audio` and `Stream/Input/Video`.
  - Mutes stream node immediately (`pw-cli s <id> Props '{ mute: true }'`) until user authorization is confirmed.
- **KDE Privacy Dot Integration**:
  - Emits real-time StatusNotifierItem telemetry indicating active camera/microphone sensor use with emerald green dot.

---

## 🧪 Edge-Case Verification

Verified across 5 empirical dimensions (`tests/verify_edge_cases.rs`):
1. **Negative & Boundary Inputs**: Empty tokens, missing files, corrupted ledger recovery.
2. **Idempotency Invariants**: Repeated grant/revoke operations maintain deterministic ledger state $f(f(x)) = f(x)$.
3. **One-Time Token Lifecycle**: Accurate expiration upon stream close and PID termination.
4. **Hierarchy Invariants**: Level 1 hardware disablement strictly overrides Level 2 grants.
5. **Round-Trip Serialization**: Atomic write integrity and schema round-trip serialization.

---

## 🔒 Security & Corporate Attribution
- **Attribution**: Durbhasi Gurukulam Private Limited (DGPL).
- **License**: MIT / Proprietary DGPL Enterprise.

