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
- **Microphone (`SensorType::Microphone`)**: PipeWire / WirePlumber default audio source hardware-level mute (`wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 1/0`) and ALSA character device ACL lockdown (`/dev/snd/pcm*c`).
- **Location (`SensorType::Location`)**: GeoClue D-Bus policy engine (`/etc/geoclue/geoclue.conf` & GeoClue2 Agent interface).
- **ScreenCast (`SensorType::ScreenCast`)**: XDG Desktop Portal ScreenCast session gating.
- **Clipboard (`SensorType::Clipboard`)**: Event-driven KDE Klipper D-Bus (`clipboardHistoryUpdated`) sensitive credential scanner with 30-minute auto-wipe strictly scoped to active ephemeral buffers (`clearClipboardContents`, `wl-copy --clear`, `xclip`), preserving Klipper history intact (`DGPL-LAW-CLIP-001` / `DGPL-LAW-CLIP-002`).
- **Storage (`SensorType::Storage`)**: Kernel `inotify` dotfile vault tripwires (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config/gh`, `~/.bashrc`, `~/.zshrc`).

### 2. Level 2: App-Level Runtime Permissions
- **Granular Decisions**:
  - `AllowWhileUsing`: Active foreground window or running process authorization.
  - `AllowOneTime`: One-shot cryptographic session token bound to active PipeWire node / PID. Auto-revoked upon stream teardown or process termination.
  - `AllowAlways`: Permanent access grant.
  - `DenyPermanent`: Permanently blocked in database.
  - `AskEveryTime`: Prompt user whenever access is requested.

---

## 🗄️ Storage Engine: SQLite in WAL Mode
- **Database Path**: `~/.config/dgpl/permissions.db`
- **Concurrency**: Write-Ahead Logging (`journal_mode=WAL`) enables concurrent non-blocking reads by the daemon, tray, GUI, and CLI status tools simultaneously while writes commit in sub-millisecond ACID transactions.
- **In-Place Update Integrity**: Enforces `INSERT ... ON CONFLICT DO UPDATE SET` across `apps` and `permissions` tables, eliminating foreign-key `ON DELETE CASCADE` wipeouts between independent sibling sensors.
- **Boot Lifecycle**: Binds session overrides to kernel `boot_id`, automatically invalidating session-scoped overrides across workstation reboots.
- **Legacy Migration**: Zero-loss automatic migration from legacy `permissions.json` to SQLite on initial boot.

---

## 🧪 Empirical Multi-Vector Edge-Case Testing
Comprehensive 14-dimension test harness in `tests/verify_edge_cases.rs`:
- Boundary & negative inputs
- Idempotency invariants $f(f(x)) \equiv f(x)$
- One-time token lifecycle & expiration bounds
- Level 1 vs Level 2 evaluation hierarchy
- Round-trip schema serialization integrity
- Canonical App ID spoofing isolation
- Real-time stream teardown auto-revocation
- Kernel boot-id session override precedence
- Relative time & duration formatting
- ALSA capture node & V4L2 anti-bypass protection
- SQLite WAL persistence and multi-thread concurrency
- Stream cut vs permanent deny and unblock recovery
- Dynamic hardware sensor probing, dual-layer USB discovery & POSIX username resolution
- Multi-sensor coexistence & zero-cascade wipeout across Camera, Mic, Location, and ScreenCast
- Universal 'Ask Every Time' default for all new/unregistered applications
- Clipboard Privacy Shield (`clipboard_guard`), Scoped Storage Defense (`storage_guard`), and Klipper `data/<uuid>/` lossless recovery protocol (see [ARCHITECTURE_AND_DESIGN.md](docs/ARCHITECTURE_AND_DESIGN.md) & [IMPROVEMENTS_LOG.md](IMPROVEMENTS_LOG.md))

---

## 📄 License & Attribution
Proprietary & Confidential. Copyright © 2026 Durbhasi Gurukulam Private Limited (DGPL). All rights reserved.
