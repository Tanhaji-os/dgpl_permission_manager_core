# Improvements & Evolution Log — DGPL Permission Manager Core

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
    4. Isolated Native/CLI Binaries: Prefixed with canonical path (`bin:/path/to/binary`), isolating scripts and ad-hoc binaries.
- **Ledger & Runtime Refactoring**:
  - `PermissionLedger` stores and indexes records strictly by canonical `app_id`.
  - Automatic migration for legacy records during ledger boot.
  - Slint liquid-glass UI updated with live `App ID:` monospace identity badge.
  - Added Dimension 6 to empirical edge-case test suite (`test_dim6_app_id_spoofing_isolation`): verifies rogue `/tmp` binaries cannot inherit desktop app permissions (6/6 passing in 1.10s).


## [2026-11-02] — Initial Core Engine & Empirical 5-Dimension Edge-Case Harness
- **Architectural Scaffolding**:
  - Implemented `dgpl_permission_manager_core` following Universal 2-Tier Modular Project Architecture Law (Rule 2).
  - Scaffolded dedicated `.git` with committer identity `cyber-bye <vikaskumawat012356@gmail.com>`.
- **Level 1 Hardware Controller (`sensor.rs`)**:
  - Implemented kernel-boundary V4L2 device ACL revocation via `setfacl` to block camera hardware access for untrusted apps.
  - Implemented WirePlumber hardware muting via `wpctl set-mute @DEFAULT_AUDIO_SOURCE@ 1/0` for microphone killswitch.
  - Added support for GeoClue location and ScreenCast portal policies.
- **Level 2 App Ledger & Engine (`ledger.rs`, `lib.rs`)**:
  - Implemented atomic ledger persistence (`AtomicFile` write-to-temp-then-rename) preventing data corruption.
  - Implemented 4 permission policies (`AllowWhileUsing`, `AllowOneTime`, `DenyPermanent`, `AllowAlways`).
  - Implemented hierarchical evaluation: Level 1 disabled returns `SensorDisabled` irrespective of app-level grant, triggering the Level 1 Android system prompt.
- **Lifecycle Management (`lifecycle.rs`)**:
  - Implemented cryptographically secure one-time session tokens with PID and node tracking.
  - Added live `/proc` dead process detection and token auto-revocation.
- **PipeWire Interceptor Broker (`pipewire_broker.rs`)**:
  - Implemented JSON stream parser for `pw-dump`.
  - Implemented stream mute props update (`pw-cli s <id> Props '{ mute: true }'`).
  - Implemented active sensor stream discovery for KDE privacy dot telemetry.
- **Empirical Test Harness (`tests/verify_edge_cases.rs`)**:
  - Designed and executed 5-dimension test harness covering negative inputs, idempotency, token lifecycles, hierarchical precedence, and serialization integrity.
  - 100% live pass rate (5/5 tests passing in 1.10s).

