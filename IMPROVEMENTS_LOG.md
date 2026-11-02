# Improvements & Evolution Log — DGPL Permission Manager Core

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
