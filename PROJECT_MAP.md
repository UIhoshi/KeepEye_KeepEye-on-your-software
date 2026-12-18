# PROJECT_MAP — KeepEye (`KeepEye on your software`)

> 极简、100% 本地零外联的 Windows 软件行为监控与可逆权限管控桌面工具。

## Active Role & Squad Contract
- **Active Lead Role**: `[1] systems-architect-lead` — Principal Systems Architect & Full-Stack Lead
- **Supporting Subagent Squad**: `[2] ui-ux-creative-director`, `[8] appsec-security-guardian`, `independent-verifier`
- **Active Task**: `local-app-monitor` (`major_feature / architectural / net_new`)
- **Linked Skill Pipeline**: `product-requirements-grilling` → `ui-ux-pro-max` + `web-data-visualization` → `multimodal-media-director` (Mockup Gate) → `modern-web-guidance` + `living-ui` → `appsec-review` + `code-simplifier`

## Work Tree
- [x] **Phase 1A: Requirements Alignment** — `.specify/local-app-monitor/requirements-brief.md` (user-approved)
- [x] **Phase 1B: Design System & Mockup Gate** — `DESIGN.md` + `.specify/mockups/quietlens-desktop-overview-v1.jpg` (user-approved)
- [x] **Phase 2: Tauri v2 + Rust Core Backend** — ETW telemetry collector (`etw.rs`), OS noise filter & validators (`classifier.rs`), SQLite 7-day rolling store (`storage.rs`), Win32 process/token/IP/DNS (`win_telemetry.rs`), Firewall/Startup/ConsentStore/Process reversible control engine (`permissions.rs`), system tray (`lib.rs`)
- [x] **Phase 3: Minimalist Frontend & Visualizations** — 3-zone Swiss Light/Dark workspace, SVG Treemap & Donut charts with accessible table fallback, responsive outbound IP table, 4-row permission control panel, native `<dialog>` audit drawer & terminate confirmation
- [x] **Phase 4: Security Audit, Verification & Design QA** — 8/8 Rust unit tests passing, AppSec tri-state review recorded, Light/Dark/`960×640`/Permissions visual QA verified & P1 switch/tab/treemap fixes applied, standalone `quietlens.exe` built (4.48 MB)

## Key Artifacts
| Artifact | Path | Status |
| :--- | :--- | :--- |
| Requirements Brief | `.specify/local-app-monitor/requirements-brief.md` | Approved |
| Role Profile | `.specify/local-app-monitor/role-profile.json` | Active |
| Design Specification | `DESIGN.md` | Approved |
| Desktop Mockup (v1) | `.specify/mockups/quietlens-desktop-overview-v1.jpg` | Approved |
| Standalone Release Exe | `src-tauri/target/release/keepeye.exe` | Built (4.59 MB) |
| Skill Enforcement State | `.specify/local-app-monitor/skill-enforcement.json` | Active |
| Causal Ledger | `.cmap/causal.jsonl` | Active |

## Pre-Work Reminders & Change Ledger
- **Gate 2 Hard Block**: Do NOT scaffold or write Tauri/Rust/HTML/CSS/JS/React UI code until the user explicitly approves `.specify/mockups/quietlens-desktop-overview-v1.jpg`.
- **Mockup Storage Hygiene**: All mockups MUST live inside `.specify/mockups/`; delete any temporary copies from host conversation/brain history directories.
- **Security Invariant**: Zero kernel drivers, zero destructive NTFS directory ACL edits, zero outbound network traffic from KeepEye itself, and every firewall/startup/privacy change must carry a reversible ledger record.
- **2026-12-19**: Initialized Phase 1 governance, approved requirements brief, and confirmed `[1]` Lead + `[2]`/`[8]`/`independent-verifier` squad.
- **2026-12-19**: User approved mockup `.specify/mockups/quietlens-desktop-overview-v1.jpg`; implemented full Tauri v2 + Rust backend + React/TS minimalist UI, passed `cargo test` (8/8), `npm run build`, AppSec review, and headless Edge visual QA (Light/Dark/960px/Permissions). Fixed 3 visual polish defects (`LivingTabs` pill stacking, Treemap small-tile label, and cross-browser toggle switch rendering in Edge WebView2).
- **2026-12-19 (修复普通模式采集秒退 Bug)**: Caught root cause — in non-admin mode ETW `tx` dropped immediately, causing `rx.recv_timeout()` `Disconnected => break` to kill the collector thread before any Win32 poll ran. Made `rx` optional (`rx_opt`), prevented ETW/Win32 I/O double counting, added CNAME chain DNS resolution, filtered `[System Process]`/`WUDFHost.exe`/`SystemSettings.exe`/`Widgets.exe`, stripped `?\` prefix. Verified `cargo test` (13/13), rebuilt `quietlens.exe` (4.55 MB), and smoke-tested live non-admin launch (SQLite WAL updated immediately within 4s).
- **2026-12-19 (越界哨兵 + 8语言 + 关闭提示/设定)**: Upgraded `etw.rs` to Windows TDH property parsing (with `REG_KEY_MAP` + `FILE_OBJ_MAP`); added 7 boundary-crossing anomaly rules (`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`), `boundary_anomalies` table, and Services/Kernel Drivers scanner in `permissions.rs`; added 8-language `src/i18n.tsx`, `SettingsDialog.tsx`, and `ClosePromptDialog.tsx` backed by `WindowEvent::CloseRequested` and persisted `close_behavior`. Passed 14/14 Rust tests, `npm run build`, visual QA, and rebuilt `quietlens.exe` (4.59 MB).
- **2026-12-19 (更名 KeepEye & 开源发布)**: Renamed product to **KeepEye** (window title **KeepEye on your software**, crate/binary `keepeye.exe`, identifier `local.keepeye.monitor`, ETW session `KeepEye-ETW-Session`, DB auto-migrated from `%LOCALAPPDATA%\QuietLens\quietlens.db` to `%LOCALAPPDATA%\KeepEye\keepeye.db`, firewall rollback accepts both `KeepEye_` and legacy `QuietLens_` rules). Added `README.md`, `LICENSE` (MIT), updated `.gitignore`, rebuilt release binary, and published clean source tree to GitHub `KeepEye_KeepEye-on-your-software`.
