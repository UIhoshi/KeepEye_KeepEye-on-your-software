# KeepEye — KeepEye on your software

**English** | [简体中文](docs/i18n/README.zh-CN.md) | [繁體中文](docs/i18n/README.zh-TW.md) | [日本語](docs/i18n/README.ja.md) | [한국어](docs/i18n/README.ko.md) | [Deutsch](docs/i18n/README.de.md) | [Français](docs/i18n/README.fr.md) | [Español](docs/i18n/README.es.md)

Minimalist, **100% local**, zero-outbound Windows desktop software behavior monitor and safe reversible permission controller.

---

## Preview

![KeepEye Overview](docs/screenshot-overview.jpg)

---

## Highlights

- **100% Offline & Zero Outbound** — No telemetry, no cloud calls, and no auto-updaters. Enforced by a strict Tauri CSP (`connect-src 'self' ipc: http://ipc.localhost`). All data stays locally in `%LOCALAPPDATA%\KeepEye\keepeye.db` (7-day rolling SQLite WAL store).
- **3-Tier Software Suite Grouping** — Automatically merges multi-process suites (e.g., `WeChat.exe`, `WeChatAppEx.exe`, `WeChatOCR.exe`, browser helpers, and plugin processes) into a single entry using known suite rules, PE `ProductName`, install root folder, and parent-child inheritance.
- **Progressive Elevation**
  - **Standard Mode (Non-Admin)**: Works immediately out of the box — module directory inspection, live/baseline I/O counters, active TCP outbound IPv4/IPv6 connections, offline local DNS cache resolution (including CNAME chains), `HKCU` startup entries, Windows Privacy `ConsentStore`, and associated services/drivers audit.
  - **Admin ETW Mode (One-click UAC)**: Unlocks real-time Windows ETW monitoring (`Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `Kernel-Process`, `DNS-Client`) powered by Windows TDH property parsing, plus Windows Firewall and system-level reversible controls.
- **Boundary Anomaly Sentinel** — Flags suspicious cross-boundary activity with 7 low-frequency rules (`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`) and surfaces associated Windows services and kernel drivers.
- **Safe & Fully Reversible Permission Controls**
  - Per-suite and per-IP Windows Firewall outbound blocking (`KeepEye_*` rules)
  - Startup registry, startup folder (backed up), and scheduled task disable/restore
  - Windows Privacy `ConsentStore` toggles plus allowlisted `ms-settings:privacy-*` shortcuts
  - Process token elevation audit plus Suspend / Resume / Terminate (with critical OS process protection)
  - Built-in reversible audit ledger with one-click **Restore All**
- **Minimalist Swiss Light/Dark UI & 8 Languages** — Interactive SVG Treemap (with accessible table toggle), SVG Donut chart, responsive outbound IP table, system tray integration, configurable close behavior (`Ask` / `Minimize to tray` / `Exit`), and a main-bar language switcher with automatic system-language detection (falling back to English) across 8 languages (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `de`, `fr`, `es`).

---

## Portable Single-EXE Usage

On Windows 10/11, you can copy and run the standalone `keepeye.exe` (~4.6 MB) directly with no extra runtime installer (no Node.js, Rust, or SQLite setup required).

- **WebView2**: Reuses Windows' built-in Microsoft Edge WebView2 Runtime (pre-installed on Windows 11 and most Windows 10 systems).
- **Portable Data**: History and settings are stored independently in `%LOCALAPPDATA%\KeepEye\keepeye.db`, so moving `keepeye.exe` will not lose your data.
- **SmartScreen Notice**: Because the binary is not EV code-signed, Windows SmartScreen may show a one-time prompt on another PC (*More info → Run anyway*).

---

## Security & Safety Guarantees

- **No kernel Minifilter drivers** (zero BSOD risk)
- **No destructive NTFS directory ACL modifications**
- **Zero outbound network requests from KeepEye itself**
- **Protected critical Windows system processes** (cannot be suspended or terminated)
- **Seamless backward compatibility**: Automatically migrates an existing `%LOCALAPPDATA%\QuietLens\quietlens.db` database on first launch and supports rolling back legacy `QuietLens_*` firewall rules alongside `KeepEye_*` rules.

---

## Tech Stack

- **Desktop Shell & Backend**: [Tauri v2](https://v2.tauri.app/) + Rust (`windows`, `rusqlite` bundled WAL, `chrono`, `sha2`, `serde`)
- **Frontend**: React 19 + TypeScript + Vite + Lucide Icons + native CSS `light-dark()` theming

---

## Development & Build

### Prerequisites (Windows x64)
- Rust toolchain (`rustc` / `cargo` 1.80+) & MSVC Build Tools
- Node.js 20+ & npm
- Microsoft Edge WebView2 Runtime (built into Windows 10/11)

### Commands

```powershell
# Install frontend dependencies
npm install

# Run Rust unit tests
cd src-tauri
cargo test
cd ..

# Type-check and build frontend
npm run build

# Build standalone release executable (src-tauri/target/release/keepeye.exe)
npx tauri build --no-bundle
```

---

## License

MIT © 2026 UIhoshi — see [LICENSE](LICENSE).
