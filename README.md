# KeepEye — KeepEye on your software

Minimalist, **100% local**, zero-outbound Windows desktop software behavior monitor and safe reversible permission controller.  
极简、**100% 本地运行**、零外联的 Windows 软件行为监控与可逆权限管控桌面工具。

---

## Preview / 界面预览

![KeepEye Overview](docs/screenshot-overview.jpg)

---

## Highlights / 核心特性

- **100% Offline & Zero Outbound** — No telemetry, no cloud calls, no auto-updaters. Strict Tauri CSP (`connect-src 'self' ipc: http://ipc.localhost`). All data stays in `%LOCALAPPDATA%\KeepEye\keepeye.db` (7-day rolling SQLite WAL store).
- **3-Tier Software Suite Grouping / 智能软件归类** — Automatically merges multi-process suites (e.g., `WeChat.exe`, `WeChatAppEx.exe`, `WeChatOCR.exe`, browser helpers, plugin processes) into a single entry using known suite rules, PE `ProductName`, install root folder, and parent-child inheritance.
- **Progressive Elevation / 渐进式权限模式**
  - **Standard Mode (Non-Admin)**: Works immediately out of the box — module directory inspection, live/baseline I/O counters, active TCP outbound IPv4/IPv6 connections, offline local DNS cache resolution (including CNAME chains), `HKCU` startup entries, Windows Privacy `ConsentStore`, and associated Services/Drivers audit.
  - **Admin ETW Mode (One-click UAC)**: Unlocks real-time Windows ETW monitoring (`Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `Kernel-Process`, `DNS-Client`) powered by Windows TDH property parsing, plus Windows Firewall & system-level reversible controls.
- **Boundary Anomaly Sentinel / 越界行为哨兵** — Flags suspicious cross-boundary activity with 7 low-frequency rules (`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`) and surfaces associated Windows services & kernel drivers.
- **Safe & Fully Reversible Permission Controls / 安全可逆的权限控制**
  - Per-suite & per-IP Windows Firewall outbound blocking (`KeepEye_*` rules)
  - Startup registry, startup folder (backed up), and scheduled task disable/restore
  - Windows Privacy `ConsentStore` toggles + allowlisted `ms-settings:privacy-*` shortcuts
  - Process token elevation audit + Suspend / Resume / Terminate (with critical OS process protection)
  - Built-in reversible audit ledger with one-click **Restore All**
- **Minimalist Swiss Light/Dark UI & 8 Languages** — Interactive SVG Treemap (with accessible table toggle), SVG Donut chart, responsive outbound IP table, system tray integration, configurable close behavior (`Ask` / `Minimize to tray` / `Exit`), and 8 built-in languages (`zh-CN`, `zh-TW`, `en`, `ja`, `ko`, `de`, `fr`, `es`).

---

## Security & Safety Guarantees / 安全边界

- **No kernel Minifilter drivers** (zero BSOD risk)
- **No destructive NTFS directory ACL modifications**
- **Zero outbound network requests from KeepEye itself**
- **Protected critical Windows system processes** (cannot be suspended or terminated)
- **Seamless backward compatibility**: Automatically migrates an existing `%LOCALAPPDATA%\QuietLens\quietlens.db` database on first launch and supports rolling back legacy `QuietLens_*` firewall rules alongside `KeepEye_*` rules.

---

## Tech Stack / 技术栈

- **Desktop Shell & Backend**: [Tauri v2](https://v2.tauri.app/) + Rust (`windows`, `rusqlite` bundled WAL, `chrono`, `sha2`, `serde`)
- **Frontend**: React 19 + TypeScript + Vite + Lucide Icons + native CSS `light-dark()` theming

---

## Development & Build / 开发与构建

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
