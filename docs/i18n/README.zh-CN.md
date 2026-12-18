# KeepEye — KeepEye on your software

[English](../../README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md)

极简、**100% 本地运行**、零外联的 Windows 软件行为监控与安全可逆权限管控桌面工具。

---

## 界面预览

![KeepEye 界面预览](../screenshot-overview.jpg)

---

## 核心特性

- **100% 离线与零外联** — 无遥测、无云端请求、无自动更新。通过严格的 Tauri CSP（`connect-src 'self' ipc: http://ipc.localhost`）强制限制联网；所有数据仅保存在本地 `%LOCALAPPDATA%\KeepEye\keepeye.db`（7 天滚动 SQLite WAL 数据库）。
- **三层智能软件归类** — 结合内置套件规则、PE `ProductName`、安装根目录与父子进程继承，自动将多进程软件（如 `WeChat.exe`、`WeChatAppEx.exe`、`WeChatOCR.exe`、浏览器子进程与插件进程）合并为一个统一条目。
- **渐进式权限模式**
  - **基础只读模式（普通权限）**：开箱即用，支持读取模块加载目录、实时与基线 I/O 统计、活动 TCP IPv4/IPv6 外联连接、本地离线 DNS 缓存解析（含 CNAME 链）、`HKCU` 启动项、Windows 隐私 `ConsentStore` 及关联服务/驱动审计。
  - **完整监控模式（管理员 ETW，一键提权）**：基于 Windows TDH 属性解析解锁实时 ETW 监控（`Kernel-File`、`Kernel-Registry`、`Kernel-Network`、`Kernel-Process`、`DNS-Client`），以及 Windows 防火墙与系统级可逆权限控制。
- **越界行为哨兵** — 内置 7 条低频越界异常规则（`installed_apps_scan`、`hardware_fingerprint`、`browser_data_access`、`credential_access`、`startup_registry_write`、`recon_child_process`、`telemetry_domain`），并展示软件关联的 Windows 服务与内核驱动。
- **安全且完全可逆的权限控制**
  - 按软件套件或单个 IP 创建/撤销 Windows 防火墙出站拦截规则（`KeepEye_*`）
  - 启动项注册表、启动文件夹（自动备份）及计划任务的禁用与还原
  - Windows 隐私权限 `ConsentStore` 开关及白名单 `ms-settings:privacy-*` 快捷入口
  - 进程令牌权限审计及挂起 / 恢复 / 结束进程（内置关键系统进程保护）
  - 内置可逆操作审计账本，支持**一键还原全部**
- **极简瑞士风浅/深色界面与 8 种语言** — 交互式 SVG 区块图（支持表格视图切换）、SVG 环形图、响应式外联 IP 表格、系统托盘与可配置关闭行为（询问 / 最小化到托盘 / 退出），顶栏内置语言切换并默认自动识别系统语言（未匹配时回退至英语），覆盖 8 种语言（`en`、`zh-CN`、`zh-TW`、`ja`、`ko`、`de`、`fr`、`es`）。

---

## 单文件免安装使用

在 Windows 10/11 上，只需拷贝单个 `keepeye.exe`（约 4.6 MB）即可直接双击运行，无需安装 Node.js、Rust 或 SQLite 等额外运行库。

- **WebView2**：界面复用系统自带的 Microsoft Edge WebView2 Runtime（Windows 11 及主流 Windows 10 已预装）。
- **数据独立存储**：记录与配置保存在 `%LOCALAPPDATA%\KeepEye\keepeye.db`，移动 `keepeye.exe` 位置不会丢失历史数据。
- **SmartScreen 提示**：由于暂未进行付费代码签名，在他人电脑上首次运行可能会出现 Windows 保护提示，点击“更多信息 → 仍要运行”即可。

---

## 安全与边界保证

- **不安装任何内核 Minifilter 驱动**（无蓝屏风险）
- **不做破坏性 NTFS 目录 ACL 修改**
- **KeepEye 自身零外联请求**
- **保护关键 Windows 系统进程**（禁止挂起或结束）
- **平滑向下兼容**：首次启动会自动迁移旧版 `%LOCALAPPDATA%\QuietLens\quietlens.db` 数据库，并支持同时还原旧版 `QuietLens_*` 与新版 `KeepEye_*` 防火墙规则。

---

## 技术栈

- **桌面框架与后端**：[Tauri v2](https://v2.tauri.app/) + Rust（`windows`、`rusqlite` 内置 WAL、`chrono`、`sha2`、`serde`）
- **前端**：React 19 + TypeScript + Vite + Lucide Icons + 原生 CSS `light-dark()` 主题

---

## 开发与构建

### 环境要求（Windows x64）
- Rust 工具链（`rustc` / `cargo` 1.80+）与 MSVC Build Tools
- Node.js 20+ 与 npm
- Microsoft Edge WebView2 Runtime（Windows 10/11 内置）

### 常用命令

```powershell
# 安装前端依赖
npm install

# 运行 Rust 单元测试
cd src-tauri
cargo test
cd ..

# 类型检查并构建前端
npm run build

# 构建独立发布版可执行文件（src-tauri/target/release/keepeye.exe）
npx tauri build --no-bundle
```

---

## 开源协议

MIT © 2026 UIhoshi — 详见 [LICENSE](../../LICENSE)。
