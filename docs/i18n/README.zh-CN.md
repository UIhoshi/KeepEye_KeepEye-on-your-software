# KeepEye — KeepEye on your software

[English](../../README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md)

极简、**100% 本地运行**、零外联的 Windows 软件行为监控与安全可逆权限管控桌面工具。

---

## 界面预览

![KeepEye 界面预览](../screenshot-overview.jpg)

---

## v0.2.0 更新内容

- **毫秒级权限调用记录与逐次查看** — 解析 ETW 内核 `EventHeader.TimeStamp` 与 12 项 Windows `ConsentStore` 隐私权限（含打包 UWP 应用）的毫秒级 `FILETIME`，通过 `permission_invocations` 持久化去重记录每次调用的起止时间与时长，并提供支持筛选/搜索的操作记录表与原生 `<dialog>` 单次调用详情弹窗。
- **双向全套件防火墙阻断与长连接秒断** — 自动扩展安装目录、实时 PID 及关联服务的全部组件 `.exe`（增强 Lark/Feishu 套件识别），同时写入 `dir=out` 与 `dir=in` 规则（`profile=any`、`interfacetype=any`、`protocol=any`），通过 `SetTcpEntry`（`MIB_TCP_STATE_DELETE_TCB`）立即断开已建立的 TCP 长连接，轮询补齐新拉起的子组件规则，并提供防火墙/排除网卡/系统代理诊断提醒。
- **软件越区访问检测与自定义合法区域** — 自动推导每个软件的合理归属目录（`derive_auto_allowed_roots`），新增 `cross_app_data_access`、`user_personal_area_access`、`out_of_scope_drive_access` 三类越区规则，并支持自定义每软件允许目录白名单（`app_allowed_scopes`）及一键信任。
- **WebView2 零外联加固与安全关闭保护** — 启动前注入 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` 禁用 Chromium 后台联网、遥测、SmartScreen 与外部 DNS 解析（实测 `keepeye.exe` 与 Chromium `NetworkService` 均为 0 外联；见下方安全说明），同时新增 `frontend_ready` 就绪握手防止未挂载前端时窗口无法关闭。

---

## 核心特性

- **100% 离线与零外联** — 无遥测、无云端请求、无自动更新。通过严格的 Tauri CSP（`connect-src 'self' ipc: http://ipc.localhost`）强制限制联网；所有数据仅保存在本地 `%LOCALAPPDATA%\KeepEye\keepeye.db`（7 天滚动 SQLite WAL 数据库）。
- **三层智能软件归类** — 结合内置套件规则、PE `ProductName`、安装根目录与父子进程继承，自动将多进程软件（如 `WeChat.exe`、`WeChatAppEx.exe`、`WeChatOCR.exe`、浏览器子进程与插件进程）合并为一个统一条目。
- **渐进式权限模式**
  - **基础只读模式（普通权限）**：开箱即用，支持读取模块加载目录、实时与基线 I/O 统计、活动 TCP IPv4/IPv6 外联连接、本地离线 DNS 缓存解析（含 CNAME 链）、`HKCU` 启动项、Windows 隐私 `ConsentStore` 及关联服务/驱动审计。
  - **完整监控模式（管理员 ETW，一键提权）**：基于 Windows TDH 属性解析解锁实时 ETW 监控（`Kernel-File`、`Kernel-Registry`、`Kernel-Network`、`Kernel-Process`、`DNS-Client`），以及 Windows 防火墙与系统级可逆权限控制。
- **越界行为哨兵** — 内置 10 条低频与越区异常规则（含 `installed_apps_scan`、`hardware_fingerprint`、`browser_data_access`、`credential_access`、`startup_registry_write`、`recon_child_process`、`telemetry_domain`、`cross_app_data_access`、`user_personal_area_access`、`out_of_scope_drive_access`），支持每软件自定义归属白名单，并展示关联的 Windows 服务与内核驱动。
- **安全且完全可逆的权限控制**
  - 按软件套件或单个 IP 创建/撤销双向（`in` + `out`）Windows 防火墙拦截规则（`KeepEye_*`），支持立即断开已建立的 TCP 长连接并提示网卡/代理绕过风险
  - 启动项注册表、启动文件夹（自动备份）及计划任务的禁用与还原
  - Windows 隐私权限 `ConsentStore` 开关及白名单 `ms-settings:privacy-*` 快捷入口
  - 进程令牌权限审计及挂起 / 恢复 / 结束进程（内置关键系统进程保护）
  - 内置可逆操作审计账本，支持**一键还原全部**
- **极简瑞士风浅/深色界面与 8 种语言** — 交互式 SVG 区块图（支持表格视图切换）、SVG 环形图、响应式外联 IP 表格、系统托盘与可配置关闭行为（询问 / 最小化到托盘 / 退出），顶栏内置语言切换并默认自动识别系统语言（未匹配时回退至英语），覆盖 8 种语言（`en`、`zh-CN`、`zh-TW`、`ja`、`ko`、`de`、`fr`、`es`）。

---

## 单文件免安装使用

在 Windows 10/11 上，只需拷贝单个 `keepeye.exe`（约 4.7 MB）即可直接双击运行，无需安装 Node.js、Rust 或 SQLite 等额外运行库。

- **WebView2**：界面复用系统自带的 Microsoft Edge WebView2 Runtime（Windows 11 及主流 Windows 10 已预装）。
- **数据独立存储**：记录与配置保存在 `%LOCALAPPDATA%\KeepEye\keepeye.db`，移动 `keepeye.exe` 位置不会丢失历史数据。
- **SmartScreen 提示**：由于暂未进行付费代码签名，在他人电脑上首次运行可能会出现 Windows 保护提示，点击“更多信息 → 仍要运行”即可。

---

## 安全与边界保证

- **不安装任何内核 Minifilter 驱动**（无蓝屏风险）
- **不做破坏性 NTFS 目录 ACL 修改**
- **KeepEye 自身零外联请求**（Chromium `NetworkService` 亦已通过 `--host-resolver-rules` 与遥测禁用参数锁定；系统共享的 `msedgewebview2.exe` `BrowserMain` 主进程可能仍有微软硬编码的 OneDS/ECS 运行时连接，为避免误伤 Lark/Teams/小组件等共用应用，KeepEye 刻意不对 `msedgewebview2.exe` 添加全局防火墙封锁）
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
