# KeepEye — KeepEye on your software

[English](../../README.md) | [简体中文](README.zh-CN.md) | **繁體中文** | [日本語](README.ja.md) | [한국어](README.ko.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md)

極簡、**100% 本機執行**、零外聯的 Windows 軟體行為監控與安全可逆權限管控桌面工具。

---

## 介面預覽

![KeepEye 介面預覽](../screenshot-overview.jpg)

---

## v0.2.0 更新內容

- **毫秒級權限呼叫記錄與逐次檢視** — 解析 ETW 核心 `EventHeader.TimeStamp` 與 12 項 Windows `ConsentStore` 隱私權限（含封裝 UWP 應用）的毫秒級 `FILETIME`，透過 `permission_invocations` 持久化去重記錄每次呼叫的起訖時間與時長，並提供支援篩選/搜尋的操作記錄表與原生 `<dialog>` 單次呼叫詳情視窗。
- **雙向全套件防火牆封鎖與長連線秒斷** — 自動擴展安裝目錄、即時 PID 及關聯服務的全部元件 `.exe`（強化 Lark/Feishu 套件辨識），同時寫入 `dir=out` 與 `dir=in` 規則（`profile=any`、`interfacetype=any`、`protocol=any`），透過 `SetTcpEntry`（`MIB_TCP_STATE_DELETE_TCB`）立即斷開已建立的 TCP 長連線，輪詢補齊新啟動的子元件規則，並提供防火牆/排除網卡/系統代理診斷提醒。
- **軟體越區存取偵測與自訂合法區域** — 自動推導每個軟體的合理歸屬目錄（`derive_auto_allowed_roots`），新增 `cross_app_data_access`、`user_personal_area_access`、`out_of_scope_drive_access` 三類越區規則，並支援自訂每軟體允許目錄白名單（`app_allowed_scopes`）及一鍵信任。
- **WebView2 零外聯強化與安全關閉保護** — 啟動前注入 `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` 停用 Chromium 背景聯網、遙測、SmartScreen 與外部 DNS 解析（實測 `keepeye.exe` 與 `NetworkService` 皆為 0 外聯；見下方安全說明），並新增 `frontend_ready` 握手防止前端未掛載時視窗無法關閉。

---

## 核心特色

- **100% 離線與零外聯** — 無遙測、無雲端連線、無自動更新。透過嚴格的 Tauri CSP（`connect-src 'self' ipc: http://ipc.localhost`）強制封鎖網路請求；所有資料僅存於本機 `%LOCALAPPDATA%\KeepEye\keepeye.db`（7 天滾動 SQLite WAL 資料庫）。
- **三層智慧軟體歸類** — 結合內建套件規則、PE `ProductName`、安裝根目錄與父子行程繼承，自動將多行程軟體（如 `WeChat.exe`、`WeChatAppEx.exe`、`WeChatOCR.exe`、瀏覽器輔助行程與外掛行程）合併為單一條目。
- **漸進式權限模式**
  - **基礎唯讀模式（一般權限）**：開箱即用，支援讀取模組載入目錄、即時與基準 I/O 統計、作用中 TCP IPv4/IPv6 外聯連線、本機離線 DNS 快取解析（含 CNAME 鏈）、`HKCU` 啟動項目、Windows 隱私 `ConsentStore` 與關聯服務/驅動稽核。
  - **完整監控模式（系統管理員 ETW，一鍵提權）**：透過 Windows TDH 屬性解析解鎖即時 ETW 監控（`Kernel-File`、`Kernel-Registry`、`Kernel-Network`、`Kernel-Process`、`DNS-Client`），以及 Windows 防火牆與系統層級可逆權限控制。
- **越界行為哨兵** — 內建 10 條低頻與越區異常規則（含 `installed_apps_scan`、`hardware_fingerprint`、`browser_data_access`、`credential_access`、`startup_registry_write`、`recon_child_process`、`telemetry_domain`、`cross_app_data_access`、`user_personal_area_access`、`out_of_scope_drive_access`），支援自訂允許目錄白名單，並顯示關聯的 Windows 服務與核心驅動程式。
- **安全且完全可逆的權限控制**
  - 依軟體套件或單一 IP 建立/還原雙向（`in` + `out`）Windows 防火牆封鎖規則（`KeepEye_*`），支援立即中斷既有 TCP 連線並提醒網卡/代理繞過風險
  - 啟動項目登錄檔、啟動資料夾（自動備份）及排程工作的停用與還原
  - Windows 隱私權限 `ConsentStore` 開關及白名單 `ms-settings:privacy-*` 捷徑
  - 行程權杖權限稽核及暫停 / 恢復 / 結束行程（內建關鍵系統行程保護）
  - 內建可逆操作稽核帳本，支援**一鍵還原全部**
- **極簡瑞士風淺/深色介面與 8 種語言** — 互動式 SVG 區塊圖（支援表格檢視切換）、SVG 環形圖、響應式外聯 IP 表格、系統匣與可設定關閉行為（詢問 / 縮小至系統匣 / 結束），頂列內建語言切換並預設自動偵測系統語言（未符合時回退至英文），支援 8 種語言（`en`、`zh-CN`、`zh-TW`、`ja`、`ko`、`de`、`fr`、`es`）。

---

## 單一執行檔免安裝使用

在 Windows 10/11 上，只需複製單一 `keepeye.exe`（約 4.7 MB）即可直接開啟使用，無須安裝 Node.js、Rust 或 SQLite 等額外執行環境。

- **WebView2**：介面重複使用系統內建的 Microsoft Edge WebView2 Runtime（Windows 11 及主流 Windows 10 已預裝）。
- **資料獨立存放**：紀錄與設定獨立存於 `%LOCALAPPDATA%\KeepEye\keepeye.db`，移動 `keepeye.exe` 不會遺失資料。
- **SmartScreen 提示**：由於尚未進行付費程式碼簽章，在其他電腦首次執行時可能會跳出 Windows 保護提示，點選「其他資訊 → 仍要執行」即可。

---

## 安全與邊界保證

- **不安裝任何核心 Minifilter 驅動程式**（零藍畫面風險）
- **不進行破壞性 NTFS 目錄 ACL 修改**
- **KeepEye 本身零外聯網路請求**（Chromium `NetworkService` 亦已透過 `--host-resolver-rules` 與遙測停用參數鎖定；系統共用的 `msedgewebview2.exe` `BrowserMain` 主行程可能仍有微軟內建的 OneDS/ECS 連線，為避免影響 Lark/Teams/小工具等共用應用，KeepEye 不對其加入全域防火牆封鎖）
- **保護關鍵 Windows 系統行程**（禁止暫停或結束）
- **無縫向下相容**：首次啟動會自動遷移舊版 `%LOCALAPPDATA%\QuietLens\quietlens.db` 資料庫，並支援同時還原舊版 `QuietLens_*` 與新版 `KeepEye_*` 防火牆規則。

---

## 技術架構

- **桌面框架與後端**：[Tauri v2](https://v2.tauri.app/) + Rust（`windows`、`rusqlite` 內建 WAL、`chrono`、`sha2`、`serde`）
- **前端**：React 19 + TypeScript + Vite + Lucide Icons + 原生 CSS `light-dark()` 主題

---

## 開發與建置

### 環境需求（Windows x64）
- Rust 工具鏈（`rustc` / `cargo` 1.80+）與 MSVC Build Tools
- Node.js 20+ 與 npm
- Microsoft Edge WebView2 Runtime（Windows 10/11 內建）

### 常用指令

```powershell
# 安裝前端相依套件
npm install

# 執行 Rust 單元測試
cd src-tauri
cargo test
cd ..

# 型別檢查並建置前端
npm run build

# 建置獨立發行版執行檔（src-tauri/target/release/keepeye.exe）
npx tauri build --no-bundle
```

---

## 授權條款

MIT © 2026 UIhoshi — 詳見 [LICENSE](../../LICENSE)。
