# KeepEye — KeepEye on your software

[English](../../README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | **日本語** | [한국어](README.ko.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md)

ミニマルで **100% ローカル動作**・外部通信ゼロの Windows 向けソフトウェア挙動モニターおよび安全な可逆権限コントロールツールです。

---

## プレビュー

![KeepEye プレビュー](../screenshot-overview.jpg)

---

## v0.2.0 の新機能

- **ミリ秒単位の権限呼び出し履歴と個別確認** — ETW の `EventHeader.TimeStamp` および 12 種類の Windows `ConsentStore` プライバシー権限（UWP パッケージアプリ含む）のミリ秒 `FILETIME` を記録し、重複排除付き `permission_invocations` テーブル、絞り込み・検索対応イベント一覧、ネイティブ `<dialog>` 詳細ビューを追加しました。
- **双方向フルスイート・ファイアウォール遮断と既存接続の即時切断** — インストール先ディレクトリ、稼働 PID、関連サービスから全 `.exe`（Lark/Feishu 含む）を自動検出し、`dir=out` + `dir=in`（`profile=any`/`interfacetype=any`/`protocol=any`）を適用。`SetTcpEntry`（`MIB_TCP_STATE_DELETE_TCB`）で既存 TCP 接続を即時切断し、子プロセス自動カバーとファイアウォール/NIC/プロキシ診断警告も備えます。
- **アプリ別・領域外アクセス検知と許可リスト** — 各アプリの想定ホーム領域（`derive_auto_allowed_roots`）を自動推定し、`cross_app_data_access`・`user_personal_area_access`・`out_of_scope_drive_access` を検知。アプリごとのカスタム許可ディレクトリ（`app_allowed_scopes`）を追加・管理できます。
- **WebView2 外部通信抑止と安全な終了ガード** — `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` を注入して Chromium のバックグラウンド通信・テレメトリ・SmartScreen・外部 DNS 解決を無効化（`keepeye.exe` と `NetworkService` は外部接続 0）。また `frontend_ready` ハンドシェイクにより UI 未ロード時でも安全にウィンドウを閉じられます。

---

## 主な機能

- **100% オフライン & 外部通信ゼロ** — テレメトリ、クラウド送信、自動更新は一切ありません。厳格な Tauri CSP（`connect-src 'self' ipc: http://ipc.localhost`）を適用し、すべてのデータはローカルの `%LOCALAPPDATA%\KeepEye\keepeye.db`（7 日間ローリングの SQLite WAL）にのみ保存されます。
- **3 階層ソフトウェアスイート分類** — 既知のスイートルール、PE `ProductName`、インストール先ルートフォルダ、親子プロセス継承を用いて、複数プロセス（例：`WeChat.exe`、`WeChatAppEx.exe`、`WeChatOCR.exe`、ブラウザ補助プロセスやプラグインなど）を 1 つに自動統合します。
- **段階的な権限モード**
  - **標準モード（非管理者）**：すぐに使用可能。読み込みモジュールディレクトリ、ライブ / ベースライン I/O カウンタ、アクティブな TCP IPv4/IPv6 外部接続、ローカルオフライン DNS キャッシュ解決（CNAME チェーン対応）、`HKCU` スタートアップ、Windows プライバシー `ConsentStore`、関連サービス・ドライバ監査に対応します。
  - **管理者 ETW モード（ワンクリック昇格）**：Windows TDH プロパティ解析を用いたリアルタイム ETW 監視（`Kernel-File`、`Kernel-Registry`、`Kernel-Network`、`Kernel-Process`、`DNS-Client`）と、Windows ファイアウォールおよびシステムレベルの可逆権限制御を有効化します。
- **越境挙動センチネル** — 10 個の低頻度・領域外ルール（`installed_apps_scan`、`hardware_fingerprint`、`browser_data_access`、`credential_access`、`startup_registry_write`、`recon_child_process`、`telemetry_domain`、`cross_app_data_access`、`user_personal_area_access`、`out_of_scope_drive_access`）とアプリ別許可リストで不審なアクセスを検出し、関連サービス・カーネルドライバを表示します。
- **安全かつ完全に可逆な権限コントロール**
  - スイート単位・IP 単位の双方向（`in` + `out`）Windows ファイアウォール遮断（`KeepEye_*` ルール、既存 TCP 即時切断・NIC/プロキシ警告付き）
  - スタートアップレジストリ、スタートアップフォルダ（自動バックアップ）、タスクスケジューラの無効化 / 復元
  - Windows プライバシー `ConsentStore` 切り替えと許可リスト済み `ms-settings:privacy-*` ショートカット
  - プロセストークン権限監査と一時停止 / 再開 / 終了（重要システムプロセス保護付き）
  - 変更履歴を記録する監査台帳と**ワンクリック一括復元**
- **ミニマルなライト / ダーク UI & 8 言語対応** — インタラクティブ SVG ツリーマップ（表形式切り替え対応）、SVG ドーナツチャート、レスポンシブな外部 IP テーブル、システムトレイ連携、閉じるボタンの挙動設定（確認 / トレイ格納 / 終了）、トップバーの言語切替（OS 言語の自動判定・非対応時は英語フォールバック、`en` / `zh-CN` / `zh-TW` / `ja` / `ko` / `de` / `fr` / `es`）を備えています。

---

## 単体 EXE でのポータブル利用

Windows 10/11 では、単体の `keepeye.exe`（約 4.7 MB）をコピーするだけでそのまま起動できます。Node.js・Rust・SQLite などの追加ランタイムは不要です。

- **WebView2**：OS 標準の Microsoft Edge WebView2 Runtime を再利用します（Windows 11 および一般的な Windows 10 に標準搭載）。
- **データの分離保存**：履歴や設定は `%LOCALAPPDATA%\KeepEye\keepeye.db` に保存されるため、`keepeye.exe` を移動してもデータは消えません。
- **SmartScreen 表示**：コード署名を行っていないため、別 PC での初回起動時に Windows SmartScreen の警告が出ることがあります（「詳細情報 → 実行」で起動できます）。

---

## セキュリティと安全性の保証

- **カーネル Minifilter ドライバ不使用**（BSOD リスクなし）
- **破壊的な NTFS ディレクトリ ACL 変更なし**
- **KeepEye 自体の外部通信ゼロ**
- **重要 Windows システムプロセスの保護**（一時停止・終了をブロック）
- **シームレスな後方互換性**：初回起動時に旧 `%LOCALAPPDATA%\QuietLens\quietlens.db` を自動移行し、旧 `QuietLens_*` と新 `KeepEye_*` の両方のファイアウォールルール復元に対応しています。

---

## 技術スタック

- **デスクトップシェル / バックエンド**：[Tauri v2](https://v2.tauri.app/) + Rust（`windows`、`rusqlite` バンドル WAL、`chrono`、`sha2`、`serde`）
- **フロントエンド**：React 19 + TypeScript + Vite + Lucide Icons + ネイティブ CSS `light-dark()` テーマ

---

## 開発とビルド

### 必要環境（Windows x64）
- Rust ツールチェーン（`rustc` / `cargo` 1.80+）および MSVC Build Tools
- Node.js 20+ および npm
- Microsoft Edge WebView2 Runtime（Windows 10/11 標準）

### コマンド

```powershell
# フロントエンド依存関係のインストール
npm install

# Rust ユニットテストの実行
cd src-tauri
cargo test
cd ..

# 型チェックとフロントエンドのビルド
npm run build

# 単体リリース実行ファイルのビルド（src-tauri/target/release/keepeye.exe）
npx tauri build --no-bundle
```

---

## ライセンス

MIT © 2026 UIhoshi — 詳細は [LICENSE](../../LICENSE) をご覧ください。
