# KeepEye — KeepEye on your software

[English](../../README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | **Deutsch** | [Français](README.fr.md) | [Español](README.es.md)

Minimalistischer, **100 % lokaler** Windows-Software-Verhaltensmonitor ohne ausgehende Verbindungen mit sicherer, vollständig umkehrbarer Berechtigungskontrolle.

---

## Vorschau

![KeepEye Vorschau](../screenshot-overview.jpg)

---

## Neu in v0.2.0

- **Millisekundengenaue Berechtigungsaufrufe** — Erfasst Kernel-`EventHeader.TimeStamp` (ETW) und 12 Windows-`ConsentStore`-Berechtigungen (inkl. UWP-Paketen) in der deduplizierten Tabelle `permission_invocations` samt filterbarem Ereignisprotokoll und nativem `<dialog>`-Detailinspektor.
- **Bidirektionale Firewall-Sperren & sofortige TCP-Trennung** — Erweitert alle zugehörigen `.exe`-Komponenten (inkl. Lark/Feishu), setzt `dir=out`- und `dir=in`-Regeln (`profile=any`/`interfacetype=any`/`protocol=any`), beendet bestehende TCP-Verbindungen via `SetTcpEntry` (`MIB_TCP_STATE_DELETE_TCB`) und warnt bei deaktivierter Firewall, ausgeschlossenen NICs oder lokalem Proxy.
- **App-spezifische Bereichsüberschreitungen & Allowlist** — Leitet erlaubte Basisverzeichnisse automatisch ab (`derive_auto_allowed_roots`), meldet `cross_app_data_access`, `user_personal_area_access` und `out_of_scope_drive_access` und bietet eine benutzerdefinierte Verzeichnis-Allowlist (`app_allowed_scopes`).
- **WebView2-Härtung & sicherer Schließen-Schutz** — Setzt `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` gegen Hintergrundnetzwerk, Telemetrie, SmartScreen und externe DNS-Auflösung (`keepeye.exe` & `NetworkService`: 0 externe Verbindungen) sowie einen `frontend_ready`-Handshake gegen blockierte Fenster beim Schließen.

---

## Funktionen

- **100 % offline & keine ausgehenden Verbindungen** — Keine Telemetrie, keine Cloud-Aufrufe, keine Auto-Updater. Abgesichert durch eine strikte Tauri-CSP (`connect-src 'self' ipc: http://ipc.localhost`). Alle Daten verbleiben lokal in `%LOCALAPPDATA%\KeepEye\keepeye.db` (rollierender 7-Tage-SQLite-WAL-Speicher).
- **3-stufige Software-Suite-Gruppierung** — Fasst Multiprozess-Anwendungen (z. B. `WeChat.exe`, `WeChatAppEx.exe`, `WeChatOCR.exe`, Browser-Hilfsprozesse und Plugins) mithilfe bekannter Suite-Regeln, PE-`ProductName`, Installationsverzeichnis und Eltern-Kind-Vererbung automatisch zu einem Eintrag zusammen.
- **Stufenweise Berechtigungserweiterung**
  - **Standardmodus (ohne Adminrechte)**: Sofort einsatzbereit — Modulverzeichnis-Prüfung, Live-/Basis-I/O-Zähler, aktive ausgehende TCP-IPv4/IPv6-Verbindungen, lokale Offline-DNS-Cache-Auflösung (inkl. CNAME-Ketten), `HKCU`-Autostarts, Windows-Datenschutz-`ConsentStore` sowie Prüfung zugehöriger Dienste und Treiber.
  - **Admin-ETW-Modus (Ein-Klick-UAC)**: Aktiviert Echtzeit-ETW-Überwachung (`Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `Kernel-Process`, `DNS-Client`) über Windows-TDH-Eigenschaftsanalyse sowie umkehrbare Windows-Firewall- und Systemkontrollen.
- **Grenzverletzungs-Wächter** — Erkennt verdächtige Zugriffe außerhalb normaler Programmgrenzen anhand von 7 niederfrequenten Regeln (`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`) und listet zugehörige Windows-Dienste und Kernel-Treiber auf.
- **Sichere & vollständig umkehrbare Berechtigungskontrollen**
  - Ausgehende Windows-Firewall-Sperren pro Suite und pro IP (`KeepEye_*`-Regeln)
  - Deaktivieren und Wiederherstellen von Autostart-Registrierungseinträgen, Autostart-Ordnern (mit Sicherung) und geplanten Aufgaben
  - Umschalten von Windows-Datenschutz-`ConsentStore`-Einträgen plus freigegebene `ms-settings:privacy-*`-Verknüpfungen
  - Prüfung von Prozess-Token-Rechten sowie Anhalten / Fortsetzen / Beenden (mit Schutz kritischer Systemprozesse)
  - Integriertes Änderungsprotokoll mit **Alle wiederherstellen** per einem Klick
- **Minimalistische Light/Dark-Oberfläche & 8 Sprachen** — Interaktive SVG-Treemap (mit Tabellenansicht), SVG-Ringdiagramm, responsive Tabelle ausgehender IPs, System-Tray-Integration, konfigurierbares Schließen-Verhalten (`Fragen` / `In den Tray` / `Beenden`) sowie Sprachumschalter in der oberen Leiste mit automatischer Erkennung der Systemsprache (Fallback: Englisch) für 8 Sprachen (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `de`, `fr`, `es`).

---

## Nutzung als einzelne EXE-Datei

Unter Windows 10/11 kann die einzelne Datei `keepeye.exe` (ca. 4,7 MB) direkt kopiert und gestartet werden — ohne zusätzliche Installation von Node.js, Rust oder SQLite.

- **WebView2**: Nutzt die in Windows integrierte Microsoft Edge WebView2 Runtime (unter Windows 11 und den meisten Windows-10-Systemen vorinstalliert).
- **Unabhängige Daten**: Verlauf und Einstellungen liegen in `%LOCALAPPDATA%\KeepEye\keepeye.db`; beim Verschieben von `keepeye.exe` gehen keine Daten verloren.
- **SmartScreen-Hinweis**: Da die Datei nicht kostenpflichtig signiert ist, kann Windows SmartScreen auf einem anderen PC einmalig warnen (*Weitere Informationen → Trotzdem ausführen*).

---

## Sicherheitsgarantien

- **Keine Kernel-Minifilter-Treiber** (kein BSOD-Risiko)
- **Keine destruktiven NTFS-Verzeichnis-ACL-Änderungen**
- **Keine ausgehenden Netzwerkanfragen durch KeepEye selbst**
- **Schutz kritischer Windows-Systemprozesse** (Anhalten und Beenden blockiert)
- **Nahtlose Abwärtskompatibilität**: Migriert beim ersten Start automatisch eine vorhandene `%LOCALAPPDATA%\QuietLens\quietlens.db` und unterstützt das Zurücksetzen sowohl alter `QuietLens_*`- als auch neuer `KeepEye_*`-Firewallregeln.

---

## Technologie-Stack

- **Desktop-Shell & Backend**: [Tauri v2](https://v2.tauri.app/) + Rust (`windows`, `rusqlite` gebündelt mit WAL, `chrono`, `sha2`, `serde`)
- **Frontend**: React 19 + TypeScript + Vite + Lucide Icons + natives CSS-`light-dark()`-Theming

---

## Entwicklung & Build

### Voraussetzungen (Windows x64)
- Rust-Toolchain (`rustc` / `cargo` 1.80+) & MSVC Build Tools
- Node.js 20+ & npm
- Microsoft Edge WebView2 Runtime (in Windows 10/11 enthalten)

### Befehle

```powershell
# Frontend-Abhängigkeiten installieren
npm install

# Rust-Unit-Tests ausführen
cd src-tauri
cargo test
cd ..

# Typprüfung und Frontend-Build
npm run build

# Eigenständige Release-EXE erstellen (src-tauri/target/release/keepeye.exe)
npx tauri build --no-bundle
```

---

## Lizenz

MIT © 2026 UIhoshi — siehe [LICENSE](../../LICENSE).
