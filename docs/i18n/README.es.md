# KeepEye — KeepEye on your software

[English](../../README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Deutsch](README.de.md) | [Français](README.fr.md) | **Español**

Monitor de comportamiento de software para Windows minimalista, **100 % local** y sin tráfico saliente, con control de permisos seguro y reversible.

---

## Vista previa

![Vista previa de KeepEye](../screenshot-overview.jpg)

---

## Novedades de la v0.2.0

- **Historial de permisos al milisegundo** — Registra `EventHeader.TimeStamp` (ETW) y 12 capacidades de privacidad `ConsentStore` (incluidas apps UWP) en la tabla deduplicada `permission_invocations`, con filtros/búsqueda e inspector de detalle nativo `<dialog>`.
- **Bloqueo bidireccional del Firewall y cierre TCP inmediato** — Expande todos los `.exe` asociados (incluidos Lark/Feishu), aplica reglas `dir=out` y `dir=in` (`profile=any`/`interfacetype=any`/`protocol=any`), cierra sockets TCP establecidos mediante `SetTcpEntry` (`MIB_TCP_STATE_DELETE_TCB`) y avisa de exclusiones de NIC/proxy/firewall.
- **Detección de acceso fuera de ámbito por app** — Infiere automáticamente los directorios permitidos (`derive_auto_allowed_roots`), alerta sobre `cross_app_data_access`, `user_personal_area_access` y `out_of_scope_drive_access` y añade lista blanca personalizable (`app_allowed_scopes`).
- **Endurecimiento WebView2 y cierre seguro** — Inyecta `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` para bloquear red en segundo plano, telemetría, SmartScreen y resolución DNS externa (`keepeye.exe` y `NetworkService`: 0 conexiones externas), además de un handshake `frontend_ready` que impide ventanas imposibles de cerrar.

---

## Características principales

- **100 % sin conexión y sin tráfico saliente** — Sin telemetría, sin llamadas a la nube y sin actualizaciones automáticas. Protegido mediante una CSP estricta de Tauri (`connect-src 'self' ipc: http://ipc.localhost`). Todos los datos permanecen localmente en `%LOCALAPPDATA%\KeepEye\keepeye.db` (SQLite WAL rotativo de 7 días).
- **Agrupación inteligente en 3 niveles** — Combina automáticamente aplicaciones multiproceso (p. ej., `WeChat.exe`, `WeChatAppEx.exe`, `WeChatOCR.exe`, procesos auxiliares del navegador y complementos) en una sola entrada mediante reglas conocidas, `ProductName` de PE, carpeta raíz de instalación y herencia padre-hijo.
- **Elevación progresiva**
  - **Modo estándar (sin administrador)**: Funciona de inmediato — inspección de carpetas de módulos, contadores de E/S en vivo y de referencia, conexiones TCP IPv4/IPv6 salientes activas, resolución local sin conexión de la caché DNS (incluyendo cadenas CNAME), entradas de inicio `HKCU`, privacidad de Windows `ConsentStore` y auditoría de servicios/controladores asociados.
  - **Modo ETW administrador (elevación UAC en un clic)**: Desbloquea monitorización ETW en tiempo real (`Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `Kernel-Process`, `DNS-Client`) con análisis de propiedades Windows TDH, además de controles reversibles del Firewall de Windows y del sistema.
- **Centinela de anomalías fuera de límites** — Detecta accesos sospechosos con 7 reglas de baja frecuencia (`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`) y muestra los servicios y controladores de kernel asociados.
- **Controles de permisos seguros y totalmente reversibles**
  - Bloqueo saliente del Firewall de Windows por suite y por IP (reglas `KeepEye_*`)
  - Desactivación y restauración de entradas de inicio (registro, carpeta con copia de seguridad y tareas programadas)
  - Interruptores de privacidad de Windows `ConsentStore` y accesos directos permitidos `ms-settings:privacy-*`
  - Auditoría de privilegios del token y acciones Suspender / Reanudar / Finalizar (con protección de procesos críticos)
  - Registro de auditoría reversible integrado con **Restaurar todo** en un clic
- **Interfaz suiza minimalista clara/oscura y 8 idiomas** — Treemap SVG interactivo (con vista de tabla), gráfico de anillo SVG, tabla de IP salientes adaptable, bandeja del sistema, comportamiento de cierre configurable (`Preguntar` / `Minimizar a la bandeja` / `Salir`) y selector de idioma en la barra superior con detección automática del idioma del sistema (inglés por defecto) en 8 idiomas (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `de`, `fr`, `es`).

---

## Uso como archivo EXE independiente

En Windows 10/11 basta con copiar y ejecutar `keepeye.exe` (~4,7 MB) sin instalar Node.js, Rust ni SQLite.

- **WebView2**: Reutiliza Microsoft Edge WebView2 Runtime integrado en Windows (preinstalado en Windows 11 y en la mayoría de Windows 10).
- **Datos independientes**: El historial y la configuración se guardan en `%LOCALAPPDATA%\KeepEye\keepeye.db`, por lo que mover `keepeye.exe` no borra tus datos.
- **Aviso de SmartScreen**: Al no contar con firma de código de pago, Windows SmartScreen puede mostrar una advertencia inicial en otro equipo (*Más información → Ejecutar de todas formas*).

---

## Garantías de seguridad

- **Sin controladores kernel Minifilter** (sin riesgo de pantallazo azul)
- **Sin modificaciones destructivas de ACL en NTFS**
- **Cero peticiones de red salientes desde KeepEye**
- **Protección de procesos críticos de Windows** (bloquea suspender o finalizar)
- **Compatibilidad total con versiones anteriores**: Migra automáticamente `%LOCALAPPDATA%\QuietLens\quietlens.db` en el primer inicio y permite revertir tanto reglas antiguas `QuietLens_*` como nuevas `KeepEye_*`.

---

## Arquitectura tecnológica

- **Shell de escritorio y backend**: [Tauri v2](https://v2.tauri.app/) + Rust (`windows`, `rusqlite` WAL integrado, `chrono`, `sha2`, `serde`)
- **Frontend**: React 19 + TypeScript + Vite + Lucide Icons + tema CSS nativo `light-dark()`

---

## Desarrollo y compilación

### Requisitos previos (Windows x64)
- Cadena de herramientas de Rust (`rustc` / `cargo` 1.80+) y MSVC Build Tools
- Node.js 20+ y npm
- Microsoft Edge WebView2 Runtime (integrado en Windows 10/11)

### Comandos

```powershell
# Instalar dependencias del frontend
npm install

# Ejecutar pruebas unitarias de Rust
cd src-tauri
cargo test
cd ..

# Verificar tipos y compilar el frontend
npm run build

# Generar el ejecutable independiente (src-tauri/target/release/keepeye.exe)
npx tauri build --no-bundle
```

---

## Licencia

MIT © 2026 UIhoshi — consulta [LICENSE](../../LICENSE).
