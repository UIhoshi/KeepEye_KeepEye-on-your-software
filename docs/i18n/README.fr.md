# KeepEye — KeepEye on your software

[English](../../README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Deutsch](README.de.md) | **Français** | [Español](README.es.md)

Moniteur minimaliste, **100 % local** et sans aucun trafic sortant, pour observer le comportement des logiciels Windows et contrôler leurs autorisations de manière réversible.

---

## Aperçu

![Aperçu de KeepEye](../screenshot-overview.jpg)

---

## Nouveautés de la v0.2.0

- **Historique des permissions à la milliseconde** — Enregistre `EventHeader.TimeStamp` (ETW) et 12 permissions Windows `ConsentStore` (applications UWP incluses) dans la table `permission_invocations`, avec filtrage/recherche et inspecteur de détail natif `<dialog>`.
- **Blocage pare-feu bidirectionnel & coupure TCP immédiate** — Découvre tous les `.exe` associés (Lark/Feishu inclus), crée des règles `dir=out` et `dir=in` (`profile=any`/`interfacetype=any`/`protocol=any`), coupe immédiatement les connexions TCP établies via `SetTcpEntry` (`MIB_TCP_STATE_DELETE_TCB`) et signale les contournements pare-feu/NIC/proxy.
- **Détection d'accès hors périmètre par application** — Déduit automatiquement les répertoires légitimes (`derive_auto_allowed_roots`), signale `cross_app_data_access`, `user_personal_area_access` et `out_of_scope_drive_access` et permet une liste blanche personnalisée (`app_allowed_scopes`).
- **Durcissement WebView2 & fermeture sécurisée** — Injecte `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS` pour bloquer le réseau d'arrière-plan, la télémétrie, SmartScreen et la résolution DNS externe (`keepeye.exe` et `NetworkService` : 0 connexion externe), plus un handshake `frontend_ready` évitant tout blocage à la fermeture.

---

## Points forts

- **100 % hors ligne et zéro trafic sortant** — Aucune télémétrie, aucun appel cloud, aucune mise à jour automatique. Protégé par une CSP Tauri stricte (`connect-src 'self' ipc: http://ipc.localhost`). Toutes les données restent localement dans `%LOCALAPPDATA%\KeepEye\keepeye.db` (base SQLite WAL glissante sur 7 jours).
- **Regroupement intelligent en 3 niveaux** — Fusionne automatiquement les suites multi-processus (ex. `WeChat.exe`, `WeChatAppEx.exe`, `WeChatOCR.exe`, sous-processus de navigateurs et greffons) en une seule entrée grâce aux règles de suite connues, au `ProductName` PE, au dossier d'installation et à l'héritage parent-enfant.
- **Élévation progressive**
  - **Mode standard (non-administrateur)** : Fonctionne immédiatement — inspection des répertoires de modules, compteurs E/S en direct et de référence, connexions TCP IPv4/IPv6 sortantes actives, résolution hors ligne du cache DNS local (chaînes CNAME incluses), entrées de démarrage `HKCU`, confidentialité Windows `ConsentStore` et audit des services/pilotes associés.
  - **Mode ETW administrateur (élévation UAC en un clic)** : Débloque la surveillance ETW en temps réel (`Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `Kernel-Process`, `DNS-Client`) via l'analyse des propriétés Windows TDH, ainsi que les contrôles réversibles du pare-feu Windows et du système.
- **Sentinelle d'anomalies hors limites** — Signale les accès suspects via 7 règles basse fréquence (`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`) et affiche les services et pilotes noyau Windows associés.
- **Contrôles d'autorisations sûrs et entièrement réversibles**
  - Blocage sortant du pare-feu Windows par suite et par IP (règles `KeepEye_*`)
  - Désactivation et restauration des entrées de démarrage (registre, dossier sauvegardé et tâches planifiées)
  - Interrupteurs de confidentialité Windows `ConsentStore` et raccourcis autorisés `ms-settings:privacy-*`
  - Audit des jetons de privilèges et actions Suspendre / Reprendre / Terminer (protection des processus système critiques)
  - Journal d'audit réversible intégré avec **Tout restaurer** en un clic
- **Interface suisse claire/sombre minimaliste et 8 langues** — Treemap SVG interactive (avec vue tableau), graphique en anneau SVG, tableau d'IP sortantes adaptatif, intégration dans la zone de notification, comportement de fermeture configurable (`Demander` / `Réduire dans la zone` / `Quitter`) et sélecteur de langue en barre principale avec détection automatique de la langue du système (anglais par défaut) sur 8 langues (`en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `de`, `fr`, `es`).

---

## Utilisation en exécutable autonome

Sous Windows 10/11, il suffit de copier et d'exécuter `keepeye.exe` (~4,7 Mo) sans installer Node.js, Rust ni SQLite.

- **WebView2** : Réutilise Microsoft Edge WebView2 Runtime intégré à Windows (préinstallé sur Windows 11 et la plupart des Windows 10).
- **Données indépendantes** : L'historique et les paramètres sont stockés dans `%LOCALAPPDATA%\KeepEye\keepeye.db` ; déplacer `keepeye.exe` ne fait perdre aucune donnée.
- **Alerte SmartScreen** : L'exécutable n'étant pas signé numériquement, Windows SmartScreen peut afficher un avertissement ponctuel sur un autre PC (*Informations complémentaires → Exécuter quand même*).

---

## Garanties de sécurité

- **Aucun pilote noyau Minifilter** (aucun risque d'écran bleu)
- **Aucune modification destructive des ACL NTFS**
- **Aucune requête réseau sortante émise par KeepEye lui-même**
- **Protection des processus Windows critiques** (suspension et arrêt bloqués)
- **Rétrocompatibilité fluide** : Migre automatiquement une base existante `%LOCALAPPDATA%\QuietLens\quietlens.db` au premier lancement et permet d'annuler les anciennes règles `QuietLens_*` comme les nouvelles règles `KeepEye_*`.

---

## Pile technique

- **Shell de bureau et backend** : [Tauri v2](https://v2.tauri.app/) + Rust (`windows`, `rusqlite` WAL embarqué, `chrono`, `sha2`, `serde`)
- **Frontend** : React 19 + TypeScript + Vite + Lucide Icons + thème CSS natif `light-dark()`

---

## Développement et compilation

### Prérequis (Windows x64)
- Chaîne d'outils Rust (`rustc` / `cargo` 1.80+) et MSVC Build Tools
- Node.js 20+ et npm
- Microsoft Edge WebView2 Runtime (intégré à Windows 10/11)

### Commandes

```powershell
# Installer les dépendances frontend
npm install

# Lancer les tests unitaires Rust
cd src-tauri
cargo test
cd ..

# Vérifier les types et compiler le frontend
npm run build

# Générer l'exécutable autonome (src-tauri/target/release/keepeye.exe)
npx tauri build --no-bundle
```

---

## Licence

MIT © 2026 UIhoshi — voir [LICENSE](../../LICENSE).
