# DESIGN.md — KeepEye (`KeepEye on your software`) Visual Design Specification

```yaml
version: alpha
name: KeepEye Precision Minimalist Design System
description: Light-first Swiss editorial & clean desktop telemetry utility for local Windows software behavior monitoring and reversible permission control.
colors:
  primary: "#1D5BFF"
  on-primary: "#FFFFFF"
  primary-tint: "#EEF3FF"
  light:
    canvas: "#F7F7F5"
    rail: "#F1F2F0"
    surface: "#FFFFFF"
    hairline: "#E4E5E7"
    on-surface: "#16181D"
    secondary: "#575D6B"
    muted: "#7D8492"
  dark:
    canvas: "#0E1014"
    rail: "#13161C"
    surface: "#161920"
    hairline: "rgba(255,255,255,0.08)"
    on-surface: "#F0F2F6"
    secondary: "#9BA2B0"
    muted: "#6F7786"
    primary: "#4C82FF"
    primary-tint: "rgba(76,130,255,0.14)"
  semantic:
    normal: "#14805A"
    normal-tint: "#EAF7F1"
    warning: "#B86B0A"
    warning-tint: "#FEF5E7"
    blocked: "#C9342C"
    blocked-tint: "#FDECEC"
  viz:
    steel-slate: "#335C81"
    teal-mineral: "#2B7A78"
    muted-ochre: "#C2842D"
    signal-vermilion: "#C9342C"
    warm-pewter: "#8B93A1"
typography:
  sans: "Inter, Noto Sans SC, PingFang SC, Microsoft YaHei UI, sans-serif"
  mono: "JetBrains Mono, Cascadia Mono, monospace"
  title:
    fontSize: 20px
    fontWeight: 600
    lineHeight: 1.25
    letterSpacing: -0.02em
  heading:
    fontSize: 15px
    fontWeight: 600
    lineHeight: 1.35
  body:
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.5
  meta:
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.4
rounded:
  panel: 10px
  control: 8px
  input: 6px
  pill: 999px
spacing:
  unit: 4px
  topbar: 48px
  rail: 252px
  panel-pad: 16px
  grid-gap: 16px
motion:
  track: interactive-living
  preset: dashboard
  spring:
    stiffness: 380
    damping: 32
  spatial_continuity:
    view_transitions: true
    auto_flip_lists: true
    origin_morph_dialogs: true
  direct_manipulation:
    drag_spring: true
    magnetic_cta: "2px"
  atmosphere:
    specular_rim: true
    tactile_tilt_max_deg: 0
    scroll_progress: false
    data_pulse: true
    reactive_background: "Subtle surface tint shift reflecting monitoring/paused/elevated state with >=4.5:1 foreground contrast"
  reduced_motion: "Collapse springs, FLIP glides, and pulses into instant crisp state swaps while retaining full semantic color + text indicators."
components:
  topbar:
    height: "{spacing.topbar}"
    background: "{colors.light.surface}"
    border-bottom: "1px solid {colors.light.hairline}"
  panel:
    background: "{colors.light.surface}"
    border: "1px solid {colors.light.hairline}"
    radius: "{rounded.panel}"
    padding: "{spacing.panel-pad}"
  button-primary:
    background: "{colors.primary}"
    text: "{colors.on-primary}"
    radius: "{rounded.control}"
```

## Overview
- **Product**: **QuietLens（静察）** — 100% local, zero-outbound Windows software behavior monitor and reversible permission controller.
- **Business Kind & Opening Format**: `software` / Local Desktop Telemetry Utility. Opens directly into the live 3-zone monitoring workspace with zero marketing hero or splash screen.
- **Aesthetic Archetype**: **Precision Swiss Editorial × Clean Desktop Telemetry Utility**. Prioritizes calm, generous breathing room, exposed `1px` hairlines, restrained categorical visualization colors, and crystal-clear permission controls over noisy "hacker dashboard" clutter.

## Colors
- **Light Mode (Default)**:
  - **Alabaster Paper (`#F7F7F5`)** for the primary workspace canvas background.
  - **Mist Stone (`#F1F2F0`)** for the left application rail surface.
  - **Pure Ceramic (`#FFFFFF`)** for elevated data panels and top utility bar.
  - **Graphite Hairline (`#E4E5E7`)** for crisp `1px` structural borders and row dividers.
  - **Obsidian Ink (`#16181D`)** for primary titles, numerals, and active labels (`> 15:1` contrast on white).
  - **Slate Ink (`#575D6B`)** for secondary descriptions, metadata, and table labels (`> 6.2:1` contrast on white).
  - **Stone Muted (`#7D8492`)** for subtle timestamps, inactive icons, and captions.
  - **Cobalt Precision (`#1D5BFF`)** with tint `#EEF3FF` for active tabs, focus rings, and selected actions.
- **Dark Mode Parity** (system-aware + one-click toggle):
  - **Obsidian Slate (`#0E1014`)** canvas, **Deep Graphite (`#13161C`)** rail, **Carbon Panel (`#161920`)** elevated surfaces, `rgba(255,255,255,0.08)` hairlines, **Chalk White (`#F0F2F6`)** primary ink, **Cool Silver (`#9BA2B0`)** secondary ink, **Electric Cobalt (`#4C82FF`)** primary accent.
- **Semantic Status Tokens** (always paired with explicit text/icon — never color alone):
  - Normal / Active: **Alpine Emerald (`#14805A`)** / tint `#EAF7F1`.
  - Warning / Elevated / Sensitive Notice: **Burnished Amber (`#B86B0A`)** / tint `#FEF5E7`.
  - Blocked / High-Sensitivity Alert: **Signal Vermilion (`#C9342C`)** / tint `#FDECEC`.
- **Data Visualization Categorical Palette** (colorblind-safe, restrained hues for Treemap & Donut):
  - **Steel Slate (`#335C81`)**, **Teal Mineral (`#2B7A78`)**, **Muted Ochre (`#C2842D`)**, **Signal Vermilion (`#C9342C`)** (reserved strictly for sensitive paths or blocked outbound traffic), **Warm Pewter (`#8B93A1`)**.

## Typography
Strict **2-font lock** across the entire desktop app:
- **UI Sans**: `"Inter", "Noto Sans SC", "PingFang SC", "Microsoft YaHei UI", sans-serif` with `font-variant-numeric: tabular-nums` applied to all counts, percentages, bytes, PIDs, and timestamps.
- **Technical Mono** (strictly scoped to file/registry paths and `IP:Port` strings): `"JetBrains Mono", "Cascadia Mono", monospace`.
- **4-Step Dense Utility Scale** (strictly zero `< 13px` text anywhere above the fold):
  - Selected App Title: `20px / 600` (`letter-spacing: -0.02em`)
  - Panel Heading: `15px / 600`
  - Primary Body / Table Rows / Controls: `14px / 400–500`
  - Metadata / Axis / Short Paths: `13px / 400–500`

## Layout
A calm **3-zone compact desktop workspace** supporting `960×640` minimum up to `1440×900+` widescreen desktops (`>= 30%` breathing whitespace, equal outer padding, zero nested card-in-card cages):
1. **Top Utility Bar (`48px`, single-line)**:
   - Left: `QuietLens · 静察` wordmark + compact runtime mode status (`完整监控 · ETW` or `基础只读`).
   - Center: Segmented view switcher (`总览视图` | `读取位置` | `操作记录` | `外联 IP` | `权限控制`) with GPU FLIP pill indicator.
   - Right: Time window selector (`1小时` | `24小时` | `7天`), pause/resume capture icon button, Light/Dark theme switch, clear history/audit drawer trigger.
2. **Left App Rail (`252px`, collapsible on narrow screens)**:
   - Search input (`搜索软件或进程...`).
   - Pinned **`聚焦关注`** watchlist (high-priority apps, one-click unpin).
   - **`全部第三方软件`** passive list (auto-filtered OS core noise, subtle activity indicator and `已禁网` dual-encoded marker when restricted).
3. **Primary Stage (`1fr`, `16px–20px` padding)**:
   - **Selected App Header Strip**: App glyph, display name, `.exe` path (mono, truncated with full tooltip), PID, token elevation indicator (`标准权限` / `管理员`), right-aligned inline `关注置顶` button, `禁止联网` tactile switch, and `挂起进程` action.
   - **Unified Overview Mode (`总览视图`)** — asymmetric 2-row hairline-framed grid:
     - *Row 1 (`1.35fr : 1fr`)*: Left **高频读取位置（区块图 Treemap）** showing proportional rectangular access-count regions with direct inline path short-name, count, and % (sensitive paths highlighted with `Signal Vermilion #C9342C` border); Right **操作与外联分布（环形图 Donut）** with inline segmented toggle `按操作 / 按外联`, center `tabular-nums` event total, and clean direct labels.
     - *Row 2 (`1.15fr : 1fr`)*: Left **外联 IP 通信表** (`IP:Port`, local DNS domain, request count/bytes, per-IP tactile `屏蔽` switch); Right **权限盘点与一键禁用** (4 crisp rows: 出站联网权限, 开机自启 / 计划任务, Windows 隐私权限, 运行提权与进程控制).
   - **Separated Deep-Dive Modes** (`读取位置` / `操作记录` / `外联 IP` / `权限控制`): Expand each domain full-stage with filtering, search, **accessible data table fallback toggle** on charts, and the reversible rule ledger (`一键还原全部`).

## Elevation & Depth
Flat architectural layering relying on surface value stepping (`#F7F7F5` canvas → `#F1F2F0` rail → `#FFFFFF` panels) and razor-thin `1px solid #E4E5E7` hairlines. Avoid heavy drop shadows; reserve a subtle whisper shadow (`0 12px 32px rgba(22, 24, 29, 0.08)`) exclusively for modal/drawer overlays (e.g., Reversible Change Audit Drawer).

## Shapes
- Panels: `10px` radius (`1px` hairline border).
- Interactive buttons, segmented containers, and Treemap leaf blocks: `8px` radius (Treemap cells separated by `2px` crisp canvas gaps).
- Search & filter inputs: `6px` radius.
- Tactile permission switches & compact status indicators: `999px` pill radius.

## Motion & Micro-interaction
Default-ON **Living UI** (`living-ui` `dashboard` / `app` preset — zero static-brochure bans apply to interactive desktop utilities):
- **Spatial Continuity**: `LivingTabs` GPU FLIP active pill across the 5 view modes and `按操作 / 按外联` toggle; `runFlipLayout` Auto-FLIP smooth reflow when pinning/unpinning apps between `聚焦关注` and `全部第三方软件`; `livingTransition` (`startViewTransition`) between Unified Overview and Separated Deep-Dive views.
- **Direct Manipulation & RK4 Springs**: `TactileSwitch` stretch-spring pill controls for every firewall/startup/privacy toggle; `TactileButton` micro-compression on press; native `<dialog>` `LivingDrawer` spring slide-in for the reversible audit ledger & rule diff inspector.
- **Living Data Closure**: `NumberTicker` tabular odometer roll on Donut center total & top counters; subtle `1px` specular pointer rim on active interactive panels (`attachSpecularSurface`); GPU-composited `transform`/`opacity`/`clip-path` only (never `transition: all`).
- **Accessibility Fallback**: Honor `@media (prefers-reduced-motion: reduce)` by cleanly collapsing springs, FLIP glides, and pulses to immediate crisp transitions.

## Voice & Content Strategy
- **Concise, factual Simplified Chinese**: Labels name exact behaviors (`高频读取位置`, `外联 IP 通信`, `权限盘点与一键禁用`, `一键还原全部`).
- **Truthful Telemetry Labels**: Explicitly disclose monitoring state (`完整监控 · ETW` vs. `基础只读 · 未提权`), aggregation window (`近 24 小时`), and local-only DNS correlation caveats.
- **Zero Fluff**: No promotional taglines, no fake `"LIVE"` pulsing dots, no synthetic risk scores without observable evidence.

## Components
- **TopUtilityBar**: Single-line `48px` flex header with fixed `shrink-0` wordmark, centered `LivingTabs`, right utility controls.
- **AppRailItem**: Clean single-line height row (`48px`) showing app initial/icon, name, concise read/IP summary (`tabular-nums`), pin toggle on hover/focus, and `已禁网` semantic label when blocked.
- **TreemapPanel**: Declarative **D3 + semantic SVG** (`< 1,500` DOM nodes) squarified treemap with hover/keyboard focus path tooltip, click-to-filter drill-down, sensitive-directory Vermilion outline, and `表格视图` accessible toggle.
- **DonutPanel**: Declarative **SVG** Donut chart (`innerRadius ~64%`), direct percentage callouts, centered `NumberTicker` total, `按操作 / 按外联` segmented toggle, and accessible table toggle.
- **OutboundIpTable**: Compact horizontal-scroll-safe rows with mono `IP:Port`, local DNS hostname (or `未解析域名` muted fallback), count/volume, and per-IP reversible `屏蔽` switch.
- **PermissionControlList**: Strictly 4 transparent tactile rows representing V1 safe reversible controls (Network, Startup/Scheduled Tasks, Privacy ConsentStore, Token Elevation + Process Suspend/Terminate), each linking to exact original-state rollback.
- **ReversibleAuditDrawer**: Native `<dialog>` showing every QuietLens-authored rule/toggle with individual `还原` and global `一键还原全部`.

## Do's and Don'ts
- **Do**: Keep `>= 30%` open space, `1px` hairline structural rhythm, `tabular-nums` alignment on every numeric column, and color+text dual encoding on every blocked/sensitive status.
- **Do**: Preserve seamless Light/Dark parity and full keyboard accessibility (`Tab`, `Arrow` keys on tabs, `Enter`/`Space` on switches).
- **Do**: Provide an accessible tabular fallback for both the Treemap and Donut chart.
- **Don't**: Default to dark neon/cyberpunk aesthetics, purple/cyan glow gradients, or 3D glossy charts.
- **Don't**: Nest bordered cards inside bordered cards inside bordered cards (use whitespace and `1px` horizontal dividers inside panels).
- **Don't**: Use text smaller than `13px` anywhere above the fold, decorative eyebrow kickers, or fake `01`/`02` numbering prefixes.
- **Don't**: Hide permission restrictions behind silent toggles—always show active rule count and one-click restore path.
