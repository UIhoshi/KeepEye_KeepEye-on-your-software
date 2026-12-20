# KeepEye — KeepEye on your software

[English](../../README.md) | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md) | **한국어** | [Deutsch](README.de.md) | [Français](README.fr.md) | [Español](README.es.md)

미니멀하고 **100% 로컬에서 동작**하며 외부 통신이 전혀 없는 Windows용 소프트웨어 동작 모니터 및 안전한 가역 권한 제어 도구입니다.

---

## 미리보기

![KeepEye 미리보기](../screenshot-overview.jpg)

---

## v0.2.0 새로운 기능

- **밀리초 단위 권한 호출 기록 및 개별 조회** — ETW `EventHeader.TimeStamp`와 12개 Windows `ConsentStore` 개인정보 권한(UWP 패키지 앱 포함)의 밀리초 `FILETIME`을 기록하고, 중복 제거 `permission_invocations` 테이블과 필터/검색 가능한 이벤트 표 및 네이티브 `<dialog>` 상세 뷰어를 제공합니다.
- **양방향 전체 스위트 방화벽 차단 및 기존 TCP 즉시 종료** — 설치 루트, 실행 PID, 관련 서비스에서 모든 구성 요소 `.exe`(Lark/Feishu 포함)를 자동 확장하여 `dir=out` + `dir=in` 규칙(`profile=any`/`interfacetype=any`/`protocol=any`)을 적용하고, `SetTcpEntry`(`MIB_TCP_STATE_DELETE_TCB`)로 기존 TCP 연결을 즉시 끊으며 방화벽/NIC/프록시 진단 경고를 표시합니다.
- **앱별 영역 이탈 접근 탐지 및 허용 목록** — 앱별 기본 홈 영역(`derive_auto_allowed_roots`)을 자동 추론해 `cross_app_data_access`, `user_personal_area_access`, `out_of_scope_drive_access`를 탐지하고 사용자 정의 허용 디렉터리(`app_allowed_scopes`)를 지원합니다.
- **WebView2 외부 통신 차단 강화 및 안전 종료 가드** — `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS`로 Chromium 백그라운드 통신·텔레메트리·SmartScreen·외부 DNS 해석을 차단하며(`keepeye.exe` 및 `NetworkService` 외부 연결 0), `frontend_ready` 핸드셰이크로 UI 미로드 시에도 창이 정상 종료되도록 보완했습니다.

---

## 주요 기능

- **100% 오프라인 및 외부 통신 제로** — 원격 측정(텔레메트리), 클라우드 호출, 자동 업데이트가 전혀 없습니다. 엄격한 Tauri CSP(`connect-src 'self' ipc: http://ipc.localhost`)가 적용되며 모든 데이터는 로컬 `%LOCALAPPDATA%\KeepEye\keepeye.db`(7일 롤링 SQLite WAL)에만 저장됩니다.
- **3단계 소프트웨어 스위트 그룹화** — 알려진 스위트 규칙, PE `ProductName`, 설치 루트 폴더, 부모-자식 프로세스 상속을 이용해 다중 프로세스(예: `WeChat.exe`, `WeChatAppEx.exe`, `WeChatOCR.exe`, 브라우저 보조 프로세스 및 플러그인)를 하나의 항목으로 자동 통합합니다.
- **단계별 권한 모드**
  - **기본 모드(일반 권한)**: 별도 권한 없이 즉시 작동하며, 로드된 모듈 폴더 조회, 실시간/기준선 I/O 카운터, 활성 TCP IPv4/IPv6 아웃바운드 연결, 오프라인 로컬 DNS 캐시 해석(CNAME 체인 포함), `HKCU` 시작 프로그램, Windows 개인정보 `ConsentStore`, 관련 서비스/드라이버 감사를 제공합니다.
  - **관리자 ETW 모드(원클릭 권한 상승)**: Windows TDH 속성 파싱 기반 실시간 ETW 모니터링(`Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `Kernel-Process`, `DNS-Client`)과 Windows 방화벽 및 시스템 수준 가역 권한 제어를 활성화합니다.
- **경계 이탈 이상 감지** — 10개의 저빈도·영역 이탈 규칙(`installed_apps_scan`, `hardware_fingerprint`, `browser_data_access`, `credential_access`, `startup_registry_write`, `recon_child_process`, `telemetry_domain`, `cross_app_data_access`, `user_personal_area_access`, `out_of_scope_drive_access`)과 앱별 허용 목록으로 의심 접근을 탐지합니다.
- **안전하고 완전히 되돌릴 수 있는 권한 제어**
  - 소프트웨어 스위트별·개별 IP별 양방향(`in` + `out`) Windows 방화벽 차단(`KeepEye_*` 규칙, 기존 TCP 즉시 종료 및 NIC/프록시 경고 포함)
  - 시작 프로그램 레지스트리, 시작 폴더(자동 백업), 작업 스케줄러 비활성화 및 복원
  - Windows 개인정보 `ConsentStore` 토글 및 허용 목록 기반 `ms-settings:privacy-*` 바로가기
  - 프로세스 토큰 권한 감사 및 일시 중단 / 재개 / 종료(핵심 시스템 프로세스 보호)
  - 내장 가역 감사 원장 및 **원클릭 전체 복원**
- **미니멀 라이트/다크 UI 및 8개 언어 지원** — 대화형 SVG 트리맵(표 보기 전환 포함), SVG 도넛 차트, 반응형 아웃바운드 IP 표, 시스템 트레이 연동, 닫기 동작 설정(묻기 / 트레이로 최소화 / 종료), 상단 바 언어 전환(시스템 언어 자동 감지 및 미지원 시 영어 기본값, `en`, `zh-CN`, `zh-TW`, `ja`, `ko`, `de`, `fr`, `es`)을 지원합니다.

---

## 단일 EXE 포터블 사용

Windows 10/11에서는 단일 `keepeye.exe`(약 4.7 MB) 파일만 복사해 바로 실행할 수 있으며 Node.js, Rust, SQLite 등 추가 런타임 설치가 필요하지 않습니다.

- **WebView2**: Windows에 내장된 Microsoft Edge WebView2 Runtime을 재사용합니다(Windows 11 및 대부분의 Windows 10 기본 포함).
- **독립적인 데이터 저장**: 기록과 설정은 `%LOCALAPPDATA%\KeepEye\keepeye.db`에 별도 저장되므로 `keepeye.exe`를 이동해도 데이터가 유지됩니다.
- **SmartScreen 안내**: 코드 서명 인증서가 없으므로 다른 PC에서 처음 실행할 때 Windows SmartScreen 안내가 표시될 수 있습니다(*추가 정보 → 실행*).

---

## 보안 및 안전성 보장

- **커널 Minifilter 드라이버 미사용**(BSOD 위험 없음)
- **파괴적인 NTFS 디렉터리 ACL 수정 없음**
- **KeepEye 자체의 외부 네트워크 요청 제로**
- **핵심 Windows 시스템 프로세스 보호**(일시 중단 및 종료 차단)
- **원활한 하위 호환성**: 최초 실행 시 기존 `%LOCALAPPDATA%\QuietLens\quietlens.db`를 자동 마이그레이션하며, 이전 `QuietLens_*` 및 신규 `KeepEye_*` 방화벽 규칙을 모두 복원할 수 있습니다.

---

## 기술 스택

- **데스크톱 셸 및 백엔드**: [Tauri v2](https://v2.tauri.app/) + Rust (`windows`, `rusqlite` 내장 WAL, `chrono`, `sha2`, `serde`)
- **프런트엔드**: React 19 + TypeScript + Vite + Lucide Icons + 네이티브 CSS `light-dark()` 테마

---

## 개발 및 빌드

### 사전 요구 사항 (Windows x64)
- Rust 툴체인(`rustc` / `cargo` 1.80+) 및 MSVC Build Tools
- Node.js 20+ 및 npm
- Microsoft Edge WebView2 Runtime (Windows 10/11 내장)

### 명령어

```powershell
# 프런트엔드 의존성 설치
npm install

# Rust 단위 테스트 실행
cd src-tauri
cargo test
cd ..

# 타입 검사 및 프런트엔드 빌드
npm run build

# 독립 실행형 릴리스 바이너리 빌드 (src-tauri/target/release/keepeye.exe)
npx tauri build --no-bundle
```

---

## 라이선스

MIT © 2026 UIhoshi — 자세한 내용은 [LICENSE](../../LICENSE)를 참조하세요.
