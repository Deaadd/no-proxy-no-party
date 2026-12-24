# Proxy Manager GUI QA

## Scope
Production frontend is local HTML, CSS and JavaScript with Tauri v2 IPC only. There is no browser mock fallback, remote imagery/script, analytics or browser credential persistence. The debug fixture is isolated from live Windows proxy/firewall, actual apps, shortcuts and profile. Synthetic browser IPC runs only via the test harness.

## Reproduction
From the project directory, with existing Python/Playwright on the owner computer:
`python -B tests\ui_smoke.py`

This test creates a short-lived loopback HTTP server, runs headless Chrome with a new isolated context, injects a synthetic Tauri bridge only for the test, aborts non-loopback page requests, and shuts the server/browser down. Screenshots are in `tests/ui-evidence`, with viewport/DPR measurements in `results.json`.

Native test is intentionally separate and requires the exact confirmed debug executable containing `--fixture-ui`:
`python -B tests\native_ui_smoke.py <debug-EXE>`
It must never be run against the release build. It verifies fixture state before invoking any operation, scopes local profile and WebView2 storage, and captures only the owned HWND/client. Do not change global Windows display/proxy settings for QA.

## Browser smoke results
PASS: OFF/ON/error, save/test/connect/disconnect and explicit Exit; separate Chrome availability; three launch and three shortcut actions; explicit protection confirm/cancel (including persistent firewall consequence); masked/new/saved/cleared password and no changed-identity credential reuse; HTTP/SOCKS5/full URL, explicit port 80, host:port and IPv6 local paste; invalid input, no automatic save/launch, bridge loss fail-closed, unsaved text preserved. No JS page errors.

560×640 logical viewport at DPR 1/1.25/1.5: all main controls and Exit fit (Exit bottom ~613 px), no horizontal scroll. 440×510, 360×640, 320×568, 280×320 reflow: no horizontal overflow; vertical scroll preserved, focus scrolls Exit into view. Light and dark themes, forced colors and reduced motion emulated. Keyboard focus and Escape in modal checked. Native system scaling is not inferred solely from these browser tests. No certification of complete WCAG conformance.

Text contrast (sRGB tokens): light muted on background 4.67:1; white on primary 5.79:1; light interactive border on background 3.38:1; dark primary text on accent 6.80:1; dark border on field 3.74:1. State has explicit ON/OFF/error text and announced status, not color alone.
## 1.0.1 improvements and isolated acceptance

The selected “party pass” icon was approved after reviewing 4 generic and 4 humorous concepts, each at 16/24/32/48 px on light and dark backgrounds. Three display-only app row images are verified original EXE icon resources, 32×32 RGBA; no shortcuts or installed apps were changed. The actual Windows caption is kept intact.

The 1.0.1 browser fixture exercises the settings gear, appearance choice (only the validated `no-proxy-no-party.theme` enum in WebView storage), system theme follow and persistence, precise error help including offline fallback, read-only legacy migration preflight/blockers, local last-50 check history and explicit clear with no raw proxy/credential data, app discovery/version/protection details, comparison latency/speed/name sorting and explicit cancel, startup opt-in and tray/window mode, native-X close prompt logic and remembered choice (browser-simulated), no main Exit button, and all prior proxy/profile/diagnostic/launch/import/export flows.

New CSS uses short 140–200ms control feedback and semantic state changes, compact pulse only during actual loading, dialog entrance/exit on modern Chromium (fallback entrance on older engines), reduced-motion and forced-colors instant state. Theme foreground/background changes are atomic with motion suppressed during flip. Browser smoke validates motion properties/active animations in both normal and reduced-motion/forced-colors modes. No network calls from the frontend besides loopback fixture server; no real proxy, Windows registry/firewall, installed apps or actual shortcuts were operated.

Latest screenshots are in `tests/ui-evidence`; browser mock screenshots are not native windows. The separate `native_ui_smoke.py` requires a confirmed debug-only build with `--fixture-ui`, captures only exact owned HWND, and checks actual X/cancel/tray-vs-exit/resize and IPC. Do not run these operations against release/live user configuration.

### Final native acceptance (1.0.1)

Confirmed debug fixture build 2026-12-24 02:56:01 local time, `--fixture-ui`, second run PASS exit 0, no page errors. Actual HWND at DPI 96, WebView client 560×720 and resized 440×510, DWM visible frame captured; all controls remained reachable. Verified first actual WM_CLOSE prompt, Escape cancel preserving ON/unset, second X choosing tray hiding only fixture HWND and preserving ON, restoring only that HWND, settings reset to Ask, subsequent X choosing full exit with process code 0. Shell tray menu itself was not clicked, to avoid touching other user tray icons. Verified real fixture IPC for contextual help, invalid proxy, save/test, profiles/compare/export/import, startup mode toggle, WebView theme reload, protection, IP info/speed, history/details, all three launch/shortcut actions. Theme content follows selected preference while Windows frame follows OS. All tests used synthetic in-memory data. Actual native screenshots `native-off-frame.png`, `native-dark-frame.png`, `native-settings-frame.png`, `native-close-choice-frame.png`; `native-results.json` records bounds and PASS. First run's Playwright wait predicate was corrected to work with strict CSP; application security policy remained unchanged.
