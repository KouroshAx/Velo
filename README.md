# Velo `v0.0.2-alpha` (Tauri v2 + Rust Core)

A minimalist, whisper-quiet Windows V2Ray / Xray desktop client built in **Rust + Tauri v2 + React/Tailwind**, designed around leak-free **per-app split tunneling** (process-based rather than domain-based) and a calm mobile-inspired interface.

## Highlights (`0.0.2-alpha` — Option A Optimization + Feature Suite)
- **Whisper-Quiet Resource Footprint**:
  - Clicking `✕` **unloads WebView2 completely** (`WebView2 Manager` drops to `0 MB` in Task Manager) while keeping the Rust engine, Xray, Zeltun TUN, System Tray, and Global Hotkey running at ~`15–18 MB RAM`, `0% CPU`, `0% GPU`. Clicking the tray icon recreates the window instantaneously with full traffic chart history preserved.
  - While open, idle CPU & GPU stay near `0%` (removed continuous `box-shadow` GPU animation loops & nav `backdrop-filter`, paused redundant telemetry IPC/canvas redraws when idle or minimized).
- **Three Routing Modes**:
  - **System Proxy**: Native WinINET proxy (`InternetSetOptionW`) with automatic snapshot & restore, live Download/Upload speed graph (`ProxyMeter`), and zero-drop hot-swapping.
  - **Split Tunnel (Per-App TUN)**: Leak-free process-level (`*.exe` PID socket tracking) routing via Wintun / Zeltun (`Include` or `Exclude`), saved **Split-Tunnel Profiles** (*Default*, *Gaming*, *Work & Dev*, custom), real native Windows `.exe` icons, NRPT DNS isolation, IPv6 leak blocking, and QUIC blocking.
  - **System-Wide Tunnel**: Full Windows Layer-3 Wintun tunneling.
- **Core Reliability & Polish**:
  - **Real Proxy Delay ("URL Test") + Auto-Fastest + Auto-Failover** (`gstatic.com/generate_204` batch testing through Xray).
  - **Zero-Drop Server Hot-Swap** via `zeltun_set_socks` / `ProxyMeter` without tearing down Wintun or WinINET.
  - **Wi-Fi / Ethernet / Sleep-Wake Auto-Recovery** (`zeltun_update_physical_if`).
  - **Windows Job Object (`KILL_ON_JOB_CLOSE`)** preventing orphaned `xray.exe` processes + real `GetProcessMemoryInfo` RAM telemetry.
  - **Built-in "Check IP & Leak Test"**, **Clipboard Auto-Detect**, **Screen QR Code Scanner**, **Scheduled Subscription Auto-Refresh**, **Expiry Countdown Badges**, **Global Toggle Hotkey** (`Ctrl+Alt+V`), **Zero-UAC Background Helper**, **WireGuard & Hysteria2** support, **Custom Domain/IP Overrides**, and **GitHub Releases Update Checker**.
- **4 Curated Themes** (`Settings → Appearance`): **Emerald Obsidian**, **Midnight Cobalt**, **Amethyst OLED**, and **Arctic Mist** (Light), plus Compact (`440px`) and Wide (`780px`) layouts.

## Release Artifacts
- **Single-File Installer**: `release\Velo-0.0.2-alpha-Setup-x64.exe`
- **Portable ZIP**: `release\Velo-0.0.2-alpha-win-x64.zip`
- **Portable Folder**: `release\Velo-0.0.2-alpha\` (`velo.exe`, `xray.exe`, `zeltun.dll`, `wintun.dll`)
