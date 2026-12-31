# Velo `v0.0.10-alpha` (Tauri v2 + Rust Core)

A minimalist, whisper-quiet Windows V2Ray / Xray desktop client built in **Rust + Tauri v2 + React/Tailwind**, designed around leak-free **per-app split tunneling** (process-based rather than domain-based) and a calm mobile-inspired interface.

## Highlights (`0.0.10-alpha`)
- **Single Config & Subscription Support**:
  - **All Share URI Formats**: `vless://` (Reality, XHTTP, gRPC, HTTPUpgrade, H2, mKCP, TCP HTTP), `vmess://` (Base64 JSON & URL), `trojan://`, `ss://` (classic, SIP002, SS-2022), `wireguard://` / `wg://`, `hysteria2://` / `hy2://`, `socks://` / `socks5://`, `http-proxy://`, and `tuic://`.
  - **Raw JSON & Config Files**: Import full Xray / V2Ray JSON (preserving `fragment` & `dialerProxy` companion outbounds), Sing-box JSON, WireGuard `.conf`, or Base64 payloads via **Paste Any**, **File Import** (`.json`, `.conf`, `.txt`), or the built-in **Manual Builder** — plus per-node Edit, Copy, and Delete.
- **Whisper-Quiet Resource Footprint**:
  - Clicking `✕` **unloads WebView2 completely** while keeping the Rust engine, Xray, Zeltun TUN / WinDivert, System Tray, and Global Hotkey running at ~`15–18 MB RAM`, `0% CPU`, `0% GPU`. Clicking the tray icon recreates the window instantaneously with full traffic chart history preserved.
- **Three Routing Modes**:
  - **System Proxy**: Native WinINET proxy (`InternetSetOptionW`) with automatic snapshot & restore, live Download/Upload speed graph (`ProxyMeter`), and zero-drop hot-swapping.
  - **Split Tunnel (Per-App TUN)**: Leak-free process-level (`*.exe` PID socket tracking) routing via WinDivert / Zeltun (`Include` or `Exclude`), saved **Split-Tunnel Profiles**, real native Windows `.exe` icons, NRPT DNS isolation, IPv6 leak blocking, and QUIC blocking.
  - **System-Wide Tunnel**: Full Windows Layer-3 Wintun tunneling.
- **Core Reliability & Polish**:
  - **Real Proxy Delay ("URL Test") + Auto-Fastest + Auto-Failover** (`gstatic.com/generate_204` batch testing through Xray).
  - **Zero-Drop Server Hot-Swap** without tearing down Wintun or WinINET.
  - **Wi-Fi / Ethernet / Sleep-Wake Auto-Recovery**.
  - **Windows Job Object (`KILL_ON_JOB_CLOSE`)** preventing orphaned `xray.exe` processes + real `GetProcessMemoryInfo` RAM telemetry.
  - **Built-in "Check IP & Leak Test"**, **Clipboard Auto-Detect**, **Screen QR Code Scanner**, **Scheduled Subscription Auto-Refresh**, **Expiry Countdown Badges**, **Global Toggle Hotkey** (`Ctrl+Alt+V`), **Zero-UAC Background Helper**, **Custom Domain/IP Overrides**, and **GitHub Releases Update Checker**.
- **4 Curated Themes** (`Settings → Appearance`): **Emerald Obsidian**, **Midnight Cobalt**, **Amethyst OLED**, and **Arctic Mist** (Light), plus Compact (`440px`) and Wide (`780px`) layouts.

## Release Artifacts
- **Single-File Installer**: `release\Velo-0.0.10-alpha-Setup-x64.exe`
- **Portable ZIP**: `release\Velo-0.0.10-alpha-win-x64.zip`
- **Portable Folder**: `release\Velo-0.0.10-alpha\` (`velo.exe`, `xray.exe`, `WinDivert.dll`, `WinDivert64.sys`, `zeltun.dll`, `wintun.dll`)
