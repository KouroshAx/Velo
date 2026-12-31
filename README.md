<div align="center">

<img src="assets/128x128.png" width="96" alt="Velo logo">

# Velo

**A minimalist, whisper-quiet Windows V2Ray / Xray client — Rust core with leak-free per-app split tunneling.**

[![Version](https://img.shields.io/badge/version-v0.0.10--alpha-10b981?style=flat-square)](#whats-new-in-0010-alpha)
[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%2F%2011-3787e5?style=flat-square)](#getting-started)
[![Built with Rust & Tauri](https://img.shields.io/badge/built%20with-Rust%20%2B%20Tauri%20v2-dea584?style=flat-square)](#build-from-source)
[![Core](https://img.shields.io/badge/core-Xray--core-a855f7?style=flat-square)](#single-configs--subscriptions)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-48c6a9?style=flat-square)](LICENSE)

[**Getting Started**](#getting-started) · [**Overview**](#about-velo) · [**Features**](#core-features) · [**Single Configs**](#single-configs--subscriptions) · [**What's new**](#whats-new-in-0010-alpha) · [**Build from source**](#build-from-source)

</div>

<p align="center">
  <img src="docs/images/home.png" alt="Velo Home screen in Emerald Obsidian theme">
</p>

## About Velo

Velo is a calm, lightweight Windows desktop client for **V2Ray / Xray** built with **Rust + Tauri v2 + React/Tailwind**. Instead of bloating your taskbar or burning idle RAM like heavy Electron clients, Velo unloads **WebView2 completely** whenever you close the window to the tray — keeping the Rust engine, Xray-core, split-tunneling driver, and global hotkey running silently at ~`15–18 MB RAM` and near `0%` idle CPU/GPU.

Everything you need for daily circumvention and routing lives in one focused window: **System Proxy**, leak-free **process-based Split Tunneling** (`*.exe` PID tracking, not fragile domain lists), and **System-Wide Wintun** tunneling, alongside first-class **Single Config** import for every major V2Ray/Xray format, multi-subscription management, real HTTP delay testing, IP leak verification, and four curated themes.

> [!CAUTION]
> **Security warning — never run PowerShell commands from strangers:** Automated malware bots on GitHub regularly reply to issues and pull requests pretending to be developers with fake PowerShell "installers" or "fixes". **Velo has no PowerShell installer or setup script.** Only trust official downloads from the repository owner.

---

## Getting Started

1. Download **`Velo-*-Setup-x64.exe`** (Windows installer) or **`Velo-*-win-x64.zip`** (portable bundle) from Releases, or [build from source](#build-from-source).
2. *(Optional)* Verify your download against **`SHA256SUMS.txt`** when available:
   ```powershell
   Get-FileHash -Algorithm SHA256 -LiteralPath '.\Velo-0.0.10-alpha-Setup-x64.exe'
   ```
3. Launch Velo, open **Servers**, and add either a **Subscription URL** (`+ Sub`) or a **Single Config** (`Config`) — paste any share link, raw Xray/Sing-box JSON, WireGuard `.conf`, or build one manually.
4. Pick your routing mode on **Home** (**Proxy**, **Split**, or **Global**) and click the power button.

> [!NOTE]
> **Admin privileges:** **System Proxy** mode works with standard user permissions. **Split Tunnel** and **System-Wide Tunnel** modes require Administrator elevation (or enabling Velo's optional zero-UAC background helper in **Settings**) to load WinDivert / Wintun.

---

## Core Features

### Three Leak-Free Routing Modes

| Mode | Engine | Best For |
| --- | --- | --- |
| **System Proxy** | WinINET (`InternetSetOptionW`) + `ProxyMeter` | Browsers & proxy-aware apps without Admin elevation |
| **Split Tunnel** | WinDivert / Zeltun (`*.exe` PID socket tracking) | Routing only selected apps (**Include**) or bypassing specific apps (**Exclude**) |
| **Global Tunnel** | Full Layer-3 Wintun / Zeltun | Routing all Windows TCP/UDP traffic through the tunnel |

- **Process-level split tunneling:** Route or bypass apps by executable (`discord.exe`, `chrome.exe`, `Code.exe`, etc.) with real native Windows `.exe` icons and saved **Split-Tunnel Profiles** (*Default*, *Gaming*, *Work & Dev*, or custom).
- **Hardened against leaks:** NRPT DNS isolation, IPv6 leak blocking, QUIC/UDP-443 blocking, automatic LAN bypass, and Windows Job Object (`KILL_ON_JOB_CLOSE`) cleanup so `xray.exe` is never orphaned.
- **Zero-drop server hot-swap:** Switch servers live without tearing down Wintun, WinDivert, or WinINET.
- **Sleep / network auto-recovery:** Automatically updates physical interface routing after Wi-Fi/Ethernet switches or wake from sleep.

---

### Single Configs & Subscriptions

Velo treats single configs as first-class citizens alongside multi-subscription groups. Click **`Config`** in **Servers** to open the 3-tab importer (**Paste Any**, **Manual**, or **Import File**), or edit, copy, and delete any individual node directly from its card.

<p align="center">
  <img src="docs/images/themes.png" alt="Velo four built-in themes: Emerald Obsidian, Midnight Cobalt, Amethyst OLED, and Arctic Mist">
</p>

<table>
  <tr>
    <td width="50%" align="center"><img src="docs/images/home.png" alt="Velo Home screen"><br><sub><b>Home & Live Telemetry</b> — one-click connect, Proxy / Split / Global routing switcher, and real-time download/upload speed chart</sub></td>
    <td width="50%" align="center"><img src="docs/images/settings.png" alt="Velo Settings screen in Amethyst OLED theme"><br><sub><b>Hardened Settings</b> — NDIS/WinDivert Safe Split, Strict Leak Guard, LAN bypass, auto-refresh, and global hotkey</sub></td>
  </tr>
</table>

**Supported formats:**
- **Share URIs:** `vless://` (Reality, XHTTP, gRPC, HTTPUpgrade, H2, mKCP, TCP HTTP), `vmess://` (classic V2RayN Base64 JSON & URL), `trojan://`, `ss://` (classic, SIP002, SS-2022), `wireguard://` / `wg://`, `hysteria2://` / `hy2://`, `socks://` / `socks5://`, `http-proxy://`, and `tuic://`.
- **Structured configs:** Full **Xray / V2Ray JSON** (preserving custom `sockopt`, TLS `fragment`, and `dialerProxy` companion outbounds verbatim), **Sing-box JSON** (full config or single outbound), **WireGuard `.conf`** INI files, and Base64-encoded payloads.
- **Live format detection:** Auto-detects what you paste or copy into your clipboard (links, JSON, `.conf`, or subscription URLs) and includes a built-in **Screen QR Code Scanner**.
- **Real Proxy Delay & Auto-Fastest:** Batch HTTP `generate_204` delay testing through Xray, optional Auto-Failover, scheduled subscription auto-refresh, and quota / expiry countdown badges.

---

### Whisper-Quiet Footprint & Everyday Workflow

- **True WebView2 unload on close:** Clicking `✕` destroys the WebView2 process completely while keeping the VPN, tray icon, and global hotkey alive. Reopening from the tray restores the window instantly with full traffic graph history preserved.
- **Built-in IP & Leak Test:** Check your VPN exit IP, country, ISP, direct IP, and IPv6 leak status right from **Home**.
- **Custom routing overrides:** Add Force-Proxy or Force-Direct domains, CIDRs, or `geoip:` rules in **Settings → Advanced**.
- **Global toggle hotkey:** Connect/disconnect from anywhere with `Ctrl+Alt+V` (customizable).
- **Compact & Wide layouts:** Switch between the sleek `440px` vertical window and a `780px` desktop layout anytime.

| Action | Default | Where |
| --- | --- | --- |
| Toggle VPN connection | `Ctrl+Alt+V` | Global hotkey (customizable in **Settings**) |
| Unload UI to tray | Click `✕` | Keeps Rust core & VPN alive with `0 MB` WebView2 RAM |
| Restore UI from tray | Click tray icon | Restores window with preserved speed graph history |
| Quit completely | Tray → **Quit** | Stops Xray, restores WinINET/NRPT, and exits |

---

## What's New in `0.0.10-alpha`

- **First-class Single Config support:** Added the **`Config`** button with **Paste Any** (live format detection), **Manual Builder** (`VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `WireGuard`, `Hysteria2`, `SOCKS5`, `HTTP`), and **Import File** (`.json`, `.conf`, `.txt`).
- **Full Xray & Sing-box JSON parser:** Preserves raw Xray outbounds including `fragment` and `dialerProxy` companion outbounds for both live connections and URL delay tests.
- **Per-node Edit, Copy & Delete:** Edit any single config in place (with zero-drop hot-swap if active), copy its share URI or raw JSON, or remove it cleanly.
- **Expanded clipboard auto-detection:** Recognizes `socks://`, `socks5://`, Xray/Sing-box JSON, and WireGuard `.conf` automatically.
- **Version sync:** Aligned version metadata across `package.json`, `Cargo.toml`, `tauri.conf.json`, NSIS installer, in-app UI, and HTTP user-agent to `0.0.10-alpha`.

---

## Build from Source

Requires **[Node.js](https://nodejs.org) 18+**, **[Rust](https://rustup.rs)** (MSVC toolchain on Windows), and **Visual Studio C++ Build Tools**.

```powershell
# 1. Install frontend dependencies
npm install

# 2. Place runtime binaries inside bin/ and src-tauri/bin/
#    xray.exe, WinDivert.dll, WinDivert64.sys, zeltun.dll, wintun.dll

# 3. Run in development mode
npm run tauri dev

# 4. Build the release binary
npm run tauri build -- --no-bundle
```

<details>
<summary><b>Packaging the NSIS installer & running parser tests</b></summary>

With **[NSIS](https://nsis.sourceforge.io/)** installed (`makensis` on `PATH`):

```powershell
# Copy built velo.exe + runtime binaries into release\Velo-0.0.10-alpha\
makensis installer\velo.nsi
```

Outputs `release\Velo-0.0.10-alpha-Setup-x64.exe` (solid LZMA compressed).

**Run unit tests (universal V2Ray/Xray parser):**

```powershell
cargo test --manifest-path src-tauri\Cargo.toml --lib parser::tests
```

</details>

---

## Feedback, Disclaimer & License

- **Bug reports & feature requests:** Open an issue with your Windows version, routing mode (**Proxy** / **Split** / **Global**), and relevant sanitized lines from Velo's logs (`Settings`).
- **Disclaimer:** Velo is a general-purpose desktop client for Xray-core. You are responsible for ensuring your server configurations and usage comply with applicable laws and service terms. All server names, latencies, and speed graphs shown in screenshots are illustrative UI previews.
- **License:** [GNU General Public License v3.0](LICENSE) (`GPL-3.0`).
- **Third-party components:** Built on top of **Xray-core** (MPL-2.0), **WinDivert** (LGPLv3 / GPLv2), **Wintun** (GPLv2), and **Zeltun**. Third-party binaries are not committed to Git history.
