use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub const APP_VERSION: &str = "0.0.10-alpha";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpLeakReport {
    pub vpn_ip: String,
    pub vpn_country: String,
    pub vpn_isp: String,
    pub direct_ip: String,
    pub direct_country: String,
    pub ipv6_leaked: bool,
    pub verdict: String,
    pub is_clean: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipboardSuggestion {
    pub raw_text: String,
    pub is_subscription_url: bool,
    pub label: String,
}

#[derive(Deserialize)]
struct IpWhoResp {
    ip: Option<String>,
    country: Option<String>,
    country_code: Option<String>,
    connection: Option<IpWhoConn>,
}

#[derive(Deserialize)]
struct IpWhoConn {
    isp: Option<String>,
}

#[derive(Deserialize)]
struct IpInfoResp {
    ip: Option<String>,
    country: Option<String>,
    org: Option<String>,
}

async fn fetch_ip_info(client: &reqwest::Client) -> Option<(String, String, String)> {
    if let Ok(resp) = client.get("https://ipwho.is/").send().await {
        if let Ok(data) = resp.json::<IpWhoResp>().await {
            if let Some(ip) = data.ip {
                let country = match (data.country_code, data.country) {
                    (Some(cc), Some(c)) => format!("{cc} · {c}"),
                    (None, Some(c)) => c,
                    (Some(cc), None) => cc,
                    _ => "Unknown".into(),
                };
                let isp = data
                    .connection
                    .and_then(|c| c.isp)
                    .unwrap_or_else(|| "—".into());
                return Some((ip, country, isp));
            }
        }
    }
    if let Ok(resp) = client.get("https://ipinfo.io/json").send().await {
        if let Ok(data) = resp.json::<IpInfoResp>().await {
            if let Some(ip) = data.ip {
                return Some((
                    ip,
                    data.country.unwrap_or_else(|| "Unknown".into()),
                    data.org.unwrap_or_else(|| "—".into()),
                ));
            }
        }
    }
    None
}

pub async fn run_ip_leak_test(active_socks_port: Option<u16>, nrpt_enabled: bool) -> IpLeakReport {
    let direct_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(6))
        .build()
        .unwrap_or_default();

    let vpn_fut = async {
        if let Some(port) = active_socks_port {
            if let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}")) {
                if let Ok(client) = reqwest::Client::builder()
                    .proxy(proxy)
                    .timeout(Duration::from_secs(7))
                    .build()
                {
                    return fetch_ip_info(&client).await;
                }
            }
        }
        None
    };

    let direct_fut = fetch_ip_info(&direct_client);

    let ipv6_fut = async {
        let c = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build();
        if let Ok(client) = c {
            if let Ok(r) = client.get("https://api6.ipify.org").send().await {
                if r.status().is_success() {
                    if let Ok(txt) = r.text().await {
                        return txt.contains(':');
                    }
                }
            }
        }
        false
    };

    let (vpn_res, direct_res, ipv6_leaked) = tokio::join!(vpn_fut, direct_fut, ipv6_fut);

    let (vpn_ip, vpn_country, vpn_isp) = vpn_res.unwrap_or_else(|| {
        (
            if active_socks_port.is_some() {
                "Unreachable".into()
            } else {
                "Not Connected".into()
            },
            "—".into(),
            "—".into(),
        )
    });
    let (direct_ip, direct_country, _) =
        direct_res.unwrap_or_else(|| ("Unavailable".into(), "—".into(), "—".into()));

    let (is_clean, verdict) = if active_socks_port.is_none() {
        (false, "Connect Velo to verify VPN exit IP".to_string())
    } else if vpn_ip == "Unreachable" {
        (
            false,
            "Proxy unreachable — check server or switch node".to_string(),
        )
    } else if ipv6_leaked {
        (
            false,
            "Warning: IPv6 responded directly (enable Block IPv6)".to_string(),
        )
    } else if vpn_ip != direct_ip {
        let dns_note = if nrpt_enabled {
            " · NRPT DNS Isolated"
        } else {
            ""
        };
        (
            true,
            format!("Protected — Exit IP differs from ISP{dns_note}"),
        )
    } else {
        (
            true,
            "Tunnel Active (same exit IP or full-TUN direct match)".to_string(),
        )
    };

    IpLeakReport {
        vpn_ip,
        vpn_country,
        vpn_isp,
        direct_ip,
        direct_country,
        ipv6_leaked,
        verdict,
        is_clean,
    }
}

#[cfg(windows)]
pub fn read_clipboard_text() -> Option<String> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard};
    use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};

    const CF_UNICODETEXT: u32 = 13;

    unsafe {
        if OpenClipboard(None).is_err() {
            return None;
        }
        let result = (|| -> Option<String> {
            let handle = GetClipboardData(CF_UNICODETEXT).ok()?;
            let ptr = GlobalLock(HGLOBAL(handle.0)) as *const u16;
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < 131_072 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(HGLOBAL(handle.0));
            Some(text)
        })();
        let _ = CloseClipboard();
        result
    }
}

#[cfg(not(windows))]
pub fn read_clipboard_text() -> Option<String> {
    None
}

#[cfg(windows)]
pub fn write_clipboard_text(text: &str) -> Result<()> {
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    const CF_UNICODETEXT: u32 = 13;

    let wide: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let byte_len = wide.len() * std::mem::size_of::<u16>();

    unsafe {
        if OpenClipboard(None).is_err() {
            return Err(anyhow!("Could not open Windows clipboard"));
        }
        let res = (|| -> Result<()> {
            EmptyClipboard().map_err(|e| anyhow!("EmptyClipboard failed: {e}"))?;
            let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, byte_len)
                .map_err(|e| anyhow!("GlobalAlloc failed: {e}"))?;
            let ptr = GlobalLock(hmem) as *mut u16;
            if ptr.is_null() {
                let _ = GlobalFree(hmem);
                return Err(anyhow!("GlobalLock failed"));
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), ptr, wide.len());
            let _ = GlobalUnlock(hmem);
            if SetClipboardData(CF_UNICODETEXT, HANDLE(hmem.0)).is_err() {
                let _ = GlobalFree(hmem);
                return Err(anyhow!("SetClipboardData failed"));
            }
            Ok(())
        })();
        let _ = CloseClipboard();
        res
    }
}

#[cfg(not(windows))]
pub fn write_clipboard_text(_text: &str) -> Result<()> {
    Err(anyhow!("Native clipboard write is Windows-only"))
}

pub fn has_supported_scheme(text: &str) -> bool {
    let lower = text.to_lowercase();
    lower.contains("vless://")
        || lower.contains("vmess://")
        || lower.contains("trojan://")
        || lower.contains("ss://")
        || lower.contains("wireguard://")
        || lower.contains("wg://")
        || lower.contains("hysteria2://")
        || lower.contains("hy2://")
        || lower.contains("socks://")
        || lower.contains("socks5://")
        || lower.contains("http-proxy://")
        || lower.contains("tuic://")
}

pub fn detect_clipboard_import() -> Option<ClipboardSuggestion> {
    let text = read_clipboard_text()?;
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.len() > 131_072 {
        return None;
    }
    if has_supported_scheme(trimmed) {
        let count = trimmed
            .lines()
            .filter(|l| has_supported_scheme(l.trim()))
            .count()
            .max(1);
        let label = if count == 1 {
            "Detected 1 VPN config link in clipboard".to_string()
        } else {
            format!("Detected {count} VPN config links in clipboard")
        };
        return Some(ClipboardSuggestion {
            raw_text: trimmed.to_string(),
            is_subscription_url: false,
            label,
        });
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && (trimmed.contains("\"outbounds\"")
            || trimmed.contains("\"protocol\"")
            || (trimmed.contains("\"server\"") && trimmed.contains("\"server_port\"")))
    {
        if serde_json::from_str::<serde_json::Value>(trimmed).is_ok() {
            return Some(ClipboardSuggestion {
                raw_text: trimmed.to_string(),
                is_subscription_url: false,
                label: "Detected Xray / V2Ray JSON config in clipboard".to_string(),
            });
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("[interface]") && lower.contains("[peer]") {
        return Some(ClipboardSuggestion {
            raw_text: trimmed.to_string(),
            is_subscription_url: false,
            label: "Detected WireGuard .conf config in clipboard".to_string(),
        });
    }
    let url_lines: Vec<&str> = trimmed
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            if let Some((_, right)) = l.split_once('|') {
                right.trim()
            } else {
                l
            }
        })
        .filter(|u| {
            let ul = u.to_ascii_lowercase();
            (ul.starts_with("https://") || ul.starts_with("http://")) && !u.contains(' ')
        })
        .collect();

    if !url_lines.is_empty() && url_lines.len() == trimmed.lines().filter(|l| !l.trim().is_empty()).count() {
        let label = if url_lines.len() == 1 {
            let host = url::Url::parse(url_lines[0])
                .ok()
                .and_then(|u| u.host_str().map(|s| s.to_string()))
                .unwrap_or_else(|| "URL".into());
            format!("Detected subscription URL ({host}) in clipboard")
        } else {
            format!(
                "Detected {} subscription URLs in clipboard",
                url_lines.len()
            )
        };
        return Some(ClipboardSuggestion {
            raw_text: trimmed.to_string(),
            is_subscription_url: true,
            label,
        });
    }
    None
}

#[cfg(windows)]
pub fn scan_qr_from_screen() -> Result<String> {
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };

    let (w, h, bgra) = unsafe {
        let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if vw <= 0 || vh <= 0 {
            return Err(anyhow!("Unable to query virtual screen dimensions"));
        }

        let screen_dc = GetDC(None);
        if screen_dc.is_invalid() {
            return Err(anyhow!("GetDC(desktop) failed"));
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        let hbm = CreateCompatibleBitmap(screen_dc, vw, vh);
        let old = SelectObject(mem_dc, hbm);
        let blt_ok = BitBlt(mem_dc, 0, 0, vw, vh, screen_dc, vx, vy, SRCCOPY).is_ok();

        let mut bmi = BITMAPINFO::default();
        bmi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
        bmi.bmiHeader.biWidth = vw;
        bmi.bmiHeader.biHeight = -vh;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB.0;

        let mut buf = vec![0u8; (vw as usize) * (vh as usize) * 4];
        let dib_ok = if blt_ok {
            GetDIBits(
                mem_dc,
                hbm,
                0,
                vh as u32,
                Some(buf.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            ) != 0
        } else {
            false
        };

        let _ = SelectObject(mem_dc, old);
        let _ = DeleteObject(hbm);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(None, screen_dc);

        if !dib_ok {
            return Err(anyhow!("Failed to capture desktop pixels for QR scan"));
        }
        (vw as usize, vh as usize, buf)
    };

    let mut luma = vec![0u8; w * h];
    for (i, px) in bgra.chunks_exact(4).enumerate() {
        let b = px[0] as u32;
        let g = px[1] as u32;
        let r = px[2] as u32;
        luma[i] = ((77 * r + 150 * g + 29 * b) >> 8) as u8;
    }

    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| luma[y * w + x]);
    let grids = prepared.detect_grids();
    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            let trimmed = content.trim().to_string();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
    }

    Err(anyhow!(
        "No QR code found on screen. Make sure the QR code is clearly visible and try again."
    ))
}

#[cfg(not(windows))]
pub fn scan_qr_from_screen() -> Result<String> {
    Err(anyhow!("Screen QR scanner is only supported on Windows"))
}

pub async fn check_github_updates(repo: &str) -> Result<UpdateCheckResult> {
    let cleaned = repo.trim().trim_matches('/');
    if cleaned.is_empty() || !cleaned.contains('/') {
        return Err(anyhow!(
            "Configure a valid GitHub repo (owner/repo) in Settings → Advanced."
        ));
    }
    let api_url = format!("https://api.github.com/repos/{cleaned}/releases/latest");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .user_agent(format!("Velo/{APP_VERSION}"))
        .build()?;
    let resp = client.get(&api_url).send().await?;
    if !resp.status().is_success() {
        return Err(anyhow!(
            "No published release found at {cleaned} (HTTP {})",
            resp.status().as_u16()
        ));
    }
    let v: serde_json::Value = resp.json().await?;
    let tag = v
        .get("tag_name")
        .and_then(|x| x.as_str())
        .unwrap_or(APP_VERSION)
        .trim_start_matches('v')
        .to_string();
    let html_url = v
        .get("html_url")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();

    let update_available = is_newer_semver(&tag, APP_VERSION);
    let summary = if update_available {
        format!("Update available: v{tag} (current v{APP_VERSION})")
    } else {
        format!("You are up to date (v{APP_VERSION})")
    };

    Ok(UpdateCheckResult {
        latest_version: tag,
        update_available,
        release_url: html_url,
        summary,
    })
}

fn is_newer_semver(candidate: &str, current: &str) -> bool {
    let parse = |s: &str| -> (u32, u32, u32, bool) {
        let base = s.split('-').next().unwrap_or(s);
        let is_pre = s.contains('-');
        let mut parts = base.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        (
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            parts.next().unwrap_or(0),
            !is_pre,
        )
    };
    parse(candidate) > parse(current)
}
