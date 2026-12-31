use crate::process::list_running_processes;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static ICON_CACHE: OnceLock<Mutex<HashMap<String, Option<String>>>> = OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, Option<String>>> {
    ICON_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Batch-extracts native Windows .exe icons as `data:image/png;base64,...` strings.
pub fn resolve_icons_batch(requests: Vec<(String, Option<String>)>) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let mut missing: Vec<(String, Option<String>)> = Vec::new();

    {
        let c = cache().lock();
        for (exe, path) in requests {
            let key = exe.to_ascii_lowercase();
            if let Some(cached) = c.get(&key) {
                if let Some(data_url) = cached {
                    result.insert(key, data_url.clone());
                }
            } else {
                missing.push((exe, path));
            }
        }
    }

    if missing.is_empty() {
        return result;
    }

    // Build a lookup map of currently running processes once so we find paths fast
    let running_map: HashMap<String, String> = list_running_processes()
        .into_iter()
        .filter_map(|p| p.path.map(|path| (p.exe_name.to_ascii_lowercase(), path)))
        .collect();

    for (exe, explicit_path) in missing {
        let key = exe.to_ascii_lowercase();
        let resolved = find_exe_path(&exe, explicit_path.as_deref(), &running_map);
        let extracted = resolved.as_deref().and_then(extract_exe_icon_data_url);

        // Cache successful extractions; leave unsuccessful uncached if app wasn't running yet
        if let Some(ref url) = extracted {
            cache().lock().insert(key.clone(), Some(url.clone()));
            result.insert(key, url.clone());
        }
    }

    result
}

fn find_exe_path(
    exe_name: &str,
    explicit_path: Option<&str>,
    running_map: &HashMap<String, String>,
) -> Option<PathBuf> {
    if let Some(p) = explicit_path {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }

    let lower = exe_name.to_ascii_lowercase();
    if let Some(p) = running_map.get(&lower) {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }

    if let Some(reg_path) = lookup_registry_app_path(exe_name) {
        if reg_path.exists() {
            return Some(reg_path);
        }
    }

    lookup_common_install_path(&lower)
}

#[cfg(windows)]
fn lookup_registry_app_path(exe_name: &str) -> Option<PathBuf> {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let subkey = format!(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{}",
        exe_name
    );

    for root in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        let hive = RegKey::predef(root);
        if let Ok(key) = hive.open_subkey(&subkey) {
            if let Ok(val) = key.get_value::<String, _>("") {
                let cleaned = val.trim().trim_matches('"');
                if !cleaned.is_empty() {
                    let p = PathBuf::from(cleaned);
                    if p.exists() {
                        return Some(p);
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn lookup_registry_app_path(_exe_name: &str) -> Option<PathBuf> {
    None
}

fn lookup_common_install_path(lower_exe: &str) -> Option<PathBuf> {
    let local_app = std::env::var("LOCALAPPDATA").ok().map(PathBuf::from);
    let roaming_app = std::env::var("APPDATA").ok().map(PathBuf::from);
    let prog_files = std::env::var("ProgramFiles").ok().map(PathBuf::from);
    let prog_x86 = std::env::var("ProgramFiles(x86)").ok().map(PathBuf::from);

    let mut candidates: Vec<PathBuf> = Vec::new();

    match lower_exe {
        "discord.exe" => {
            if let Some(ref la) = local_app {
                let base = la.join("Discord");
                if let Ok(rd) = std::fs::read_dir(&base) {
                    for entry in rd.flatten() {
                        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if name.starts_with("app-") {
                            candidates.push(entry.path().join("Discord.exe"));
                        }
                    }
                }
                candidates.push(base.join("Update.exe"));
            }
        }
        "spotify.exe" => {
            if let Some(ref ra) = roaming_app {
                candidates.push(ra.join("Spotify").join("Spotify.exe"));
            }
        }
        "telegram.exe" => {
            if let Some(ref ra) = roaming_app {
                candidates.push(ra.join("Telegram Desktop").join("Telegram.exe"));
            }
        }
        "chrome.exe" => {
            if let Some(ref pf) = prog_files {
                candidates.push(pf.join("Google").join("Chrome").join("Application").join("chrome.exe"));
            }
            if let Some(ref pf) = prog_x86 {
                candidates.push(pf.join("Google").join("Chrome").join("Application").join("chrome.exe"));
            }
            if let Some(ref la) = local_app {
                candidates.push(la.join("Google").join("Chrome").join("Application").join("chrome.exe"));
            }
        }
        "msedge.exe" => {
            if let Some(ref pf) = prog_x86 {
                candidates.push(pf.join("Microsoft").join("Edge").join("Application").join("msedge.exe"));
            }
            if let Some(ref pf) = prog_files {
                candidates.push(pf.join("Microsoft").join("Edge").join("Application").join("msedge.exe"));
            }
        }
        "firefox.exe" => {
            if let Some(ref pf) = prog_files {
                candidates.push(pf.join("Mozilla Firefox").join("firefox.exe"));
            }
            if let Some(ref pf) = prog_x86 {
                candidates.push(pf.join("Mozilla Firefox").join("firefox.exe"));
            }
        }
        "steam.exe" => {
            if let Some(ref pf) = prog_x86 {
                candidates.push(pf.join("Steam").join("steam.exe"));
            }
            if let Some(ref pf) = prog_files {
                candidates.push(pf.join("Steam").join("steam.exe"));
            }
        }
        "antigravity.exe" => {
            if let Some(ref la) = local_app {
                candidates.push(la.join("Programs").join("Antigravity").join("Antigravity.exe"));
            }
            if let Some(ref pf) = prog_files {
                candidates.push(pf.join("Antigravity").join("Antigravity.exe"));
            }
        }
        _ => {}
    }

    candidates.into_iter().find(|p| p.exists())
}

#[cfg(windows)]
fn extract_exe_icon_data_url(path: &Path) -> Option<String> {
    use std::ffi::OsStr;
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, DeleteDC, DeleteObject, GetDIBits, GetObjectW, BITMAP, BITMAPINFO,
        BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
    };
    use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
    use windows::Win32::UI::Shell::{
        ExtractIconExW, SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

    let wide: Vec<u16> = OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut hicon = HICON::default();
        let mut shfi = SHFILEINFOW::default();
        let ret = SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut shfi),
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        );
        if ret != 0 && !shfi.hIcon.is_invalid() {
            hicon = shfi.hIcon;
        } else {
            let mut large = HICON::default();
            let count = ExtractIconExW(PCWSTR(wide.as_ptr()), 0, Some(&mut large), None, 1);
            if count > 0 && !large.is_invalid() {
                hicon = large;
            }
        }
        if hicon.is_invalid() {
            return None;
        }

        let mut icon_info = ICONINFO::default();
        if GetIconInfo(hicon, &mut icon_info).is_err() {
            let _ = DestroyIcon(hicon);
            return None;
        }

        let result = (|| -> Option<String> {
            let hbm_color = icon_info.hbmColor;
            if hbm_color.is_invalid() {
                return None;
            }

            let mut bmp = BITMAP::default();
            if GetObjectW(
                HGDIOBJ(hbm_color.0),
                size_of::<BITMAP>() as i32,
                Some(&mut bmp as *mut _ as *mut _),
            ) == 0
            {
                return None;
            }

            let width = bmp.bmWidth.unsigned_abs();
            let height = bmp.bmHeight.unsigned_abs();
            if width == 0 || height == 0 || width > 256 || height > 256 {
                return None;
            }

            let hdc = CreateCompatibleDC(None);
            if hdc.is_invalid() {
                return None;
            }

            let mut bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: width as i32,
                    biHeight: -(height as i32), // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB.0,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut bgra = vec![0u8; (width * height * 4) as usize];
            let lines = GetDIBits(
                hdc,
                hbm_color,
                0,
                height,
                Some(bgra.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            );

            if lines == 0 {
                let _ = DeleteDC(hdc);
                return None;
            }

            // If legacy icon has all-zero alpha channel, apply hbmMask transparency
            let has_alpha = bgra.chunks_exact(4).any(|px| px[3] != 0);
            if !has_alpha && !icon_info.hbmMask.is_invalid() {
                let mut mask_bgra = vec![0u8; (width * height * 4) as usize];
                let mask_lines = GetDIBits(
                    hdc,
                    icon_info.hbmMask,
                    0,
                    height,
                    Some(mask_bgra.as_mut_ptr() as *mut _),
                    &mut bmi,
                    DIB_RGB_COLORS,
                );
                if mask_lines != 0 {
                    for (px, mpx) in bgra.chunks_exact_mut(4).zip(mask_bgra.chunks_exact(4)) {
                        px[3] = if mpx[0] == 0 { 255 } else { 0 };
                    }
                } else {
                    for px in bgra.chunks_exact_mut(4) {
                        px[3] = 255;
                    }
                }
            }

            let _ = DeleteDC(hdc);

            // Convert BGRA -> RGBA
            for px in bgra.chunks_exact_mut(4) {
                px.swap(0, 2);
            }

            let mut png_bytes = Vec::new();
            {
                let mut encoder = png::Encoder::new(&mut png_bytes, width, height);
                encoder.set_color(png::ColorType::Rgba);
                encoder.set_depth(png::BitDepth::Eight);
                let mut writer = encoder.write_header().ok()?;
                writer.write_image_data(&bgra).ok()?;
            }

            Some(format!("data:image/png;base64,{}", STANDARD.encode(png_bytes)))
        })();

        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(icon_info.hbmColor.0));
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(icon_info.hbmMask.0));
        }
        let _ = DestroyIcon(hicon);

        result
    }
}

#[cfg(not(windows))]
fn extract_exe_icon_data_url(_path: &Path) -> Option<String> {
    None
}
