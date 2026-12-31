use anyhow::Result;
use parking_lot::Mutex;

#[derive(Debug, Clone, Default)]
struct ProxySnapshot {
    captured: bool,
    enable: u32,
    server: String,
    override_list: String,
}

pub struct SystemProxyManager {
    snapshot: Mutex<ProxySnapshot>,
    active: Mutex<bool>,
}

impl SystemProxyManager {
    pub fn new() -> Self {
        Self {
            snapshot: Mutex::new(ProxySnapshot::default()),
            active: Mutex::new(false),
        }
    }

    #[cfg(windows)]
    pub fn enable(&self, http_port: u16) -> Result<()> {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu.create_subkey(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        )?;

        {
            let mut snap = self.snapshot.lock();
            if !snap.captured {
                let prev_enable = key.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
                let prev_server = key.get_value::<String, _>("ProxyServer").unwrap_or_default();
                let prev_override = key
                    .get_value::<String, _>("ProxyOverride")
                    .unwrap_or_default();
                // Never snapshot a stale local proxy (127.0.0.1 / localhost) as the user's
                // "original" setting, otherwise disabling System Proxy would leave Windows
                // pointing at a dead local port and take the whole PC offline!
                if is_loopback_proxy(&prev_server) {
                    snap.enable = 0;
                    snap.server.clear();
                    snap.override_list.clear();
                } else {
                    snap.enable = prev_enable;
                    snap.server = prev_server;
                    snap.override_list = prev_override;
                }
                snap.captured = true;
            }
        }

        let proxy_addr = format!("127.0.0.1:{}", http_port);
        let bypass = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";

        key.set_value("ProxyEnable", &1u32)?;
        key.set_value("ProxyServer", &proxy_addr)?;
        key.set_value("ProxyOverride", &bypass)?;

        notify_wininet();
        *self.active.lock() = true;
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn enable(&self, _http_port: u16) -> Result<()> {
        *self.active.lock() = true;
        Ok(())
    }

    #[cfg(windows)]
    pub fn disable(&self) -> Result<()> {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let was_active = {
            let mut a = self.active.lock();
            let prev = *a;
            *a = false;
            prev
        };
        if !was_active {
            return Ok(());
        }

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok((key, _)) = hkcu.create_subkey(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) {
            let snap = self.snapshot.lock();
            if snap.captured {
                let _ = key.set_value("ProxyEnable", &snap.enable);
                if snap.server.is_empty() {
                    let _ = key.delete_value("ProxyServer");
                } else {
                    let _ = key.set_value("ProxyServer", &snap.server);
                }
                if snap.override_list.is_empty() {
                    let _ = key.delete_value("ProxyOverride");
                } else {
                    let _ = key.set_value("ProxyOverride", &snap.override_list);
                }
            } else {
                let _ = key.set_value("ProxyEnable", &0u32);
            }
            notify_wininet();
        }
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn disable(&self) -> Result<()> {
        *self.active.lock() = false;
        Ok(())
    }

    /// Clears any stale Windows WinINET proxy (`ProxyEnable = 1`) pointing at a local loopback
    /// address (`127.0.0.1:*` / `localhost:*`) so disconnecting Split/Global mode NEVER leaves
    /// Windows pointing at a stopped `xray.exe` port.
    #[cfg(windows)]
    pub fn clear_stale_loopback_proxy(&self) -> bool {
        use winreg::enums::HKEY_CURRENT_USER;
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok((key, _)) = hkcu.create_subkey(
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ) else {
            return false;
        };

        let enable = key.get_value::<u32, _>("ProxyEnable").unwrap_or(0);
        let server = key.get_value::<String, _>("ProxyServer").unwrap_or_default();
        if enable != 0 && is_loopback_proxy(&server) {
            let _ = key.set_value("ProxyEnable", &0u32);
            let _ = key.delete_value("ProxyServer");
            notify_wininet();
            *self.active.lock() = false;
            return true;
        }
        false
    }

    #[cfg(not(windows))]
    pub fn clear_stale_loopback_proxy(&self) -> bool {
        false
    }
}

fn is_loopback_proxy(server: &str) -> bool {
    let s = server.trim().to_ascii_lowercase();
    s.contains("127.0.0.1") || s.contains("localhost") || s.contains("[::1]")
}

#[cfg(windows)]
fn notify_wininet() {
    use windows::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        let _ = InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0);
        let _ = InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0);
    }
}

#[cfg(windows)]
pub fn set_launch_on_boot(enabled: bool) -> Result<()> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (run_key, _) =
        hkcu.create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")?;
    if enabled {
        let exe = std::env::current_exe()?;
        let val = format!("\"{}\" --minimized", exe.display());
        run_key.set_value("Velo", &val)?;
    } else {
        let _ = run_key.delete_value("Velo");
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn set_launch_on_boot(_enabled: bool) -> Result<()> {
    Ok(())
}
