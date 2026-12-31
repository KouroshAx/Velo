use crate::config::{app_data_dir, AppRule, AppSettings, RoutingMode, SplitPolicy};
use crate::elevation::is_elevated;
use anyhow::{anyhow, Result};
use libloading::{Library, Symbol};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::ffi::{c_char, CStr, CString};
use std::net::{IpAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::OnceLock;

/// Loaded ONCE for the lifetime of the process — NEVER unloaded via FreeLibrary
/// because zeltun.dll holds a `OnceLock<tokio::runtime::Runtime>` with permanent
/// worker threads inside its own address space. Unloading the DLL unmaps code
/// out from under those threads and causes an instant crash/freeze.
static ZELTUN_LIB: OnceLock<Library> = OnceLock::new();

/// C-compatible telemetry struct matching devlsam/Zeltun's `include/zeltun.h`
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ZeltunStatsEx {
    pub struct_size: u32,
    pub is_running: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub proxy_bytes: u64,
    pub direct_bytes: u64,
    pub dropped_packets: u64,
    pub active_tcp_conns: u32,
    pub active_udp_sessions: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunSnapshot {
    pub active: bool,
    pub backend: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub active_flows: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeDiagnostics {
    pub is_admin: bool,
    pub xray_found: bool,
    pub windivert_found: bool,
    pub zeltun_found: bool,
    pub wintun_found: bool,
    pub helper_installed: bool,
    pub bin_dir: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalInterfaceInfo {
    pub if_index: u32,
    pub gateway: String,
    pub lan_ip: String,
    pub name: String,
}

// Zeltun split mode constants (exact match to include/zeltun.h)
const ZELTUN_MODE_GLOBAL: u8 = 0;
const ZELTUN_MODE_INCLUDE: u8 = 1;
const ZELTUN_MODE_EXCLUDE: u8 = 2;

// Zeltun runtime optimizer bitmask flags (exact match to include/zeltun.h)
const OPT_BLOCK_QUIC: u32 = 1 << 0;
const OPT_SNI_SNIFF: u32 = 1 << 2;
const OPT_BYPASS_LAN: u32 = 1 << 3;
const OPT_GAMING_QOS: u32 = 1 << 4;
const OPT_CLEAN_DNS: u32 = 1 << 5;
const OPT_STRICT_ANTI_LEAK: u32 = 1 << 6;

const ADAPTER_NAME: &str = "Velo-TUN";
const TUN_IP: &str = "198.18.0.2";
const TUN_GW: &str = "198.18.0.1";

pub struct TunManager {
    active: Mutex<bool>,
    backend_name: Mutex<String>,
}

impl TunManager {
    pub fn new() -> Self {
        Self {
            active: Mutex::new(false),
            backend_name: Mutex::new("Idle".into()),
        }
    }

    pub fn locate_dll(name: &str) -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join(name));
                candidates.push(dir.join("bin").join(name));
                candidates.push(dir.join("resources").join("bin").join(name));
            }
        }
        candidates.push(app_data_dir().join("bin").join(name));
        candidates.push(PathBuf::from("bin").join(name));
        candidates.push(PathBuf::from(name));
        candidates.into_iter().find(|p| p.exists())
    }

    fn get_or_load_lib() -> Result<&'static Library> {
        if let Some(lib) = ZELTUN_LIB.get() {
            return Ok(lib);
        }

        let zeltun_path = Self::locate_dll("zeltun.dll").ok_or_else(|| {
            anyhow!(
                "zeltun.dll not found. Place zeltun.dll and wintun.dll next to velo.exe or in {}.",
                app_data_dir().join("bin").display()
            )
        })?;

        if Self::locate_dll("wintun.dll").is_none() {
            return Err(anyhow!(
                "wintun.dll not found next to zeltun.dll or in {}.",
                app_data_dir().join("bin").display()
            ));
        }

        // SAFETY: zeltun.dll is kept permanently loaded in ZELTUN_LIB for the process lifetime.
        let loaded = unsafe {
            Library::new(&zeltun_path)
                .map_err(|e| anyhow!("Failed to load zeltun.dll: {}", e))?
        };
        let _ = ZELTUN_LIB.set(loaded);
        ZELTUN_LIB
            .get()
            .ok_or_else(|| anyhow!("Failed to initialize Zeltun library handle"))
    }

    pub fn diagnostics() -> RuntimeDiagnostics {
        RuntimeDiagnostics {
            is_admin: is_elevated(),
            xray_found: crate::xray::XrayManager::locate_binary().is_some(),
            windivert_found: crate::divert::DivertManager::is_available(),
            zeltun_found: Self::locate_dll("zeltun.dll").is_some(),
            wintun_found: Self::locate_dll("wintun.dll").is_some(),
            helper_installed: crate::elevation::is_helper_service_installed(),
            bin_dir: app_data_dir().join("bin").display().to_string(),
        }
    }

    pub fn is_active(&self) -> bool {
        *self.active.lock()
    }

    pub fn hot_swap_socks(&self, new_socks_addr: &str, new_server_host: &str) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        let lib = Self::get_or_load_lib()?;
        unsafe {
            if let Ok(add_ip) =
                lib.get::<unsafe extern "C" fn(*const c_char) -> i32>(b"zeltun_add_bypass_ip\0")
            {
                for ip in resolve_ipv4s(new_server_host) {
                    if let Ok(c) = CString::new(ip) {
                        let _ = add_ip(c.as_ptr());
                    }
                }
            }
            let set_socks: Symbol<unsafe extern "C" fn(*const c_char) -> i32> = lib
                .get(b"zeltun_set_socks\0")
                .map_err(|e| anyhow!("zeltun_set_socks missing: {}", e))?;
            let c_addr = CString::new(new_socks_addr)?;
            let rc = set_socks(c_addr.as_ptr());
            if rc != 0 {
                let detail = read_last_error(lib).unwrap_or_else(|| format!("code {}", rc));
                return Err(anyhow!("zeltun_set_socks failed: {}", detail));
            }
        }
        Ok(())
    }

    pub fn update_physical_if(&self, phys: &PhysicalInterfaceInfo) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        let lib = Self::get_or_load_lib()?;
        unsafe {
            let f: Symbol<unsafe extern "C" fn(u32, *const c_char, *const c_char) -> i32> =
                lib.get(b"zeltun_update_physical_if\0")?;
            let gw = CString::new(phys.gateway.as_str())?;
            let lan = CString::new(phys.lan_ip.as_str())?;
            let rc = f(phys.if_index, gw.as_ptr(), lan.as_ptr());
            if rc != 0 {
                return Err(anyhow!("zeltun_update_physical_if returned {}", rc));
            }
        }
        Ok(())
    }

    pub fn start(
        &self,
        mode: &RoutingMode,
        split_policy: &SplitPolicy,
        app_rules: &[AppRule],
        server_host: &str,
        settings: &AppSettings,
    ) -> Result<()> {
        if !is_elevated() {
            return Err(anyhow!(
                "Administrator privileges are required for Wintun Split Tunnel / System-Wide mode. Click 'Elevate' or switch to System Proxy."
            ));
        }

        // Stop any existing TUN session cleanly WITHOUT unloading the DLL
        if *self.active.lock() {
            self.stop();
        }

        let lib = Self::get_or_load_lib()?;

        // Clean up any stale NRPT rules (`ByptunRule` / `VeloNRPT`) via safe Rust winreg before start
        cleanup_stale_nrpt();

        // Resolve VPN server hostname to IPv4 addresses BEFORE starting TUN so it never loops back
        let bypass_ips = resolve_ipv4s(server_host);

        // In Split Tunnel (Include) + NDIS/WinDivert Safe Split mode, avoid host-wide hooks
        // (global NRPT DNS hijack, system-wide IPv6 blackhole, Zeltun-level QUIC/SNI/strict drop)
        // that collide with NDIS/WinDivert game proxies and can drop the host's direct internet.
        // Tunneled apps still resolve DNS remotely via Xray SOCKS5 and respect Xray's QUIC block.
        let safe_split = *mode == RoutingMode::Split
            && *split_policy == SplitPolicy::Include
            && settings.ndis_safe_split;

        // SAFETY: All signatures match devlsam/Zeltun `include/zeltun.h` byte-for-byte.
        unsafe {
            // 1. Configure virtual Wintun adapter
            if let Ok(configure_adapter) = lib.get::<unsafe extern "C" fn(
                *const c_char,
                *const c_char,
                *const c_char,
                u32,
            ) -> i32>(b"zeltun_configure_adapter\0")
            {
                let name = CString::new(ADAPTER_NAME)?;
                let ip = CString::new(TUN_IP)?;
                let gw = CString::new(TUN_GW)?;
                configure_adapter(name.as_ptr(), ip.as_ptr(), gw.as_ptr(), settings.mtu);
            }

            // 2. Configure DNS + NRPT isolation (u8: 1 = enabled, 0 = disabled)
            if let Ok(set_dns) = lib
                .get::<unsafe extern "C" fn(*const c_char, *const c_char, u8) -> i32>(
                    b"zeltun_set_dns\0",
                )
            {
                let d1 = CString::new(settings.primary_dns.as_str())?;
                let d2 = CString::new(settings.secondary_dns.as_str())?;
                let enable_nrpt = if safe_split {
                    0u8
                } else {
                    u8::from(settings.nrpt_dns)
                };
                set_dns(d1.as_ptr(), d2.as_ptr(), enable_nrpt);
            }

            // 3. Configure IPv6 blackhole (0 = block, 1 = allow) & strict split anti-leak (1 = strict)
            if let Ok(set_behavior) =
                lib.get::<unsafe extern "C" fn(u8, u8, u32) -> i32>(b"zeltun_set_tun_behavior\0")
            {
                let ipv6_mode: u8 = if safe_split || !settings.block_ipv6 {
                    1
                } else {
                    0
                };
                let strict_anti_leak: u8 = if safe_split {
                    0
                } else {
                    u8::from(settings.leak_guard)
                };
                set_behavior(ipv6_mode, strict_anti_leak, 120);
            }

            // 4. Configure QUIC blocking, LAN bypass, Gaming QoS, Clean DNS, Strict Anti-Leak
            if let Ok(set_options) =
                lib.get::<unsafe extern "C" fn(u32, u16) -> i32>(b"zeltun_set_options\0")
            {
                let mut flags = if safe_split {
                    // Keep direct/NDIS/WinDivert packets untouched at the TUN layer
                    OPT_GAMING_QOS
                } else {
                    let mut f = OPT_GAMING_QOS | OPT_CLEAN_DNS | OPT_SNI_SNIFF;
                    if settings.block_quic {
                        f |= OPT_BLOCK_QUIC;
                    }
                    if settings.leak_guard {
                        f |= OPT_STRICT_ANTI_LEAK;
                    }
                    f
                };
                if settings.lan_bypass {
                    flags |= OPT_BYPASS_LAN;
                }
                set_options(flags, 1360u16);
            }

            // 5. Clear old bypass IPs and add resolved upstream server IPv4s
            if let Ok(clear_bypass) =
                lib.get::<unsafe extern "C" fn() -> i32>(b"zeltun_clear_bypass_ips\0")
            {
                let _ = clear_bypass();
            }
            if let Ok(add_bypass) =
                lib.get::<unsafe extern "C" fn(*const c_char) -> i32>(b"zeltun_add_bypass_ip\0")
            {
                for ip_str in &bypass_ips {
                    if let Ok(ip_c) = CString::new(ip_str.as_str()) {
                        let _ = add_bypass(ip_c.as_ptr());
                    }
                }
            }

            // 6. Set initial split/global rules BEFORE starting Wintun to prevent startup leaks
            apply_rules_on_lib(lib, mode, split_policy, app_rules)?;

            // 7. Start Wintun pointing at local Xray SOCKS5 inbound
            let start_fn: Symbol<unsafe extern "C" fn(*const c_char, u32, u32) -> i32> = lib
                .get(b"zeltun_start\0")
                .map_err(|e| anyhow!("zeltun_start symbol missing: {}", e))?;

            let socks = CString::new(format!("127.0.0.1:{}", settings.socks_port))?;
            let rc = start_fn(socks.as_ptr(), 0u32, 0x400000u32);
            if rc != 0 {
                let detail = read_last_error(lib).unwrap_or_else(|| format!("code {}", rc));
                return Err(anyhow!("Wintun engine failed to start: {}", detail));
            }

            // 8. If the user explicitly pinned a physical NIC in Settings, bind Zeltun direct
            //    traffic to that adapter immediately after start.
            if let Some(pref_name) = settings.preferred_physical_if.as_deref() {
                if !pref_name.trim().is_empty() {
                    if let Some(phys) = detect_physical_interface_with_pref(Some(pref_name)) {
                        if let Ok(upd_fn) = lib
                            .get::<unsafe extern "C" fn(u32, *const c_char, *const c_char) -> i32>(
                                b"zeltun_update_physical_if\0",
                            )
                        {
                            if let (Ok(gw), Ok(lan)) = (
                                CString::new(phys.gateway.as_str()),
                                CString::new(phys.lan_ip.as_str()),
                            ) {
                                let _ = upd_fn(phys.if_index, gw.as_ptr(), lan.as_ptr());
                            }
                        }
                    }
                }
            }

            *self.active.lock() = true;
            *self.backend_name.lock() = if safe_split {
                "Zeltun Wintun (NDIS Safe Split)".into()
            } else {
                "Zeltun Rust Wintun".into()
            };
        }

        Ok(())
    }

    pub fn update_rules(
        &self,
        mode: &RoutingMode,
        split_policy: &SplitPolicy,
        app_rules: &[AppRule],
    ) -> Result<()> {
        if !*self.active.lock() {
            return Ok(());
        }
        if let Some(lib) = ZELTUN_LIB.get() {
            unsafe {
                apply_rules_on_lib(lib, mode, split_policy, app_rules)?;
            }
        }
        Ok(())
    }

    pub fn poll_logs(&self) -> Vec<String> {
        let mut out = Vec::new();
        let Some(lib) = ZELTUN_LIB.get() else {
            return out;
        };
        unsafe {
            let Ok(poll_fn) =
                lib.get::<unsafe extern "C" fn(*mut c_char, u32, *mut u8) -> i32>(
                    b"zeltun_poll_log\0",
                )
            else {
                return out;
            };
            let mut buf = vec![0i8; 512];
            for _ in 0..20 {
                let mut lvl: u8 = 0;
                let n = poll_fn(buf.as_mut_ptr(), buf.len() as u32, &mut lvl);
                if n <= 0 {
                    break;
                }
                let msg = CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned();
                let tag = match lvl {
                    2 => "zeltun:err",
                    1 => "zeltun:warn",
                    _ => "zeltun",
                };
                out.push(format!("[{}] {}", tag, msg));
            }
        }
        out
    }

    pub fn stats(&self) -> TunSnapshot {
        let active = *self.active.lock();
        if !active {
            return TunSnapshot {
                active: false,
                backend: "Idle".into(),
                rx_bytes: 0,
                tx_bytes: 0,
                active_flows: 0,
            };
        }

        if let Some(lib) = ZELTUN_LIB.get() {
            unsafe {
                if let Ok(get_stats) = lib.get::<unsafe extern "C" fn(*mut ZeltunStatsEx) -> i32>(
                    b"zeltun_get_stats_ex\0",
                ) {
                    let mut st = ZeltunStatsEx {
                        struct_size: std::mem::size_of::<ZeltunStatsEx>() as u32,
                        ..Default::default()
                    };
                    if get_stats(&mut st) == 0 {
                        return TunSnapshot {
                            active: st.is_running != 0,
                            backend: self.backend_name.lock().clone(),
                            rx_bytes: st.rx_bytes,
                            tx_bytes: st.tx_bytes,
                            active_flows: st
                                .active_tcp_conns
                                .saturating_add(st.active_udp_sessions),
                        };
                    }
                }
            }
        }

        TunSnapshot {
            active,
            backend: self.backend_name.lock().clone(),
            rx_bytes: 0,
            tx_bytes: 0,
            active_flows: 0,
        }
    }

    pub fn stop(&self) {
        let was_active = {
            let mut a = self.active.lock();
            let prev = *a;
            *a = false;
            prev
        };
        *self.backend_name.lock() = "Idle".into();

        if !was_active {
            return;
        }

        // IMPORTANT: Call zeltun_stop() without ever unloading ZELTUN_LIB!
        if let Some(lib) = ZELTUN_LIB.get() {
            unsafe {
                if let Ok(stop_fn) = lib.get::<unsafe extern "C" fn() -> i32>(b"zeltun_stop\0") {
                    let _ = stop_fn();
                }
            }
        }
        cleanup_stale_nrpt();
    }

    pub fn cleanup_stale_engine(&self) {
        self.stop();
        cleanup_stale_nrpt();
    }
}

fn resolve_ipv4s(host: &str) -> Vec<String> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(IpAddr::V4(v4)) = trimmed.parse::<IpAddr>() {
        return vec![v4.to_string()];
    }
    let mut ips = Vec::new();
    if let Ok(addrs) = (trimmed, 443u16).to_socket_addrs() {
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip() {
                let s = v4.to_string();
                if !ips.contains(&s) {
                    ips.push(s);
                }
            }
        }
    }
    ips
}

unsafe fn read_last_error(lib: &Library) -> Option<String> {
    let f = lib
        .get::<unsafe extern "C" fn(*mut c_char, u32) -> i32>(b"zeltun_get_last_error\0")
        .ok()?;
    let mut buf = vec![0i8; 512];
    let n = f(buf.as_mut_ptr(), buf.len() as u32);
    if n > 0 {
        let s = CStr::from_ptr(buf.as_ptr()).to_string_lossy().into_owned();
        if !s.trim().is_empty() {
            return Some(s);
        }
    }
    None
}

unsafe fn apply_rules_on_lib(
    lib: &Library,
    mode: &RoutingMode,
    split_policy: &SplitPolicy,
    app_rules: &[AppRule],
) -> Result<()> {
    let set_rules: Symbol<unsafe extern "C" fn(u8, *const c_char) -> i32> = lib
        .get(b"zeltun_set_rules\0")
        .map_err(|e| anyhow!("zeltun_set_rules symbol missing: {}", e))?;

    let (z_mode, csv) = match mode {
        RoutingMode::Global => (ZELTUN_MODE_GLOBAL, String::new()),
        RoutingMode::Split => match split_policy {
            SplitPolicy::Include => {
                let apps: Vec<&str> = app_rules
                    .iter()
                    .filter(|r| r.tunneled)
                    .map(|r| r.exe_name.as_str())
                    .collect();
                (ZELTUN_MODE_INCLUDE, apps.join(","))
            }
            SplitPolicy::Exclude => {
                let apps: Vec<&str> = app_rules
                    .iter()
                    .filter(|r| !r.tunneled)
                    .map(|r| r.exe_name.as_str())
                    .collect();
                (ZELTUN_MODE_EXCLUDE, apps.join(","))
            }
        },
        RoutingMode::Proxy => (ZELTUN_MODE_GLOBAL, String::new()),
    };

    let c_csv = CString::new(csv)?;
    let rc = set_rules(z_mode, c_csv.as_ptr());
    if rc != 0 {
        let detail = read_last_error(lib).unwrap_or_else(|| format!("code {}", rc));
        return Err(anyhow!("zeltun_set_rules failed: {}", detail));
    }
    Ok(())
}

/// Remove any stale Velo / Zeltun (`ByptunRule`) NRPT DNS registry keys & policy flags
#[cfg(windows)]
pub fn cleanup_stale_nrpt() {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE};
    use winreg::RegKey;
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let _ = hklm.delete_subkey_all(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\VeloNRPT",
    );
    let _ = hklm.delete_subkey_all(
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\ByptunRule",
    );
    if let Ok(dns_pol) = hklm.open_subkey_with_flags(
        r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient",
        KEY_SET_VALUE,
    ) {
        let _ = dns_pol.delete_value("DisableSmartNameResolution");
    }
}

#[cfg(not(windows))]
pub fn cleanup_stale_nrpt() {}

#[cfg(windows)]
pub fn flush_dns_cache() {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("ipconfig")
        .arg("/flushdns")
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
pub fn flush_dns_cache() {}

#[cfg(windows)]
fn is_virtual_or_proxy_adapter(friendly: &str, desc: &str, if_type: u32) -> bool {
    // Only allow real physical media: Ethernet (6), Wi-Fi (71), Cellular WWAN (243/244)
    const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
    const IF_TYPE_IEEE80211: u32 = 71;
    const IF_TYPE_WWANPP: u32 = 243;
    const IF_TYPE_WWANPP2: u32 = 244;
    if !matches!(
        if_type,
        IF_TYPE_ETHERNET_CSMACD | IF_TYPE_IEEE80211 | IF_TYPE_WWANPP | IF_TYPE_WWANPP2
    ) {
        return true;
    }

    let fl = friendly.to_ascii_lowercase();
    let dl = desc.to_ascii_lowercase();
    const BLOCKLIST: &[&str] = &[
        "velo-tun",
        "velotun",
        "byptun",
        "zeltun",
        "wintun",
        "tap-windows",
        "tap-win",
        "tap adapter",
        "openvpn",
        "wireguard",
        "zerotier",
        "tailscale",
        "nordlynx",
        "mullvad",
        "cloudflare",
        "warp",
        "sing-box",
        "clash",
        "mihomo",
        "nekoray",
        "v2ray",
        "exitlag",
        "gearup",
        "lagofast",
        "noping",
        "mudfish",
        "netch",
        "radmin",
        "hamachi",
        "cisco",
        "fortinet",
        "globalprotect",
        "pulse secure",
        "vpn",
        "virtual",
        "vmware",
        "vbox",
        "virtualbox",
        "hyper-v",
        "vethernet",
        "wsl",
        "loopback",
        "pseudo",
        "teredo",
        "isatap",
        "wan miniport",
        "km-test",
        "npcap",
        "ndis",
        "bluetooth",
        "wi-fi direct",
        "microsoft hosted",
    ];
    BLOCKLIST
        .iter()
        .any(|kw| fl.contains(kw) || dl.contains(kw))
}

#[cfg(windows)]
fn is_valid_physical_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    let is_benchmark_tun = o[0] == 198 && (o[1] == 18 || o[1] == 19); // 198.18.0.0/15
    let is_cgnat_vpn = o[0] == 100 && (o[1] & 0xC0) == 64; // 100.64.0.0/10 (Tailscale/WARP)
    !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !is_benchmark_tun
        && !is_cgnat_vpn
}

#[cfg(windows)]
pub fn list_physical_interfaces() -> Vec<PhysicalInterfaceInfo> {
    use std::net::Ipv4Addr;
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let mut buf_len = 32 * 1024u32;
    let mut buf = vec![0u8; buf_len as usize];
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_INET.0 as u32,
            GAA_FLAG_INCLUDE_GATEWAYS,
            None,
            Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut buf_len,
        )
    };
    if rc == ERROR_BUFFER_OVERFLOW.0 {
        buf.resize(buf_len as usize, 0);
        rc = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
                GAA_FLAG_INCLUDE_GATEWAYS,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            )
        };
    }
    if rc != 0 {
        return Vec::new();
    }

    let mut adapters: Vec<PhysicalInterfaceInfo> = Vec::new();
    unsafe {
        let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !ptr.is_null() {
            let a = &*ptr;
            if a.OperStatus.0 == 1 {
                let friendly = if !a.FriendlyName.is_null() {
                    a.FriendlyName.to_string().unwrap_or_default()
                } else {
                    String::new()
                };
                let desc = if !a.Description.is_null() {
                    a.Description.to_string().unwrap_or_default()
                } else {
                    String::new()
                };

                if !is_virtual_or_proxy_adapter(&friendly, &desc, a.IfType) {
                    let if_index = a.Anonymous1.Anonymous.IfIndex;
                    let mut lan_ip = String::new();
                    let mut uptr = a.FirstUnicastAddress;
                    while !uptr.is_null() {
                        let u = &*uptr;
                        if !u.Address.lpSockaddr.is_null()
                            && (*u.Address.lpSockaddr).sa_family == AF_INET
                        {
                            let sin = &*(u.Address.lpSockaddr as *const SOCKADDR_IN);
                            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                            if is_valid_physical_ipv4(ip) {
                                lan_ip = ip.to_string();
                                break;
                            }
                        }
                        uptr = u.Next;
                    }

                    let mut gateway = String::new();
                    let mut gptr = a.FirstGatewayAddress;
                    while !gptr.is_null() {
                        let g = &*gptr;
                        if !g.Address.lpSockaddr.is_null()
                            && (*g.Address.lpSockaddr).sa_family == AF_INET
                        {
                            let sin = &*(g.Address.lpSockaddr as *const SOCKADDR_IN);
                            let gw = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                            if !gw.is_unspecified() && is_valid_physical_ipv4(gw) {
                                gateway = gw.to_string();
                                break;
                            }
                        }
                        gptr = g.Next;
                    }

                    if if_index > 0 && !lan_ip.is_empty() && !gateway.is_empty() {
                        adapters.push(PhysicalInterfaceInfo {
                            if_index,
                            gateway,
                            lan_ip,
                            name: friendly,
                        });
                    }
                }
            }
            ptr = a.Next;
        }
    }

    adapters
}

#[cfg(not(windows))]
pub fn list_physical_interfaces() -> Vec<PhysicalInterfaceInfo> {
    Vec::new()
}

#[cfg(windows)]
pub fn detect_physical_interface_with_pref(
    preferred_name: Option<&str>,
) -> Option<PhysicalInterfaceInfo> {
    use windows::Win32::NetworkManagement::IpHelper::{GetIpForwardTable, MIB_IPFORWARDTABLE};

    let adapters = list_physical_interfaces();
    if adapters.is_empty() {
        return None;
    }

    if let Some(pref) = preferred_name {
        let trimmed = pref.trim();
        if !trimmed.is_empty() {
            if let Some(found) = adapters
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(trimmed))
            {
                return Some(found.clone());
            }
        }
    }

    let mut f_size = 0u32;
    let _ = unsafe { GetIpForwardTable(None, &mut f_size, false) };
    if f_size > 0 {
        let mut f_buf = vec![0u8; f_size as usize];
        let table = f_buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
        if unsafe { GetIpForwardTable(Some(table), &mut f_size, false) } == 0 {
            let count = unsafe { (*table).dwNumEntries as usize };
            let rows = unsafe { std::slice::from_raw_parts((*table).table.as_ptr(), count) };
            let mut best: Option<(u32, &PhysicalInterfaceInfo)> = None;
            for r in rows {
                if r.dwForwardDest == 0 && r.dwForwardMask == 0 {
                    if let Some(ad) = adapters.iter().find(|a| a.if_index == r.dwForwardIfIndex) {
                        let metric = r.dwForwardMetric1;
                        if best.map(|(m, _)| metric < m).unwrap_or(true) {
                            best = Some((metric, ad));
                        }
                    }
                }
            }
            if let Some((_, ad)) = best {
                return Some(ad.clone());
            }
        }
    }

    adapters.into_iter().next()
}

#[cfg(not(windows))]
pub fn detect_physical_interface_with_pref(
    _preferred_name: Option<&str>,
) -> Option<PhysicalInterfaceInfo> {
    None
}
