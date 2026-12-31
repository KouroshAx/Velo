use crate::config::{app_data_dir, AppRule, AppSettings, SplitPolicy};
use crate::elevation::is_elevated;
use crate::tun::TunSnapshot;
use anyhow::{anyhow, Result};
use libloading::Library;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{c_char, c_void, CString};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

// =============================================================================
// WinDivert 2.2.2 FFI bindings — verified byte-for-byte against include/windivert.h
// =============================================================================

#[cfg(windows)]
const INVALID_HANDLE_VALUE: isize = -1;

const WINDIVERT_LAYER_NETWORK: u32 = 0;
const WINDIVERT_LAYER_FLOW: u32 = 2;
const WINDIVERT_LAYER_SOCKET: u32 = 3;

const WINDIVERT_EVENT_FLOW_ESTABLISHED: u8 = 1;
const WINDIVERT_EVENT_FLOW_DELETED: u8 = 2;
const WINDIVERT_EVENT_SOCKET_BIND: u8 = 3;
const WINDIVERT_EVENT_SOCKET_CONNECT: u8 = 4;
const WINDIVERT_EVENT_SOCKET_CLOSE: u8 = 7;

const WINDIVERT_FLAG_SNIFF: u64 = 0x0001;
const WINDIVERT_FLAG_RECV_ONLY: u64 = 0x0004;

const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
const WINDIVERT_PARAM_QUEUE_TIME: u32 = 1;
const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;

const WINDIVERT_SHUTDOWN_RECV: u32 = 0x1;
const WINDIVERT_SHUTDOWN_BOTH: u32 = 0x3;

/// Process names that must NEVER propagate their tunnel rule to child processes or install
/// folders — e.g., tunneling `steam.exe` must NOT tunnel Call of Duty or other launched games!
const NO_INHERIT_PARENTS: &[&str] = &[
    "explorer.exe",
    "services.exe",
    "svchost.exe",
    "wininit.exe",
    "steam.exe",
    "steamservice.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "battle.net.exe",
    "agent.exe",
    "eadesktop.exe",
    "eabackgroundservice.exe",
    "upc.exe",
    "ubisoftconnect.exe",
    "riotclientservices.exe",
    "riotclientux.exe",
    "galaxyclient.exe",
    "xboxpcapp.exe",
    "playnite.desktopapp.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "windowsterminal.exe",
];

#[inline]
fn is_no_inherit_parent(exe_lower: &str) -> bool {
    NO_INHERIT_PARENTS.contains(&exe_lower)
}

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// Safe TCP MSS clamp below 1500 MTU + VLESS/Reality overhead to prevent LSO/fragmentation stalls
const CLAMPED_TCP_MSS: u16 = 1360;

/// Exact 80-byte `WINDIVERT_ADDRESS` struct matching `include/windivert.h`
#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    timestamp: i64,
    flags: u32,
    reserved2: u32,
    data: [u8; 64],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        Self {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            data: [0u8; 64],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertDataNetwork {
    if_idx: u32,
    sub_if_idx: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertDataFlow {
    endpoint_id: u64,
    parent_endpoint_id: u64,
    process_id: u32,
    local_addr: [u32; 4],
    remote_addr: [u32; 4],
    local_port: u16,
    remote_port: u16,
    protocol: u8,
}

impl WinDivertAddress {
    #[inline]
    fn event(&self) -> u8 {
        ((self.flags >> 8) & 0xFF) as u8
    }
    #[inline]
    fn is_ipv6(&self) -> bool {
        (self.flags & (1 << 20)) != 0
    }
    #[inline]
    fn set_outbound(&mut self, outbound: bool) {
        if outbound {
            self.flags |= 1 << 17;
        } else {
            self.flags &= !(1 << 17);
        }
    }
    #[inline]
    fn set_impostor(&mut self, impostor: bool) {
        if impostor {
            self.flags |= 1 << 19;
        } else {
            self.flags &= !(1 << 19);
        }
    }
    #[inline]
    fn set_loopback(&mut self, loopback: bool) {
        if loopback {
            self.flags |= 1 << 18;
        } else {
            self.flags &= !(1 << 18);
        }
    }
    #[inline]
    fn clear_checksum_flags(&mut self) {
        // Clear IPChecksum (21), TCPChecksum (22), UDPChecksum (23) so CalcChecksums always recomputes
        self.flags &= !((1 << 21) | (1 << 22) | (1 << 23));
    }
    #[inline]
    fn network(&self) -> WinDivertDataNetwork {
        unsafe { std::ptr::read_unaligned(self.data.as_ptr() as *const WinDivertDataNetwork) }
    }
    #[inline]
    fn set_network(&mut self, net: WinDivertDataNetwork) {
        unsafe {
            std::ptr::write_unaligned(self.data.as_mut_ptr() as *mut WinDivertDataNetwork, net);
        }
    }
    #[inline]
    fn flow(&self) -> WinDivertDataFlow {
        unsafe { std::ptr::read_unaligned(self.data.as_ptr() as *const WinDivertDataFlow) }
    }
}

type FnOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> isize;
type FnRecv =
    unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnSend =
    unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnShutdown = unsafe extern "C" fn(isize, u32) -> i32;
type FnClose = unsafe extern "C" fn(isize) -> i32;
type FnSetParam = unsafe extern "C" fn(isize, u32, u64) -> i32;
type FnCalcChecksums =
    unsafe extern "C" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> i32;

struct WinDivertApi {
    _lib: Library,
    open: FnOpen,
    recv: FnRecv,
    send: FnSend,
    shutdown: FnShutdown,
    close: FnClose,
    set_param: FnSetParam,
    calc_checksums: FnCalcChecksums,
}

unsafe impl Send for WinDivertApi {}
unsafe impl Sync for WinDivertApi {}

static WINDIVERT_API: OnceLock<WinDivertApi> = OnceLock::new();
static FIREWALL_RULE_ADDED: AtomicBool = AtomicBool::new(false);

fn load_windivert_api() -> Result<&'static WinDivertApi> {
    if let Some(api) = WINDIVERT_API.get() {
        return Ok(api);
    }

    let dll_path = DivertManager::locate_file("WinDivert.dll").ok_or_else(|| {
        anyhow!(
            "WinDivert.dll not found next to velo.exe or in {}",
            app_data_dir().join("bin").display()
        )
    })?;

    if DivertManager::locate_file("WinDivert64.sys").is_none() {
        return Err(anyhow!(
            "WinDivert64.sys not found next to WinDivert.dll or in {}",
            app_data_dir().join("bin").display()
        ));
    }

    unsafe {
        let lib = Library::new(&dll_path)
            .map_err(|e| anyhow!("Failed to load WinDivert.dll: {}", e))?;
        let open: FnOpen = *lib.get(b"WinDivertOpen\0")?;
        let recv: FnRecv = *lib.get(b"WinDivertRecv\0")?;
        let send: FnSend = *lib.get(b"WinDivertSend\0")?;
        let shutdown: FnShutdown = *lib.get(b"WinDivertShutdown\0")?;
        let close: FnClose = *lib.get(b"WinDivertClose\0")?;
        let set_param: FnSetParam = *lib.get(b"WinDivertSetParam\0")?;
        let calc_checksums: FnCalcChecksums = *lib.get(b"WinDivertHelperCalcChecksums\0")?;
        let _ = WINDIVERT_API.set(WinDivertApi {
            _lib: lib,
            open,
            recv,
            send,
            shutdown,
            close,
            set_param,
            calc_checksums,
        });
    }

    WINDIVERT_API
        .get()
        .ok_or_else(|| anyhow!("Failed to initialize WinDivert API"))
}

// =============================================================================
// Shared Runtime State (Rule Table, Process Tree, Fast Caches, TCP NAT, UDP)
// =============================================================================

#[derive(Clone)]
struct SplitRuleSet {
    policy: SplitPolicy,
    target_exes: HashSet<String>,    // lowercase exe names matching policy
    opposite_exes: HashSet<String>,  // explicit opposite rules (override parent/dir inheritance)
    target_dirs: Vec<String>,        // lowercase app install directory prefixes (non-launcher apps only)
    lan_bypass: bool,
    block_quic: bool,
    block_ipv6: bool,
    primary_dns: Ipv4Addr,
    bypass_ips: HashSet<u32>, // host-order IPv4s (u32::from(Ipv4Addr))
}

fn extract_app_install_dir(path: &str, exe_lower: &str) -> Option<String> {
    // Never treat a game launcher's folder (e.g. C:\Program Files (x86)\Steam\) or shell folder
    // as a directory-wide tunnel prefix, otherwise every game installed under it gets tunneled!
    if is_no_inherit_parent(exe_lower) {
        return None;
    }
    let norm = path.trim().replace('/', "\\").to_ascii_lowercase();
    let idx = norm.rfind('\\')?;
    let dir = &norm[..=idx]; // includes trailing '\'
    const GENERIC_DIRS: &[&str] = &[
        "c:\\windows\\",
        "c:\\windows\\system32\\",
        "c:\\windows\\syswow64\\",
        "c:\\program files\\",
        "c:\\program files (x86)\\",
        "c:\\program files\\common files\\",
        "c:\\program files (x86)\\common files\\",
        "c:\\",
    ];
    if GENERIC_DIRS.contains(&dir) || dir.len() < 12 {
        return None;
    }
    if dir.ends_with("\\appdata\\local\\programs\\")
        || dir.ends_with("\\appdata\\local\\")
        || dir.ends_with("\\appdata\\roaming\\")
        || dir.ends_with("\\desktop\\")
        || dir.ends_with("\\downloads\\")
        || dir.contains("\\steam\\")
        || dir.contains("\\steamapps\\")
        || dir.contains("\\epic games\\")
        || dir.contains("\\riot games\\")
        || dir.contains("\\battle.net\\")
    {
        return None;
    }
    Some(dir.to_string())
}

impl SplitRuleSet {
    fn from_config(
        policy: &SplitPolicy,
        app_rules: &[AppRule],
        server_host: &str,
        settings: &AppSettings,
    ) -> Self {
        let mut target_exes = HashSet::new();
        let mut opposite_exes = HashSet::new();
        let mut target_dirs = Vec::new();

        for r in app_rules {
            let exe = r.exe_name.trim().to_ascii_lowercase();
            if exe.is_empty() {
                continue;
            }
            let selected = match policy {
                SplitPolicy::Include => r.tunneled,
                SplitPolicy::Exclude => !r.tunneled,
            };
            if !selected {
                opposite_exes.insert(exe);
                continue;
            }
            target_exes.insert(exe.clone());
            if let Some(ref p) = r.path {
                if let Some(dir) = extract_app_install_dir(p, &exe) {
                    if !target_dirs.contains(&dir) {
                        target_dirs.push(dir);
                    }
                }
            }
        }

        let primary_dns = settings
            .primary_dns
            .trim()
            .parse::<Ipv4Addr>()
            .unwrap_or(Ipv4Addr::new(1, 1, 1, 1));

        let mut bypass_ips = HashSet::new();
        for ip in resolve_ipv4s(server_host) {
            bypass_ips.insert(u32::from(ip));
        }

        Self {
            policy: *policy,
            target_exes,
            opposite_exes,
            target_dirs,
            lan_bypass: settings.lan_bypass,
            block_quic: settings.block_quic,
            block_ipv6: settings.block_ipv6,
            primary_dns,
            bypass_ips,
        }
    }

    #[inline]
    fn matches_single(&self, exe_lower: &str, path_lower: Option<&str>) -> bool {
        if self.target_exes.contains(exe_lower) {
            return true;
        }
        if let Some(p) = path_lower {
            if p.contains("\\steamapps\\")
                || p.contains("\\epic games\\")
                || p.contains("\\riot games\\")
            {
                return false;
            }
            if self.target_dirs.iter().any(|dir| p.starts_with(dir)) {
                return true;
            }
        }
        false
    }

    fn is_noop(&self) -> bool {
        self.policy == SplitPolicy::Include
            && self.target_exes.is_empty()
            && self.target_dirs.is_empty()
    }
}

#[derive(Clone)]
struct ProcNode {
    exe_lower: String,
    parent_pid: u32,
}

struct ProcessTreeCache {
    by_pid: HashMap<u32, ProcNode>,
    last_refresh: Instant,
}

impl ProcessTreeCache {
    fn new() -> Self {
        Self {
            by_pid: snapshot_process_tree(),
            last_refresh: Instant::now(),
        }
    }

    fn maybe_refresh(&mut self, missing_pid: Option<u32>) {
        let elapsed = self.last_refresh.elapsed();
        let need = if let Some(pid) = missing_pid {
            !self.by_pid.contains_key(&pid) && elapsed > Duration::from_millis(250)
        } else {
            elapsed > Duration::from_secs(3)
        };
        if need {
            self.by_pid = snapshot_process_tree();
            self.last_refresh = Instant::now();
        }
    }
}

#[derive(Clone, Copy)]
struct TcpNatEntry {
    local_ip: u32,    // host-order IPv4
    client_port: u16, // host-order
    orig_dst: u32,    // host-order IPv4
    orig_dport: u16,  // host-order
    last_seen: Instant,
    closing: bool,
}

struct UdpOutboundPkt {
    orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
    payload: Vec<u8>,
}

struct UdpSessionHandle {
    tx: mpsc::Sender<UdpOutboundPkt>,
    last_seen: Instant,
}

struct DivertShared {
    running: AtomicBool,
    draining: AtomicBool,
    socks_port: AtomicU16,
    self_pid: u32,
    xray_pid: AtomicU32,
    rules: RwLock<SplitRuleSet>,
    /// `(protocol, local_port)` -> `(pid, timestamp)` from SOCKET/FLOW events
    port_pid: RwLock<HashMap<(u8, u16), (u32, Instant)>>,
    /// Fast negative+positive cache: `(protocol, local_port)` -> `(should_tunnel, timestamp)`
    port_verdict: RwLock<HashMap<(u8, u16), (bool, Instant)>>,
    /// Fast negative+positive cache: `pid` -> `(should_tunnel, timestamp)` (with parent/dir inheritance!)
    pid_verdict: RwLock<HashMap<u32, (bool, Instant)>>,
    /// Cached `pid` -> lowercase full image path
    pid_path: RwLock<HashMap<u32, (Option<String>, Instant)>>,
    /// Snapshot of `pid -> (exe_lower, parent_pid)` for zero-syscall parent-tree walking
    proc_tree: Mutex<ProcessTreeCache>,
    /// `(local_ip_u32, client_port)` -> `TcpNatEntry` (RwLock so data-path reads run in parallel!)
    tcp_nat: RwLock<HashMap<(u32, u16), TcpNatEntry>>,
    /// `(local_ip_u32, client_port)` -> `UdpSessionHandle`
    udp_sessions: Mutex<HashMap<(u32, u16), UdpSessionHandle>>,
    rx_bytes: AtomicU64,
    tx_bytes: AtomicU64,
    active_tcp: AtomicU32,
    active_udp: AtomicU32,
    logs: Mutex<VecDeque<String>>,
}

impl DivertShared {
    fn push_log(&self, msg: String) {
        let mut q = self.logs.lock();
        if q.len() >= 120 {
            q.pop_front();
        }
        q.push_back(msg);
    }

    fn invalidate_verdicts(&self) {
        self.pid_verdict.write().clear();
        self.port_verdict.write().clear();
    }

    fn lookup_full_path_lower(&self, pid: u32) -> Option<String> {
        let now = Instant::now();
        {
            let cache = self.pid_path.read();
            if let Some((path, ts)) = cache.get(&pid) {
                if now.duration_since(*ts) < Duration::from_secs(20) {
                    return path.clone();
                }
            }
        }
        let path = query_pid_full_path_lower(pid);
        let mut cache = self.pid_path.write();
        if cache.len() > 2048 {
            cache.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(20));
        }
        cache.insert(pid, (path.clone(), now));
        path
    }

    /// Evaluates whether `pid` should be tunneled, walking up to 6 parent processes AND checking
    /// install-directory prefixes (so e.g. `Antigravity.exe` automatically tunnels `language_server.exe`,
    /// `cmd.exe` tunnels child CLI tools, and `Steam` tunnels helper subprocesses!).
    fn eval_pid_tunnel(&self, pid: u32) -> bool {
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return false;
        }
        let xp = self.xray_pid.load(Ordering::Relaxed);
        if xp != 0 && pid == xp {
            return false;
        }

        let now = Instant::now();
        {
            let cache = self.pid_verdict.read();
            if let Some((verdict, ts)) = cache.get(&pid) {
                if now.duration_since(*ts) < Duration::from_secs(12) {
                    return *verdict;
                }
            }
        }

        let rules = self.rules.read().clone();
        if rules.is_noop() {
            return false;
        }

        // Collect immediate exe + full path + up to 6 ancestors from cached ToolHelp tree
        let full_path = self.lookup_full_path_lower(pid);
        let immediate_exe = full_path
            .as_deref()
            .and_then(|p| p.rsplit('\\').next())
            .map(ToOwned::to_owned);

        // Hard self-protection: never tunnel velo.exe or xray.exe regardless of parent
        if matches!(immediate_exe.as_deref(), Some("velo.exe") | Some("xray.exe")) {
            self.pid_verdict.write().insert(pid, (false, now));
            return false;
        }

        // Explicit opposite rule on this exact exe always overrides parent/directory inheritance
        if let Some(ref imm) = immediate_exe {
            if rules.opposite_exes.contains(imm) {
                let verdict = match rules.policy {
                    SplitPolicy::Include => false,
                    SplitPolicy::Exclude => true,
                };
                self.pid_verdict.write().insert(pid, (verdict, now));
                return verdict;
            }
        }

        let mut chain: Vec<(String, Option<String>)> = Vec::with_capacity(6);
        {
            let mut tree = self.proc_tree.lock();
            tree.maybe_refresh(Some(pid));

            let mut cur_pid = pid;
            let mut visited = [0u32; 6];
            for hop in 0..6 {
                if cur_pid == 0 || cur_pid == 4 || visited[..hop].contains(&cur_pid) {
                    break;
                }
                visited[hop] = cur_pid;

                let (exe, parent) = if let Some(node) = tree.by_pid.get(&cur_pid) {
                    (Some(node.exe_lower.clone()), node.parent_pid)
                } else if hop == 0 {
                    (immediate_exe.clone(), 0)
                } else {
                    (None, 0)
                };

                if let Some(exe_name) = exe {
                    // Stop walking at shell / game-launcher boundaries so e.g. `steam.exe` NEVER
                    // propagates its VPN rule onto Call of Duty or other games it launches!
                    if hop > 0 && is_no_inherit_parent(&exe_name) {
                        break;
                    }
                    let path = if hop == 0 {
                        full_path.clone()
                    } else {
                        self.lookup_full_path_lower(cur_pid)
                    };
                    chain.push((exe_name, path));
                }

                if parent == 0 || parent == cur_pid {
                    break;
                }
                cur_pid = parent;
            }
        }

        // Check self + any ancestor against target rules (exe name OR install directory prefix)
        let matched_any = chain
            .iter()
            .any(|(exe, path)| rules.matches_single(exe, path.as_deref()));

        let verdict = match rules.policy {
            SplitPolicy::Include => matched_any,
            SplitPolicy::Exclude => !matched_any,
        };

        let mut cache = self.pid_verdict.write();
        if cache.len() > 2048 {
            cache.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(12));
        }
        cache.insert(pid, (verdict, now));
        verdict
    }

    fn lookup_pid_for_port(&self, proto: u8, local_port: u16, prefer_v6: bool) -> Option<u32> {
        let now = Instant::now();
        {
            let map = self.port_pid.read();
            if let Some((pid, ts)) = map.get(&(proto, local_port)) {
                if now.duration_since(*ts) < Duration::from_secs(90) {
                    return Some(*pid);
                }
            }
        }

        // Instant fallback via Win32 IP Helper API (checks both IPv4 & IPv6/dual-stack tables!)
        let pid = lookup_pid_iphelper(proto, local_port, prefer_v6)?;
        let mut map = self.port_pid.write();
        if map.len() > 8192 {
            map.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(90));
        }
        map.insert((proto, local_port), (pid, now));
        Some(pid)
    }

    /// Ultra-fast cached verdict for `(proto, local_port)` — negative-caches KNOWN non-VPN sockets
    /// so games and other apps NEVER pay repeated syscalls, while NEVER negative-caching `None`
    /// (unresolved sockets) so brief SOCKET-vs-NETWORK races cannot leak browser traffic for 10s!
    fn should_tunnel_port(
        &self,
        proto: u8,
        local_port: u16,
        prefer_v6: bool,
        retry_on_miss: bool,
    ) -> bool {
        let now = Instant::now();
        {
            let vmap = self.port_verdict.read();
            if let Some((verdict, ts)) = vmap.get(&(proto, local_port)) {
                if now.duration_since(*ts) < Duration::from_secs(10) {
                    return *verdict;
                }
            }
        }

        if self.rules.read().is_noop() {
            return false;
        }

        let mut pid_opt = self.lookup_pid_for_port(proto, local_port, prefer_v6);
        if pid_opt.is_none() && retry_on_miss {
            // Brief retry to beat the microsecond race between NETWORK packet arrival and
            // SOCKET_CONNECT/FLOW_ESTABLISHED event delivery on brand-new browser sockets.
            for _ in 0..2 {
                std::thread::sleep(Duration::from_micros(250));
                pid_opt = self.lookup_pid_for_port(proto, local_port, prefer_v6);
                if pid_opt.is_some() {
                    break;
                }
            }
        }

        let Some(pid) = pid_opt else {
            // Do NOT cache `false` when PID could not be resolved yet!
            return false;
        };

        let verdict = self.eval_pid_tunnel(pid);
        let mut vmap = self.port_verdict.write();
        if vmap.len() > 8192 {
            vmap.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(10));
        }
        vmap.insert((proto, local_port), (verdict, now));
        verdict
    }
}

struct ActiveSession {
    shared: Arc<DivertShared>,
    net_handle: isize,
    flow_handle: isize,
    sock_handle: isize,
    threads: Vec<JoinHandle<()>>,
    runtime_abort: Arc<tokio::sync::Notify>,
}

pub struct DivertManager {
    session: Mutex<Option<ActiveSession>>,
    logs: Mutex<VecDeque<String>>,
}

impl DivertManager {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
            logs: Mutex::new(VecDeque::with_capacity(120)),
        }
    }

    pub fn locate_file(name: &str) -> Option<PathBuf> {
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

    pub fn is_available() -> bool {
        Self::locate_file("WinDivert.dll").is_some()
            && Self::locate_file("WinDivert64.sys").is_some()
    }

    pub fn is_active(&self) -> bool {
        self.session.lock().is_some()
    }

    pub fn poll_logs(&self) -> Vec<String> {
        let mut out = Vec::new();
        {
            let mut q = self.logs.lock();
            while let Some(line) = q.pop_front() {
                out.push(line);
            }
        }
        if let Some(sess) = self.session.lock().as_ref() {
            let mut sq = sess.shared.logs.lock();
            while let Some(line) = sq.pop_front() {
                out.push(line);
            }
        }
        out
    }

    pub fn stats(&self) -> TunSnapshot {
        let guard = self.session.lock();
        if let Some(sess) = guard.as_ref() {
            let rx = sess.shared.rx_bytes.load(Ordering::Relaxed);
            let tx = sess.shared.tx_bytes.load(Ordering::Relaxed);
            let flows = sess
                .shared
                .active_tcp
                .load(Ordering::Relaxed)
                .saturating_add(sess.shared.active_udp.load(Ordering::Relaxed));
            TunSnapshot {
                active: sess.shared.running.load(Ordering::Acquire),
                backend: "WinDivert Zero-Adapter Split".into(),
                rx_bytes: rx,
                tx_bytes: tx,
                active_flows: flows,
            }
        } else {
            TunSnapshot {
                active: false,
                backend: "Idle".into(),
                rx_bytes: 0,
                tx_bytes: 0,
                active_flows: 0,
            }
        }
    }

    pub fn update_rules(&self, split_policy: &SplitPolicy, app_rules: &[AppRule]) -> Result<()> {
        let guard = self.session.lock();
        if let Some(sess) = guard.as_ref() {
            {
                let mut rules = sess.shared.rules.write();
                rules.policy = *split_policy;
                rules.target_exes.clear();
                rules.opposite_exes.clear();
                rules.target_dirs.clear();
                for r in app_rules {
                    let exe = r.exe_name.trim().to_ascii_lowercase();
                    if exe.is_empty() {
                        continue;
                    }
                    let selected = match split_policy {
                        SplitPolicy::Include => r.tunneled,
                        SplitPolicy::Exclude => !r.tunneled,
                    };
                    if !selected {
                        rules.opposite_exes.insert(exe);
                        continue;
                    }
                    rules.target_exes.insert(exe.clone());
                    if let Some(ref p) = r.path {
                        if let Some(dir) = extract_app_install_dir(p, &exe) {
                            if !rules.target_dirs.contains(&dir) {
                                rules.target_dirs.push(dir);
                            }
                        }
                    }
                }
            }
            sess.shared.invalidate_verdicts();
            let r = sess.shared.rules.read();
            let mut exes: Vec<&String> = r.target_exes.iter().collect();
            exes.sort();
            sess.shared.push_log(format!(
                "[divert] Updated Split rules ({:?}): {} apps [{}], quic_block={}, ipv6_block={}",
                r.policy,
                exes.len(),
                exes.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
                r.block_quic,
                r.block_ipv6
            ));
        }
        Ok(())
    }

    pub fn hot_swap_socks(
        &self,
        new_socks_port: u16,
        new_xray_pid: Option<u32>,
        new_server_host: &str,
    ) -> Result<()> {
        let guard = self.session.lock();
        if let Some(sess) = guard.as_ref() {
            {
                let mut rules = sess.shared.rules.write();
                for ip in resolve_ipv4s(new_server_host) {
                    rules.bypass_ips.insert(u32::from(ip));
                }
            }
            if let Some(pid) = new_xray_pid {
                sess.shared.xray_pid.store(pid, Ordering::Release);
            }
            sess.shared
                .socks_port
                .store(new_socks_port, Ordering::Release);
            sess.shared.invalidate_verdicts();
            sess.shared.udp_sessions.lock().clear();
        }
        Ok(())
    }

    #[cfg(windows)]
    pub fn start(
        &self,
        split_policy: &SplitPolicy,
        app_rules: &[AppRule],
        server_host: &str,
        settings: &AppSettings,
        xray_pid: Option<u32>,
        rt_handle: tokio::runtime::Handle,
    ) -> Result<()> {
        if !is_elevated() {
            return Err(anyhow!(
                "Administrator privileges are required for Per-App Split Tunnel. Click 'Elevate' or switch to System Proxy."
            ));
        }

        self.stop();

        let api = load_windivert_api()?;

        // Ensure Windows Firewall allows inbound redirected TCP packets to our own velo.exe
        ensure_firewall_allow_velo();

        // Bind local TCP redirect server on 0.0.0.0:0
        let std_listener = std::net::TcpListener::bind("0.0.0.0:0")
            .map_err(|e| anyhow!("Failed to bind local split redirect listener: {e}"))?;
        std_listener.set_nonblocking(true)?;
        let proxy_port = std_listener.local_addr()?.port();

        let rules = SplitRuleSet::from_config(split_policy, app_rules, server_host, settings);
        let shared = Arc::new(DivertShared {
            running: AtomicBool::new(true),
            draining: AtomicBool::new(false),
            socks_port: AtomicU16::new(settings.socks_port),
            self_pid: std::process::id(),
            xray_pid: AtomicU32::new(xray_pid.unwrap_or(0)),
            rules: RwLock::new(rules),
            port_pid: RwLock::new(HashMap::with_capacity(512)),
            port_verdict: RwLock::new(HashMap::with_capacity(512)),
            pid_verdict: RwLock::new(HashMap::with_capacity(256)),
            pid_path: RwLock::new(HashMap::with_capacity(256)),
            proc_tree: Mutex::new(ProcessTreeCache::new()),
            tcp_nat: RwLock::new(HashMap::with_capacity(256)),
            udp_sessions: Mutex::new(HashMap::with_capacity(128)),
            rx_bytes: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            active_tcp: AtomicU32::new(0),
            active_udp: AtomicU32::new(0),
            logs: Mutex::new(VecDeque::with_capacity(120)),
        });

        // Priority -500/-499/-498 so default priority=0 WinDivert game proxies see game traffic first
        let net_filter = CString::new("outbound and !loopback and !impostor and (tcp or udp)")?;
        let flow_filter = CString::new("outbound and (tcp or udp)")?;
        let sock_filter = CString::new("tcp or udp")?;

        let net_handle = unsafe { (api.open)(net_filter.as_ptr(), WINDIVERT_LAYER_NETWORK, -500, 0) };
        if net_handle == INVALID_HANDLE_VALUE || net_handle == 0 {
            let err = std::io::Error::last_os_error();
            return Err(anyhow!(
                "Failed to open WinDivert NETWORK handle ({}). Ensure Administrator rights and WinDivert64.sys is next to WinDivert.dll.",
                err
            ));
        }

        unsafe {
            let _ = (api.set_param)(net_handle, WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
            let _ = (api.set_param)(net_handle, WINDIVERT_PARAM_QUEUE_TIME, 4000);
            let _ = (api.set_param)(net_handle, WINDIVERT_PARAM_QUEUE_SIZE, 33_554_432);
        }

        let flow_handle = unsafe {
            (api.open)(
                flow_filter.as_ptr(),
                WINDIVERT_LAYER_FLOW,
                -499,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
        };
        let sock_handle = unsafe {
            (api.open)(
                sock_filter.as_ptr(),
                WINDIVERT_LAYER_SOCKET,
                -498,
                WINDIVERT_FLAG_SNIFF | WINDIVERT_FLAG_RECV_ONLY,
            )
        };

        let runtime_abort = Arc::new(tokio::sync::Notify::new());

        // Local TCP redirect server on Tokio runtime
        {
            let sh = Arc::clone(&shared);
            let abort = Arc::clone(&runtime_abort);
            let rt_clone = rt_handle.clone();
            rt_handle.spawn(async move {
                let Ok(listener) = TcpListener::from_std(std_listener) else {
                    sh.push_log("[divert:err] Failed to adopt TCP redirect listener".into());
                    return;
                };
                loop {
                    tokio::select! {
                        _ = abort.notified() => break,
                        res = listener.accept() => {
                            match res {
                                Ok((stream, peer_addr)) => {
                                    if !sh.running.load(Ordering::Acquire) {
                                        break;
                                    }
                                    let sh_c = Arc::clone(&sh);
                                    rt_clone.spawn(async move {
                                        handle_redirected_tcp(stream, peer_addr, sh_c).await;
                                    });
                                }
                                Err(_) => {
                                    if !sh.running.load(Ordering::Acquire) {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(10)).await;
                                }
                            }
                        }
                    }
                }
            });
        }

        let mut threads = Vec::new();

        // Thread 1: SOCKET layer sniffer (catches connect()/bind() PID before first SYN/UDP!)
        if sock_handle != INVALID_HANDLE_VALUE && sock_handle != 0 {
            let sh = Arc::clone(&shared);
            threads.push(std::thread::spawn(move || {
                run_flow_or_socket_loop(api, sock_handle, sh, false);
            }));
        }

        // Thread 2: FLOW layer sniffer (catches established/deleted flows with exact PID)
        if flow_handle != INVALID_HANDLE_VALUE && flow_handle != 0 {
            let sh = Arc::clone(&shared);
            threads.push(std::thread::spawn(move || {
                run_flow_or_socket_loop(api, flow_handle, sh, true);
            }));
        }

        // Threads 3 & 4: Dual NETWORK packet workers sharing net_handle for high throughput
        for worker_idx in 0..2 {
            let sh = Arc::clone(&shared);
            let rt = rt_handle.clone();
            threads.push(std::thread::spawn(move || {
                run_network_loop(api, net_handle, proxy_port, sh, rt, worker_idx == 0);
            }));
        }

        {
            let r = shared.rules.read();
            let mut exes: Vec<&String> = r.target_exes.iter().collect();
            exes.sort();
            shared.push_log(format!(
                "[divert] Zero-Adapter Split Engine active (redirect:{proxy_port}, policy:{:?}, {} apps [{}], quic_block={}, ipv6_block={}, full-PQ SNI+ECH relay)",
                r.policy,
                exes.len(),
                exes.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
                r.block_quic,
                r.block_ipv6
            ));
        }

        *self.session.lock() = Some(ActiveSession {
            shared,
            net_handle,
            flow_handle,
            sock_handle,
            threads,
            runtime_abort,
        });
        Ok(())
    }

    #[cfg(not(windows))]
    pub fn start(
        &self,
        _split_policy: &SplitPolicy,
        _app_rules: &[AppRule],
        _server_host: &str,
        _settings: &AppSettings,
        _xray_pid: Option<u32>,
        _rt_handle: tokio::runtime::Handle,
    ) -> Result<()> {
        Err(anyhow!("WinDivert is only supported on Windows"))
    }

    pub fn stop(&self) {
        let Some(sess) = self.session.lock().take() else {
            return;
        };

        // Graceful WinDivert 2.2 shutdown:
        // 1. Enter drain mode & call WINDIVERT_SHUTDOWN_RECV on net_handle so the kernel stops
        //    queuing any new packets immediately while our worker threads drain and re-inject
        //    every remaining queued packet untouched (0 packets dropped on disconnect!).
        sess.shared.draining.store(true, Ordering::Release);
        sess.runtime_abort.notify_waiters();

        if let Some(api) = WINDIVERT_API.get() {
            unsafe {
                if sess.net_handle != 0 && sess.net_handle != -1 {
                    let _ = (api.shutdown)(sess.net_handle, WINDIVERT_SHUTDOWN_RECV);
                }
                if sess.flow_handle != 0 && sess.flow_handle != -1 {
                    let _ = (api.shutdown)(sess.flow_handle, WINDIVERT_SHUTDOWN_BOTH);
                }
                if sess.sock_handle != 0 && sess.sock_handle != -1 {
                    let _ = (api.shutdown)(sess.sock_handle, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
        }
        sess.shared.running.store(false, Ordering::Release);

        for t in sess.threads {
            let _ = t.join();
        }

        if let Some(api) = WINDIVERT_API.get() {
            unsafe {
                if sess.net_handle != 0 && sess.net_handle != -1 {
                    let _ = (api.close)(sess.net_handle);
                }
                if sess.flow_handle != 0 && sess.flow_handle != -1 {
                    let _ = (api.close)(sess.flow_handle);
                }
                if sess.sock_handle != 0 && sess.sock_handle != -1 {
                    let _ = (api.close)(sess.sock_handle);
                }
            }
        }

        sess.shared.udp_sessions.lock().clear();
        sess.shared.tcp_nat.write().clear();

        let mut logs = self.logs.lock();
        logs.push_back(
            "[divert] Zero-Adapter Split Engine stopped cleanly (0 adapters/routes touched)".into(),
        );
    }
}

// =============================================================================
// WinDivert Packet & Flow Loops
// =============================================================================

fn run_flow_or_socket_loop(
    api: &'static WinDivertApi,
    handle: isize,
    shared: Arc<DivertShared>,
    is_flow: bool,
) {
    let mut addr = WinDivertAddress::default();
    while shared.running.load(Ordering::Acquire) {
        let ok = unsafe {
            (api.recv)(
                handle,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut addr,
            )
        };
        if ok == 0 {
            if !shared.running.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
            continue;
        }

        let ev = addr.event();
        let f = addr.flow();
        if (f.protocol != IPPROTO_TCP && f.protocol != IPPROTO_UDP) || f.local_port == 0 {
            continue;
        }

        let is_add = if is_flow {
            ev == WINDIVERT_EVENT_FLOW_ESTABLISHED
        } else {
            ev == WINDIVERT_EVENT_SOCKET_BIND || ev == WINDIVERT_EVENT_SOCKET_CONNECT
        };
        let is_del = if is_flow {
            ev == WINDIVERT_EVENT_FLOW_DELETED
        } else {
            ev == WINDIVERT_EVENT_SOCKET_CLOSE
        };

        if is_add && f.process_id != 0 {
            let now = Instant::now();
            let mut map = shared.port_pid.write();
            if map.len() > 8192 {
                map.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(90));
            }
            let prev = map.insert((f.protocol, f.local_port), (f.process_id, now));
            drop(map);
            // If port was reused by a different PID, invalidate stale port verdict immediately
            if prev.map(|(old_pid, _)| old_pid != f.process_id).unwrap_or(true) {
                shared.port_verdict.write().remove(&(f.protocol, f.local_port));
            }
        } else if is_del {
            // Port closed; keep short-lived mapping until overwrite or TTL
        }
    }
}

/// Clamps TCP MSS option (kind=2, len=4) on SYN/SYN-ACK packets to `max_mss` so redirected
/// connections avoid LSO/MTU fragmentation drops on Ethernet NICs.
fn clamp_tcp_mss(pkt: &mut [u8], ihl: usize, max_mss: u16) {
    if pkt.len() < ihl + 20 {
        return;
    }
    let data_offset = ((pkt[ihl + 12] >> 4) as usize) * 4;
    if data_offset <= 20 || pkt.len() < ihl + data_offset {
        return;
    }
    let mut pos = ihl + 20;
    let end = ihl + data_offset;
    while pos < end {
        let kind = pkt[pos];
        if kind == 0 {
            break; // End of Option List
        }
        if kind == 1 {
            pos += 1; // NOP
            continue;
        }
        if pos + 1 >= end {
            break;
        }
        let opt_len = pkt[pos + 1] as usize;
        if opt_len < 2 || pos + opt_len > end {
            break;
        }
        if kind == 2 && opt_len == 4 {
            let cur_mss = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            if cur_mss > max_mss {
                pkt[pos + 2..pos + 4].copy_from_slice(&max_mss.to_be_bytes());
            }
            break;
        }
        pos += opt_len;
    }
}

fn run_network_loop(
    api: &'static WinDivertApi,
    handle: isize,
    proxy_port: u16,
    shared: Arc<DivertShared>,
    rt: tokio::runtime::Handle,
    do_gc: bool,
) {
    let mut buf = vec![0u8; 65536];
    let mut addr = WinDivertAddress::default();
    let mut last_gc = Instant::now();

    while shared.running.load(Ordering::Acquire) || shared.draining.load(Ordering::Acquire) {
        let mut recv_len: u32 = 0;
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            if !shared.running.load(Ordering::Acquire) || shared.draining.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
            continue;
        }

        let len = recv_len as usize;
        // During graceful disconnect drain, immediately pass every queued packet straight out
        // untouched (except stray packets from our closing local proxy_port).
        if shared.draining.load(Ordering::Acquire) {
            let is_proxy_reply = !addr.is_ipv6()
                && len >= 40
                && (buf[0] >> 4) == 4
                && buf[9] == IPPROTO_TCP
                && {
                    let ihl = ((buf[0] & 0x0F) as usize) * 4;
                    ihl >= 20
                        && len >= ihl + 2
                        && u16::from_be_bytes([buf[ihl], buf[ihl + 1]]) == proxy_port
                };
            if !is_proxy_reply {
                send_raw(api, handle, &buf[..len], &addr);
            }
            continue;
        }

        if len < 20 {
            send_raw(api, handle, &buf[..len], &addr);
            continue;
        }

        // Single-worker periodic lightweight GC
        if do_gc && last_gc.elapsed() > Duration::from_secs(12) {
            last_gc = Instant::now();
            let now = Instant::now();
            shared.tcp_nat.write().retain(|_, e| {
                if e.closing {
                    now.duration_since(e.last_seen) < Duration::from_secs(6)
                } else {
                    now.duration_since(e.last_seen) < Duration::from_secs(300)
                }
            });
            shared
                .udp_sessions
                .lock()
                .retain(|_, s| now.duration_since(s.last_seen) < Duration::from_secs(90));
        }

        // IPv6: per-app IPv6 leak block ONLY for matched VPN apps; non-VPN apps pass untouched!
        if addr.is_ipv6() {
            if len >= 48 {
                let next_hdr = buf[6];
                if next_hdr == IPPROTO_TCP || next_hdr == IPPROTO_UDP {
                    let sport = u16::from_be_bytes([buf[40], buf[41]]);
                    let block_v6 = shared.rules.read().block_ipv6;
                    if block_v6 && shared.should_tunnel_port(next_hdr, sport, true, true) {
                        // For IPv6 TCP, inject an immediate TCP RST so browsers (Chrome/Firefox)
                        // fall back to IPv4 in <1ms instead of waiting 250ms for Happy Eyeballs!
                        if next_hdr == IPPROTO_TCP && len >= 60 {
                            let dport = u16::from_be_bytes([buf[42], buf[43]]);
                            let seq = u32::from_be_bytes([buf[44], buf[45], buf[46], buf[47]]);
                            let ack = u32::from_be_bytes([buf[48], buf[49], buf[50], buf[51]]);
                            let flags = buf[53];
                            if (flags & 0x04) == 0 {
                                let mut src_v6 = [0u8; 16];
                                let mut dst_v6 = [0u8; 16];
                                src_v6.copy_from_slice(&buf[8..24]);
                                dst_v6.copy_from_slice(&buf[24..40]);
                                inject_inbound_tcp_rst_v6(
                                    api,
                                    handle,
                                    &dst_v6,
                                    dport,
                                    &src_v6,
                                    sport,
                                    seq,
                                    ack,
                                    (flags & 0x02) != 0,
                                    addr.network(),
                                );
                            }
                        }
                        continue;
                    }
                }
            }
            send_raw(api, handle, &buf[..len], &addr);
            continue;
        }

        let version = buf[0] >> 4;
        let ihl = ((buf[0] & 0x0F) as usize) * 4;
        if version != 4 || ihl < 20 || len < ihl + 8 {
            send_raw(api, handle, &buf[..len], &addr);
            continue;
        }

        let proto = buf[9];
        let src_ip = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let dst_ip = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);

        if proto == IPPROTO_TCP {
            if len < ihl + 20 {
                send_raw(api, handle, &buf[..len], &addr);
                continue;
            }
            let sport = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            let dport = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);
            let tcp_flags = buf[ihl + 13];
            let has_syn = (tcp_flags & 0x02) != 0;
            let is_syn_only = has_syn && (tcp_flags & 0x10) == 0;
            let is_fin_or_rst = (tcp_flags & 0x05) != 0;

            // CASE 1: Reply from our local TCP redirect server (Src = L:proxy_port, Dst = R:C)
            if sport == proxy_port {
                let nat_opt = {
                    let nat = shared.tcp_nat.read();
                    nat.get(&(src_ip, dport)).copied()
                };
                if let Some(entry) = nat_opt {
                    if is_fin_or_rst {
                        if let Some(e) = shared.tcp_nat.write().get_mut(&(src_ip, dport)) {
                            e.closing = true;
                            e.last_seen = Instant::now();
                        }
                    }
                    // Fix LSO sentinel IP Total Length == 0 before inbound injection
                    if u16::from_be_bytes([buf[2], buf[3]]) == 0 && len <= 65535 {
                        buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                    }
                    if has_syn {
                        clamp_tcp_mss(&mut buf[..len], ihl, CLAMPED_TCP_MSS);
                    }
                    buf[12..16].copy_from_slice(&entry.orig_dst.to_be_bytes());
                    buf[16..20].copy_from_slice(&entry.local_ip.to_be_bytes());
                    buf[ihl..ihl + 2].copy_from_slice(&entry.orig_dport.to_be_bytes());
                    buf[ihl + 2..ihl + 4].copy_from_slice(&entry.client_port.to_be_bytes());
                    let mut in_addr = addr;
                    in_addr.set_outbound(false);
                    in_addr.set_impostor(false);
                    in_addr.set_loopback(false);
                    in_addr.clear_checksum_flags();
                    unsafe {
                        let _ = (api.calc_checksums)(
                            buf.as_mut_ptr() as *mut c_void,
                            recv_len,
                            &mut in_addr,
                            0,
                        );
                    }
                    send_raw(api, handle, &buf[..len], &in_addr);
                }
                continue;
            }

            // CASE 2: Fast read-path check for already-redirected TCP socket
            let existing_entry = shared.tcp_nat.read().get(&(src_ip, sport)).copied();
            let redirect = if let Some(entry) = existing_entry {
                if entry.orig_dst == dst_ip && entry.orig_dport == dport {
                    if is_fin_or_rst {
                        if let Some(e) = shared.tcp_nat.write().get_mut(&(src_ip, sport)) {
                            e.closing = true;
                            e.last_seen = Instant::now();
                        }
                    } else if entry.last_seen.elapsed() > Duration::from_secs(30) {
                        // Keep long-lived active connections alive past the 300s GC window!
                        if let Some(e) = shared.tcp_nat.write().get_mut(&(src_ip, sport)) {
                            e.last_seen = Instant::now();
                        }
                    }
                    true
                } else if is_syn_only {
                    // Port reused for a new destination
                    shared.tcp_nat.write().remove(&(src_ip, sport));
                    if !should_bypass_ipv4(dst_ip, dport, &shared.rules.read())
                        && shared.should_tunnel_port(IPPROTO_TCP, sport, false, true)
                    {
                        shared.tcp_nat.write().insert(
                            (src_ip, sport),
                            TcpNatEntry {
                                local_ip: src_ip,
                                client_port: sport,
                                orig_dst: dst_ip,
                                orig_dport: dport,
                                last_seen: Instant::now(),
                                closing: false,
                            },
                        );
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else if is_syn_only {
                // Brand-new TCP SYN: retry briefly on miss so SOCKET/FLOW never loses the race
                if !should_bypass_ipv4(dst_ip, dport, &shared.rules.read())
                    && shared.should_tunnel_port(IPPROTO_TCP, sport, false, true)
                {
                    shared.tcp_nat.write().insert(
                        (src_ip, sport),
                        TcpNatEntry {
                            local_ip: src_ip,
                            client_port: sport,
                            orig_dst: dst_ip,
                            orig_dport: dport,
                            last_seen: Instant::now(),
                            closing: false,
                        },
                    );
                    true
                } else {
                    false
                }
            } else if !is_fin_or_rst
                && !should_bypass_ipv4(dst_ip, dport, &shared.rules.read())
                && shared.should_tunnel_port(IPPROTO_TCP, sport, false, false)
            {
                // Pre-existing un-tunneled TCP socket (e.g. Chrome HTTP/2 keep-alive opened BEFORE
                // connecting Velo!). Reset it locally so the browser opens a fresh tunneled SYN
                // immediately instead of leaking on the real ISP IP!
                let ack_num = u32::from_be_bytes([
                    buf[ihl + 8],
                    buf[ihl + 9],
                    buf[ihl + 10],
                    buf[ihl + 11],
                ]);
                inject_inbound_tcp_rst_v4(
                    api,
                    handle,
                    dst_ip,
                    dport,
                    src_ip,
                    sport,
                    ack_num,
                    addr.network(),
                );
                continue;
            } else {
                false
            };

            if redirect {
                if u16::from_be_bytes([buf[2], buf[3]]) == 0 && len <= 65535 {
                    buf[2..4].copy_from_slice(&(len as u16).to_be_bytes());
                }
                if has_syn {
                    clamp_tcp_mss(&mut buf[..len], ihl, CLAMPED_TCP_MSS);
                }
                buf[12..16].copy_from_slice(&dst_ip.to_be_bytes());
                buf[16..20].copy_from_slice(&src_ip.to_be_bytes());
                buf[ihl..ihl + 2].copy_from_slice(&sport.to_be_bytes());
                buf[ihl + 2..ihl + 4].copy_from_slice(&proxy_port.to_be_bytes());
                let mut in_addr = addr;
                in_addr.set_outbound(false);
                in_addr.set_impostor(false);
                in_addr.set_loopback(false);
                in_addr.clear_checksum_flags();
                unsafe {
                    let _ = (api.calc_checksums)(
                        buf.as_mut_ptr() as *mut c_void,
                        recv_len,
                        &mut in_addr,
                        0,
                    );
                }
                send_raw(api, handle, &buf[..len], &in_addr);
                continue;
            }

            // Non-matched app: immediate untouched passthrough!
            send_raw(api, handle, &buf[..len], &addr);
            continue;
        }

        if proto == IPPROTO_UDP {
            let sport = u16::from_be_bytes([buf[ihl], buf[ihl + 1]]);
            let dport = u16::from_be_bytes([buf[ihl + 2], buf[ihl + 3]]);

            if is_always_local_ipv4(dst_ip) {
                send_raw(api, handle, &buf[..len], &addr);
                continue;
            }
            let is_dns = dport == 53;
            if !is_dns && should_bypass_ipv4(dst_ip, dport, &shared.rules.read()) {
                send_raw(api, handle, &buf[..len], &addr);
                continue;
            }

            // Retry briefly on miss for QUIC (UDP/443) and DNS (UDP/53) so browser HTTP/3 QUIC
            // packets can NEVER slip out to the real ISP before SOCKET_BIND/FLOW registers!
            let retry_udp = dport == 443 || dport == 53;
            if !shared.should_tunnel_port(IPPROTO_UDP, sport, false, retry_udp) {
                send_raw(api, handle, &buf[..len], &addr);
                continue;
            }

            if dport == 443 && shared.rules.read().block_quic {
                continue;
            }

            let udp_payload_start = ihl + 8;
            if len <= udp_payload_start {
                continue;
            }
            let payload = buf[udp_payload_start..len].to_vec();
            let orig_dst_ip = Ipv4Addr::from(dst_ip);
            let local_ip = Ipv4Addr::from(src_ip);
            let net_info = addr.network();

            let tx = {
                let mut sessions = shared.udp_sessions.lock();
                if let Some(existing) = sessions.get_mut(&(src_ip, sport)) {
                    existing.last_seen = Instant::now();
                    existing.tx.clone()
                } else {
                    let (tx, rx) = mpsc::channel::<UdpOutboundPkt>(64);
                    sessions.insert(
                        (src_ip, sport),
                        UdpSessionHandle {
                            tx: tx.clone(),
                            last_seen: Instant::now(),
                        },
                    );
                    let sh_u = Arc::clone(&shared);
                    rt.spawn(async move {
                        run_udp_socks5_session(
                            api,
                            handle,
                            local_ip,
                            sport,
                            net_info,
                            rx,
                            sh_u,
                        )
                        .await;
                    });
                    tx
                }
            };

            let _ = tx.try_send(UdpOutboundPkt {
                orig_dst_ip,
                orig_dst_port: dport,
                payload,
            });
            continue;
        }

        send_raw(api, handle, &buf[..len], &addr);
    }
}

#[inline]
fn send_raw(api: &'static WinDivertApi, handle: isize, pkt: &[u8], addr: &WinDivertAddress) {
    unsafe {
        let _ = (api.send)(
            handle,
            pkt.as_ptr() as *const c_void,
            pkt.len() as u32,
            std::ptr::null_mut(),
            addr,
        );
    }
}

/// Injects a local inbound IPv4 TCP RST so a stale pre-existing direct-ISP connection from a
/// matched VPN app closes immediately and the app opens a fresh tunneled TCP SYN.
fn inject_inbound_tcp_rst_v4(
    api: &'static WinDivertApi,
    net_handle: isize,
    src_ip: u32,
    src_port: u16,
    dst_ip: u32,
    dst_port: u16,
    seq_num: u32,
    net_info: WinDivertDataNetwork,
) {
    let mut pkt = [0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&src_ip.to_be_bytes());
    pkt[16..20].copy_from_slice(&dst_ip.to_be_bytes());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq_num.to_be_bytes());
    pkt[32] = 0x50; // 20-byte TCP header
    pkt[33] = 0x04; // RST

    let mut addr = WinDivertAddress::default();
    addr.set_outbound(false);
    addr.set_impostor(false);
    addr.set_loopback(false);
    addr.set_network(net_info);
    addr.clear_checksum_flags();

    unsafe {
        let _ = (api.calc_checksums)(pkt.as_mut_ptr() as *mut c_void, 40, &mut addr, 0);
    }
    send_raw(api, net_handle, &pkt, &addr);
}

/// Injects a local inbound IPv6 TCP RST/RST-ACK for blocked IPv6 connections of matched VPN apps
/// so browsers fall back to IPv4 immediately instead of stalling on Happy Eyeballs timeouts.
#[allow(clippy::too_many_arguments)]
fn inject_inbound_tcp_rst_v6(
    api: &'static WinDivertApi,
    net_handle: isize,
    src_ip: &[u8; 16],
    src_port: u16,
    dst_ip: &[u8; 16],
    dst_port: u16,
    incoming_seq: u32,
    incoming_ack: u32,
    was_syn: bool,
    net_info: WinDivertDataNetwork,
) {
    let mut pkt = [0u8; 60];
    pkt[0] = 0x60; // IPv6 version 6
    pkt[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload length = 20-byte TCP header
    pkt[6] = IPPROTO_TCP;
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(src_ip);
    pkt[24..40].copy_from_slice(dst_ip);

    pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
    pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
    if was_syn {
        pkt[44..48].copy_from_slice(&0u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&incoming_seq.wrapping_add(1).to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = 0x14; // RST | ACK
    } else {
        pkt[44..48].copy_from_slice(&incoming_ack.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = 0x04; // RST
    }

    let mut addr = WinDivertAddress::default();
    addr.flags |= 1 << 20; // IPv6 flag
    addr.set_outbound(false);
    addr.set_impostor(false);
    addr.set_loopback(false);
    addr.set_network(net_info);
    addr.clear_checksum_flags();

    unsafe {
        let _ = (api.calc_checksums)(pkt.as_mut_ptr() as *mut c_void, 60, &mut addr, 0);
    }
    send_raw(api, net_handle, &pkt, &addr);
}

// =============================================================================
// Local TCP Redirect -> Full PQ TLS SNI / ECH / HTTP Host Peek -> Xray SOCKS5
// =============================================================================

#[inline]
fn is_ech_public_cover_name(sni: &str) -> bool {
    let lower = sni.to_ascii_lowercase();
    lower == "cloudflare-ech.com"
        || lower.ends_with(".cloudflare-ech.com")
        || lower == "public.tls-ech.dev"
        || lower.ends_with("-ech.com")
        || lower.starts_with("ech.")
}

/// Extracts SNI hostname from a complete TLS ClientHello record (supports Post-Quantum
/// X25519MLKEM768 ClientHellos reassembled across multiple TCP segments).
fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 43 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + rec_len).min(data.len());
    let mut pos = 5;
    if pos + 4 > end || data[pos] != 0x01 {
        return None; // Not ClientHello
    }
    pos += 4; // handshake type + 3-byte length
    pos += 2 + 32; // client version + random
    if pos >= end {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= end {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // server_name extension
            let name_type = data[pos + 2];
            let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
            if name_type == 0x00 && 5 + name_len <= ext_len {
                let s = std::str::from_utf8(&data[pos + 5..pos + 5 + name_len]).ok()?;
                if !s.is_empty() && s.parse::<IpAddr>().is_err() {
                    return Some(s.to_string());
                }
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts `Host:` header from a plaintext HTTP/1.x request.
fn extract_http_host(data: &[u8]) -> Option<String> {
    let head = std::str::from_utf8(&data[..data.len().min(2048)]).ok()?;
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v.trim().split(':').next()?.trim();
                if !host.is_empty() && host.parse::<IpAddr>().is_err() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

async fn handle_redirected_tcp(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    shared: Arc<DivertShared>,
) {
    let Ok(local_addr) = client.local_addr() else {
        return;
    };
    let (local_ip_u32, client_port) = match (local_addr, peer_addr) {
        (SocketAddr::V4(la), SocketAddr::V4(pa)) => (u32::from(*la.ip()), pa.port()),
        _ => return,
    };

    let Some(nat_entry) = shared.tcp_nat.read().get(&(local_ip_u32, client_port)).copied() else {
        return;
    };

    let dst_ip = Ipv4Addr::from(nat_entry.orig_dst);
    let dst_port = nat_entry.orig_dport;
    let socks_port = shared.socks_port.load(Ordering::Acquire);

    let _ = client.set_nodelay(true);

    // For HTTPS/HTTP/poisoned-IP ports, peek the COMPLETE client ClientHello / HTTP request so
    // we can pass the real domain via SOCKS5 ATYP=0x03 to Xray!
    // Modern Chrome & Firefox send ~1.8KB Post-Quantum (X25519MLKEM768) TLS ClientHellos split
    // across 2 TCP segments (since MSS=1360), so we MUST reassemble the full TLS record before
    // extracting SNI — otherwise SNI is missed and ISP-poisoned 10.10.34.35 hits Xray!
    let orig_poisoned = is_dns_poisoned_ip(nat_entry.orig_dst);
    let should_peek = matches!(dst_port, 443 | 80 | 8443 | 8080) || orig_poisoned;
    let mut initial_buf = Vec::with_capacity(2048);
    let mut sniffed_domain: Option<String> = None;

    if should_peek {
        let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
        let mut chunk = [0u8; 4096];
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline || initial_buf.len() >= 16384 {
                break;
            }
            match tokio::time::timeout(deadline - now, client.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    if initial_buf.is_empty() {
                        return;
                    }
                    break;
                }
                Ok(Ok(n)) => {
                    initial_buf.extend_from_slice(&chunk[..n]);
                    if initial_buf.len() >= 5 && initial_buf[0] == 0x16 && initial_buf[1] == 0x03 {
                        let rec_len =
                            u16::from_be_bytes([initial_buf[3], initial_buf[4]]) as usize;
                        let target = (5 + rec_len).min(16384);
                        if initial_buf.len() >= target {
                            break;
                        }
                        // Need next TCP segment of this TLS ClientHello!
                    } else if initial_buf.len() < 5 && initial_buf.first() == Some(&0x16) {
                        continue;
                    } else {
                        break;
                    }
                }
                Ok(Err(_)) => {
                    if initial_buf.is_empty() {
                        return;
                    }
                    break;
                }
                Err(_) => break,
            }
        }

        if !initial_buf.is_empty() {
            let candidate =
                extract_tls_sni(&initial_buf).or_else(|| extract_http_host(&initial_buf));
            // Do NOT replace a real (non-poisoned) destination IP with an ECH public cover name
            // like `cloudflare-ech.com` (Firefox ECH), otherwise Xray may connect to a different
            // edge IP that cannot decrypt the inner ECH ClientHello!
            sniffed_domain = match candidate {
                Some(d) if !orig_poisoned && is_ech_public_cover_name(&d) => None,
                other => other,
            };
        }
    }

    let Ok(mut socks) = TcpStream::connect(("127.0.0.1", socks_port)).await else {
        return;
    };
    let _ = socks.set_nodelay(true);

    let conn_res = if let Some(ref domain) = sniffed_domain {
        socks5_connect_domain(&mut socks, domain, dst_port).await
    } else if orig_poisoned {
        // Poisoned ISP sinkhole IP (10.10.34.x) with no SNI/Host — connecting remote VPS to it
        // can never work; fail fast instead of stalling.
        return;
    } else {
        socks5_connect_ipv4(&mut socks, dst_ip, dst_port).await
    };
    if conn_res.is_err() {
        return;
    }

    if !initial_buf.is_empty() {
        if socks.write_all(&initial_buf).await.is_err() {
            return;
        }
        shared
            .tx_bytes
            .fetch_add(initial_buf.len() as u64, Ordering::Relaxed);
    }

    shared.active_tcp.fetch_add(1, Ordering::Relaxed);
    let (mut cr, mut cw) = client.into_split();
    let (mut sr, mut sw) = socks.into_split();

    let sh_up = Arc::clone(&shared);
    let c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    sh_up.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = sw.shutdown().await;
    });

    let sh_dn = Arc::clone(&shared);
    let s2c = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match sr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    sh_dn.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    });

    let _ = tokio::join!(c2s, s2c);
    shared.active_tcp.fetch_sub(1, Ordering::Relaxed);

    if let Some(entry) = shared.tcp_nat.write().get_mut(&(local_ip_u32, client_port)) {
        entry.closing = true;
        entry.last_seen = Instant::now();
    }
}

async fn socks5_handshake(stream: &mut TcpStream) -> Result<()> {
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    stream.read_exact(&mut greet).await?;
    if greet[0] != 0x05 || greet[1] != 0x00 {
        return Err(anyhow!("SOCKS5 auth failed"));
    }
    Ok(())
}

async fn socks5_read_reply(stream: &mut TcpStream) -> Result<()> {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(anyhow!("SOCKS5 CONNECT rejected ({})", hdr[1]));
    }
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len_b = [0u8; 1];
            stream.read_exact(&mut len_b).await?;
            let mut rest = vec![0u8; (len_b[0] as usize) + 2];
            stream.read_exact(&mut rest).await?;
        }
        _ => return Err(anyhow!("Unknown SOCKS5 ATYP")),
    }
    Ok(())
}

async fn socks5_connect_ipv4(
    stream: &mut TcpStream,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> Result<()> {
    socks5_handshake(stream).await?;
    let o = dst_ip.octets();
    let p = dst_port.to_be_bytes();
    let req = [0x05, 0x01, 0x00, 0x01, o[0], o[1], o[2], o[3], p[0], p[1]];
    stream.write_all(&req).await?;
    socks5_read_reply(stream).await
}

async fn socks5_connect_domain(
    stream: &mut TcpStream,
    domain: &str,
    dst_port: u16,
) -> Result<()> {
    let bytes = domain.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(anyhow!("Invalid SNI domain length"));
    }
    socks5_handshake(stream).await?;
    let p = dst_port.to_be_bytes();
    let mut req = Vec::with_capacity(7 + bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, bytes.len() as u8]);
    req.extend_from_slice(bytes);
    req.extend_from_slice(&p);
    stream.write_all(&req).await?;
    socks5_read_reply(stream).await
}

// =============================================================================
// Per-Socket UDP & DNS -> Xray SOCKS5 UDP ASSOCIATE Relay
// =============================================================================

async fn run_udp_socks5_session(
    api: &'static WinDivertApi,
    net_handle: isize,
    local_ip: Ipv4Addr,
    local_port: u16,
    net_info: WinDivertDataNetwork,
    mut rx: mpsc::Receiver<UdpOutboundPkt>,
    shared: Arc<DivertShared>,
) {
    let socks_port = shared.socks_port.load(Ordering::Acquire);
    let Ok((_ctrl_tcp, relay_addr)) = socks5_udp_associate(socks_port).await else {
        shared
            .udp_sessions
            .lock()
            .remove(&(u32::from(local_ip), local_port));
        return;
    };

    let Ok(udp) = UdpSocket::bind("127.0.0.1:0").await else {
        shared
            .udp_sessions
            .lock()
            .remove(&(u32::from(local_ip), local_port));
        return;
    };
    if udp.connect(relay_addr).await.is_err() {
        shared
            .udp_sessions
            .lock()
            .remove(&(u32::from(local_ip), local_port));
        return;
    }

    shared.active_udp.fetch_add(1, Ordering::Relaxed);
    let mut recv_buf = vec![0u8; 65536];
    let mut dns_orig_server: Option<Ipv4Addr> = None;
    let primary_dns = shared.rules.read().primary_dns;
    let idle_timeout = Duration::from_secs(60);

    loop {
        if !shared.running.load(Ordering::Acquire) {
            break;
        }
        tokio::select! {
            _ = tokio::time::sleep(idle_timeout) => break,
            pkt_opt = rx.recv() => {
                let Some(pkt) = pkt_opt else { break; };
                let target_ip = if pkt.orig_dst_port == 53 && is_private_ipv4(u32::from(pkt.orig_dst_ip)) {
                    dns_orig_server = Some(pkt.orig_dst_ip);
                    primary_dns
                } else {
                    pkt.orig_dst_ip
                };

                let o = target_ip.octets();
                let p = pkt.orig_dst_port.to_be_bytes();
                let mut frame = Vec::with_capacity(10 + pkt.payload.len());
                frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, o[0], o[1], o[2], o[3], p[0], p[1]]);
                frame.extend_from_slice(&pkt.payload);
                if udp.send(&frame).await.is_ok() {
                    shared.tx_bytes.fetch_add(pkt.payload.len() as u64, Ordering::Relaxed);
                }
            }
            res = udp.recv(&mut recv_buf) => {
                let Ok(n) = res else { break; };
                if n < 10 || recv_buf[2] != 0 || recv_buf[3] != 0x01 {
                    continue;
                }
                let mut src_ip = Ipv4Addr::new(recv_buf[4], recv_buf[5], recv_buf[6], recv_buf[7]);
                let src_port = u16::from_be_bytes([recv_buf[8], recv_buf[9]]);
                let payload = &recv_buf[10..n];

                if src_port == 53 && src_ip == primary_dns {
                    if let Some(orig_dns) = dns_orig_server {
                        src_ip = orig_dns;
                    }
                }

                shared.rx_bytes.fetch_add(payload.len() as u64, Ordering::Relaxed);
                inject_inbound_udp(api, net_handle, src_ip, src_port, local_ip, local_port, payload, net_info);
            }
        }
    }

    shared.active_udp.fetch_sub(1, Ordering::Relaxed);
    shared
        .udp_sessions
        .lock()
        .remove(&(u32::from(local_ip), local_port));
}

async fn socks5_udp_associate(socks_port: u16) -> Result<(TcpStream, SocketAddrV4)> {
    let mut tcp = TcpStream::connect(("127.0.0.1", socks_port)).await?;
    let _ = tcp.set_nodelay(true);
    socks5_handshake(&mut tcp).await?;

    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(anyhow!("SOCKS5 UDP ASSOCIATE rejected ({})", hdr[1]));
    }

    let relay_port = match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            tcp.read_exact(&mut rest).await?;
            u16::from_be_bytes([rest[4], rest[5]])
        }
        0x04 => {
            let mut rest = [0u8; 18];
            tcp.read_exact(&mut rest).await?;
            u16::from_be_bytes([rest[16], rest[17]])
        }
        _ => return Err(anyhow!("Unsupported SOCKS5 UDP reply ATYP")),
    };

    Ok((tcp, SocketAddrV4::new(Ipv4Addr::LOCALHOST, relay_port)))
}

fn inject_inbound_udp(
    api: &'static WinDivertApi,
    net_handle: isize,
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
    net_info: WinDivertDataNetwork,
) {
    let total_len = 20 + 8 + payload.len();
    if total_len > 65535 {
        return;
    }
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let udp_len = (8 + payload.len()) as u16;
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let mut addr = WinDivertAddress::default();
    addr.set_outbound(false);
    addr.set_impostor(false);
    addr.set_loopback(false);
    addr.set_network(net_info);
    addr.clear_checksum_flags();

    unsafe {
        let _ = (api.calc_checksums)(
            pkt.as_mut_ptr() as *mut c_void,
            total_len as u32,
            &mut addr,
            0,
        );
    }
    send_raw(api, net_handle, &pkt, &addr);
}

// =============================================================================
// IP Classification & Win32 Process / Socket Helpers
// =============================================================================

#[inline]
fn is_dns_poisoned_ip(ip: u32) -> bool {
    let o = ip.to_be_bytes();
    o[0] == 10 && o[1] == 10 && o[2] == 34
}

#[inline]
fn is_always_local_ipv4(ip: u32) -> bool {
    let o = ip.to_be_bytes();
    o[0] == 127 || o[0] == 0 || (o[0] == 169 && o[1] == 254) || o[0] >= 224
}

#[inline]
fn is_private_ipv4(ip: u32) -> bool {
    if is_dns_poisoned_ip(ip) {
        return false;
    }
    let o = ip.to_be_bytes();
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

#[inline]
fn should_bypass_ipv4(dst_ip: u32, _dport: u16, rules: &SplitRuleSet) -> bool {
    if is_always_local_ipv4(dst_ip) {
        return true;
    }
    if rules.lan_bypass && is_private_ipv4(dst_ip) {
        return true;
    }
    if rules.bypass_ips.contains(&dst_ip) {
        return true;
    }
    false
}

fn resolve_ipv4s(host: &str) -> Vec<Ipv4Addr> {
    let trimmed = host.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return Vec::new();
    }
    if let Ok(IpAddr::V4(v4)) = trimmed.parse::<IpAddr>() {
        return vec![v4];
    }
    let mut ips = Vec::new();
    if let Ok(addrs) = (trimmed, 443u16).to_socket_addrs() {
        for addr in addrs {
            if let IpAddr::V4(v4) = addr.ip() {
                if !ips.contains(&v4) {
                    ips.push(v4);
                }
            }
        }
    }
    ips
}

#[cfg(windows)]
fn ensure_firewall_allow_velo() {
    if FIREWALL_RULE_ADDED.swap(true, Ordering::AcqRel) {
        return;
    }
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let exe_str = exe.to_string_lossy().to_string();
    let _ = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=Velo-Split-Redirect",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=Velo-Split-Redirect",
            "dir=in",
            "action=allow",
            &format!("program={exe_str}"),
            "protocol=TCP",
            "profile=any",
            "enable=yes",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(windows)]
fn snapshot_process_tree() -> HashMap<u32, ProcNode> {
    use std::mem::size_of;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut map = HashMap::with_capacity(256);
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return map;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snap, &mut entry).is_ok() {
            loop {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe_lower = String::from_utf16_lossy(&entry.szExeFile[..nul_pos])
                    .to_ascii_lowercase();
                if !exe_lower.is_empty() {
                    map.insert(
                        entry.th32ProcessID,
                        ProcNode {
                            exe_lower,
                            parent_pid: entry.th32ParentProcessID,
                        },
                    );
                }
                if Process32NextW(snap, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    map
}

#[cfg(not(windows))]
fn snapshot_process_tree() -> HashMap<u32, ProcNode> {
    HashMap::new()
}

#[cfg(windows)]
fn query_pid_full_path_lower(pid: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let proc_h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            proc_h,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(proc_h);
        if !ok || len == 0 {
            return None;
        }
        let full = String::from_utf16_lossy(&buf[..len as usize])
            .replace('/', "\\")
            .to_ascii_lowercase();
        Some(full)
    }
}

#[cfg(not(windows))]
fn query_pid_full_path_lower(_pid: u32) -> Option<String> {
    None
}

#[cfg(windows)]
fn lookup_pid_iphelper_family(proto: u8, local_port: u16, ipv6: bool) -> Option<u32> {
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6TABLE_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
        UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    let af = if ipv6 { AF_INET6.0 as u32 } else { AF_INET.0 as u32 };
    let target_be = local_port.to_be() as u32;

    if proto == IPPROTO_TCP {
        let mut size = 0u32;
        let _ = unsafe {
            GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; (size + 256) as usize];
        let mut sz = buf.len() as u32;
        let mut rc = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut sz,
                false,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((sz + 512) as usize, 0);
            sz = buf.len() as u32;
            rc = unsafe {
                GetExtendedTcpTable(
                    Some(buf.as_mut_ptr() as *mut c_void),
                    &mut sz,
                    false,
                    af,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
        }
        if rc != 0 {
            return None;
        }
        unsafe {
            if ipv6 {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for r in rows {
                    if (r.dwLocalPort & 0xFFFF) == target_be {
                        return Some(r.dwOwningPid);
                    }
                }
            } else {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for r in rows {
                    if (r.dwLocalPort & 0xFFFF) == target_be {
                        return Some(r.dwOwningPid);
                    }
                }
            }
        }
    } else if proto == IPPROTO_UDP {
        let mut size = 0u32;
        let _ = unsafe { GetExtendedUdpTable(None, &mut size, false, af, UDP_TABLE_OWNER_PID, 0) };
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; (size + 256) as usize];
        let mut sz = buf.len() as u32;
        let mut rc = unsafe {
            GetExtendedUdpTable(
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut sz,
                false,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            buf.resize((sz + 512) as usize, 0);
            sz = buf.len() as u32;
            rc = unsafe {
                GetExtendedUdpTable(
                    Some(buf.as_mut_ptr() as *mut c_void),
                    &mut sz,
                    false,
                    af,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            };
        }
        if rc != 0 {
            return None;
        }
        unsafe {
            if ipv6 {
                let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for r in rows {
                    if (r.dwLocalPort & 0xFFFF) == target_be {
                        return Some(r.dwOwningPid);
                    }
                }
            } else {
                let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                let rows =
                    std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
                for r in rows {
                    if (r.dwLocalPort & 0xFFFF) == target_be {
                        return Some(r.dwOwningPid);
                    }
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn lookup_pid_iphelper(proto: u8, local_port: u16, prefer_v6: bool) -> Option<u32> {
    lookup_pid_iphelper_family(proto, local_port, prefer_v6)
        .or_else(|| lookup_pid_iphelper_family(proto, local_port, !prefer_v6))
}

#[cfg(not(windows))]
fn lookup_pid_iphelper(_proto: u8, _local_port: u16, _prefer_v6: bool) -> Option<u32> {
    None
}
