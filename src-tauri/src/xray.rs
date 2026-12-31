use crate::config::{app_data_dir, AppSettings, ServerNode};
use crate::parser::{build_outbound_json, generate_xray_config};
use anyhow::{anyhow, Result};
use parking_lot::Mutex;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
/// Guarantees Windows kernel terminates `xray.exe` even if `velo.exe` is force-killed.
#[cfg(windows)]
struct ProcessJobGuard {
    handle: isize,
}

#[cfg(windows)]
impl ProcessJobGuard {
    fn new() -> Option<Self> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };
        unsafe {
            let Ok(h) = CreateJobObjectW(None, None) else {
                return None;
            };
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .is_ok();
            if !ok {
                let _ = CloseHandle(h);
                return None;
            }
            Some(Self { handle: h.0 as isize })
        }
    }

    fn assign(&self, child: &Child) {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::JobObjects::AssignProcessToJobObject;
        unsafe {
            let _ = AssignProcessToJobObject(
                HANDLE(self.handle as *mut _),
                HANDLE(child.as_raw_handle()),
            );
        }
    }
}

#[cfg(windows)]
impl Drop for ProcessJobGuard {
    fn drop(&mut self) {
        use windows::Win32::Foundation::{CloseHandle, HANDLE};
        unsafe {
            let _ = CloseHandle(HANDLE(self.handle as *mut _));
        }
    }
}

fn append_file_log(line: &str) {
    let path = app_data_dir().join("velo.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", line);
    }
}

fn is_port_free(port: u16) -> bool {
    if port < 1024 {
        return false;
    }
    TcpListener::bind(("127.0.0.1", port)).is_ok() && UdpSocket::bind(("127.0.0.1", port)).is_ok()
}

pub fn pick_free_local_port(preferred: u16, exclude: &[u16]) -> Result<u16> {
    if !exclude.contains(&preferred) && is_port_free(preferred) {
        return Ok(preferred);
    }
    for offset in 1..=64u16 {
        let candidate = preferred.saturating_add(10000).saturating_add(offset);
        if candidate > 1024 && !exclude.contains(&candidate) && is_port_free(candidate) {
            return Ok(candidate);
        }
    }
    for _ in 0..24 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", 0)) {
            if let Ok(addr) = listener.local_addr() {
                let p = addr.port();
                drop(listener);
                if !exclude.contains(&p) && is_port_free(p) {
                    return Ok(p);
                }
            }
        }
    }
    Err(anyhow!("Could not find a free local port on 127.0.0.1"))
}

pub struct LiveXray {
    child: Child,
    pub pid: u32,
    pub socks_port: u16,
    pub http_port: u16,
    config_file: PathBuf,
}

impl LiveXray {
    pub fn kill_and_cleanup(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_file(&self.config_file);
    }
}

pub struct XrayManager {
    active: Mutex<Option<LiveXray>>,
    logs: Arc<Mutex<VecDeque<String>>>,
    #[cfg(windows)]
    job_guard: Option<ProcessJobGuard>,
}

impl XrayManager {
    pub fn new() -> Self {
        Self {
            active: Mutex::new(None),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(240))),
            #[cfg(windows)]
            job_guard: ProcessJobGuard::new(),
        }
    }

    pub fn push_log(&self, line: String) {
        append_file_log(&line);
        let mut logs = self.logs.lock();
        if logs.len() >= 240 {
            logs.pop_front();
        }
        logs.push_back(line);
    }

    pub fn get_logs(&self) -> Vec<String> {
        self.logs.lock().iter().cloned().collect()
    }

    pub fn last_error_summary(&self) -> Option<String> {
        let logs = self.logs.lock();
        let mut unique: Vec<String> = Vec::new();
        for line in logs.iter().rev() {
            let is_err = line.contains("[xray:err]")
                || line.contains("Failed")
                || line.contains("failed")
                || line.contains("Error")
                || line.contains("error");
            if is_err && !unique.contains(line) {
                unique.push(line.clone());
                if unique.len() >= 2 {
                    break;
                }
            }
        }
        if unique.is_empty() {
            logs.back().cloned()
        } else {
            unique.reverse();
            Some(unique.join(" | "))
        }
    }

    pub fn active_pid(&self) -> Option<u32> {
        self.active.lock().as_ref().map(|x| x.pid)
    }

    pub fn is_running(&self) -> bool {
        let mut guard = self.active.lock();
        if let Some(live) = guard.as_mut() {
            match live.child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    let old = guard.take();
                    drop(guard);
                    if let Some(o) = old {
                        let _ = fs::remove_file(&o.config_file);
                    }
                    self.push_log(format!("[velo] Xray-core exited with {}", status));
                    false
                }
                Err(_) => {
                    *guard = None;
                    false
                }
            }
        } else {
            false
        }
    }

    pub fn locate_binary() -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("xray.exe"));
                candidates.push(dir.join("bin").join("xray.exe"));
                candidates.push(dir.join("resources").join("bin").join("xray.exe"));
            }
        }
        candidates.push(app_data_dir().join("bin").join("xray.exe"));
        candidates.push(PathBuf::from("bin").join("xray.exe"));
        candidates.push(PathBuf::from("xray.exe"));
        candidates.into_iter().find(|p| p.exists())
    }

    /// Spawns a brand-new `xray.exe` instance on free TCP+UDP ports and verifies readiness
    /// BEFORE touching the currently active instance (supports zero-drop Server Hot-Swap!).
    pub fn spawn_verified_instance(
        &self,
        server: &ServerNode,
        settings: &AppSettings,
        preferred_socks: u16,
        preferred_http: u16,
        exclude_ports: &[u16],
    ) -> Result<LiveXray> {
        let xray_path = Self::locate_binary().ok_or_else(|| {
            anyhow!(
                "xray.exe not found. Place xray.exe next to velo.exe or in {}",
                app_data_dir().join("bin").display()
            )
        })?;

        let socks_port = pick_free_local_port(preferred_socks, exclude_ports)?;
        let mut ex = exclude_ports.to_vec();
        ex.push(socks_port);
        let http_port = pick_free_local_port(preferred_http, &ex)?;

        let mut runtime_settings = settings.clone();
        runtime_settings.socks_port = socks_port;
        runtime_settings.http_port = http_port;

        let config_json = generate_xray_config(server, &runtime_settings)?;
        let cfg_file = app_data_dir().join(format!("xray_runtime_{socks_port}.json"));
        fs::write(&cfg_file, serde_json::to_string_pretty(&config_json)?)?;

        self.push_log(format!(
            "[velo] Starting Xray-core for '{}' ({}) on socks:{} http:{}",
            server.name, server.protocol, socks_port, http_port
        ));

        let mut cmd = Command::new(&xray_path);
        cmd.arg("run")
            .arg("-config")
            .arg(&cfg_file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd
            .spawn()
            .map_err(|e| anyhow!("Failed to spawn xray.exe: {}", e))?;
        let pid = child.id();

        #[cfg(windows)]
        if let Some(job) = &self.job_guard {
            job.assign(&child);
        }

        let recent_errs = Arc::new(Mutex::new(Vec::<String>::new()));

        if let Some(stdout) = child.stdout.take() {
            let logs = Arc::clone(&self.logs);
            let errs = Arc::clone(&recent_errs);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    let line_str = format!("[xray] {}", line);
                    if line.contains("Failed") || line.contains("error") {
                        errs.lock().push(line_str.clone());
                    }
                    append_file_log(&line_str);
                    let mut buf = logs.lock();
                    if buf.len() >= 240 {
                        buf.pop_front();
                    }
                    buf.push_back(line_str);
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let logs = Arc::clone(&self.logs);
            let errs = Arc::clone(&recent_errs);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    let line_str = format!("[xray:err] {}", line);
                    errs.lock().push(line_str.clone());
                    append_file_log(&line_str);
                    let mut buf = logs.lock();
                    if buf.len() >= 240 {
                        buf.pop_front();
                    }
                    buf.push_back(line_str);
                }
            });
        }

        let mut live = LiveXray {
            child,
            pid,
            socks_port,
            http_port,
            config_file: cfg_file,
        };

        // Wait up to 3.2s for xray to stay alive and accept TCP on socks_port
        let deadline = Instant::now() + Duration::from_millis(3200);
        let addr: std::net::SocketAddr = format!("127.0.0.1:{socks_port}").parse().unwrap();
        let mut ready = false;
        while Instant::now() < deadline {
            if !matches!(live.child.try_wait(), Ok(None)) {
                std::thread::sleep(Duration::from_millis(60));
                let detail = recent_errs.lock().join(" | ");
                live.kill_and_cleanup();
                return Err(anyhow!(
                    "Xray-core failed to start{}",
                    if detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {detail}")
                    }
                ));
            }
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                std::thread::sleep(Duration::from_millis(60));
                if matches!(live.child.try_wait(), Ok(None)) {
                    ready = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(80));
        }

        if !ready {
            live.kill_and_cleanup();
            return Err(anyhow!(
                "Timed out waiting for Xray-core on 127.0.0.1:{socks_port}"
            ));
        }

        Ok(live)
    }

    pub fn swap_active(&self, new_live: LiveXray) -> Option<LiveXray> {
        self.active.lock().replace(new_live)
    }

    pub fn stop(&self) {
        if let Some(old) = self.active.lock().take() {
            self.push_log(format!("[velo] Stopping Xray-core (PID {})", old.pid));
            old.kill_and_cleanup();
        }
    }
}

pub async fn tcp_ping(host: &str, port: u16) -> Option<u32> {
    let target = format!("{}:{}", host, port);
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target)).await {
        Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u32),
        _ => None,
    }
}

/// Real end-to-end HTTP delay test through a SOCKS5 port via `http://www.gstatic.com/generate_204`.
pub async fn test_socks_url_delay(socks_port: u16, timeout_secs: u64) -> Option<u32> {
    test_socks_endpoint(socks_port, "http://www.gstatic.com/generate_204", timeout_secs).await
}

async fn test_socks_endpoint(socks_port: u16, url: &str, timeout_secs: u64) -> Option<u32> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .ok()?;
    let start = Instant::now();
    let resp = client.get(url).send().await.ok()?;
    if resp.status().as_u16() == 204 || resp.status().is_success() {
        Some(start.elapsed().as_millis().max(1) as u32)
    } else {
        None
    }
}

/// Checks if a SOCKS5 tunnel is truly alive using two independent 204 endpoints so a single
/// endpoint hiccup never triggers false Auto-Failover.
pub async fn test_socks_alive(socks_port: u16, timeout_secs: u64) -> bool {
    if test_socks_endpoint(socks_port, "http://www.gstatic.com/generate_204", timeout_secs)
        .await
        .is_some()
    {
        return true;
    }
    test_socks_endpoint(
        socks_port,
        "http://cp.cloudflare.com/generate_204",
        timeout_secs,
    )
    .await
    .is_some()
}

/// Real Proxy Delay ("URL Test") across all nodes using ONE ephemeral Xray-core process per batch.
pub async fn batch_url_test(nodes: &[ServerNode]) -> Vec<(String, Option<u32>)> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let Some(xray_bin) = XrayManager::locate_binary() else {
        return nodes.iter().map(|n| (n.id.clone(), None)).collect();
    };

    let mut all = Vec::with_capacity(nodes.len());
    for chunk in nodes.chunks(24) {
        all.extend(run_url_test_chunk(&xray_bin, chunk).await);
    }
    all
}

async fn run_url_test_chunk(
    xray_bin: &std::path::Path,
    chunk: &[ServerNode],
) -> Vec<(String, Option<u32>)> {
    let mut inbounds: Vec<Value> = Vec::new();
    let mut outbounds: Vec<Value> = Vec::new();
    let mut extra_tags: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut rules: Vec<Value> = Vec::new();
    let mut used_ports: Vec<u16> = Vec::new();
    let mut mapped: Vec<(String, Option<u16>)> = Vec::new();

    for (idx, node) in chunk.iter().enumerate() {
        let tag_in = format!("in-{idx}");
        let tag_out = format!("out-{idx}");
        let Ok(outbound) = build_outbound_json(node, &tag_out) else {
            mapped.push((node.id.clone(), None));
            continue;
        };
        let Ok(port) = pick_free_local_port(31000 + idx as u16, &used_ports) else {
            mapped.push((node.id.clone(), None));
            continue;
        };
        used_ports.push(port);
        inbounds.push(json!({
            "tag": tag_in,
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": { "auth": "noauth", "udp": false }
        }));
        outbounds.push(outbound);
        if let Some(extras) = &node.extra_outbounds_json {
            for ex in extras {
                if let Some(t) = ex.get("tag").and_then(|v| v.as_str()) {
                    if extra_tags.insert(t.to_string()) {
                        outbounds.push(ex.clone());
                    }
                }
            }
        }
        rules.push(json!({
            "type": "field",
            "inboundTag": [tag_in],
            "outboundTag": tag_out
        }));
        mapped.push((node.id.clone(), Some(port)));
    }

    if inbounds.is_empty() {
        return mapped.into_iter().map(|(id, _)| (id, None)).collect();
    }

    let cfg = json!({
        "log": { "loglevel": "none" },
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": { "rules": rules }
    });

    let cfg_path = app_data_dir().join(format!(
        "xray_urltest_{}_{}.json",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    if fs::write(&cfg_path, serde_json::to_string(&cfg).unwrap_or_default()).is_err() {
        return mapped.into_iter().map(|(id, _)| (id, None)).collect();
    }

    let mut cmd = Command::new(xray_bin);
    cmd.arg("run")
        .arg("-config")
        .arg(&cfg_path)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);

    let Ok(mut child) = cmd.spawn() else {
        let _ = fs::remove_file(&cfg_path);
        return mapped.into_iter().map(|(id, _)| (id, None)).collect();
    };

    if let Some(first_port) = used_ports.first().copied() {
        let addr: std::net::SocketAddr = format!("127.0.0.1:{first_port}").parse().unwrap();
        let deadline = Instant::now() + Duration::from_millis(2000);
        while Instant::now() < deadline {
            if matches!(child.try_wait(), Ok(Some(_))) {
                break;
            }
            if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let mut handles = Vec::with_capacity(mapped.len());
    for (id, port_opt) in mapped {
        handles.push(tokio::spawn(async move {
            let ms = match port_opt {
                Some(p) => test_socks_url_delay(p, 4).await,
                None => None,
            };
            (id, ms)
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(pair) = h.await {
            results.push(pair);
        }
    }

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_file(&cfg_path);
    results
}
