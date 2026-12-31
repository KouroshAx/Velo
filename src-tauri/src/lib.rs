mod config;
mod divert;
mod elevation;
mod hotkey;
mod icons;
mod netwatch;
mod parser;
mod process;
mod proxy_meter;
mod sysproxy;
mod tools;
mod tun;
mod xray;

use chrono::{Local, Utc};
use config::{
    load_config, save_config, AppRule, AppSettings, RoutingMode, ServerNode, SplitPolicy,
    SplitProfile, Subscription, VeloConfig,
};
use divert::DivertManager;
use hotkey::HotkeyController;
use parking_lot::Mutex;
use parser::{
    build_share_uri, empty_node, parse_any_config_payload, parse_subscription_payload,
    parse_subscription_userinfo,
};
use process::{list_running_processes, read_total_ram_mb, RunningProcess};
use proxy_meter::ProxyMeter;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sysproxy::{set_launch_on_boot, SystemProxyManager};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tools::{ClipboardSuggestion, IpLeakReport, UpdateCheckResult};
use tun::{
    flush_dns_cache, list_physical_interfaces, PhysicalInterfaceInfo, RuntimeDiagnostics,
    TunManager,
};
use uuid::Uuid;
use xray::{batch_url_test, pick_free_local_port, tcp_ping, test_socks_alive, XrayManager};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionStatus {
    pub connected: bool,
    pub mode: RoutingMode,
    pub server_id: Option<String>,
    pub backend: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryTick {
    pub connected: bool,
    pub down_bps: u64,
    pub up_bps: u64,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    pub active_flows: u32,
    pub memory_mb: u32,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryHistory {
    pub down_mbps: Vec<f64>,
    pub up_mbps: Vec<f64>,
    pub total_down_bytes: u64,
    pub total_up_bytes: u64,
    pub memory_mb: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastestResult {
    pub config: VeloConfig,
    pub message: String,
    pub found: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubImportEntry {
    pub name: Option<String>,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchSubResult {
    pub config: VeloConfig,
    pub added_count: usize,
    pub updated_count: usize,
    pub skipped_count: usize,
    pub failed: Vec<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualServerInput {
    pub id: Option<String>,
    pub group_name: Option<String>,
    pub name: String,
    pub protocol: String,
    pub address: String,
    pub port: u16,
    pub credential: String,
    pub network: String,
    pub security: String,
    pub encryption: Option<String>,
    pub flow: Option<String>,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    pub spx: Option<String>,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    pub grpc_service: Option<String>,
    pub grpc_multi_mode: Option<bool>,
    pub grpc_authority: Option<String>,
    pub xhttp_mode: Option<String>,
    pub header_type: Option<String>,
    pub kcp_seed: Option<String>,
    pub alpn: Option<String>,
    pub allow_insecure: Option<bool>,
    pub wg_address: Option<String>,
    pub wg_mtu: Option<u32>,
    pub wg_reserved: Option<String>,
    pub wg_preshared_key: Option<String>,
}

struct TrayMenuHandles {
    toggle_item: MenuItem<tauri::Wry>,
    mode_proxy: CheckMenuItem<tauri::Wry>,
    mode_split: CheckMenuItem<tauri::Wry>,
    mode_global: CheckMenuItem<tauri::Wry>,
}

pub struct AppState {
    pub config: Mutex<VeloConfig>,
    pub connected: Mutex<bool>,
    pub active_ports: Mutex<(u16, u16)>,
    pub last_error: Mutex<Option<String>>,
    pub op_lock: tokio::sync::Mutex<()>,
    pub xray: XrayManager,
    pub sysproxy: SystemProxyManager,
    pub divert: DivertManager,
    pub tun: TunManager,
    pub proxy_meter: Mutex<Option<ProxyMeter>>,
    pub allow_exit: AtomicBool,
    pub shutdown: Arc<AtomicBool>,
    pub history_down: Mutex<VecDeque<f64>>,
    pub history_up: Mutex<VecDeque<f64>>,
    pub last_totals: Mutex<(u64, u64)>,
    hotkey: Mutex<Option<HotkeyController>>,
    tray_menu: Mutex<Option<TrayMenuHandles>>,
}

impl AppState {
    fn new() -> Self {
        let cfg = load_config();
        let ports = (cfg.settings.socks_port, cfg.settings.http_port);
        let mut hd = VecDeque::with_capacity(300);
        let mut hu = VecDeque::with_capacity(300);
        for _ in 0..48 {
            hd.push_back(0.0);
            hu.push_back(0.0);
        }
        Self {
            config: Mutex::new(cfg),
            connected: Mutex::new(false),
            active_ports: Mutex::new(ports),
            last_error: Mutex::new(None),
            op_lock: tokio::sync::Mutex::new(()),
            xray: XrayManager::new(),
            sysproxy: SystemProxyManager::new(),
            divert: DivertManager::new(),
            tun: TunManager::new(),
            proxy_meter: Mutex::new(None),
            allow_exit: AtomicBool::new(false),
            shutdown: Arc::new(AtomicBool::new(false)),
            history_down: Mutex::new(hd),
            history_up: Mutex::new(hu),
            last_totals: Mutex::new((0, 0)),
            hotkey: Mutex::new(None),
            tray_menu: Mutex::new(None),
        }
    }

    fn shutdown_all_blocking(&self) {
        self.divert.stop();
        self.tun.stop();
        let _ = self.sysproxy.disable();
        if self.sysproxy.clear_stale_loopback_proxy() {
            self.xray.push_log(
                "[velo] Cleared stale Windows loopback system proxy (127.0.0.1)".to_string(),
            );
        }
        if let Some(m) = self.proxy_meter.lock().take() {
            m.stop();
        }
        self.xray.stop();
        *self.connected.lock() = false;
    }

    fn sync_tray_ui(&self) {
        if let Some(handles) = self.tray_menu.lock().as_ref() {
            let connected = *self.connected.lock();
            let mode = self.config.lock().mode;
            let _ = handles
                .toggle_item
                .set_text(if connected { "Disconnect" } else { "Connect" });
            let _ = handles.mode_proxy.set_checked(mode == RoutingMode::Proxy);
            let _ = handles.mode_split.set_checked(mode == RoutingMode::Split);
            let _ = handles.mode_global.set_checked(mode == RoutingMode::Global);
        }
    }

    fn snapshot_status(&self) -> ConnectionStatus {
        let cfg = self.config.lock();
        let connected = *self.connected.lock();
        let backend = if !connected {
            "Disconnected".to_string()
        } else {
            match cfg.mode {
                RoutingMode::Proxy => "WinINET System Proxy".to_string(),
                RoutingMode::Split => {
                    if self.divert.is_active() {
                        self.divert.stats().backend
                    } else {
                        self.tun.stats().backend
                    }
                }
                RoutingMode::Global => self.tun.stats().backend,
            }
        };
        ConnectionStatus {
            connected,
            mode: cfg.mode,
            server_id: cfg.selected_server_id.clone(),
            backend,
            last_error: self.last_error.lock().clone(),
        }
    }
}

fn open_or_recreate_main_window(app: &AppHandle, state: &AppState) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let wide = state.config.lock().settings.window_layout == "wide";
    let (w, h) = if wide { (780.0, 620.0) } else { (440.0, 740.0) };
    if let Ok(win) = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Velo")
        .inner_size(w, h)
        .min_inner_size(400.0, 640.0)
        .resizable(true)
        .decorations(false)
        .center()
        .build()
    {
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn emit_state_sync(app: &AppHandle) {
    if app.get_webview_window("main").is_some() {
        let _ = app.emit("velo://state-sync", ());
    }
}

async fn connect_internal(st: &Arc<AppState>, app: Option<&AppHandle>) -> Result<ConnectionStatus, String> {
    let _guard = st.op_lock.lock().await;

    let cfg = st.config.lock().clone();
    let server = cfg
        .selected_server_id
        .as_ref()
        .and_then(|id| cfg.servers.iter().find(|s| &s.id == id))
        .or_else(|| cfg.servers.first())
        .cloned()
        .ok_or_else(|| {
            "No server selected. Import a subscription or share link in Servers first.".to_string()
        })?;

    // Clean slate
    {
        let st_bg = Arc::clone(st);
        let _ = tokio::task::spawn_blocking(move || st_bg.shutdown_all_blocking()).await;
    }

    let res: Result<(), String> = match cfg.mode {
        RoutingMode::Proxy => {
            let st_bg = Arc::clone(st);
            let srv_bg = server.clone();
            let set_bg = cfg.settings.clone();
            let live = tokio::task::spawn_blocking(move || {
                st_bg.xray.spawn_verified_instance(
                    &srv_bg,
                    &set_bg,
                    set_bg.socks_port.saturating_add(40),
                    set_bg.http_port.saturating_add(40),
                    &[set_bg.socks_port, set_bg.http_port],
                )
            })
            .await
            .map_err(|e| format!("Xray worker error: {e}"))?
            .map_err(|e| e.to_string())?;

            let listen_socks =
                pick_free_local_port(cfg.settings.socks_port, &[live.socks_port, live.http_port])
                    .map_err(|e| e.to_string())?;
            let listen_http = pick_free_local_port(
                cfg.settings.http_port,
                &[live.socks_port, live.http_port, listen_socks],
            )
            .map_err(|e| e.to_string())?;

            let meter = ProxyMeter::start(
                listen_http,
                listen_socks,
                live.http_port,
                live.socks_port,
            )
            .await
            .map_err(|e| e.to_string())?;

            let active_socks = live.socks_port;
            let active_http = live.http_port;
            st.xray.swap_active(live);
            *st.active_ports.lock() = (active_socks, active_http);
            *st.proxy_meter.lock() = Some(meter);
            st.sysproxy
                .enable(listen_http)
                .map_err(|e| e.to_string())?;
            st.xray.push_log(format!(
                "[velo] Connected in System Proxy mode (127.0.0.1:{listen_http}) via '{}'",
                server.name
            ));
            Ok(())
        }
        RoutingMode::Split => {
            let st_bg = Arc::clone(st);
            let srv_bg = server.clone();
            let cfg_bg = cfg.clone();
            let rt_handle = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || {
                let live = st_bg
                    .xray
                    .spawn_verified_instance(
                        &srv_bg,
                        &cfg_bg.settings,
                        cfg_bg.settings.socks_port,
                        cfg_bg.settings.http_port,
                        &[],
                    )
                    .map_err(|e| e.to_string())?;
                let active_socks = live.socks_port;
                let active_http = live.http_port;
                let xray_pid = live.pid;
                st_bg.xray.swap_active(live);
                *st_bg.active_ports.lock() = (active_socks, active_http);

                let mut split_settings = cfg_bg.settings.clone();
                split_settings.socks_port = active_socks;
                split_settings.http_port = active_http;

                if DivertManager::is_available() {
                    if let Err(e) = st_bg.divert.start(
                        &cfg_bg.split_policy,
                        &cfg_bg.app_rules,
                        &srv_bg.address,
                        &split_settings,
                        Some(xray_pid),
                        rt_handle,
                    ) {
                        st_bg.xray.stop();
                        return Err(e.to_string());
                    }
                    st_bg.xray.push_log(format!(
                        "[velo] Connected in Zero-Adapter Split mode via '{}'",
                        srv_bg.name
                    ));
                } else {
                    if let Err(e) = st_bg.tun.start(
                        &cfg_bg.mode,
                        &cfg_bg.split_policy,
                        &cfg_bg.app_rules,
                        &srv_bg.address,
                        &split_settings,
                    ) {
                        st_bg.xray.stop();
                        return Err(e.to_string());
                    }
                    st_bg.xray.push_log(format!(
                        "[velo] Connected in Split TUN fallback mode via '{}'",
                        srv_bg.name
                    ));
                }
                Ok(())
            })
            .await
            .map_err(|e| format!("Split engine worker error: {e}"))?
        }
        RoutingMode::Global => {
            let st_bg = Arc::clone(st);
            let srv_bg = server.clone();
            let cfg_bg = cfg.clone();
            tokio::task::spawn_blocking(move || {
                let live = st_bg
                    .xray
                    .spawn_verified_instance(
                        &srv_bg,
                        &cfg_bg.settings,
                        cfg_bg.settings.socks_port,
                        cfg_bg.settings.http_port,
                        &[],
                    )
                    .map_err(|e| e.to_string())?;
                let active_socks = live.socks_port;
                let active_http = live.http_port;
                st_bg.xray.swap_active(live);
                *st_bg.active_ports.lock() = (active_socks, active_http);

                let mut tun_settings = cfg_bg.settings.clone();
                tun_settings.socks_port = active_socks;
                tun_settings.http_port = active_http;

                if let Err(e) = st_bg.tun.start(
                    &cfg_bg.mode,
                    &cfg_bg.split_policy,
                    &cfg_bg.app_rules,
                    &srv_bg.address,
                    &tun_settings,
                ) {
                    st_bg.xray.stop();
                    return Err(e.to_string());
                }
                st_bg.xray.push_log(format!(
                    "[velo] Connected in Global TUN mode via '{}'",
                    srv_bg.name
                ));
                Ok(())
            })
            .await
            .map_err(|e| format!("TUN worker error: {e}"))?
        }
    };

    match res {
        Ok(()) => {
            *st.connected.lock() = true;
            *st.last_error.lock() = None;
            st.sync_tray_ui();
            if let Some(a) = app {
                emit_state_sync(a);
            }
            Ok(st.snapshot_status())
        }
        Err(msg) => {
            let st_bg = Arc::clone(st);
            let _ = tokio::task::spawn_blocking(move || st_bg.shutdown_all_blocking()).await;
            *st.last_error.lock() = Some(msg.clone());
            st.sync_tray_ui();
            if let Some(a) = app {
                emit_state_sync(a);
            }
            Err(msg)
        }
    }
}

async fn disconnect_internal(st: &Arc<AppState>, app: Option<&AppHandle>) -> ConnectionStatus {
    let _guard = st.op_lock.lock().await;
    let st_bg = Arc::clone(st);
    let _ = tokio::task::spawn_blocking(move || st_bg.shutdown_all_blocking()).await;
    *st.last_error.lock() = None;
    st.sync_tray_ui();
    if let Some(a) = app {
        emit_state_sync(a);
    }
    st.snapshot_status()
}

/// Zero-Drop Server Hot-Swap: spawns new Xray on fresh ports, atomically updates Zeltun (`zeltun_set_socks`)
/// or `ProxyMeter` upstream without tearing down Wintun or WinINET, then gracefully retires old Xray.
async fn hot_swap_server_internal(st: &Arc<AppState>, server_id: &str) -> Result<(), String> {
    let _guard = st.op_lock.lock().await;
    if !*st.connected.lock() {
        return Ok(());
    }

    let (mode, settings, server) = {
        let cfg = st.config.lock();
        let srv = cfg
            .servers
            .iter()
            .find(|s| s.id == server_id)
            .cloned()
            .ok_or_else(|| "Server not found".to_string())?;
        (cfg.mode, cfg.settings.clone(), srv)
    };

    let (old_s, old_h) = *st.active_ports.lock();
    let mut exclude = vec![old_s, old_h];
    if let Some(m) = st.proxy_meter.lock().as_ref() {
        exclude.push(m.listen_http_port());
        exclude.push(m.listen_socks_port());
    }

    let st_bg = Arc::clone(st);
    let srv_bg = server.clone();
    let set_bg = settings.clone();
    let new_live = tokio::task::spawn_blocking(move || {
        st_bg.xray.spawn_verified_instance(
            &srv_bg,
            &set_bg,
            set_bg.socks_port.saturating_add(60),
            set_bg.http_port.saturating_add(60),
            &exclude,
        )
    })
    .await
    .map_err(|e| format!("Hot-swap join error: {e}"))?
    .map_err(|e| e.to_string())?;

    let new_socks = new_live.socks_port;
    let new_http = new_live.http_port;
    let new_pid = new_live.pid;

    match mode {
        RoutingMode::Proxy => {
            if let Some(m) = st.proxy_meter.lock().as_ref() {
                m.swap_upstream(new_http, new_socks);
            }
        }
        RoutingMode::Split if st.divert.is_active() => {
            let st_d = Arc::clone(st);
            let host = server.address.clone();
            let swap_res = tokio::task::spawn_blocking(move || {
                st_d.divert.hot_swap_socks(new_socks, Some(new_pid), &host)
            })
            .await
            .map_err(|e| format!("Split hot-swap join error: {e}"))?;
            if let Err(e) = swap_res {
                new_live.kill_and_cleanup();
                return Err(e.to_string());
            }
        }
        RoutingMode::Split | RoutingMode::Global => {
            let st_t = Arc::clone(st);
            let addr = format!("127.0.0.1:{new_socks}");
            let host = server.address.clone();
            let swap_res =
                tokio::task::spawn_blocking(move || st_t.tun.hot_swap_socks(&addr, &host))
                    .await
                    .map_err(|e| format!("TUN hot-swap join error: {e}"))?;
            if let Err(e) = swap_res {
                new_live.kill_and_cleanup();
                return Err(e.to_string());
            }
        }
    }

    let old_live = st.xray.swap_active(new_live);
    *st.active_ports.lock() = (new_socks, new_http);
    *st.last_error.lock() = None;
    st.xray.push_log(format!(
        "[velo] Hot-swapped seamlessly to '{}' (zero drop, socks:{new_socks})",
        server.name
    ));

    if let Some(old) = old_live {
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = tokio::task::spawn_blocking(move || old.kill_and_cleanup()).await;
        });
    }
    Ok(())
}

async fn apply_mode_change_internal(
    st: &Arc<AppState>,
    app: Option<&AppHandle>,
    mode: RoutingMode,
) -> Result<VeloConfig, String> {
    let was_connected = *st.connected.lock();
    let (prev_mode, cfg_snapshot) = {
        let mut cfg = st.config.lock();
        let prev = cfg.mode;
        cfg.mode = mode;
        save_config(&cfg).map_err(|e| e.to_string())?;
        (prev, cfg.clone())
    };
    st.sync_tray_ui();

    if was_connected && prev_mode != mode {
        let both_tun = prev_mode != RoutingMode::Proxy
            && mode != RoutingMode::Proxy
            && st.tun.is_active()
            && !DivertManager::is_available();
        if both_tun {
            let _guard = st.op_lock.lock().await;
            let st_bg = Arc::clone(st);
            let cfg_bg = cfg_snapshot.clone();
            tokio::task::spawn_blocking(move || {
                st_bg
                    .tun
                    .update_rules(&cfg_bg.mode, &cfg_bg.split_policy, &cfg_bg.app_rules)
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        } else {
            connect_internal(st, app).await?;
        }
    }

    if let Some(a) = app {
        emit_state_sync(a);
    }
    Ok(cfg_snapshot)
}

// =============================================================================
// Tauri Commands
// =============================================================================

#[tauri::command]
fn get_config(state: State<Arc<AppState>>) -> VeloConfig {
    state.config.lock().clone()
}

#[tauri::command]
fn get_connection_status(state: State<Arc<AppState>>) -> ConnectionStatus {
    state.snapshot_status()
}

#[tauri::command]
fn get_telemetry_history(state: State<Arc<AppState>>) -> TelemetryHistory {
    let down_mbps: Vec<f64> = state.history_down.lock().iter().copied().collect();
    let up_mbps: Vec<f64> = state.history_up.lock().iter().copied().collect();
    let (total_down_bytes, total_up_bytes) = *state.last_totals.lock();
    let memory_mb = read_total_ram_mb(state.xray.active_pid());
    TelemetryHistory {
        down_mbps,
        up_mbps,
        total_down_bytes,
        total_up_bytes,
        memory_mb,
    }
}

#[tauri::command]
fn get_diagnostics() -> RuntimeDiagnostics {
    TunManager::diagnostics()
}

#[tauri::command]
fn get_logs(state: State<Arc<AppState>>) -> Vec<String> {
    for line in state.divert.poll_logs() {
        state.xray.push_log(line);
    }
    for line in state.tun.poll_logs() {
        state.xray.push_log(line);
    }
    state.xray.get_logs()
}

#[tauri::command]
fn list_processes() -> Vec<RunningProcess> {
    list_running_processes()
}

#[tauri::command]
fn list_network_interfaces() -> Vec<PhysicalInterfaceInfo> {
    list_physical_interfaces()
}

#[tauri::command]
async fn repair_network(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let st = Arc::clone(&state);
    let _guard = st.op_lock.lock().await;
    let st_bg = Arc::clone(&st);
    tokio::task::spawn_blocking(move || {
        st_bg.shutdown_all_blocking();
        st_bg.tun.cleanup_stale_engine();
        flush_dns_cache();
    })
    .await
    .map_err(|e| format!("Repair task failed: {e}"))?;
    *st.last_error.lock() = None;
    st.sync_tray_ui();
    emit_state_sync(&app);
    st.xray.push_log(
        "[velo] Network repair completed (TUN stopped, NRPT/routes reset, DNS flushed)".to_string(),
    );
    Ok("Network repaired: TUN stopped, stale NRPT DNS policies cleared, and DNS cache flushed."
        .to_string())
}

#[tauri::command]
async fn get_app_icons(
    requests: Vec<(String, Option<String>)>,
) -> std::collections::HashMap<String, String> {
    tokio::task::spawn_blocking(move || icons::resolve_icons_batch(requests))
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn relaunch_admin(app: AppHandle, state: State<'_, Arc<AppState>>) -> Result<(), String> {
    let st = Arc::clone(&state);
    let _guard = st.op_lock.lock().await;
    st.allow_exit.store(true, Ordering::Release);
    if let Some(hk) = st.hotkey.lock().as_ref() {
        hk.shutdown();
    }
    let st_bg = Arc::clone(&st);
    let _ = tokio::task::spawn_blocking(move || st_bg.shutdown_all_blocking()).await;
    elevation::relaunch_as_admin().map_err(|e| e.to_string())?;
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn toggle_helper_service() -> Result<bool, String> {
    if elevation::is_helper_service_installed() {
        elevation::uninstall_helper_service().map_err(|e| e.to_string())?;
        Ok(false)
    } else {
        elevation::install_helper_service().map_err(|e| e.to_string())?;
        Ok(true)
    }
}

#[tauri::command]
fn save_settings(state: State<Arc<AppState>>, settings: AppSettings) -> Result<VeloConfig, String> {
    let mut cfg = state.config.lock();
    let boot_changed = cfg.settings.launch_on_boot != settings.launch_on_boot;
    let hk_changed = cfg.settings.hotkey_enabled != settings.hotkey_enabled
        || cfg.settings.hotkey_combo != settings.hotkey_combo;
    let phys_changed = cfg.settings.preferred_physical_if != settings.preferred_physical_if;
    cfg.settings = settings;
    if boot_changed {
        let _ = set_launch_on_boot(cfg.settings.launch_on_boot);
    }
    if hk_changed {
        if let Some(hk) = state.hotkey.lock().as_ref() {
            hk.update(cfg.settings.hotkey_enabled, cfg.settings.hotkey_combo.clone());
        }
    }
    let pref_if = cfg.settings.preferred_physical_if.clone();
    save_config(&cfg).map_err(|e| e.to_string())?;
    let snapshot = cfg.clone();
    drop(cfg);

    if phys_changed && state.tun.is_active() {
        if let Some(phys) = tun::detect_physical_interface_with_pref(pref_if.as_deref()) {
            let _ = state.tun.update_physical_if(&phys);
            state.xray.push_log(format!(
                "[velo] Pinned TUN physical adapter -> {} (if={}, gw={})",
                phys.name, phys.if_index, phys.gateway
            ));
        }
    }
    Ok(snapshot)
}

#[tauri::command]
async fn set_routing_mode(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
    mode: RoutingMode,
) -> Result<VeloConfig, String> {
    apply_mode_change_internal(&state, Some(&app), mode).await
}

async fn apply_split_rules_live(st: &Arc<AppState>, cfg_snapshot: &VeloConfig) {
    if !*st.connected.lock() || cfg_snapshot.mode != RoutingMode::Split {
        return;
    }
    if st.divert.is_active() {
        let _ = st
            .divert
            .update_rules(&cfg_snapshot.split_policy, &cfg_snapshot.app_rules);
    } else if st.tun.is_active() {
        let st_bg = Arc::clone(st);
        let cfg_bg = cfg_snapshot.clone();
        let _ = tokio::task::spawn_blocking(move || {
            st_bg
                .tun
                .update_rules(&cfg_bg.mode, &cfg_bg.split_policy, &cfg_bg.app_rules)
        })
        .await;
    }
}

#[tauri::command]
async fn set_split_policy(
    state: State<'_, Arc<AppState>>,
    policy: SplitPolicy,
) -> Result<VeloConfig, String> {
    let st = Arc::clone(&state);
    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        cfg.split_policy = policy;
        cfg.sync_active_profile();
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };
    apply_split_rules_live(&st, &cfg_snapshot).await;
    Ok(cfg_snapshot)
}

#[tauri::command]
async fn upsert_app_rule(
    state: State<'_, Arc<AppState>>,
    rule: AppRule,
) -> Result<VeloConfig, String> {
    let st = Arc::clone(&state);
    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        if let Some(existing) = cfg.app_rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else if let Some(existing) = cfg
            .app_rules
            .iter_mut()
            .find(|r| r.exe_name.eq_ignore_ascii_case(&rule.exe_name))
        {
            existing.tunneled = rule.tunneled;
            if rule.path.is_some() {
                existing.path = rule.path;
            }
        } else {
            cfg.app_rules.push(rule);
        }
        cfg.sync_active_profile();
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };
    apply_split_rules_live(&st, &cfg_snapshot).await;
    Ok(cfg_snapshot)
}

#[tauri::command]
async fn remove_app_rule(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<VeloConfig, String> {
    let st = Arc::clone(&state);
    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        cfg.app_rules.retain(|r| r.id != id);
        cfg.sync_active_profile();
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };
    apply_split_rules_live(&st, &cfg_snapshot).await;
    Ok(cfg_snapshot)
}

#[tauri::command]
async fn switch_profile(
    state: State<'_, Arc<AppState>>,
    profile_id: String,
) -> Result<VeloConfig, String> {
    let st = Arc::clone(&state);
    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        if !cfg.switch_profile(&profile_id) {
            return Err("Profile not found".to_string());
        }
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };
    apply_split_rules_live(&st, &cfg_snapshot).await;
    Ok(cfg_snapshot)
}

#[tauri::command]
fn create_profile(state: State<Arc<AppState>>, name: String) -> Result<VeloConfig, String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err("Profile name cannot be empty".to_string());
    }
    let mut cfg = state.config.lock();
    cfg.sync_active_profile();
    let new_id = Uuid::new_v4().to_string();
    let prof = SplitProfile {
        id: new_id.clone(),
        name: trimmed.to_string(),
        policy: cfg.split_policy,
        app_rules: cfg.app_rules.clone(),
    };
    cfg.profiles.push(prof);
    cfg.active_profile_id = new_id;
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn delete_profile(
    state: State<'_, Arc<AppState>>,
    profile_id: String,
) -> Result<VeloConfig, String> {
    if matches!(profile_id.as_str(), "default" | "gaming" | "work") {
        return Err("Built-in profiles cannot be deleted".to_string());
    }
    let st = Arc::clone(&state);
    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        cfg.profiles.retain(|p| p.id != profile_id);
        if cfg.active_profile_id == profile_id {
            cfg.switch_profile("default");
        }
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };
    apply_split_rules_live(&st, &cfg_snapshot).await;
    Ok(cfg_snapshot)
}

#[tauri::command]
async fn select_server(
    state: State<'_, Arc<AppState>>,
    server_id: String,
) -> Result<VeloConfig, String> {
    let st = Arc::clone(&state);
    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        if !cfg.servers.iter().any(|s| s.id == server_id) {
            return Err("Selected server not found".to_string());
        }
        cfg.selected_server_id = Some(server_id.clone());
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };

    if *st.connected.lock() {
        hot_swap_server_internal(&st, &server_id).await?;
    }
    Ok(cfg_snapshot)
}

fn ensure_manual_group(cfg: &mut VeloConfig, group_name: Option<&str>) -> String {
    let desired_name = group_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(ref custom_name) = desired_name {
        if let Some(existing) = cfg
            .subscriptions
            .iter()
            .find(|s| s.url == "manual" && s.name.eq_ignore_ascii_case(custom_name))
        {
            return existing.id.clone();
        }
        let id = Uuid::new_v4().to_string();
        cfg.subscriptions.push(Subscription {
            id: id.clone(),
            name: custom_name.clone(),
            url: "manual".to_string(),
            updated_at: Utc::now().to_rfc3339(),
            used_bytes: 0,
            total_bytes: 0,
            expire_ts: None,
            last_refresh_epoch: Local::now().timestamp(),
        });
        return id;
    }

    if let Some(existing) = cfg
        .subscriptions
        .iter()
        .find(|s| s.url == "manual" && s.name == "Single Configs")
        .or_else(|| {
            cfg.subscriptions
                .iter()
                .find(|s| s.url == "manual" && s.name == "Imported Links")
        })
        .or_else(|| cfg.subscriptions.iter().find(|s| s.url == "manual"))
    {
        return existing.id.clone();
    }

    let id = Uuid::new_v4().to_string();
    cfg.subscriptions.push(Subscription {
        id: id.clone(),
        name: "Single Configs".to_string(),
        url: "manual".to_string(),
        updated_at: Utc::now().to_rfc3339(),
        used_bytes: 0,
        total_bytes: 0,
        expire_ts: None,
        last_refresh_epoch: Local::now().timestamp(),
    });
    id
}

fn import_parsed_payload(
    state: &Arc<AppState>,
    raw_text: &str,
    group_name: Option<&str>,
    fallback_name: Option<&str>,
) -> Result<VeloConfig, String> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Err("Paste a config link, Xray/V2Ray JSON, or WireGuard .conf first.".to_string());
    }

    // Parse first into a temporary placeholder ID so we never leave an empty manual group on failure
    let mut parsed = parse_any_config_payload(trimmed, "__pending__", fallback_name);
    if parsed.is_empty() {
        let lower = trimmed.to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && !lower.contains("vless://")
            && !lower.contains("vmess://")
        {
            return Err(
                "This looks like a subscription URL. Use '+ Sub' to import subscription URLs, or paste a single config link / Xray JSON / WireGuard .conf here."
                    .to_string(),
            );
        }
        return Err(
            "No valid configs found. Supports VLESS, VMess, Trojan, Shadowsocks, WireGuard (URI or .conf), Hysteria2, SOCKS5, HTTP, TUIC, Xray/V2Ray JSON, Sing-box JSON, and Base64."
                .to_string(),
        );
    }

    let mut cfg = state.config.lock();
    let manual_sub_id = ensure_manual_group(&mut cfg, group_name);
    for node in &mut parsed {
        node.subscription_id = manual_sub_id.clone();
    }
    if let Some(sub) = cfg
        .subscriptions
        .iter_mut()
        .find(|s| s.id == manual_sub_id)
    {
        sub.updated_at = Utc::now().to_rfc3339();
    }

    if cfg.selected_server_id.is_none() {
        cfg.selected_server_id = parsed.first().map(|s| s.id.clone());
    }
    cfg.servers.extend(parsed);
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
fn import_share_links(
    state: State<Arc<AppState>>,
    raw_text: String,
    group_name: Option<String>,
) -> Result<VeloConfig, String> {
    import_parsed_payload(&state, &raw_text, group_name.as_deref(), None)
}

#[tauri::command]
fn import_config_file(
    state: State<Arc<AppState>>,
    path: String,
    group_name: Option<String>,
) -> Result<VeloConfig, String> {
    let file_path = std::path::Path::new(&path);
    let meta = std::fs::metadata(file_path).map_err(|e| format!("Cannot read file: {e}"))?;
    if meta.len() > 5 * 1024 * 1024 {
        return Err("Config file is too large (max 5 MB).".to_string());
    }
    let content = std::fs::read_to_string(file_path)
        .map_err(|e| format!("Failed to read config file as UTF-8 text: {e}"))?;
    let stem = file_path
        .file_stem()
        .and_then(|s| s.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    import_parsed_payload(&state, &content, group_name.as_deref(), stem)
}

#[tauri::command]
async fn upsert_manual_server(
    state: State<'_, Arc<AppState>>,
    input: ManualServerInput,
) -> Result<VeloConfig, String> {
    let st = Arc::clone(&state);
    let address = input.address.trim().to_string();
    if address.is_empty() {
        return Err("Server address / host is required.".to_string());
    }
    if input.port == 0 {
        return Err("Server port must be between 1 and 65535.".to_string());
    }
    let proto = input.protocol.trim().to_ascii_lowercase();
    if !matches!(
        proto.as_str(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "wireguard" | "hysteria2" | "socks" | "http"
    ) {
        return Err(format!("Unsupported protocol: {}", input.protocol));
    }

    let opt_str = |v: Option<String>| -> Option<String> {
        v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
    };

    let name = {
        let trimmed = input.name.trim();
        if trimmed.is_empty() {
            format!("{} {}:{}", proto.to_uppercase(), address, input.port)
        } else {
            trimmed.to_string()
        }
    };

    let mut parsed_reserved: Option<Vec<u8>> = None;
    if let Some(res_str) = opt_str(input.wg_reserved) {
        let bytes: Vec<u8> = res_str
            .trim_matches(['[', ']'])
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if !bytes.is_empty() {
            parsed_reserved = Some(bytes);
        }
    }

    let mut need_hot_swap: Option<String> = None;

    let cfg_snapshot = {
        let mut cfg = st.config.lock();
        let existing_idx = input
            .id
            .as_deref()
            .and_then(|id| cfg.servers.iter().position(|s| s.id == id));

        let sub_id = if let Some(idx) = existing_idx {
            cfg.servers[idx].subscription_id.clone()
        } else {
            ensure_manual_group(&mut cfg, input.group_name.as_deref())
        };

        let mut node = empty_node(&sub_id, &proto, "");
        if let Some(idx) = existing_idx {
            node.id = cfg.servers[idx].id.clone();
            node.ping_ms = cfg.servers[idx].ping_ms;
            node.url_delay_ms = cfg.servers[idx].url_delay_ms;
        }
        node.name = name;
        node.address = address;
        node.port = input.port;
        node.credential = input.credential.trim().to_string();
        node.network = {
            let n = input.network.trim().to_ascii_lowercase();
            if n.is_empty() {
                match proto.as_str() {
                    "wireguard" => "udp".into(),
                    "hysteria2" => "hysteria".into(),
                    _ => "tcp".into(),
                }
            } else {
                n
            }
        };
        node.security = {
            let s = input.security.trim().to_ascii_lowercase();
            if s.is_empty() {
                match proto.as_str() {
                    "wireguard" => "wireguard".into(),
                    "hysteria2" | "trojan" => "tls".into(),
                    _ => "none".into(),
                }
            } else {
                s
            }
        };
        node.encryption = opt_str(input.encryption);
        node.flow = opt_str(input.flow);
        node.sni = opt_str(input.sni);
        node.fingerprint = opt_str(input.fingerprint);
        node.public_key = opt_str(input.public_key);
        node.short_id = opt_str(input.short_id);
        node.spx = opt_str(input.spx);
        node.ws_path = opt_str(input.ws_path);
        node.ws_host = opt_str(input.ws_host);
        node.grpc_service = opt_str(input.grpc_service);
        node.grpc_multi_mode = input.grpc_multi_mode.unwrap_or(false);
        node.grpc_authority = opt_str(input.grpc_authority);
        node.xhttp_mode = opt_str(input.xhttp_mode);
        node.header_type = opt_str(input.header_type);
        node.kcp_seed = opt_str(input.kcp_seed);
        node.alpn = opt_str(input.alpn);
        node.allow_insecure = input.allow_insecure.unwrap_or(false);
        node.wg_address = opt_str(input.wg_address);
        node.wg_mtu = input.wg_mtu;
        node.wg_reserved = parsed_reserved;
        node.wg_preshared_key = opt_str(input.wg_preshared_key);
        node.raw_uri = build_share_uri(&node);

        let node_id = node.id.clone();
        if let Some(idx) = existing_idx {
            cfg.servers[idx] = node;
            if cfg.selected_server_id.as_deref() == Some(node_id.as_str()) {
                need_hot_swap = Some(node_id);
            }
        } else {
            if cfg.selected_server_id.is_none() {
                cfg.selected_server_id = Some(node_id);
            }
            cfg.servers.push(node);
        }

        if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            sub.updated_at = Utc::now().to_rfc3339();
        }
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };

    if let Some(active_id) = need_hot_swap {
        if *st.connected.lock() {
            hot_swap_server_internal(&st, &active_id).await?;
        }
    }
    Ok(cfg_snapshot)
}

#[tauri::command]
fn delete_server(
    state: State<Arc<AppState>>,
    server_id: String,
) -> Result<VeloConfig, String> {
    let mut cfg = state.config.lock();
    let sub_id = cfg
        .servers
        .iter()
        .find(|s| s.id == server_id)
        .map(|s| s.subscription_id.clone());

    cfg.servers.retain(|s| s.id != server_id);

    // If a manual group has no servers left, remove the empty group cleanly
    if let Some(sid) = sub_id {
        let is_manual = cfg
            .subscriptions
            .iter()
            .any(|s| s.id == sid && s.url == "manual");
        let remaining = cfg.servers.iter().any(|s| s.subscription_id == sid);
        if is_manual && !remaining {
            cfg.subscriptions.retain(|s| s.id != sid);
        }
    }

    if cfg.selected_server_id.as_deref() == Some(server_id.as_str()) {
        cfg.selected_server_id = cfg.servers.first().map(|s| s.id.clone());
    }
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(b64) = trimmed
        .strip_prefix("base64:")
        .or_else(|| trimmed.strip_prefix("BASE64:"))
    {
        let decoded = parser::decode_base64_flexible(b64)?;
        let clean = decoded.trim();
        if !clean.is_empty() {
            return Some(clean.to_string());
        }
        return None;
    }
    Some(trimmed.to_string())
}

fn derive_sub_name(explicit: Option<&str>, header_title: Option<&str>, url: &str) -> String {
    if let Some(name) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    if let Some(title) = header_title.map(str::trim).filter(|s| !s.is_empty()) {
        return title.to_string();
    }
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    "Subscription".to_string()
}

/// Replaces nodes for `sub_id` while preserving stable node IDs (and latency stats) for matching
/// nodes so refreshing a subscription NEVER silently switches the user's selected server or IP.
fn merge_refreshed_subscription_nodes(
    cfg: &mut VeloConfig,
    sub_id: &str,
    mut incoming: Vec<ServerNode>,
    is_connected: bool,
) {
    let old_nodes: Vec<ServerNode> = cfg
        .servers
        .iter()
        .filter(|n| n.subscription_id == sub_id)
        .cloned()
        .collect();
    let mut claimed = vec![false; old_nodes.len()];

    for node in &mut incoming {
        let matched_idx = old_nodes
            .iter()
            .enumerate()
            .find(|(i, old)| {
                !claimed[*i] && !old.raw_uri.is_empty() && old.raw_uri == node.raw_uri
            })
            .or_else(|| {
                old_nodes.iter().enumerate().find(|(i, old)| {
                    !claimed[*i]
                        && old.name == node.name
                        && old.address == node.address
                        && old.port == node.port
                        && old.protocol == node.protocol
                })
            })
            .or_else(|| {
                old_nodes.iter().enumerate().find(|(i, old)| {
                    !claimed[*i]
                        && old.address == node.address
                        && old.port == node.port
                        && old.protocol == node.protocol
                        && old.credential == node.credential
                })
            })
            .map(|(i, _)| i);

        if let Some(idx) = matched_idx {
            claimed[idx] = true;
            node.id = old_nodes[idx].id.clone();
            node.ping_ms = old_nodes[idx].ping_ms;
            node.url_delay_ms = old_nodes[idx].url_delay_ms;
        }
    }

    // If currently connected to a node in this subscription that vanished upstream, keep that
    // active node pinned in place so the running tunnel & IP never change unexpectedly mid-session.
    if is_connected {
        if let Some(sel_id) = cfg.selected_server_id.as_deref() {
            let still_present = incoming.iter().any(|n| n.id == sel_id);
            if !still_present {
                if let Some(active_old) = old_nodes.iter().find(|n| n.id == sel_id) {
                    incoming.insert(0, active_old.clone());
                }
            }
        }
    }

    // Splice refreshed nodes back into cfg.servers without disturbing other subscriptions
    let mut rebuilt = Vec::with_capacity(cfg.servers.len() + incoming.len());
    let mut inserted = false;
    for existing in cfg.servers.drain(..) {
        if existing.subscription_id == sub_id {
            if !inserted {
                rebuilt.extend(incoming.drain(..));
                inserted = true;
            }
        } else {
            rebuilt.push(existing);
        }
    }
    if !inserted {
        rebuilt.extend(incoming);
    }
    cfg.servers = rebuilt;

    if cfg.selected_server_id.is_none() {
        cfg.selected_server_id = cfg.servers.first().map(|s| s.id.clone());
    } else if !is_connected {
        if let Some(sel) = &cfg.selected_server_id {
            if !cfg.servers.iter().any(|s| &s.id == sel) {
                // Only fall back when disconnected and the old server no longer exists at all
                cfg.selected_server_id = cfg
                    .servers
                    .iter()
                    .find(|s| s.subscription_id == sub_id)
                    .or_else(|| cfg.servers.first())
                    .map(|s| s.id.clone());
            }
        }
    }
}

async fn fetch_sub_http(
    url: &str,
    sub_id: &str,
) -> Result<(Vec<ServerNode>, u64, u64, Option<i64>, Option<String>), String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(18))
        .user_agent("Velo/0.0.10-alpha (Xray; Windows)")
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| format!("Failed to fetch subscription: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Subscription HTTP {}", resp.status()));
    }

    let (used_bytes, total_bytes, expire_ts) = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_subscription_userinfo)
        .unwrap_or((0, 0, None));

    let profile_title = resp
        .headers()
        .get("profile-title")
        .and_then(|v| v.to_str().ok())
        .and_then(decode_profile_title);

    let body = resp.text().await.map_err(|e| e.to_string())?;
    let nodes = parse_subscription_payload(&body, sub_id);
    if nodes.is_empty() {
        return Err("Subscription returned no recognizable server links.".to_string());
    }
    Ok((nodes, used_bytes, total_bytes, expire_ts, profile_title))
}

#[tauri::command]
async fn add_subscription(
    state: State<'_, Arc<AppState>>,
    name: String,
    url: String,
) -> Result<VeloConfig, String> {
    let clean_url = url.trim().to_string();
    let existing_id = {
        let cfg = state.config.lock();
        cfg.subscriptions
            .iter()
            .find(|s| s.url.eq_ignore_ascii_case(&clean_url))
            .map(|s| s.id.clone())
    };

    if let Some(sub_id) = existing_id {
        let (nodes, used_bytes, total_bytes, expire_ts, _) =
            fetch_sub_http(&clean_url, &sub_id).await?;
        let is_conn = *state.connected.lock();
        let mut cfg = state.config.lock();
        if let Some(sub) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
            if !name.trim().is_empty() {
                sub.name = name.trim().into();
            }
            sub.updated_at = Utc::now().to_rfc3339();
            sub.used_bytes = used_bytes;
            sub.total_bytes = total_bytes;
            sub.expire_ts = expire_ts;
            sub.last_refresh_epoch = Local::now().timestamp();
        }
        merge_refreshed_subscription_nodes(&mut cfg, &sub_id, nodes, is_conn);
        save_config(&cfg).map_err(|e| e.to_string())?;
        return Ok(cfg.clone());
    }

    let sub_id = Uuid::new_v4().to_string();
    let (nodes, used_bytes, total_bytes, expire_ts, title) =
        fetch_sub_http(&clean_url, &sub_id).await?;

    let mut cfg = state.config.lock();
    cfg.subscriptions.push(Subscription {
        id: sub_id,
        name: derive_sub_name(Some(&name), title.as_deref(), &clean_url),
        url: clean_url,
        updated_at: Utc::now().to_rfc3339(),
        used_bytes,
        total_bytes,
        expire_ts,
        last_refresh_epoch: Local::now().timestamp(),
    });
    if cfg.selected_server_id.is_none() {
        cfg.selected_server_id = nodes.first().map(|s| s.id.clone());
    }
    cfg.servers.extend(nodes);
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn add_subscriptions_batch(
    state: State<'_, Arc<AppState>>,
    entries: Vec<SubImportEntry>,
) -> Result<BatchSubResult, String> {
    if entries.is_empty() {
        return Err("No subscription URLs provided.".to_string());
    }

    let existing_urls: Vec<String> = state
        .config
        .lock()
        .subscriptions
        .iter()
        .map(|s| s.url.to_ascii_lowercase())
        .collect();

    let mut seen_urls = existing_urls;
    let mut added_count = 0usize;
    let mut skipped_count = 0usize;
    let mut failed: Vec<String> = Vec::new();

    for entry in entries {
        let clean_url = entry.url.trim().to_string();
        if !clean_url.to_ascii_lowercase().starts_with("http") {
            failed.push(format!("Invalid URL: {clean_url}"));
            continue;
        }
        let lower = clean_url.to_ascii_lowercase();
        if seen_urls.contains(&lower) {
            skipped_count += 1;
            continue;
        }
        seen_urls.push(lower);

        let sub_id = Uuid::new_v4().to_string();
        match fetch_sub_http(&clean_url, &sub_id).await {
            Ok((nodes, used_bytes, total_bytes, expire_ts, title)) => {
                let mut cfg = state.config.lock();
                cfg.subscriptions.push(Subscription {
                    id: sub_id,
                    name: derive_sub_name(entry.name.as_deref(), title.as_deref(), &clean_url),
                    url: clean_url,
                    updated_at: Utc::now().to_rfc3339(),
                    used_bytes,
                    total_bytes,
                    expire_ts,
                    last_refresh_epoch: Local::now().timestamp(),
                });
                if cfg.selected_server_id.is_none() {
                    cfg.selected_server_id = nodes.first().map(|s| s.id.clone());
                }
                cfg.servers.extend(nodes);
                let _ = save_config(&cfg);
                added_count += 1;
            }
            Err(e) => {
                let label = url::Url::parse(&clean_url)
                    .ok()
                    .and_then(|u| u.host_str().map(ToOwned::to_owned))
                    .unwrap_or_else(|| clean_url.clone());
                failed.push(format!("{label}: {e}"));
            }
        }
    }

    let cfg_snapshot = state.config.lock().clone();
    let mut parts = Vec::new();
    if added_count > 0 {
        parts.push(format!(
            "Added {added_count} subscription{}",
            if added_count == 1 { "" } else { "s" }
        ));
    }
    if skipped_count > 0 {
        parts.push(format!("skipped {skipped_count} duplicate"));
    }
    if !failed.is_empty() {
        parts.push(format!("{} failed", failed.len()));
    }
    let message = if parts.is_empty() {
        "No subscriptions imported.".to_string()
    } else {
        parts.join(", ")
    };

    Ok(BatchSubResult {
        config: cfg_snapshot,
        added_count,
        updated_count: 0,
        skipped_count,
        failed,
        message,
    })
}

#[tauri::command]
async fn update_subscription(
    state: State<'_, Arc<AppState>>,
    subscription_id: String,
    name: String,
    url: String,
) -> Result<VeloConfig, String> {
    let trimmed_name = name.trim().to_string();
    if trimmed_name.is_empty() {
        return Err("Subscription name cannot be empty.".to_string());
    }
    let trimmed_url = url.trim().to_string();

    let (old_url, is_http) = {
        let cfg = state.config.lock();
        let sub = cfg
            .subscriptions
            .iter()
            .find(|s| s.id == subscription_id)
            .ok_or_else(|| "Subscription not found".to_string())?;
        (sub.url.clone(), sub.url.starts_with("http"))
    };

    let url_changed = is_http && !trimmed_url.is_empty() && trimmed_url != old_url;
    let fetched = if url_changed {
        if !trimmed_url.starts_with("http") {
            return Err("Subscription URL must start with http:// or https://".to_string());
        }
        Some(fetch_sub_http(&trimmed_url, &subscription_id).await?)
    } else {
        None
    };

    let is_conn = *state.connected.lock();
    let mut cfg = state.config.lock();
    if let Some(sub) = cfg
        .subscriptions
        .iter_mut()
        .find(|s| s.id == subscription_id)
    {
        sub.name = trimmed_name;
        if let Some((nodes, used, total, exp, _)) = fetched {
            sub.url = trimmed_url;
            sub.updated_at = Utc::now().to_rfc3339();
            sub.used_bytes = used;
            sub.total_bytes = total;
            sub.expire_ts = exp;
            sub.last_refresh_epoch = Local::now().timestamp();
            merge_refreshed_subscription_nodes(&mut cfg, &subscription_id, nodes, is_conn);
        }
    }
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn refresh_subscription(
    state: State<'_, Arc<AppState>>,
    subscription_id: String,
) -> Result<VeloConfig, String> {
    let url = {
        let cfg = state.config.lock();
        cfg.subscriptions
            .iter()
            .find(|s| s.id == subscription_id)
            .map(|s| s.url.clone())
            .ok_or_else(|| "Subscription not found".to_string())?
    };
    if !url.starts_with("http") {
        return Err("Manual link groups cannot be refreshed from URL.".to_string());
    }

    let (nodes, used_bytes, total_bytes, expire_ts, _) =
        fetch_sub_http(&url, &subscription_id).await?;

    let is_conn = *state.connected.lock();
    let mut cfg = state.config.lock();
    if let Some(sub) = cfg
        .subscriptions
        .iter_mut()
        .find(|s| s.id == subscription_id)
    {
        sub.updated_at = Utc::now().to_rfc3339();
        sub.used_bytes = used_bytes;
        sub.total_bytes = total_bytes;
        sub.expire_ts = expire_ts;
        sub.last_refresh_epoch = Local::now().timestamp();
    }
    merge_refreshed_subscription_nodes(&mut cfg, &subscription_id, nodes, is_conn);
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn refresh_all_subscriptions(
    state: State<'_, Arc<AppState>>,
) -> Result<BatchSubResult, String> {
    let subs: Vec<(String, String, String)> = state
        .config
        .lock()
        .subscriptions
        .iter()
        .filter(|s| s.url.starts_with("http"))
        .map(|s| (s.id.clone(), s.name.clone(), s.url.clone()))
        .collect();

    if subs.is_empty() {
        return Err("No HTTP subscriptions to refresh.".to_string());
    }

    let mut updated_count = 0usize;
    let mut failed: Vec<String> = Vec::new();

    for (sub_id, sub_name, sub_url) in subs {
        match fetch_sub_http(&sub_url, &sub_id).await {
            Ok((nodes, used, total, exp, _)) => {
                let is_conn = *state.connected.lock();
                let mut cfg = state.config.lock();
                if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub_id) {
                    slot.updated_at = Utc::now().to_rfc3339();
                    slot.used_bytes = used;
                    slot.total_bytes = total;
                    slot.expire_ts = exp;
                    slot.last_refresh_epoch = Local::now().timestamp();
                }
                merge_refreshed_subscription_nodes(&mut cfg, &sub_id, nodes, is_conn);
                updated_count += 1;
            }
            Err(e) => failed.push(format!("{sub_name}: {e}")),
        }
    }

    let cfg_snapshot = {
        let cfg = state.config.lock();
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };

    let message = if failed.is_empty() {
        format!(
            "Refreshed {updated_count} subscription{} (active server preserved).",
            if updated_count == 1 { "" } else { "s" }
        )
    } else {
        format!("Refreshed {updated_count}, {} failed.", failed.len())
    };

    Ok(BatchSubResult {
        config: cfg_snapshot,
        added_count: 0,
        updated_count,
        skipped_count: 0,
        failed,
        message,
    })
}

#[tauri::command]
fn delete_subscription(
    state: State<Arc<AppState>>,
    subscription_id: String,
) -> Result<VeloConfig, String> {
    let mut cfg = state.config.lock();
    cfg.subscriptions.retain(|s| s.id != subscription_id);
    cfg.servers.retain(|s| s.subscription_id != subscription_id);
    if let Some(sel) = &cfg.selected_server_id {
        if !cfg.servers.iter().any(|s| &s.id == sel) {
            cfg.selected_server_id = cfg.servers.first().map(|s| s.id.clone());
        }
    }
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn ping_all_servers(state: State<'_, Arc<AppState>>) -> Result<VeloConfig, String> {
    let servers: Vec<(String, String, u16)> = state
        .config
        .lock()
        .servers
        .iter()
        .map(|s| (s.id.clone(), s.address.clone(), s.port))
        .collect();

    let mut handles = Vec::with_capacity(servers.len());
    for (id, host, port) in servers {
        handles.push(tokio::spawn(async move {
            (id, tcp_ping(&host, port).await)
        }));
    }
    let mut results = Vec::new();
    for h in handles {
        if let Ok(pair) = h.await {
            results.push(pair);
        }
    }

    let mut cfg = state.config.lock();
    for (id, ms) in results {
        if let Some(srv) = cfg.servers.iter_mut().find(|s| s.id == id) {
            srv.ping_ms = ms;
        }
    }
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

async fn run_url_test_for_nodes(
    state: &Arc<AppState>,
    nodes: Vec<ServerNode>,
) -> Result<VeloConfig, String> {
    let results = batch_url_test(&nodes).await;

    let mut fallback = Vec::new();
    {
        let mut cfg = state.config.lock();
        for (id, delay) in results {
            if let Some(srv) = cfg.servers.iter_mut().find(|s| s.id == id) {
                srv.url_delay_ms = delay;
                if delay.is_none() {
                    fallback.push((srv.id.clone(), srv.address.clone(), srv.port));
                }
            }
        }
    }

    let mut handles = Vec::new();
    for (id, host, port) in fallback {
        handles.push(tokio::spawn(async move {
            (id, tcp_ping(&host, port).await)
        }));
    }
    let mut pings = Vec::new();
    for h in handles {
        if let Ok(p) = h.await {
            pings.push(p);
        }
    }

    let mut cfg = state.config.lock();
    for (id, ms) in pings {
        if let Some(srv) = cfg.servers.iter_mut().find(|s| s.id == id) {
            srv.ping_ms = ms;
        }
    }
    save_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn url_test_all_servers(state: State<'_, Arc<AppState>>) -> Result<VeloConfig, String> {
    let nodes = state.config.lock().servers.clone();
    run_url_test_for_nodes(&state, nodes).await
}

#[tauri::command]
async fn url_test_subscription(
    state: State<'_, Arc<AppState>>,
    subscription_id: String,
) -> Result<VeloConfig, String> {
    let nodes: Vec<ServerNode> = state
        .config
        .lock()
        .servers
        .iter()
        .filter(|s| s.subscription_id == subscription_id)
        .cloned()
        .collect();
    run_url_test_for_nodes(&state, nodes).await
}

#[tauri::command]
async fn select_fastest_server(
    state: State<'_, Arc<AppState>>,
    subscription_id: Option<String>,
) -> Result<FastestResult, String> {
    let nodes: Vec<ServerNode> = {
        let cfg = state.config.lock();
        match subscription_id.as_deref() {
            Some(sid) if !sid.is_empty() => cfg
                .servers
                .iter()
                .filter(|s| s.subscription_id == sid)
                .cloned()
                .collect(),
            _ => cfg.servers.clone(),
        }
    };
    if nodes.is_empty() {
        return Err("No servers available to test.".to_string());
    }
    let results = batch_url_test(&nodes).await;

    let mut best: Option<(String, String, u32)> = None;
    let cfg_snapshot = {
        let mut cfg = state.config.lock();
        for (id, delay) in results {
            if let Some(srv) = cfg.servers.iter_mut().find(|s| s.id == id) {
                srv.url_delay_ms = delay;
                if let Some(ms) = delay {
                    if best.as_ref().map(|(_, _, b)| ms < *b).unwrap_or(true) {
                        best = Some((srv.id.clone(), srv.name.clone(), ms));
                    }
                }
            }
        }
        if let Some((ref id, _, _)) = best {
            cfg.selected_server_id = Some(id.clone());
        }
        save_config(&cfg).map_err(|e| e.to_string())?;
        cfg.clone()
    };

    if let Some((id, name, ms)) = best {
        if *state.connected.lock() {
            hot_swap_server_internal(&state, &id).await?;
            return Ok(FastestResult {
                config: cfg_snapshot,
                message: format!("Hot-swapped to fastest node '{}' ({ms} ms)", name),
                found: true,
            });
        }
        Ok(FastestResult {
            config: cfg_snapshot,
            message: format!("Selected fastest node '{}' ({ms} ms)", name),
            found: true,
        })
    } else {
        Ok(FastestResult {
            config: cfg_snapshot,
            message: "No nodes responded to the real URL delay test.".to_string(),
            found: false,
        })
    }
}

#[tauri::command]
async fn check_ip_leak(state: State<'_, Arc<AppState>>) -> Result<IpLeakReport, String> {
    let socks = if *state.connected.lock() {
        Some(state.active_ports.lock().0)
    } else {
        None
    };
    let nrpt = {
        let cfg = state.config.lock();
        let safe_split = cfg.mode == RoutingMode::Split
            && cfg.split_policy == SplitPolicy::Include
            && cfg.settings.ndis_safe_split;
        !safe_split && cfg.settings.nrpt_dns
    };
    Ok(tools::run_ip_leak_test(socks, nrpt).await)
}

#[tauri::command]
fn detect_clipboard() -> Option<ClipboardSuggestion> {
    tools::detect_clipboard_import()
}

#[tauri::command]
fn copy_to_clipboard(text: String) -> Result<(), String> {
    tools::write_clipboard_text(&text).map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_qr_screen() -> Result<String, String> {
    tokio::task::spawn_blocking(tools::scan_qr_from_screen)
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn check_updates(state: State<'_, Arc<AppState>>, repo: String) -> Result<UpdateCheckResult, String> {
    {
        let mut cfg = state.config.lock();
        cfg.settings.update_repo = repo.trim().to_string();
        let _ = save_config(&cfg);
    }
    tools::check_github_updates(&repo)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn connect_vpn(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ConnectionStatus, String> {
    connect_internal(&state, Some(&app)).await
}

#[tauri::command]
async fn disconnect_vpn(
    app: AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<ConnectionStatus, String> {
    Ok(disconnect_internal(&state, Some(&app)).await)
}

// =============================================================================
// Rich System Tray + Background Telemetry / Failover / Sub Auto-Refresh
// =============================================================================

fn setup_tray(app: &AppHandle, state: Arc<AppState>) -> tauri::Result<()> {
    let initial_mode = state.config.lock().mode;

    let show_item = MenuItem::with_id(app, "show", "Open Velo", true, None::<&str>)?;
    let toggle_item = MenuItem::with_id(app, "toggle", "Connect", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let mode_proxy = CheckMenuItem::with_id(
        app,
        "mode_proxy",
        "Mode: System Proxy",
        true,
        initial_mode == RoutingMode::Proxy,
        None::<&str>,
    )?;
    let mode_split = CheckMenuItem::with_id(
        app,
        "mode_split",
        "Mode: Split Tunnel",
        true,
        initial_mode == RoutingMode::Split,
        None::<&str>,
    )?;
    let mode_global = CheckMenuItem::with_id(
        app,
        "mode_global",
        "Mode: System-Wide TUN",
        true,
        initial_mode == RoutingMode::Global,
        None::<&str>,
    )?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit Velo", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &show_item,
            &toggle_item,
            &sep1,
            &mode_proxy,
            &mode_split,
            &mode_global,
            &sep2,
            &quit_item,
        ],
    )?;

    *state.tray_menu.lock() = Some(TrayMenuHandles {
        toggle_item,
        mode_proxy,
        mode_split,
        mode_global,
    });

    let state_for_menu = Arc::clone(&state);
    let state_for_click = Arc::clone(&state);

    let _tray = TrayIconBuilder::new()
        .icon(app.default_window_icon().cloned().unwrap())
        .menu(&menu)
        .tooltip("Velo — Minimalist V2Ray")
        .on_menu_event(move |app_handle, event| match event.id.as_ref() {
            "show" => open_or_recreate_main_window(app_handle, &state_for_menu),
            "toggle" => {
                let st = Arc::clone(&state_for_menu);
                let ah = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    if *st.connected.lock() {
                        disconnect_internal(&st, Some(&ah)).await;
                    } else {
                        let _ = connect_internal(&st, Some(&ah)).await;
                    }
                });
            }
            "mode_proxy" | "mode_split" | "mode_global" => {
                let m = match event.id.as_ref() {
                    "mode_proxy" => RoutingMode::Proxy,
                    "mode_global" => RoutingMode::Global,
                    _ => RoutingMode::Split,
                };
                let st = Arc::clone(&state_for_menu);
                let ah = app_handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = apply_mode_change_internal(&st, Some(&ah), m).await;
                });
            }
            "quit" => {
                state_for_menu.allow_exit.store(true, Ordering::Release);
                state_for_menu.shutdown.store(true, Ordering::Release);
                if let Some(hk) = state_for_menu.hotkey.lock().as_ref() {
                    hk.shutdown();
                }
                state_for_menu.shutdown_all_blocking();
                app_handle.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(move |tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                open_or_recreate_main_window(tray.app_handle(), &state_for_click);
            }
        })
        .build(app)?;

    Ok(())
}

fn spawn_background_services(app: AppHandle, state: Arc<AppState>) {
    // 1. Network adapter / sleep-wake auto-heal watcher (strictly physical NICs + debounced)
    {
        let st_check = Arc::clone(&state);
        let st_pref = Arc::clone(&state);
        let st_heal = Arc::clone(&state);
        netwatch::run_network_watcher_loop(
            move || st_check.tun.is_active(),
            move || st_pref.config.lock().settings.preferred_physical_if.clone(),
            move |phys, reason| match st_heal.tun.update_physical_if(phys) {
                Ok(()) => st_heal.xray.push_log(format!(
                    "[velo] {reason} — auto-healed TUN route -> {} (if={}, gw={})",
                    phys.name, phys.if_index, phys.gateway
                )),
                Err(e) => st_heal
                    .xray
                    .push_log(format!("[velo] {reason}, route heal failed: {e}")),
            },
            Arc::clone(&state.shutdown),
        );
    }

    // 2. Global Toggle Hotkey (works even when WebView2 is unloaded to tray!)
    {
        let (en, combo) = {
            let cfg = state.config.lock();
            (cfg.settings.hotkey_enabled, cfg.settings.hotkey_combo.clone())
        };
        let st_hk = Arc::clone(&state);
        let ah_hk = app.clone();
        let ctrl = HotkeyController::start(en, combo, move || {
            let st = Arc::clone(&st_hk);
            let ah = ah_hk.clone();
            tauri::async_runtime::spawn(async move {
                if *st.connected.lock() {
                    disconnect_internal(&st, Some(&ah)).await;
                } else {
                    let _ = connect_internal(&st, Some(&ah)).await;
                }
            });
        });
        *state.hotkey.lock() = Some(ctrl);
    }

    // 3. Telemetry Loop (keeps rolling history in Rust; emits IPC ONLY when window exists & is visible!)
    {
        let ah = app.clone();
        let st = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            let mut prev_rx: u64 = 0;
            let mut prev_tx: u64 = 0;
            let mut last_emitted_connected = false;
            let mut interval = tokio::time::interval(Duration::from_secs(1));

            loop {
                interval.tick().await;
                if st.shutdown.load(Ordering::Acquire) {
                    break;
                }

                for line in st.divert.poll_logs() {
                    st.xray.push_log(line);
                }
                for line in st.tun.poll_logs() {
                    st.xray.push_log(line);
                }

                let mut connected = *st.connected.lock();
                if connected {
                    if let Ok(_guard) = st.op_lock.try_lock() {
                        if *st.connected.lock() && !st.xray.is_running() {
                            let detail = st
                                .xray
                                .last_error_summary()
                                .unwrap_or_else(|| "Xray-core stopped unexpectedly.".into());
                            let st_bg = Arc::clone(&st);
                            let _ =
                                tokio::task::spawn_blocking(move || st_bg.shutdown_all_blocking())
                                    .await;
                            *st.last_error.lock() = Some(format!("Disconnected: {}", detail));
                            st.sync_tray_ui();
                            connected = false;
                        }
                    }
                }

                // Read live byte counters from WinDivert Split, Zeltun TUN, OR ProxyMeter (ALL 3 modes!)
                let (rx_total, tx_total, active_flows) = if connected {
                    let div_st = st.divert.stats();
                    if div_st.active {
                        (div_st.rx_bytes, div_st.tx_bytes, div_st.active_flows)
                    } else {
                        let tun_st = st.tun.stats();
                        if tun_st.active {
                            (tun_st.rx_bytes, tun_st.tx_bytes, tun_st.active_flows)
                        } else if let Some(m) = st.proxy_meter.lock().as_ref() {
                            m.stats()
                        } else {
                            (0, 0, 0)
                        }
                    }
                } else {
                    (0, 0, 0)
                };

                let (down_bps, up_bps) = if connected {
                    let d = rx_total.saturating_sub(prev_rx);
                    let u = tx_total.saturating_sub(prev_tx);
                    prev_rx = rx_total;
                    prev_tx = tx_total;
                    (d, u)
                } else {
                    prev_rx = 0;
                    prev_tx = 0;
                    (0, 0)
                };

                {
                    let mut hd = st.history_down.lock();
                    let mut hu = st.history_up.lock();
                    hd.push_back((down_bps as f64) / (1024.0 * 1024.0));
                    hu.push_back((up_bps as f64) / (1024.0 * 1024.0));
                    while hd.len() > 300 {
                        hd.pop_front();
                    }
                    while hu.len() > 300 {
                        hu.pop_front();
                    }
                    *st.last_totals.lock() = (rx_total, tx_total);
                }

                // Option A power-saver: DO NOT wake WebView2 / React / Canvas when window is destroyed,
                // minimized, or idle-disconnected!
                let win_visible = ah
                    .get_webview_window("main")
                    .map(|w| !w.is_minimized().unwrap_or(false))
                    .unwrap_or(false);

                let state_changed = connected != last_emitted_connected;
                if win_visible && (connected || state_changed) {
                    last_emitted_connected = connected;
                    let tick = TelemetryTick {
                        connected,
                        down_bps,
                        up_bps,
                        total_down_bytes: rx_total,
                        total_up_bytes: tx_total,
                        active_flows,
                        memory_mb: read_total_ram_mb(st.xray.active_pid()),
                        last_error: st.last_error.lock().clone(),
                    };
                    let _ = ah.emit("velo://telemetry", tick);
                }
            }
        });
    }

    // 4. Auto-Connect on launch, Scheduled Subscription Auto-Refresh, and 30s Auto-Failover
    {
        let ah = app.clone();
        let st = Arc::clone(&state);
        tauri::async_runtime::spawn(async move {
            // Optional Auto-Connect
            let (auto_conn, has_srv) = {
                let cfg = st.config.lock();
                (cfg.settings.auto_connect, !cfg.servers.is_empty())
            };
            if auto_conn && has_srv {
                tokio::time::sleep(Duration::from_millis(700)).await;
                let _ = connect_internal(&st, Some(&ah)).await;
            }

            // Startup subscription refresh if scheduled
            refresh_due_subscriptions(&st, &ah, true).await;

            let mut fail_streak = 0u32;
            let mut ticks = 0u32;
            while !st.shutdown.load(Ordering::Acquire) {
                tokio::time::sleep(Duration::from_secs(30)).await;
                if st.shutdown.load(Ordering::Acquire) {
                    break;
                }
                ticks = ticks.wrapping_add(1);

                // Auto-Failover probe (STRICTLY OPT-IN; default OFF so IP never changes randomly)
                let (is_conn, failover_on, socks_port) = {
                    let c = *st.connected.lock();
                    let fo = st.config.lock().settings.auto_failover;
                    let sp = st.active_ports.lock().0;
                    (c, fo, sp)
                };
                if is_conn && failover_on && socks_port > 0 {
                    if test_socks_alive(socks_port, 6).await {
                        fail_streak = 0;
                    } else {
                        fail_streak += 1;
                        st.xray
                            .push_log(format!("[velo] Health probe failed ({fail_streak}/4)"));
                        if fail_streak >= 4 {
                            fail_streak = 0;
                            // Probe top candidates first so we only switch to a verified working server
                            let candidates: Vec<ServerNode> = {
                                let cfg = st.config.lock();
                                let cur = cfg.selected_server_id.as_deref();
                                let mut cands: Vec<ServerNode> = cfg
                                    .servers
                                    .iter()
                                    .filter(|s| Some(s.id.as_str()) != cur)
                                    .filter(|s| !s.protocol.eq_ignore_ascii_case("tuic"))
                                    .cloned()
                                    .collect();
                                cands.sort_by_key(|s| s.effective_latency_ms().unwrap_or(99_999));
                                cands.truncate(8);
                                cands
                            };
                            let tested = batch_url_test(&candidates).await;
                            let best_alive = tested
                                .into_iter()
                                .filter_map(|(id, ms)| ms.map(|d| (id, d)))
                                .min_by_key(|(_, d)| *d);

                            if let Some((next_id, ms)) = best_alive {
                                let next_name = candidates
                                    .iter()
                                    .find(|c| c.id == next_id)
                                    .map(|c| c.name.clone())
                                    .unwrap_or_else(|| next_id.clone());
                                if hot_swap_server_internal(&st, &next_id).await.is_ok() {
                                    {
                                        let mut cfg = st.config.lock();
                                        cfg.selected_server_id = Some(next_id.clone());
                                        let _ = save_config(&cfg);
                                    }
                                    st.xray.push_log(format!(
                                        "[velo] Auto-Failover switched to verified node '{next_name}' ({ms} ms)"
                                    ));
                                    emit_state_sync(&ah);
                                }
                            } else {
                                st.xray.push_log(
                                    "[velo] Auto-Failover skipped: no verified backup node responded."
                                        .to_string(),
                                );
                            }
                        }
                    }
                } else {
                    fail_streak = 0;
                }

                // Every 15 minutes check scheduled sub refresh
                if ticks % 30 == 0 {
                    refresh_due_subscriptions(&st, &ah, false).await;
                }
            }
        });
    }
}

async fn refresh_due_subscriptions(st: &Arc<AppState>, ah: &AppHandle, is_startup: bool) {
    let (hours, subs) = {
        let cfg = st.config.lock();
        (cfg.settings.sub_refresh_hours, cfg.subscriptions.clone())
    };
    if hours == 0 || subs.is_empty() {
        return;
    }
    let now_ts = Local::now().timestamp();
    let mut any_updated = false;
    for sub in subs {
        if !sub.url.starts_with("http") {
            continue;
        }
        let due = if hours == 1 {
            is_startup
        } else {
            now_ts.saturating_sub(sub.last_refresh_epoch) >= (hours as i64) * 3600
        };
        if !due {
            continue;
        }
        if let Ok((nodes, used, total, exp, _)) = fetch_sub_http(&sub.url, &sub.id).await {
            let is_conn = *st.connected.lock();
            let mut cfg = st.config.lock();
            if let Some(slot) = cfg.subscriptions.iter_mut().find(|s| s.id == sub.id) {
                slot.updated_at = Utc::now().to_rfc3339();
                slot.used_bytes = used;
                slot.total_bytes = total;
                slot.expire_ts = exp;
                slot.last_refresh_epoch = Local::now().timestamp();
            }
            merge_refreshed_subscription_nodes(&mut cfg, &sub.id, nodes, is_conn);
            any_updated = true;
        }
    }
    if any_updated {
        let cfg = st.config.lock();
        let _ = save_config(&cfg);
        drop(cfg);
        emit_state_sync(ah);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tun::cleanup_stale_nrpt();

    let app_state = Arc::new(AppState::new());
    if app_state.sysproxy.clear_stale_loopback_proxy() {
        app_state.xray.push_log(
            "[velo] Cleared stale Windows loopback system proxy on startup".to_string(),
        );
    }
    let state_for_setup = Arc::clone(&app_state);
    let state_for_run = Arc::clone(&app_state);

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            get_config,
            get_connection_status,
            get_telemetry_history,
            get_diagnostics,
            get_logs,
            list_processes,
            list_network_interfaces,
            repair_network,
            get_app_icons,
            relaunch_admin,
            toggle_helper_service,
            save_settings,
            set_routing_mode,
            set_split_policy,
            upsert_app_rule,
            remove_app_rule,
            switch_profile,
            create_profile,
            delete_profile,
            select_server,
            import_share_links,
            import_config_file,
            upsert_manual_server,
            delete_server,
            add_subscription,
            add_subscriptions_batch,
            update_subscription,
            refresh_subscription,
            refresh_all_subscriptions,
            delete_subscription,
            ping_all_servers,
            url_test_all_servers,
            url_test_subscription,
            select_fastest_server,
            check_ip_leak,
            detect_clipboard,
            copy_to_clipboard,
            scan_qr_screen,
            check_updates,
            connect_vpn,
            disconnect_vpn,
        ])
        .setup(move |app| {
            let handle = app.handle().clone();
            let _ = setup_tray(&handle, Arc::clone(&state_for_setup));
            spawn_background_services(handle, Arc::clone(&state_for_setup));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Velo");

    app.run(move |_app_handle, event| match event {
        // Option A: When user closes the main window, destroy WebView2 completely (~0 MB WebView2 RAM)
        // while keeping Velo's Rust engine, tray icon, and VPN alive until Tray -> Quit!
        tauri::RunEvent::ExitRequested { api, .. } => {
            if !state_for_run.allow_exit.load(Ordering::Acquire) {
                api.prevent_exit();
            } else {
                state_for_run.shutdown.store(true, Ordering::Release);
                state_for_run.shutdown_all_blocking();
            }
        }
        tauri::RunEvent::Exit => {
            state_for_run.shutdown.store(true, Ordering::Release);
            state_for_run.shutdown_all_blocking();
        }
        _ => {}
    });
}
