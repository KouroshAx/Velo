use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThemeId {
    Obsidian,
    Cobalt,
    Oled,
    Arctic,
}

impl Default for ThemeId {
    fn default() -> Self {
        Self::Obsidian
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    Proxy,
    Split,
    Global,
}

impl Default for RoutingMode {
    fn default() -> Self {
        Self::Split
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SplitPolicy {
    Include,
    Exclude,
}

impl Default for SplitPolicy {
    fn default() -> Self {
        Self::Include
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRule {
    pub id: String,
    pub name: String,
    pub exe_name: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_category")]
    pub category: String,
    #[serde(default = "default_true")]
    pub tunneled: bool,
    #[serde(default = "default_color")]
    pub color: String,
}

fn default_category() -> String {
    "App".to_string()
}
fn default_color() -> String {
    "#10b981".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub policy: SplitPolicy,
    #[serde(default)]
    pub app_rules: Vec<AppRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerNode {
    pub id: String,
    #[serde(default)]
    pub subscription_id: String,
    pub name: String,
    pub address: String,
    pub port: u16,
    pub protocol: String,
    #[serde(default = "default_network")]
    pub network: String,
    #[serde(default = "default_security")]
    pub security: String,
    #[serde(default)]
    pub credential: String,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub flow: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub short_id: Option<String>,
    #[serde(default)]
    pub ws_path: Option<String>,
    #[serde(default)]
    pub ws_host: Option<String>,
    #[serde(default)]
    pub grpc_service: Option<String>,
    #[serde(default)]
    pub raw_uri: String,
    #[serde(default)]
    pub ping_ms: Option<u32>,
    // v0.0.2 additions (backwards-compatible)
    #[serde(default)]
    pub url_delay_ms: Option<u32>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub allow_insecure: bool,
    #[serde(default)]
    pub spx: Option<String>,
    #[serde(default)]
    pub xhttp_mode: Option<String>,
    #[serde(default)]
    pub wg_address: Option<String>,
    #[serde(default)]
    pub wg_mtu: Option<u32>,
    #[serde(default)]
    pub wg_reserved: Option<Vec<u8>>,
    // v0.0.9 single-config & full V2Ray/Xray format additions (backwards-compatible)
    #[serde(default)]
    pub encryption: Option<String>,
    #[serde(default)]
    pub header_type: Option<String>,
    #[serde(default)]
    pub kcp_seed: Option<String>,
    #[serde(default)]
    pub grpc_multi_mode: bool,
    #[serde(default)]
    pub grpc_authority: Option<String>,
    #[serde(default)]
    pub xhttp_extra: Option<serde_json::Value>,
    #[serde(default)]
    pub wg_preshared_key: Option<String>,
    #[serde(default)]
    pub raw_outbound_json: Option<serde_json::Value>,
    #[serde(default)]
    pub extra_outbounds_json: Option<Vec<serde_json::Value>>,
}

fn default_network() -> String {
    "tcp".to_string()
}
fn default_security() -> String {
    "none".to_string()
}

impl ServerNode {
    pub fn effective_latency_ms(&self) -> Option<u32> {
        self.url_delay_ms.or(self.ping_ms)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub updated_at: String,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub total_bytes: u64,
    #[serde(default)]
    pub expire_ts: Option<i64>,
    #[serde(default)]
    pub last_refresh_epoch: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    #[serde(default)]
    pub theme: ThemeId,
    #[serde(default = "default_layout")]
    pub window_layout: String,
    #[serde(default)]
    pub launch_on_boot: bool,
    #[serde(default)]
    pub auto_connect: bool,
    #[serde(default = "default_true")]
    pub leak_guard: bool,
    #[serde(default = "default_true")]
    pub lan_bypass: bool,
    #[serde(default = "default_true")]
    pub nrpt_dns: bool,
    #[serde(default = "default_true")]
    pub block_ipv6: bool,
    #[serde(default = "default_true")]
    pub block_quic: bool,
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    #[serde(default = "default_dns1")]
    pub primary_dns: String,
    #[serde(default = "default_dns2")]
    pub secondary_dns: String,
    #[serde(default = "default_socks_port")]
    pub socks_port: u16,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    // v0.0.2+ additions
    #[serde(default)]
    pub auto_failover: bool,
    #[serde(default = "default_sub_refresh")]
    pub sub_refresh_hours: u32,
    #[serde(default = "default_true")]
    pub hotkey_enabled: bool,
    #[serde(default = "default_hotkey")]
    pub hotkey_combo: String,
    #[serde(default)]
    pub custom_direct_rules: Vec<String>,
    #[serde(default)]
    pub custom_proxy_rules: Vec<String>,
    #[serde(default = "default_update_repo")]
    pub update_repo: String,
    #[serde(default = "default_true")]
    pub ndis_safe_split: bool,
    #[serde(default)]
    pub preferred_physical_if: Option<String>,
}

fn default_layout() -> String {
    "compact".to_string()
}
fn default_true() -> bool {
    true
}
fn default_mtu() -> u32 {
    1500
}
fn default_dns1() -> String {
    "1.1.1.1".to_string()
}
fn default_dns2() -> String {
    "8.8.8.8".to_string()
}
fn default_socks_port() -> u16 {
    10808
}
fn default_http_port() -> u16 {
    10809
}
fn default_sub_refresh() -> u32 {
    24
}
fn default_hotkey() -> String {
    "Ctrl+Alt+V".to_string()
}
fn default_update_repo() -> String {
    "velo-vpn/velo".to_string()
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            theme: ThemeId::Obsidian,
            window_layout: default_layout(),
            launch_on_boot: false,
            auto_connect: false,
            leak_guard: true,
            lan_bypass: true,
            nrpt_dns: true,
            block_ipv6: true,
            block_quic: true,
            mtu: default_mtu(),
            primary_dns: default_dns1(),
            secondary_dns: default_dns2(),
            socks_port: default_socks_port(),
            http_port: default_http_port(),
            auto_failover: false,
            sub_refresh_hours: default_sub_refresh(),
            hotkey_enabled: true,
            hotkey_combo: default_hotkey(),
            custom_direct_rules: Vec::new(),
            custom_proxy_rules: Vec::new(),
            update_repo: default_update_repo(),
            ndis_safe_split: true,
            preferred_physical_if: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VeloConfig {
    #[serde(default)]
    pub config_version: u32,
    #[serde(default)]
    pub mode: RoutingMode,
    #[serde(default)]
    pub split_policy: SplitPolicy,
    #[serde(default)]
    pub selected_server_id: Option<String>,
    #[serde(default)]
    pub subscriptions: Vec<Subscription>,
    #[serde(default)]
    pub servers: Vec<ServerNode>,
    #[serde(default)]
    pub app_rules: Vec<AppRule>,
    #[serde(default)]
    pub settings: AppSettings,
    #[serde(default)]
    pub active_profile_id: String,
    #[serde(default)]
    pub profiles: Vec<SplitProfile>,
}

impl Default for VeloConfig {
    fn default() -> Self {
        let rules = default_app_rules();
        let profiles = default_profiles(&rules);
        Self {
            config_version: 2,
            mode: RoutingMode::Split,
            split_policy: SplitPolicy::Include,
            selected_server_id: None,
            subscriptions: Vec::new(),
            servers: Vec::new(),
            app_rules: rules,
            settings: AppSettings::default(),
            active_profile_id: "default".to_string(),
            profiles,
        }
    }
}

impl VeloConfig {
    pub fn migrate(&mut self) {
        self.ensure_profiles_migrated();
        if self.config_version < 2 {
            // v0.0.2-alpha defaulted auto_failover=true, which caused unexpected IP switches.
            // Reset to opt-in (false) once on migration, and enable NDIS/WinDivert Safe Split.
            self.settings.auto_failover = false;
            self.settings.ndis_safe_split = true;
            self.config_version = 2;
        }
    }

    pub fn ensure_profiles_migrated(&mut self) {
        if self.profiles.is_empty() {
            let mut profiles = default_profiles(&self.app_rules);
            if let Some(first) = profiles.first_mut() {
                first.policy = self.split_policy;
                first.app_rules = self.app_rules.clone();
            }
            self.profiles = profiles;
            self.active_profile_id = "default".to_string();
        } else if self.active_profile_id.is_empty()
            || !self.profiles.iter().any(|p| p.id == self.active_profile_id)
        {
            self.active_profile_id = self.profiles[0].id.clone();
        }
    }

    pub fn sync_active_profile(&mut self) {
        self.ensure_profiles_migrated();
        if let Some(p) = self
            .profiles
            .iter_mut()
            .find(|p| p.id == self.active_profile_id)
        {
            p.policy = self.split_policy;
            p.app_rules = self.app_rules.clone();
        }
    }

    pub fn switch_profile(&mut self, profile_id: &str) -> bool {
        self.sync_active_profile();
        if let Some(target) = self.profiles.iter().find(|p| p.id == profile_id).cloned() {
            self.active_profile_id = target.id;
            self.split_policy = target.policy;
            self.app_rules = target.app_rules;
            true
        } else {
            false
        }
    }
}

fn default_app_rules() -> Vec<AppRule> {
    vec![
        AppRule {
            id: "discord".into(),
            name: "Discord".into(),
            exe_name: "Discord.exe".into(),
            path: None,
            category: "Communication".into(),
            tunneled: true,
            color: "#5865F2".into(),
        },
        AppRule {
            id: "telegram".into(),
            name: "Telegram".into(),
            exe_name: "Telegram.exe".into(),
            path: None,
            category: "Communication".into(),
            tunneled: true,
            color: "#26A5E4".into(),
        },
        AppRule {
            id: "chrome".into(),
            name: "Google Chrome".into(),
            exe_name: "chrome.exe".into(),
            path: None,
            category: "Browser".into(),
            tunneled: true,
            color: "#EA4335".into(),
        },
        AppRule {
            id: "spotify".into(),
            name: "Spotify".into(),
            exe_name: "Spotify.exe".into(),
            path: None,
            category: "Media".into(),
            tunneled: false,
            color: "#1DB954".into(),
        },
    ]
}

fn default_profiles(base_rules: &[AppRule]) -> Vec<SplitProfile> {
    vec![
        SplitProfile {
            id: "default".into(),
            name: "Default".into(),
            policy: SplitPolicy::Include,
            app_rules: base_rules.to_vec(),
        },
        SplitProfile {
            id: "gaming".into(),
            name: "Gaming".into(),
            policy: SplitPolicy::Exclude,
            app_rules: vec![
                AppRule {
                    id: "steam".into(),
                    name: "Steam".into(),
                    exe_name: "steam.exe".into(),
                    path: None,
                    category: "Game".into(),
                    tunneled: false,
                    color: "#334155".into(),
                },
                AppRule {
                    id: "valorant".into(),
                    name: "Valorant".into(),
                    exe_name: "VALORANT-Win64-Shipping.exe".into(),
                    path: None,
                    category: "Game".into(),
                    tunneled: false,
                    color: "#FF4655".into(),
                },
                AppRule {
                    id: "epic".into(),
                    name: "Epic Games".into(),
                    exe_name: "EpicGamesLauncher.exe".into(),
                    path: None,
                    category: "Game".into(),
                    tunneled: false,
                    color: "#6366f1".into(),
                },
            ],
        },
        SplitProfile {
            id: "work".into(),
            name: "Work & Dev".into(),
            policy: SplitPolicy::Include,
            app_rules: vec![
                AppRule {
                    id: "code".into(),
                    name: "VS Code".into(),
                    exe_name: "Code.exe".into(),
                    path: None,
                    category: "Dev".into(),
                    tunneled: true,
                    color: "#0ea5e9".into(),
                },
                AppRule {
                    id: "chrome_w".into(),
                    name: "Google Chrome".into(),
                    exe_name: "chrome.exe".into(),
                    path: None,
                    category: "Browser".into(),
                    tunneled: true,
                    color: "#EA4335".into(),
                },
                AppRule {
                    id: "wt".into(),
                    name: "Windows Terminal".into(),
                    exe_name: "WindowsTerminal.exe".into(),
                    path: None,
                    category: "Dev".into(),
                    tunneled: true,
                    color: "#10b981".into(),
                },
            ],
        },
    ]
}

pub fn app_data_dir() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("Velo");
    let _ = fs::create_dir_all(&dir);
    let _ = fs::create_dir_all(dir.join("bin"));
    dir
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn load_config() -> VeloConfig {
    let path = config_path();
    let mut cfg = if let Ok(raw) = fs::read_to_string(&path) {
        serde_json::from_str::<VeloConfig>(&raw).unwrap_or_default()
    } else {
        VeloConfig::default()
    };
    cfg.migrate();
    let _ = save_config(&cfg);
    cfg
}

pub fn save_config(cfg: &VeloConfig) -> Result<()> {
    let path = config_path();
    let tmp = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(cfg)?;
    fs::write(&tmp, json)?;
    if fs::rename(&tmp, &path).is_err() {
        fs::copy(&tmp, &path)?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}
