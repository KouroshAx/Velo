export type ThemeId = "obsidian" | "cobalt" | "oled" | "arctic";
export type RoutingMode = "proxy" | "split" | "global";
export type SplitPolicy = "include" | "exclude";
export type NavTab = "home" | "apps" | "servers" | "settings";
export type ConnPhase = "disconnected" | "connecting" | "connected";

export interface AppRule {
  id: string;
  name: string;
  exe_name: string;
  path?: string | null;
  category: string;
  tunneled: boolean;
  color: string;
}

export interface SplitProfile {
  id: string;
  name: string;
  policy: SplitPolicy;
  app_rules: AppRule[];
}

export interface ServerNode {
  id: string;
  subscription_id: string;
  name: string;
  address: string;
  port: number;
  protocol: string;
  network: string;
  security: string;
  credential: string;
  sni?: string | null;
  flow?: string | null;
  fingerprint?: string | null;
  public_key?: string | null;
  short_id?: string | null;
  ws_path?: string | null;
  ws_host?: string | null;
  grpc_service?: string | null;
  raw_uri: string;
  ping_ms?: number | null;
  url_delay_ms?: number | null;
  alpn?: string | null;
  allow_insecure?: boolean;
  spx?: string | null;
  xhttp_mode?: string | null;
  wg_address?: string | null;
  wg_mtu?: number | null;
  wg_reserved?: number[] | null;
  encryption?: string | null;
  header_type?: string | null;
  kcp_seed?: string | null;
  grpc_multi_mode?: boolean;
  grpc_authority?: string | null;
  wg_preshared_key?: string | null;
  raw_outbound_json?: unknown | null;
}

export interface ManualServerInput {
  id?: string | null;
  group_name?: string | null;
  name: string;
  protocol: string;
  address: string;
  port: number;
  credential: string;
  network: string;
  security: string;
  encryption?: string | null;
  flow?: string | null;
  sni?: string | null;
  fingerprint?: string | null;
  public_key?: string | null;
  short_id?: string | null;
  spx?: string | null;
  ws_path?: string | null;
  ws_host?: string | null;
  grpc_service?: string | null;
  grpc_multi_mode?: boolean;
  grpc_authority?: string | null;
  xhttp_mode?: string | null;
  header_type?: string | null;
  kcp_seed?: string | null;
  alpn?: string | null;
  allow_insecure?: boolean;
  wg_address?: string | null;
  wg_mtu?: number | null;
  wg_reserved?: string | null;
  wg_preshared_key?: string | null;
}

export interface Subscription {
  id: string;
  name: string;
  url: string;
  updated_at: string;
  used_bytes: number;
  total_bytes: number;
  expire_ts?: number | null;
  last_refresh_epoch?: number;
}

export interface AppSettings {
  theme: ThemeId;
  window_layout: "compact" | "wide";
  launch_on_boot: boolean;
  auto_connect: boolean;
  leak_guard: boolean;
  lan_bypass: boolean;
  nrpt_dns: boolean;
  block_ipv6: boolean;
  block_quic: boolean;
  mtu: number;
  primary_dns: string;
  secondary_dns: string;
  socks_port: number;
  http_port: number;
  auto_failover: boolean;
  sub_refresh_hours: number;
  hotkey_enabled: boolean;
  hotkey_combo: string;
  custom_direct_rules: string[];
  custom_proxy_rules: string[];
  update_repo: string;
  ndis_safe_split: boolean;
  preferred_physical_if?: string | null;
}

export interface NetworkInterfaceInfo {
  if_index: number;
  gateway: string;
  lan_ip: string;
  name: string;
}

export interface SubImportEntry {
  name?: string | null;
  url: string;
}

export interface BatchSubResult {
  config: VeloConfig;
  added_count: number;
  updated_count: number;
  skipped_count: number;
  failed: string[];
  message: string;
}

export interface VeloConfig {
  mode: RoutingMode;
  split_policy: SplitPolicy;
  selected_server_id?: string | null;
  subscriptions: Subscription[];
  servers: ServerNode[];
  app_rules: AppRule[];
  settings: AppSettings;
  active_profile_id: string;
  profiles: SplitProfile[];
}

export interface ConnectionStatus {
  connected: boolean;
  mode: RoutingMode;
  server_id?: string | null;
  backend: string;
  last_error?: string | null;
}

export interface RuntimeDiagnostics {
  is_admin: boolean;
  xray_found: boolean;
  windivert_found: boolean;
  zeltun_found: boolean;
  wintun_found: boolean;
  helper_installed: boolean;
  bin_dir: string;
}

export interface RunningProcess {
  pid: number;
  exe_name: string;
  display_name: string;
  path?: string | null;
}

export interface TelemetryTick {
  connected: boolean;
  down_bps: number;
  up_bps: number;
  total_down_bytes: number;
  total_up_bytes: number;
  active_flows: number;
  memory_mb: number;
  last_error?: string | null;
}

export interface TelemetryHistory {
  down_mbps: number[];
  up_mbps: number[];
  total_down_bytes: number;
  total_up_bytes: number;
  memory_mb: number;
}

export interface FastestResult {
  config: VeloConfig;
  message: string;
  found: boolean;
}

export interface IpLeakReport {
  vpn_ip: string;
  vpn_country: string;
  vpn_isp: string;
  direct_ip: string;
  direct_country: string;
  ipv6_leaked: boolean;
  verdict: string;
  is_clean: boolean;
}

export interface ClipboardSuggestion {
  raw_text: string;
  is_subscription_url: boolean;
  label: string;
}

export interface UpdateCheckResult {
  latest_version: string;
  update_available: boolean;
  release_url: string;
  summary: string;
}
