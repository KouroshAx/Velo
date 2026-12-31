import { invoke } from "@tauri-apps/api/core";
import { listen, UnlistenFn } from "@tauri-apps/api/event";
import {
  AppRule,
  AppSettings,
  BatchSubResult,
  ClipboardSuggestion,
  ConnectionStatus,
  FastestResult,
  IpLeakReport,
  ManualServerInput,
  NetworkInterfaceInfo,
  RoutingMode,
  RunningProcess,
  RuntimeDiagnostics,
  SplitPolicy,
  SubImportEntry,
  TelemetryHistory,
  TelemetryTick,
  UpdateCheckResult,
  VeloConfig,
} from "./types";

export const api = {
  getConfig: () => invoke<VeloConfig>("get_config"),
  getStatus: () => invoke<ConnectionStatus>("get_connection_status"),
  getTelemetryHistory: () => invoke<TelemetryHistory>("get_telemetry_history"),
  getDiagnostics: () => invoke<RuntimeDiagnostics>("get_diagnostics"),
  getLogs: () => invoke<string[]>("get_logs"),
  listProcesses: () => invoke<RunningProcess[]>("list_processes"),
  listNetworkInterfaces: () =>
    invoke<NetworkInterfaceInfo[]>("list_network_interfaces"),
  repairNetwork: () => invoke<string>("repair_network"),
  getAppIcons: (requests: [string, string | null | undefined][]) =>
    invoke<Record<string, string>>("get_app_icons", { requests }),
  relaunchAdmin: () => invoke<void>("relaunch_admin"),
  toggleHelperService: () => invoke<boolean>("toggle_helper_service"),

  saveSettings: (settings: AppSettings) =>
    invoke<VeloConfig>("save_settings", { settings }),
  setRoutingMode: (mode: RoutingMode) =>
    invoke<VeloConfig>("set_routing_mode", { mode }),
  setSplitPolicy: (policy: SplitPolicy) =>
    invoke<VeloConfig>("set_split_policy", { policy }),
  upsertAppRule: (rule: AppRule) =>
    invoke<VeloConfig>("upsert_app_rule", { rule }),
  removeAppRule: (id: string) => invoke<VeloConfig>("remove_app_rule", { id }),

  switchProfile: (profileId: string) =>
    invoke<VeloConfig>("switch_profile", { profileId }),
  createProfile: (name: string) =>
    invoke<VeloConfig>("create_profile", { name }),
  deleteProfile: (profileId: string) =>
    invoke<VeloConfig>("delete_profile", { profileId }),

  selectServer: (serverId: string) =>
    invoke<VeloConfig>("select_server", { serverId }),
  importShareLinks: (rawText: string, groupName?: string) =>
    invoke<VeloConfig>("import_share_links", { rawText, groupName }),
  importConfigFile: (path: string, groupName?: string) =>
    invoke<VeloConfig>("import_config_file", { path, groupName }),
  upsertManualServer: (input: ManualServerInput) =>
    invoke<VeloConfig>("upsert_manual_server", { input }),
  deleteServer: (serverId: string) =>
    invoke<VeloConfig>("delete_server", { serverId }),
  addSubscription: (name: string, url: string) =>
    invoke<VeloConfig>("add_subscription", { name, url }),
  addSubscriptionsBatch: (entries: SubImportEntry[]) =>
    invoke<BatchSubResult>("add_subscriptions_batch", { entries }),
  updateSubscription: (subscriptionId: string, name: string, url: string) =>
    invoke<VeloConfig>("update_subscription", { subscriptionId, name, url }),
  refreshSubscription: (subscriptionId: string) =>
    invoke<VeloConfig>("refresh_subscription", { subscriptionId }),
  refreshAllSubscriptions: () =>
    invoke<BatchSubResult>("refresh_all_subscriptions"),
  deleteSubscription: (subscriptionId: string) =>
    invoke<VeloConfig>("delete_subscription", { subscriptionId }),
  pingAllServers: () => invoke<VeloConfig>("ping_all_servers"),
  urlTestAllServers: () => invoke<VeloConfig>("url_test_all_servers"),
  urlTestSubscription: (subscriptionId: string) =>
    invoke<VeloConfig>("url_test_subscription", { subscriptionId }),
  selectFastestServer: (subscriptionId?: string | null) =>
    invoke<FastestResult>("select_fastest_server", { subscriptionId }),

  checkIpLeak: () => invoke<IpLeakReport>("check_ip_leak"),
  detectClipboard: () => invoke<ClipboardSuggestion | null>("detect_clipboard"),
  copyToClipboard: (text: string) => invoke<void>("copy_to_clipboard", { text }),
  scanQrScreen: () => invoke<string>("scan_qr_screen"),
  checkUpdates: (repo: string) =>
    invoke<UpdateCheckResult>("check_updates", { repo }),

  connect: () => invoke<ConnectionStatus>("connect_vpn"),
  disconnect: () => invoke<ConnectionStatus>("disconnect_vpn"),

  onTelemetry: (cb: (tick: TelemetryTick) => void): Promise<UnlistenFn> =>
    listen<TelemetryTick>("velo://telemetry", (event) => cb(event.payload)),
  onStateSync: (cb: () => void): Promise<UnlistenFn> =>
    listen<void>("velo://state-sync", () => cb()),
};
