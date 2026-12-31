import React, { useEffect, useState } from "react";
import {
  Check,
  CheckCircle2,
  Palette,
  RefreshCw,
  Shield,
  Sliders,
  Terminal,
  Wrench,
  XCircle,
} from "lucide-react";
import { api } from "../api";
import { THEMES } from "../themes";
import {
  AppSettings,
  NetworkInterfaceInfo,
  RuntimeDiagnostics,
  ThemeId,
  VeloConfig,
} from "../types";

type SettingsTab = "general" | "appearance" | "advanced";

interface SettingsViewProps {
  config: VeloConfig;
  diagnostics: RuntimeDiagnostics | null;
  onUpdateSettings: (next: AppSettings) => void;
  onResizeWindow: (layout: "compact" | "wide") => void;
  onRefreshDiagnostics: () => void;
  onRelaunchAdmin: () => void;
}

export const SettingsView: React.FC<SettingsViewProps> = ({
  config,
  diagnostics,
  onUpdateSettings,
  onResizeWindow,
  onRefreshDiagnostics,
  onRelaunchAdmin,
}) => {
  const [subTab, setSubTab] = useState<SettingsTab>("general");
  const [logs, setLogs] = useState<string[]>([]);
  const [showLogs, setShowLogs] = useState(false);
  const [helperMsg, setHelperMsg] = useState<string | null>(null);
  const [repairMsg, setRepairMsg] = useState<string | null>(null);
  const [repairing, setRepairing] = useState(false);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);
  const [nics, setNics] = useState<NetworkInterfaceInfo[]>([]);
  const [directInput, setDirectInput] = useState(
    (config.settings.custom_direct_rules ?? []).join(", ")
  );
  const [proxyInput, setProxyInput] = useState(
    (config.settings.custom_proxy_rules ?? []).join(", ")
  );

  const s = config.settings;

  useEffect(() => {
    setDirectInput((config.settings.custom_direct_rules ?? []).join(", "));
    setProxyInput((config.settings.custom_proxy_rules ?? []).join(", "));
  }, [config.settings.custom_direct_rules, config.settings.custom_proxy_rules]);

  useEffect(() => {
    if (subTab === "advanced") {
      api
        .listNetworkInterfaces()
        .then(setNics)
        .catch(() => setNics([]));
    }
  }, [subTab]);

  const handleRepairNetwork = async () => {
    setRepairing(true);
    setRepairMsg(null);
    try {
      const msg = await api.repairNetwork();
      setRepairMsg(msg);
    } catch (err) {
      setRepairMsg(String(err));
    } finally {
      setRepairing(false);
    }
  };

  const HOTKEY_PRESETS = ["Ctrl+Alt+V", "Ctrl+Shift+V", "Alt+Shift+V", "Ctrl+Alt+X"];
  const cycleHotkey = () => {
    const idx = HOTKEY_PRESETS.indexOf(s.hotkey_combo || "Ctrl+Alt+V");
    const next = HOTKEY_PRESETS[(idx + 1) % HOTKEY_PRESETS.length];
    onUpdateSettings({ ...s, hotkey_combo: next });
  };

  const handleToggleHelper = async () => {
    setHelperMsg(null);
    try {
      const installed = await api.toggleHelperService();
      onRefreshDiagnostics();
      setHelperMsg(
        installed
          ? "Zero-UAC Helper installed — TUN launches cleanly without UAC prompts."
          : "Zero-UAC Helper uninstalled."
      );
    } catch (err) {
      setHelperMsg(String(err));
    }
  };

  const handleSaveCustomRules = () => {
    const parse = (raw: string) =>
      raw
        .split(/[,\n;]/)
        .map((x) => x.trim())
        .filter(Boolean);
    onUpdateSettings({
      ...s,
      custom_direct_rules: parse(directInput),
      custom_proxy_rules: parse(proxyInput),
    });
  };

  const handleCheckUpdates = async () => {
    setUpdateMsg("Checking GitHub Releases...");
    try {
      const res = await api.checkUpdates(s.update_repo || "velo-vpn/velo");
      setUpdateMsg(
        res.update_available && res.release_url
          ? `${res.summary} — ${res.release_url}`
          : res.summary
      );
    } catch (err) {
      setUpdateMsg(String(err));
    }
  };

  const toggleBool = (key: keyof AppSettings) => {
    onUpdateSettings({ ...s, [key]: !s[key] });
  };

  const selectTheme = (theme: ThemeId) => {
    onUpdateSettings({ ...s, theme });
  };

  const selectLayout = (layout: "compact" | "wide") => {
    onUpdateSettings({ ...s, window_layout: layout });
    onResizeWindow(layout);
  };

  useEffect(() => {
    if (showLogs) {
      api.getLogs().then(setLogs).catch(() => setLogs([]));
    }
  }, [showLogs]);

  const SwitchRow = ({
    label,
    desc,
    checked,
    onToggle,
  }: {
    label: string;
    desc: string;
    checked: boolean;
    onToggle: () => void;
  }) => (
    <button
      onClick={onToggle}
      className="w-full px-4 py-3 flex items-center justify-between gap-3 v-hover text-left cursor-pointer"
    >
      <div className="min-w-0">
        <div className="text-xs font-semibold">{label}</div>
        <div className="text-xs v-muted truncate">{desc}</div>
      </div>
      <div
        className="switch-track"
        style={{ background: checked ? "var(--v-accent)" : "var(--v-elev-3)" }}
      >
        <span
          className="switch-thumb"
          style={{ transform: `translateX(${checked ? "16px" : "0px"})` }}
        />
      </div>
    </button>
  );

  const subTabs: { id: SettingsTab; label: string; icon: React.ReactNode }[] = [
    { id: "general", label: "General", icon: <Shield size={13} /> },
    { id: "appearance", label: "Appearance", icon: <Palette size={13} /> },
    { id: "advanced", label: "Advanced", icon: <Sliders size={13} /> },
  ];

  const subIdx = subTabs.findIndex((t) => t.id === subTab);

  return (
    <div className="space-y-3.5">
      <div>
        <h2 className="text-base font-semibold tracking-tight">Settings</h2>
        <p className="text-xs v-muted">Velo v0.0.10-alpha · Rust Core</p>
      </div>

      {/* Sliding 3-Tab Settings Sub-Navigation */}
      <div className="relative grid grid-cols-3 p-1 rounded-2xl v-pill">
        <div
          className="mode-indicator"
          style={{ transform: `translateX(${subIdx * 100}%)` }}
        />
        {subTabs.map((t) => (
          <button
            key={t.id}
            onClick={() => setSubTab(t.id)}
            className="relative z-10 py-2 px-2 rounded-xl text-xs font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            style={{ color: subTab === t.id ? "var(--v-text)" : "var(--v-text-2)" }}
          >
            {t.icon}
            <span>{t.label}</span>
          </button>
        ))}
      </div>

      {/* GENERAL TAB */}
      {subTab === "general" && (
        <div className="space-y-3.5 page-enter-fade">
          <div className="v-card rounded-[22px] overflow-hidden divide-y v-hairline">
            <SwitchRow
              label="Start with Windows"
              desc="Launch quietly in the system tray at login"
              checked={s.launch_on_boot}
              onToggle={() => toggleBool("launch_on_boot")}
            />
            <SwitchRow
              label="Auto-Connect"
              desc="Reconnect your last server and mode on launch"
              checked={s.auto_connect}
              onToggle={() => toggleBool("auto_connect")}
            />
            <SwitchRow
              label="Auto-Failover (Changes IP)"
              desc="OFF recommended — switches to another server if tunnel fails 4 probes"
              checked={s.auto_failover ?? false}
              onToggle={() => toggleBool("auto_failover")}
            />
            <SwitchRow
              label="NDIS / WinDivert Safe Split"
              desc="Prevent Split Tunnel from hijacking host DNS, IPv6 & game boosters"
              checked={s.ndis_safe_split ?? true}
              onToggle={() => toggleBool("ndis_safe_split")}
            />
            <SwitchRow
              label="Strict Split Leak Guard"
              desc="Drop unattributed packets (ignored in Safe Split Include mode)"
              checked={s.leak_guard}
              onToggle={() => toggleBool("leak_guard")}
            />
            <SwitchRow
              label="Bypass Local Network"
              desc="Keep LAN devices, printers, and local servers direct"
              checked={s.lan_bypass}
              onToggle={() => toggleBool("lan_bypass")}
            />
          </div>

          {/* Subscription Auto-Refresh & Global Hotkey */}
          <div className="v-card rounded-[22px] p-4 space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold">Subscription Auto-Refresh</div>
                <div className="v-muted truncate">Keep server lists & quota fresh</div>
              </div>
              <div className="flex items-center gap-1 shrink-0">
                {[
                  { label: "Off", val: 0 },
                  { label: "Launch", val: 1 },
                  { label: "12h", val: 12 },
                  { label: "24h", val: 24 },
                ].map((opt) => (
                  <button
                    key={opt.val}
                    onClick={() => onUpdateSettings({ ...s, sub_refresh_hours: opt.val })}
                    className="px-2 py-1 rounded-lg font-semibold cursor-pointer"
                    style={
                      (s.sub_refresh_hours ?? 24) === opt.val
                        ? { background: "var(--v-accent)", color: "var(--v-accent-contrast)" }
                        : { background: "var(--v-elev-2)", color: "var(--v-text-2)" }
                    }
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="h-px" style={{ background: "var(--v-hairline)" }} />

            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold">Global Toggle Hotkey</div>
                <div className="v-muted truncate">Toggle VPN from anywhere</div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  onClick={cycleHotkey}
                  className="px-2.5 py-1 rounded-lg font-mono font-semibold v-pill v-hover cursor-pointer"
                  title="Click to cycle shortcut"
                >
                  {s.hotkey_combo || "Ctrl+Alt+V"}
                </button>
                <button
                  onClick={() => toggleBool("hotkey_enabled")}
                  className="switch-track cursor-pointer"
                  style={{
                    background: (s.hotkey_enabled ?? true) ? "var(--v-accent)" : "var(--v-elev-3)",
                  }}
                >
                  <span
                    className="switch-thumb"
                    style={{
                      transform: `translateX(${(s.hotkey_enabled ?? true) ? "16px" : "0px"})`,
                    }}
                  />
                </button>
              </div>
            </div>
          </div>

          {/* Core Engine Diagnostics Card */}
          <div className="v-card rounded-[22px] p-4 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold">Engine & Driver Status</span>
              <button
                onClick={onRefreshDiagnostics}
                className="p-1.5 rounded-lg v-pill v-hover cursor-pointer"
                title="Re-check binaries"
              >
                <RefreshCw size={13} />
              </button>
            </div>

            <div className="space-y-2 text-xs">
              {[
                {
                  label: "Administrator Privileges (for TUN)",
                  ok: diagnostics?.is_admin ?? false,
                  action: !diagnostics?.is_admin ? (
                    <button
                      onClick={onRelaunchAdmin}
                      className="px-2 py-0.5 rounded-md font-semibold cursor-pointer"
                      style={{
                        background: "var(--v-accent-soft)",
                        color: "var(--v-accent)",
                      }}
                    >
                      Elevate
                    </button>
                  ) : null,
                },
                { label: "xray.exe (V2Ray/Xray Core)", ok: diagnostics?.xray_found ?? false },
                { label: "WinDivert (Zero-Adapter Split Engine)", ok: diagnostics?.windivert_found ?? false },
                { label: "zeltun.dll (Global Wintun Engine)", ok: diagnostics?.zeltun_found ?? false },
                { label: "wintun.dll (Wintun Driver)", ok: diagnostics?.wintun_found ?? false },
              ].map((item) => (
                <div key={item.label} className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 min-w-0">
                    {item.ok ? (
                      <CheckCircle2 size={14} style={{ color: "var(--v-accent)" }} />
                    ) : (
                      <XCircle size={14} style={{ color: "var(--v-warn)" }} />
                    )}
                    <span className="truncate">{item.label}</span>
                  </div>
                  {item.action ?? (
                    <span className="font-mono v-muted">{item.ok ? "Ready" : "Missing"}</span>
                  )}
                </div>
              ))}
            </div>

            {diagnostics && (
              <div className="pt-2 border-t v-hairline text-xs v-muted">
                Binaries folder:{" "}
                <span className="font-mono select-text break-all">{diagnostics.bin_dir}</span>
              </div>
            )}
          </div>
        </div>
      )}

      {/* APPEARANCE TAB (Stores the 4 selected themes + layout preset) */}
      {subTab === "appearance" && (
        <div className="space-y-3.5 page-enter-fade">
          <div className="space-y-2">
            <div className="text-xs font-semibold px-1">Theme</div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              {THEMES.map((th) => {
                const active = s.theme === th.id;
                return (
                  <button
                    key={th.id}
                    onClick={() => selectTheme(th.id)}
                    className="v-card rounded-[20px] p-3.5 text-left transition cursor-pointer space-y-3"
                    style={{
                      borderColor: active ? th.accent : "var(--v-hairline)",
                      boxShadow: active ? `0 0 0 1px ${th.accent}` : "none",
                    }}
                  >
                    {/* Mini UI Preview Swatch */}
                    <div
                      className="rounded-xl p-2.5 space-y-2 border"
                      style={{
                        background: th.bg,
                        borderColor: th.light ? "rgba(15,23,42,0.08)" : "rgba(255,255,255,0.08)",
                      }}
                    >
                      <div className="flex items-center justify-between">
                        <div className="flex items-center gap-1.5">
                          <span
                            className="w-2.5 h-2.5 rounded-full"
                            style={{ background: th.accent }}
                          />
                          <span
                            className="h-2 w-12 rounded-full"
                            style={{
                              background: th.light
                                ? "rgba(15,23,42,0.22)"
                                : "rgba(255,255,255,0.22)",
                            }}
                          />
                        </div>
                        <span
                          className="w-5 h-5 rounded-full flex items-center justify-center"
                          style={{ background: th.accent, color: th.light ? "#fff" : "#0b0e13" }}
                        >
                          {active && <Check size={11} strokeWidth={3} />}
                        </span>
                      </div>
                      <div
                        className="rounded-lg p-2 flex items-end gap-1 h-9"
                        style={{ background: th.card }}
                      >
                        <div
                          className="w-full h-3 rounded-full opacity-80"
                          style={{
                            background: `linear-gradient(90deg, ${th.accent}, ${th.upload})`,
                          }}
                        />
                      </div>
                    </div>

                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold truncate">{th.name}</div>
                        <div className="text-xs v-muted truncate">{th.subtitle}</div>
                      </div>
                      <span
                        className="text-xs px-2 py-0.5 rounded-full shrink-0"
                        style={{
                          background: active ? "var(--v-accent-soft)" : "var(--v-elev-2)",
                          color: active ? "var(--v-accent)" : "var(--v-text-2)",
                        }}
                      >
                        {th.light ? "Light" : "Dark"}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Window Proportions Preset */}
          <div className="v-card rounded-[22px] p-4 space-y-2.5">
            <div className="text-xs font-semibold">Window Proportions</div>
            <div className="grid grid-cols-2 p-1 rounded-2xl v-pill gap-1 text-xs">
              <button
                onClick={() => selectLayout("compact")}
                className="py-2 rounded-xl font-medium cursor-pointer transition"
                style={
                  s.window_layout === "compact"
                    ? { background: "var(--v-elev-1)", color: "var(--v-text)" }
                    : { color: "var(--v-text-2)" }
                }
              >
                Mobile-Style (440px)
              </button>
              <button
                onClick={() => selectLayout("wide")}
                className="py-2 rounded-xl font-medium cursor-pointer transition"
                style={
                  s.window_layout === "wide"
                    ? { background: "var(--v-elev-1)", color: "var(--v-text)" }
                    : { color: "var(--v-text-2)" }
                }
              >
                Desktop Wide (780px)
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ADVANCED TAB */}
      {subTab === "advanced" && (
        <div className="space-y-3.5 page-enter-fade">
          <div className="v-card rounded-[22px] overflow-hidden divide-y v-hairline">
            <SwitchRow
              label="NRPT DNS Isolation"
              desc="Isolate DNS queries per-app via Windows NRPT to prevent DNS leaks"
              checked={s.nrpt_dns}
              onToggle={() => toggleBool("nrpt_dns")}
            />
            <SwitchRow
              label="Block IPv6 on TUN"
              desc="Drop untracked IPv6 packets so traffic never leaks around IPv4 tunnel"
              checked={s.block_ipv6}
              onToggle={() => toggleBool("block_ipv6")}
            />
            <SwitchRow
              label="Block QUIC (UDP 443)"
              desc="Force stable TCP/HTTP2 over V2Ray proxies"
              checked={s.block_quic}
              onToggle={() => toggleBool("block_quic")}
            />
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-3 text-xs">
            <div className="font-semibold">TUN & Local Proxy Ports</div>
            <div className="grid grid-cols-2 gap-2.5">
              <label className="space-y-1">
                <span className="v-muted block">Primary DNS</span>
                <input
                  type="text"
                  value={s.primary_dns}
                  onChange={(e) => onUpdateSettings({ ...s, primary_dns: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl v-pill font-mono outline-none"
                />
              </label>
              <label className="space-y-1">
                <span className="v-muted block">Secondary DNS</span>
                <input
                  type="text"
                  value={s.secondary_dns}
                  onChange={(e) => onUpdateSettings({ ...s, secondary_dns: e.target.value })}
                  className="w-full px-3 py-2 rounded-xl v-pill font-mono outline-none"
                />
              </label>
              <label className="space-y-1">
                <span className="v-muted block">SOCKS5 Port</span>
                <input
                  type="number"
                  value={s.socks_port}
                  onChange={(e) =>
                    onUpdateSettings({ ...s, socks_port: Number(e.target.value) || 10808 })
                  }
                  className="w-full px-3 py-2 rounded-xl v-pill font-mono outline-none"
                />
              </label>
              <label className="space-y-1">
                <span className="v-muted block">HTTP Proxy Port</span>
                <input
                  type="number"
                  value={s.http_port}
                  onChange={(e) =>
                    onUpdateSettings({ ...s, http_port: Number(e.target.value) || 10809 })
                  }
                  className="w-full px-3 py-2 rounded-xl v-pill font-mono outline-none"
                />
              </label>
            </div>
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold">Physical Network Adapter (TUN Direct)</div>
                <div className="v-muted">
                  Pin your Ethernet/Wi-Fi adapter so virtual/NDIS adapters never hijack direct traffic
                </div>
              </div>
              <button
                onClick={() =>
                  api
                    .listNetworkInterfaces()
                    .then(setNics)
                    .catch(() => {})
                }
                className="p-1.5 rounded-lg v-pill v-hover cursor-pointer shrink-0"
                title="Refresh physical adapters"
              >
                <RefreshCw size={13} />
              </button>
            </div>
            <select
              value={s.preferred_physical_if ?? ""}
              onChange={(e) =>
                onUpdateSettings({
                  ...s,
                  preferred_physical_if: e.target.value ? e.target.value : null,
                })
              }
              className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none cursor-pointer"
              style={{ background: "var(--v-elev-2)", color: "var(--v-text)" }}
            >
              <option value="">Auto (Physical Ethernet / Wi-Fi only)</option>
              {nics.map((n) => (
                <option key={`${n.if_index}-${n.name}`} value={n.name}>
                  {n.name} ({n.lan_ip} → gw {n.gateway})
                </option>
              ))}
            </select>
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold">Repair Windows Network</div>
                <div className="v-muted">
                  Disconnect, remove stale NRPT DNS policies, reset routes & flush DNS
                </div>
              </div>
              <button
                onClick={handleRepairNetwork}
                disabled={repairing}
                className="px-3 py-1.5 rounded-xl font-semibold shrink-0 cursor-pointer flex items-center gap-1.5 v-pill v-hover"
              >
                <Wrench size={13} />
                <span>{repairing ? "Repairing..." : "Repair"}</span>
              </button>
            </div>
            {repairMsg && <div className="v-muted">{repairMsg}</div>}
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="font-semibold">Zero-UAC Background Helper</div>
                <div className="v-muted">
                  {diagnostics?.helper_installed
                    ? "Installed — TUN launches without repeated UAC prompts"
                    : "Install once as Admin to avoid UAC popups on reboot"}
                </div>
              </div>
              <button
                onClick={handleToggleHelper}
                className="px-3 py-1.5 rounded-xl font-semibold shrink-0 cursor-pointer"
                style={
                  diagnostics?.helper_installed
                    ? { background: "var(--v-danger-soft)", color: "var(--v-danger)" }
                    : { background: "var(--v-accent)", color: "var(--v-accent-contrast)" }
                }
              >
                {diagnostics?.helper_installed ? "Uninstall" : "Install"}
              </button>
            </div>
            {helperMsg && <div className="v-muted">{helperMsg}</div>}
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-2.5 text-xs">
            <div className="font-semibold">Custom Domain / IP Overrides</div>
            <label className="space-y-1 block">
              <span className="v-muted block">Force Direct (comma-separated)</span>
              <input
                type="text"
                value={directInput}
                onChange={(e) => setDirectInput(e.target.value)}
                placeholder="domain:localbank.com, 198.51.100.0/24"
                className="w-full px-3 py-2 rounded-xl v-pill font-mono outline-none"
              />
            </label>
            <label className="space-y-1 block">
              <span className="v-muted block">Force Proxy (comma-separated)</span>
              <input
                type="text"
                value={proxyInput}
                onChange={(e) => setProxyInput(e.target.value)}
                placeholder="domain:example.org, 203.0.113.0/24"
                className="w-full px-3 py-2 rounded-xl v-pill font-mono outline-none"
              />
            </label>
            <div className="flex justify-end">
              <button
                onClick={handleSaveCustomRules}
                className="px-3 py-1.5 rounded-xl font-semibold cursor-pointer"
                style={{ background: "var(--v-accent)", color: "var(--v-accent-contrast)" }}
              >
                Save Rules
              </button>
            </div>
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-2 text-xs">
            <div className="font-semibold">Updates (GitHub Releases)</div>
            <div className="flex items-center gap-2">
              <input
                type="text"
                value={s.update_repo ?? "velo-vpn/velo"}
                onChange={(e) => onUpdateSettings({ ...s, update_repo: e.target.value })}
                placeholder="owner/repo"
                className="flex-1 px-3 py-1.5 rounded-xl v-pill font-mono outline-none"
              />
              <button
                onClick={handleCheckUpdates}
                className="px-3 py-1.5 rounded-xl font-semibold v-pill v-hover cursor-pointer shrink-0"
              >
                Check
              </button>
            </div>
            {updateMsg && (
              <div className="v-muted break-all select-text">{updateMsg}</div>
            )}
          </div>

          <div className="v-card rounded-[22px] p-4 space-y-2.5">
            <button
              onClick={() => setShowLogs(!showLogs)}
              className="w-full flex items-center justify-between text-xs font-semibold cursor-pointer"
            >
              <span className="flex items-center gap-2">
                <Terminal size={14} /> Core Logs
              </span>
              <span className="v-muted">{showLogs ? "Hide" : "Show"}</span>
            </button>
            {showLogs && (
              <div className="max-h-36 overflow-y-auto thin-scroll rounded-xl v-pill p-2.5 font-mono text-xs v-muted space-y-1 select-text">
                {logs.length === 0 ? (
                  <div>No core logs yet.</div>
                ) : (
                  logs.map((line, i) => (
                    <div key={i} className="break-all">
                      {line}
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
