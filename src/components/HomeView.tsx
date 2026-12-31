import React, { useState } from "react";
import {
  AlertTriangle,
  ChevronRight,
  Globe,
  LayoutGrid,
  Lock,
  Power,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { api } from "../api";
import {
  ConnPhase,
  IpLeakReport,
  NavTab,
  RoutingMode,
  RuntimeDiagnostics,
  VeloConfig,
} from "../types";
import { TrafficChart } from "./TrafficChart";

const MODE_ORDER: RoutingMode[] = ["proxy", "split", "global"];

interface HomeViewProps {
  config: VeloConfig;
  connPhase: ConnPhase;
  justConnected: boolean;
  ripples: number[];
  errorMsg: string | null;
  diagnostics: RuntimeDiagnostics | null;
  downSeries: number[];
  upSeries: number[];
  totalDownBytes: number;
  totalUpBytes: number;
  memoryMb: number;
  isWide: boolean;
  onToggleConnect: () => void;
  onChangeMode: (mode: RoutingMode) => void;
  onNavigate: (tab: NavTab) => void;
  onRelaunchAdmin: () => void;
}

export const HomeView: React.FC<HomeViewProps> = ({
  config,
  connPhase,
  justConnected,
  ripples,
  errorMsg,
  diagnostics,
  downSeries,
  upSeries,
  totalDownBytes,
  totalUpBytes,
  memoryMb,
  isWide,
  onToggleConnect,
  onChangeMode,
  onNavigate,
  onRelaunchAdmin,
}) => {
  const [ipBusy, setIpBusy] = useState(false);
  const [ipReport, setIpReport] = useState<IpLeakReport | null>(null);

  const handleCheckIp = async (e: React.MouseEvent) => {
    e.stopPropagation();
    if (ipBusy) return;
    setIpBusy(true);
    try {
      const rep = await api.checkIpLeak();
      setIpReport(rep);
    } finally {
      setIpBusy(false);
    }
  };

  const activeServer =
    config.servers.find((s) => s.id === config.selected_server_id) ??
    config.servers[0] ??
    null;

  const isConn = connPhase === "connected";
  const isBusy = connPhase === "connecting";
  const modeIdx = MODE_ORDER.indexOf(config.mode);

  const tunneledAppsCount = config.app_rules.filter((a) =>
    config.split_policy === "include" ? a.tunneled : !a.tunneled
  ).length;

  const splitRowTitle =
    config.mode === "proxy"
      ? "System Proxy"
      : config.mode === "global"
      ? "System-Wide Tunnel"
      : config.split_policy === "include"
      ? `Split Tunnel · ${tunneledAppsCount} app${tunneledAppsCount === 1 ? "" : "s"}`
      : `Split Tunnel · ${tunneledAppsCount} bypassed`;

  const splitRowSub =
    config.mode === "proxy"
      ? "WinINET proxy · browsers & proxy-aware apps"
      : config.mode === "global"
      ? "All Windows traffic routed via Wintun"
      : config.split_policy === "include"
      ? diagnostics?.windivert_found
        ? "Zero-adapter per-app split · NDIS/WinDivert safe"
        : "Only selected apps use VPN · Wintun fallback"
      : diagnostics?.windivert_found
      ? "Zero-adapter split · all except bypassed use VPN"
      : "All apps except bypassed use VPN";

  const needsAdminWarning =
    (config.mode === "split" || config.mode === "global") &&
    diagnostics &&
    !diagnostics.is_admin;

  const heroCard = (
    <div className="v-card rounded-[22px] p-5 space-y-4 relative overflow-hidden">
      <div
        className="hero-ambient"
        style={{
          opacity: isConn ? 0.9 : isBusy ? 0.45 : 0,
          transform: isConn ? "scale(1)" : "scale(0.75)",
        }}
      />

      <div className="relative z-10 flex items-center justify-between gap-4">
        <div className="space-y-1 min-w-0">
          <div
            className="inline-flex items-center gap-1.5 text-xs font-medium px-2.5 py-0.5 rounded-full transition-colors"
            style={{
              background: isConn
                ? "var(--v-accent-soft)"
                : isBusy
                ? "var(--v-warn-soft)"
                : "var(--v-elev-2)",
              color: isConn
                ? "var(--v-accent)"
                : isBusy
                ? "var(--v-warn)"
                : "var(--v-text-2)",
            }}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${isBusy ? "animate-pulse" : ""}`}
              style={{
                background: isConn
                  ? "var(--v-accent)"
                  : isBusy
                  ? "var(--v-warn)"
                  : "var(--v-text-3)",
              }}
            />
            {isConn ? "Protected" : isBusy ? "Handshaking..." : "Disconnected"}
          </div>

          <div className="text-base font-semibold tracking-tight truncate pt-0.5">
            {activeServer ? activeServer.name : "No Server Selected"}
          </div>
          <div className="text-xs v-muted flex items-center gap-2 truncate">
            {activeServer ? (
              <>
                <span className="uppercase">{activeServer.protocol}</span>
                {activeServer.security !== "none" && (
                  <>
                    <span>·</span>
                    <span className="capitalize">{activeServer.security}</span>
                  </>
                )}
                <span>·</span>
                <span
                  className="font-mono tabular-nums"
                  style={{ color: isConn ? "var(--v-accent)" : "var(--v-text-2)" }}
                >
                  {(activeServer.url_delay_ms ?? activeServer.ping_ms)
                    ? `${activeServer.url_delay_ms ?? activeServer.ping_ms} ms`
                    : `${activeServer.port}`}
                </span>
              </>
            ) : (
              <span>Add a subscription or link in Servers</span>
            )}
          </div>
        </div>

        <button
          onClick={onToggleConnect}
          aria-label="Toggle VPN Connection"
          className={`power-btn w-16 h-16 rounded-full flex items-center justify-center shrink-0 cursor-pointer ${
            isConn ? (justConnected ? "power-just-connected" : "power-is-connected") : ""
          }`}
          style={{
            background: isConn ? "var(--v-accent)" : "var(--v-elev-2)",
            color: isConn
              ? "var(--v-accent-contrast)"
              : isBusy
              ? "var(--v-accent)"
              : "var(--v-text-2)",
            border: `1px solid ${
              isConn
                ? "transparent"
                : isBusy
                ? "var(--v-accent)"
                : "var(--v-hairline-strong)"
            }`,
          }}
        >
          {ripples.map((id) => (
            <span key={id} className="power-ripple" />
          ))}
          {isBusy ? (
            <svg className="connecting-ring" width="32" height="32" viewBox="0 0 36 36">
              <circle
                cx="18"
                cy="18"
                r="14"
                fill="none"
                stroke="currentColor"
                strokeOpacity="0.18"
                strokeWidth="2.8"
              />
              <path
                d="M18 4 A14 14 0 0 1 32 18"
                fill="none"
                stroke="currentColor"
                strokeWidth="2.8"
                strokeLinecap="round"
              />
            </svg>
          ) : (
            <Power size={24} strokeWidth={2.2} />
          )}
        </button>
      </div>

      {/* Sliding 3-Mode Segmented Control */}
      <div className="relative z-10 grid grid-cols-3 p-1 rounded-2xl v-pill">
        <div
          className="mode-indicator"
          style={{ transform: `translateX(${modeIdx * 100}%)` }}
        />
        {(
          [
            { id: "proxy", label: "System Proxy" },
            { id: "split", label: "Split Tunnel" },
            { id: "global", label: "System-Wide" },
          ] as const
        ).map((m) => (
          <button
            key={m.id}
            onClick={() => onChangeMode(m.id)}
            className="relative z-10 py-2 px-1 rounded-xl text-[11.5px] whitespace-nowrap font-medium transition-colors cursor-pointer"
            style={{
              color: config.mode === m.id ? "var(--v-text)" : "var(--v-text-2)",
            }}
          >
            {m.label}
          </button>
        ))}
      </div>
    </div>
  );

  const alertBanners = (
    <>
      {errorMsg && (
        <div
          className="rounded-2xl p-3 flex items-start gap-2.5 text-xs page-enter-fade"
          style={{
            background: "var(--v-danger-soft)",
            color: "var(--v-danger)",
            border: "1px solid var(--v-hairline)",
          }}
        >
          <AlertTriangle size={15} className="shrink-0 mt-0.5" />
          <div className="leading-relaxed">{errorMsg}</div>
        </div>
      )}

      {needsAdminWarning && (
        <div
          className="rounded-2xl px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs page-enter-fade"
          style={{
            background: "var(--v-warn-soft)",
            color: "var(--v-warn)",
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert size={15} className="shrink-0" />
            <span className="truncate">Wintun TUN modes require Administrator rights</span>
          </div>
          <button
            onClick={onRelaunchAdmin}
            className="px-2.5 py-1 rounded-lg font-semibold shrink-0 cursor-pointer"
            style={{ background: "var(--v-elev-1)", color: "var(--v-text)" }}
          >
            Elevate
          </button>
        </div>
      )}
    </>
  );

  const quickRows = (
    <div className="v-card rounded-[22px] overflow-hidden divide-y v-hairline">
      <button
        onClick={() => onNavigate("apps")}
        className="w-full px-4 py-3.5 flex items-center justify-between gap-3 v-hover text-left cursor-pointer"
      >
        <div className="flex items-center gap-3 min-w-0">
          <span
            className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0"
            style={{ background: "var(--v-accent-soft)", color: "var(--v-accent)" }}
          >
            <LayoutGrid size={17} />
          </span>
          <div className="min-w-0">
            <div className="text-xs font-semibold truncate">{splitRowTitle}</div>
            <div className="text-xs v-muted truncate">{splitRowSub}</div>
          </div>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <span className="text-xs v-muted">Manage</span>
          <ChevronRight size={15} className="v-subtle" />
        </div>
      </button>

      <button
        onClick={() => onNavigate("servers")}
        className="w-full px-4 py-3.5 flex items-center justify-between gap-3 v-hover text-left cursor-pointer"
      >
        <div className="flex items-center gap-3 min-w-0">
          <span
            className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0"
            style={{ background: "var(--v-elev-2)", color: "var(--v-text)" }}
          >
            <Globe size={17} />
          </span>
          <div className="min-w-0">
            <div className="text-xs font-semibold truncate">
              {activeServer ? activeServer.name : "Servers & Subscriptions"}
            </div>
            <div className="text-xs v-muted truncate">
              {config.servers.length} node{config.servers.length === 1 ? "" : "s"} ·{" "}
              {config.subscriptions.length} subscription
              {config.subscriptions.length === 1 ? "" : "s"}
            </div>
          </div>
        </div>
        <div className="flex items-center gap-1 shrink-0">
          {(activeServer?.url_delay_ms ?? activeServer?.ping_ms) && (
            <span className="text-xs font-mono" style={{ color: "var(--v-accent)" }}>
              {activeServer?.url_delay_ms ?? activeServer?.ping_ms}ms
            </span>
          )}
          <ChevronRight size={15} className="v-subtle" />
        </div>
      </button>

      <div className="w-full px-4 py-3 flex items-center justify-between gap-2">
        <button
          onClick={() => onNavigate("settings")}
          className="flex items-center gap-2 text-xs v-muted min-w-0 text-left cursor-pointer"
        >
          <Lock size={13} style={{ color: "var(--v-accent)" }} className="shrink-0" />
          <span className="truncate">
            {config.settings.leak_guard ? "Leak Guard Active" : "Standard"} ·{" "}
            <span className="font-mono">{memoryMb} MB</span>
          </span>
        </button>
        <button
          onClick={handleCheckIp}
          disabled={ipBusy}
          className="px-2.5 py-1 rounded-lg text-[11px] font-semibold v-pill v-hover shrink-0 cursor-pointer flex items-center gap-1"
          style={{ color: "var(--v-accent)" }}
        >
          <ShieldCheck size={12} />
          <span>{ipBusy ? "Checking..." : "Check IP"}</span>
        </button>
      </div>

      {ipReport && (
        <div className="px-4 py-3 space-y-2 text-xs page-enter-fade" style={{ background: "var(--v-elev-2)" }}>
          <div className="flex items-center justify-between">
            <span className="font-semibold">IP & Leak Test</span>
            <button
              onClick={() => setIpReport(null)}
              className="p-0.5 rounded v-subtle cursor-pointer"
            >
              <X size={13} />
            </button>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-xl p-2" style={{ background: "var(--v-elev-1)" }}>
              <div className="text-[10px] font-semibold uppercase" style={{ color: "var(--v-accent)" }}>
                VPN Exit
              </div>
              <div className="font-mono font-semibold truncate">{ipReport.vpn_ip}</div>
              <div className="text-[11px] v-muted truncate">{ipReport.vpn_country}</div>
            </div>
            <div className="rounded-xl p-2" style={{ background: "var(--v-elev-1)" }}>
              <div className="text-[10px] font-semibold uppercase v-subtle">Direct ISP</div>
              <div className="font-mono truncate v-muted">{ipReport.direct_ip}</div>
              <div className="text-[11px] v-subtle truncate">{ipReport.direct_country}</div>
            </div>
          </div>
          <div
            className="text-[11px] font-medium"
            style={{ color: ipReport.is_clean ? "var(--v-accent)" : "var(--v-warn)" }}
          >
            {ipReport.verdict}
          </div>
        </div>
      )}
    </div>
  );

  const chart = (
    <TrafficChart
      theme={config.settings.theme}
      downSeries={downSeries}
      upSeries={upSeries}
      totalDownBytes={totalDownBytes}
      totalUpBytes={totalUpBytes}
      compact={!isWide}
    />
  );

  if (isWide) {
    return (
      <div className="grid grid-cols-12 gap-4 items-start">
        <div className="col-span-5 space-y-3.5">
          {heroCard}
          {alertBanners}
          {quickRows}
        </div>
        <div className="col-span-7 space-y-3.5">
          {chart}
          <div className="v-card rounded-[22px] p-4 flex items-center justify-between gap-3 text-xs">
            <div className="space-y-0.5">
              <div className="font-semibold">Rust Core + Zero-Adapter Split Engine</div>
              <div className="v-muted">
                WinDivert per-app redirect (no virtual NIC) + Wintun Global mode
              </div>
            </div>
            <span
              className="px-2.5 py-1 rounded-full font-medium shrink-0"
              style={{
                background: diagnostics?.xray_found
                  ? "var(--v-accent-soft)"
                  : "var(--v-warn-soft)",
                color: diagnostics?.xray_found ? "var(--v-accent)" : "var(--v-warn)",
              }}
            >
              {diagnostics?.xray_found ? "Core Ready" : "Setup Needed"}
            </span>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-3.5">
      {heroCard}
      {alertBanners}
      {chart}
      {quickRows}
    </div>
  );
};
