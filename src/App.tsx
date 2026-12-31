import React, { useEffect, useRef, useState } from "react";
import { getCurrentWindow, LogicalSize } from "@tauri-apps/api/window";
import { Globe, LayoutGrid, Minus, Settings, Shield, X } from "lucide-react";
import { api } from "./api";
import { AppsView } from "./components/AppsView";
import { HomeView } from "./components/HomeView";
import { ServersView } from "./components/ServersView";
import { SettingsView } from "./components/SettingsView";
import {
  AppRule,
  AppSettings,
  ConnPhase,
  NavTab,
  RoutingMode,
  RuntimeDiagnostics,
  SplitPolicy,
  VeloConfig,
} from "./types";

const TAB_ORDER: NavTab[] = ["home", "apps", "servers", "settings"];
const SERIES_LEN = 48;

export const App: React.FC = () => {
  const [config, setConfig] = useState<VeloConfig | null>(null);
  const [diagnostics, setDiagnostics] = useState<RuntimeDiagnostics | null>(null);
  const [tab, setTab] = useState<NavTab>("home");
  const [navDir, setNavDir] = useState<"right" | "left" | "fade">("fade");

  const [connPhase, setConnPhase] = useState<ConnPhase>("disconnected");
  const [justConnected, setJustConnected] = useState(false);
  const [ripples, setRipples] = useState<number[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [downSeries, setDownSeries] = useState<number[]>(() => Array(SERIES_LEN).fill(0));
  const [upSeries, setUpSeries] = useState<number[]>(() => Array(SERIES_LEN).fill(0));
  const [totalDownBytes, setTotalDownBytes] = useState(0);
  const [totalUpBytes, setTotalUpBytes] = useState(0);
  const [memoryMb, setMemoryMb] = useState(18);
  const [windowWidth, setWindowWidth] = useState(window.innerWidth);

  const rippleCounter = useRef(0);
  const lastConnectAtRef = useRef(0);

  // Sync window resize for adaptive compact/wide layout
  useEffect(() => {
    const onResize = () => setWindowWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  // Load persisted config, connection state, rolling chart history, diagnostics & subscribe to events
  useEffect(() => {
    let unlistenTelemetry: (() => void) | undefined;
    let unlistenSync: (() => void) | undefined;

    const refreshAll = async () => {
      try {
        const [cfg, status, diag, hist] = await Promise.all([
          api.getConfig(),
          api.getStatus(),
          api.getDiagnostics(),
          api.getTelemetryHistory(),
        ]);
        setConfig(cfg);
        setDiagnostics(diag);
        setConnPhase(status.connected ? "connected" : "disconnected");
        setErrorMsg(status.last_error ?? null);
        if (hist.down_mbps.length > 0) {
          setDownSeries(hist.down_mbps.slice(-SERIES_LEN));
          setUpSeries(hist.up_mbps.slice(-SERIES_LEN));
        }
        setTotalDownBytes(hist.total_down_bytes);
        setTotalUpBytes(hist.total_up_bytes);
        setMemoryMb(hist.memory_mb);

        if (cfg.settings.window_layout === "wide" && window.innerWidth < 680) {
          await getCurrentWindow().setSize(new LogicalSize(780, 620));
        }
      } catch (err) {
        setErrorMsg(String(err));
      }
    };

    (async () => {
      await refreshAll();

      unlistenTelemetry = await api.onTelemetry((tick) => {
        const downMbps = tick.down_bps / (1024 * 1024);
        const upMbps = tick.up_bps / (1024 * 1024);
        setDownSeries((prev) => [...prev.slice(1), Number(downMbps.toFixed(3))]);
        setUpSeries((prev) => [...prev.slice(1), Number(upMbps.toFixed(3))]);
        setTotalDownBytes(tick.total_down_bytes);
        setTotalUpBytes(tick.total_up_bytes);
        setMemoryMb(tick.memory_mb);
        if (!tick.connected && Date.now() - lastConnectAtRef.current > 1800) {
          setConnPhase((cur) => (cur === "connected" ? "disconnected" : cur));
          if (tick.last_error) {
            setErrorMsg(tick.last_error);
          }
        }
      });

      unlistenSync = await api.onStateSync(() => {
        refreshAll();
      });
    })();

    return () => {
      if (unlistenTelemetry) unlistenTelemetry();
      if (unlistenSync) unlistenSync();
    };
  }, []);

  // Apply active theme token on root element
  useEffect(() => {
    if (config?.settings.theme) {
      document.documentElement.dataset.theme = config.settings.theme;
    }
  }, [config?.settings.theme]);

  const navigateTab = (next: NavTab) => {
    if (next === tab) return;
    const prevIdx = TAB_ORDER.indexOf(tab);
    const nextIdx = TAB_ORDER.indexOf(next);
    setNavDir(nextIdx > prevIdx ? "right" : "left");
    setTab(next);
  };

  const triggerRippleBurst = () => {
    const id1 = ++rippleCounter.current;
    setRipples((r) => [...r, id1]);
    setTimeout(() => setRipples((r) => r.filter((x) => x !== id1)), 800);
    setTimeout(() => {
      const id2 = ++rippleCounter.current;
      setRipples((r) => [...r, id2]);
      setTimeout(() => setRipples((r) => r.filter((x) => x !== id2)), 800);
    }, 150);
  };

  const handleToggleConnect = async () => {
    if (connPhase === "connecting") return;
    setErrorMsg(null);

    if (connPhase === "connected") {
      try {
        await api.disconnect();
        setConnPhase("disconnected");
        setJustConnected(false);
      } catch (err) {
        setErrorMsg(String(err));
      }
      return;
    }

    setConnPhase("connecting");
    setJustConnected(false);
    const minSpin = new Promise((r) => setTimeout(r, 420));
    try {
      const [status] = await Promise.all([api.connect(), minSpin]);
      if (status.connected) {
        lastConnectAtRef.current = Date.now();
        setConnPhase("connected");
        setJustConnected(true);
        triggerRippleBurst();
      } else {
        setConnPhase("disconnected");
      }
    } catch (err) {
      await minSpin;
      setConnPhase("disconnected");
      setErrorMsg(String(err));
    }
  };

  const handleChangeMode = async (mode: RoutingMode) => {
    setErrorMsg(null);
    try {
      const updated = await api.setRoutingMode(mode);
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
      const fresh = await api.getConfig();
      setConfig(fresh);
    }
  };

  const handleChangePolicy = async (policy: SplitPolicy) => {
    try {
      const updated = await api.setSplitPolicy(policy);
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleUpsertRule = async (rule: AppRule) => {
    try {
      const updated = await api.upsertAppRule(rule);
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleRemoveRule = async (id: string) => {
    try {
      const updated = await api.removeAppRule(id);
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleSelectServer = async (id: string) => {
    try {
      const updated = await api.selectServer(id);
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleUpdateSettings = async (next: AppSettings) => {
    try {
      const updated = await api.saveSettings(next);
      setConfig(updated);
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleResizeWindow = async (layout: "compact" | "wide") => {
    try {
      const win = getCurrentWindow();
      if (layout === "wide") {
        await win.setSize(new LogicalSize(780, 620));
      } else {
        await win.setSize(new LogicalSize(440, 740));
      }
    } catch {
      // Ignore if running outside Tauri
    }
  };

  const handleRelaunchAdmin = async () => {
    try {
      await api.relaunchAdmin();
    } catch (err) {
      setErrorMsg(String(err));
    }
  };

  const handleRefreshDiagnostics = async () => {
    try {
      const d = await api.getDiagnostics();
      setDiagnostics(d);
    } catch {
      // ignore
    }
  };

  if (!config) {
    return (
      <div className="h-screen w-screen flex items-center justify-center text-xs v-muted">
        Loading Velo...
      </div>
    );
  }

  const isWide = windowWidth >= 680;
  const activeTabIdx = TAB_ORDER.indexOf(tab);
  const badgeCount =
    config.mode === "split"
      ? config.app_rules.filter((a) =>
          config.split_policy === "include" ? a.tunneled : !a.tunneled
        ).length
      : null;

  const navItems: { id: NavTab; label: string; icon: React.ReactNode; badge?: number | null }[] = [
    { id: "home", label: "Home", icon: <Shield size={17} /> },
    { id: "apps", label: "Apps", icon: <LayoutGrid size={17} />, badge: badgeCount },
    { id: "servers", label: "Servers", icon: <Globe size={17} /> },
    { id: "settings", label: "Settings", icon: <Settings size={17} /> },
  ];

  const animClass =
    navDir === "right"
      ? "page-enter-right"
      : navDir === "left"
      ? "page-enter-left"
      : "page-enter-fade";

  return (
    <div className="h-screen w-screen flex flex-col overflow-hidden">
      {/* Custom Minimal Frameless Titlebar */}
      <header
        data-tauri-drag-region
        className="h-11 px-4 flex items-center justify-between border-b v-hairline shrink-0"
      >
        <div className="flex items-center gap-2 pointer-events-none">
          <span
            className="w-6 h-6 rounded-lg flex items-center justify-center text-xs font-bold"
            style={{ background: "var(--v-accent-soft)", color: "var(--v-accent)" }}
          >
            V
          </span>
          <span className="text-xs font-semibold tracking-tight">Velo</span>
          <span className="text-xs v-subtle font-mono">0.0.8-alpha</span>
        </div>

        <div className="flex items-center gap-1 v-subtle">
          <button
            onClick={() => getCurrentWindow().minimize()}
            className="w-7 h-7 rounded-lg v-hover flex items-center justify-center cursor-pointer"
            title="Minimize"
          >
            <Minus size={14} />
          </button>
          <button
            onClick={() => getCurrentWindow().close()}
            className="w-7 h-7 rounded-lg v-hover flex items-center justify-center cursor-pointer"
            title="Close to Tray (Unloads UI to save RAM)"
          >
            <X size={14} />
          </button>
        </div>
      </header>

      {/* Top Pill Navigation Bar with Spring-Gliding Indicator (no GPU blur pass) */}
      <div className="px-4 pt-3.5 pb-1 shrink-0">
        <nav
          className="relative grid grid-cols-4 p-1.5 rounded-2xl border v-hairline"
          style={{ background: "var(--v-elev-1)" }}
        >
          <div
            className="nav-indicator"
            style={{ transform: `translateX(${activeTabIdx * 100}%)` }}
          />
          {navItems.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => navigateTab(item.id)}
                className={`relative z-10 py-2 px-1.5 rounded-xl flex ${
                  isWide ? "flex-row gap-2" : "flex-col gap-1"
                } items-center justify-center text-xs font-medium transition-colors cursor-pointer`}
                style={{ color: active ? "var(--v-accent)" : "var(--v-text-2)" }}
              >
                <span className="relative inline-flex items-center justify-center">
                  {item.icon}
                  {item.badge !== null && item.badge !== undefined && !isWide && (
                    <span
                      className="absolute -top-1.5 -right-3 px-1.5 rounded-full text-xs font-mono"
                      style={{
                        background: "var(--v-accent)",
                        color: "var(--v-accent-contrast)",
                        lineHeight: "16px",
                      }}
                    >
                      {item.badge}
                    </span>
                  )}
                </span>
                <span>{item.label}</span>
                {item.badge !== null && item.badge !== undefined && isWide && (
                  <span
                    className="px-1.5 rounded-full text-xs font-mono"
                    style={{
                      background: "var(--v-accent)",
                      color: "var(--v-accent-contrast)",
                      lineHeight: "16px",
                    }}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Main Animated Viewport */}
      <main className="flex-1 overflow-y-auto overflow-x-hidden thin-scroll px-4 pt-3 pb-5">
        <div key={tab} className={animClass}>
          {tab === "home" && (
            <HomeView
              config={config}
              connPhase={connPhase}
              justConnected={justConnected}
              ripples={ripples}
              errorMsg={errorMsg}
              diagnostics={diagnostics}
              downSeries={downSeries}
              upSeries={upSeries}
              totalDownBytes={totalDownBytes}
              totalUpBytes={totalUpBytes}
              memoryMb={memoryMb}
              isWide={isWide}
              onToggleConnect={handleToggleConnect}
              onChangeMode={handleChangeMode}
              onNavigate={navigateTab}
              onRelaunchAdmin={handleRelaunchAdmin}
            />
          )}

          {tab === "apps" && (
            <AppsView
              config={config}
              onConfigUpdate={setConfig}
              onChangePolicy={handleChangePolicy}
              onUpsertRule={handleUpsertRule}
              onRemoveRule={handleRemoveRule}
            />
          )}

          {tab === "servers" && (
            <ServersView
              config={config}
              onConfigUpdate={setConfig}
              onSelectServer={handleSelectServer}
            />
          )}

          {tab === "settings" && (
            <SettingsView
              config={config}
              diagnostics={diagnostics}
              onUpdateSettings={handleUpdateSettings}
              onResizeWindow={handleResizeWindow}
              onRefreshDiagnostics={handleRefreshDiagnostics}
              onRelaunchAdmin={handleRelaunchAdmin}
            />
          )}
        </div>
      </main>
    </div>
  );
};
