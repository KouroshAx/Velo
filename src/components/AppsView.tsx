import React, { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { FolderOpen, Plus, RefreshCw, Search, Trash2, X } from "lucide-react";
import { api } from "../api";
import { AppRule, RunningProcess, SplitPolicy, VeloConfig } from "../types";

interface AppsViewProps {
  config: VeloConfig;
  onConfigUpdate: (cfg: VeloConfig) => void;
  onChangePolicy: (policy: SplitPolicy) => void;
  onUpsertRule: (rule: AppRule) => void;
  onRemoveRule: (id: string) => void;
}

const APP_COLORS = [
  "#5865F2",
  "#26A5E4",
  "#10B981",
  "#F59E0B",
  "#EC4899",
  "#8B5CF6",
  "#06B6D4",
  "#EF4444",
];

function pickColor(seed: string): string {
  let hash = 0;
  for (let i = 0; i < seed.length; i++) {
    hash = (hash * 31 + seed.charCodeAt(i)) >>> 0;
  }
  return APP_COLORS[hash % APP_COLORS.length];
}

export const AppsView: React.FC<AppsViewProps> = ({
  config,
  onConfigUpdate,
  onChangePolicy,
  onUpsertRule,
  onRemoveRule,
}) => {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<"all" | "vpn" | "direct">("all");
  const [pickerOpen, setPickerOpen] = useState(false);
  const [processes, setProcesses] = useState<RunningProcess[]>([]);
  const [loadingProcs, setLoadingProcs] = useState(false);
  const [procSearch, setProcSearch] = useState("");
  const [iconMap, setIconMap] = useState<Record<string, string>>({});
  const [addingProfile, setAddingProfile] = useState(false);
  const [newProfileName, setNewProfileName] = useState("");

  const handleSwitchProfile = async (id: string) => {
    try {
      const updated = await api.switchProfile(id);
      onConfigUpdate(updated);
    } catch {
      // ignore
    }
  };

  const handleCreateProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProfileName.trim()) return;
    try {
      const updated = await api.createProfile(newProfileName.trim());
      onConfigUpdate(updated);
      setNewProfileName("");
      setAddingProfile(false);
    } catch {
      // ignore
    }
  };

  const handleDeleteProfile = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    try {
      const updated = await api.deleteProfile(id);
      onConfigUpdate(updated);
    } catch {
      // ignore
    }
  };

  // Fetch native Windows .exe icons for configured rules
  useEffect(() => {
    const reqs: [string, string | null | undefined][] = config.app_rules.map((r) => [
      r.exe_name,
      r.path ?? null,
    ]);
    if (reqs.length === 0) return;
    api
      .getAppIcons(reqs)
      .then((fetched) => setIconMap((prev) => ({ ...prev, ...fetched })))
      .catch(() => {});
  }, [config.app_rules]);

  const appUsesVpn = (a: AppRule) => a.tunneled;

  const vpnCount = config.app_rules.filter(appUsesVpn).length;
  const directCount = config.app_rules.length - vpnCount;

  const loadRunning = async () => {
    setLoadingProcs(true);
    try {
      const list = await api.listProcesses();
      setProcesses(list);
      const reqs: [string, string | null | undefined][] = list
        .slice(0, 40)
        .map((p) => [p.exe_name, p.path ?? null]);
      if (reqs.length > 0) {
        api
          .getAppIcons(reqs)
          .then((fetched) => setIconMap((prev) => ({ ...prev, ...fetched })))
          .catch(() => {});
      }
    } catch {
      setProcesses([]);
    } finally {
      setLoadingProcs(false);
    }
  };

  useEffect(() => {
    if (pickerOpen) {
      loadRunning();
    }
  }, [pickerOpen]);

  const handleBrowseExe = async () => {
    try {
      const selected = await open({
        multiple: false,
        filters: [{ name: "Windows Executables", extensions: ["exe"] }],
      });
      if (typeof selected === "string" && selected.length > 0) {
        const parts = selected.split(/[\\/]/);
        const exeName = parts[parts.length - 1] || "app.exe";
        const display = exeName.replace(/\.exe$/i, "");
        onUpsertRule({
          id: `custom-${Date.now()}`,
          name: display.charAt(0).toUpperCase() + display.slice(1),
          exe_name: exeName,
          path: selected,
          category: "Custom",
          tunneled: config.split_policy === "include",
          color: pickColor(exeName),
        });
        setPickerOpen(false);
      }
    } catch {
      // User cancelled dialog
    }
  };

  const handleAddProcess = (proc: RunningProcess) => {
    onUpsertRule({
      id: `proc-${proc.exe_name.toLowerCase()}`,
      name: proc.display_name,
      exe_name: proc.exe_name,
      path: proc.path ?? null,
      category: "Running",
      tunneled: config.split_policy === "include",
      color: pickColor(proc.exe_name),
    });
    setPickerOpen(false);
  };

  const filteredRules = config.app_rules.filter((rule) => {
    const q = search.trim().toLowerCase();
    if (
      q &&
      !rule.name.toLowerCase().includes(q) &&
      !rule.exe_name.toLowerCase().includes(q)
    ) {
      return false;
    }
    const vpn = appUsesVpn(rule);
    if (filter === "vpn") return vpn;
    if (filter === "direct") return !vpn;
    return true;
  });

  const filteredProcs = processes.filter((p) => {
    const q = procSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      p.display_name.toLowerCase().includes(q) ||
      p.exe_name.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-3.5">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold tracking-tight">App Split Tunnel</h2>
          <p className="text-xs v-muted">
            {config.split_policy === "include"
              ? `${vpnCount} of ${config.app_rules.length} apps routed through VPN`
              : `${directCount} of ${config.app_rules.length} apps bypassed (Direct ISP)`}
          </p>
        </div>
        <button
          onClick={() => setPickerOpen(!pickerOpen)}
          className="px-3 py-1.5 rounded-xl text-xs font-medium flex items-center gap-1.5 cursor-pointer transition"
          style={{
            background: "var(--v-accent)",
            color: "var(--v-accent-contrast)",
          }}
        >
          {pickerOpen ? <X size={14} /> : <Plus size={14} />}
          <span>{pickerOpen ? "Close" : "Add App"}</span>
        </button>
      </div>

      {/* Split-Tunnel Profile Pills */}
      {config.profiles && config.profiles.length > 0 && (
        <div className="space-y-2">
          <div className="flex items-center gap-1.5 flex-wrap">
            {config.profiles.map((p) => {
              const active = p.id === config.active_profile_id;
              const builtin = p.id === "default" || p.id === "gaming" || p.id === "work";
              return (
                <button
                  key={p.id}
                  onClick={() => handleSwitchProfile(p.id)}
                  className="px-2.5 py-1 rounded-xl text-[11px] font-medium flex items-center gap-1.5 transition cursor-pointer"
                  style={{
                    background: active ? "var(--v-accent-soft)" : "var(--v-elev-1)",
                    color: active ? "var(--v-accent)" : "var(--v-text-2)",
                    border: `1px solid ${active ? "var(--v-accent)" : "var(--v-hairline)"}`,
                  }}
                >
                  <span>{p.name}</span>
                  {!builtin && (
                    <span
                      onClick={(e) => handleDeleteProfile(e, p.id)}
                      className="hover:opacity-100 opacity-60"
                      title="Delete profile"
                    >
                      ×
                    </span>
                  )}
                </button>
              );
            })}
            <button
              onClick={() => setAddingProfile(!addingProfile)}
              className="px-2 py-1 rounded-xl text-[11px] font-semibold v-pill v-hover cursor-pointer"
              title="Save current rules as new profile"
            >
              +
            </button>
          </div>
          {addingProfile && (
            <form onSubmit={handleCreateProfile} className="flex items-center gap-1.5 page-enter-fade">
              <input
                type="text"
                value={newProfileName}
                onChange={(e) => setNewProfileName(e.target.value)}
                placeholder="New profile name (e.g. Streaming)..."
                className="flex-1 px-3 py-1.5 rounded-xl v-pill text-xs outline-none"
              />
              <button
                type="submit"
                className="px-3 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
                style={{ background: "var(--v-accent)", color: "var(--v-accent-contrast)" }}
              >
                Save
              </button>
            </form>
          )}
        </div>
      )}

      {/* Add Running App or Browse .exe Panel */}
      {pickerOpen && (
        <div className="v-card rounded-[22px] p-3.5 space-y-3 page-enter-fade">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-semibold">Pick Running Process or .exe</span>
            <div className="flex items-center gap-1.5">
              <button
                onClick={loadRunning}
                className="p-1.5 rounded-lg v-pill v-hover cursor-pointer"
                title="Refresh running processes"
              >
                <RefreshCw size={13} className={loadingProcs ? "animate-spin" : ""} />
              </button>
              <button
                onClick={handleBrowseExe}
                className="px-2.5 py-1.5 rounded-lg text-xs font-medium v-pill v-hover flex items-center gap-1.5 cursor-pointer"
              >
                <FolderOpen size={13} />
                Browse .exe
              </button>
            </div>
          </div>

          <div className="flex items-center gap-2 px-3 py-2 rounded-xl v-pill">
            <Search size={13} className="v-subtle shrink-0" />
            <input
              type="text"
              value={procSearch}
              onChange={(e) => setProcSearch(e.target.value)}
              placeholder="Filter active Windows apps..."
              className="bg-transparent outline-none text-xs w-full"
            />
          </div>

          <div className="max-h-44 overflow-y-auto thin-scroll divide-y v-hairline rounded-xl v-pill">
            {loadingProcs ? (
              <div className="p-4 text-center text-xs v-muted">Scanning running processes...</div>
            ) : filteredProcs.length === 0 ? (
              <div className="p-4 text-center text-xs v-muted">No matching processes found.</div>
            ) : (
              filteredProcs.slice(0, 30).map((proc) => {
                const iconUrl = iconMap[proc.exe_name.toLowerCase()];
                return (
                  <button
                    key={`${proc.pid}-${proc.exe_name}`}
                    onClick={() => handleAddProcess(proc)}
                    className="w-full px-3 py-2 flex items-center justify-between gap-2 v-hover text-left cursor-pointer"
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      {iconUrl ? (
                        <img
                          src={iconUrl}
                          alt={proc.display_name}
                          className="w-6 h-6 rounded-md object-contain shrink-0"
                        />
                      ) : (
                        <span
                          className="w-6 h-6 rounded-md flex items-center justify-center text-[10px] font-bold text-white shrink-0"
                          style={{ background: pickColor(proc.exe_name) }}
                        >
                          {proc.display_name.slice(0, 2)}
                        </span>
                      )}
                      <div className="min-w-0">
                        <div className="text-xs font-medium truncate">{proc.display_name}</div>
                        <div className="text-xs v-muted font-mono truncate">{proc.exe_name}</div>
                      </div>
                    </div>
                    <span
                      className="text-xs px-2 py-0.5 rounded-md shrink-0"
                      style={{ background: "var(--v-accent-soft)", color: "var(--v-accent)" }}
                    >
                      Add
                    </span>
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}

      {/* Policy Switcher */}
      <div className="grid grid-cols-2 p-1 rounded-2xl v-pill gap-1 text-xs">
        <button
          onClick={() => onChangePolicy("include")}
          className="py-2 rounded-xl font-medium cursor-pointer transition"
          style={
            config.split_policy === "include"
              ? { background: "var(--v-elev-1)", color: "var(--v-text)" }
              : { color: "var(--v-text-2)" }
          }
        >
          Only Selected Use VPN
        </button>
        <button
          onClick={() => onChangePolicy("exclude")}
          className="py-2 rounded-xl font-medium cursor-pointer transition"
          style={
            config.split_policy === "exclude"
              ? { background: "var(--v-elev-1)", color: "var(--v-text)" }
              : { color: "var(--v-text-2)" }
          }
        >
          Bypass Selected Apps
        </button>
      </div>

      {/* Search + Filter */}
      <div className="flex items-center gap-2">
        <div className="flex-1 flex items-center gap-2 px-3 py-2 rounded-xl v-card">
          <Search size={14} className="v-subtle shrink-0" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search apps or .exe..."
            className="bg-transparent outline-none text-xs w-full"
          />
        </div>
        <div className="inline-flex p-1 rounded-xl v-pill text-xs shrink-0">
          {(["all", "vpn", "direct"] as const).map((f) => (
            <button
              key={f}
              onClick={() => setFilter(f)}
              className="px-2.5 py-1 rounded-lg font-medium cursor-pointer transition"
              style={
                filter === f
                  ? { background: "var(--v-elev-1)", color: "var(--v-text)" }
                  : { color: "var(--v-text-2)" }
              }
            >
              {f === "all" ? "All" : f === "vpn" ? "VPN" : "Direct"}
            </button>
          ))}
        </div>
      </div>

      {/* App Rules List */}
      <div className="v-card rounded-[22px] overflow-hidden divide-y v-hairline">
        {filteredRules.length === 0 ? (
          <div className="p-6 text-center text-xs v-muted">No matching apps.</div>
        ) : (
          filteredRules.map((app) => {
            const vpn = appUsesVpn(app);
            const abbr = app.name.slice(0, 2);
            const iconUrl = iconMap[app.exe_name.toLowerCase()];
            return (
              <div
                key={app.id}
                className="px-4 py-3 flex items-center justify-between gap-3 v-hover"
              >
                <button
                  onClick={() => onUpsertRule({ ...app, tunneled: !app.tunneled })}
                  className="flex-1 flex items-center gap-3 min-w-0 text-left cursor-pointer"
                >
                  {iconUrl ? (
                    <span
                      className="w-9 h-9 rounded-xl flex items-center justify-center shrink-0 p-1.5"
                      style={{ background: "var(--v-elev-2)" }}
                    >
                      <img
                        src={iconUrl}
                        alt={app.name}
                        className="w-full h-full object-contain"
                      />
                    </span>
                  ) : (
                    <span
                      className="w-9 h-9 rounded-xl flex items-center justify-center text-xs font-bold text-white shrink-0"
                      style={{ background: app.color }}
                    >
                      {abbr}
                    </span>
                  )}
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">{app.name}</div>
                    <div className="text-xs v-muted font-mono truncate">
                      {app.exe_name} · {vpn ? "Via VPN" : "Direct ISP"}
                    </div>
                  </div>
                </button>

                <div className="flex items-center gap-2 shrink-0">
                  <button
                    onClick={() => onRemoveRule(app.id)}
                    className="p-1.5 rounded-lg v-subtle hover:opacity-100 opacity-60 cursor-pointer"
                    title="Remove rule"
                  >
                    <Trash2 size={13} />
                  </button>
                  <button
                    onClick={() => onUpsertRule({ ...app, tunneled: !app.tunneled })}
                    className="switch-track cursor-pointer"
                    style={{
                      background: vpn ? "var(--v-accent)" : "var(--v-elev-3)",
                    }}
                    aria-label={`Toggle ${app.name}`}
                  >
                    <span
                      className="switch-thumb"
                      style={{ transform: `translateX(${vpn ? "16px" : "0px"})` }}
                    />
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
};
