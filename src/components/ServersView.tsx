import React, { useEffect, useState } from "react";
import {
  Activity,
  Check,
  ChevronDown,
  ChevronRight,
  ClipboardPaste,
  Copy,
  FilePlus2,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  Search,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import { api } from "../api";
import {
  ClipboardSuggestion,
  ServerNode,
  SubImportEntry,
  Subscription,
  VeloConfig,
} from "../types";
import { SingleConfigModal } from "./SingleConfigModal";
import { formatBytes } from "./TrafficChart";

interface ServersViewProps {
  config: VeloConfig;
  onConfigUpdate: (cfg: VeloConfig) => void;
  onSelectServer: (id: string) => void;
}

function parseSubBatchInput(rawUrls: string, fallbackName: string): SubImportEntry[] {
  const lines = rawUrls
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith("#"));

  const single = lines.length === 1;
  const entries: SubImportEntry[] = [];
  for (const line of lines) {
    const pipeIdx = line.indexOf("|");
    if (pipeIdx > 0) {
      const left = line.slice(0, pipeIdx).trim();
      const right = line.slice(pipeIdx + 1).trim();
      if (/^https?:\/\//i.test(right)) {
        entries.push({ name: left || null, url: right });
        continue;
      }
    }
    if (/^https?:\/\//i.test(line)) {
      entries.push({
        name: single && fallbackName.trim() ? fallbackName.trim() : null,
        url: line,
      });
    }
  }
  return entries;
}

export const ServersView: React.FC<ServersViewProps> = ({
  config,
  onConfigUpdate,
  onSelectServer,
}) => {
  const [modalMode, setModalMode] = useState<"none" | "sub" | "config">("none");
  const [editingNode, setEditingNode] = useState<ServerNode | null>(null);
  const [subName, setSubName] = useState("");
  const [subUrlsText, setSubUrlsText] = useState("");

  const [activeSubId, setActiveSubId] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [collapsedIds, setCollapsedIds] = useState<Record<string, boolean>>({});
  const [editingSubId, setEditingSubId] = useState<string | null>(null);
  const [editName, setEditName] = useState("");
  const [editUrl, setEditUrl] = useState("");

  const [busy, setBusy] = useState(false);
  const [pinging, setPinging] = useState(false);
  const [pingingSubId, setPingingSubId] = useState<string | null>(null);
  const [refreshingId, setRefreshingId] = useState<string | null>(null);
  const [refreshingAll, setRefreshingAll] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [clipHint, setClipHint] = useState<ClipboardSuggestion | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopyText = async (key: string, text: string, label: string) => {
    const clean = text.trim();
    if (!clean) {
      setFeedback("No share URI available to copy for this config.");
      return;
    }
    setFeedback(null);
    try {
      await api.copyToClipboard(clean);
    } catch {
      try {
        await navigator.clipboard.writeText(clean);
      } catch (err) {
        setFeedback(`Failed to copy: ${String(err)}`);
        return;
      }
    }
    setCopiedKey(key);
    setNotice(label);
    window.setTimeout(() => {
      setCopiedKey((cur) => (cur === key ? null : cur));
    }, 1600);
  };

  useEffect(() => {
    api
      .detectClipboard()
      .then((res) => setClipHint(res))
      .catch(() => {});
  }, []);

  // Reset filter tab if the selected subscription was deleted
  useEffect(() => {
    if (
      activeSubId !== "all" &&
      !config.subscriptions.some((s) => s.id === activeSubId)
    ) {
      setActiveSubId("all");
    }
  }, [config.subscriptions, activeSubId]);

  const handleImportClipboard = async () => {
    if (!clipHint) return;
    setBusy(true);
    setFeedback(null);
    setNotice(null);
    try {
      if (clipHint.is_subscription_url) {
        const entries = parseSubBatchInput(clipHint.raw_text, "");
        if (entries.length > 0) {
          const res = await api.addSubscriptionsBatch(entries);
          onConfigUpdate(res.config);
          setClipHint(null);
          if (res.failed.length > 0) {
            setFeedback(res.failed.join(" · "));
          }
          setNotice(res.message);
        } else {
          const updated = await api.addSubscription("Clipboard Sub", clipHint.raw_text);
          onConfigUpdate(updated);
          setClipHint(null);
          setNotice("Imported subscription from clipboard.");
        }
      } else {
        const updated = await api.importShareLinks(clipHint.raw_text);
        onConfigUpdate(updated);
        setClipHint(null);
        setNotice("Imported share link(s) from clipboard.");
      }
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleScanQr = async () => {
    setBusy(true);
    setFeedback(null);
    setNotice(null);
    try {
      const content = await api.scanQrScreen();
      const lower = content.toLowerCase();
      const updated =
        lower.startsWith("http://") || lower.startsWith("https://")
          ? await api.addSubscription("QR Subscription", content)
          : await api.importShareLinks(content);
      onConfigUpdate(updated);
      setNotice("Imported server(s) from screen QR code.");
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleFastest = async () => {
    setPinging(true);
    setFeedback(null);
    setNotice(null);
    try {
      const scopedId = activeSubId === "all" ? null : activeSubId;
      const res = await api.selectFastestServer(scopedId);
      onConfigUpdate(res.config);
      if (res.found) {
        setNotice(res.message);
      } else {
        setFeedback(res.message);
      }
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setPinging(false);
    }
  };

  const handleAddSubs = async (e: React.FormEvent) => {
    e.preventDefault();
    const entries = parseSubBatchInput(subUrlsText, subName);
    if (entries.length === 0) {
      setFeedback("Enter at least one valid http:// or https:// subscription URL.");
      return;
    }
    setBusy(true);
    setFeedback(null);
    setNotice(null);
    try {
      const res = await api.addSubscriptionsBatch(entries);
      onConfigUpdate(res.config);
      if (res.added_count > 0) {
        setSubName("");
        setSubUrlsText("");
        setModalMode("none");
        setNotice(res.message);
        if (entries.length === 1 && res.config.subscriptions.length > 0) {
          const last = res.config.subscriptions[res.config.subscriptions.length - 1];
          setActiveSubId(last.id);
        }
      }
      if (res.failed.length > 0) {
        setFeedback(res.failed.join(" | "));
      } else if (res.added_count === 0) {
        setNotice(res.message);
      }
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleOpenAddConfig = () => {
    setFeedback(null);
    if (modalMode === "config" && !editingNode) {
      setModalMode("none");
    } else {
      setEditingNode(null);
      setModalMode("config");
    }
  };

  const handleEditNode = (node: ServerNode) => {
    setFeedback(null);
    setEditingNode(node);
    setModalMode("config");
  };

  const handleDeleteNode = async (node: ServerNode) => {
    setFeedback(null);
    setNotice(null);
    try {
      const updated = await api.deleteServer(node.id);
      onConfigUpdate(updated);
      setNotice(`Deleted '${node.name}'.`);
    } catch (err) {
      setFeedback(String(err));
    }
  };

  const handleStartEditSub = (sub: Subscription) => {
    setEditingSubId(sub.id);
    setEditName(sub.name);
    setEditUrl(sub.url);
    setFeedback(null);
  };

  const handleSaveEditSub = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingSubId || !editName.trim()) return;
    setBusy(true);
    setFeedback(null);
    setNotice(null);
    try {
      const updated = await api.updateSubscription(
        editingSubId,
        editName.trim(),
        editUrl.trim()
      );
      onConfigUpdate(updated);
      setEditingSubId(null);
      setNotice("Subscription updated.");
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleRefreshSub = async (id: string) => {
    setRefreshingId(id);
    setFeedback(null);
    setNotice(null);
    try {
      const updated = await api.refreshSubscription(id);
      onConfigUpdate(updated);
      setNotice("Subscription refreshed (active server preserved).");
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setRefreshingId(null);
    }
  };

  const handleRefreshAllSubs = async () => {
    setRefreshingAll(true);
    setFeedback(null);
    setNotice(null);
    try {
      const res = await api.refreshAllSubscriptions();
      onConfigUpdate(res.config);
      setNotice(res.message);
      if (res.failed.length > 0) {
        setFeedback(res.failed.join(" | "));
      }
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setRefreshingAll(false);
    }
  };

  const handleDeleteSub = async (id: string) => {
    setFeedback(null);
    try {
      const updated = await api.deleteSubscription(id);
      onConfigUpdate(updated);
    } catch (err) {
      setFeedback(String(err));
    }
  };

  const handlePingAll = async () => {
    setPinging(true);
    setFeedback(null);
    setNotice(null);
    try {
      const updated =
        activeSubId === "all"
          ? await api.urlTestAllServers()
          : await api.urlTestSubscription(activeSubId);
      onConfigUpdate(updated);
      setNotice("Real proxy URL delay test complete.");
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setPinging(false);
    }
  };

  const handlePingSub = async (subId: string) => {
    setPingingSubId(subId);
    setFeedback(null);
    setNotice(null);
    try {
      const updated = await api.urlTestSubscription(subId);
      onConfigUpdate(updated);
      setNotice("Subscription delay test complete.");
    } catch (err) {
      setFeedback(String(err));
    } finally {
      setPingingSubId(null);
    }
  };

  const toggleCollapse = (id: string) => {
    setCollapsedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const formatExpiry = (expireTs?: number | null) => {
    if (!expireTs) return null;
    const remDays = Math.floor((expireTs - Date.now() / 1000) / 86400);
    if (remDays < 0) return { text: "Expired", warn: true };
    if (remDays === 0) return { text: "Expires today", warn: true };
    return { text: `Expires in ${remDays}d`, warn: remDays <= 5 };
  };

  const httpSubCount = config.subscriptions.filter((s) =>
    s.url.startsWith("http")
  ).length;
  const activeServerSubId =
    config.servers.find((s) => s.id === config.selected_server_id)
      ?.subscription_id ?? null;

  const visibleSubs =
    activeSubId === "all"
      ? config.subscriptions
      : config.subscriptions.filter((s) => s.id === activeSubId);

  const q = search.trim().toLowerCase();

  return (
    <div className="space-y-3.5">
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-base font-semibold tracking-tight truncate">
            Servers & Subscriptions
          </h2>
          <p className="text-xs v-muted truncate">
            {config.subscriptions.length} sub
            {config.subscriptions.length === 1 ? "" : "s"} ·{" "}
            {config.servers.length} node{config.servers.length === 1 ? "" : "s"}
          </p>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {httpSubCount > 0 && (
            <button
              onClick={handleRefreshAllSubs}
              disabled={refreshingAll}
              className="p-2 rounded-xl v-card v-hover cursor-pointer"
              title="Refresh All Subscriptions"
            >
              <RefreshCw size={14} className={refreshingAll ? "animate-spin" : ""} />
            </button>
          )}
          {config.servers.length > 0 && (
            <>
              <button
                onClick={handlePingAll}
                disabled={pinging}
                className="p-2 rounded-xl v-card v-hover cursor-pointer"
                title={
                  activeSubId === "all"
                    ? "Real Proxy Delay (All Subs)"
                    : "Real Proxy Delay (Current Sub)"
                }
              >
                <Activity size={14} className={pinging ? "animate-pulse" : ""} />
              </button>
              <button
                onClick={handleFastest}
                disabled={pinging}
                className="p-2 rounded-xl v-card v-hover cursor-pointer"
                title="Auto-Select Fastest Node"
                style={{ color: "var(--v-accent)" }}
              >
                <Zap size={14} className={pinging ? "animate-pulse" : ""} />
              </button>
            </>
          )}
          <button
            onClick={handleScanQr}
            disabled={busy}
            className="p-2 rounded-xl v-card v-hover cursor-pointer"
            title="Scan QR Code from Screen"
          >
            <QrCode size={14} />
          </button>
          <button
            onClick={handleOpenAddConfig}
            className="px-2.5 py-1.5 rounded-xl text-xs font-medium v-card v-hover flex items-center gap-1.5 cursor-pointer"
            style={
              modalMode === "config" && !editingNode
                ? { borderColor: "var(--v-accent)", color: "var(--v-accent)" }
                : undefined
            }
            title="Add single config (URI, Xray/Sing-box JSON, WireGuard .conf, File, or Manual)"
          >
            {modalMode === "config" && !editingNode ? (
              <X size={14} />
            ) : (
              <FilePlus2 size={14} />
            )}
            <span>Config</span>
          </button>
          <button
            onClick={() => {
              setEditingNode(null);
              setModalMode(modalMode === "sub" ? "none" : "sub");
            }}
            className="px-3 py-1.5 rounded-xl text-xs font-medium flex items-center gap-1.5 cursor-pointer"
            style={{
              background: "var(--v-accent)",
              color: "var(--v-accent-contrast)",
            }}
          >
            {modalMode === "sub" ? <X size={14} /> : <Plus size={14} />}
            <span>Sub</span>
          </button>
        </div>
      </div>

      {/* Multi-Subscription Switcher Pills */}
      {config.subscriptions.length > 0 && (
        <div className="flex items-center gap-1.5 overflow-x-auto thin-scroll pb-0.5">
          <button
            onClick={() => setActiveSubId("all")}
            className="px-2.5 py-1 rounded-xl text-[11px] font-medium flex items-center gap-1.5 shrink-0 transition cursor-pointer"
            style={{
              background:
                activeSubId === "all" ? "var(--v-accent-soft)" : "var(--v-elev-1)",
              color:
                activeSubId === "all" ? "var(--v-accent)" : "var(--v-text-2)",
              border: `1px solid ${
                activeSubId === "all" ? "var(--v-accent)" : "var(--v-hairline)"
              }`,
            }}
          >
            <span>All</span>
            <span className="font-mono opacity-80">{config.servers.length}</span>
          </button>

          {config.subscriptions.map((sub) => {
            const count = config.servers.filter(
              (s) => s.subscription_id === sub.id
            ).length;
            const selected = activeSubId === sub.id;
            const hasActiveNode = activeServerSubId === sub.id;
            return (
              <button
                key={sub.id}
                onClick={() => setActiveSubId(sub.id)}
                className="px-2.5 py-1 rounded-xl text-[11px] font-medium flex items-center gap-1.5 shrink-0 transition cursor-pointer max-w-[180px]"
                style={{
                  background: selected
                    ? "var(--v-accent-soft)"
                    : "var(--v-elev-1)",
                  color: selected ? "var(--v-accent)" : "var(--v-text-2)",
                  border: `1px solid ${
                    selected ? "var(--v-accent)" : "var(--v-hairline)"
                  }`,
                }}
              >
                {hasActiveNode && (
                  <span
                    className="w-1.5 h-1.5 rounded-full shrink-0"
                    style={{ background: "var(--v-accent)" }}
                  />
                )}
                <span className="truncate">{sub.name}</span>
                <span className="font-mono opacity-75 shrink-0">{count}</span>
              </button>
            );
          })}
        </div>
      )}

      {/* Search nodes across subscriptions */}
      {config.servers.length > 4 && (
        <div className="flex items-center gap-2 px-3 py-2 rounded-xl v-card">
          <Search size={13} className="v-subtle shrink-0" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search nodes by name, country, protocol..."
            className="bg-transparent outline-none text-xs w-full"
          />
          {search && (
            <button
              onClick={() => setSearch("")}
              className="v-subtle cursor-pointer"
            >
              <X size={13} />
            </button>
          )}
        </div>
      )}

      {clipHint && (
        <div
          className="rounded-2xl px-3.5 py-2.5 flex items-center justify-between gap-2 text-xs page-enter-fade"
          style={{
            background: "var(--v-accent-soft)",
            border: "1px solid var(--v-accent)",
          }}
        >
          <div className="flex items-center gap-2 min-w-0">
            <ClipboardPaste
              size={14}
              style={{ color: "var(--v-accent)" }}
              className="shrink-0"
            />
            <span className="truncate font-medium">{clipHint.label}</span>
          </div>
          <div className="flex items-center gap-1 shrink-0">
            <button
              onClick={handleImportClipboard}
              disabled={busy}
              className="px-2.5 py-1 rounded-lg font-semibold cursor-pointer"
              style={{
                background: "var(--v-accent)",
                color: "var(--v-accent-contrast)",
              }}
            >
              Import
            </button>
            <button
              onClick={() => setClipHint(null)}
              className="p-1 rounded-lg v-subtle cursor-pointer"
            >
              <X size={13} />
            </button>
          </div>
        </div>
      )}

      {notice && (
        <div
          className="rounded-2xl p-3 text-xs page-enter-fade flex items-center justify-between gap-2"
          style={{
            background: "var(--v-accent-soft)",
            color: "var(--v-accent)",
          }}
        >
          <span>{notice}</span>
          <button onClick={() => setNotice(null)} className="cursor-pointer">
            <X size={13} />
          </button>
        </div>
      )}

      {feedback && (
        <div
          className="rounded-2xl p-3 text-xs page-enter-fade flex items-center justify-between gap-2"
          style={{
            background: "var(--v-danger-soft)",
            color: "var(--v-danger)",
          }}
        >
          <span className="break-words">{feedback}</span>
          <button onClick={() => setFeedback(null)} className="cursor-pointer shrink-0">
            <X size={13} />
          </button>
        </div>
      )}

      {/* Add One or Multiple Subscriptions Form */}
      {modalMode === "sub" && (
        <form
          onSubmit={handleAddSubs}
          className="v-card rounded-[22px] p-4 space-y-3 page-enter-fade"
        >
          <div className="flex items-center justify-between">
            <div className="text-xs font-semibold">Add Subscription(s)</div>
            <span className="text-[11px] v-muted">1 or multiple URLs</span>
          </div>
          <input
            type="text"
            value={subName}
            onChange={(e) => setSubName(e.target.value)}
            placeholder="Optional name (for single URL, else auto-detected)"
            className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none"
          />
          <textarea
            rows={3}
            required
            value={subUrlsText}
            onChange={(e) => setSubUrlsText(e.target.value)}
            placeholder={
              "https://provider-a.com/sub/...\nProvider B | https://provider-b.com/sub/..."
            }
            className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none font-mono resize-none"
          />
          <div className="text-[11px] v-muted">
            Paste one URL per line, or prefix with <code className="font-mono">Name | URL</code>.
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setModalMode("none")}
              className="px-3 py-1.5 rounded-xl text-xs v-pill cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="px-3.5 py-1.5 rounded-xl text-xs font-semibold cursor-pointer"
              style={{
                background: "var(--v-accent)",
                color: "var(--v-accent-contrast)",
              }}
            >
              {busy ? "Importing..." : "Import Subscription(s)"}
            </button>
          </div>
        </form>
      )}

      {/* Single Config Panel (Paste Any / Manual Builder / Import File / Edit Node) */}
      {modalMode === "config" && (
        <SingleConfigModal
          key={editingNode?.id ?? "new-config"}
          editingNode={editingNode}
          onClose={() => {
            setEditingNode(null);
            setModalMode("none");
          }}
          onConfigUpdate={(updated, msg) => {
            onConfigUpdate(updated);
            setNotice(msg);
          }}
          onError={(msg) => setFeedback(msg)}
        />
      )}

      {/* Empty State */}
      {config.subscriptions.length === 0 ? (
        <div className="v-card rounded-[22px] p-6 text-center space-y-3">
          <div className="text-sm font-semibold">No Servers Yet</div>
          <p className="text-xs v-muted max-w-xs mx-auto leading-relaxed">
            Add single configs (<code className="font-mono">vless://</code>,{" "}
            <code className="font-mono">vmess://</code>,{" "}
            <code className="font-mono">trojan://</code>,{" "}
            <code className="font-mono">ss://</code>, WireGuard, Hysteria2,
            SOCKS5, Xray/Sing-box JSON, or manual entry) or import a
            subscription URL.
          </p>
          <div className="flex items-center justify-center gap-2 pt-1 flex-wrap">
            <button
              onClick={handleOpenAddConfig}
              className="px-3.5 py-2 rounded-xl text-xs font-semibold cursor-pointer"
              style={{
                background: "var(--v-accent)",
                color: "var(--v-accent-contrast)",
              }}
            >
              Add Single Config
            </button>
            <button
              onClick={() => setModalMode("sub")}
              className="px-3.5 py-2 rounded-xl text-xs font-medium v-pill v-hover cursor-pointer"
            >
              Add Subscription
            </button>
          </div>
        </div>
      ) : (
        visibleSubs.map((sub) => {
          const allSubNodes = config.servers.filter(
            (s) => s.subscription_id === sub.id
          );
          const nodes = q
            ? allSubNodes.filter(
                (n) =>
                  n.name.toLowerCase().includes(q) ||
                  n.protocol.toLowerCase().includes(q) ||
                  n.address.toLowerCase().includes(q)
              )
            : allSubNodes;

          if (q && nodes.length === 0) {
            return null;
          }

          const hasQuota = sub.total_bytes > 0;
          const pct = hasQuota
            ? Math.min(100, Math.round((sub.used_bytes / sub.total_bytes) * 100))
            : 0;
          const expiry = formatExpiry(sub.expire_ts);
          const collapsed = Boolean(collapsedIds[sub.id]) && !q && activeSubId === "all";
          const isEditing = editingSubId === sub.id;

          return (
            <div key={sub.id} className="v-card rounded-[22px] p-4 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <button
                  onClick={() => toggleCollapse(sub.id)}
                  className="flex items-start gap-2 min-w-0 text-left cursor-pointer"
                >
                  {activeSubId === "all" && (
                    <span className="mt-0.5 v-subtle shrink-0">
                      {collapsed ? (
                        <ChevronRight size={14} />
                      ) : (
                        <ChevronDown size={14} />
                      )}
                    </span>
                  )}
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <div className="text-xs font-semibold truncate">
                        {sub.name}
                      </div>
                      {expiry && (
                        <span
                          className="px-1.5 py-0.5 rounded-md text-[10px] font-semibold"
                          style={{
                            background: expiry.warn
                              ? "var(--v-warn-soft)"
                              : "var(--v-elev-2)",
                            color: expiry.warn
                              ? "var(--v-warn)"
                              : "var(--v-text-2)",
                          }}
                        >
                          {expiry.text}
                        </span>
                      )}
                    </div>
                    <div className="text-xs v-muted truncate">
                      {nodes.length} node{nodes.length === 1 ? "" : "s"}
                      {sub.url.startsWith("http") ? "" : " · Manual"}
                    </div>
                  </div>
                </button>

                <div className="flex items-center gap-1 shrink-0">
                  {hasQuota && (
                    <div className="text-right mr-1">
                      <div className="text-xs font-mono tabular-nums">
                        {formatBytes(sub.used_bytes)} / {formatBytes(sub.total_bytes)}
                      </div>
                      <div
                        className="w-20 h-1.5 rounded-full mt-1 overflow-hidden ml-auto"
                        style={{ background: "var(--v-elev-3)" }}
                      >
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: `${pct}%`,
                            background: "var(--v-accent)",
                          }}
                        />
                      </div>
                    </div>
                  )}
                  {allSubNodes.length > 0 && (
                    <>
                      <button
                        onClick={() => {
                          const uris = allSubNodes
                            .map((n) => n.raw_uri?.trim())
                            .filter(Boolean)
                            .join("\n");
                          handleCopyText(
                            `sub-${sub.id}`,
                            uris,
                            `Copied ${allSubNodes.length} config${
                              allSubNodes.length === 1 ? "" : "s"
                            } from '${sub.name}'.`
                          );
                        }}
                        className="p-1.5 rounded-lg v-pill v-hover cursor-pointer"
                        title={`Copy all ${allSubNodes.length} config${
                          allSubNodes.length === 1 ? "" : "s"
                        } in this group`}
                        style={
                          copiedKey === `sub-${sub.id}`
                            ? { color: "var(--v-accent)" }
                            : undefined
                        }
                      >
                        {copiedKey === `sub-${sub.id}` ? (
                          <Check size={13} />
                        ) : (
                          <Copy size={13} />
                        )}
                      </button>
                      <button
                        onClick={() => handlePingSub(sub.id)}
                        disabled={pingingSubId === sub.id}
                        className="p-1.5 rounded-lg v-pill v-hover cursor-pointer"
                        title="Test delay for this subscription"
                      >
                        <Activity
                          size={13}
                          className={pingingSubId === sub.id ? "animate-pulse" : ""}
                        />
                      </button>
                    </>
                  )}
                  <button
                    onClick={() =>
                      isEditing ? setEditingSubId(null) : handleStartEditSub(sub)
                    }
                    className="p-1.5 rounded-lg v-pill v-hover cursor-pointer"
                    title="Edit subscription"
                  >
                    <Pencil size={13} />
                  </button>
                  {sub.url.startsWith("http") && (
                    <button
                      onClick={() => handleRefreshSub(sub.id)}
                      className="p-1.5 rounded-lg v-pill v-hover cursor-pointer"
                      title="Refresh subscription"
                    >
                      <RefreshCw
                        size={13}
                        className={refreshingId === sub.id ? "animate-spin" : ""}
                      />
                    </button>
                  )}
                  <button
                    onClick={() => handleDeleteSub(sub.id)}
                    className="p-1.5 rounded-lg v-pill v-hover cursor-pointer v-subtle"
                    title="Delete group"
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>

              {isEditing && (
                <form
                  onSubmit={handleSaveEditSub}
                  className="p-3 rounded-2xl v-pill space-y-2 page-enter-fade"
                >
                  <input
                    type="text"
                    required
                    value={editName}
                    onChange={(e) => setEditName(e.target.value)}
                    placeholder="Subscription name"
                    className="w-full px-2.5 py-1.5 rounded-xl text-xs outline-none"
                    style={{ background: "var(--v-elev-1)" }}
                  />
                  {sub.url.startsWith("http") && (
                    <input
                      type="url"
                      required
                      value={editUrl}
                      onChange={(e) => setEditUrl(e.target.value)}
                      placeholder="https://..."
                      className="w-full px-2.5 py-1.5 rounded-xl text-xs font-mono outline-none"
                      style={{ background: "var(--v-elev-1)" }}
                    />
                  )}
                  <div className="flex justify-end gap-1.5">
                    <button
                      type="button"
                      onClick={() => setEditingSubId(null)}
                      className="px-2.5 py-1 rounded-lg text-xs v-hover cursor-pointer"
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      disabled={busy}
                      className="px-3 py-1 rounded-lg text-xs font-semibold cursor-pointer"
                      style={{
                        background: "var(--v-accent)",
                        color: "var(--v-accent-contrast)",
                      }}
                    >
                      {busy ? "Saving..." : "Save"}
                    </button>
                  </div>
                </form>
              )}

              {!collapsed && (
                <div className="space-y-1.5">
                  {nodes.map((node) => {
                    const active = config.selected_server_id === node.id;
                    const isCopied = copiedKey === node.id;
                    return (
                      <div
                        key={node.id}
                        className="w-full px-3 py-2.5 rounded-2xl flex items-center justify-between gap-2 transition"
                        style={{
                          background: active
                            ? "var(--v-accent-soft)"
                            : "var(--v-elev-2)",
                          border: `1px solid ${
                            active ? "var(--v-accent)" : "transparent"
                          }`,
                        }}
                      >
                        <button
                          onClick={() => onSelectServer(node.id)}
                          className="flex-1 flex items-center gap-2.5 min-w-0 text-left cursor-pointer"
                        >
                          <span
                            className="w-7 h-7 rounded-lg flex items-center justify-center text-xs font-bold shrink-0 uppercase"
                            style={{
                              background: active
                                ? "var(--v-accent)"
                                : "var(--v-elev-1)",
                              color: active
                                ? "var(--v-accent-contrast)"
                                : "var(--v-text)",
                            }}
                          >
                            {active ? (
                              <Check size={14} />
                            ) : (
                              node.protocol.slice(0, 2)
                            )}
                          </span>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <div className="text-xs font-semibold truncate">
                                {node.name}
                              </div>
                              {Boolean(node.raw_outbound_json) && (
                                <span
                                  className="px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold shrink-0"
                                  style={{
                                    background: "var(--v-elev-1)",
                                    color: "var(--v-accent)",
                                  }}
                                >
                                  JSON
                                </span>
                              )}
                            </div>
                            <div className="text-xs v-muted truncate font-mono">
                              {node.protocol.toUpperCase()} · {node.security} ·{" "}
                              {node.network}
                            </div>
                          </div>
                        </button>
                        <div className="flex items-center gap-1.5 shrink-0">
                          <span
                            className="text-xs font-mono tabular-nums mr-0.5"
                            style={{
                              color: (node.url_delay_ms ?? node.ping_ms)
                                ? "var(--v-accent)"
                                : "var(--v-text-3)",
                            }}
                            title={
                              node.url_delay_ms
                                ? "Real HTTP Proxy Delay"
                                : "TCP Ping"
                            }
                          >
                            {(node.url_delay_ms ?? node.ping_ms)
                              ? `${node.url_delay_ms ?? node.ping_ms} ms`
                              : "—"}
                          </span>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              handleEditNode(node);
                            }}
                            className="p-1.5 rounded-lg v-hover cursor-pointer transition"
                            style={{
                              background: "var(--v-elev-1)",
                              color: "var(--v-text-2)",
                            }}
                            title="Edit config"
                            aria-label={`Edit ${node.name}`}
                          >
                            <Pencil size={12} />
                          </button>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              handleCopyText(
                                node.id,
                                node.raw_uri,
                                `Copied '${node.name}' to clipboard.`
                              );
                            }}
                            className="p-1.5 rounded-lg v-hover cursor-pointer transition"
                            style={{
                              background: isCopied
                                ? "var(--v-accent-soft)"
                                : "var(--v-elev-1)",
                              color: isCopied
                                ? "var(--v-accent)"
                                : "var(--v-text-2)",
                            }}
                            title={
                              node.raw_outbound_json
                                ? "Copy Xray JSON config"
                                : "Copy config share link"
                            }
                            aria-label={`Copy ${node.name}`}
                          >
                            {isCopied ? <Check size={12} /> : <Copy size={12} />}
                          </button>
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              handleDeleteNode(node);
                            }}
                            className="p-1.5 rounded-lg v-hover cursor-pointer transition v-subtle"
                            style={{
                              background: "var(--v-elev-1)",
                            }}
                            title="Delete config"
                            aria-label={`Delete ${node.name}`}
                          >
                            <Trash2 size={12} />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })
      )}
    </div>
  );
};
