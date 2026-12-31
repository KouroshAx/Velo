import React, { useMemo, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import {
  ClipboardPaste,
  FileCode2,
  FolderOpen,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { api } from "../api";
import { ManualServerInput, ServerNode, VeloConfig } from "../types";

interface SingleConfigModalProps {
  editingNode: ServerNode | null;
  onClose: () => void;
  onConfigUpdate: (cfg: VeloConfig, notice: string) => void;
  onError: (msg: string) => void;
}

type ConfigTab = "paste" | "manual" | "file";

const PROTOCOLS = [
  { id: "vless", label: "VLESS", defaultPort: 443 },
  { id: "vmess", label: "VMess", defaultPort: 443 },
  { id: "trojan", label: "Trojan", defaultPort: 443 },
  { id: "shadowsocks", label: "SS", defaultPort: 8388 },
  { id: "wireguard", label: "WireGuard", defaultPort: 51820 },
  { id: "hysteria2", label: "Hysteria2", defaultPort: 443 },
  { id: "socks", label: "SOCKS5", defaultPort: 1080 },
  { id: "http", label: "HTTP", defaultPort: 8080 },
] as const;

const SS_METHODS = [
  "aes-256-gcm",
  "aes-128-gcm",
  "chacha20-ietf-poly1305",
  "2022-blake3-aes-128-gcm",
  "2022-blake3-aes-256-gcm",
  "2022-blake3-chacha20-poly1305",
];

const VMESS_CIPHERS = ["auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"];

const TRANSPORTS = [
  { id: "tcp", label: "TCP / Raw" },
  { id: "ws", label: "WebSocket" },
  { id: "grpc", label: "gRPC" },
  { id: "xhttp", label: "XHTTP" },
  { id: "httpupgrade", label: "HTTPUpgrade" },
  { id: "h2", label: "HTTP/2" },
  { id: "kcp", label: "mKCP" },
];

const FINGERPRINTS = [
  "chrome",
  "firefox",
  "safari",
  "ios",
  "android",
  "edge",
  "random",
  "randomized",
  "",
];

function detectInputFormat(raw: string): { label: string; warn?: boolean } | null {
  const t = raw.trim();
  if (!t) return null;
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      const parsed = JSON.parse(t);
      if (parsed && typeof parsed === "object") {
        if (Array.isArray(parsed)) return { label: `JSON Array (${parsed.length} items)` };
        if ("outbounds" in parsed) {
          const obs = (parsed as { outbounds?: Array<Record<string, unknown>> }).outbounds;
          const isSb = Array.isArray(obs) && obs.some((o) => "type" in o && !("protocol" in o));
          return { label: isSb ? "Sing-box Full JSON" : "Xray / V2Ray Full JSON" };
        }
        if ("protocol" in parsed) return { label: "Xray Outbound JSON" };
        if ("type" in parsed && "server" in parsed) return { label: "Sing-box Outbound JSON" };
      }
      return { label: "JSON (check schema)", warn: true };
    } catch {
      return { label: "Incomplete / Invalid JSON", warn: true };
    }
  }
  const lower = t.toLowerCase();
  if (lower.includes("[interface]") && lower.includes("[peer]")) {
    return { label: "WireGuard .conf" };
  }
  const schemeRegex =
    /^(vless|vmess|trojan|ss|wireguard|wg|hysteria2|hy2|socks|socks5|http-proxy|tuic):\/\//i;
  const matchedLines = t
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => schemeRegex.test(l));
  if (matchedLines.length === 1) {
    const scheme = matchedLines[0].split("://")[0].toUpperCase();
    return { label: `${scheme} Share Link` };
  }
  if (matchedLines.length > 1) {
    return { label: `${matchedLines.length} Share Links` };
  }
  if (/^https?:\/\//i.test(t)) {
    return { label: "Subscription URL — use '+ Sub' instead", warn: true };
  }
  if (/^[A-Za-z0-9+/=_\-\s]{16,}$/.test(t)) {
    return { label: "Base64 Payload" };
  }
  return null;
}

function splitCredPair(cred: string): [string, string] {
  const idx = cred.indexOf(":");
  if (idx < 0) return [cred, ""];
  return [cred.slice(0, idx), cred.slice(idx + 1)];
}

export const SingleConfigModal: React.FC<SingleConfigModalProps> = ({
  editingNode,
  onClose,
  onConfigUpdate,
  onError,
}) => {
  const isEditing = Boolean(editingNode);
  const [tab, setTab] = useState<ConfigTab>(isEditing ? "manual" : "paste");
  const [busy, setBusy] = useState(false);

  // Paste / File state
  const [groupName, setGroupName] = useState("");
  const [rawText, setRawText] = useState("");

  // Manual builder state
  const initProto = (editingNode?.protocol || "vless").toLowerCase();
  const [protocol, setProtocol] = useState<string>(
    PROTOCOLS.some((p) => p.id === initProto) ? initProto : "vless"
  );
  const [name, setName] = useState(editingNode?.name ?? "");
  const [address, setAddress] = useState(editingNode?.address ?? "");
  const [port, setPort] = useState(String(editingNode?.port ?? 443));

  const [ssInitMethod, ssInitPass] =
    initProto === "shadowsocks"
      ? splitCredPair(editingNode?.credential ?? "aes-256-gcm:")
      : ["aes-256-gcm", ""];
  const [authInitUser, authInitPass] =
    initProto === "socks" || initProto === "http"
      ? splitCredPair(editingNode?.credential ?? "")
      : ["", ""];

  const [credential, setCredential] = useState(editingNode?.credential ?? "");
  const [ssMethod, setSsMethod] = useState(ssInitMethod || "aes-256-gcm");
  const [ssPassword, setSsPassword] = useState(ssInitPass);
  const [proxyUser, setProxyUser] = useState(authInitUser);
  const [proxyPass, setProxyPass] = useState(authInitPass);

  const [network, setNetwork] = useState(() => {
    const net = (editingNode?.network ?? "tcp").toLowerCase();
    if (net === "raw") return "tcp";
    if (net === "splithttp") return "xhttp";
    if (net === "http") return "h2";
    return net || "tcp";
  });
  const [security, setSecurity] = useState(() => {
    const sec = (editingNode?.security ?? "none").toLowerCase();
    return sec || "none";
  });
  const [encryption, setEncryption] = useState(
    editingNode?.encryption ?? (initProto === "vmess" ? "auto" : "none")
  );
  const [flow, setFlow] = useState(editingNode?.flow ?? "");
  const [sni, setSni] = useState(editingNode?.sni ?? "");
  const [fingerprint, setFingerprint] = useState(editingNode?.fingerprint ?? "chrome");
  const [publicKey, setPublicKey] = useState(editingNode?.public_key ?? "");
  const [shortId, setShortId] = useState(editingNode?.short_id ?? "");
  const [spx, setSpx] = useState(editingNode?.spx ?? "");
  const [wsPath, setWsPath] = useState(editingNode?.ws_path ?? "");
  const [wsHost, setWsHost] = useState(editingNode?.ws_host ?? "");
  const [xhttpMode, setXhttpMode] = useState(editingNode?.xhttp_mode ?? "auto");
  const [grpcService, setGrpcService] = useState(editingNode?.grpc_service ?? "");
  const [grpcAuthority, setGrpcAuthority] = useState(editingNode?.grpc_authority ?? "");
  const [grpcMultiMode, setGrpcMultiMode] = useState(Boolean(editingNode?.grpc_multi_mode));
  const [headerType, setHeaderType] = useState(editingNode?.header_type ?? "none");
  const [kcpSeed, setKcpSeed] = useState(editingNode?.kcp_seed ?? "");
  const [alpn, setAlpn] = useState(editingNode?.alpn ?? "");
  const [allowInsecure, setAllowInsecure] = useState(Boolean(editingNode?.allow_insecure));
  const [wgAddress, setWgAddress] = useState(editingNode?.wg_address ?? "10.0.0.2/32");
  const [wgMtu, setWgMtu] = useState(String(editingNode?.wg_mtu ?? 1420));
  const [wgReserved, setWgReserved] = useState(
    editingNode?.wg_reserved ? editingNode.wg_reserved.join(",") : ""
  );
  const [wgPsk, setWgPsk] = useState(editingNode?.wg_preshared_key ?? "");

  const detected = useMemo(() => detectInputFormat(rawText), [rawText]);

  const handleProtocolChange = (nextProto: string) => {
    setProtocol(nextProto);
    if (!isEditing) {
      const def = PROTOCOLS.find((p) => p.id === nextProto);
      if (def) setPort(String(def.defaultPort));
      if (nextProto === "trojan" || nextProto === "hysteria2") {
        setSecurity("tls");
      } else if (nextProto === "wireguard") {
        setSecurity("wireguard");
        setNetwork("udp");
      } else if (nextProto === "shadowsocks" || nextProto === "socks" || nextProto === "http") {
        setSecurity("none");
        setNetwork("tcp");
      }
      if (nextProto === "vmess") setEncryption("auto");
      if (nextProto === "vless") setEncryption("none");
    }
  };

  const handlePasteFromClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        setRawText(text);
        return;
      }
    } catch {
      // Fallback to native Windows clipboard reader via Tauri command
    }
    try {
      const hint = await api.detectClipboard();
      if (hint?.raw_text) {
        setRawText(hint.raw_text);
      } else {
        onError("Clipboard is empty or could not be read.");
      }
    } catch (err) {
      onError(String(err));
    }
  };

  const handlePasteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!rawText.trim()) return;
    setBusy(true);
    try {
      const updated = await api.importShareLinks(
        rawText.trim(),
        groupName.trim() || undefined
      );
      onConfigUpdate(updated, "Single config(s) imported.");
      onClose();
    } catch (err) {
      onError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleFileImport = async () => {
    setBusy(true);
    try {
      const selected = await open({
        multiple: false,
        title: "Import V2Ray / Xray / WireGuard Config File",
        filters: [
          {
            name: "V2Ray / Xray / WireGuard Configs",
            extensions: ["json", "conf", "txt"],
          },
          { name: "All Files", extensions: ["*"] },
        ],
      });
      if (!selected || typeof selected !== "string") {
        setBusy(false);
        return;
      }
      const updated = await api.importConfigFile(
        selected,
        groupName.trim() || undefined
      );
      onConfigUpdate(updated, "Imported config file.");
      onClose();
    } catch (err) {
      onError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleManualSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const portNum = Number(port);
    if (!address.trim()) {
      onError("Server address / host is required.");
      return;
    }
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      onError("Port must be a number between 1 and 65535.");
      return;
    }

    let finalCred = credential.trim();
    if (protocol === "shadowsocks") {
      finalCred = `${ssMethod}:${ssPassword}`;
    } else if (protocol === "socks" || protocol === "http") {
      finalCred = proxyUser.trim()
        ? proxyPass
          ? `${proxyUser.trim()}:${proxyPass}`
          : proxyUser.trim()
        : "";
    }

    const input: ManualServerInput = {
      id: editingNode?.id ?? null,
      group_name: isEditing ? null : groupName.trim() || null,
      name: name.trim(),
      protocol,
      address: address.trim(),
      port: portNum,
      credential: finalCred,
      network:
        protocol === "wireguard"
          ? "udp"
          : protocol === "hysteria2"
          ? "hysteria"
          : protocol === "shadowsocks" || protocol === "socks" || protocol === "http"
          ? "tcp"
          : network,
      security:
        protocol === "wireguard"
          ? "wireguard"
          : protocol === "hysteria2"
          ? "tls"
          : protocol === "shadowsocks" || protocol === "socks" || protocol === "http"
          ? "none"
          : security,
      encryption: protocol === "vless" || protocol === "vmess" ? encryption || null : null,
      flow: protocol === "vless" ? flow.trim() || null : null,
      sni: sni.trim() || null,
      fingerprint: fingerprint.trim() || null,
      public_key:
        security === "reality" || protocol === "wireguard"
          ? publicKey.trim() || null
          : null,
      short_id: security === "reality" ? shortId.trim() || null : null,
      spx: security === "reality" ? spx.trim() || null : null,
      ws_path: wsPath.trim() || null,
      ws_host: wsHost.trim() || null,
      grpc_service: network === "grpc" ? grpcService.trim() || null : null,
      grpc_multi_mode: network === "grpc" ? grpcMultiMode : false,
      grpc_authority: network === "grpc" ? grpcAuthority.trim() || null : null,
      xhttp_mode: network === "xhttp" ? xhttpMode : null,
      header_type:
        (network === "tcp" || network === "kcp") && headerType !== "none"
          ? headerType
          : null,
      kcp_seed: network === "kcp" ? kcpSeed.trim() || null : null,
      alpn: alpn.trim() || null,
      allow_insecure: allowInsecure,
      wg_address: protocol === "wireguard" ? wgAddress.trim() || null : null,
      wg_mtu: protocol === "wireguard" ? Number(wgMtu) || 1420 : null,
      wg_reserved: protocol === "wireguard" ? wgReserved.trim() || null : null,
      wg_preshared_key: protocol === "wireguard" ? wgPsk.trim() || null : null,
    };

    setBusy(true);
    try {
      const updated = await api.upsertManualServer(input);
      onConfigUpdate(
        updated,
        isEditing ? "Server config updated." : "Single server config added."
      );
      onClose();
    } catch (err) {
      onError(String(err));
    } finally {
      setBusy(false);
    }
  };

  const hasTransport = protocol === "vless" || protocol === "vmess" || protocol === "trojan";
  const hasSecurity = hasTransport || protocol === "hysteria2";

  return (
    <div className="v-card rounded-[22px] p-4 space-y-3 page-enter-fade">
      <div className="flex items-center justify-between gap-2">
        <div className="text-xs font-semibold">
          {isEditing ? `Edit Config · ${editingNode?.name}` : "Add Single Config"}
        </div>
        <button
          type="button"
          onClick={onClose}
          className="p-1 rounded-lg v-hover v-subtle cursor-pointer"
          title="Close"
        >
          <X size={14} />
        </button>
      </div>

      {/* Mode Switcher Tabs (hidden when editing an existing server) */}
      {!isEditing && (
        <div className="grid grid-cols-3 gap-1 p-1 rounded-xl v-pill text-[11px] font-medium">
          {[
            { id: "paste" as ConfigTab, label: "Paste Any", icon: ClipboardPaste },
            { id: "manual" as ConfigTab, label: "Manual", icon: SlidersHorizontal },
            { id: "file" as ConfigTab, label: "Import File", icon: FolderOpen },
          ].map(({ id, label, icon: Icon }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className="py-1.5 px-2 rounded-lg flex items-center justify-center gap-1.5 transition cursor-pointer"
                style={{
                  background: active ? "var(--v-elev-1)" : "transparent",
                  color: active ? "var(--v-accent)" : "var(--v-text-2)",
                }}
              >
                <Icon size={12} />
                <span>{label}</span>
              </button>
            );
          })}
        </div>
      )}

      {/* TAB 1: PASTE ANY FORMAT */}
      {tab === "paste" && !isEditing && (
        <form onSubmit={handlePasteSubmit} className="space-y-2.5">
          <input
            type="text"
            value={groupName}
            onChange={(e) => setGroupName(e.target.value)}
            placeholder="Group name (optional, default: Single Configs)"
            className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none"
          />
          <div className="relative">
            <textarea
              rows={5}
              required
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
              placeholder={
                "Paste any V2Ray / Xray format:\n• vless://  vmess://  trojan://  ss://\n• wireguard://  hy2://  socks://  tuic://\n• Xray / V2Ray JSON or Sing-box JSON\n• WireGuard [Interface]/[Peer] .conf or Base64"
              }
              className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none font-mono resize-y"
            />
          </div>

          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={handlePasteFromClipboard}
                className="px-2.5 py-1 rounded-lg text-[11px] v-pill v-hover flex items-center gap-1 cursor-pointer"
              >
                <ClipboardPaste size={12} />
                <span>Paste</span>
              </button>
              {detected && (
                <span
                  className="px-2 py-0.5 rounded-md text-[10px] font-semibold"
                  style={{
                    background: detected.warn
                      ? "var(--v-warn-soft)"
                      : "var(--v-accent-soft)",
                    color: detected.warn ? "var(--v-warn)" : "var(--v-accent)",
                  }}
                >
                  {detected.label}
                </span>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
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
                {busy ? "Importing..." : "Add Config"}
              </button>
            </div>
          </div>
        </form>
      )}

      {/* TAB 2: MANUAL BUILDER / EDITOR */}
      {tab === "manual" && (
        <form onSubmit={handleManualSubmit} className="space-y-2.5">
          {Boolean(editingNode?.raw_outbound_json) && (
            <div
              className="rounded-xl px-3 py-2 text-[11px]"
              style={{
                background: "var(--v-warn-soft)",
                color: "var(--v-warn)",
              }}
            >
              This node was imported from raw Xray JSON. Saving here replaces the raw JSON with these form fields.
            </div>
          )}

          {/* Protocol Selector */}
          <div className="flex flex-wrap gap-1">
            {PROTOCOLS.map((p) => {
              const active = protocol === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => handleProtocolChange(p.id)}
                  className="px-2.5 py-1 rounded-lg text-[11px] font-semibold transition cursor-pointer"
                  style={{
                    background: active ? "var(--v-accent)" : "var(--v-elev-2)",
                    color: active ? "var(--v-accent-contrast)" : "var(--v-text-2)",
                  }}
                >
                  {p.label}
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-2 gap-2">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Remark / Name (optional)"
              className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none"
            />
            {!isEditing ? (
              <input
                type="text"
                value={groupName}
                onChange={(e) => setGroupName(e.target.value)}
                placeholder="Group (default: Single Configs)"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none"
              />
            ) : (
              <div className="px-3 py-2 rounded-xl v-pill text-xs v-muted font-mono truncate">
                {protocol.toUpperCase()}
              </div>
            )}
          </div>

          <div className="grid grid-cols-3 gap-2">
            <input
              type="text"
              required
              value={address}
              onChange={(e) => setAddress(e.target.value)}
              placeholder="Address / Domain / IP"
              className="col-span-2 w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
            />
            <input
              type="number"
              required
              min={1}
              max={65535}
              value={port}
              onChange={(e) => setPort(e.target.value)}
              placeholder="Port"
              className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
            />
          </div>

          {/* Protocol-specific Credentials */}
          {(protocol === "vless" || protocol === "vmess") && (
            <div className="space-y-2">
              <input
                type="text"
                required
                value={credential}
                onChange={(e) => setCredential(e.target.value)}
                placeholder="UUID (e.g. 11111111-2222-3333-4444-555555555555)"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
              />
              <div className="grid grid-cols-2 gap-2">
                {protocol === "vless" ? (
                  <>
                    <input
                      type="text"
                      value={encryption}
                      onChange={(e) => setEncryption(e.target.value)}
                      placeholder="Encryption (default: none)"
                      className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                    <select
                      value={flow}
                      onChange={(e) => setFlow(e.target.value)}
                      className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                      style={{ background: "var(--v-elev-2)" }}
                    >
                      <option value="">Flow: None</option>
                      <option value="xtls-rprx-vision">xtls-rprx-vision</option>
                      <option value="xtls-rprx-vision-udp443">xtls-rprx-vision-udp443</option>
                    </select>
                  </>
                ) : (
                  <select
                    value={encryption}
                    onChange={(e) => setEncryption(e.target.value)}
                    className="col-span-2 w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                    style={{ background: "var(--v-elev-2)" }}
                  >
                    {VMESS_CIPHERS.map((c) => (
                      <option key={c} value={c}>
                        Cipher: {c}
                      </option>
                    ))}
                  </select>
                )}
              </div>
            </div>
          )}

          {(protocol === "trojan" || protocol === "hysteria2") && (
            <input
              type="text"
              required
              value={credential}
              onChange={(e) => setCredential(e.target.value)}
              placeholder={protocol === "trojan" ? "Trojan Password" : "Hysteria2 Auth Password"}
              className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
            />
          )}

          {protocol === "shadowsocks" && (
            <div className="grid grid-cols-2 gap-2">
              <select
                value={ssMethod}
                onChange={(e) => setSsMethod(e.target.value)}
                className="w-full px-2.5 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                style={{ background: "var(--v-elev-2)" }}
              >
                {SS_METHODS.map((m) => (
                  <option key={m} value={m}>
                    {m}
                  </option>
                ))}
              </select>
              <input
                type="text"
                required
                value={ssPassword}
                onChange={(e) => setSsPassword(e.target.value)}
                placeholder="Password / SS-2022 Key"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
              />
            </div>
          )}

          {protocol === "wireguard" && (
            <div className="space-y-2">
              <input
                type="text"
                required
                value={credential}
                onChange={(e) => setCredential(e.target.value)}
                placeholder="Private Key"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
              />
              <input
                type="text"
                required
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
                placeholder="Peer Public Key"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
              />
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  value={wgAddress}
                  onChange={(e) => setWgAddress(e.target.value)}
                  placeholder="Address (e.g. 10.0.0.2/32)"
                  className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                />
                <input
                  type="number"
                  value={wgMtu}
                  onChange={(e) => setWgMtu(e.target.value)}
                  placeholder="MTU (1420)"
                  className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  value={wgReserved}
                  onChange={(e) => setWgReserved(e.target.value)}
                  placeholder="Reserved (optional, e.g. 1,2,3)"
                  className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                />
                <input
                  type="text"
                  value={wgPsk}
                  onChange={(e) => setWgPsk(e.target.value)}
                  placeholder="Pre-Shared Key (optional)"
                  className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                />
              </div>
            </div>
          )}

          {(protocol === "socks" || protocol === "http") && (
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={proxyUser}
                onChange={(e) => setProxyUser(e.target.value)}
                placeholder="Username (optional)"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
              />
              <input
                type="text"
                value={proxyPass}
                onChange={(e) => setProxyPass(e.target.value)}
                placeholder="Password (optional)"
                className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
              />
            </div>
          )}

          {/* Transport Settings (VLESS / VMess / Trojan) */}
          {hasTransport && (
            <div className="space-y-2 pt-1 border-t" style={{ borderColor: "var(--v-hairline)" }}>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={network}
                  onChange={(e) => setNetwork(e.target.value)}
                  className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                  style={{ background: "var(--v-elev-2)" }}
                >
                  {TRANSPORTS.map((tr) => (
                    <option key={tr.id} value={tr.id}>
                      Transport: {tr.label}
                    </option>
                  ))}
                </select>
                <select
                  value={security}
                  onChange={(e) => setSecurity(e.target.value)}
                  className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                  style={{ background: "var(--v-elev-2)" }}
                >
                  <option value="none">Security: None</option>
                  <option value="tls">Security: TLS</option>
                  <option value="reality">Security: Reality</option>
                </select>
              </div>

              {network === "tcp" && (
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={headerType}
                    onChange={(e) => setHeaderType(e.target.value)}
                    className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                    style={{ background: "var(--v-elev-2)" }}
                  >
                    <option value="none">TCP Header: None</option>
                    <option value="http">TCP Header: HTTP</option>
                  </select>
                  {headerType === "http" && (
                    <input
                      type="text"
                      value={wsHost}
                      onChange={(e) => setWsHost(e.target.value)}
                      placeholder="HTTP Host"
                      className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                  )}
                </div>
              )}

              {(network === "ws" || network === "httpupgrade" || network === "h2" || network === "xhttp") && (
                <div className="grid grid-cols-2 gap-2">
                  <input
                    type="text"
                    value={wsPath}
                    onChange={(e) => setWsPath(e.target.value)}
                    placeholder="Path (e.g. /ws)"
                    className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                  />
                  <input
                    type="text"
                    value={wsHost}
                    onChange={(e) => setWsHost(e.target.value)}
                    placeholder="Host header (optional)"
                    className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                  />
                </div>
              )}

              {network === "xhttp" && (
                <select
                  value={xhttpMode}
                  onChange={(e) => setXhttpMode(e.target.value)}
                  className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                  style={{ background: "var(--v-elev-2)" }}
                >
                  <option value="auto">XHTTP Mode: auto</option>
                  <option value="packet-up">XHTTP Mode: packet-up</option>
                  <option value="stream-up">XHTTP Mode: stream-up</option>
                  <option value="stream-one">XHTTP Mode: stream-one</option>
                </select>
              )}

              {network === "grpc" && (
                <div className="space-y-2">
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      value={grpcService}
                      onChange={(e) => setGrpcService(e.target.value)}
                      placeholder="gRPC Service Name"
                      className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                    <input
                      type="text"
                      value={grpcAuthority}
                      onChange={(e) => setGrpcAuthority(e.target.value)}
                      placeholder="Authority (optional)"
                      className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                  </div>
                  <label className="flex items-center gap-2 text-xs v-muted cursor-pointer">
                    <input
                      type="checkbox"
                      checked={grpcMultiMode}
                      onChange={(e) => setGrpcMultiMode(e.target.checked)}
                    />
                    <span>gRPC Multi-Mode</span>
                  </label>
                </div>
              )}

              {network === "kcp" && (
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={headerType}
                    onChange={(e) => setHeaderType(e.target.value)}
                    className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                    style={{ background: "var(--v-elev-2)" }}
                  >
                    <option value="none">mKCP Header: none</option>
                    <option value="srtp">srtp</option>
                    <option value="utp">utp</option>
                    <option value="wechat-video">wechat-video</option>
                    <option value="dtls">dtls</option>
                    <option value="wireguard">wireguard</option>
                  </select>
                  <input
                    type="text"
                    value={kcpSeed}
                    onChange={(e) => setKcpSeed(e.target.value)}
                    placeholder="mKCP Seed (optional)"
                    className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                  />
                </div>
              )}
            </div>
          )}

          {/* TLS / Reality Settings */}
          {hasSecurity && (security === "tls" || security === "reality" || protocol === "hysteria2") && (
            <div className="space-y-2 pt-1 border-t" style={{ borderColor: "var(--v-hairline)" }}>
              <div className="grid grid-cols-2 gap-2">
                <input
                  type="text"
                  value={sni}
                  onChange={(e) => setSni(e.target.value)}
                  placeholder="SNI / Server Name"
                  className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                />
                {protocol !== "hysteria2" ? (
                  <select
                    value={fingerprint}
                    onChange={(e) => setFingerprint(e.target.value)}
                    className="w-full px-2.5 py-2 rounded-xl v-pill text-xs outline-none"
                    style={{ background: "var(--v-elev-2)" }}
                  >
                    {FINGERPRINTS.map((fp) => (
                      <option key={fp || "none"} value={fp}>
                        uTLS FP: {fp || "default"}
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    value={alpn}
                    onChange={(e) => setAlpn(e.target.value)}
                    placeholder="ALPN (e.g. h3)"
                    className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                  />
                )}
              </div>

              {security === "reality" && protocol !== "hysteria2" && (
                <div className="space-y-2">
                  <input
                    type="text"
                    required
                    value={publicKey}
                    onChange={(e) => setPublicKey(e.target.value)}
                    placeholder="Reality Public Key (pbk)"
                    className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                  />
                  <div className="grid grid-cols-2 gap-2">
                    <input
                      type="text"
                      value={shortId}
                      onChange={(e) => setShortId(e.target.value)}
                      placeholder="Short ID (sid)"
                      className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                    <input
                      type="text"
                      value={spx}
                      onChange={(e) => setSpx(e.target.value)}
                      placeholder="SpiderX (spx, optional)"
                      className="w-full px-3 py-2 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                  </div>
                </div>
              )}

              {(security === "tls" || protocol === "hysteria2") && (
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  {protocol !== "hysteria2" && (
                    <input
                      type="text"
                      value={alpn}
                      onChange={(e) => setAlpn(e.target.value)}
                      placeholder="ALPN (optional, e.g. h2,http/1.1)"
                      className="flex-1 min-w-[140px] px-3 py-1.5 rounded-xl v-pill text-xs font-mono outline-none"
                    />
                  )}
                  <label className="flex items-center gap-2 text-xs v-muted cursor-pointer">
                    <input
                      type="checkbox"
                      checked={allowInsecure}
                      onChange={(e) => setAllowInsecure(e.target.checked)}
                    />
                    <span>Allow Insecure TLS</span>
                  </label>
                </div>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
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
              {busy ? "Saving..." : isEditing ? "Save Config" : "Create Config"}
            </button>
          </div>
        </form>
      )}

      {/* TAB 3: IMPORT FROM FILE */}
      {tab === "file" && !isEditing && (
        <div className="space-y-3">
          <input
            type="text"
            value={groupName}
            onChange={(e) => setGroupName(e.target.value)}
            placeholder="Group name (optional, default: Single Configs)"
            className="w-full px-3 py-2 rounded-xl v-pill text-xs outline-none"
          />
          <button
            type="button"
            disabled={busy}
            onClick={handleFileImport}
            className="w-full rounded-2xl p-5 v-pill v-hover flex flex-col items-center justify-center gap-2 text-center cursor-pointer border border-dashed"
            style={{ borderColor: "var(--v-hairline)" }}
          >
            <FileCode2 size={22} style={{ color: "var(--v-accent)" }} />
            <div className="text-xs font-semibold">
              {busy ? "Importing file..." : "Choose Config File (.json, .conf, .txt)"}
            </div>
            <p className="text-[11px] v-muted max-w-xs leading-relaxed">
              Supports full Xray / V2Ray JSON (including fragment & dialerProxy), Sing-box JSON,
              WireGuard <code className="font-mono">.conf</code>, or share link text files.
            </p>
          </button>
          <div className="flex justify-end">
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1.5 rounded-xl text-xs v-pill cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
