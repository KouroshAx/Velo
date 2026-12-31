use crate::config::{AppSettings, ServerNode};
use anyhow::{anyhow, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use url::Url;
use uuid::Uuid;

pub fn decode_base64_flexible(input: &str) -> Option<String> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&cleaned) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Some(s);
            }
        }
    }
    let rem = cleaned.len() % 4;
    if rem != 0 {
        let mut padded = cleaned;
        padded.push_str(&"=".repeat(4 - rem));
        if let Ok(bytes) = STANDARD.decode(&padded) {
            if let Ok(s) = String::from_utf8(bytes) {
                return Some(s);
            }
        }
    }
    None
}

fn decode_base64_bytes_flexible(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(&cleaned) {
            return Some(bytes);
        }
    }
    let rem = cleaned.len() % 4;
    if rem != 0 {
        let mut padded = cleaned;
        padded.push_str(&"=".repeat(4 - rem));
        if let Ok(bytes) = STANDARD.decode(&padded) {
            return Some(bytes);
        }
    }
    None
}

pub fn parse_subscription_payload(payload: &str, subscription_id: &str) -> Vec<ServerNode> {
    parse_any_config_payload(payload, subscription_id, None)
}

/// Universal parser supporting:
/// - Share URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `wireguard://`, `wg://`,
///   `hysteria2://`, `hy2://`, `socks://`, `socks5://`, `http-proxy://`, `tuic://`)
/// - Raw Xray / V2Ray JSON (full config with `outbounds`, single outbound, or JSON array)
/// - Sing-box JSON (full config with `outbounds`, single outbound, or JSON array)
/// - WireGuard `.conf` INI files (`[Interface]` + `[Peer]`)
/// - Base64-encoded variants of any of the above
pub fn parse_any_config_payload(
    payload: &str,
    subscription_id: &str,
    fallback_name: Option<&str>,
) -> Vec<ServerNode> {
    let trimmed = payload.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Vec::new();
    }

    // 1. Direct JSON (Xray / V2Ray / Sing-box)
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            let nodes = parse_json_value(&val, subscription_id, fallback_name);
            if !nodes.is_empty() {
                return nodes;
            }
        }
    }

    // 2. Direct WireGuard .conf INI
    if looks_like_wireguard_conf(trimmed) {
        if let Ok(node) = parse_wireguard_conf(trimmed, subscription_id, fallback_name) {
            return vec![node];
        }
    }

    // 3. If it doesn't contain a supported scheme, try base64 decoding (could be URI list, JSON, or WG .conf)
    let decoded = if crate::tools::has_supported_scheme(trimmed) {
        trimmed.to_string()
    } else if let Some(b64_text) = decode_base64_flexible(trimmed) {
        let bt = b64_text.trim().trim_start_matches('\u{feff}');
        if bt.starts_with('{') || bt.starts_with('[') {
            if let Ok(val) = serde_json::from_str::<Value>(bt) {
                let nodes = parse_json_value(&val, subscription_id, fallback_name);
                if !nodes.is_empty() {
                    return nodes;
                }
            }
        }
        if looks_like_wireguard_conf(bt) {
            if let Ok(node) = parse_wireguard_conf(bt, subscription_id, fallback_name) {
                return vec![node];
            }
        }
        bt.to_string()
    } else {
        trimmed.to_string()
    };

    // 4. Line-by-line share URIs (also handle inline JSON lines if present)
    let mut nodes = Vec::new();
    for line in decoded.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with("//") {
            continue;
        }
        if let Ok(node) = parse_share_uri(l, subscription_id) {
            nodes.push(node);
            continue;
        }
        if l.starts_with('{') {
            if let Ok(val) = serde_json::from_str::<Value>(l) {
                nodes.extend(parse_json_value(&val, subscription_id, fallback_name));
            }
        }
    }
    nodes
}

pub fn parse_subscription_userinfo(header: &str) -> (u64, u64, Option<i64>) {
    let mut upload: u64 = 0;
    let mut download: u64 = 0;
    let mut total: u64 = 0;
    let mut expire: Option<i64> = None;

    for part in header.split(';') {
        let mut kv = part.trim().splitn(2, '=');
        if let (Some(k), Some(v)) = (kv.next(), kv.next()) {
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => upload = v.trim().parse().unwrap_or(0),
                "download" => download = v.trim().parse().unwrap_or(0),
                "total" => total = v.trim().parse().unwrap_or(0),
                "expire" => {
                    if let Ok(ts) = v.trim().parse::<i64>() {
                        if ts > 0 {
                            expire = Some(ts);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    (upload.saturating_add(download), total, expire)
}

pub fn parse_share_uri(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let trimmed = uri.trim();
    let lc = trimmed.to_ascii_lowercase();
    if lc.starts_with("vless://") {
        parse_vless(trimmed, subscription_id)
    } else if lc.starts_with("vmess://") {
        parse_vmess(trimmed, subscription_id)
    } else if lc.starts_with("trojan://") {
        parse_trojan(trimmed, subscription_id)
    } else if lc.starts_with("ss://") {
        parse_ss(trimmed, subscription_id)
    } else if lc.starts_with("wireguard://") || lc.starts_with("wg://") {
        parse_wireguard(trimmed, subscription_id)
    } else if lc.starts_with("hysteria2://") || lc.starts_with("hy2://") {
        parse_hysteria2(trimmed, subscription_id)
    } else if lc.starts_with("socks://") || lc.starts_with("socks5://") {
        parse_socks(trimmed, subscription_id)
    } else if lc.starts_with("http-proxy://") {
        parse_http_proxy(trimmed, subscription_id)
    } else if lc.starts_with("tuic://") {
        parse_tuic(trimmed, subscription_id)
    } else {
        Err(anyhow!("Unsupported protocol link"))
    }
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        let ch = *b as char;
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | '~') {
            out.push(ch);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub fn empty_node(sub_id: &str, protocol: &str, raw_uri: &str) -> ServerNode {
    ServerNode {
        id: Uuid::new_v4().to_string(),
        subscription_id: sub_id.to_string(),
        name: String::new(),
        address: String::new(),
        port: 443,
        protocol: protocol.to_string(),
        network: "tcp".to_string(),
        security: "none".to_string(),
        credential: String::new(),
        sni: None,
        flow: None,
        fingerprint: None,
        public_key: None,
        short_id: None,
        ws_path: None,
        ws_host: None,
        grpc_service: None,
        raw_uri: raw_uri.to_string(),
        ping_ms: None,
        url_delay_ms: None,
        alpn: None,
        allow_insecure: false,
        spx: None,
        xhttp_mode: None,
        wg_address: None,
        wg_mtu: None,
        wg_reserved: None,
        encryption: None,
        header_type: None,
        kcp_seed: None,
        grpc_multi_mode: false,
        grpc_authority: None,
        xhttp_extra: None,
        wg_preshared_key: None,
        raw_outbound_json: None,
        extra_outbounds_json: None,
    }
}

fn non_empty(v: Option<&String>) -> Option<String> {
    v.and_then(|s| {
        let t = s.trim();
        if t.is_empty() {
            None
        } else {
            Some(t.to_string())
        }
    })
}

fn json_str(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn json_bool(v: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|k| match v.get(*k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        }
        _ => false,
    })
}

fn flag_true(q: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|k| {
        q.get(*k)
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
    })
}

fn parse_reserved_bytes(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim().trim_matches(['[', ']']);
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains(',') {
        let bytes: Vec<u8> = trimmed
            .split(',')
            .filter_map(|p| p.trim().parse::<u8>().ok())
            .collect();
        if !bytes.is_empty() {
            return Some(bytes);
        }
    }
    // Single integer or base64-encoded 3-byte reserved value
    if let Ok(b) = trimmed.parse::<u8>() {
        return Some(vec![b]);
    }
    decode_base64_bytes_flexible(trimmed).filter(|b| !b.is_empty() && b.len() <= 8)
}

fn apply_common_query_params(n: &mut ServerNode, params: &HashMap<String, String>) {
    n.sni = non_empty(params.get("sni")).or_else(|| non_empty(params.get("peer")));
    n.fingerprint = non_empty(params.get("fp"));
    n.public_key = non_empty(params.get("pbk"));
    n.short_id = non_empty(params.get("sid"));
    n.spx = non_empty(params.get("spx"));
    n.ws_path = non_empty(params.get("path"));
    n.ws_host = non_empty(params.get("host"));
    n.grpc_service = non_empty(params.get("servicename"));
    n.grpc_authority = non_empty(params.get("authority"));
    n.header_type = non_empty(params.get("headertype"));
    n.kcp_seed = non_empty(params.get("seed"));
    n.alpn = non_empty(params.get("alpn"));
    n.allow_insecure = flag_true(params, &["allowinsecure", "insecure", "skip-cert-verify"]);

    if let Some(mode) = non_empty(params.get("mode")) {
        if n.network.eq_ignore_ascii_case("grpc") {
            n.grpc_multi_mode = mode.eq_ignore_ascii_case("multi");
        } else {
            n.xhttp_mode = Some(mode);
        }
    }
    if let Some(extra_raw) = non_empty(params.get("extra")) {
        let decoded = percent_decode(&extra_raw);
        if let Ok(val) = serde_json::from_str::<Value>(&decoded) {
            n.xhttp_extra = Some(val);
        }
    }
}

fn parse_vless(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let parsed = Url::parse(uri)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in vless URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let credential = percent_decode(parsed.username());
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}:{}", address, port));

    let mut n = empty_node(subscription_id, "vless", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.credential = credential;
    n.network = params
        .get("type")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".into());
    n.security = params
        .get("security")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    n.flow = non_empty(params.get("flow"));
    n.encryption = non_empty(params.get("encryption"));
    apply_common_query_params(&mut n, &params);
    Ok(n)
}

fn parse_trojan(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let parsed = Url::parse(uri)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in trojan URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let credential = match parsed.password() {
        Some(p) => format!("{}:{}", percent_decode(parsed.username()), percent_decode(p)),
        None => percent_decode(parsed.username()),
    };
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}:{}", address, port));

    let mut n = empty_node(subscription_id, "trojan", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.credential = credential;
    n.network = params
        .get("type")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".into());
    n.security = params
        .get("security")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tls".into());
    apply_common_query_params(&mut n, &params);
    Ok(n)
}

fn parse_vmess(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let rest = uri
        .strip_prefix("vmess://")
        .or_else(|| uri.strip_prefix("VMESS://"))
        .ok_or_else(|| anyhow!("Invalid vmess URI"))?;

    // 1. Classic V2RayN Base64 JSON format: vmess://eyJ2IjoiMiIs...
    if let Some(decoded_json) = decode_base64_flexible(rest) {
        if let Ok(v) = serde_json::from_str::<Value>(&decoded_json) {
            if let Some(address) = v["add"].as_str().filter(|s| !s.trim().is_empty()) {
                let port = v["port"]
                    .as_u64()
                    .or_else(|| v["port"].as_str().and_then(|s| s.parse().ok()))
                    .unwrap_or(443) as u16;
                let credential = v["id"].as_str().unwrap_or_default().to_string();
                let name = v["ps"]
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("{}:{}", address, port));

                let mut n = empty_node(subscription_id, "vmess", uri);
                n.name = name;
                n.address = address.to_string();
                n.port = port;
                n.credential = credential;
                n.network = json_str(&v, "net").unwrap_or_else(|| "tcp".into());
                n.security = json_str(&v, "tls").unwrap_or_else(|| "none".into());
                n.encryption = json_str(&v, "scy");
                n.sni = json_str(&v, "sni");
                n.fingerprint = json_str(&v, "fp");
                n.ws_host = json_str(&v, "host");
                n.alpn = json_str(&v, "alpn");
                n.header_type = json_str(&v, "type").filter(|t| !t.eq_ignore_ascii_case("none"));
                n.allow_insecure = json_bool(&v, &["allowInsecure", "insecure", "skip-cert-verify"]);

                let path_val = json_str(&v, "path");
                if n.network.eq_ignore_ascii_case("grpc") {
                    n.grpc_service = path_val;
                    n.grpc_authority = json_str(&v, "authority");
                    if let Some(m) = json_str(&v, "type").or_else(|| json_str(&v, "mode")) {
                        n.grpc_multi_mode = m.eq_ignore_ascii_case("multi");
                    }
                } else if n.network.eq_ignore_ascii_case("kcp") {
                    n.kcp_seed = path_val;
                } else {
                    n.ws_path = path_val;
                    n.xhttp_mode = json_str(&v, "mode");
                }
                return Ok(n);
            }
        }
    }

    // 2. Standard / SIP002 URL format: vmess://uuid@host:port?type=ws&security=tls#name
    let parsed = Url::parse(uri).map_err(|_| anyhow!("Bad base64 JSON or URL in vmess URI"))?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in vmess URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let credential = percent_decode(parsed.username());
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}:{}", address, port));

    let mut n = empty_node(subscription_id, "vmess", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.credential = credential;
    n.network = params
        .get("type")
        .or_else(|| params.get("net"))
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "tcp".into());
    n.security = params
        .get("security")
        .or_else(|| params.get("tls"))
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "none".into());
    n.encryption = non_empty(params.get("encryption")).or_else(|| non_empty(params.get("scy")));
    apply_common_query_params(&mut n, &params);
    Ok(n)
}

fn parse_ss(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let stripped = uri
        .strip_prefix("ss://")
        .or_else(|| uri.strip_prefix("SS://"))
        .ok_or_else(|| anyhow!("Invalid ss URI"))?;
    let (main_part, frag) = match stripped.split_once('#') {
        Some((m, f)) => (m, Some(percent_decode(f))),
        None => (stripped, None),
    };
    let main_no_q = main_part.split('?').next().unwrap_or(main_part);

    let (cred, host_port) = if let Some((userinfo, hp)) = main_no_q.rsplit_once('@') {
        // Plaintext `method:password` (common in SS-2022) contains ':'; otherwise try base64 decode
        let decoded = if userinfo.contains(':') {
            percent_decode(userinfo)
        } else {
            decode_base64_flexible(userinfo).unwrap_or_else(|| percent_decode(userinfo))
        };
        (decoded, hp.to_string())
    } else {
        let decoded = decode_base64_flexible(main_no_q).ok_or_else(|| anyhow!("Bad ss base64"))?;
        let (userinfo, hp) = decoded
            .rsplit_once('@')
            .ok_or_else(|| anyhow!("Missing @ in ss"))?;
        (userinfo.to_string(), hp.to_string())
    };

    let (address, port_str) = split_host_port(&host_port)?;
    let port: u16 = port_str.trim().parse().unwrap_or(8388);

    let mut n = empty_node(subscription_id, "shadowsocks", uri);
    n.name = frag
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}:{}", address, port));
    n.address = address;
    n.port = port;
    n.credential = cred;
    Ok(n)
}

fn split_host_port(hp: &str) -> Result<(String, String)> {
    let trimmed = hp.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("Invalid IPv6 host:port"))?;
        Ok((host.to_string(), port.to_string()))
    } else {
        let (host, port) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("Missing port in host:port"))?;
        Ok((host.to_string(), port.to_string()))
    }
}

fn parse_wireguard(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let normalized = if uri.to_ascii_lowercase().starts_with("wg://") {
        format!("wireguard://{}", &uri[5..])
    } else {
        uri.to_string()
    };
    let parsed = Url::parse(&normalized)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in WireGuard URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(51820);
    let private_key = percent_decode(parsed.username());
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("WG {}:{}", address, port));

    let mut n = empty_node(subscription_id, "wireguard", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.network = "udp".into();
    n.security = "wireguard".into();
    n.credential = private_key;
    n.public_key = non_empty(params.get("publickey"));
    n.wg_preshared_key =
        non_empty(params.get("presharedkey")).or_else(|| non_empty(params.get("psk")));
    n.wg_address = non_empty(params.get("address"));
    n.wg_mtu = params.get("mtu").and_then(|m| m.parse().ok());
    if let Some(res) = params.get("reserved") {
        n.wg_reserved = parse_reserved_bytes(res);
    }
    Ok(n)
}

fn looks_like_wireguard_conf(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("[interface]") && lower.contains("[peer]")
}

fn parse_wireguard_conf(
    text: &str,
    subscription_id: &str,
    fallback_name: Option<&str>,
) -> Result<ServerNode> {
    let mut section = "";
    let mut private_key = String::new();
    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut wg_address: Option<String> = None;
    let mut wg_mtu: Option<u32> = None;
    let mut wg_reserved: Option<Vec<u8>> = None;
    let mut endpoint: Option<String> = None;
    let mut comment_name: Option<String> = None;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(comment) = line.strip_prefix('#') {
            if comment_name.is_none() {
                let c = comment.trim();
                if let Some((_, val)) = c.split_once(':') {
                    if c.to_ascii_lowercase().starts_with("name") {
                        let v = val.trim();
                        if !v.is_empty() {
                            comment_name = Some(v.to_string());
                        }
                    }
                }
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = if line.eq_ignore_ascii_case("[interface]") {
                "interface"
            } else if line.eq_ignore_ascii_case("[peer]") {
                "peer"
            } else {
                ""
            };
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.split('#').next().unwrap_or(v).trim();
            if val.is_empty() {
                continue;
            }
            match (section, key.as_str()) {
                ("interface", "privatekey") => private_key = val.to_string(),
                ("interface", "address") => wg_address = Some(val.to_string()),
                ("interface", "mtu") => wg_mtu = val.parse().ok(),
                ("interface", "reserved") | ("peer", "reserved") => {
                    wg_reserved = parse_reserved_bytes(val);
                }
                ("peer", "publickey") => public_key = Some(val.to_string()),
                ("peer", "presharedkey") => preshared_key = Some(val.to_string()),
                ("peer", "endpoint") => endpoint = Some(val.to_string()),
                _ => {}
            }
        }
    }

    let ep = endpoint.ok_or_else(|| anyhow!("Missing Endpoint in WireGuard config"))?;
    let (address, port_str) = split_host_port(&ep)?;
    let port: u16 = port_str.parse().unwrap_or(51820);

    let mut n = empty_node(subscription_id, "wireguard", "");
    n.name = comment_name
        .or_else(|| fallback_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| format!("WG {}:{}", address, port));
    n.address = address;
    n.port = port;
    n.network = "udp".into();
    n.security = "wireguard".into();
    n.credential = private_key;
    n.public_key = public_key;
    n.wg_preshared_key = preshared_key;
    n.wg_address = wg_address;
    n.wg_mtu = wg_mtu;
    n.wg_reserved = wg_reserved;
    n.raw_uri = build_share_uri(&n);
    Ok(n)
}

fn parse_hysteria2(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let normalized = if uri.to_ascii_lowercase().starts_with("hy2://") {
        format!("hysteria2://{}", &uri[6..])
    } else {
        uri.to_string()
    };
    let parsed = Url::parse(&normalized)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in Hysteria2 URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let auth = match parsed.password() {
        Some(p) => format!("{}:{}", percent_decode(parsed.username()), percent_decode(p)),
        None => percent_decode(parsed.username()),
    };
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Hy2 {}:{}", address, port));

    let mut n = empty_node(subscription_id, "hysteria2", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.network = "hysteria".into();
    n.security = "tls".into();
    n.credential = auth;
    n.sni = non_empty(params.get("sni"));
    n.alpn = non_empty(params.get("alpn"));
    n.allow_insecure = flag_true(&params, &["insecure", "allowinsecure"]);
    Ok(n)
}

fn parse_socks(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let normalized = if uri.to_ascii_lowercase().starts_with("socks5://") {
        format!("socks://{}", &uri[9..])
    } else {
        uri.to_string()
    };
    let parsed = Url::parse(&normalized)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in SOCKS URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(1080);

    let credential = if let Some(p) = parsed.password() {
        format!("{}:{}", percent_decode(parsed.username()), percent_decode(p))
    } else if !parsed.username().is_empty() {
        let raw_user = percent_decode(parsed.username());
        if raw_user.contains(':') {
            raw_user
        } else {
            decode_base64_flexible(&raw_user).unwrap_or(raw_user)
        }
    } else {
        String::new()
    };

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SOCKS5 {}:{}", address, port));

    let mut n = empty_node(subscription_id, "socks", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.network = "tcp".into();
    n.security = "none".into();
    n.credential = credential;
    Ok(n)
}

fn parse_http_proxy(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let normalized = if uri.to_ascii_lowercase().starts_with("http-proxy://") {
        format!("http://{}", &uri[13..])
    } else {
        uri.to_string()
    };
    let parsed = Url::parse(&normalized)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in HTTP proxy URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(8080);
    let credential = match parsed.password() {
        Some(p) => format!("{}:{}", percent_decode(parsed.username()), percent_decode(p)),
        None => percent_decode(parsed.username()),
    };

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("HTTP {}:{}", address, port));

    let mut n = empty_node(subscription_id, "http", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.network = "tcp".into();
    n.security = "none".into();
    n.credential = credential;
    Ok(n)
}

fn parse_tuic(uri: &str, subscription_id: &str) -> Result<ServerNode> {
    let parsed = Url::parse(uri)?;
    let address = parsed
        .host_str()
        .ok_or_else(|| anyhow!("Missing host in TUIC URI"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = parsed.port().unwrap_or(443);
    let cred = match parsed.password() {
        Some(p) => format!("{}:{}", percent_decode(parsed.username()), percent_decode(p)),
        None => percent_decode(parsed.username()),
    };
    let params: HashMap<String, String> = parsed
        .query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect();

    let name = parsed
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("TUIC {}:{}", address, port));

    let mut n = empty_node(subscription_id, "tuic", uri);
    n.name = name;
    n.address = address;
    n.port = port;
    n.network = "quic".into();
    n.security = "tls".into();
    n.credential = cred;
    n.sni = non_empty(params.get("sni"));
    n.alpn = non_empty(params.get("alpn"));
    n.allow_insecure = flag_true(&params, &["allow_insecure", "allowinsecure", "insecure"]);
    Ok(n)
}

// ---------------------------------------------------------------------------
// JSON Config Parsers (Xray / V2Ray full config, single outbound, Sing-box)
// ---------------------------------------------------------------------------

fn is_utility_protocol(proto: &str) -> bool {
    matches!(
        proto.to_ascii_lowercase().as_str(),
        "freedom" | "blackhole" | "dns" | "loopback" | "direct" | "block" | "selector" | "urltest"
    )
}

fn parse_json_value(
    val: &Value,
    subscription_id: &str,
    fallback_name: Option<&str>,
) -> Vec<ServerNode> {
    match val {
        Value::Array(items) => {
            let mut out = Vec::new();
            for (idx, item) in items.iter().enumerate() {
                let item_name = fallback_name.map(|n| {
                    if items.len() > 1 {
                        format!("{n} #{}", idx + 1)
                    } else {
                        n.to_string()
                    }
                });
                out.extend(parse_json_value(item, subscription_id, item_name.as_deref()));
            }
            out
        }
        Value::Object(map) => {
            let doc_remark = map
                .get("remarks")
                .or_else(|| map.get("name"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| fallback_name.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));

            // Full config object with "outbounds": [...] (Xray / V2Ray OR Sing-box)
            if let Some(outbounds) = map.get("outbounds").and_then(|v| v.as_array()) {
                return parse_outbounds_array(outbounds, subscription_id, doc_remark.as_deref(), val);
            }

            // Single Xray outbound object (`protocol` field)
            if map.get("protocol").and_then(|v| v.as_str()).is_some() {
                if let Some(node) =
                    parse_xray_outbound(val, subscription_id, doc_remark.as_deref(), &[], None)
                {
                    return vec![node];
                }
            }

            // Single Sing-box outbound object (`type` + `server`)
            if map.get("type").and_then(|v| v.as_str()).is_some()
                && map.get("server").and_then(|v| v.as_str()).is_some()
            {
                if let Some(node) =
                    parse_singbox_outbound(val, subscription_id, doc_remark.as_deref())
                {
                    return vec![node];
                }
            }

            Vec::new()
        }
        _ => Vec::new(),
    }
}

fn collect_dialer_chain(outbound: &Value, all_outbounds: &[Value]) -> Vec<Value> {
    let mut extras = Vec::new();
    let mut visited = HashSet::new();
    let mut cursor = outbound
        .get("streamSettings")
        .and_then(|s| s.get("sockopt"))
        .and_then(|s| s.get("dialerProxy"))
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    while let Some(tag) = cursor {
        if !visited.insert(tag.clone()) {
            break;
        }
        if let Some(target) = all_outbounds
            .iter()
            .find(|o| o.get("tag").and_then(|t| t.as_str()) == Some(tag.as_str()))
        {
            extras.push(target.clone());
            cursor = target
                .get("streamSettings")
                .and_then(|s| s.get("sockopt"))
                .and_then(|s| s.get("dialerProxy"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
        } else {
            break;
        }
    }
    extras
}

fn parse_outbounds_array(
    outbounds: &[Value],
    subscription_id: &str,
    doc_remark: Option<&str>,
    full_doc: &Value,
) -> Vec<ServerNode> {
    // Detect whether this is Sing-box (`type` field) vs Xray (`protocol` field)
    let is_singbox = outbounds
        .iter()
        .any(|o| o.get("type").and_then(|v| v.as_str()).is_some() && o.get("protocol").is_none());

    if is_singbox {
        let mut nodes = Vec::new();
        for ob in outbounds {
            let ty = ob.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if is_utility_protocol(ty) {
                continue;
            }
            if let Some(node) = parse_singbox_outbound(ob, subscription_id, doc_remark) {
                nodes.push(node);
            }
        }
        return nodes;
    }

    // Collect tags referenced as `dialerProxy` so chained intermediate outbounds aren't duplicated as standalone nodes
    let mut dialer_tags: HashSet<String> = HashSet::new();
    for ob in outbounds {
        if let Some(dp) = ob
            .get("streamSettings")
            .and_then(|s| s.get("sockopt"))
            .and_then(|s| s.get("dialerProxy"))
            .and_then(|v| v.as_str())
        {
            dialer_tags.insert(dp.to_string());
        }
    }

    let mut proxy_candidates: Vec<&Value> = Vec::new();
    for ob in outbounds {
        let proto = ob.get("protocol").and_then(|v| v.as_str()).unwrap_or("");
        if is_utility_protocol(proto) {
            continue;
        }
        let tag = ob.get("tag").and_then(|v| v.as_str()).unwrap_or("");
        if !tag.is_empty() && dialer_tags.contains(tag) {
            continue;
        }
        proxy_candidates.push(ob);
    }

    let multi = proxy_candidates.len() > 1;
    let pretty_full = if !multi {
        serde_json::to_string_pretty(full_doc).ok()
    } else {
        None
    };

    let mut nodes = Vec::new();
    for ob in proxy_candidates {
        let extras = collect_dialer_chain(ob, outbounds);
        let name_hint = if !multi { doc_remark } else { None };
        if let Some(node) = parse_xray_outbound(
            ob,
            subscription_id,
            name_hint,
            &extras,
            pretty_full.as_deref(),
        ) {
            nodes.push(node);
        }
    }
    nodes
}

fn parse_xray_outbound(
    ob: &Value,
    subscription_id: &str,
    name_hint: Option<&str>,
    extras: &[Value],
    raw_copy_override: Option<&str>,
) -> Option<ServerNode> {
    let raw_proto = ob.get("protocol")?.as_str()?.trim().to_ascii_lowercase();
    if is_utility_protocol(&raw_proto) {
        return None;
    }

    let settings = ob.get("settings").unwrap_or(&Value::Null);
    let stream = ob.get("streamSettings").unwrap_or(&Value::Null);

    let (protocol, address, port, credential) = match raw_proto.as_str() {
        "vless" | "vmess" => {
            let vnext = settings.get("vnext")?.as_array()?.first()?;
            let addr = vnext.get("address")?.as_str()?.trim().to_string();
            let port = vnext.get("port")?.as_u64()? as u16;
            let cred = vnext
                .get("users")
                .and_then(|u| u.as_array())
                .and_then(|a| a.first())
                .and_then(|u| u.get("id"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            (raw_proto.clone(), addr, port, cred)
        }
        "trojan" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let addr = srv.get("address")?.as_str()?.trim().to_string();
            let port = srv.get("port")?.as_u64()? as u16;
            let cred = srv
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            ("trojan".to_string(), addr, port, cred)
        }
        "shadowsocks" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let addr = srv.get("address")?.as_str()?.trim().to_string();
            let port = srv.get("port")?.as_u64()? as u16;
            let method = srv
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("aes-256-gcm");
            let pass = srv.get("password").and_then(|v| v.as_str()).unwrap_or("");
            (
                "shadowsocks".to_string(),
                addr,
                port,
                format!("{method}:{pass}"),
            )
        }
        "wireguard" => {
            let peer = settings.get("peers")?.as_array()?.first()?;
            let ep = peer.get("endpoint")?.as_str()?;
            let (addr, p_str) = split_host_port(ep).ok()?;
            let port = p_str.parse().unwrap_or(51820);
            let secret = settings
                .get("secretKey")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            ("wireguard".to_string(), addr, port, secret)
        }
        "hysteria" | "hysteria2" => {
            let addr = settings.get("address")?.as_str()?.trim().to_string();
            let port = settings.get("port")?.as_u64().unwrap_or(443) as u16;
            let auth = stream
                .get("hysteriaSettings")
                .and_then(|h| h.get("auth"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            ("hysteria2".to_string(), addr, port, auth)
        }
        "socks" | "http" => {
            let srv = settings.get("servers")?.as_array()?.first()?;
            let addr = srv.get("address")?.as_str()?.trim().to_string();
            let port = srv.get("port")?.as_u64()? as u16;
            let cred = srv
                .get("users")
                .and_then(|u| u.as_array())
                .and_then(|a| a.first())
                .map(|u| {
                    let user = u.get("user").and_then(|v| v.as_str()).unwrap_or("");
                    let pass = u.get("pass").and_then(|v| v.as_str()).unwrap_or("");
                    if pass.is_empty() {
                        user.to_string()
                    } else {
                        format!("{user}:{pass}")
                    }
                })
                .unwrap_or_default();
            (raw_proto.clone(), addr, port, cred)
        }
        _ => return None,
    };

    if address.is_empty() {
        return None;
    }

    let tag_name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("proxy"));

    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| tag_name.map(ToOwned::to_owned))
        .unwrap_or_else(|| format!("{} {}:{}", protocol.to_uppercase(), address, port));

    let raw_copy = raw_copy_override
        .map(ToOwned::to_owned)
        .or_else(|| serde_json::to_string_pretty(ob).ok())
        .unwrap_or_default();

    let mut n = empty_node(subscription_id, &protocol, &raw_copy);
    n.name = name;
    n.address = address;
    n.port = port;
    n.credential = credential;
    n.network = stream
        .get("network")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if protocol == "wireguard" {
            "udp"
        } else if protocol == "hysteria2" {
            "hysteria"
        } else {
            "raw"
        })
        .to_string();
    n.security = stream
        .get("security")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if protocol == "wireguard" {
            "wireguard"
        } else {
            "none"
        })
        .to_string();

    if let Some(tls) = stream.get("tlsSettings").or_else(|| stream.get("realitySettings")) {
        n.sni = json_str(tls, "serverName");
        n.fingerprint = json_str(tls, "fingerprint");
        n.public_key = json_str(tls, "publicKey");
        n.short_id = json_str(tls, "shortId");
        n.spx = json_str(tls, "spiderX");
        n.allow_insecure = json_bool(tls, &["allowInsecure"]);
    }

    // Preserve exact Xray outbound JSON + any dialerProxy companion outbounds
    n.raw_outbound_json = Some(ob.clone());
    if !extras.is_empty() {
        n.extra_outbounds_json = Some(extras.to_vec());
    }
    Some(n)
}

fn parse_singbox_outbound(
    ob: &Value,
    subscription_id: &str,
    name_hint: Option<&str>,
) -> Option<ServerNode> {
    let sb_type = ob.get("type")?.as_str()?.trim().to_ascii_lowercase();
    let address = ob.get("server")?.as_str()?.trim().to_string();
    let port = ob.get("server_port")?.as_u64()? as u16;
    if address.is_empty() {
        return None;
    }

    let protocol = match sb_type.as_str() {
        "vless" => "vless",
        "vmess" => "vmess",
        "trojan" => "trojan",
        "shadowsocks" => "shadowsocks",
        "wireguard" => "wireguard",
        "hysteria2" => "hysteria2",
        "socks" => "socks",
        "http" => "http",
        "tuic" => "tuic",
        _ => return None,
    };

    let tag_name = ob
        .get("tag")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("proxy"));

    let name = name_hint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| tag_name.map(ToOwned::to_owned))
        .unwrap_or_else(|| format!("{} {}:{}", protocol.to_uppercase(), address, port));

    let mut n = empty_node(subscription_id, protocol, "");
    n.name = name;
    n.address = address;
    n.port = port;

    match protocol {
        "vless" | "vmess" => {
            n.credential = json_str(ob, "uuid").unwrap_or_default();
            n.flow = json_str(ob, "flow");
            n.encryption = json_str(ob, "security");
        }
        "trojan" | "hysteria2" => {
            n.credential = json_str(ob, "password").unwrap_or_default();
        }
        "shadowsocks" => {
            let method = json_str(ob, "method").unwrap_or_else(|| "aes-256-gcm".into());
            let pass = json_str(ob, "password").unwrap_or_default();
            n.credential = format!("{method}:{pass}");
        }
        "wireguard" => {
            n.network = "udp".into();
            n.security = "wireguard".into();
            n.credential = json_str(ob, "private_key").unwrap_or_default();
            n.public_key = json_str(ob, "peer_public_key");
            n.wg_preshared_key = json_str(ob, "pre_shared_key");
            n.wg_mtu = ob.get("mtu").and_then(|v| v.as_u64()).map(|m| m as u32);
            if let Some(addrs) = ob.get("local_address").and_then(|v| v.as_array()) {
                let joined: Vec<&str> = addrs.iter().filter_map(|x| x.as_str()).collect();
                if !joined.is_empty() {
                    n.wg_address = Some(joined.join(","));
                }
            }
            if let Some(res) = ob.get("reserved") {
                if let Some(arr) = res.as_array() {
                    let bytes: Vec<u8> = arr
                        .iter()
                        .filter_map(|x| x.as_u64().map(|b| b as u8))
                        .collect();
                    if !bytes.is_empty() {
                        n.wg_reserved = Some(bytes);
                    }
                } else if let Some(s) = res.as_str() {
                    n.wg_reserved = parse_reserved_bytes(s);
                }
            }
        }
        "socks" | "http" => {
            let user = json_str(ob, "username").unwrap_or_default();
            let pass = json_str(ob, "password").unwrap_or_default();
            n.credential = if !pass.is_empty() {
                format!("{user}:{pass}")
            } else {
                user
            };
        }
        "tuic" => {
            let uuid = json_str(ob, "uuid").unwrap_or_default();
            let pass = json_str(ob, "password").unwrap_or_default();
            n.credential = if !pass.is_empty() {
                format!("{uuid}:{pass}")
            } else {
                uuid
            };
        }
        _ => {}
    }

    // Sing-box TLS / Reality block
    if let Some(tls) = ob.get("tls").and_then(|v| v.as_object()) {
        let enabled = tls
            .get("enabled")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if enabled {
            n.security = "tls".into();
            n.sni = tls
                .get("server_name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            n.allow_insecure = tls
                .get("insecure")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if let Some(alpn_arr) = tls.get("alpn").and_then(|v| v.as_array()) {
                let joined: Vec<&str> = alpn_arr.iter().filter_map(|x| x.as_str()).collect();
                if !joined.is_empty() {
                    n.alpn = Some(joined.join(","));
                }
            }
            if let Some(utls) = tls.get("utls") {
                n.fingerprint = json_str(utls, "fingerprint");
            }
            if let Some(reality) = tls.get("reality") {
                if reality
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    n.security = "reality".into();
                    n.public_key = json_str(reality, "public_key");
                    n.short_id = json_str(reality, "short_id");
                }
            }
        }
    }

    // Sing-box transport block
    if let Some(tr) = ob.get("transport") {
        if let Some(tr_type) = json_str(tr, "type") {
            n.network = tr_type.to_ascii_lowercase();
            n.ws_path = json_str(tr, "path");
            n.ws_host = json_str(tr, "host").or_else(|| {
                tr.get("headers")
                    .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned)
            });
            n.grpc_service = json_str(tr, "service_name");
        }
    }

    n.raw_uri = build_share_uri(&n);
    Some(n)
}

// ---------------------------------------------------------------------------
// Share URI Serializer (for manually created / edited configs)
// ---------------------------------------------------------------------------

pub fn build_share_uri(server: &ServerNode) -> String {
    if let Some(raw_ob) = &server.raw_outbound_json {
        return serde_json::to_string_pretty(raw_ob).unwrap_or_else(|_| server.raw_uri.clone());
    }

    let host_fmt = if server.address.contains(':') && !server.address.starts_with('[') {
        format!("[{}]", server.address)
    } else {
        server.address.clone()
    };
    let frag = percent_encode_component(&server.name);

    match server.protocol.to_ascii_lowercase().as_str() {
        "vless" => {
            let mut q: Vec<String> = Vec::new();
            q.push(format!("type={}", percent_encode_component(&server.network)));
            q.push(format!(
                "security={}",
                percent_encode_component(&server.security)
            ));
            let enc = server.encryption.as_deref().unwrap_or("none");
            q.push(format!("encryption={}", percent_encode_component(enc)));
            push_common_query_fields(&mut q, server);
            if let Some(flow) = &server.flow {
                if !flow.is_empty() {
                    q.push(format!("flow={}", percent_encode_component(flow)));
                }
            }
            format!(
                "vless://{}@{}:{}?{}#{}",
                percent_encode_component(&server.credential),
                host_fmt,
                server.port,
                q.join("&"),
                frag
            )
        }
        "trojan" => {
            let mut q: Vec<String> = Vec::new();
            q.push(format!("type={}", percent_encode_component(&server.network)));
            q.push(format!(
                "security={}",
                percent_encode_component(&server.security)
            ));
            push_common_query_fields(&mut q, server);
            format!(
                "trojan://{}@{}:{}?{}#{}",
                percent_encode_component(&server.credential),
                host_fmt,
                server.port,
                q.join("&"),
                frag
            )
        }
        "vmess" => {
            let path = if server.network.eq_ignore_ascii_case("grpc") {
                server.grpc_service.clone().unwrap_or_default()
            } else if server.network.eq_ignore_ascii_case("kcp") {
                server.kcp_seed.clone().unwrap_or_default()
            } else {
                server.ws_path.clone().unwrap_or_default()
            };
            let vmess_obj = json!({
                "v": "2",
                "ps": server.name,
                "add": server.address,
                "port": server.port,
                "id": server.credential,
                "aid": 0,
                "scy": server.encryption.as_deref().unwrap_or("auto"),
                "net": server.network,
                "type": server.header_type.as_deref().unwrap_or(if server.grpc_multi_mode { "multi" } else { "none" }),
                "host": server.ws_host.as_deref().unwrap_or(""),
                "path": path,
                "tls": if server.security.eq_ignore_ascii_case("none") { "" } else { server.security.as_str() },
                "sni": server.sni.as_deref().unwrap_or(""),
                "alpn": server.alpn.as_deref().unwrap_or(""),
                "fp": server.fingerprint.as_deref().unwrap_or(""),
                "allowInsecure": server.allow_insecure
            });
            let b64 = STANDARD.encode(vmess_obj.to_string().as_bytes());
            format!("vmess://{b64}")
        }
        "shadowsocks" => {
            let userinfo = STANDARD_NO_PAD.encode(server.credential.as_bytes());
            format!("ss://{}@{}:{}#{}", userinfo, host_fmt, server.port, frag)
        }
        "wireguard" | "wg" => {
            let mut q: Vec<String> = Vec::new();
            if let Some(pk) = &server.public_key {
                if !pk.is_empty() {
                    q.push(format!("publickey={}", percent_encode_component(pk)));
                }
            }
            if let Some(psk) = &server.wg_preshared_key {
                if !psk.is_empty() {
                    q.push(format!("presharedkey={}", percent_encode_component(psk)));
                }
            }
            if let Some(addr) = &server.wg_address {
                if !addr.is_empty() {
                    q.push(format!("address={}", percent_encode_component(addr)));
                }
            }
            if let Some(mtu) = server.wg_mtu {
                q.push(format!("mtu={mtu}"));
            }
            if let Some(res) = &server.wg_reserved {
                if !res.is_empty() {
                    let csv: Vec<String> = res.iter().map(|b| b.to_string()).collect();
                    q.push(format!("reserved={}", csv.join(",")));
                }
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            format!(
                "wireguard://{}@{}:{}{}#{}",
                percent_encode_component(&server.credential),
                host_fmt,
                server.port,
                qs,
                frag
            )
        }
        "hysteria2" | "hy2" => {
            let mut q: Vec<String> = Vec::new();
            if let Some(sni) = &server.sni {
                if !sni.is_empty() {
                    q.push(format!("sni={}", percent_encode_component(sni)));
                }
            }
            if let Some(alpn) = &server.alpn {
                if !alpn.is_empty() {
                    q.push(format!("alpn={}", percent_encode_component(alpn)));
                }
            }
            if server.allow_insecure {
                q.push("insecure=1".to_string());
            }
            let qs = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", q.join("&"))
            };
            format!(
                "hysteria2://{}@{}:{}{}#{}",
                percent_encode_component(&server.credential),
                host_fmt,
                server.port,
                qs,
                frag
            )
        }
        "socks" => {
            if server.credential.is_empty() {
                format!("socks://{}:{}#{}", host_fmt, server.port, frag)
            } else {
                let userinfo = STANDARD_NO_PAD.encode(server.credential.as_bytes());
                format!("socks://{}@{}:{}#{}", userinfo, host_fmt, server.port, frag)
            }
        }
        "http" => {
            if server.credential.is_empty() {
                format!("http-proxy://{}:{}#{}", host_fmt, server.port, frag)
            } else {
                format!(
                    "http-proxy://{}@{}:{}#{}",
                    server.credential, host_fmt, server.port, frag
                )
            }
        }
        _ => server.raw_uri.clone(),
    }
}

fn push_common_query_fields(q: &mut Vec<String>, server: &ServerNode) {
    if let Some(sni) = &server.sni {
        if !sni.is_empty() {
            q.push(format!("sni={}", percent_encode_component(sni)));
        }
    }
    if let Some(fp) = &server.fingerprint {
        if !fp.is_empty() {
            q.push(format!("fp={}", percent_encode_component(fp)));
        }
    }
    if let Some(pbk) = &server.public_key {
        if !pbk.is_empty() {
            q.push(format!("pbk={}", percent_encode_component(pbk)));
        }
    }
    if let Some(sid) = &server.short_id {
        if !sid.is_empty() {
            q.push(format!("sid={}", percent_encode_component(sid)));
        }
    }
    if let Some(spx) = &server.spx {
        if !spx.is_empty() {
            q.push(format!("spx={}", percent_encode_component(spx)));
        }
    }
    if let Some(path) = &server.ws_path {
        if !path.is_empty() {
            q.push(format!("path={}", percent_encode_component(path)));
        }
    }
    if let Some(host) = &server.ws_host {
        if !host.is_empty() {
            q.push(format!("host={}", percent_encode_component(host)));
        }
    }
    if let Some(svc) = &server.grpc_service {
        if !svc.is_empty() {
            q.push(format!("serviceName={}", percent_encode_component(svc)));
        }
    }
    if let Some(auth) = &server.grpc_authority {
        if !auth.is_empty() {
            q.push(format!("authority={}", percent_encode_component(auth)));
        }
    }
    if server.network.eq_ignore_ascii_case("grpc") && server.grpc_multi_mode {
        q.push("mode=multi".to_string());
    } else if let Some(mode) = &server.xhttp_mode {
        if !mode.is_empty() {
            q.push(format!("mode={}", percent_encode_component(mode)));
        }
    }
    if let Some(ht) = &server.header_type {
        if !ht.is_empty() {
            q.push(format!("headerType={}", percent_encode_component(ht)));
        }
    }
    if let Some(seed) = &server.kcp_seed {
        if !seed.is_empty() {
            q.push(format!("seed={}", percent_encode_component(seed)));
        }
    }
    if let Some(alpn) = &server.alpn {
        if !alpn.is_empty() {
            q.push(format!("alpn={}", percent_encode_component(alpn)));
        }
    }
    if server.allow_insecure {
        q.push("allowInsecure=1".to_string());
    }
}

// ---------------------------------------------------------------------------
// Xray Outbound & Config Generation
// ---------------------------------------------------------------------------

pub fn build_outbound_json(server: &ServerNode, tag: &str) -> Result<Value> {
    // Full fidelity passthrough for imported raw Xray/V2Ray JSON outbounds
    if let Some(raw_ob) = &server.raw_outbound_json {
        let mut cloned = raw_ob.clone();
        if let Some(obj) = cloned.as_object_mut() {
            obj.insert("tag".to_string(), json!(tag));
            return Ok(cloned);
        }
    }

    let raw_net = server.network.to_ascii_lowercase();
    let net = match raw_net.as_str() {
        "" | "tcp" | "raw" => "raw",
        "splithttp" => "xhttp",
        "h2" | "http" => "http",
        other => other,
    };

    let mut stream_settings = json!({
        "network": net,
        "security": if server.security.is_empty() { "none" } else { server.security.as_str() }
    });

    if server.security.eq_ignore_ascii_case("reality") {
        let mut reality = json!({
            "show": false,
            "fingerprint": server.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
            "serverName": server.sni.clone().unwrap_or_else(|| server.address.clone()),
            "publicKey": server.public_key.clone().unwrap_or_default(),
            "shortId": server.short_id.clone().unwrap_or_default(),
        });
        if let Some(spx) = &server.spx {
            if !spx.is_empty() {
                reality["spiderX"] = json!(spx);
            }
        }
        stream_settings["realitySettings"] = reality;
    } else if server.security.eq_ignore_ascii_case("tls") {
        let mut tls = json!({
            "serverName": server.sni.clone().unwrap_or_else(|| server.address.clone()),
            "fingerprint": server.fingerprint.clone().unwrap_or_else(|| "chrome".into()),
            "allowInsecure": server.allow_insecure
        });
        if let Some(alpn) = &server.alpn {
            let items: Vec<&str> = alpn
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if !items.is_empty() {
                tls["alpn"] = json!(items);
            }
        }
        stream_settings["tlsSettings"] = tls;
    }

    match net {
        "raw" => {
            if server
                .header_type
                .as_deref()
                .map(|h| h.eq_ignore_ascii_case("http"))
                .unwrap_or(false)
            {
                let paths: Vec<&str> = server
                    .ws_path
                    .as_deref()
                    .unwrap_or("/")
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                let mut headers = json!({});
                if let Some(host) = &server.ws_host {
                    let hosts: Vec<&str> = host
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    if !hosts.is_empty() {
                        headers["Host"] = json!(hosts);
                    }
                }
                stream_settings["rawSettings"] = json!({
                    "header": {
                        "type": "http",
                        "request": {
                            "path": if paths.is_empty() { vec!["/"] } else { paths },
                            "headers": headers
                        }
                    }
                });
            }
        }
        "ws" => {
            let mut ws = json!({
                "path": server.ws_path.clone().unwrap_or_else(|| "/".into())
            });
            if let Some(host) = &server.ws_host {
                if !host.is_empty() {
                    ws["host"] = json!(host);
                }
            }
            stream_settings["wsSettings"] = ws;
        }
        "grpc" => {
            let mut grpc = json!({
                "serviceName": server.grpc_service.clone().unwrap_or_default()
            });
            if server.grpc_multi_mode {
                grpc["multiMode"] = json!(true);
            }
            if let Some(auth) = &server.grpc_authority {
                if !auth.is_empty() {
                    grpc["authority"] = json!(auth);
                }
            }
            stream_settings["grpcSettings"] = grpc;
        }
        "xhttp" => {
            let mut xh = json!({
                "path": server.ws_path.clone().unwrap_or_else(|| "/".into()),
                "mode": server.xhttp_mode.clone().unwrap_or_else(|| "auto".into())
            });
            if let Some(host) = &server.ws_host {
                if !host.is_empty() {
                    xh["host"] = json!(host);
                }
            }
            if let Some(extra) = &server.xhttp_extra {
                xh["extra"] = extra.clone();
            }
            stream_settings["xhttpSettings"] = xh;
        }
        "httpupgrade" => {
            let mut hu = json!({
                "path": server.ws_path.clone().unwrap_or_else(|| "/".into())
            });
            if let Some(host) = &server.ws_host {
                if !host.is_empty() {
                    hu["host"] = json!(host);
                }
            }
            stream_settings["httpupgradeSettings"] = hu;
        }
        "http" => {
            let mut h2 = json!({
                "path": server.ws_path.clone().unwrap_or_else(|| "/".into())
            });
            if let Some(host) = &server.ws_host {
                let hosts: Vec<&str> = host
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !hosts.is_empty() {
                    h2["host"] = json!(hosts);
                }
            }
            stream_settings["httpSettings"] = h2;
        }
        "kcp" => {
            let mut kcp = json!({
                "header": {
                    "type": server.header_type.clone().unwrap_or_else(|| "none".into())
                }
            });
            if let Some(seed) = &server.kcp_seed {
                if !seed.is_empty() {
                    kcp["seed"] = json!(seed);
                }
            }
            stream_settings["kcpSettings"] = kcp;
        }
        _ => {}
    }

    match server.protocol.to_ascii_lowercase().as_str() {
        "vless" => {
            let mut user = json!({
                "id": server.credential,
                "encryption": server.encryption.as_deref().filter(|s| !s.is_empty()).unwrap_or("none")
            });
            if let Some(flow) = &server.flow {
                if !flow.is_empty() {
                    user["flow"] = json!(flow);
                }
            }
            Ok(json!({
                "tag": tag,
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": server.address,
                        "port": server.port,
                        "users": [user]
                    }]
                },
                "streamSettings": stream_settings
            }))
        }
        "vmess" => Ok(json!({
            "tag": tag,
            "protocol": "vmess",
            "settings": {
                "vnext": [{
                    "address": server.address,
                    "port": server.port,
                    "users": [{
                        "id": server.credential,
                        "security": server.encryption.as_deref().filter(|s| !s.is_empty()).unwrap_or("auto")
                    }]
                }]
            },
            "streamSettings": stream_settings
        })),
        "trojan" => Ok(json!({
            "tag": tag,
            "protocol": "trojan",
            "settings": {
                "servers": [{
                    "address": server.address,
                    "port": server.port,
                    "password": server.credential
                }]
            },
            "streamSettings": stream_settings
        })),
        "wireguard" | "wg" => {
            let addr_list: Vec<String> = server
                .wg_address
                .as_deref()
                .unwrap_or("10.0.0.2/32")
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let mut peer = json!({
                "publicKey": server.public_key.clone().unwrap_or_default(),
                "endpoint": format!("{}:{}", server.address, server.port)
            });
            if let Some(psk) = &server.wg_preshared_key {
                if !psk.is_empty() {
                    peer["preSharedKey"] = json!(psk);
                }
            }
            let mut settings = json!({
                "secretKey": server.credential,
                "address": addr_list,
                "peers": [peer],
                "mtu": server.wg_mtu.unwrap_or(1420)
            });
            if let Some(res) = &server.wg_reserved {
                settings["reserved"] = json!(res);
            }
            Ok(json!({
                "tag": tag,
                "protocol": "wireguard",
                "settings": settings
            }))
        }
        "hysteria2" | "hy2" | "hysteria" => {
            let sni = server
                .sni
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| server.address.clone());
            let mut tls = json!({
                "serverName": sni,
                "allowInsecure": server.allow_insecure
            });
            if let Some(alpn) = &server.alpn {
                let items: Vec<&str> = alpn
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                if !items.is_empty() {
                    tls["alpn"] = json!(items);
                }
            }
            Ok(json!({
                "tag": tag,
                "protocol": "hysteria",
                "settings": {
                    "version": 2,
                    "address": server.address,
                    "port": server.port
                },
                "streamSettings": {
                    "network": "hysteria",
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": server.credential
                    },
                    "security": "tls",
                    "tlsSettings": tls
                }
            }))
        }
        "socks" => {
            let mut srv = json!({
                "address": server.address,
                "port": server.port
            });
            if !server.credential.is_empty() {
                let (user, pass) = server
                    .credential
                    .split_once(':')
                    .unwrap_or((&server.credential, ""));
                srv["users"] = json!([{
                    "user": user,
                    "pass": pass
                }]);
            }
            Ok(json!({
                "tag": tag,
                "protocol": "socks",
                "settings": {
                    "servers": [srv]
                }
            }))
        }
        "http" => {
            let mut srv = json!({
                "address": server.address,
                "port": server.port
            });
            if !server.credential.is_empty() {
                let (user, pass) = server
                    .credential
                    .split_once(':')
                    .unwrap_or((&server.credential, ""));
                srv["users"] = json!([{
                    "user": user,
                    "pass": pass
                }]);
            }
            Ok(json!({
                "tag": tag,
                "protocol": "http",
                "settings": {
                    "servers": [srv]
                }
            }))
        }
        "tuic" => Err(anyhow!(
            "TUIC node imported, but bundled Xray-core does not support native TUIC outbounds yet. Please select a VLESS, VMess, Trojan, SS, WireGuard, Hysteria2, SOCKS5, or HTTP node."
        )),
        _ => {
            let (method, password) = server
                .credential
                .split_once(':')
                .unwrap_or(("aes-256-gcm", &server.credential));
            Ok(json!({
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {
                    "servers": [{
                        "address": server.address,
                        "port": server.port,
                        "method": method,
                        "password": password
                    }]
                }
            }))
        }
    }
}

fn classify_custom_rules(entries: &[String]) -> (Vec<String>, Vec<String>) {
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    for raw in entries {
        let entry = raw.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let is_ip = entry.parse::<std::net::IpAddr>().is_ok()
            || entry
                .split_once('/')
                .map(|(ip, p)| ip.parse::<std::net::IpAddr>().is_ok() && p.parse::<u8>().is_ok())
                .unwrap_or(false)
            || entry.starts_with("geoip:");
        if is_ip {
            ips.push(entry.to_string());
        } else {
            domains.push(entry.to_string());
        }
    }
    (domains, ips)
}

pub fn generate_xray_config(server: &ServerNode, settings: &AppSettings) -> Result<Value> {
    let proxy_outbound = build_outbound_json(server, "proxy")?;
    let mut rules = Vec::new();

    if settings.block_quic {
        rules.push(json!({
            "type": "field",
            "network": "udp",
            "port": "443",
            "outboundTag": "block"
        }));
    }

    // Hidden always-proxy safety net inside Xray so Antigravity & Google never bypass VPN
    rules.push(json!({
        "type": "field",
        "domain": [
            "domain:google.com",
            "domain:googleapis.com",
            "domain:gstatic.com",
            "domain:googleusercontent.com",
            "domain:googlevideo.com",
            "domain:youtube.com",
            "domain:ytimg.com",
            "domain:gmail.com",
            "domain:g.co",
            "domain:ggpht.com",
            "domain:withgoogle.com",
            "domain:deepmind.com",
            "domain:deepmind.google",
            "domain:antigravity.google",
            "domain:antigravity.dev",
            "domain:gemini.google.com",
            "domain:aistudio.google.com",
            "domain:ai.google.dev",
            "domain:accounts.google.com",
            "domain:cloud.google.com",
            "domain:firebaseio.com",
            "domain:gvt1.com",
            "domain:gvt2.com"
        ],
        "outboundTag": "proxy"
    }));

    // Custom Force-Proxy rules (Settings -> Advanced)
    let (proxy_domains, proxy_ips) = classify_custom_rules(&settings.custom_proxy_rules);
    if !proxy_domains.is_empty() {
        rules.push(json!({ "type": "field", "domain": proxy_domains, "outboundTag": "proxy" }));
    }
    if !proxy_ips.is_empty() {
        rules.push(json!({ "type": "field", "ip": proxy_ips, "outboundTag": "proxy" }));
    }

    // Custom Force-Direct rules (Settings -> Advanced)
    let (direct_domains, direct_ips) = classify_custom_rules(&settings.custom_direct_rules);
    if !direct_domains.is_empty() {
        rules.push(json!({ "type": "field", "domain": direct_domains, "outboundTag": "direct" }));
    }
    if !direct_ips.is_empty() {
        rules.push(json!({ "type": "field", "ip": direct_ips, "outboundTag": "direct" }));
    }

    if settings.lan_bypass {
        rules.push(json!({
            "type": "field",
            "ip": [
                "127.0.0.0/8",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "::1/128",
                "fc00::/7",
                "fe80::/10"
            ],
            "outboundTag": "direct"
        }));
    }

    let mut outbounds = vec![
        proxy_outbound,
        json!({ "tag": "direct", "protocol": "freedom" }),
        json!({ "tag": "block", "protocol": "blackhole" }),
    ];

    if let Some(extras) = &server.extra_outbounds_json {
        let mut seen_tags: HashSet<String> = ["proxy", "direct", "block"]
            .into_iter()
            .map(String::from)
            .collect();
        for ex in extras {
            if let Some(t) = ex.get("tag").and_then(|v| v.as_str()) {
                if seen_tags.insert(t.to_string()) {
                    outbounds.push(ex.clone());
                }
            }
        }
    }

    Ok(json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "port": settings.socks_port,
                "protocol": "socks",
                "settings": { "auth": "noauth", "udp": true },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
            },
            {
                "tag": "http-in",
                "listen": "127.0.0.1",
                "port": settings.http_port,
                "protocol": "http",
                "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
            }
        ],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_and_xhttp() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?type=xhttp&security=reality&pbk=PUBKEY123&sid=abcd&sni=www.cloudflare.com&fp=chrome&mode=packet-up&path=%2Fmyxhttp&encryption=none#DE%20Reality";
        let nodes = parse_any_config_payload(uri, "sub1", None);
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.protocol, "vless");
        assert_eq!(n.name, "DE Reality");
        assert_eq!(n.network, "xhttp");
        assert_eq!(n.security, "reality");
        assert_eq!(n.xhttp_mode.as_deref(), Some("packet-up"));
        assert_eq!(n.ws_path.as_deref(), Some("/myxhttp"));
        let ob = build_outbound_json(n, "proxy").unwrap();
        assert_eq!(ob["streamSettings"]["network"], "xhttp");
        assert_eq!(ob["streamSettings"]["xhttpSettings"]["mode"], "packet-up");
    }

    #[test]
    fn parses_vmess_b64_and_url() {
        let b64_json = STANDARD.encode(
            r#"{"v":"2","ps":"VMess WS","add":"1.2.3.4","port":"8443","id":"abcd-1234","scy":"chacha20-poly1305","net":"ws","type":"none","host":"cdn.example.com","path":"/ws","tls":"tls","sni":"cdn.example.com"}"#,
        );
        let uri1 = format!("vmess://{b64_json}");
        let n1 = parse_share_uri(&uri1, "s").unwrap();
        assert_eq!(n1.protocol, "vmess");
        assert_eq!(n1.encryption.as_deref(), Some("chacha20-poly1305"));
        let ob1 = build_outbound_json(&n1, "proxy").unwrap();
        assert_eq!(ob1["settings"]["vnext"][0]["users"][0]["security"], "chacha20-poly1305");

        let uri2 = "vmess://abcd-1234@vmess.example.com:443?type=grpc&security=tls&serviceName=mygrpc&mode=multi#VMess%20URL";
        let n2 = parse_share_uri(uri2, "s").unwrap();
        assert_eq!(n2.name, "VMess URL");
        assert_eq!(n2.grpc_service.as_deref(), Some("mygrpc"));
        assert!(n2.grpc_multi_mode);
    }

    #[test]
    fn parses_ss_2022_and_socks() {
        let ss2022 = "ss://2022-blake3-aes-128-gcm:secretkey123=@ss.example.com:8388#SS2022";
        let n = parse_share_uri(ss2022, "s").unwrap();
        assert_eq!(n.protocol, "shadowsocks");
        assert_eq!(n.credential, "2022-blake3-aes-128-gcm:secretkey123=");

        let socks = "socks://dXNlcjpwYXNz@127.0.0.1:1080#MySocks";
        let ns = parse_share_uri(socks, "s").unwrap();
        assert_eq!(ns.protocol, "socks");
        assert_eq!(ns.credential, "user:pass");
        let ob = build_outbound_json(&ns, "proxy").unwrap();
        assert_eq!(ob["protocol"], "socks");
        assert_eq!(ob["settings"]["servers"][0]["users"][0]["user"], "user");
    }

    #[test]
    fn parses_xray_full_json_with_fragment_dialer_proxy() {
        let raw = r#"{
            "remarks": "Fragmented VLESS",
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "frag.example.com",
                            "port": 443,
                            "users": [{ "id": "uuid-1", "encryption": "none" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "ws",
                        "security": "tls",
                        "sockopt": { "dialerProxy": "fragment" }
                    }
                },
                {
                    "tag": "fragment",
                    "protocol": "freedom",
                    "settings": { "fragment": { "packets": "tlshello", "length": "10-20", "interval": "10-20" } }
                },
                { "tag": "direct", "protocol": "freedom" }
            ]
        }"#;
        let nodes = parse_any_config_payload(raw, "s", None);
        assert_eq!(nodes.len(), 1);
        let n = &nodes[0];
        assert_eq!(n.name, "Fragmented VLESS");
        assert_eq!(n.address, "frag.example.com");
        assert!(n.raw_outbound_json.is_some());
        assert_eq!(n.extra_outbounds_json.as_ref().unwrap().len(), 1);

        let full = generate_xray_config(n, &AppSettings::default()).unwrap();
        let outs = full["outbounds"].as_array().unwrap();
        assert!(outs.iter().any(|o| o["tag"] == "fragment"));
        assert_eq!(outs[0]["streamSettings"]["sockopt"]["dialerProxy"], "fragment");
    }

    #[test]
    fn parses_singbox_outbound_and_wireguard_conf() {
        let sb = r#"{
            "type": "vless",
            "tag": "SB Reality",
            "server": "sb.example.com",
            "server_port": 443,
            "uuid": "uuid-sb",
            "tls": {
                "enabled": true,
                "server_name": "yahoo.com",
                "reality": { "enabled": true, "public_key": "PK", "short_id": "1234" }
            }
        }"#;
        let nodes = parse_any_config_payload(sb, "s", None);
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "SB Reality");
        assert_eq!(nodes[0].security, "reality");
        assert_eq!(nodes[0].public_key.as_deref(), Some("PK"));

        let wg = "[Interface]\nPrivateKey = PRIVKEY\nAddress = 172.16.0.2/32\nMTU = 1280\n[Peer]\nPublicKey = PUBKEY\nEndpoint = 162.159.192.1:2408\nReserved = 1,2,3\n";
        let wg_nodes = parse_any_config_payload(wg, "s", Some("WARP"));
        assert_eq!(wg_nodes.len(), 1);
        assert_eq!(wg_nodes[0].name, "WARP");
        assert_eq!(wg_nodes[0].port, 2408);
        assert_eq!(wg_nodes[0].wg_reserved, Some(vec![1, 2, 3]));
    }
}
