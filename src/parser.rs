//! Pure parsers for proxy and tunnel URIs.
//!
//! Parsers perform no I/O, never log credentials, and return typed-enough
//! errors for the profile modal. Supported schemes are `vless://`,
//! `vmess://`, `trojan://`, `ssh://`, `socks://`, `socks5://`, and `http://`.
//!
//! Input is treated as untrusted: it is size-limited, parsed with the `url`
//! crate, and decoded exactly once. Parsed credentials are carried on the
//! [`Profile`] and persisted with it so saved connections survive restart.

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde_json::Value;
use url::Url;

use crate::models::{
    Profile, Protocol, Security, Transport, normalize_connection_id, normalize_vless_flow,
};

/// Hard input limit from SPEC.md 6.2.
const MAX_INPUT_BYTES: usize = 16 * 1024;
/// Decoded VMess JSON limit from SPEC.md 6.2.
const MAX_DECODED_BYTES: usize = 64 * 1024;

/// Parse the first supported URI found in `input`.
pub fn parse_uri(input: &str) -> Result<Profile, String> {
    let input = input.trim();
    if input.is_empty() {
        return Err(String::from("No proxy URI was provided"));
    }
    if input.len() > MAX_INPUT_BYTES {
        return Err(String::from("URI is longer than 16 KiB"));
    }
    if input.as_bytes().contains(&0) {
        return Err(String::from("URI contains a NUL byte"));
    }

    let candidate = input
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && has_supported_scheme(line))
        .ok_or_else(|| String::from("No supported proxy URI found in clipboard"))?;

    let lower = candidate.to_ascii_lowercase();
    if lower.starts_with("vmess://") {
        return parse_vmess(candidate);
    }

    let url = Url::parse(candidate).map_err(|error| format!("Invalid URI: {error}"))?;
    match url.scheme().to_ascii_lowercase().as_str() {
        "vless" => parse_vless(url),
        "trojan" => parse_trojan(url),
        "ssh" => parse_ssh(url),
        "socks5" | "socks" => parse_socks(url, false),
        "http" => parse_socks(url, true),
        scheme => Err(format!("Unsupported URI scheme: {scheme}")),
    }
}

fn has_supported_scheme(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "vless://",
        "vmess://",
        "trojan://",
        "ssh://",
        "socks5://",
        "socks://",
        "http://",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

fn parse_vless(url: Url) -> Result<Profile, String> {
    let address = url_host(&url, "VLESS")?;
    let credential = normalize_connection_id(
        Protocol::Vless,
        &decode_component(url.username(), "VLESS ID")?,
    )?;
    if url.password().is_some() {
        return Err(String::from("VLESS URI must not contain a password"));
    }

    let port = url_port(&url, 443, "VLESS")?;
    let query = query_map(&url);
    let transport = transport_from_query(&query, "VLESS")?;
    let security = security_from_query(&query, Security::None, "VLESS")?;
    let host = first_query(&query, &["host", "hostheader"]);
    let mut sni = first_query(&query, &["sni", "servername", "peer"]);
    if sni.is_empty() && security != Security::None {
        sni = if host.is_empty() {
            address.clone()
        } else {
            host.clone()
        };
    }

    let mut profile = Profile::new(
        0,
        Protocol::Vless,
        profile_name(&url, Protocol::Vless, &address)?,
        address,
        port,
    );
    profile.credential = credential;
    profile.transport = transport;
    profile.security = security;
    profile.allow_insecure = query_flag(&query, &["insecure", "allowinsecure"]);
    profile.sni = sni;
    profile.fingerprint = first_query(&query, &["fp", "fingerprint"]);
    profile.reality_public_key = first_query(&query, &["pbk", "publickey", "public_key"]);
    profile.reality_short_id = first_query(&query, &["sid", "shortid", "short_id"]);
    profile.path = first_query(&query, &["path", "servicename"]);
    profile.host = host;
    profile.flow = normalize_vless_flow(&first_query(&query, &["flow"]));
    profile.alpn = first_query(&query, &["alpn"]);
    profile.custom_payload = first_query(&query, &["payload"]);
    Ok(profile)
}

fn parse_trojan(url: Url) -> Result<Profile, String> {
    let address = url_host(&url, "Trojan")?;
    let credential = decode_component(url.username(), "Trojan password")?;
    if credential.is_empty() {
        return Err(String::from("Trojan URI is missing a password"));
    }

    let port = url_port(&url, 443, "Trojan")?;
    let query = query_map(&url);
    let transport = transport_from_query(&query, "Trojan")?;
    let security = security_from_query(&query, Security::Tls, "Trojan")?;
    let host = first_query(&query, &["host", "hostheader"]);
    let mut sni = first_query(&query, &["sni", "servername", "peer"]);
    if sni.is_empty() && security != Security::None {
        sni = if host.is_empty() {
            address.clone()
        } else {
            host.clone()
        };
    }

    let mut profile = Profile::new(
        0,
        Protocol::Trojan,
        profile_name(&url, Protocol::Trojan, &address)?,
        address,
        port,
    );
    profile.credential = credential;
    profile.transport = transport;
    profile.security = security;
    profile.sni = sni;
    profile.fingerprint = first_query(&query, &["fp", "fingerprint"]);
    profile.reality_public_key = first_query(&query, &["pbk", "publickey", "public_key"]);
    profile.reality_short_id = first_query(&query, &["sid", "shortid", "short_id"]);
    profile.path = first_query(&query, &["path", "servicename"]);
    profile.host = host;
    profile.flow = first_query(&query, &["flow"]);
    profile.alpn = first_query(&query, &["alpn"]);
    profile.custom_payload = first_query(&query, &["payload"]);
    Ok(profile)
}

fn parse_ssh(url: Url) -> Result<Profile, String> {
    let address = url_host(&url, "SSH")?;
    let username = decode_component(url.username(), "SSH username")?;
    if username.is_empty() {
        return Err(String::from("SSH URI is missing a username"));
    }
    let credential = match url.password() {
        Some(password) => decode_component(password, "SSH password")?,
        None => String::new(),
    };
    let port = url_port(&url, 22, "SSH")?;

    let mut profile = Profile::new(
        0,
        Protocol::Ssh,
        profile_name(&url, Protocol::Ssh, &address)?,
        address,
        port,
    );
    profile.username = username.clone();
    profile.credential = credential.clone();
    profile.ssh_username = username;
    profile.ssh_password = credential;
    Ok(profile)
}

fn parse_socks(url: Url, is_http: bool) -> Result<Profile, String> {
    let protocol = if is_http {
        Protocol::Http
    } else {
        Protocol::Socks5
    };
    let label = protocol.label();
    let address = url_host(&url, label)?;
    let username = decode_component(url.username(), "proxy username")?;
    let credential = match url.password() {
        Some(password) => decode_component(password, "proxy password")?,
        None => String::new(),
    };
    let port = url_port(&url, protocol.default_port(), label)?;

    let mut profile = Profile::new(
        0,
        protocol,
        profile_name(&url, protocol, &address)?,
        address,
        port,
    );
    profile.username = username;
    profile.credential = credential;
    Ok(profile)
}

fn parse_vmess(input: &str) -> Result<Profile, String> {
    let (_, payload_and_fragment) = input
        .split_once("://")
        .ok_or_else(|| String::from("VMess URI is malformed"))?;
    let (payload, fragment) = match payload_and_fragment.split_once('#') {
        Some((payload, fragment)) => (payload.trim(), Some(fragment)),
        None => (payload_and_fragment.trim(), None),
    };
    if payload.is_empty() {
        return Err(String::from("VMess URI is empty"));
    }
    if payload.len() > MAX_DECODED_BYTES * 2 {
        return Err(String::from("VMess payload is too large"));
    }

    let decoded = decode_base64(payload)?;
    if decoded.len() > MAX_DECODED_BYTES {
        return Err(String::from("Decoded VMess JSON is larger than 64 KiB"));
    }
    let text =
        String::from_utf8(decoded).map_err(|_| String::from("VMess payload is not UTF-8"))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|error| format!("Invalid VMess JSON: {error}"))?;
    if !value.is_object() {
        return Err(String::from("VMess JSON must be an object"));
    }

    let address = json_string(&value, "add")
        .ok_or_else(|| String::from("VMess JSON is missing the add field"))?;
    let address = normalize_host(&address);
    if address.is_empty() || address.chars().any(char::is_whitespace) {
        return Err(String::from("VMess JSON has an invalid add field"));
    }
    let port_text = json_string(&value, "port")
        .ok_or_else(|| String::from("VMess JSON is missing the port field"))?;
    let port = parse_port(&port_text, "VMess")?;
    let credential = json_string(&value, "id")
        .ok_or_else(|| String::from("VMess JSON is missing the id field"))?;
    let credential = normalize_connection_id(Protocol::Vmess, &credential)?;

    let fallback_name = match fragment {
        Some(fragment) if !fragment.trim().is_empty() => decode_component(fragment, "remark")?,
        _ => format!("VMESS | {address}"),
    };
    let name = json_string(&value, "ps")
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(fallback_name);
    let name = name.trim().to_string();

    let net = json_string(&value, "net").unwrap_or_default();
    let transport = transport_from_name(&net, "VMess")?;
    let mut tls = json_string(&value, "tls").unwrap_or_default();
    if tls.trim().is_empty()
        && let Some(security) = json_string(&value, "security")
    {
        let lower = security.trim().to_ascii_lowercase();
        if lower == "tls" || lower == "reality" {
            tls = security;
        }
    }
    let security = security_from_name(&tls, Security::None, "VMess")?;
    let host = json_string(&value, "host").unwrap_or_default();
    let mut sni = json_string(&value, "sni").unwrap_or_default();
    if sni.is_empty() && security != Security::None {
        sni = if host.is_empty() {
            address.clone()
        } else {
            host.clone()
        };
    }

    let mut profile = Profile::new(0, Protocol::Vmess, name, address, port);
    profile.credential = credential;
    profile.transport = transport;
    profile.security = security;
    profile.allow_insecure = json_flag(&value, "allowInsecure");
    profile.sni = sni;
    profile.fingerprint = json_string(&value, "fp").unwrap_or_default();
    profile.reality_public_key = json_string(&value, "pbk")
        .unwrap_or_else(|| json_string(&value, "publicKey").unwrap_or_default());
    profile.reality_short_id = json_string(&value, "sid")
        .unwrap_or_else(|| json_string(&value, "shortId").unwrap_or_default());
    profile.path = json_string(&value, "path").unwrap_or_default();
    profile.host = host;
    profile.flow = json_string(&value, "flow").unwrap_or_default();
    profile.alpn = json_string(&value, "alpn").unwrap_or_default();
    Ok(profile)
}

fn query_map(url: &Url) -> HashMap<String, String> {
    url.query_pairs()
        .map(|(key, value)| (key.to_ascii_lowercase(), value.into_owned()))
        .collect()
}

fn first_query(query: &HashMap<String, String>, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| query.get(*key))
        .cloned()
        .unwrap_or_default()
}

fn query_flag(query: &HashMap<String, String>, keys: &[&str]) -> bool {
    keys.iter()
        .filter_map(|key| query.get(*key))
        .any(|value| truthy_flag(value))
}

fn truthy_flag(raw: &str) -> bool {
    matches!(raw.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

fn transport_from_query(
    query: &HashMap<String, String>,
    context: &str,
) -> Result<Transport, String> {
    transport_from_name(&first_query(query, &["type"]), context)
}

fn transport_from_name(raw: &str, context: &str) -> Result<Transport, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" | "raw" => Ok(Transport::Tcp),
        "ws" | "websocket" => Ok(Transport::Ws),
        "grpc" => Ok(Transport::Grpc),
        "h2" | "http" | "http2" => Ok(Transport::Http2),
        _ => Err(format!("{context} URI uses an unsupported transport")),
    }
}

fn security_from_query(
    query: &HashMap<String, String>,
    fallback: Security,
    context: &str,
) -> Result<Security, String> {
    security_from_name(&first_query(query, &["security"]), fallback, context)
}

fn security_from_name(raw: &str, fallback: Security, context: &str) -> Result<Security, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" => Ok(fallback),
        "none" => Ok(Security::None),
        "tls" => Ok(Security::Tls),
        "reality" => Ok(Security::Reality),
        _ => Err(format!("{context} URI uses an unsupported security layer")),
    }
}

fn profile_name(url: &Url, protocol: Protocol, address: &str) -> Result<String, String> {
    match url.fragment() {
        Some(fragment) if !fragment.trim().is_empty() => decode_component(fragment, "remark"),
        _ => Ok(format!("{} | {address}", protocol.label())),
    }
}

fn url_host(url: &Url, context: &str) -> Result<String, String> {
    let host = url
        .host_str()
        .map(normalize_host)
        .filter(|host| !host.is_empty())
        .ok_or_else(|| format!("{context} URI is missing a server address"))?;
    if host.chars().any(char::is_whitespace) {
        return Err(format!("{context} URI has an invalid server address"));
    }
    Ok(host)
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(raw.trim())
        .to_string()
}

fn url_port(url: &Url, default: u16, context: &str) -> Result<u16, String> {
    let port = url.port().unwrap_or(default);
    if port == 0 {
        return Err(format!("{context} URI has an invalid port"));
    }
    Ok(port)
}

fn parse_port(raw: &str, context: &str) -> Result<u16, String> {
    let port = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("{context} port is invalid"))?;
    if port == 0 {
        return Err(format!("{context} port must be between 1 and 65535"));
    }
    Ok(port)
}

fn decode_component(value: &str, field: &str) -> Result<String, String> {
    percent_decode_str(value)
        .decode_utf8()
        .map(|decoded| decoded.into_owned())
        .map_err(|_| format!("{field} is not valid UTF-8"))
}

fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(decoded) = engine.decode(trimmed) {
            return Ok(decoded);
        }
    }
    Err(String::from("VMess payload is not valid base64"))
}

fn json_string(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

fn json_flag(value: &Value, key: &str) -> bool {
    match value.get(key) {
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_i64() == Some(1),
        Some(Value::String(text)) => truthy_flag(text),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_uri() {
        let uri = "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?type=ws&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc&sid=6ba7b810&path=%2Fws&host=cdn.example.com&flow=xtls-rprx-vision&alpn=h2%2Chttp%2F1.1#Tokyo%20Edge";
        let profile = parse_uri(uri).expect("VLESS URI should parse");
        assert_eq!(profile.protocol, Protocol::Vless);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.name, "Tokyo Edge");
        assert_eq!(profile.transport, Transport::Ws);
        assert_eq!(profile.security, Security::Reality);
        assert_eq!(profile.sni, "www.microsoft.com");
        assert_eq!(profile.fingerprint, "chrome");
        assert_eq!(profile.reality_public_key, "abc");
        assert_eq!(profile.reality_short_id, "6ba7b810");
        assert_eq!(profile.path, "/ws");
        assert_eq!(profile.host, "cdn.example.com");
        assert_eq!(profile.flow, "xtls-rprx-vision");
        assert_eq!(profile.alpn, "h2,http/1.1");
        assert_eq!(profile.credential, "8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
    }

    #[test]
    fn parses_vless_none_flow_as_empty() {
        for flow in ["none", "NONE", "NoNe", ""] {
            let uri = format!(
                "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?security=tls&flow={flow}#Flow"
            );
            let profile = parse_uri(&uri).expect("VLESS flow URI should parse");
            assert_eq!(profile.flow, "");
        }
        let vision = parse_uri(
            "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?security=tls&flow=xtls-rprx-vision#Vision",
        )
        .expect("VLESS vision URI should parse");
        assert_eq!(vision.flow, "xtls-rprx-vision");
    }

    #[test]
    fn parses_vless_insecure_flags_case_insensitively() {
        let insecure = parse_uri("vless://test@example.com:443?security=tls&insecure=1#Insecure")
            .expect("VLESS insecure flag should parse");
        assert!(insecure.allow_insecure);

        let allow_insecure =
            parse_uri("vless://test@example.com:443?security=tls&allowInsecure=true#Allowed")
                .expect("VLESS allowInsecure flag should parse");
        assert!(allow_insecure.allow_insecure);

        let secure = parse_uri("vless://test@example.com:443?security=tls&insecure=0#Secure")
            .expect("VLESS secure URI should parse");
        assert!(!secure.allow_insecure);
    }

    #[test]
    fn parses_vmess_allow_insecure_json_values() {
        for flag in ["true", "1", "\"1\"", "\"true\""] {
            let json = format!(
                r#"{{"add":"vmess.example.com","port":443,"id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","tls":"tls","allowInsecure":{flag}}}"#
            );
            let encoded = STANDARD.encode(json);
            let profile = parse_uri(&format!("vmess://{encoded}"))
                .expect("VMess allowInsecure JSON should parse");
            assert!(
                profile.allow_insecure,
                "allowInsecure={flag} should be true"
            );
        }
    }

    #[test]
    fn parses_vmess_base64_json() {
        let json = r#"{"v":"2","ps":"Test VMess","add":"vmess.example.com","port":"8443","id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","net":"ws","tls":"tls","sni":"vmess.example.com","host":"cdn.example.com","path":"/ray","fp":"chrome"}"#;
        let encoded = STANDARD.encode(json);
        let profile = parse_uri(&format!("vmess://{encoded}")).expect("VMess URI should parse");
        assert_eq!(profile.protocol, Protocol::Vmess);
        assert_eq!(profile.address, "vmess.example.com");
        assert_eq!(profile.port, 8443);
        assert_eq!(profile.name, "Test VMess");
        assert_eq!(profile.transport, Transport::Ws);
        assert_eq!(profile.security, Security::Tls);
        assert_eq!(profile.host, "cdn.example.com");
        assert_eq!(profile.path, "/ray");
        assert_eq!(profile.fingerprint, "chrome");
    }

    #[test]
    fn parses_vmess_url_safe_unpadded_base64() {
        let json = r#"{"add":"example.com","port":443,"id":"id-with-url-safe-chars","net":"grpc","tls":"tls"}"#;
        let encoded = URL_SAFE_NO_PAD.encode(json);
        let profile = parse_uri(&format!("vmess://{encoded}#Fallback"))
            .expect("URL-safe VMess URI should parse");
        assert_eq!(profile.transport, Transport::Grpc);
        assert_eq!(profile.name, "Fallback");
    }

    #[test]
    fn parses_ssh_password_uri() {
        let profile = parse_uri("ssh://deploy:p%40ss@bastion.example.com:2222#Bastion")
            .expect("SSH URI should parse");
        assert_eq!(profile.protocol, Protocol::Ssh);
        assert_eq!(profile.name, "Bastion");
        assert_eq!(profile.username, "deploy");
        assert_eq!(profile.credential, "p@ss");
        assert_eq!(profile.ssh_username, "deploy");
        assert_eq!(profile.ssh_password, "p@ss");
        assert_eq!(profile.port, 2222);
        assert_eq!(profile.ssh_private_key_path, "");
    }

    #[test]
    fn parses_ssh_uri_without_password_and_defaults_to_port_22() {
        let profile = parse_uri("ssh://deploy@bastion.example.com#NoPassword")
            .expect("SSH key-auth URI should parse");
        assert_eq!(profile.protocol, Protocol::Ssh);
        assert_eq!(profile.address, "bastion.example.com");
        assert_eq!(profile.port, 22);
        assert_eq!(profile.ssh_username, "deploy");
        assert_eq!(profile.ssh_password, "");
        assert_eq!(profile.name, "NoPassword");
    }

    #[test]
    fn parses_ssh_uri_with_custom_port_and_remark() {
        let profile = parse_uri("ssh://admin@203.0.113.9:2200#Edge").expect("SSH URI should parse");
        assert_eq!(profile.port, 2200);
        assert_eq!(profile.ssh_username, "admin");
        assert_eq!(profile.ssh_password, "");
        assert_eq!(profile.name, "Edge");
    }

    #[test]
    fn parses_socks_and_http_proxy_uris() {
        let socks =
            parse_uri("socks://user:secret@127.0.0.1:1080#Local").expect("SOCKS URI should parse");
        assert_eq!(socks.protocol, Protocol::Socks5);
        assert_eq!(socks.username, "user");
        assert_eq!(socks.credential, "secret");

        let http = parse_uri("http://user:secret@proxy.example.com:8080#Office")
            .expect("HTTP proxy URI should parse");
        assert_eq!(http.protocol, Protocol::Http);
        assert_eq!(http.port, 8080);
        assert_eq!(http.username, "user");
        assert_eq!(http.credential, "secret");
    }

    #[test]
    fn preserves_plus_in_fragment() {
        let profile = parse_uri("vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443#A+B")
            .expect("VLESS URI should parse");
        assert_eq!(profile.name, "A+B");
    }

    #[test]
    fn parses_ipv6_endpoints_with_brackets() {
        let profile =
            parse_uri("vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@[2001:db8::1]:443#IPv6")
                .expect("IPv6 VLESS URI should parse");
        assert_eq!(profile.address, "2001:db8::1");
        assert_eq!(profile.endpoint(), "[2001:db8::1]:443");
    }

    #[test]
    fn parses_cdn_fronted_vless_ws_tls_uri() {
        let uri = "vless://test@www.nagwa.com:443?alpn=http%2F1.1&fp=chrome&host=www.nagwa.com.khartoshking.dpdns.org&path=%2Fasta&security=tls&sni=www.nagwa.com.khartoshking.dpdns.org&type=ws#2czt8ytd9o";
        let profile = parse_uri(uri).expect("CDN VLESS URI should parse");
        assert_eq!(profile.protocol, Protocol::Vless);
        assert_eq!(profile.credential, "test");
        assert_eq!(profile.address, "www.nagwa.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.transport, Transport::Ws);
        assert_eq!(profile.security, Security::Tls);
        assert_eq!(profile.sni, "www.nagwa.com.khartoshking.dpdns.org");
        assert_eq!(profile.host, "www.nagwa.com.khartoshking.dpdns.org");
        assert_eq!(profile.path, "/asta");
        assert_eq!(profile.alpn, "http/1.1");
        assert_eq!(profile.fingerprint, "chrome");
        assert_eq!(profile.name, "2czt8ytd9o");
    }

    #[test]
    fn vless_ids_are_relaxed_but_bounded() {
        let short =
            parse_uri("vless://test@example.com:443#Short").expect("short custom id should parse");
        assert_eq!(short.credential, "test");

        let uuid = parse_uri("vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443")
            .expect("standard UUID should still parse");
        assert_eq!(uuid.credential, "8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");

        let thirty = "a".repeat(30);
        assert!(parse_uri(&format!("vless://{thirty}@example.com:443")).is_ok());

        let too_long = "a".repeat(31);
        assert!(parse_uri(&format!("vless://{too_long}@example.com:443")).is_err());
        assert!(parse_uri("vless://@example.com:443").is_err());
    }

    #[test]
    fn rejects_unknown_security_and_transport() {
        let base = "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443";
        assert!(parse_uri(&format!("{base}?security=xtls")).is_err());
        assert!(parse_uri(&format!("{base}?type=quic")).is_err());
    }

    #[test]
    fn rejects_unknown_schemes() {
        assert!(parse_uri("https://example.com").is_err());
    }

    #[test]
    fn rejects_oversized_input() {
        let long = format!("vless://{}", "a".repeat(MAX_INPUT_BYTES));
        assert!(parse_uri(&long).is_err());
    }
}
