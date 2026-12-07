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

use crate::core::xray_engine::validate_reality_profile;
use crate::models::{
    Profile, Protocol, Security, Transport, normalize_connection_id, normalize_vless_flow,
};

/// Hard input limit from SPEC.md 6.2.
const MAX_INPUT_BYTES: usize = 16 * 1024;
/// Decoded VMess JSON limit from SPEC.md 6.2.
const MAX_DECODED_BYTES: usize = 64 * 1024;

/// One line that could not be parsed during a bulk import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkImportError {
    /// 1-based line number inside the pasted block.
    pub line: usize,
    pub message: String,
}

impl BulkImportError {
    /// Render the error the way the import modal and the log list it.
    pub fn describe(&self) -> String {
        format!("line {}: {}", self.line, self.message)
    }
}

/// Result of parsing one server per line.
#[derive(Clone, Debug, Default)]
pub struct BulkImport {
    pub profiles: Vec<Profile>,
    pub errors: Vec<BulkImportError>,
    /// Blank lines and `#` comments, which are not errors.
    pub skipped: usize,
}

/// Parse a pasted block with one server URI per line.
///
/// Blank lines and lines starting with `#` are ignored, every other line is
/// parsed on its own, and a bad line never discards the good ones: the caller
/// gets every profile that parsed plus one error per rejected line.
pub fn parse_profiles(text: &str) -> BulkImport {
    let mut report = BulkImport::default();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            report.skipped += 1;
            continue;
        }
        // Split a line that contains several links only at recognized scheme
        // boundaries. Splitting on whitespace would cut a `#remark` such as
        // `#e& By RA3D` in half.
        for link in split_links_on_line(line) {
            match parse_uri(link) {
                Ok(profile) => report.profiles.push(profile),
                Err(message) => report.errors.push(BulkImportError {
                    line: index + 1,
                    message,
                }),
            }
        }
    }
    report
}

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

    let candidate = split_link_text(input)
        .into_iter()
        .next()
        .ok_or_else(|| String::from("No supported proxy URI found in clipboard"))?;
    let candidate = candidate.as_str();

    // The fragment is split off before the URL/query parser runs. Remarks are
    // free-form text and may contain raw `&`, spaces, or emoji; the fragment
    // must never be mistaken for another query parameter.
    let (main, fragment) = match candidate.split_once('#') {
        Some((main, fragment)) => (sanitize_uri_main(main), Some(fragment)),
        None => (sanitize_uri_main(candidate), None),
    };

    let lower = main.to_ascii_lowercase();
    if lower.starts_with("vmess://") {
        return parse_vmess(&main, fragment);
    }
    if lower.starts_with("ss://") {
        return parse_shadowsocks_uri(&main, fragment);
    }
    if lower.starts_with("slipstream+ssh://") {
        return parse_slipstream_uri(&main, fragment, true);
    }
    if lower.starts_with("slipstream://") {
        return parse_slipstream_uri(&main, fragment, false);
    }

    let url = Url::parse(&main).map_err(|error| format!("Invalid URI: {error}"))?;
    match url.scheme().to_ascii_lowercase().as_str() {
        "vless" => parse_vless(url, fragment),
        "trojan" => parse_trojan(url, fragment),
        "ssh" => parse_ssh(url, fragment),
        "socks5" | "socks" => parse_socks(url, fragment, false),
        "http" => parse_socks(url, fragment, true),
        scheme => Err(format!("Unsupported URI scheme: {scheme}")),
    }
}

/// Scheme prefixes recognized while splitting pasted text.
///
/// `ssr://` and `https://` are boundaries even though the parser does not
/// create profiles for them: a pasted block may mix supported and unsupported
/// links, and an unsupported segment should be reported instead of swallowed
/// into the previous link's remark.
const LINK_SCHEMES: [&str; 11] = [
    "vless://",
    "vmess://",
    "trojan://",
    "slipstream+ssh://",
    "slipstream://",
    "socks5://",
    "socks://",
    "ssr://",
    "ss://",
    "https://",
    "http://",
];

/// Extract every supported link from pasted text.
///
/// Lines are the primary separator. A line containing several links is split
/// only where another recognized scheme starts, never on whitespace, so a
/// remark such as `#e& By RA3D` survives intact.
pub fn split_link_text(text: &str) -> Vec<String> {
    split_link_lines(text)
        .into_iter()
        .map(|(_, link)| link)
        .collect()
}

/// Same as [`split_link_text`], keeping the 1-based source line for errors.
pub fn split_link_lines(text: &str) -> Vec<(usize, String)> {
    let mut links = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        links.extend(
            split_links_on_line(line)
                .into_iter()
                .map(|link| (index + 1, link.to_owned())),
        );
    }
    links
}

/// Split one line at recognized scheme starts, dropping prose before the first
/// link. A line with no recognized scheme is returned whole so the caller can
/// report a useful parse error.
fn split_links_on_line(line: &str) -> Vec<&str> {
    let lower = line.to_ascii_lowercase();
    let mut starts = Vec::new();
    for scheme in LINK_SCHEMES {
        for (index, _) in lower.match_indices(scheme) {
            let preceded_by_space = index == 0
                || line[..index]
                    .chars()
                    .next_back()
                    .is_some_and(char::is_whitespace);
            if preceded_by_space {
                starts.push(index);
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();
    if starts.is_empty() {
        return vec![line];
    }
    let mut links = Vec::with_capacity(starts.len());
    for (position, start) in starts.iter().enumerate() {
        let end = starts.get(position + 1).copied().unwrap_or(line.len());
        let link = line[*start..end].trim();
        if !link.is_empty() {
            links.push(link);
        }
    }
    links
}

/// Remove accidental whitespace from the pre-fragment URI.
///
/// Share links sometimes arrive with a line break or spaces around `?`, `&`,
/// and `=`. Those characters can never appear literally in a valid authority
/// and are almost always wrapping damage; the fragment is handled separately so
/// a remark keeps its spaces.
fn sanitize_uri_main(raw: &str) -> String {
    raw.chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect()
}

fn parse_vless(url: Url, fragment: Option<&str>) -> Result<Profile, String> {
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
        profile_name(fragment, Protocol::Vless, &address)?,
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
    profile.reality_spider_x = first_query(&query, &["spx", "spiderx", "spider_x", "spiderxpath"]);
    profile.path = first_query(&query, &["path", "servicename"]);
    normalize_http_path(&mut profile);
    profile.host = host;
    apply_xhttp_query(&mut profile, &query);
    profile.grpc_authority = first_query(&query, &["authority"]);
    if profile.transport != Transport::Xhttp {
        profile.grpc_mode = normalize_grpc_mode(&first_query(&query, &["mode"]));
    }
    profile.flow = normalize_vless_flow(&first_query(&query, &["flow"]));
    profile.alpn = normalize_alpn(&first_query(&query, &["alpn"]));
    profile.custom_payload = first_query(&query, &["payload"]);
    apply_mux_query(&mut profile, &query);
    validate_reality_profile(&profile)?;
    Ok(profile)
}

fn parse_trojan(url: Url, fragment: Option<&str>) -> Result<Profile, String> {
    let address = url_host(&url, "Trojan")?;
    let credential = decode_component(url.username(), "Trojan password")?;
    if credential.is_empty() {
        return Err(String::from("Trojan URI is missing a password"));
    }
    if url.password().is_some() {
        // The whole Trojan user info is the password, so a literal ':' is
        // ambiguous. Silently using only the user name would dial with the
        // wrong secret; a percent-encoded ':' still parses as the password.
        return Err(String::from(
            "Trojan user info contains an unescaped ':' — the whole user info is the password, so percent-encode ':' as %3A",
        ));
    }

    let port = url_port(&url, 443, "Trojan")?;
    let query = query_map(&url);
    let transport = transport_from_query(&query, "Trojan")?;
    // Xray defaults XHTTP to plain HTTP unless the link names TLS/REALITY;
    // the adapter-backed tcp transport still requires TLS.
    let default_security = if transport == Transport::Xhttp {
        Security::None
    } else {
        Security::Tls
    };
    let security = security_from_query(&query, default_security, "Trojan")?;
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
        profile_name(fragment, Protocol::Trojan, &address)?,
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
    profile.reality_spider_x = first_query(&query, &["spx", "spiderx", "spider_x", "spiderxpath"]);
    profile.path = first_query(&query, &["path", "servicename"]);
    normalize_http_path(&mut profile);
    profile.host = host;
    apply_xhttp_query(&mut profile, &query);
    profile.flow = normalize_vless_flow(&first_query(&query, &["flow"]));
    profile.alpn = normalize_alpn(&first_query(&query, &["alpn"]));
    profile.custom_payload = first_query(&query, &["payload"]);
    apply_mux_query(&mut profile, &query);
    Ok(profile)
}

fn parse_ssh(url: Url, fragment: Option<&str>) -> Result<Profile, String> {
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
        profile_name(fragment, Protocol::Ssh, &address)?,
        address,
        port,
    );
    profile.username = username.clone();
    profile.credential = credential.clone();
    profile.ssh_username = username;
    profile.ssh_password = credential;
    Ok(profile)
}

fn parse_socks(url: Url, fragment: Option<&str>, is_http: bool) -> Result<Profile, String> {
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
        profile_name(fragment, protocol, &address)?,
        address,
        port,
    );
    profile.username = username;
    profile.credential = credential;
    Ok(profile)
}

fn parse_vmess(input: &str, fragment: Option<&str>) -> Result<Profile, String> {
    let (_, payload) = input
        .split_once("://")
        .ok_or_else(|| String::from("VMess URI is malformed"))?;
    let payload = payload.trim();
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
        Some(fragment) if !fragment.trim().is_empty() => {
            decode_component(fragment.trim(), "remark")?
        }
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
    profile.reality_spider_x = json_string(&value, "spx")
        .or_else(|| json_string(&value, "spiderX"))
        .or_else(|| json_string(&value, "spider_x"))
        .unwrap_or_default();
    profile.path = json_string(&value, "path").unwrap_or_default();
    normalize_http_path(&mut profile);
    profile.host = host;
    if profile.transport == Transport::Xhttp {
        profile.xhttp_mode = Some(crate::models::normalize_xhttp_mode(
            &json_string(&value, "mode").unwrap_or_default(),
        ));
        profile.xhttp_extra = json_extra_string(&value, "extra");
        if profile.host.trim().is_empty() {
            profile.host = profile.sni.clone();
        }
    }
    profile.flow = normalize_vless_flow(&json_string(&value, "flow").unwrap_or_default());
    profile.alpn = normalize_alpn(&json_string(&value, "alpn").unwrap_or_default());
    profile.mux_enabled = json_flag(&value, "mux");
    if let Some(raw) = json_string(&value, "mux_concurrency")
        && let Ok(value) = raw.trim().parse::<u16>()
    {
        profile.mux_concurrency = value.clamp(1, crate::models::MAX_MUX_CONCURRENCY);
    }
    validate_reality_profile(&profile)?;
    Ok(profile)
}

/// Parse `slipstream://` and `slipstream+ssh://` URIs.
///
/// `slipstream://token@host:53?domain=t.example.com&resolvers=8.8.8.8:53,...`
/// uses the user info as the auth token; the SSH variant instead carries
/// `sshuser:password` there. Unknown query keys are ignored so SlipNet files
/// with extra parameters still import.
fn parse_slipstream_uri(input: &str, fragment: Option<&str>, ssh: bool) -> Result<Profile, String> {
    let url = Url::parse(input).map_err(|error| format!("Invalid URI: {error}"))?;
    let address = url_host(&url, "Slipstream")?;
    let port = url_port(&url, 53, "Slipstream")?;
    let query = query_map(&url);
    let name = profile_name(fragment, Protocol::Slipstream, &address)?;

    let mut profile = Profile::new(
        0,
        if ssh {
            Protocol::SlipstreamSsh
        } else {
            Protocol::Slipstream
        },
        name,
        address,
        port,
    );
    profile.normalize_slipstream();
    profile.slipstream_domain = first_query(&query, &["domain", "tunnel", "host"]);
    if profile.slipstream_domain.is_empty() {
        return Err(String::from(
            "Slipstream URIs need a tunnel domain (domain=…)",
        ));
    }
    let resolvers = first_query(&query, &["resolvers", "resolver", "dns"]);
    profile.slipstream_resolvers = resolvers
        .split([',', ';', ' '])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .collect();
    let congestion = first_query(&query, &["cc", "congestion"]);
    profile.slipstream_congestion = if congestion.is_empty() {
        String::from(crate::models::DEFAULT_SLIPSTREAM_CONGESTION)
    } else {
        congestion.to_ascii_lowercase()
    };
    if let Ok(keep_alive) = first_query(&query, &["keepalive", "keep_alive"]).parse::<u64>() {
        profile.slipstream_keep_alive_ms = keep_alive.clamp(
            crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS,
            crate::models::MAX_SLIPSTREAM_KEEP_ALIVE_MS,
        );
    }
    let mtu = first_query(&query, &["mtu"]);
    if !mtu.is_empty() {
        let mtu = mtu.parse::<u16>().map_err(|_| {
            format!(
                "Slipstream MTU must be between {} and {}",
                crate::models::MIN_SLIPSTREAM_MTU,
                crate::models::MAX_SLIPSTREAM_MTU
            )
        })?;
        if !(crate::models::MIN_SLIPSTREAM_MTU..=crate::models::MAX_SLIPSTREAM_MTU).contains(&mtu) {
            return Err(format!(
                "Slipstream MTU must be between {} and {}",
                crate::models::MIN_SLIPSTREAM_MTU,
                crate::models::MAX_SLIPSTREAM_MTU
            ));
        }
        profile.mtu = Some(mtu);
    }
    profile.slipstream_socks_username = first_query(&query, &["socks_user", "socks"]);
    profile.slipstream_socks_password = first_query(&query, &["socks_pass", "socks_password"]);
    // `gso=0` (or no `gso` key at all) means segmentation offload is disabled;
    // `gso=1` re-enables it.
    profile.slipstream_disable_gso = !query_flag(&query, &["gso"]);
    profile.slipstream_authoritative = query_flag(&query, &["authoritative", "direct"]);
    profile.slipstream_cert_pin = first_query(&query, &["pin", "cert"]);
    profile.allow_insecure = query_flag(&query, &["insecure", "allowinsecure"]);
    profile.sni = first_query(&query, &["sni", "servername"]);
    profile.alpn = normalize_alpn(&first_query(&query, &["alpn"]));

    let username = decode_component(url.username(), "Slipstream user info")?;
    let password = match url.password() {
        Some(password) => decode_component(password, "Slipstream password")?,
        None => String::new(),
    };
    if ssh {
        if username.is_empty() {
            return Err(String::from(
                "slipstream+ssh URIs need sshuser[:password] in the user info",
            ));
        }
        profile.ssh_username = username;
        profile.ssh_password = password;
    } else if password.is_empty() {
        profile.credential = username;
    } else {
        profile.credential = format!("{username}:{password}");
    }
    if profile.credential.is_empty() {
        // SlipNet permits the token as a query parameter as well.
        profile.credential = first_query(&query, &["auth", "token"]);
    }
    apply_mux_query(&mut profile, &query);
    Ok(profile)
}

/// Read the per-profile mux options from a URI query.
fn apply_mux_query(profile: &mut Profile, query: &HashMap<String, String>) {
    profile.mux_enabled = query_flag(query, &["mux"]);
    if let Some(raw) = query.get("mux_concurrency")
        && let Ok(value) = raw.trim().parse::<u16>()
    {
        profile.mux_concurrency = value.clamp(1, crate::models::MAX_MUX_CONCURRENCY);
    }
}

/// Read XHTTP `mode=` and `extra=` query values. The URL layer already
/// percent-decodes `extra`, so the stored string is the raw JSON object.
fn apply_xhttp_query(profile: &mut Profile, query: &HashMap<String, String>) {
    if profile.transport != Transport::Xhttp {
        return;
    }
    profile.xhttp_mode = Some(crate::models::normalize_xhttp_mode(&first_query(
        query,
        &["mode"],
    )));
    let extra = first_query(query, &["extra"]);
    profile.xhttp_extra = if extra.trim().is_empty() {
        None
    } else {
        Some(extra)
    };
    if profile.host.trim().is_empty() {
        profile.host = profile.sni.clone();
    }
    if profile.path.trim().is_empty() {
        profile.path = String::from("/");
    }
}

/// Normalize the Xray gRPC `mode` query. Only `multi` changes the HTTP/2
/// method path (`/TunMulti`); empty and `gun` keep the default `/Tun`.
fn normalize_grpc_mode(raw: &str) -> String {
    if raw.trim().eq_ignore_ascii_case("multi") {
        String::from("multi")
    } else {
        String::new()
    }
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

/// Percent-decode and normalize the HTTP request path of a transport.
///
/// Share links are inconsistent: a WebSocket profile can carry `path=%2Fasta`,
/// and a subscription that was encoded twice carries `%252Fasta`. The URL query
/// parser decodes the first layer, so decoding the value once more collapses
/// that extra layer without double-decoding an ordinary path. The result always
/// starts with `/` unless it is empty, and a decoded query suffix such as
/// `?ed=2048` is preserved for the Upgrade request.
///
/// Only transports that send an HTTP request path are normalized; `grpc` uses
/// its `serviceName`. XHTTP always needs at least `/` because the server
/// matches requests against that path prefix.
fn normalize_http_path(profile: &mut Profile) {
    if !matches!(
        profile.transport,
        Transport::Ws | Transport::Http2 | Transport::Xhttp
    ) {
        return;
    }
    // The URL query layer already decodes one layer. Decode up to two more so
    // `path=%252f` (query `%2f`) and a literal double-encoded path both
    // collapse to `/` without touching an ordinary path.
    let path = decode_percent_layers(&profile.path, 2);
    let path = path.trim();
    profile.path = if path.is_empty() {
        if profile.transport == Transport::Xhttp {
            String::from("/")
        } else {
            String::new()
        }
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
}

/// Decode up to `passes` percent-encoding layers, stopping when a pass makes no
/// change. Mirrors what share-link generators do when they encode a value more
/// than once.
fn decode_percent_layers(raw: &str, passes: usize) -> String {
    let mut decoded = raw.trim().to_owned();
    for _ in 0..passes {
        let next = percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .into_owned();
        if next == decoded {
            break;
        }
        decoded = next;
    }
    decoded
}

/// Normalize an ALPN list: decode an extra share-link layer and trim the outer
/// whitespace. Xray splits the stored string on commas itself.
fn normalize_alpn(raw: &str) -> String {
    decode_percent_layers(raw, 2).trim().to_owned()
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
        "xhttp" | "splithttp" => Ok(Transport::Xhttp),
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

fn profile_name(
    fragment: Option<&str>,
    protocol: Protocol,
    address: &str,
) -> Result<String, String> {
    match fragment {
        Some(fragment) if !fragment.trim().is_empty() => {
            decode_component(fragment.trim(), "remark")
        }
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

/// Parse the stored XHTTP extra text back into a JSON value for VMess export.
/// Invalid text is exported as a JSON string so the original survives.
fn xhttp_extra_value(raw: Option<&str>) -> Option<Value> {
    let raw = raw?.trim();
    if raw.is_empty() {
        return None;
    }
    Some(serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_owned())))
}

/// XHTTP `extra` may be a JSON string or an inline object in VMess
/// payloads; both forms collapse to the raw JSON text the engine parses.
fn json_extra_string(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Value::String(text)) if !text.trim().is_empty() => Some(text.clone()),
        Some(extra @ (Value::Object(_) | Value::Array(_))) => Some(extra.to_string()),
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

/// Parse the SIP002 and legacy `ss://` forms.
///
/// * SIP002: `ss://base64(method:password)@host:port#name` and
///   `ss://method:password@host:port#name`.
/// * Legacy: `ss://base64(method:password@host:port)#name`.
///
/// The cipher method is stored in `username` and the password in `credential`,
/// which is exactly what [`export_uri`] writes back.
fn parse_shadowsocks_uri(input: &str, fragment: Option<&str>) -> Result<Profile, String> {
    let body = input
        .get(5..)
        .ok_or_else(|| String::from("invalid Shadowsocks URI"))?;
    let name = match fragment {
        Some(fragment) if !fragment.trim().is_empty() => {
            decode_component(fragment.trim(), "Shadowsocks name")?
        }
        _ => String::new(),
    };

    // `legacy` marks the fully Base64-encoded form, whose credential text is
    // already decoded and must not be percent-decoded a second time.
    let (userinfo, host_part, legacy) = match body.rsplit_once('@') {
        Some((userinfo, host)) => (userinfo.to_owned(), host.to_owned(), false),
        None => {
            // Legacy form: the whole body is base64 of method:password@host:port.
            let decoded = decode_base64(body)
                .map_err(|_| String::from("Shadowsocks payload is not valid base64"))?;
            let text = String::from_utf8(decoded)
                .map_err(|_| String::from("Shadowsocks payload is not UTF-8"))?;
            let (userinfo, host) = text
                .rsplit_once('@')
                .ok_or_else(|| String::from("Shadowsocks payload is missing the server"))?;
            (userinfo.to_owned(), host.to_owned(), true)
        }
    };

    let (method, password) = if userinfo.contains(':') {
        // A plain `method:password` pair; percent-decoding is a no-op on the
        // legacy form but keeps a ':' in a SIP002 password intact.
        let (method, password) = userinfo
            .split_once(':')
            .ok_or_else(|| String::from("Shadowsocks URI is missing the password"))?;
        let (method, password) = if legacy {
            (method.to_owned(), password.to_owned())
        } else {
            (
                decode_component(method, "Shadowsocks method")?,
                decode_component(password, "Shadowsocks password")?,
            )
        };
        (method, password)
    } else {
        // SIP002 asks for base64url without padding, but some clients
        // percent-encode the padding instead (`…%3D`), which URL parsing keeps
        // literal. Base64 alphabets never contain '%', so this cannot
        // reinterpret a genuine payload. The legacy body is already decoded
        // text and must never be percent-decoded a second time.
        let encoded = if !legacy && userinfo.contains('%') {
            decode_component(&userinfo, "Shadowsocks credentials")?
        } else {
            userinfo.clone()
        };
        let decoded = decode_base64(&encoded)
            .map_err(|_| String::from("Shadowsocks credentials are not valid base64"))?;
        let text = String::from_utf8(decoded)
            .map_err(|_| String::from("Shadowsocks credentials are not UTF-8"))?;
        let (method, password) = text
            .split_once(':')
            .ok_or_else(|| String::from("Shadowsocks credentials are missing the method"))?;
        (method.trim().to_owned(), password.to_owned())
    };

    let url = Url::parse(&format!("ss://placeholder@{host_part}"))
        .map_err(|error| format!("invalid Shadowsocks endpoint: {error}"))?;
    let query = query_map(&url);
    if !first_query(&query, &["plugin"]).is_empty() {
        return Err(String::from("Shadowsocks SIP003 plugins are not supported"));
    }
    let address = url_host(&url, "Shadowsocks")?;
    let port = url_port(&url, 8388, "Shadowsocks")?;

    let method = method.trim().to_ascii_lowercase();
    if method.is_empty() {
        return Err(String::from("Shadowsocks URI is missing the cipher method"));
    }
    if !crate::models::is_supported_shadowsocks_method(&method) {
        return Err(format!(
            "unsupported Shadowsocks method {method}; use an AEAD method such as aes-256-gcm"
        ));
    }
    if password.is_empty() {
        return Err(String::from("Shadowsocks URI is missing the password"));
    }

    let mut profile = Profile::new(
        0,
        Protocol::Shadowsocks,
        if name.trim().is_empty() {
            format!("Shadowsocks {address}")
        } else {
            name
        },
        address,
        port,
    );
    profile.username = method;
    profile.credential = password;
    profile.security = Security::None;
    profile.transport = Transport::Tcp;
    apply_mux_query(&mut profile, &query);
    Ok(profile)
}

/// Percent-encode one URI component (user info, query value, or fragment).
///
/// Only RFC 3986 unreserved characters survive; everything else is escaped, so
/// a password or SNI containing `@`, `/`, `?`, or `#` round-trips exactly.
fn encode_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        let byte = *byte;
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            // Manual escaping avoids a `format!` allocation per escaped byte.
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

/// Wrap a host for use in a URI authority.
fn authority_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

fn push_query(query: &mut String, key: &str, value: &str) {
    if value.is_empty() {
        return;
    }
    query.push(if query.is_empty() { '?' } else { '&' });
    query.push_str(key);
    query.push('=');
    query.push_str(&encode_component(value));
}

/// Append the mux query parameters when the profile has mux enabled.
fn push_mux_query(query: &mut String, profile: &Profile) {
    if !profile.mux_enabled {
        return;
    }
    push_query(query, "mux", "1");
    push_query(
        query,
        "mux_concurrency",
        &profile
            .mux_concurrency
            .clamp(1, crate::models::MAX_MUX_CONCURRENCY)
            .to_string(),
    );
}

/// Canonical URI for a saved profile, used by the Profiles page "Copy URI"
/// action. The result carries the profile's own credential, so it is only ever
/// placed on the user's clipboard and never logged.
pub fn export_uri(profile: &Profile) -> Result<String, String> {
    let host = authority_host(&profile.address);
    let name = encode_component(profile.name.trim());
    let fragment = if name.is_empty() {
        String::new()
    } else {
        format!("#{name}")
    };
    let mut query = String::new();

    match profile.protocol {
        Protocol::Vmess => {
            let mut json = serde_json::Map::new();
            json.insert(String::from("v"), Value::String(String::from("2")));
            json.insert(String::from("ps"), Value::String(profile.name.clone()));
            json.insert(String::from("add"), Value::String(profile.address.clone()));
            json.insert(
                String::from("port"),
                Value::String(profile.port.to_string()),
            );
            json.insert(
                String::from("id"),
                Value::String(profile.credential.clone()),
            );
            json.insert(
                String::from("net"),
                Value::String(profile.transport.label().to_ascii_lowercase()),
            );
            if profile.security != Security::None {
                json.insert(
                    String::from("tls"),
                    Value::String(match profile.security {
                        Security::None => String::from("none"),
                        Security::Tls => String::from("tls"),
                        Security::Reality => String::from("reality"),
                    }),
                );
            }
            if profile.security == Security::Reality {
                for (key, value) in [
                    ("pbk", profile.reality_public_key.as_str()),
                    ("sid", profile.reality_short_id.as_str()),
                    ("spx", profile.reality_spider_x.as_str()),
                ] {
                    if !value.trim().is_empty() {
                        json.insert(key.to_owned(), Value::String(value.to_owned()));
                    }
                }
            }
            for (key, value) in [
                ("sni", profile.sni.as_str()),
                ("host", profile.host.as_str()),
                ("path", profile.path.as_str()),
                ("fp", profile.fingerprint.as_str()),
                ("alpn", profile.alpn.as_str()),
            ] {
                if !value.trim().is_empty() {
                    json.insert(key.to_owned(), Value::String(value.to_owned()));
                }
            }
            if profile.transport == Transport::Xhttp {
                json.insert(
                    String::from("mode"),
                    Value::String(profile.xhttp_mode_value().to_owned()),
                );
                if let Some(extra) = xhttp_extra_value(profile.xhttp_extra.as_deref()) {
                    json.insert(String::from("extra"), extra);
                }
            }
            if profile.allow_insecure {
                json.insert(String::from("allowInsecure"), Value::Bool(true));
            }
            if profile.mux_enabled {
                json.insert(String::from("mux"), Value::Bool(true));
                json.insert(
                    String::from("mux_concurrency"),
                    Value::String(profile.mux_concurrency.to_string()),
                );
            }
            let encoded = STANDARD.encode(serde_json::Value::Object(json).to_string());
            Ok(format!("vmess://{encoded}{fragment}"))
        }
        Protocol::Vless => {
            push_query(
                &mut query,
                "security",
                match profile.security {
                    Security::None => "none",
                    Security::Tls => "tls",
                    Security::Reality => "reality",
                },
            );
            if profile.security == Security::Reality {
                push_query(&mut query, "pbk", &profile.reality_public_key);
                push_query(&mut query, "sid", &profile.reality_short_id);
                push_query(&mut query, "spx", &profile.reality_spider_x);
            }
            push_query(
                &mut query,
                "type",
                &profile.transport.label().to_ascii_lowercase(),
            );
            for (key, value) in [
                ("sni", profile.sni.as_str()),
                ("host", profile.host.as_str()),
                ("authority", profile.grpc_authority.as_str()),
                ("path", profile.path.as_str()),
                ("fp", profile.fingerprint.as_str()),
                ("flow", profile.flow.as_str()),
                ("alpn", profile.alpn.as_str()),
                ("payload", profile.custom_payload.as_str()),
            ] {
                push_query(&mut query, key, value.trim());
            }
            if profile.transport == Transport::Xhttp {
                push_query(&mut query, "mode", profile.xhttp_mode_value());
                if let Some(extra) = profile.xhttp_extra.as_deref() {
                    push_query(&mut query, "extra", extra.trim());
                }
            } else {
                push_query(&mut query, "mode", profile.grpc_mode.trim());
            }
            if profile.allow_insecure {
                push_query(&mut query, "insecure", "1");
            }
            push_mux_query(&mut query, profile);
            Ok(format!(
                "vless://{}@{host}:{}{query}{fragment}",
                encode_component(&profile.credential),
                profile.port
            ))
        }
        Protocol::Trojan => {
            push_query(
                &mut query,
                "security",
                match profile.security {
                    Security::None => "none",
                    Security::Tls => "tls",
                    Security::Reality => "reality",
                },
            );
            if profile.security == Security::Reality {
                push_query(&mut query, "pbk", &profile.reality_public_key);
                push_query(&mut query, "sid", &profile.reality_short_id);
                push_query(&mut query, "spx", &profile.reality_spider_x);
            }
            push_query(
                &mut query,
                "type",
                &profile.transport.label().to_ascii_lowercase(),
            );
            for (key, value) in [
                ("sni", profile.sni.as_str()),
                ("host", profile.host.as_str()),
                ("path", profile.path.as_str()),
                ("alpn", profile.alpn.as_str()),
            ] {
                push_query(&mut query, key, value.trim());
            }
            if profile.transport == Transport::Xhttp {
                push_query(&mut query, "mode", profile.xhttp_mode_value());
                if let Some(extra) = profile.xhttp_extra.as_deref() {
                    push_query(&mut query, "extra", extra.trim());
                }
            }
            if profile.allow_insecure {
                push_query(&mut query, "insecure", "1");
            }
            push_mux_query(&mut query, profile);
            Ok(format!(
                "trojan://{}@{host}:{}{query}{fragment}",
                encode_component(&profile.credential),
                profile.port
            ))
        }
        Protocol::Ssh => {
            let username = profile.ssh_login_name();
            if username.is_empty() {
                return Err(String::from("SSH profiles need a login name to export"));
            }
            let password = profile.ssh_auth_password();
            let userinfo = if password.is_empty() {
                encode_component(username)
            } else {
                format!(
                    "{}:{}",
                    encode_component(username),
                    encode_component(password)
                )
            };
            Ok(format!(
                "ssh://{userinfo}@{host}:{}{fragment}",
                profile.port
            ))
        }
        Protocol::Socks5 | Protocol::Http => {
            let scheme = if profile.protocol == Protocol::Http {
                "http"
            } else {
                "socks5"
            };
            let userinfo = if profile.username.is_empty() && profile.credential.is_empty() {
                String::new()
            } else {
                format!(
                    "{}:{}@",
                    encode_component(&profile.username),
                    encode_component(&profile.credential)
                )
            };
            Ok(format!(
                "{scheme}://{userinfo}{host}:{}{fragment}",
                profile.port
            ))
        }
        Protocol::Slipstream | Protocol::SlipstreamSsh => {
            let ssh = profile.protocol == Protocol::SlipstreamSsh;
            let userinfo = if ssh {
                if profile.ssh_username.trim().is_empty() {
                    return Err(String::from(
                        "Slipstream + SSH profiles need an SSH username to export",
                    ));
                }
                if profile.ssh_password.is_empty() {
                    encode_component(profile.ssh_username.trim())
                } else {
                    format!(
                        "{}:{}",
                        encode_component(profile.ssh_username.trim()),
                        encode_component(profile.ssh_password.as_str())
                    )
                }
            } else {
                encode_component(profile.credential.as_str())
            };
            let mut query = String::new();
            // The outer auth token travels as `auth=` for the SSH variant (whose
            // user info carries the SSH login) and whenever the user info is
            // empty on the plain variant.
            if !profile.credential.trim().is_empty() && (ssh || userinfo.is_empty()) {
                push_query(&mut query, "auth", profile.credential.trim());
            }
            push_query(&mut query, "domain", profile.slipstream_domain.trim());
            if !profile.slipstream_resolvers.is_empty() {
                push_query(
                    &mut query,
                    "resolvers",
                    &profile.slipstream_resolvers.join(","),
                );
            }
            push_query(&mut query, "cc", profile.slipstream_congestion.trim());
            push_query(
                &mut query,
                "keepalive",
                &profile.slipstream_keep_alive_ms.to_string(),
            );
            if profile.slipstream_authoritative {
                push_query(&mut query, "authoritative", "1");
            }
            if let Some(mtu) = profile.mtu {
                push_query(&mut query, "mtu", &mtu.to_string());
            }
            push_query(&mut query, "sni", profile.sni.trim());
            push_query(&mut query, "alpn", profile.alpn.trim());
            push_query(&mut query, "pin", profile.slipstream_cert_pin.trim());
            push_query(
                &mut query,
                "socks_user",
                profile.slipstream_socks_username.trim(),
            );
            push_query(
                &mut query,
                "socks_pass",
                profile.slipstream_socks_password.as_str(),
            );
            if profile.slipstream_disable_gso {
                push_query(&mut query, "gso", "0");
            }
            if profile.allow_insecure {
                push_query(&mut query, "insecure", "1");
            }
            push_mux_query(&mut query, profile);
            let scheme = if ssh { "slipstream+ssh" } else { "slipstream" };
            Ok(format!(
                "{scheme}://{userinfo}@{host}:{}{query}{fragment}",
                profile.port
            ))
        }
        Protocol::Shadowsocks => {
            let method = profile.username.trim();
            if method.is_empty() || profile.credential.is_empty() {
                return Err(String::from(
                    "Shadowsocks profiles need a method and a password to export",
                ));
            }
            let credentials = format!("{method}:{}", profile.credential);
            let encoded = URL_SAFE_NO_PAD.encode(credentials.as_bytes());
            push_mux_query(&mut query, profile);
            Ok(format!(
                "ss://{encoded}@{host}:{}{query}{fragment}",
                profile.port
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::is_supported_shadowsocks_method;

    #[test]
    fn parses_vless_reality_uri() {
        let uri = "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?type=ws&security=reality&sni=www.microsoft.com&fp=chrome&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk%3D&sid=6ba7b810&spx=%2Ffallback&path=%2Fws&host=cdn.example.com&flow=xtls-rprx-vision&alpn=h2%2Chttp%2F1.1#Tokyo%20Edge";
        let profile = parse_uri(uri).expect("VLESS URI should parse");
        assert_eq!(profile.protocol, Protocol::Vless);
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.port, 443);
        assert_eq!(profile.name, "Tokyo Edge");
        assert_eq!(profile.transport, Transport::Ws);
        assert_eq!(profile.security, Security::Reality);
        assert_eq!(profile.sni, "www.microsoft.com");
        assert_eq!(profile.fingerprint, "chrome");
        assert_eq!(
            profile.reality_public_key,
            "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
        );
        assert_eq!(profile.reality_short_id, "6ba7b810");
        assert_eq!(profile.reality_spider_x, "/fallback");
        assert_eq!(profile.path, "/ws");
        assert_eq!(profile.host, "cdn.example.com");
        assert_eq!(profile.flow, "xtls-rprx-vision");
        assert_eq!(profile.alpn, "h2,http/1.1");
        assert_eq!(profile.credential, "8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8");
    }

    #[test]
    fn reality_uri_validation_rejects_bad_keys_and_short_ids() {
        let base = "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?security=reality&sni=www.microsoft.com&type=tcp";
        let good_key = "pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk%3D";
        let bad_key = parse_uri(&format!("{base}&pbk=abc")).expect_err("short key");
        assert!(bad_key.contains("32 bytes"), "{bad_key}");
        let bad_hex = parse_uri(&format!("{base}&{good_key}&sid=zz")).expect_err("bad hex");
        assert!(bad_hex.contains("hexadecimal"), "{bad_hex}");
        let long_sid =
            parse_uri(&format!("{base}&{good_key}&sid=0123456789abcdef01")).expect_err("long sid");
        assert!(long_sid.contains("16 hex digits"), "{long_sid}");
        let ok = parse_uri(&format!("{base}&{good_key}&sid=abcd&spx=%2F"))
            .expect("valid reality profile");
        assert_eq!(ok.reality_spider_x, "/");
    }

    #[test]
    fn exported_reality_uri_preserves_pbk_sid_and_spx() {
        let mut profile = parse_uri(
            "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?security=reality&sni=www.microsoft.com&pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk%3D&sid=6ba7b810&spx=%2Ffallback&fp=chrome#Reality",
        )
        .expect("reality fixture");
        let exported = export_uri(&profile).expect("export reality");
        assert!(exported.contains("security=reality"), "{exported}");
        assert!(
            exported.contains("pbk=CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk"),
            "{exported}"
        );
        assert!(exported.contains("sid=6ba7b810"), "{exported}");
        assert!(exported.contains("spx=%2Ffallback"), "{exported}");
        let round_trip = parse_uri(&exported).expect("exported reality parses");
        assert_eq!(round_trip.reality_public_key, profile.reality_public_key);
        assert_eq!(round_trip.reality_short_id, profile.reality_short_id);
        assert_eq!(round_trip.reality_spider_x, profile.reality_spider_x);
        profile.reality_spider_x = String::from("/other");
        assert!(
            export_uri(&profile)
                .expect("export")
                .contains("spx=%2Fother")
        );
    }

    #[test]
    fn bulk_import_keeps_good_lines_and_reports_bad_ones() {
        let block = concat!(
            "# my servers\n",
            "\n",
            "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@one.example.com:443?security=tls#One\n",
            "not-a-uri\n",
            "trojan://secret@two.example.com:443#Two\n",
            "   # indented comment\n",
            "socks5://user:pass@three.example.com:1080#Three\n",
        );
        let report = parse_profiles(block);
        assert_eq!(report.profiles.len(), 3, "{:?}", report.errors);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].line, 4);
        assert!(
            report.errors[0].describe().contains("line 4"),
            "{:?}",
            report.errors[0]
        );
        assert_eq!(report.skipped, 3, "comments and blank lines are skipped");
        assert_eq!(report.profiles[0].name, "One");
        assert_eq!(report.profiles[1].protocol, Protocol::Trojan);
        assert_eq!(report.profiles[2].protocol, Protocol::Socks5);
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
    fn parses_ws_percent_encoded_path() {
        let base = "vless://4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42@example.com:443?encryption=none&security=tls&type=ws";

        let profile =
            parse_uri(&format!("{base}&path=%2Fasta#Edge")).expect("ws path should parse");
        assert_eq!(profile.path, "/asta");

        let profile = parse_uri(&format!("{base}&path=%2Fws%3Fed%3D2048#Edge"))
            .expect("ws path with a decoded query suffix should parse");
        assert_eq!(profile.path, "/ws?ed=2048");

        // A subscription that was URL-encoded twice still resolves to the same
        // Upgrade route instead of requesting the literal `%2Fasta` path.
        let profile =
            parse_uri(&format!("{base}&path=%252Fasta#Edge")).expect("double-encoded path");
        assert_eq!(profile.path, "/asta");

        // The CDN speed profile form: path=%252fvless must request /vless,
        // not the literal /%2fvless.
        let profile =
            parse_uri(&format!("{base}&path=%252fvless#Edge")).expect("double-encoded vless path");
        assert_eq!(profile.path, "/vless");

        let profile = parse_uri(&format!("{base}&path=asta#Edge")).expect("relative ws path");
        assert_eq!(profile.path, "/asta");
    }

    #[test]
    fn parses_vmess_ws_percent_encoded_path() {
        let json = r#"{"v":"2","add":"vmess.example.com","port":"443","id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","net":"ws","path":"%2Fasta"}"#;
        let encoded = STANDARD.encode(json);
        let profile = parse_uri(&format!("vmess://{encoded}")).expect("VMess ws path");
        assert_eq!(profile.path, "/asta");

        let json = r#"{"v":"2","add":"vmess.example.com","port":"443","id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","net":"ws","path":"%252fvless"}"#;
        let encoded = STANDARD.encode(json);
        let profile =
            parse_uri(&format!("vmess://{encoded}")).expect("double-encoded VMess ws path");
        assert_eq!(profile.path, "/vless");
    }

    #[test]
    fn parses_vless_grpc_empty_authority_and_keeps_sni() {
        let uri = "vless://4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42@www.nagwa.com:8443?encryption=none&security=tls&sni=www.nagwa.com.khartoshtop.qzz.io&type=grpc&authority=&serviceName=GunService#Edge";
        let profile = parse_uri(uri).expect("VLESS gRPC URI should parse");
        assert_eq!(profile.transport, Transport::Grpc);
        assert_eq!(profile.sni, "www.nagwa.com.khartoshtop.qzz.io");
        assert_eq!(profile.path, "GunService");
        assert!(
            profile.grpc_authority.is_empty(),
            "an empty authority= must stay empty so the engine can fall back to sni"
        );
        let exported = export_uri(&profile).expect("profile should export");
        assert!(exported.contains("sni=www.nagwa.com.khartoshtop.qzz.io"));
        assert!(
            !exported.contains("authority="),
            "an empty authority must not be exported as a query parameter"
        );
    }

    #[test]
    fn parses_vless_grpc_service_name_and_multi_mode() {
        let uri = "vless://4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42@www.nagwa.com:8443?encryption=none&security=tls&sni=example.com&type=grpc&serviceName=vless-by-khartosh&mode=multi&authority=#Edge";
        let profile = parse_uri(uri).expect("VLESS gRPC URI should parse");
        assert_eq!(profile.transport, Transport::Grpc);
        assert_eq!(profile.path, "vless-by-khartosh");
        assert_eq!(profile.grpc_mode, "multi");
        assert_eq!(profile.grpc_authority, "");
        assert_eq!(profile.sni, "example.com");
        let exported = export_uri(&profile).expect("profile should export");
        assert!(exported.contains("mode=multi"));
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
    #[test]
    fn exported_vless_uri_round_trips_non_secret_fields() {
        let uri = "vless://8e1f5b2c-43d8-4f9a-9c2e-67a1d0b3f4a8@example.com:443?security=tls&type=ws&sni=www.example.com&host=cdn.example.com&path=%2Fws&fp=chrome&flow=xtls-rprx-vision&alpn=h2&insecure=1#Tokyo";
        let profile = parse_uri(uri).expect("vless parses");
        let exported = export_uri(&profile).expect("vless exports");
        assert!(exported.starts_with("vless://"));
        assert!(!exported.contains("\n"));
        let reparsed = parse_uri(&exported).expect("exported vless parses again");
        assert_eq!(reparsed.protocol, profile.protocol);
        assert_eq!(reparsed.address, profile.address);
        assert_eq!(reparsed.port, profile.port);
        assert_eq!(reparsed.transport, profile.transport);
        assert_eq!(reparsed.security, profile.security);
        assert_eq!(reparsed.sni, profile.sni);
        assert_eq!(reparsed.host, profile.host);
        assert_eq!(reparsed.path, profile.path);
        assert_eq!(reparsed.fingerprint, profile.fingerprint);
        assert_eq!(reparsed.flow, profile.flow);
        assert_eq!(reparsed.alpn, profile.alpn);
        assert_eq!(reparsed.allow_insecure, profile.allow_insecure);
        assert_eq!(reparsed.name, profile.name);
        assert_eq!(reparsed.credential, profile.credential);
    }

    #[test]
    fn exported_vmess_uri_round_trips_non_secret_fields() {
        let json = r#"{"v":"2","ps":"Test VMess","add":"vmess.example.com","port":"8443","id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","net":"ws","tls":"tls","sni":"vmess.example.com","host":"cdn.example.com","path":"/ray","fp":"chrome"}"#;
        let profile =
            parse_uri(&format!("vmess://{}", STANDARD.encode(json))).expect("vmess parses");
        let exported = export_uri(&profile).expect("vmess exports");
        let reparsed = parse_uri(&exported).expect("exported vmess parses again");
        assert_eq!(reparsed.protocol, profile.protocol);
        assert_eq!(reparsed.address, profile.address);
        assert_eq!(reparsed.port, profile.port);
        assert_eq!(reparsed.transport, profile.transport);
        assert_eq!(reparsed.sni, profile.sni);
        assert_eq!(reparsed.host, profile.host);
        assert_eq!(reparsed.path, profile.path);
        assert_eq!(reparsed.credential, profile.credential);
    }

    #[test]
    fn exported_ss_uri_round_trips_non_secret_fields() {
        // SIP002 with base64(method:password) user info.
        let encoded = URL_SAFE_NO_PAD.encode(b"aes-256-gcm:s3cret-pass");
        let sip002 = format!("ss://{encoded}@example.net:8388#Tokyo%20SS");
        let profile = parse_uri(&sip002).expect("SIP002 ss URI parses");
        assert_eq!(profile.protocol, Protocol::Shadowsocks);
        assert_eq!(profile.address, "example.net");
        assert_eq!(profile.port, 8388);
        assert_eq!(profile.username, "aes-256-gcm");
        assert_eq!(profile.credential, "s3cret-pass");
        assert_eq!(profile.security, Security::None);
        assert_eq!(profile.name, "Tokyo SS");

        let exported = export_uri(&profile).expect("ss exports");
        assert!(exported.starts_with("ss://"), "exported {exported}");
        let reparsed = parse_uri(&exported).expect("exported ss parses again");
        assert_eq!(reparsed.protocol, Protocol::Shadowsocks);
        assert_eq!(reparsed.address, profile.address);
        assert_eq!(reparsed.port, profile.port);
        assert_eq!(reparsed.username, profile.username);
        assert_eq!(reparsed.credential, profile.credential);
        assert_eq!(reparsed.name, profile.name);

        // Plain `ss://method:password@host:port` form.
        let plain = parse_uri("ss://chacha20-ietf-poly1305:p%40ss@example.org:443#Plain")
            .expect("plain ss URI parses");
        assert_eq!(plain.username, "chacha20-ietf-poly1305");
        assert_eq!(plain.credential, "p@ss");
        assert_eq!(plain.port, 443);

        // Legacy: the whole userinfo+server block is Base64.
        let legacy_payload = STANDARD.encode(b"aes-128-gcm:legacy-pass@legacy.example.com:8388");
        let legacy =
            parse_uri(&format!("ss://{legacy_payload}#Legacy")).expect("legacy ss URI parses");
        assert_eq!(legacy.address, "legacy.example.com");
        assert_eq!(legacy.port, 8388);
        assert_eq!(legacy.username, "aes-128-gcm");
        assert_eq!(legacy.credential, "legacy-pass");
        let reparsed = parse_uri(&export_uri(&legacy).expect("legacy exports"))
            .expect("exported legacy profile parses");
        assert_eq!(reparsed.credential, "legacy-pass");

        // Unsupported methods and plugins are rejected with clear errors.
        let bad = URL_SAFE_NO_PAD.encode(b"rc4-md5:pass");
        let error = parse_uri(&format!("ss://{bad}@example.net:8388"))
            .expect_err("stream cipher must be rejected");
        assert!(error.contains("unsupported Shadowsocks method"), "{error}");
        let plugin = format!("ss://{encoded}@example.net:8388/?plugin=obfs-local%3Bobfs%3Dhttp");
        let error = parse_uri(&plugin).expect_err("plugins must be rejected");
        assert!(error.contains("plugin"), "{error}");
    }

    #[test]
    fn exported_trojan_uri_round_trips_non_secret_fields() {
        let uri = "trojan://p%40ssw0rd@trojan.example.com:443?security=tls&type=tcp&sni=trojan.example.com&alpn=h2&insecure=1#Trojan%20Edge";
        let profile = parse_uri(uri).expect("trojan parses");
        assert_eq!(profile.protocol, Protocol::Trojan);
        assert_eq!(profile.credential, "p@ssw0rd");
        let exported = export_uri(&profile).expect("trojan exports");
        let reparsed = parse_uri(&exported).expect("exported trojan parses again");
        assert_eq!(reparsed.protocol, profile.protocol);
        assert_eq!(reparsed.address, profile.address);
        assert_eq!(reparsed.port, profile.port);
        assert_eq!(reparsed.credential, profile.credential);
        assert_eq!(reparsed.sni, profile.sni);
        assert_eq!(reparsed.alpn, profile.alpn);
        assert_eq!(reparsed.allow_insecure, profile.allow_insecure);
        assert_eq!(reparsed.name, profile.name);
    }

    #[test]
    fn trojan_rejects_ambiguous_user_info() {
        // The whole Trojan user info is the password, so a literal ':' would
        // otherwise be misread as a user/password pair.
        let error = parse_uri("trojan://user:pass@example.com:443")
            .expect_err("a colon in the Trojan password is ambiguous");
        assert!(error.contains("percent-encode"), "{error}");

        // A percent-encoded colon keeps the full password.
        let escaped = parse_uri("trojan://p%3Ass@example.com:443").expect("escaped colon parses");
        assert_eq!(escaped.protocol, Protocol::Trojan);
        assert_eq!(escaped.credential, "p:ss");
    }

    #[test]
    fn shadowsocks_credentials_accept_percent_encoded_base64_padding() {
        let encoded = STANDARD
            .encode(b"aes-256-gcm:s3cret-pass")
            .replace('=', "%3D");
        let profile = parse_uri(&format!("ss://{encoded}@example.net:8388#SS"))
            .expect("percent-encoded padding parses");
        assert_eq!(profile.protocol, Protocol::Shadowsocks);
        assert_eq!(profile.username, "aes-256-gcm");
        assert_eq!(profile.credential, "s3cret-pass");

        // Raw '=' padding keeps working as before.
        let raw = format!(
            "ss://{}@example.net:8388#SS",
            STANDARD.encode(b"aes-256-gcm:s3cret-pass")
        );
        let profile = parse_uri(&raw).expect("raw padding parses");
        assert_eq!(profile.credential, "s3cret-pass");
    }

    #[test]
    fn mux_settings_round_trip_through_uris() {
        let plain =
            parse_uri("vless://test@example.com:443?security=tls#Plain").expect("vless parses");
        assert!(!plain.mux_enabled);
        assert_eq!(
            plain.mux_concurrency,
            crate::models::DEFAULT_MUX_CONCURRENCY
        );

        let mut profile =
            parse_uri("vless://test@example.com:443?security=tls&type=ws&path=%2Fws#Mux")
                .expect("vless parses");
        profile.mux_enabled = true;
        profile.mux_concurrency = 32;
        let exported = export_uri(&profile).expect("vless exports");
        assert!(exported.contains("mux=1"), "{exported}");
        assert!(exported.contains("mux_concurrency=32"), "{exported}");
        let reparsed = parse_uri(&exported).expect("exported vless parses");
        assert!(reparsed.mux_enabled);
        assert_eq!(reparsed.mux_concurrency, 32);

        // Out-of-range values are clamped on import.
        let clamped = parse_uri("vless://test@example.com:443?mux=1&mux_concurrency=9999#C")
            .expect("vless parses");
        assert_eq!(clamped.mux_concurrency, crate::models::MAX_MUX_CONCURRENCY);

        // Shadowsocks keeps the mux parameters alongside its credentials.
        let sip002 = format!(
            "ss://{}@example.net:8388?mux=1&mux_concurrency=16#SS",
            URL_SAFE_NO_PAD.encode(b"aes-256-gcm:secret")
        );
        let ss = parse_uri(&sip002).expect("ss parses");
        assert!(ss.mux_enabled);
        assert_eq!(ss.mux_concurrency, 16);
        let reparsed = parse_uri(&export_uri(&ss).expect("ss exports")).expect("ss reparses");
        assert!(reparsed.mux_enabled);
        assert_eq!(reparsed.mux_concurrency, 16);

        // VMess carries mux inside its JSON body.
        let json = r#"{"add":"m.example.com","port":443,"id":"4b9d2f10-7c6e-4a21-8f3d-1e5c9a0b7d42","mux":true,"mux_concurrency":"12"}"#;
        let vmess = parse_uri(&format!("vmess://{}", STANDARD.encode(json))).expect("vmess parses");
        assert!(vmess.mux_enabled);
        assert_eq!(vmess.mux_concurrency, 12);
    }

    #[test]
    fn slipstream_mtu_parses_validates_and_round_trips() {
        let uri = "slipstream://t.example.com:53?domain=tunnel.example.com&mtu=1300";
        let profile = parse_uri(uri).expect("mtu parses");
        assert_eq!(profile.mtu, Some(1300));
        let exported = export_uri(&profile).expect("slipstream exports");
        assert!(exported.contains("mtu=1300"), "{exported}");
        assert_eq!(parse_uri(&exported).expect("reparse").mtu, Some(1300));

        let default = parse_uri("slipstream://t.example.com:53?domain=tunnel.example.com")
            .expect("default mtu");
        assert_eq!(default.mtu, None, "a missing mtu uses the runtime default");

        for invalid in ["mtu=511", "mtu=1401", "mtu=abc"] {
            let uri = format!("slipstream://t.example.com:53?domain=tunnel.example.com&{invalid}");
            assert!(parse_uri(&uri).is_err(), "{invalid} must be rejected");
        }
    }

    #[test]
    fn slipstream_uris_round_trip_through_export() {
        let uri = "slipstream://secret-token@t.example.com:53?domain=tunnel.example.com&resolvers=8.8.8.8:53,1.1.1.1:53&cc=cubic&keepalive=900&sni=front.example.com&alpn=h3,slipstream&insecure=1&authoritative=1&pin=sha256:abc#Slip%20Edge";
        let profile = parse_uri(uri).expect("slipstream parses");
        assert_eq!(profile.protocol, Protocol::Slipstream);
        assert_eq!(profile.address, "t.example.com");
        assert_eq!(profile.port, 53);
        assert_eq!(profile.credential, "secret-token");
        assert_eq!(profile.slipstream_domain, "tunnel.example.com");
        assert_eq!(
            profile.slipstream_resolvers,
            vec![String::from("8.8.8.8:53"), String::from("1.1.1.1:53")]
        );
        assert_eq!(profile.slipstream_congestion, "cubic");
        assert_eq!(profile.slipstream_keep_alive_ms, 900);
        assert!(profile.slipstream_authoritative);
        assert_eq!(profile.slipstream_cert_pin, "sha256:abc");
        assert_eq!(profile.sni, "front.example.com");
        assert_eq!(profile.alpn, "h3,slipstream");
        assert!(profile.allow_insecure);
        assert_eq!(
            profile.transport,
            Transport::Quic,
            "Slipstream imports must normalize to the QUIC transport"
        );
        assert_eq!(
            profile.security,
            Security::None,
            "the QUIC handshake owns TLS; the model has no outer security layer"
        );
        assert_eq!(profile.name, "Slip Edge");

        let exported = export_uri(&profile).expect("slipstream exports");
        assert!(exported.starts_with("slipstream://"), "{exported}");
        assert!(exported.contains("domain=tunnel.example.com"), "{exported}");
        let reparsed = parse_uri(&exported).expect("exported slipstream parses");
        assert_eq!(reparsed.protocol, Protocol::Slipstream);
        assert_eq!(reparsed.credential, profile.credential);
        assert_eq!(reparsed.slipstream_domain, profile.slipstream_domain);
        assert_eq!(reparsed.slipstream_resolvers, profile.slipstream_resolvers);
        assert_eq!(
            reparsed.slipstream_congestion,
            profile.slipstream_congestion
        );
        assert_eq!(
            reparsed.slipstream_keep_alive_ms,
            profile.slipstream_keep_alive_ms
        );
        assert_eq!(
            reparsed.slipstream_authoritative,
            profile.slipstream_authoritative
        );
        assert_eq!(reparsed.allow_insecure, profile.allow_insecure);
        assert_eq!(reparsed.sni, profile.sni);
        assert_eq!(reparsed.alpn, profile.alpn);

        // SOCKS5 auth, GSO, and dcubic round-trip through the query.
        let mut extras = profile.clone();
        extras.slipstream_congestion = String::from("dcubic");
        extras.slipstream_socks_username = String::from("alice");
        extras.slipstream_socks_password = String::from("p@ss word");
        extras.slipstream_disable_gso = true;
        let exported = export_uri(&extras).expect("slipstream exports");
        assert!(exported.contains("cc=dcubic"), "{exported}");
        assert!(exported.contains("socks_user=alice"), "{exported}");
        assert!(exported.contains("gso=0"), "{exported}");
        let reparsed = parse_uri(&exported).expect("exported slipstream parses");
        assert_eq!(reparsed.slipstream_congestion, "dcubic");
        assert_eq!(reparsed.slipstream_socks_username, "alice");
        assert_eq!(reparsed.slipstream_socks_password, "p@ss word");
        assert!(reparsed.slipstream_disable_gso);

        // The default is `-gso`; `gso=1` re-enables segmentation offload.
        let default_gso =
            parse_uri("slipstream://h:53?domain=t.example.com#G").expect("slipstream parses");
        assert!(default_gso.slipstream_disable_gso);
        let gso_on =
            parse_uri("slipstream://h:53?domain=t.example.com&gso=1#G").expect("slipstream parses");
        assert!(!gso_on.slipstream_disable_gso);

        // Missing tunnel domain is a clear error.
        let error = parse_uri("slipstream://host:53").expect_err("domain is required");
        assert!(error.contains("tunnel domain"), "{error}");
    }

    #[test]
    fn slipstream_keep_alive_clamps_to_ten_ms_with_fifty_ms_default() {
        let slow = parse_uri(
            "slipstream://token@t.example.com:53?domain=tunnel.example.com&keepalive=1#Slow",
        )
        .expect("slipstream uri");
        assert_eq!(
            slow.slipstream_keep_alive_ms,
            crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS
        );
        assert_eq!(crate::models::MIN_SLIPSTREAM_KEEP_ALIVE_MS, 10);
        assert_eq!(crate::models::DEFAULT_SLIPSTREAM_KEEP_ALIVE_MS, 50);

        let default =
            parse_uri("slipstream://token@t.example.com:53?domain=tunnel.example.com#Def")
                .expect("slipstream uri");
        assert_eq!(
            default.slipstream_keep_alive_ms,
            crate::models::DEFAULT_SLIPSTREAM_KEEP_ALIVE_MS
        );
    }

    #[test]
    fn slipstream_ssh_uris_carry_inner_ssh_credentials() {
        let uri =
            "slipstream+ssh://deploy:p%40ss@t.example.com:53?domain=tunnel.example.com#Bastion";
        let profile = parse_uri(uri).expect("slipstream+ssh parses");
        assert_eq!(profile.protocol, Protocol::SlipstreamSsh);
        assert_eq!(profile.ssh_username, "deploy");
        assert_eq!(profile.ssh_password, "p@ss");
        assert_eq!(profile.slipstream_domain, "tunnel.example.com");
        assert_eq!(profile.sni, "", "no SNI override was requested");

        let exported = export_uri(&profile).expect("slipstream+ssh exports");
        assert!(exported.starts_with("slipstream+ssh://"), "{exported}");
        let reparsed = parse_uri(&exported).expect("exported slipstream+ssh parses");
        assert_eq!(reparsed.protocol, Protocol::SlipstreamSsh);
        assert_eq!(reparsed.ssh_username, "deploy");
        assert_eq!(reparsed.ssh_password, "p@ss");
        assert_eq!(reparsed.slipstream_domain, "tunnel.example.com");
        assert_eq!(reparsed.credential, "");

        // The outer auth token round-trips as `auth=` for the SSH variant.
        let mut with_token = profile.clone();
        with_token.credential = String::from("outer-token");
        let exported = export_uri(&with_token).expect("slipstream+ssh exports");
        assert!(exported.contains("auth=outer-token"), "{exported}");
        let reparsed = parse_uri(&exported).expect("reparsed");
        assert_eq!(reparsed.credential, "outer-token");
        assert_eq!(reparsed.ssh_username, "deploy");
    }

    #[test]
    fn supported_shadowsocks_methods_are_aead_only() {
        assert!(is_supported_shadowsocks_method("aes-256-gcm"));
        assert!(is_supported_shadowsocks_method(" AES-128-GCM "));
        assert!(!is_supported_shadowsocks_method("rc4-md5"));
        assert!(!is_supported_shadowsocks_method(""));
        assert_eq!(crate::models::SHADOWSOCKS_METHODS.len(), 7);
    }

    #[test]
    fn component_encoding_escapes_only_non_unreserved_bytes() {
        assert_eq!(encode_component("abcXYZ019-._~"), "abcXYZ019-._~");
        assert_eq!(encode_component("p@ss:/?#[]"), "p%40ss%3A%2F%3F%23%5B%5D");
        // Every non-ASCII byte is escaped; percent-decoding restores the text.
        assert_eq!(encode_component("ÿ"), "%C3%BF");
        assert_eq!(
            percent_decode_str(&encode_component("päss wörd"))
                .decode_utf8()
                .expect("decodes"),
            "päss wörd"
        );
    }

    #[test]
    fn exported_ssh_uri_keeps_percent_encoded_credentials() {
        let profile =
            parse_uri("ssh://deploy:p%40ss@bastion.example.com:2222#Bastion").expect("ssh parses");
        let exported = export_uri(&profile).expect("ssh exports");
        assert!(exported.contains("%40"), "exported URI was {exported}");
        let reparsed = parse_uri(&exported).expect("exported ssh parses again");
        assert_eq!(reparsed.ssh_login_name(), "deploy");
        assert_eq!(reparsed.ssh_auth_password(), "p@ss");
        assert_eq!(reparsed.port, 2222);
    }

    #[test]
    fn parses_xhttp_transport_aliases_and_modes() {
        for (mode, expected) in [
            ("packet-up", "packet-up"),
            ("stream-one", "stream-one"),
            ("stream-up", "stream-up"),
            ("", "auto"),
        ] {
            let uri = format!(
                "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=xhttp&security=tls&sni=front.example.com&host=cdn.example.com&path=%2Fsplit&mode={mode}#node"
            );
            let profile = parse_uri(&uri).expect("xhttp vless parses");
            assert_eq!(profile.transport, Transport::Xhttp);
            assert_eq!(profile.path, "/split");
            assert_eq!(profile.host, "cdn.example.com");
            assert_eq!(profile.xhttp_mode.as_deref(), Some(expected));
            assert_eq!(profile.grpc_mode, "", "xhttp mode must not leak into grpc");
        }

        let alias = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=splithttp&security=tls&sni=front.example.com#node";
        let profile = parse_uri(alias).expect("splithttp alias parses");
        assert_eq!(profile.transport, Transport::Xhttp);
        assert_eq!(profile.path, "/");
        assert_eq!(profile.host, "front.example.com");
        assert_eq!(profile.xhttp_mode.as_deref(), Some("auto"));
    }

    #[test]
    fn xhttp_extra_is_decoded_and_round_trips() {
        let uri = "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=xhttp&security=tls&sni=front.example.com&host=cdn.example.com&path=%2Fsplit&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22scMaxEachPostBytes%22%3A1000000%7D#node";
        let profile = parse_uri(uri).expect("xhttp vless parses");
        let extra = profile.xhttp_extra.as_deref().expect("extra");
        let value: serde_json::Value = serde_json::from_str(extra).expect("extra json");
        assert_eq!(value["xPaddingBytes"], "100-1000");
        assert_eq!(value["scMaxEachPostBytes"], 1000000);

        let exported = export_uri(&profile).expect("xhttp vless exports");
        assert!(exported.contains("type=xhttp"), "{exported}");
        assert!(exported.contains("mode=packet-up"), "{exported}");
        let reparsed = parse_uri(&exported).expect("exported xhttp parses");
        assert_eq!(reparsed.path, profile.path);
        assert_eq!(reparsed.host, profile.host);
        assert_eq!(reparsed.xhttp_mode, profile.xhttp_mode);
        assert_eq!(reparsed.xhttp_extra, profile.xhttp_extra);

        let grpc = parse_uri(
            "vless://11111111-1111-1111-1111-111111111111@example.com:443?type=grpc&security=tls&sni=front.example.com&path=svc&mode=multi#node",
        )
        .expect("grpc parses");
        assert_eq!(grpc.grpc_mode, "multi");
        assert!(
            export_uri(&grpc)
                .expect("grpc exports")
                .contains("mode=multi")
        );
    }

    #[test]
    fn trojan_xhttp_keeps_security_and_round_trips() {
        let uri = "trojan://secret@example.com:443?type=xhttp&security=none&sni=front.example.com&host=cdn.example.com&path=%2Fsplit&mode=stream-up&extra=%7B%22scMinPostsIntervalMs%22%3A25%7D#node";
        let profile = parse_uri(uri).expect("trojan xhttp parses");
        assert_eq!(profile.transport, Transport::Xhttp);
        assert_eq!(profile.security, Security::None);
        let exported = export_uri(&profile).expect("trojan xhttp exports");
        assert!(exported.contains("security=none"), "{exported}");
        assert!(exported.contains("type=xhttp"), "{exported}");
        let reparsed = parse_uri(&exported).expect("exported trojan xhttp parses");
        assert_eq!(reparsed.xhttp_mode, profile.xhttp_mode);
        assert_eq!(reparsed.xhttp_extra, profile.xhttp_extra);

        let plain = parse_uri("trojan://secret@example.com:443#node").expect("trojan tcp");
        assert_eq!(plain.transport, Transport::Tcp);
    }

    #[test]
    fn vmess_xhttp_reads_mode_and_extra() {
        use base64::Engine as _;
        let json = serde_json::json!({
            "v": "2",
            "ps": "node",
            "add": "example.com",
            "port": "443",
            "id": "11111111-1111-1111-1111-111111111111",
            "net": "xhttp",
            "tls": "tls",
            "sni": "front.example.com",
            "host": "cdn.example.com",
            "path": "/split",
            "mode": "packet-up",
            "extra": { "xPaddingBytes": "100-1000" }
        });
        let encoded = STANDARD.encode(json.to_string());
        let profile = parse_uri(&format!("vmess://{encoded}")).expect("vmess xhttp parses");
        assert_eq!(profile.transport, Transport::Xhttp);
        assert_eq!(profile.xhttp_mode.as_deref(), Some("packet-up"));
        assert_eq!(profile.path, "/split");
        assert_eq!(profile.host, "cdn.example.com");
        let extra = profile.xhttp_extra.as_deref().expect("extra");
        let value: serde_json::Value = serde_json::from_str(extra).expect("extra json");
        assert_eq!(value["xPaddingBytes"], "100-1000");

        let exported = export_uri(&profile).expect("vmess xhttp exports");
        let reparsed = parse_uri(&exported).expect("exported vmess xhttp parses");
        assert_eq!(reparsed.transport, Transport::Xhttp);
        assert_eq!(reparsed.xhttp_mode, profile.xhttp_mode);
        assert_eq!(reparsed.xhttp_extra, profile.xhttp_extra);
    }

    #[test]
    fn tolerant_share_links_normalize_fragment_query_and_path() {
        let raw_fragment = "vless://767145c2-4bbc-427b-8d57-a23d91c531fa@www.nagwa.com:2096/?security=tls&encryption=none&headerType=none&type=ws&path=%252f&sni=www.nagwa.com.khartoshtop.qzz.io&flow=none&host=www.nagwa.com.khartoshtop.qzz.io&fp=chrome&alpn=http%2f1.1#e& By RA3D";
        let encoded_fragment = "vless://767145c2-4bbc-427b-8d57-a23d91c531fa@www.nagwa.com:2096?security=tls&type=ws&sni=www.nagwa.com.khartoshtop.qzz.io&host=www.nagwa.com.khartoshtop.qzz.io&path=%2F&fp=chrome&alpn=http%2F1.1#e%26%20By%20RA3D";
        for uri in [raw_fragment, encoded_fragment] {
            let profile = parse_uri(uri).expect("tolerant share link parses");
            assert_eq!(profile.name, "e& By RA3D");
            assert_eq!(profile.path, "/");
            assert_eq!(profile.alpn, "http/1.1");
            assert_eq!(profile.sni, "www.nagwa.com.khartoshtop.qzz.io");
            assert!(profile.flow.is_empty(), "flow=none must map to no flow");
            assert_eq!(profile.host, "www.nagwa.com.khartoshtop.qzz.io");
            assert_eq!(profile.transport, Transport::Ws);
        }
    }

    #[test]
    fn multiple_links_on_one_line_split_only_at_scheme_boundaries() {
        let text = "vless://id@one.example:443?security=tls#e& By RA3D trojan://secret@two.example:443#Second";
        let links = split_link_text(text);
        assert_eq!(links.len(), 2);
        assert!(links[0].ends_with("#e& By RA3D"));
        assert!(links[1].starts_with("trojan://"));

        let report = parse_profiles(text);
        assert_eq!(report.profiles.len(), 2);
        assert_eq!(report.profiles[0].name, "e& By RA3D");
        assert_eq!(report.profiles[1].name, "Second");
    }
}
