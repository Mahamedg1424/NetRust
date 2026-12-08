//! Free Nodes directory: multi-country subscription resolution and local
//! latency benchmarking.
//!
//! The primary source is V2Nodes, whose homepage exposes a short-lived
//! subscription key. The global feed and per-country feeds both require that
//! key, so the key is resolved lazily and cached for ten minutes. The built-in
//! OpenKeys source is crawled from its public HTML directory, and enabled
//! fallback feeds are parsed as raw subscriptions. Fetches and pings are
//! blocking and belong on a worker thread; the desktop page and the Android
//! host already call them that way.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{Profile, Protocol, Transport};
use crate::{http, parser, storage};

/// Profile group used when a free node is saved or connected.
pub const FREE_NODES_GROUP: &str = "Free Nodes";

const V2NODES_HOME: &str = "https://www.v2nodes.com/";
const V2NODES_FEED_BASE: &str = "https://www.v2nodes.com/subscriptions/country";
const V2NODES_KEY_TTL: Duration = Duration::from_secs(600);
const OPENKEYS_NAME: &str = "OpenKeys";
const OPENKEYS_HOME: &str = "https://openkeys.net/";
const OPENKEYS_PAGE_BASE: &str = "https://openkeys.net/protocols";
const OPENKEYS_DETAIL_BASE: &str = "https://openkeys.net/key";
const OPENKEYS_PROTOCOLS: &[&str] = &["vless", "trojan", "outline"];
const OPENKEYS_MAX_PAGES: u32 = 5;
const OPENKEYS_TIMEOUT: Duration = Duration::from_secs(8);
const OPENKEYS_DETAIL_WORKERS: usize = 15;
const OPENKEYS_MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
const SOURCES_SCHEMA_VERSION: u32 = 2;
const MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCES: usize = 64;
const MAX_SOURCE_NAME: usize = 80;
const MAX_SOURCE_URL: usize = 2048;
const PING_WORKERS: usize = 25;
const FETCH_WORKERS: usize = 8;
const NODE_CACHE_LIMIT: usize = 20_000;

/// Built-in fallback URLs that used to be shipped but now return HTTP 404.
/// They are removed from both the defaults and any previously saved list.
const LEGACY_SOURCE_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray.txt",
];

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const BROWSER_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";
const BROWSER_LANGUAGE: &str = "en-US,en;q=0.9";

/// One downloadable free node ready for the desktop or Android directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeNode {
    /// Stable opaque identifier derived from the protocol, endpoint, and
    /// credential. Never contains the credential itself.
    pub id: String,
    /// Parsed profile. Its `id` is zero until the host saves it.
    pub profile: Profile,
    /// ISO 3166-1 alpha-2 exit country, or `UN` for an unknown/global row.
    pub country_code: String,
    /// Display name for the exit country.
    pub country_name: String,
    /// Feed that supplied the node (`V2Nodes`, `OpenKeys`, or a fallback source name).
    pub source_name: String,
    /// Last locally measured TCP latency in milliseconds.
    pub latency_ms: Option<u32>,
}

/// One user-managed fallback subscription source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeNodeSource {
    /// Display name shown in the Sources modal.
    pub name: String,
    /// HTTPS subscription URL.
    pub url: String,
    /// Disabled sources are kept but skipped during a fetch.
    pub enabled: bool,
}

/// One country entry offered by the country selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeNodeCountry {
    /// ISO 3166-1 alpha-2 code.
    pub code: String,
    /// English country name.
    pub name: String,
}

/// Latency result for one node id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreeNodePing {
    /// Node id that was measured.
    pub id: String,
    /// Measured TCP connect time; `None` when the node is unknown or timed out.
    pub latency_ms: Option<u32>,
}

/// Every displayable field of one free-node profile.
///
/// This mirrors the V2Nodes parameter breakdown so the desktop and Android
/// inspectors render the same values. Credentials are intentionally included:
/// the inspector is only shown after an explicit user action and the value is
/// never logged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreeNodeDetails {
    pub protocol_type: String,
    pub server: String,
    pub port: String,
    pub credential: String,
    pub method: String,
    pub flow: String,
    pub encryption: String,
    pub security: String,
    pub sni: String,
    pub alpn: String,
    pub network: String,
    pub fingerprint: String,
    pub header_type: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub path: String,
    pub host_header: String,
    pub service_name: String,
    pub mode: String,
    pub remark: String,
    pub share_uri: String,
}

impl FreeNodeDetails {
    /// Build the inspector view for a parsed profile.
    pub fn from_profile(profile: &Profile) -> Self {
        let method = if profile.protocol == Protocol::Shadowsocks {
            profile.username.clone()
        } else {
            String::new()
        };
        let encryption = match profile.protocol {
            Protocol::Shadowsocks => method.clone(),
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan => String::from("none"),
            _ => String::new(),
        };
        let mode = match profile.transport {
            Transport::Xhttp => profile.xhttp_mode_value().to_owned(),
            Transport::Grpc => profile.grpc_mode.clone(),
            _ => String::new(),
        };
        let service_name = if profile.transport == Transport::Grpc {
            profile.path.clone()
        } else {
            String::new()
        };
        let header_type = if profile.transport == Transport::Tcp {
            String::from("none")
        } else {
            String::new()
        };
        Self {
            protocol_type: profile.protocol.label().to_owned(),
            server: profile.address.clone(),
            port: profile.port.to_string(),
            credential: profile.credential.clone(),
            method,
            flow: profile.flow.clone(),
            encryption,
            security: profile.security.display().to_owned(),
            sni: profile.sni.clone(),
            alpn: profile.alpn.clone(),
            network: profile.transport.display().to_owned(),
            fingerprint: profile.fingerprint.clone(),
            header_type,
            reality_public_key: profile.reality_public_key.clone(),
            reality_short_id: profile.reality_short_id.clone(),
            path: profile.path.clone(),
            host_header: profile.host.clone(),
            service_name,
            mode,
            remark: clean_remark(&profile.name),
            share_uri: parser::export_uri(profile).unwrap_or_default(),
        }
    }
}

struct FeedJob {
    source_name: String,
    url: String,
    forced: Option<(String, String)>,
}

struct FeedPayload {
    source_name: String,
    forced: Option<(String, String)>,
    payload: Result<String, String>,
}

#[derive(Serialize, Deserialize)]
struct SourcesDocument {
    schema_version: u32,
    sources: Vec<FreeNodeSource>,
}

/// Country table used by the selector and by remark/flag inference.
const COUNTRIES: &[(&str, &str)] = &[
    ("AE", "United Arab Emirates"),
    ("AL", "Albania"),
    ("AR", "Argentina"),
    ("AT", "Austria"),
    ("AU", "Australia"),
    ("AZ", "Azerbaijan"),
    ("BD", "Bangladesh"),
    ("BE", "Belgium"),
    ("BG", "Bulgaria"),
    ("BR", "Brazil"),
    ("BY", "Belarus"),
    ("CA", "Canada"),
    ("CH", "Switzerland"),
    ("CL", "Chile"),
    ("CY", "Cyprus"),
    ("CZ", "Czechia"),
    ("DE", "Germany"),
    ("DK", "Denmark"),
    ("EE", "Estonia"),
    ("EG", "Egypt"),
    ("ES", "Spain"),
    ("FI", "Finland"),
    ("FR", "France"),
    ("GB", "United Kingdom"),
    ("GE", "Georgia"),
    ("GR", "Greece"),
    ("HK", "Hong Kong"),
    ("HR", "Croatia"),
    ("HU", "Hungary"),
    ("ID", "Indonesia"),
    ("IE", "Ireland"),
    ("IL", "Israel"),
    ("IN", "India"),
    ("IS", "Iceland"),
    ("IT", "Italy"),
    ("JP", "Japan"),
    ("KE", "Kenya"),
    ("KR", "South Korea"),
    ("KZ", "Kazakhstan"),
    ("LK", "Sri Lanka"),
    ("LT", "Lithuania"),
    ("LU", "Luxembourg"),
    ("LV", "Latvia"),
    ("MD", "Moldova"),
    ("MT", "Malta"),
    ("MX", "Mexico"),
    ("MY", "Malaysia"),
    ("NG", "Nigeria"),
    ("NL", "Netherlands"),
    ("NO", "Norway"),
    ("NZ", "New Zealand"),
    ("PH", "Philippines"),
    ("PK", "Pakistan"),
    ("PL", "Poland"),
    ("PT", "Portugal"),
    ("RO", "Romania"),
    ("RS", "Serbia"),
    ("RU", "Russia"),
    ("SA", "Saudi Arabia"),
    ("SE", "Sweden"),
    ("SG", "Singapore"),
    ("SI", "Slovenia"),
    ("SK", "Slovakia"),
    ("TH", "Thailand"),
    ("TR", "Turkey"),
    ("TW", "Taiwan"),
    ("UA", "Ukraine"),
    ("US", "United States"),
    ("UZ", "Uzbekistan"),
    ("VN", "Vietnam"),
    ("ZA", "South Africa"),
];

/// Extra remark spellings that do not match the ISO code or country name.
const ALIASES: &[(&str, &str)] = &[
    ("AMERICA", "US"),
    ("BRITAIN", "GB"),
    ("DUBAI", "AE"),
    ("EMIRATES", "AE"),
    ("ENGLAND", "GB"),
    ("HOLLAND", "NL"),
    ("SOUTH KOREA", "KR"),
    ("TURKIYE", "TR"),
    ("UAE", "AE"),
    ("UK", "GB"),
    ("USA", "US"),
];

struct V2NodesHome {
    key: Option<String>,
    countries: Vec<FreeNodeCountry>,
    fetched_at: Instant,
}

static V2NODES_HOME_CACHE: OnceLock<Mutex<Option<V2NodesHome>>> = OnceLock::new();
static NODE_CACHE: OnceLock<Mutex<HashMap<String, FreeNode>>> = OnceLock::new();

/// Countries currently listed by the V2Nodes homepage, unioned with countries
/// that already supplied at least one cached node. The global bucket is added
/// by the host UI, not here.
pub fn free_node_countries() -> Vec<FreeNodeCountry> {
    let mut countries: HashMap<String, String> = HashMap::new();
    for country in cached_active_countries() {
        countries.insert(country.code, country.name);
    }
    let cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    for node in cache.values() {
        if node.country_code == "UN" {
            continue;
        }
        countries
            .entry(node.country_code.clone())
            .or_insert_with(|| node.country_name.clone());
    }
    let mut countries: Vec<FreeNodeCountry> = countries
        .into_iter()
        .map(|(code, name)| FreeNodeCountry { code, name })
        .collect();
    countries.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.code.cmp(&right.code))
    });
    countries
}

fn cached_active_countries() -> Vec<FreeNodeCountry> {
    let cache = V2NODES_HOME_CACHE.get_or_init(|| Mutex::new(None));
    let cache = cache.lock().unwrap_or_else(|error| error.into_inner());
    cache
        .as_ref()
        .map(|home| home.countries.clone())
        .unwrap_or_default()
}

/// English display name for an ISO code, or `Global` when unknown.
pub fn free_node_country_name(code: &str) -> String {
    let code = code.trim().to_ascii_uppercase();
    static_country_name(&code)
        .map(str::to_owned)
        .unwrap_or_else(|| String::from("Global"))
}

fn static_country_name(code: &str) -> Option<&'static str> {
    COUNTRIES
        .iter()
        .find(|(candidate, _)| *candidate == code)
        .map(|(_, name)| *name)
}

/// Built-in fallback feeds used when V2Nodes is unreachable.
pub fn default_free_node_sources() -> Vec<FreeNodeSource> {
    vec![
        FreeNodeSource {
            name: String::from("Barry V2ray Configs"),
            url: String::from(
                "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
            ),
            enabled: true,
        },
        FreeNodeSource {
            name: String::from("Mahdibland Eternity"),
            url: String::from(
                "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
            ),
            enabled: true,
        },
        FreeNodeSource {
            name: String::from(OPENKEYS_NAME),
            url: String::from(OPENKEYS_HOME),
            enabled: true,
        },
    ]
}

/// True for the built-in OpenKeys crawler source. It is enabled and disabled
/// like a feed, but fetched by the HTML crawler instead of the raw-feed reader.
fn is_openkeys_source(source: &FreeNodeSource) -> bool {
    let url = source.url.trim();
    url == OPENKEYS_HOME.trim_end_matches('/') || url.starts_with(OPENKEYS_HOME)
}

fn built_in_openkeys_source() -> FreeNodeSource {
    FreeNodeSource {
        name: String::from(OPENKEYS_NAME),
        url: String::from(OPENKEYS_HOME),
        enabled: true,
    }
}

fn migrate_legacy_sources(sources: Vec<FreeNodeSource>) -> Vec<FreeNodeSource> {
    let mut removed_legacy = false;
    let mut kept: Vec<FreeNodeSource> = sources
        .into_iter()
        .filter(|source| {
            let legacy = LEGACY_SOURCE_URLS
                .iter()
                .any(|url| source.url.trim() == *url);
            removed_legacy |= legacy;
            !legacy
        })
        .collect();
    if removed_legacy {
        let mut merged = default_free_node_sources();
        for source in kept {
            if !merged.iter().any(|candidate| candidate.url == source.url) {
                merged.push(source);
            }
        }
        return merged;
    }
    if !kept.iter().any(is_openkeys_source) {
        kept.push(built_in_openkeys_source());
    }
    kept
}

/// Path of the persisted fallback-source list.
pub fn free_node_sources_path() -> Result<PathBuf, String> {
    Ok(storage::config_dir()?.join("free_node_sources.json"))
}

/// Load the persisted fallback sources, or the built-in defaults on first run.
pub fn get_free_node_sources() -> Result<Vec<FreeNodeSource>, String> {
    let path = free_node_sources_path()?;
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(default_free_node_sources());
        }
        Err(error) => return Err(format!("Could not inspect {}: {error}", path.display())),
    };
    if metadata.len() > 512 * 1024 {
        return Err(String::from(
            "free_node_sources.json is larger than 512 KiB",
        ));
    }
    let bytes = std::fs::read(&path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    let document: SourcesDocument = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Invalid free_node_sources.json: {error}"))?;
    if document.schema_version > SOURCES_SCHEMA_VERSION {
        return Err(format!(
            "free_node_sources.json schema {} is newer than supported schema {SOURCES_SCHEMA_VERSION}",
            document.schema_version
        ));
    }
    let sources = if document.schema_version < SOURCES_SCHEMA_VERSION {
        migrate_legacy_sources(document.sources)
    } else {
        document.sources
    };
    normalize_sources(sources)
}

/// Persist the fallback source list atomically.
pub fn save_free_node_sources(sources: Vec<FreeNodeSource>) -> Result<(), String> {
    let sources = normalize_sources(sources)?;
    let document = SourcesDocument {
        schema_version: SOURCES_SCHEMA_VERSION,
        sources,
    };
    storage::write_private_json(&free_node_sources_path()?, &document)
}

/// Fetch the global feed or one country feed, deduplicated and sorted.
///
/// A global request fans out across the V2Nodes global feed, the top country
/// feeds, and every enabled fallback feed in parallel. A country request asks
/// V2Nodes for that country and merges matching rows from the process cache,
/// so each country shows every node discovered by earlier global fetches.
pub fn fetch_free_nodes(country_code: Option<String>) -> Result<Vec<FreeNode>, String> {
    let requested = country_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map(|code| code.to_ascii_uppercase())
        .filter(|code| code != "ALL" && code != "UN");
    let country = requested
        .as_deref()
        .map(|code| (code.to_owned(), free_node_country_name(code)));

    let mut collected = Vec::new();
    let mut errors = Vec::new();
    let mut jobs = Vec::new();
    let user_agent = format!("NetRust/{}", env!("CARGO_PKG_VERSION"));

    match v2nodes_home() {
        Ok((key, active_countries)) => {
            if let Some((code, name)) = &country {
                jobs.push(FeedJob {
                    source_name: String::from("V2Nodes"),
                    url: v2nodes_feed_url(&code.to_ascii_lowercase(), &key),
                    forced: Some((code.clone(), name.clone())),
                });
            } else {
                jobs.push(FeedJob {
                    source_name: String::from("V2Nodes"),
                    url: v2nodes_feed_url("all", &key),
                    forced: None,
                });
                for active in active_countries {
                    jobs.push(FeedJob {
                        source_name: String::from("V2Nodes"),
                        url: v2nodes_feed_url(&active.code.to_ascii_lowercase(), &key),
                        forced: Some((active.code, active.name)),
                    });
                }
            }
        }
        Err(error) => errors.push(error),
    }

    let fallbacks: Vec<FreeNodeSource> = get_free_node_sources()
        .unwrap_or_else(|_| default_free_node_sources())
        .into_iter()
        .filter(|source| source.enabled)
        .collect();
    let openkeys_enabled = fallbacks.iter().any(is_openkeys_source);
    if country.is_none() {
        for source in fallbacks
            .iter()
            .filter(|source| !is_openkeys_source(source))
        {
            jobs.push(FeedJob {
                source_name: source.name.clone(),
                url: source.url.clone(),
                forced: None,
            });
        }
    }

    collect_jobs(jobs, &user_agent, &mut collected, &mut errors);

    if country.is_none() && openkeys_enabled {
        match crawl_openkeys() {
            Ok(mut nodes) => collected.append(&mut nodes),
            Err(error) => errors.push(format!("{OPENKEYS_NAME}: {error}")),
        }
    }

    if let Some((code, _)) = &country {
        let mut cached = cached_country_nodes(code);
        cached.extend(collected);
        collected = cached;
        if collected.is_empty() {
            let fallback_jobs: Vec<FeedJob> = fallbacks
                .iter()
                .filter(|source| !is_openkeys_source(source))
                .map(|source| FeedJob {
                    source_name: source.name.clone(),
                    url: source.url.clone(),
                    forced: None,
                })
                .collect();
            let mut fallback_nodes = Vec::new();
            collect_jobs(fallback_jobs, &user_agent, &mut fallback_nodes, &mut errors);
            fallback_nodes.retain(|node| node.country_code == *code);
            collected = fallback_nodes;
        }
    }

    let mut nodes = deduplicate(collected);
    nodes.sort_by_key(|node| protocol_priority(node.profile.protocol));
    if nodes.is_empty() {
        return Err(if errors.is_empty() {
            String::from("no free nodes are available")
        } else {
            format!("no free nodes could be loaded: {}", errors.join("; "))
        });
    }
    cache_nodes(&nodes);
    Ok(nodes)
}

fn v2nodes_feed_url(slug: &str, key: &str) -> String {
    format!("{V2NODES_FEED_BASE}/{slug}/?key={key}")
}

#[derive(Clone, Debug)]
struct OpenKeysLink {
    id: String,
    title: String,
}

fn openkeys_list_url(protocol: &str, page: u32) -> String {
    format!("{OPENKEYS_PAGE_BASE}/{protocol}/?protocol={protocol}&page={page}")
}

fn openkeys_get(url: &str) -> Result<String, String> {
    http::get_text_with_timeout(
        url,
        BROWSER_USER_AGENT,
        BROWSER_ACCEPT,
        Some(BROWSER_LANGUAGE),
        OPENKEYS_MAX_PAGE_BYTES,
        OPENKEYS_TIMEOUT,
    )
}

/// Crawl the enabled OpenKeys HTML directory. Listing pages are read in order
/// so a missing next-page link or an empty page stops that protocol early;
/// detail pages are then fetched by a bounded worker pool.
fn crawl_openkeys() -> Result<Vec<FreeNode>, String> {
    let mut links: Vec<OpenKeysLink> = Vec::new();
    let mut seen = HashSet::new();
    let mut errors = Vec::new();
    for protocol in OPENKEYS_PROTOCOLS {
        for page in 1..=OPENKEYS_MAX_PAGES {
            let url = openkeys_list_url(protocol, page);
            let html = match openkeys_get(&url) {
                Ok(html) => html,
                Err(error) => {
                    errors.push(format!("{protocol} page {page}: {error}"));
                    break;
                }
            };
            let (mut page_links, has_next) = extract_openkeys_cards(&html, page);
            if page_links.is_empty() {
                break;
            }
            page_links.retain(|link| seen.insert(link.id.clone()));
            links.extend(page_links);
            if !has_next {
                break;
            }
        }
    }
    if links.is_empty() {
        return Err(if errors.is_empty() {
            String::from("no online keys were listed")
        } else {
            format!("no online keys were listed: {}", errors.join("; "))
        });
    }

    let (nodes, detail_errors) = fetch_openkeys_details(links);
    if nodes.is_empty() {
        let mut message = String::from("no key details could be parsed");
        if let Some(error) = detail_errors.into_iter().next() {
            message.push_str(": ");
            message.push_str(&error);
        }
        return Err(message);
    }
    Ok(nodes)
}

fn extract_openkeys_cards(html: &str, page: u32) -> (Vec<OpenKeysLink>, bool) {
    let mut links = Vec::new();
    let mut seen = HashSet::new();
    let mut offset = 0;
    while let Some(start) = openkeys_card_marker(html, offset) {
        let next = openkeys_card_marker(html, start + 1).unwrap_or(html.len());
        let card = &html[start..next];
        offset = start + 1;
        if !card.contains("Online") || card.contains("Offline") {
            continue;
        }
        let Some(key_start) = card.find("/key/") else {
            continue;
        };
        let id: String = card[key_start + "/key/".len()..]
            .chars()
            .take_while(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_')
            })
            .collect();
        if id.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        let title = openkeys_card_title(card).unwrap_or_else(|| format!("OpenKeys #{id}"));
        links.push(OpenKeysLink { id, title });
    }
    let next_page = format!("page={}", page + 1);
    let has_next = page < OPENKEYS_MAX_PAGES && html.contains(&next_page);
    (links, has_next)
}

/// OpenKeys renders cards as `class="card"` or `class="card mb-3"`; the
/// nested `card-body`/`card-footer` classes must not split the outer card.
fn openkeys_card_marker(html: &str, from: usize) -> Option<usize> {
    let needle = "class=\"card";
    let mut offset = from;
    while let Some(found) = html[offset..].find(needle) {
        let at = offset + found;
        let after = html[at + needle.len()..].chars().next();
        if matches!(after, Some(' ') | Some('"') | Some('>')) {
            return Some(at);
        }
        offset = at + needle.len();
    }
    None
}

fn openkeys_card_title(card: &str) -> Option<String> {
    let start = card.find("<h3")?;
    let open = card[start..].find('>')? + start;
    let rest = &card[open + 1..];
    let end = rest.find("</h3>")?;
    let title = decode_html_entities(&strip_html_tags(&rest[..end]));
    let title = title.trim();
    if title.is_empty() {
        None
    } else {
        Some(title.to_owned())
    }
}

fn fetch_openkeys_details(links: Vec<OpenKeysLink>) -> (Vec<FreeNode>, Vec<String>) {
    let count = links.len();
    let queue = Arc::new(Mutex::new(links));
    let output = Arc::new(Mutex::new(Vec::with_capacity(count)));
    let errors = Arc::new(Mutex::new(Vec::new()));
    let workers = OPENKEYS_DETAIL_WORKERS.min(count);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let output = Arc::clone(&output);
        let errors = Arc::clone(&errors);
        handles.push(std::thread::spawn(move || {
            loop {
                let link = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.pop()
                };
                let Some(link) = link else {
                    break;
                };
                let url = format!("{OPENKEYS_DETAIL_BASE}/{}/", link.id);
                let html = match openkeys_get(&url) {
                    Ok(html) => html,
                    Err(error) => {
                        errors
                            .lock()
                            .unwrap_or_else(|error| error.into_inner())
                            .push(format!("{} detail: {error}", link.title));
                        continue;
                    }
                };
                let Some(uri) = extract_openkeys_config(&html) else {
                    errors
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .push(format!("{} detail: no supported URI", link.title));
                    continue;
                };
                let Ok(profile) = parser::parse_uri(&uri) else {
                    errors
                        .lock()
                        .unwrap_or_else(|error| error.into_inner())
                        .push(format!("{} detail: invalid URI", link.title));
                    continue;
                };
                if !matches!(
                    profile.protocol,
                    Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
                ) {
                    continue;
                }
                let (country_code, country_name) = infer_country(&link.title);
                let mut profile = profile;
                profile.name = clean_remark(&link.title);
                if profile.name.trim().is_empty() {
                    profile.name = profile.address.clone();
                }
                output
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(FreeNode {
                        id: node_id(&profile),
                        profile,
                        country_code: country_code.to_owned(),
                        country_name: country_name.to_owned(),
                        source_name: String::from(OPENKEYS_NAME),
                        latency_ms: None,
                    });
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
    let nodes = output
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .drain(..)
        .collect();
    let errors = errors
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .drain(..)
        .collect();
    (nodes, errors)
}

/// Read the read-only textarea (or the fallback "Open" link) on a key page.
fn extract_openkeys_config(html: &str) -> Option<String> {
    if let Some(start) = html.find("<textarea")
        && let Some(open) = html[start..].find('>')
    {
        let body = &html[start + open + 1..];
        if let Some(end) = body.find("</textarea>") {
            let uri = decode_html_entities(&body[..end]).trim().to_owned();
            if supported_config_uri(&uri) {
                return Some(uri);
            }
        }
    }
    for scheme in ["vless://", "trojan://", "ss://", "vmess://"] {
        let mut rest = html;
        while let Some(index) = rest.find(scheme) {
            let tail = &rest[index..];
            let end = tail.find(is_openkeys_uri_delimiter).unwrap_or(tail.len());
            let uri = decode_html_entities(&tail[..end]).trim().to_owned();
            if supported_config_uri(&uri) {
                return Some(uri);
            }
            rest = &tail[scheme.len()..];
        }
    }
    None
}

fn is_openkeys_uri_delimiter(character: char) -> bool {
    matches!(character, '"' | '\'' | '<' | '>' | ' ')
}

fn supported_config_uri(uri: &str) -> bool {
    let lower = uri.to_ascii_lowercase();
    lower.starts_with("vless://")
        || lower.starts_with("vmess://")
        || lower.starts_with("trojan://")
        || lower.starts_with("ss://")
}

fn decode_html_entities(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        output.push_str(&rest[..index]);
        let entity = &rest[index..];
        let Some(end) = entity.find(';') else {
            output.push('&');
            rest = &entity[1..];
            continue;
        };
        if end > 10 {
            output.push('&');
            rest = &entity[1..];
            continue;
        }
        let name = &entity[1..end];
        let decoded = match name {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            _ if name.starts_with("#x") || name.starts_with("#X") => {
                u32::from_str_radix(&name[2..], 16)
                    .ok()
                    .and_then(char::from_u32)
            }
            _ if name.starts_with('#') => name[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        if let Some(character) = decoded {
            output.push(character);
        } else {
            output.push_str(&entity[..=end]);
        }
        rest = &entity[end + 1..];
    }
    output.push_str(rest);
    output
}

fn collect_jobs(
    jobs: Vec<FeedJob>,
    user_agent: &str,
    collected: &mut Vec<FreeNode>,
    errors: &mut Vec<String>,
) {
    if jobs.is_empty() {
        return;
    }
    let count = jobs.len();
    let queue = Arc::new(Mutex::new(jobs.into_iter()));
    let output = Arc::new(Mutex::new(Vec::with_capacity(count)));
    let workers = FETCH_WORKERS.min(count);
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let output = Arc::clone(&output);
        let user_agent = user_agent.to_owned();
        handles.push(std::thread::spawn(move || {
            loop {
                let job = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.next()
                };
                let Some(job) = job else {
                    break;
                };
                let payload = http::get_text(
                    &job.url,
                    &user_agent,
                    "text/plain,text/html,*/*",
                    None,
                    MAX_FEED_BYTES,
                );
                output
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .push(FeedPayload {
                        source_name: job.source_name,
                        forced: job.forced,
                        payload,
                    });
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
    let results = output
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .drain(..)
        .collect::<Vec<_>>();
    for result in results {
        match result.payload {
            Ok(payload) => {
                let mut parsed = Vec::new();
                let forced = result
                    .forced
                    .as_ref()
                    .map(|(code, name)| (code.as_str(), name.as_str()));
                parse_payload(&payload, &result.source_name, forced, &mut parsed);
                if let Some((code, _)) = forced {
                    parsed.retain(|node| node.country_code == code);
                }
                if parsed.is_empty() {
                    errors.push(format!("{} returned no usable nodes", result.source_name));
                }
                collected.extend(parsed);
            }
            Err(error) => errors.push(format!("{}: {error}", result.source_name)),
        }
    }
}

fn cached_country_nodes(code: &str) -> Vec<FreeNode> {
    let cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache
        .values()
        .filter(|node| node.country_code == code)
        .cloned()
        .collect()
}

/// Measure end-to-end latency for the requested nodes from this host.
///
/// Each probe sends an HTTP 204 request through the node's real proxy
/// transport, so an expired node that accepts TCP but cannot forward traffic
/// reports `None`. Work is bounded to 25 worker threads and a four-second
/// timeout per node. Unknown ids are returned with `None`.
pub fn ping_free_nodes(node_ids: Vec<String>) -> Vec<FreeNodePing> {
    if node_ids.is_empty() {
        return Vec::new();
    }
    let targets: Vec<(String, Profile)> = {
        let cache = node_cache()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        node_ids
            .iter()
            .filter_map(|id| cache.get(id).map(|node| (id.clone(), node.profile.clone())))
            .collect()
    };
    let queue = Arc::new(Mutex::new(targets));
    let results = Arc::new(Mutex::new(HashMap::new()));
    let workers = PING_WORKERS.min({
        let queue = queue.lock().unwrap_or_else(|error| error.into_inner());
        queue.len()
    });
    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let results = Arc::clone(&results);
        handles.push(std::thread::spawn(move || {
            loop {
                let next = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.pop()
                };
                let Some((id, profile)) = next else {
                    break;
                };
                let latency = match crate::core::xray_engine::probe_proxy_profile(&profile) {
                    Ok(latency) => Some(latency),
                    Err(error) => {
                        if error.starts_with("Shadowsocks") {
                            eprintln!("[FREE_NODES] node {id}: {error}");
                        }
                        None
                    }
                };
                results
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .insert(id, latency);
            }
        }));
    }
    for handle in handles {
        let _ = handle.join();
    }
    let results = results.lock().unwrap_or_else(|error| error.into_inner());
    node_ids
        .into_iter()
        .map(|id| FreeNodePing {
            latency_ms: results.get(&id).copied().flatten(),
            id,
        })
        .collect()
}

fn node_cache() -> &'static Mutex<HashMap<String, FreeNode>> {
    NODE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_nodes(nodes: &[FreeNode]) {
    let mut cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if cache.len().saturating_add(nodes.len()) > NODE_CACHE_LIMIT {
        cache.clear();
    }
    for node in nodes {
        cache.insert(node.id.clone(), node.clone());
    }
}

fn v2nodes_home() -> Result<(String, Vec<FreeNodeCountry>), String> {
    let cache = V2NODES_HOME_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(cache) = cache.lock()
        && let Some(home) = cache.as_ref()
        && home.fetched_at.elapsed() < V2NODES_KEY_TTL
        && let Some(key) = home.key.as_ref()
    {
        return Ok((key.clone(), home.countries.clone()));
    }
    let html = http::get_text(
        V2NODES_HOME,
        BROWSER_USER_AGENT,
        BROWSER_ACCEPT,
        Some(BROWSER_LANGUAGE),
        4 * 1024 * 1024,
    )
    .map_err(|error| format!("V2Nodes homepage: {error}"))?;
    let countries = extract_active_countries(&html);
    let key = extract_v2nodes_key(&html);
    if let Ok(mut cache) = cache.lock() {
        *cache = Some(V2NodesHome {
            key: key.clone(),
            countries: countries.clone(),
            fetched_at: Instant::now(),
        });
    }
    match key {
        Some(key) => Ok((key, countries)),
        None => Err(String::from(
            "V2Nodes homepage did not expose a subscription key",
        )),
    }
}

/// Extract the country pills that the live homepage currently links to.
fn extract_active_countries(html: &str) -> Vec<FreeNodeCountry> {
    let mut seen = HashSet::new();
    let mut countries = Vec::new();
    for marker in ["/country/", "/countries/"] {
        let mut offset = 0;
        while let Some(found) = html[offset..].find(marker) {
            let start = offset + found;
            let tail = &html[start + marker.len()..];
            let slug: String = tail
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '-')
                .collect();
            if slug.len() == 2
                && slug
                    .chars()
                    .all(|character| character.is_ascii_alphabetic())
            {
                let code = slug.to_ascii_uppercase();
                if seen.insert(code.clone()) {
                    let name = static_country_name(&code)
                        .map(str::to_owned)
                        .or_else(|| anchor_text(tail))
                        .unwrap_or_else(|| code.clone());
                    countries.push(FreeNodeCountry { code, name });
                }
            }
            offset = start + marker.len();
        }
    }
    countries
}

fn anchor_text(tail: &str) -> Option<String> {
    let open = tail.find('>')?;
    let rest = &tail[open + 1..];
    let end = rest.find("</a>")?;
    let text = clean_remark(&strip_html_tags(&rest[..end]));
    if text.is_empty() { None } else { Some(text) }
}

fn strip_html_tags(text: &str) -> String {
    let mut output = String::new();
    let mut in_tag = false;
    for character in text.chars() {
        match character {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => output.push(character),
            _ => {}
        }
    }
    output
}

/// Extract the first dynamic subscription key from the homepage HTML.
fn extract_v2nodes_key(html: &str) -> Option<String> {
    let needle = "v2nodes.com/subscriptions/country/";
    let mut rest = html;
    while let Some(index) = rest.find(needle) {
        let tail = &rest[index..];
        if let Some(key_start) = tail.find("key=") {
            let value = &tail[key_start + 4..];
            let key: String = value
                .chars()
                .take_while(|character| {
                    !character.is_whitespace() && !matches!(character, '"' | '\'' | '<' | '>' | '&')
                })
                .collect();
            if key.len() >= 8 {
                return Some(key);
            }
        }
        rest = &rest[index + needle.len()..];
    }
    None
}

fn normalize_sources(sources: Vec<FreeNodeSource>) -> Result<Vec<FreeNodeSource>, String> {
    if sources.len() > MAX_SOURCES {
        return Err(format!(
            "at most {MAX_SOURCES} free-node sources are supported"
        ));
    }
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(sources.len());
    for source in sources {
        let name = source.name.trim();
        let url = source.url.trim();
        if url.is_empty() {
            continue;
        }
        if name.len() > MAX_SOURCE_NAME {
            return Err(String::from("a free-node source name is too long"));
        }
        if url.len() > MAX_SOURCE_URL {
            return Err(String::from("a free-node source URL is too long"));
        }
        if !url.starts_with("https://") {
            return Err(String::from("free-node source URLs must use HTTPS"));
        }
        if !seen.insert(url.to_owned()) {
            continue;
        }
        normalized.push(FreeNodeSource {
            name: if name.is_empty() {
                String::from("Custom source")
            } else {
                name.to_owned()
            },
            url: url.to_owned(),
            enabled: source.enabled,
        });
    }
    Ok(normalized)
}

fn parse_payload(
    payload: &str,
    source_name: &str,
    forced_country: Option<(&str, &str)>,
    out: &mut Vec<FreeNode>,
) {
    let decoded = decode_payload(payload);
    for line in decoded.lines() {
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if !(lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://"))
        {
            continue;
        }
        let Ok(profile) = parser::parse_uri(line) else {
            continue;
        };
        if !matches!(
            profile.protocol,
            Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
        ) {
            continue;
        }
        let (country_code, country_name) = match forced_country {
            Some((code, name)) => (code.to_owned(), name.to_owned()),
            None => {
                let (code, name) = infer_country(&profile.name);
                (code.to_owned(), name.to_owned())
            }
        };
        let mut profile = profile;
        profile.name = clean_remark(&profile.name);
        if profile.name.trim().is_empty() {
            profile.name = profile.address.clone();
        }
        out.push(FreeNode {
            id: node_id(&profile),
            profile,
            country_code,
            country_name,
            source_name: source_name.to_owned(),
            latency_ms: None,
        });
    }
}

fn decode_payload(payload: &str) -> String {
    let trimmed = payload.trim();
    if trimmed.contains("://") {
        return trimmed.to_owned();
    }
    let compact: String = trimmed
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect();
    if compact.len() < 16 {
        return trimmed.to_owned();
    }
    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        let Ok(bytes) = engine.decode(&compact) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        if text.contains("://") {
            return text;
        }
    }
    trimmed.to_owned()
}

fn protocol_priority(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Vless | Protocol::Trojan => 0,
        Protocol::Shadowsocks => 2,
        _ => 1,
    }
}

fn deduplicate(nodes: Vec<FreeNode>) -> Vec<FreeNode> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(nodes.len());
    for node in nodes {
        if seen.insert(identity_key(&node.profile)) {
            out.push(node);
        }
    }
    out.sort_by(|left, right| {
        left.country_name
            .cmp(&right.country_name)
            .then_with(|| {
                protocol_key(left.profile.protocol).cmp(protocol_key(right.profile.protocol))
            })
            .then_with(|| left.profile.name.cmp(&right.profile.name))
    });
    out
}

fn identity_key(profile: &Profile) -> String {
    let mut hasher = Sha256::new();
    hasher.update(protocol_key(profile.protocol).as_bytes());
    hasher.update([0]);
    hasher.update(profile.address.as_bytes());
    hasher.update([0]);
    hasher.update(profile.port.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(profile.credential.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Stable identifier for a profile, shared with the desktop saved-state cache
/// and the Android inspector.
pub fn free_node_id(profile: &Profile) -> String {
    identity_key(profile)[..16].to_owned()
}

fn node_id(profile: &Profile) -> String {
    free_node_id(profile)
}

/// Strip leading regional-indicator flags and separators from a remark.
fn clean_remark(name: &str) -> String {
    let trimmed = name.trim();
    let stripped: String = trimmed
        .chars()
        .skip_while(|character| {
            character.is_whitespace() || (0x1F1E6..=0x1F1FF).contains(&(*character as u32))
        })
        .collect();
    let cleaned = stripped.trim_start_matches(|character: char| {
        character.is_whitespace()
            || matches!(
                character,
                '|' | '-' | '–' | '—' | ':' | '•' | '·' | '[' | ']'
            )
    });
    if cleaned.trim().is_empty() {
        trimmed.to_owned()
    } else {
        cleaned.trim().to_owned()
    }
}

fn protocol_key(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Vless => "vless",
        Protocol::Vmess => "vmess",
        Protocol::Trojan => "trojan",
        Protocol::Shadowsocks => "ss",
        Protocol::Ssh => "ssh",
        Protocol::Socks5 => "socks5",
        Protocol::Http => "http",
    }
}

/// Infer an exit country from a remark's flag emoji, country name, or code.
fn infer_country(name: &str) -> (&'static str, &'static str) {
    if let Some(code) = flag_country_code(name)
        && let Some(&(code, country)) = COUNTRIES
            .iter()
            .find(|(candidate, _)| *candidate == code.as_str())
    {
        return (code, country);
    }
    let upper = name.to_uppercase();
    for &(code, country) in COUNTRIES {
        if upper.contains(country.to_uppercase().as_str()) {
            return (code, country);
        }
    }
    for &(alias, code) in ALIASES {
        if upper.contains(alias)
            && let Some(&(code, country)) =
                COUNTRIES.iter().find(|(candidate, _)| *candidate == code)
        {
            return (code, country);
        }
    }
    for token in upper.split(|character: char| !character.is_ascii_alphanumeric()) {
        if token.len() == 2
            && let Some(&(code, country)) =
                COUNTRIES.iter().find(|(candidate, _)| *candidate == token)
        {
            return (code, country);
        }
    }
    ("UN", "Global")
}

fn flag_country_code(text: &str) -> Option<String> {
    let mut indicators = Vec::new();
    for character in text.chars() {
        let value = character as u32;
        if (0x1F1E6..=0x1F1FF).contains(&value) {
            indicators.push(value - 0x1F1E6);
            if indicators.len() == 2 {
                let first = char::from_u32(0x41 + indicators[0])?;
                let second = char::from_u32(0x41 + indicators[1])?;
                return Some(format!("{first}{second}"));
            }
        } else if !indicators.is_empty() {
            indicators.clear();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_the_dynamic_v2nodes_key_from_a_subscription_url() {
        let html = r#"<a href="https://www.v2nodes.com/subscriptions/country/fr/?key=AbC123xyz789">FR</a>"#;
        assert_eq!(extract_v2nodes_key(html).as_deref(), Some("AbC123xyz789"));
        assert!(extract_v2nodes_key("<html>no key here</html>").is_none());
    }

    #[test]
    fn decodes_plain_and_base64_feeds_and_filters_unsupported_rows() {
        let plain = "vless://id@example.com:443?security=tls#Paris\nss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#NL\nssh://user@host:22\nbroken\n";
        let mut nodes = Vec::new();
        parse_payload(plain, "plain", None, &mut nodes);
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().all(|node| matches!(
            node.profile.protocol,
            Protocol::Vless | Protocol::Shadowsocks
        )));

        let encoded = STANDARD.encode(plain);
        let mut decoded = Vec::new();
        parse_payload(&encoded, "base64", None, &mut decoded);
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn infers_country_from_flags_names_and_codes() {
        assert_eq!(infer_country("🇫🇷 Paris"), ("FR", "France"));
        assert_eq!(infer_country("Amsterdam NL"), ("NL", "Netherlands"));
        assert_eq!(
            infer_country("United Kingdom London"),
            ("GB", "United Kingdom")
        );
        assert_eq!(infer_country("random node"), ("UN", "Global"));
    }

    #[test]
    fn deduplicates_nodes_by_protocol_endpoint_and_credential() {
        let mut first = Vec::new();
        parse_payload(
            "vless://id@example.com:443#Alpha\nvless://id@example.com:443#Beta",
            "feed",
            None,
            &mut first,
        );
        let unique = deduplicate(first);
        assert_eq!(unique.len(), 1);
        assert_eq!(unique[0].id.len(), 16);
    }

    #[test]
    fn strips_flag_emoji_and_separators_from_remarks() {
        assert_eq!(clean_remark("🇫🇷 Paris"), "Paris");
        assert_eq!(clean_remark("🇺🇸 | Los Angeles"), "Los Angeles");
        assert_eq!(clean_remark("Amsterdam NL"), "Amsterdam NL");
        assert_eq!(clean_remark("🇩🇪"), "🇩🇪");
    }

    #[test]
    fn details_expose_parameters_and_a_share_uri() {
        let uri = "vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls&type=tcp&sni=example.com#Paris";
        let profile = parser::parse_uri(uri).expect("valid profile");
        let details = FreeNodeDetails::from_profile(&profile);
        assert_eq!(details.protocol_type, "VLESS");
        assert_eq!(details.server, "example.com");
        assert_eq!(details.port, "443");
        assert_eq!(details.network, "TCP");
        assert_eq!(details.security, "TLS");
        assert_eq!(details.sni, "example.com");
        assert!(details.share_uri.starts_with("vless://"));
        assert_eq!(free_node_id(&profile), node_id(&profile));
    }

    #[test]
    fn parses_live_country_pills_from_homepage() {
        let html = r#"<a class="btn" href="/country/al/">🇦🇱 Albania</a>
            <a class="btn" href="/country/de/">🇩🇪 Germany</a>
            <a class="btn" href="/countries/fr/">🇫🇷 France</a>"#;
        let countries = extract_active_countries(html);
        let codes: Vec<&str> = countries
            .iter()
            .map(|country| country.code.as_str())
            .collect();
        assert_eq!(codes, ["AL", "DE", "FR"]);
        assert_eq!(countries[0].name, "Albania");
        assert_eq!(countries[1].name, "Germany");
    }

    #[test]
    fn default_order_prefers_vless_and_trojan_over_shadowsocks() {
        assert!(protocol_priority(Protocol::Vless) < protocol_priority(Protocol::Shadowsocks));
        assert!(protocol_priority(Protocol::Trojan) < protocol_priority(Protocol::Shadowsocks));
        assert!(protocol_priority(Protocol::Vmess) < protocol_priority(Protocol::Shadowsocks));
    }

    #[test]
    fn default_sources_are_enabled_https_and_not_legacy() {
        let sources = default_free_node_sources();
        assert_eq!(sources.len(), 3);
        assert!(sources.iter().all(|source| source.enabled));
        assert!(
            sources
                .iter()
                .all(|source| source.url.starts_with("https://"))
        );
        assert!(
            sources
                .iter()
                .all(|source| !LEGACY_SOURCE_URLS.contains(&source.url.as_str()))
        );
        assert!(sources.iter().any(is_openkeys_source));
    }

    #[test]
    fn migrates_legacy_sources_without_dropping_custom_entries() {
        let legacy = FreeNodeSource {
            name: String::from("old"),
            url: String::from(LEGACY_SOURCE_URLS[0]),
            enabled: true,
        };
        let custom = FreeNodeSource {
            name: String::from("custom"),
            url: String::from("https://example.com/feed.txt"),
            enabled: true,
        };
        let migrated = migrate_legacy_sources(vec![legacy.clone(), custom]);
        assert_eq!(migrated.len(), 4);
        assert!(migrated.iter().any(|source| source.name == "custom"));
        assert!(migrated.iter().any(is_openkeys_source));
        assert_eq!(migrate_legacy_sources(vec![legacy]).len(), 3);
    }

    #[test]
    fn appends_openkeys_to_an_existing_saved_source_list() {
        let custom = FreeNodeSource {
            name: String::from("custom"),
            url: String::from("https://example.com/feed.txt"),
            enabled: false,
        };
        let migrated = migrate_legacy_sources(vec![custom.clone()]);
        assert_eq!(migrated.len(), 2);
        assert_eq!(migrated[0], custom);
        assert!(migrated.iter().any(is_openkeys_source));
    }

    #[test]
    fn parses_online_openkeys_cards_and_skips_offline_cards() {
        let html = r#"
            <div class="card mb-3"><a href="/key/781/"><div class="card-body">
                <h3>Netherlands #781</h3></div><div class="card-footer">
                <span class="text-success">Online</span></div></a></div>
            <div class="card"><a href="/key/782/"><h3>Germany #782</h3>
                <span class="text-danger">Offline</span></a></div>
            <a href="?protocol=vless&amp;page=2">Next</a>
        "#;
        let (links, has_next) = extract_openkeys_cards(html, 1);
        assert!(has_next);
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].id, "781");
        assert_eq!(links[0].title, "Netherlands #781");
    }

    #[test]
    fn extracts_and_parses_an_openkeys_vless_config() {
        let html = r#"<textarea class="form-control" readonly>vless://N@chatgpt.com:80?security=none&amp;type=tcp#Netherlands%20781%20/%20OpenKeys.net</textarea>
            <a href="vless://N@chatgpt.com:80">Open</a>"#;
        let uri = extract_openkeys_config(html).expect("config");
        assert!(uri.contains("&type=tcp"));
        let profile = parser::parse_uri(&uri).expect("short id parses");
        assert_eq!(profile.protocol, Protocol::Vless);
        assert_eq!(profile.credential, "N");
        assert_eq!(profile.address, "chatgpt.com");
    }
}
