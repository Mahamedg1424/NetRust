//! Free Nodes directory: multi-country subscription resolution and local
//! latency benchmarking.
//!
//! The desktop catalog is a curated set of raw HTTPS subscription feeds plus
//! the V2Nodes built-in source. The `v2nodes` selector stays available for
//! Android and older hosts. Fetches and pings are blocking and belong on a
//! worker thread; the desktop page and the Android host call them that way.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use futures::StreamExt;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{
    Profile, Protocol, Security, Transport, normalize_vless_flow, normalize_xhttp_mode,
};
use crate::{http, parser, storage};

/// Profile group used when a free node is saved or connected.
pub const FREE_NODES_GROUP: &str = "Free Nodes";

const V2NODES_HOME: &str = "https://www.v2nodes.com/";
const V2NODES_FEED_BASE: &str = "https://www.v2nodes.com/subscriptions/country";
const V2NODES_KEY_TTL: Duration = Duration::from_secs(600);
const V2NODES_NAME: &str = "V2Nodes";
const V2NODES_DEADLINE: Duration = Duration::from_secs(10);
const V2NODES_REQUEST_TIMEOUT: Duration = Duration::from_millis(4_500);
const V2NODES_CATALOG_DEADLINE: Duration = Duration::from_secs(9);
const V2NODES_MAX_SERVER_PAGES: u32 = 12;
const V2NODES_MAX_SERVERS: usize = 300;
const V2NODES_PAGE_BYTES: usize = 512 * 1024;
const V2NODES_PAGE_WORKERS: usize = 12;
const V2NODES_DETAIL_WORKERS: usize = 48;
const CATALOG_FETCH_BUDGET: Duration = Duration::from_millis(9_500);
const CATALOG_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_800);
const CATALOG_REQUEST_TIMEOUT: Duration = Duration::from_millis(3_500);
const FEED_RETRY_BACKOFF: Duration = Duration::from_millis(250);
const FEED_MAX_ATTEMPTS: usize = 2;
const FEED_READ_TIMEOUT_MESSAGE: &str = "request timed out while reading feed";
const CATALOG_FETCH_CONCURRENCY: usize = 48;
const CATALOG_MAX_FEED_BYTES: usize = 196_608;
const CATALOG_MAX_NODES_PER_SOURCE: usize = 120;
const CATALOG_POOL_IDLE_PER_HOST: usize = 64;
const CATALOG_ABORT_POLL: Duration = Duration::from_millis(25);
const CACHE_SCHEMA_VERSION: u32 = 4;
const MAX_CATALOG_CACHE_BYTES: usize = 16 * 1024 * 1024;
const SOURCES_SCHEMA_VERSION: u32 = 5;
const MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCES: usize = 1_024;
const MAX_SOURCE_NAME: usize = 80;
const MAX_SOURCE_URL: usize = 2048;
/// Upper bound on the process-wide intern table. Source names come from the
/// bounded source list, but a tampered cache file must not be able to leak an
/// unbounded number of strings for the lifetime of the process.
const MAX_INTERNED_SOURCE_NAMES: usize = 4096;
const MAX_INTERNED_SOURCE_NAME_BYTES: usize = 256;
const PING_CONCURRENCY: usize = 48;
const FETCH_WORKERS: usize = 8;
const NODE_CACHE_LIMIT: usize = 20_000;
/// Total nodes retained across every per-country source-cache entry. Each
/// country can carry the full retained pool, so a key-count-only ceiling would
/// allow hundreds of thousands of clones to stay resident for the process
/// lifetime. One full country page plus recent pages is plenty of reuse.
const SOURCE_CACHE_NODE_LIMIT: usize = 8_000;
const MAX_RETAINED_NODES: usize = 2_500;
/// Guaranteed slots for the built-in V2Nodes feed, which does not appear in
/// the GitHub mirror consensus and would otherwise be evicted by score.
const V2NODES_RETENTION_QUOTA: usize = 300;
/// Guaranteed slots for user-added sources, independent of consensus.
const CUSTOM_RETENTION_QUOTA: usize = 300;

/// Built-in fallback URLs that used to be shipped but now return HTTP 404.
/// They are removed from both the defaults and any previously saved list.
const LEGACY_SOURCE_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray.txt",
];

/// Sources that older releases shipped as built-ins. They are replaced by the
/// curated catalog on migration, while user-added feeds remain untouched.
const RETIRED_SOURCE_URLS: &[&str] = &[
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
    "https://openkeys.net/",
];

/// Curated, high-yield raw URI subscription feeds. Names are generated from
/// each GitHub owner/repo path so no hand-maintained label can drift from the
/// URL. The checked-in list is embedded so release builds never depend on an
/// extra resource file at runtime.
const CURATED_FREE_NODE_SOURCE_URLS_TEXT: &str = include_str!("free_nodes_feeds.txt");

/// The complete curated URI feed catalog, deduplicated by canonical URL with
/// fragments stripped. Kept as a function so the large list can be generated
/// from the checked-in asset without a runtime resource lookup.
pub fn curated_free_node_source_urls() -> Vec<String> {
    let mut seen = HashSet::new();
    let mut urls = Vec::new();
    for line in CURATED_FREE_NODE_SOURCE_URLS_TEXT.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let canonical = canonical_source_url(line);
        if !canonical.is_empty() && seen.insert(canonical) {
            urls.push(line.to_owned());
        }
    }
    urls
}

/// O(1) membership test for a URL that ships in the curated catalog. The set
/// is built once per process because the UI asks on every frame whether a
/// source is custom.
pub fn is_curated_free_node_source_url(url: &str) -> bool {
    static CURATED_URLS: OnceLock<HashSet<String>> = OnceLock::new();
    let curated = CURATED_URLS.get_or_init(|| {
        curated_free_node_source_urls()
            .into_iter()
            .map(|url| canonical_source_url(&url).to_ascii_lowercase())
            .collect()
    });
    curated.contains(&canonical_source_url(url).to_ascii_lowercase())
}

const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const BROWSER_ACCEPT: &str =
    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8";
const BROWSER_LANGUAGE: &str = "en-US,en;q=0.9";

/// Process-wide intern table for feed display names. Node rows keep compact
/// `u16` indices instead of one `String` allocation per contributing source;
/// the table itself holds each name once for the lifetime of the process.
static SOURCE_NAME_TABLE: OnceLock<Mutex<Vec<&'static str>>> = OnceLock::new();

fn source_name_table() -> &'static Mutex<Vec<&'static str>> {
    SOURCE_NAME_TABLE.get_or_init(|| Mutex::new(Vec::new()))
}

fn intern_source_id(name: &str) -> u16 {
    let name = name.trim();
    if name.len() > MAX_INTERNED_SOURCE_NAME_BYTES {
        return u16::MAX;
    }
    let mut table = source_name_table()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(index) = table.iter().position(|candidate| *candidate == name) {
        return index as u16;
    }
    if table.len() >= MAX_INTERNED_SOURCE_NAMES {
        return u16::MAX;
    }
    let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
    table.push(leaked);
    (table.len() - 1) as u16
}

/// Resolve a compact source index to its interned display name.
pub fn free_node_source_name(source_id: u16) -> Option<&'static str> {
    let table = source_name_table()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    table.get(source_id as usize).copied()
}

/// One persisted source reference: the interned display name when the index
/// is known in this process, otherwise the bare numeric index. Names keep
/// the cache portable across processes whose intern tables were built in a
/// different order; numbers keep unknown indices loss-free.
#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum SourceIndexWire {
    Name(String),
    Index(u16),
}

fn serialize_source_indices<S>(source_indices: &[u16], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let wires: Vec<SourceIndexWire> = source_indices
        .iter()
        .map(|source_id| match free_node_source_name(*source_id) {
            Some(name) => SourceIndexWire::Name(name.to_owned()),
            None => SourceIndexWire::Index(*source_id),
        })
        .collect();
    wires.serialize(serializer)
}

fn deserialize_source_index_list<'de, D>(deserializer: D) -> Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let wires = Vec::<SourceIndexWire>::deserialize(deserializer)?;
    Ok(wires
        .into_iter()
        .map(|wire| match wire {
            SourceIndexWire::Name(name) => intern_source_id(&name),
            SourceIndexWire::Index(index) => index,
        })
        .collect())
}

fn deserialize_source_ids<'de, D>(deserializer: D) -> Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserialize_source_index_list(deserializer)
}

fn deserialize_source_indices<'de, D>(deserializer: D) -> Result<Box<[u16]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(deserialize_source_index_list(deserializer)?.into_boxed_slice())
}

/// Two-byte ISO country code kept as fixed bytes (`UN`/`--` when unknown)
/// instead of a heap `String` per node.
fn country_bytes(code: &str) -> [u8; 2] {
    let code = code.trim();
    if code == "--" {
        return *b"--";
    }
    let bytes = code.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1].is_ascii_alphabetic() {
        return [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
    }
    *b"UN"
}

fn default_country() -> [u8; 2] {
    *b"UN"
}

fn country_str(country: &[u8; 2]) -> &str {
    std::str::from_utf8(country).unwrap_or("UN")
}

fn is_unknown_country(country: &[u8; 2]) -> bool {
    country == b"UN" || country == b"--"
}

fn deserialize_country<'de, D>(deserializer: D) -> Result<[u8; 2], D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct CountryVisitor;

    impl<'de> serde::de::Visitor<'de> for CountryVisitor {
        type Value = [u8; 2];

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a two-letter country code")
        }

        fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(country_bytes(value))
        }

        fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(country_bytes(&value))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::SeqAccess<'de>,
        {
            let first = seq
                .next_element::<u8>()?
                .ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
            let second = seq
                .next_element::<u8>()?
                .ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
            Ok([first, second])
        }
    }

    deserializer.deserialize_any(CountryVisitor)
}

/// Compact, low-allocation summary of one downloadable free node.
///
/// Up to 2,500 of these are retained in memory and persisted in
/// `free_nodes_cache.json`, so the node keeps only boxed slices (no spare
/// `Vec`/`String` capacity), fixed-size enum tags, a two-byte country code,
/// and `u16` source indices into the shared intern table. The full
/// [`Profile`] (15+ heap strings) is materialized lazily by
/// [`CompactFreeNode::to_profile`] only on Connect/Import-to-Profiles, in
/// the inspector, or inside one Stage-2 probe worker, and is dropped as
/// soon as that single use finishes. `Copy URI` copies `raw_uri` directly.
#[derive(Clone, PartialEq, Eq)]
pub struct CompactFreeNode {
    /// Stable opaque identifier: the first 16 hex characters of the
    /// technical-identity digest. Never contains the credential itself.
    pub id: Box<str>,
    /// Canonical share URI. Parsing it on demand rebuilds the full profile.
    pub raw_uri: Box<str>,
    /// Display remark (already cleaned; falls back to the address).
    pub name: Box<str>,
    /// Server address/hostname for card subtitles, search, and Stage-1 TCP
    /// reachability without materializing a profile.
    pub address: Box<str>,
    /// Server port.
    pub port: u16,
    /// Compact protocol tag.
    pub protocol: Protocol,
    /// Compact transport-security tag.
    pub security: Security,
    /// Compact compound transport tag.
    pub transport: Transport,
    /// ISO 3166-1 alpha-2 exit country as fixed bytes (`UN`/`--` unknown).
    pub country: [u8; 2],
    /// Whether the profile carries a non-empty `host` header override.
    pub has_host: bool,
    /// Whether the profile carries a non-empty TLS server name (SNI).
    pub has_sni: bool,
    /// Every independent source that supplied this exact node, as compact
    /// indices into the shared process-wide source name table. Duplicates in
    /// another feed append their index instead of allocating another name.
    pub source_indices: Box<[u16]>,
    /// Heuristic 0..=100 probability that this node works, computed while the
    /// catalog is deduplicated. A zero value can also mean an older cache.
    pub liveness_score: u8,
    /// Last locally measured TCP latency in milliseconds.
    pub latency_ms: Option<u32>,
}

/// Backward-compatible alias: `FreeNode` now denotes the compact summary.
pub type FreeNode = CompactFreeNode;

impl std::fmt::Debug for CompactFreeNode {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CompactFreeNode")
            .field("id", &self.id)
            .field("raw_uri", &"<redacted>")
            .field("name", &self.name)
            .field("address", &self.address)
            .field("port", &self.port)
            .field("protocol", &self.protocol)
            .field("security", &self.security)
            .field("transport", &self.transport)
            .field("country", &self.country_code())
            .field("has_host", &self.has_host)
            .field("has_sni", &self.has_sni)
            .field("source_indices", &self.source_indices)
            .field("liveness_score", &self.liveness_score)
            .field("latency_ms", &self.latency_ms)
            .finish()
    }
}

impl CompactFreeNode {
    /// ISO 3166-1 alpha-2 exit country (`UN`/`--` for an unknown row).
    pub fn country_code(&self) -> &str {
        country_str(&self.country)
    }

    /// English display name for [`country_code`](Self::country_code), or
    /// `Global` when the code is unknown. Resolved from the static table, so
    /// it allocates nothing.
    pub fn country_name(&self) -> &'static str {
        static_country_name(self.country_code()).unwrap_or("Global")
    }

    /// Display name of the first contributing source, from the intern table.
    pub fn source_name(&self) -> Option<&'static str> {
        self.source_indices
            .first()
            .and_then(|index| free_node_source_name(*index))
    }

    /// Canonical share URI, copied directly for **Copy URI**.
    pub fn share_uri(&self) -> &str {
        &self.raw_uri
    }

    /// Materialize the full profile lazily by parsing `raw_uri`. The
    /// retained compact name wins over the URI fragment so a cleaner
    /// duplicate remark kept during deduplication is preserved. Callers
    /// drop the returned profile as soon as the single use (connect, save,
    /// inspector, or one probe) finishes.
    pub fn to_profile(&self) -> Result<Profile, String> {
        let mut profile = parser::parse_uri(&self.raw_uri)?;
        if !self.name.trim().is_empty() {
            profile.name = self.name.to_string();
        }
        Ok(profile)
    }

    /// Build a compact node from a freshly parsed profile. Returns `None`
    /// when the profile cannot be exported as a share URI (free nodes only
    /// carry exportable VLESS/VMess/Trojan/Shadowsocks rows). The caller
    /// drops the transient profile immediately after this call.
    pub fn from_profile(
        profile: &Profile,
        country_code: &str,
        source_indices: &[u16],
    ) -> Option<Self> {
        compact_from_profile(profile, country_code, source_indices)
    }
}

fn compact_from_profile(
    profile: &Profile,
    country_code: &str,
    source_indices: &[u16],
) -> Option<CompactFreeNode> {
    let raw_uri = parser::export_uri(profile).ok()?;
    if raw_uri.is_empty() {
        return None;
    }
    let mut indices: Vec<u16> = source_indices.to_vec();
    indices.sort_unstable();
    indices.dedup();
    let name = if profile.name.trim().is_empty() {
        profile.address.clone()
    } else {
        profile.name.clone()
    };
    Some(CompactFreeNode {
        id: node_id(profile).into_boxed_str(),
        raw_uri: raw_uri.into_boxed_str(),
        name: name.into_boxed_str(),
        address: profile.address.clone().into_boxed_str(),
        port: profile.port,
        protocol: profile.protocol,
        security: profile.security,
        transport: profile.transport,
        country: country_bytes(country_code),
        has_host: !profile.host.trim().is_empty(),
        has_sni: !profile.sni.trim().is_empty(),
        source_indices: indices.into_boxed_slice(),
        liveness_score: 0,
        latency_ms: None,
    })
}

/// Recompute the Host/SNI flags for a schema-3 cache row that predates them.
/// An unparseable URI defaults both to `true`, so legacy rows are never
/// reported as missing a field the cache cannot prove.
fn node_flags_from_uri(raw_uri: &str) -> (bool, bool) {
    match parser::parse_uri(raw_uri) {
        Ok(profile) => (
            !profile.host.trim().is_empty(),
            !profile.sni.trim().is_empty(),
        ),
        Err(_) => (true, true),
    }
}

impl Serialize for CompactFreeNode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;
        let mut state = serializer.serialize_struct("CompactFreeNode", 14)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("raw_uri", &self.raw_uri)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("address", &self.address)?;
        state.serialize_field("port", &self.port)?;
        state.serialize_field("protocol", &self.protocol)?;
        state.serialize_field("security", &self.security)?;
        state.serialize_field("transport", &self.transport)?;
        state.serialize_field("country", &country_str(&self.country))?;
        state.serialize_field("has_host", &self.has_host)?;
        state.serialize_field("has_sni", &self.has_sni)?;
        state.serialize_field("source_indices", &SourceIndicesRef(&self.source_indices))?;
        state.serialize_field("liveness_score", &self.liveness_score)?;
        state.serialize_field("latency_ms", &self.latency_ms)?;
        state.end()
    }
}

/// Serializes source indices as interned names (numbers when unknown) so
/// the on-disk cache stays portable between processes.
struct SourceIndicesRef<'a>(&'a [u16]);

impl Serialize for SourceIndicesRef<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serialize_source_indices(self.0, serializer)
    }
}

/// Compact (schema 3+) wire form. Host/SNI flags are absent in schema 3 and
/// recomputed from the stored URI.
#[derive(Deserialize)]
struct CompactFreeNodeWire {
    id: Box<str>,
    raw_uri: Box<str>,
    name: Box<str>,
    address: Box<str>,
    port: u16,
    protocol: Protocol,
    security: Security,
    transport: Transport,
    #[serde(
        default = "default_country",
        alias = "country_code",
        deserialize_with = "deserialize_country"
    )]
    country: [u8; 2],
    #[serde(default)]
    has_host: Option<bool>,
    #[serde(default)]
    has_sni: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_source_indices")]
    source_indices: Box<[u16]>,
    #[serde(default)]
    liveness_score: u8,
    #[serde(default)]
    latency_ms: Option<u32>,
}

/// Legacy (schema 2, v0.43.5 and earlier) wire form carrying a full
/// `profile` object plus duplicated country/source strings.
#[derive(Deserialize)]
struct LegacyFreeNodeWire {
    #[serde(default)]
    id: String,
    profile: Profile,
    #[serde(default)]
    country_code: String,
    #[serde(default)]
    source_name: String,
    #[serde(default, deserialize_with = "deserialize_source_ids")]
    source_ids: Vec<u16>,
    #[serde(default)]
    liveness_score: u8,
    #[serde(default)]
    latency_ms: Option<u32>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum CompactFreeNodeWireEnum {
    Compact(CompactFreeNodeWire),
    Legacy(LegacyFreeNodeWire),
}

impl CompactFreeNode {
    fn from_legacy_wire(legacy: LegacyFreeNodeWire) -> Self {
        let profile = legacy.profile;
        let raw_uri = parser::export_uri(&profile).unwrap_or_default();
        let name = {
            let cleaned = clean_remark(&profile.name);
            if cleaned.trim().is_empty() {
                profile.address.clone()
            } else {
                cleaned
            }
        };
        let id = if legacy.id.trim().is_empty() {
            node_id(&profile)
        } else {
            legacy.id.clone()
        };
        let mut indices = legacy.source_ids;
        if !legacy.source_name.trim().is_empty() {
            let primary = intern_source_id(&legacy.source_name);
            if !indices.contains(&primary) {
                indices.push(primary);
            }
        }
        indices.sort_unstable();
        indices.dedup();
        CompactFreeNode {
            id: id.into_boxed_str(),
            raw_uri: raw_uri.into_boxed_str(),
            name: name.into_boxed_str(),
            address: profile.address.clone().into_boxed_str(),
            port: profile.port,
            protocol: profile.protocol,
            security: profile.security,
            transport: profile.transport,
            country: country_bytes(if legacy.country_code.trim().is_empty() {
                "UN"
            } else {
                &legacy.country_code
            }),
            has_host: !profile.host.trim().is_empty(),
            has_sni: !profile.sni.trim().is_empty(),
            source_indices: indices.into_boxed_slice(),
            liveness_score: legacy.liveness_score,
            latency_ms: legacy.latency_ms,
        }
    }
}

impl<'de> Deserialize<'de> for CompactFreeNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        match CompactFreeNodeWireEnum::deserialize(deserializer)? {
            CompactFreeNodeWireEnum::Compact(wire) => {
                let (fallback_host, fallback_sni) =
                    if wire.has_host.is_none() || wire.has_sni.is_none() {
                        node_flags_from_uri(&wire.raw_uri)
                    } else {
                        (true, true)
                    };
                Ok(CompactFreeNode {
                    id: wire.id,
                    raw_uri: wire.raw_uri,
                    name: wire.name,
                    address: wire.address,
                    port: wire.port,
                    protocol: wire.protocol,
                    security: wire.security,
                    transport: wire.transport,
                    country: wire.country,
                    has_host: wire.has_host.unwrap_or(fallback_host),
                    has_sni: wire.has_sni.unwrap_or(fallback_sni),
                    source_indices: wire.source_indices,
                    liveness_score: wire.liveness_score,
                    latency_ms: wire.latency_ms,
                })
            }
            CompactFreeNodeWireEnum::Legacy(wire) => Ok(CompactFreeNode::from_legacy_wire(wire)),
        }
    }
}

/// Last successful desktop catalog, persisted so the page can paint before any
/// network request starts.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FreeNodeCatalogCache {
    /// Unix timestamp in seconds for the fetch that produced this snapshot.
    pub fetched_at: u64,
    /// Deduplicated nodes in display order.
    pub nodes: Vec<CompactFreeNode>,
    /// Node count after deduplication, keyed by source display name.
    pub source_counts: HashMap<String, usize>,
    /// Sources selected for the fetch that produced this snapshot. Empty means
    /// every enabled source.
    #[serde(default)]
    pub selected_sources: Vec<String>,
    /// Last `ETag` seen for each feed URL, used for conditional refreshes.
    #[serde(default)]
    pub etags: HashMap<String, String>,
}

#[derive(Serialize, Deserialize)]
struct FreeNodeCacheDocument {
    schema_version: u32,
    #[serde(flatten)]
    cache: FreeNodeCatalogCache,
}

/// Live progress for a catalog refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeNodeFetchProgress {
    /// Feeds that returned a payload or an error.
    pub completed: usize,
    /// Enabled (or explicitly selected) feeds in this run.
    pub total: usize,
    /// Unique protocol/endpoint/credential identities seen so far.
    pub unique_nodes: usize,
}

/// Validate the UniFFI/UI source value. Empty and `all` both select the only
/// remaining built-in source, V2Nodes.
fn normalize_source_filter(value: &str) -> Result<(), String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "v2nodes" | "all" => Ok(()),
        _ => Err(String::from(
            "unknown free-node source filter; use v2nodes or all",
        )),
    }
}

/// Normalize an optional country selector to a two-letter code. The code is
/// interpolated into the V2Nodes URL path, so anything else is rejected
/// instead of allowing path or query injection.
fn normalize_country_code(country_code: Option<String>) -> Result<Option<String>, String> {
    let Some(code) = country_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
    else {
        return Ok(None);
    };
    let code = code.to_ascii_uppercase();
    if code == "ALL" || code == "UN" {
        return Ok(None);
    }
    if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(String::from(
            "invalid country code; use a two-letter ISO country code",
        ));
    }
    Ok(Some(code))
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
    /// Measured steady-state tunnel RTT; `None` when the node is unknown or
    /// timed out.
    pub latency_ms: Option<u32>,
    /// Optional download sample in KiB/s. `None` when speed measurement was
    /// disabled or the endpoint failed.
    pub download_kbps: Option<u32>,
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
static NODE_CACHE: OnceLock<Mutex<HashMap<String, CompactFreeNode>>> = OnceLock::new();
static V2NODES_SOURCE_CACHE: OnceLock<Mutex<HashMap<String, Vec<CompactFreeNode>>>> =
    OnceLock::new();
static V2NODES_LAST_WARNING: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn set_v2nodes_warning(message: Option<String>) {
    if let Ok(mut warning) = V2NODES_LAST_WARNING.get_or_init(|| Mutex::new(None)).lock() {
        *warning = message;
    }
}

/// Warning from the most recent V2Nodes fetch, consumed by the desktop Logs
/// page. `None` means the last fetch produced at least one usable node.
pub fn free_nodes_v2nodes_warning() -> Option<String> {
    V2NODES_LAST_WARNING
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .clone()
}

/// Every ISO country supported by remark and hostname inference.
///
/// The desktop country popover unions this catalog with [`free_node_countries`]
/// so a country with zero matching nodes still appears, dimmed and disabled,
/// instead of disappearing from the selector.
pub fn free_node_country_catalog() -> Vec<FreeNodeCountry> {
    let mut countries: Vec<FreeNodeCountry> = COUNTRIES
        .iter()
        .map(|(code, name)| FreeNodeCountry {
            code: (*code).to_owned(),
            name: (*name).to_owned(),
        })
        .collect();
    countries.sort_by(|left, right| {
        left.name
            .cmp(&right.name)
            .then_with(|| left.code.cmp(&right.code))
    });
    countries
}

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
        if is_unknown_country(&node.country) {
            continue;
        }
        let code = node.country_code();
        if !countries.contains_key(code) {
            countries.insert(code.to_owned(), node.country_name().to_owned());
        }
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

/// Clean, human-readable label for a subscription URL.
///
/// GitHub feeds use `owner/repo` plus the final path segment. The extra
/// segment keeps feeds from the same repository distinguishable (for example
/// `noahclanman/free-xray-gcp · reality.txt` and
/// `noahclanman/free-xray-gcp · tcp_reality.txt`). Non-GitHub URLs fall back
/// to the host and last path segment.
pub fn free_node_source_label(url: &str) -> String {
    let Ok(parsed) = url::Url::parse(url.trim()) else {
        return String::from("Custom source");
    };
    let host = parsed.host_str().unwrap_or("custom source");
    let segments: Vec<&str> = parsed
        .path_segments()
        .map(|segments| segments.filter(|segment| !segment.is_empty()).collect())
        .unwrap_or_default();
    let label = if matches!(
        host,
        "raw.githubusercontent.com" | "github.com" | "www.github.com"
    ) && segments.len() >= 2
    {
        let owner = segments[0];
        let repo = segments[1];
        let rest = if segments.get(2).copied() == Some("refs")
            && segments.get(3).copied() == Some("heads")
        {
            &segments[5.min(segments.len())..]
        } else if matches!(segments.get(2).copied(), Some("main" | "master")) {
            &segments[3..]
        } else {
            &segments[2..]
        };
        match rest.last() {
            Some(tail) => format!("{owner}/{repo} · {tail}"),
            None => format!("{owner}/{repo}"),
        }
    } else {
        match segments.last() {
            Some(tail) => format!("{host} · {tail}"),
            None => host.to_owned(),
        }
    };
    truncate_source_label(&label)
}

fn truncate_source_label(label: &str) -> String {
    if label.len() <= MAX_SOURCE_NAME {
        return label.to_owned();
    }
    let mut truncated = String::new();
    for character in label.chars() {
        if truncated.len() + character.len_utf8() > MAX_SOURCE_NAME - '…'.len_utf8() {
            break;
        }
        truncated.push(character);
    }
    truncated.push('…');
    truncated
}

fn v2nodes_source() -> FreeNodeSource {
    FreeNodeSource {
        name: String::from(V2NODES_NAME),
        url: String::from(V2NODES_HOME),
        enabled: true,
    }
}

/// The built-in V2Nodes source plus the curated feed list. Every entry is
/// enabled by default.
pub fn default_free_node_sources() -> Vec<FreeNodeSource> {
    let mut sources = vec![v2nodes_source()];
    sources.extend(
        curated_free_node_source_urls()
            .into_iter()
            .map(|url| FreeNodeSource {
                name: free_node_source_label(&url),
                url,
                enabled: true,
            }),
    );
    normalize_sources(sources).unwrap_or_default()
}

fn migrate_legacy_sources(sources: Vec<FreeNodeSource>) -> Vec<FreeNodeSource> {
    let mut merged = default_free_node_sources();
    for source in sources {
        if is_retired_source_url(&source.url) {
            continue;
        }
        if merged
            .iter()
            .any(|candidate| candidate.url.eq_ignore_ascii_case(&source.url))
        {
            continue;
        }
        merged.push(source);
    }
    merged
}

/// Expand an older list that shipped without the full curated catalog into the
/// current defaults. Existing feeds keep their enabled/disabled choice; custom
/// entries are appended unchanged and new built-in or curated feeds start
/// enabled.
fn expand_curated_sources(saved: Vec<FreeNodeSource>) -> Vec<FreeNodeSource> {
    let mut merged = default_free_node_sources();
    for source in saved {
        if is_retired_source_url(&source.url) {
            continue;
        }
        if let Some(existing) = merged
            .iter_mut()
            .find(|candidate| candidate.url.eq_ignore_ascii_case(&source.url))
        {
            existing.enabled = source.enabled;
        } else {
            merged.push(source);
        }
    }
    merged
}

/// Add V2Nodes back to a schema-4 list without re-adding feeds the user
/// deliberately removed. An explicit V2Nodes entry keeps its enabled flag.
fn restore_v2nodes_source(saved: Vec<FreeNodeSource>) -> Vec<FreeNodeSource> {
    let mut restored = Vec::with_capacity(saved.len() + 1);
    let mut has_v2nodes = false;
    for source in saved {
        if is_retired_source_url(&source.url) {
            continue;
        }
        if is_v2nodes_source(&source) {
            has_v2nodes = true;
        }
        restored.push(source);
    }
    if !has_v2nodes {
        restored.insert(0, v2nodes_source());
    }
    restored
}

fn is_retired_source_url(url: &str) -> bool {
    let url = url.trim();
    LEGACY_SOURCE_URLS
        .iter()
        .chain(RETIRED_SOURCE_URLS.iter())
        .any(|retired| url.eq_ignore_ascii_case(retired))
}

/// Path of the lightweight desktop catalog snapshot.
pub fn free_node_catalog_cache_path() -> Result<PathBuf, String> {
    Ok(storage::config_dir()?.join("free_nodes_cache.json"))
}

/// Load the last desktop catalog snapshot and repopulate the process node
/// cache. A missing or corrupt cache is not fatal: callers treat it as a cache
/// miss and fetch normally.
pub fn load_free_node_catalog_cache() -> Result<Option<FreeNodeCatalogCache>, String> {
    let path = free_node_catalog_cache_path()?;
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("Could not inspect {}: {error}", path.display())),
    };
    if metadata.len() > MAX_CATALOG_CACHE_BYTES as u64 {
        return Err(String::from("free_nodes_cache.json is larger than 16 MiB"));
    }
    let bytes = std::fs::read(&path)
        .map_err(|error| format!("Could not read {}: {error}", path.display()))?;
    let document: FreeNodeCacheDocument = serde_json::from_slice(&bytes)
        .map_err(|error| format!("Invalid free_nodes_cache.json: {error}"))?;
    if document.schema_version > CACHE_SCHEMA_VERSION {
        return Err(format!(
            "free_nodes_cache.json schema {} is newer than supported schema {CACHE_SCHEMA_VERSION}",
            document.schema_version
        ));
    }
    if document.cache.nodes.is_empty() {
        return Ok(None);
    }
    let mut cache = document.cache;
    for node in &mut cache.nodes {
        let mut indices: Vec<u16> = node.source_indices.iter().copied().collect();
        indices.sort_unstable();
        indices.dedup();
        node.source_indices = indices.into_boxed_slice();
        // Stored ids are trusted (legacy wire conversion recomputes a
        // missing one); only a zero liveness score needs the lazy profile.
        if node.liveness_score == 0 {
            node.liveness_score = match node.to_profile() {
                Ok(profile) => heuristic_liveness_score(
                    &profile,
                    1,
                    node.source_name().is_some_and(is_verified_source),
                    false,
                ),
                Err(_) => heuristic_liveness_score_from_compact(node, 1, false, false),
            };
        }
        if node.id.trim().is_empty()
            && let Ok(profile) = node.to_profile()
        {
            node.id = node_id(&profile).into_boxed_str();
        }
    }
    cache.nodes = retain_top_nodes(cache.nodes, MAX_RETAINED_NODES);
    cache.source_counts = source_counts(&cache.nodes);
    cache_nodes(&cache.nodes);
    Ok(Some(cache))
}

/// Remove the desktop snapshot, used when the source list changes.
pub fn clear_free_node_catalog_cache() -> Result<(), String> {
    let path = free_node_catalog_cache_path()?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove {}: {error}", path.display())),
    }
}

fn save_free_node_catalog_cache(
    nodes: &[CompactFreeNode],
    source_counts: &HashMap<String, usize>,
    selected_sources: &[String],
    etags: &HashMap<String, String>,
) -> Result<(), String> {
    let fetched_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let document = FreeNodeCacheDocument {
        schema_version: CACHE_SCHEMA_VERSION,
        cache: FreeNodeCatalogCache {
            fetched_at,
            nodes: nodes.to_vec(),
            source_counts: source_counts.clone(),
            selected_sources: selected_sources.to_vec(),
            etags: etags.clone(),
        },
    };
    storage::write_private_json_compact(&free_node_catalog_cache_path()?, &document)
}

fn source_counts(nodes: &[CompactFreeNode]) -> HashMap<String, usize> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for node in nodes {
        for source_id in node.source_indices.iter() {
            if let Some(name) = free_node_source_name(*source_id) {
                if let Some(count) = counts.get_mut(name) {
                    *count += 1;
                } else {
                    counts.insert(name.to_owned(), 1);
                }
            }
        }
    }
    counts
}

/// Path of the persisted free-node source list.
pub fn free_node_sources_path() -> Result<PathBuf, String> {
    Ok(storage::config_dir()?.join("free_node_sources.json"))
}

/// Load the persisted sources, or the curated defaults on first run.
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
    let sources = match document.schema_version {
        0..=2 => migrate_legacy_sources(document.sources),
        3 => expand_curated_sources(document.sources),
        4 => restore_v2nodes_source(document.sources),
        _ => document.sources,
    };
    normalize_sources(sources)
}

/// Validate, deduplicate, and uniquify a source list without writing it.
///
/// Hosts call this before persisting so the names they show match the names
/// the fetch path will use.
pub fn normalize_free_node_sources(
    sources: Vec<FreeNodeSource>,
) -> Result<Vec<FreeNodeSource>, String> {
    normalize_sources(sources)
}

/// Persist the source list atomically.
pub fn save_free_node_sources(sources: Vec<FreeNodeSource>) -> Result<(), String> {
    let sources = normalize_sources(sources)?;
    let document = SourcesDocument {
        schema_version: SOURCES_SCHEMA_VERSION,
        sources,
    };
    storage::write_private_json(&free_node_sources_path()?, &document)
}

/// Fetch the built-in V2Nodes feed for the global or one country selection.
///
/// `source_filter` is kept for UniFFI compatibility: empty, `v2nodes`, and
/// `all` all select V2Nodes, the only remaining built-in source. V2Nodes has a
/// strict 10s deadline. The source cache makes a repeated selection instant
/// until the host calls [`clear_free_node_cache`] for Refresh.
pub fn fetch_free_nodes(
    country_code: Option<String>,
    source_filter: &str,
) -> Result<Vec<CompactFreeNode>, String> {
    normalize_source_filter(source_filter)?;
    let requested = normalize_country_code(country_code)?;
    let country = requested
        .as_deref()
        .map(|code| (code.to_owned(), free_node_country_name(code)));
    let cache_key = requested.as_deref().unwrap_or("ALL");

    if let Some(nodes) = cached_v2nodes(cache_key) {
        return Ok(nodes);
    }

    let (nodes, errors) =
        fetch_v2nodes_until(country.as_ref(), Instant::now() + V2NODES_DEADLINE, None);
    let mut nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
    nodes.sort_by_key(|node| protocol_priority(node.protocol));
    if nodes.is_empty() {
        return Err(if errors.is_empty() {
            String::from("no free nodes are available")
        } else {
            format!(
                "no free nodes could be loaded: {}",
                concise_feed_errors(&errors)
            )
        });
    }
    cache_nodes(&nodes);
    Ok(nodes)
}

/// Fetch every enabled raw feed in the curated/custom catalog.
///
/// This is the compatibility entry point with an empty selection. The desktop
/// page uses [`fetch_free_node_catalog_selected`] when its multi-select is
/// non-empty.
pub fn fetch_free_node_catalog(
    country_code: Option<String>,
) -> Result<Vec<CompactFreeNode>, String> {
    fetch_free_node_catalog_selected(country_code, Vec::new())
}

/// Fetch every enabled raw feed, or only the named display sources.
///
/// The desktop page uses this path so the source multi-select can filter the
/// complete result set locally, with exact per-source counts. The V2Nodes
/// built-in runs beside the curated feeds under its own bounded worker, so its
/// short-lived key fetch cannot block the feed catalog. A non-empty
/// `selected_sources` downloads only those display names. An optional country
/// code filters the merged catalog without refetching the feeds. A successful
/// fetch writes `free_nodes_cache.json` for the next zero-network open.
pub fn fetch_free_node_catalog_selected(
    country_code: Option<String>,
    selected_sources: Vec<String>,
) -> Result<Vec<CompactFreeNode>, String> {
    fetch_free_node_catalog_selected_with_progress(country_code, selected_sources, None)
}

/// Catalog fetch variant that streams `Fetching feeds X / Y` progress to a
/// host worker. The final result and cache write are identical to
/// [`fetch_free_node_catalog_selected`].
pub fn fetch_free_node_catalog_selected_with_progress(
    country_code: Option<String>,
    selected_sources: Vec<String>,
    progress: Option<Sender<FreeNodeFetchProgress>>,
) -> Result<Vec<CompactFreeNode>, String> {
    fetch_free_node_catalog_selected_with_control(country_code, selected_sources, progress, None)
}

/// Catalog fetch with live progress and an optional cancellation flag.
///
/// The whole network phase is capped at 9.5 seconds so deduplication and the
/// cache write fit inside the 10-second Refresh budget. Requests run on one
/// shared HTTP/2 client with 48-way concurrency; each feed is capped at
/// 192 KiB and 120 parsed nodes. A Stop click sets `abort`, which cancels the
/// remaining queued and in-flight requests and returns the partial catalog.
pub fn fetch_free_node_catalog_selected_with_control(
    country_code: Option<String>,
    selected_sources: Vec<String>,
    progress: Option<Sender<FreeNodeFetchProgress>>,
    abort: Option<Arc<AtomicBool>>,
) -> Result<Vec<CompactFreeNode>, String> {
    let collection = collect_free_node_catalog(country_code, selected_sources, progress, abort)?;
    if collection.nodes.is_empty() {
        return Err(if collection.errors.is_empty() {
            String::from("no free nodes are available from the subscription feeds")
        } else {
            format!(
                "no free nodes could be loaded: {}",
                concise_feed_errors(&collection.errors)
            )
        });
    }
    Ok(filter_catalog_nodes(
        collection.nodes,
        collection.requested_country.as_deref(),
    ))
}

/// Outcome of one Android multi-source fetch, including non-blocking source
/// warnings and whether last-good cached rows stood in for a failed refresh.
pub struct FreeNodeCatalogReport {
    pub nodes: Vec<CompactFreeNode>,
    pub failed_sources: Vec<String>,
    pub from_cache: bool,
    pub refresh_failed: bool,
}

/// Fetch all enabled Free Nodes sources concurrently for Android. Unlike the
/// legacy V2Nodes-only selector, V2Nodes or any other single source failing
/// never aborts healthy sources. Network failure falls back to the persisted
/// last-good catalog instead of returning an empty error screen.
pub fn fetch_free_node_catalog_report(
    country_code: Option<String>,
    force_refresh: bool,
) -> Result<FreeNodeCatalogReport, String> {
    let requested = normalize_country_code(country_code)?;
    let cached = load_free_node_catalog_cache().unwrap_or(None);
    if !force_refresh {
        if let Some(cache) = cached.as_ref() {
            let nodes = cached_nodes_for_country(&cache.nodes, requested.as_deref());
            if !nodes.is_empty() {
                cache_nodes(&nodes);
                return Ok(FreeNodeCatalogReport {
                    nodes,
                    failed_sources: Vec::new(),
                    from_cache: true,
                    refresh_failed: false,
                });
            }
        }
    }

    let collection = collect_free_node_catalog(None, Vec::new(), None, None)?;
    let had_global_nodes = !collection.nodes.is_empty();
    let filtered = filter_catalog_nodes(collection.nodes, requested.as_deref());
    if !filtered.is_empty() || had_global_nodes {
        let from_cache = !collection.any_live_nodes;
        return Ok(FreeNodeCatalogReport {
            nodes: filtered,
            failed_sources: collection.failed_sources,
            from_cache,
            refresh_failed: from_cache,
        });
    }

    if let Some(cache) = cached.as_ref() {
        let fallback = cached_nodes_for_country(&cache.nodes, requested.as_deref());
        if !fallback.is_empty() {
            cache_nodes(&fallback);
            return Ok(FreeNodeCatalogReport {
                nodes: fallback,
                failed_sources: collection.failed_sources,
                from_cache: true,
                refresh_failed: true,
            });
        }
    }

    let detail = concise_feed_errors(&collection.errors);
    Err(format!(
        "all enabled free-node sources failed or timed out: {detail}"
    ))
}

struct FreeNodeCatalogCollection {
    nodes: Vec<CompactFreeNode>,
    errors: Vec<String>,
    failed_sources: Vec<String>,
    requested_country: Option<String>,
    any_live_nodes: bool,
}

fn cached_nodes_for_country(
    nodes: &[CompactFreeNode],
    country_code: Option<&str>,
) -> Vec<CompactFreeNode> {
    match country_code {
        Some(code) => nodes
            .iter()
            .filter(|node| node.country_code() == code)
            .cloned()
            .collect(),
        None => nodes.to_vec(),
    }
}

fn push_unique_source(list: &mut Vec<String>, name: &str) {
    if !name.is_empty() && !list.iter().any(|existing| existing == name) && list.len() < 64 {
        list.push(name.to_owned());
    }
}

fn concise_feed_errors(errors: &[String]) -> String {
    let shown = errors.len().min(4);
    let mut summary = errors[..shown].join("; ");
    if errors.len() > shown {
        summary.push_str(&format!(
            " (and {} more source errors)",
            errors.len() - shown
        ));
    }
    const MAX_ERROR_CHARS: usize = 600;
    if summary.chars().count() > MAX_ERROR_CHARS {
        summary = summary.chars().take(MAX_ERROR_CHARS).collect();
    }
    summary
}

fn collect_free_node_catalog(
    country_code: Option<String>,
    selected_sources: Vec<String>,
    progress: Option<Sender<FreeNodeFetchProgress>>,
    abort: Option<Arc<AtomicBool>>,
) -> Result<FreeNodeCatalogCollection, String> {
    let requested = normalize_country_code(country_code)?;

    let selected: HashSet<String> = selected_sources
        .into_iter()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    let sources = get_free_node_sources().unwrap_or_else(|_| default_free_node_sources());
    let fetch_v2nodes = sources.iter().any(|source| {
        is_v2nodes_source(source)
            && source.enabled
            && (selected.is_empty() || selected.contains(&source.name))
    });
    if !fetch_v2nodes {
        set_v2nodes_warning(None);
    }
    let mut jobs: Vec<AsyncFeedJob> = sources
        .iter()
        .filter(|source| source.enabled)
        .filter(|source| selected.is_empty() || selected.contains(&source.name))
        .filter(|source| !is_v2nodes_source(source))
        .map(|source| AsyncFeedJob {
            source_name: source.name.clone(),
            url: source.url.clone(),
            cached_nodes: None,
        })
        .collect();
    if jobs.is_empty() && !fetch_v2nodes {
        return Err(if selected.is_empty() {
            String::from("no subscription feeds are enabled in Free Node Sources")
        } else {
            String::from("none of the selected subscription feeds are enabled")
        });
    }

    let started = Instant::now();
    let fetch_deadline = started + CATALOG_FETCH_BUDGET;
    let country = requested
        .as_deref()
        .map(|code| (code.to_owned(), free_node_country_name(code)));
    let v2nodes_abort = abort.as_ref().map(Arc::clone);
    let v2nodes_rx = if fetch_v2nodes {
        let (tx, rx) = std::sync::mpsc::channel();
        let country = country.clone();
        std::thread::spawn(move || {
            let (nodes, errors) = fetch_v2nodes_until(
                country.as_ref(),
                Instant::now() + V2NODES_CATALOG_DEADLINE,
                v2nodes_abort,
            );
            let _ = tx.send((nodes, errors));
        });
        Some(rx)
    } else {
        None
    };

    let cached = load_free_node_catalog_cache().unwrap_or(None);
    let cached_by_url = cached_nodes_by_url(&sources, cached.as_ref());
    let mut etags = cached
        .as_ref()
        .map(|cache| cache.etags.clone())
        .unwrap_or_default();
    for job in &mut jobs {
        if let Some(nodes) = cached_by_url.get(&job.url)
            && !nodes.is_empty()
        {
            job.cached_nodes = Some(nodes.clone());
        }
    }
    jobs.sort_by(|left, right| {
        feed_priority(&left.source_name, &left.url)
            .cmp(&feed_priority(&right.source_name, &right.url))
            .then_with(|| left.url.cmp(&right.url))
    });

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("could not start the feed runtime: {error}"))?;
    let client = runtime.block_on(async {
        reqwest::Client::builder()
            .no_proxy()
            .pool_max_idle_per_host(CATALOG_POOL_IDLE_PER_HOST)
            .tcp_nodelay(true)
            .connect_timeout(CATALOG_CONNECT_TIMEOUT)
            .timeout(CATALOG_REQUEST_TIMEOUT)
            .user_agent(format!("NetRust/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| format!("could not build the feed HTTP client: {error}"))
    })?;

    let shared = Arc::new(Mutex::new(Vec::<AsyncFeedOutcome>::new()));
    let request_etags = etags.clone();
    runtime.block_on(async {
        let network = async {
            tokio::select! {
                _ = run_catalog_fetch(
                    client,
                    jobs,
                    request_etags,
                    Arc::clone(&shared),
                    progress,
                    fetch_deadline,
                ) => {}
                _ = wait_for_abort(abort.clone()) => {}
            }
        };
        let _ = tokio::time::timeout(CATALOG_FETCH_BUDGET, network).await;
    });

    let outcomes = std::mem::take(&mut *shared.lock().unwrap_or_else(|error| error.into_inner()));
    let mut nodes = Vec::new();
    let mut errors = Vec::new();
    let mut failed_sources = Vec::new();
    let mut any_live_nodes = false;
    for outcome in outcomes {
        let AsyncFeedOutcome {
            source_name,
            url,
            nodes: result,
            etag,
            used_cached_fallback,
        } = outcome;
        if let Some(etag) = etag {
            etags.insert(url, etag);
        }
        match result {
            Ok(mut parsed) => {
                if parsed.is_empty() {
                    errors.push(format!("{source_name} returned no usable nodes"));
                    push_unique_source(&mut failed_sources, &source_name);
                } else if !used_cached_fallback {
                    any_live_nodes = true;
                }
                nodes.append(&mut parsed);
            }
            Err(error) => {
                push_unique_source(&mut failed_sources, &source_name);
                errors.push(format!("{source_name}: {error}"));
            }
        }
    }

    if let Some(rx) = v2nodes_rx {
        let aborted = abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed));
        if !aborted {
            let remaining = fetch_deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok((mut parsed, mut source_errors)) => {
                    if parsed.is_empty() {
                        source_errors.push(String::from("V2Nodes returned no usable nodes"));
                        push_unique_source(&mut failed_sources, V2NODES_NAME);
                    } else {
                        any_live_nodes = true;
                    }
                    nodes.append(&mut parsed);
                    errors.append(&mut source_errors);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    push_unique_source(&mut failed_sources, V2NODES_NAME);
                    errors.push(String::from("V2Nodes did not finish in time"));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    push_unique_source(&mut failed_sources, V2NODES_NAME);
                    errors.push(String::from("V2Nodes stopped without a result"));
                }
            }
        }
    }

    let mut nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
    if !nodes.is_empty() {
        nodes.sort_by_key(|node| protocol_priority(node.protocol));
        let counts = source_counts(&nodes);
        let mut selected_list: Vec<String> = selected.iter().cloned().collect();
        selected_list.sort();
        cache_nodes(&nodes);
        let _ = save_free_node_catalog_cache(&nodes, &counts, &selected_list, &etags);
    }
    Ok(FreeNodeCatalogCollection {
        nodes,
        errors,
        failed_sources,
        requested_country: requested,
        any_live_nodes,
    })
}

struct AsyncFeedJob {
    source_name: String,
    url: String,
    cached_nodes: Option<Vec<CompactFreeNode>>,
}

struct AsyncFeedOutcome {
    source_name: String,
    url: String,
    nodes: Result<Vec<CompactFreeNode>, String>,
    etag: Option<String>,
    used_cached_fallback: bool,
}

async fn run_catalog_fetch(
    client: reqwest::Client,
    jobs: Vec<AsyncFeedJob>,
    etags: HashMap<String, String>,
    shared: Arc<Mutex<Vec<AsyncFeedOutcome>>>,
    progress: Option<Sender<FreeNodeFetchProgress>>,
    deadline: Instant,
) {
    let total = jobs.len();
    if let Some(progress) = &progress {
        let _ = progress.send(FreeNodeFetchProgress {
            completed: 0,
            total,
            unique_nodes: 0,
        });
    }
    let mut stream = futures::stream::iter(jobs.into_iter().map(|job| {
        let client = client.clone();
        let etag = etags.get(&job.url).cloned();
        fetch_catalog_feed(client, job, etag, deadline)
    }))
    .buffer_unordered(CATALOG_FETCH_CONCURRENCY);
    let mut completed = 0usize;
    let mut unique = HashSet::new();
    while let Some(outcome) = stream.next().await {
        completed += 1;
        if let Ok(nodes) = &outcome.nodes {
            for node in nodes {
                unique.insert(node_digest_key(node));
            }
        }
        if let Some(progress) = &progress {
            let _ = progress.send(FreeNodeFetchProgress {
                completed,
                total,
                unique_nodes: unique.len(),
            });
        }
        shared
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .push(outcome);
    }
}

async fn fetch_catalog_feed(
    client: reqwest::Client,
    job: AsyncFeedJob,
    previous_etag: Option<String>,
    deadline: Instant,
) -> AsyncFeedOutcome {
    fetch_catalog_feed_with_policy(
        client,
        job,
        previous_etag,
        deadline,
        CATALOG_REQUEST_TIMEOUT,
        FEED_MAX_ATTEMPTS,
    )
    .await
}

enum FeedAttempt {
    NotModified,
    Body(Vec<u8>, Option<String>),
}

async fn fetch_catalog_feed_with_policy(
    client: reqwest::Client,
    job: AsyncFeedJob,
    previous_etag: Option<String>,
    deadline: Instant,
    request_timeout: Duration,
    max_attempts: usize,
) -> AsyncFeedOutcome {
    let AsyncFeedJob {
        source_name,
        url,
        cached_nodes,
    } = job;
    let attempts = max_attempts.max(1);
    let mut last_error = String::from("returned no usable nodes");
    let mut last_etag = previous_etag.clone();

    for attempt in 0..attempts {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_error = FEED_READ_TIMEOUT_MESSAGE.to_owned();
            break;
        }
        let attempt_timeout = request_timeout.min(remaining);
        let etag_header = if cached_nodes.is_some() {
            previous_etag.clone()
        } else {
            None
        };
        let request_client = client.clone();
        let request_url = url.clone();
        let send_and_read = async move {
            let mut request = request_client
                .get(&request_url)
                .header(reqwest::header::ACCEPT, "text/plain,text/html,*/*");
            if let Some(etag) = etag_header.as_deref() {
                request = request.header(reqwest::header::IF_NONE_MATCH, etag);
            }
            let mut response = request
                .send()
                .await
                .map_err(|error| error.without_url().to_string())?;
            let status = response.status();
            if status == reqwest::StatusCode::NOT_MODIFIED {
                return Ok(FeedAttempt::NotModified);
            }
            if !status.is_success() {
                return Err(format!("feed server returned HTTP {status}"));
            }
            let etag = response
                .headers()
                .get(reqwest::header::ETAG)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let mut body = Vec::new();
            loop {
                match response.chunk().await {
                    Ok(Some(chunk)) => {
                        let remaining = CATALOG_MAX_FEED_BYTES.saturating_sub(body.len());
                        if chunk.len() > remaining {
                            body.extend_from_slice(&chunk.as_ref()[..remaining]);
                            break;
                        }
                        body.extend_from_slice(&chunk);
                    }
                    Ok(None) => break,
                    Err(error) => return Err(error.without_url().to_string()),
                }
            }
            Ok(FeedAttempt::Body(body, etag))
        };

        match tokio::time::timeout(attempt_timeout, send_and_read).await {
            Ok(Ok(FeedAttempt::NotModified)) => {
                let nodes = cached_nodes.clone().unwrap_or_default();
                if nodes.is_empty() {
                    last_error = String::from("server returned 304 without cached nodes");
                } else {
                    return AsyncFeedOutcome {
                        source_name,
                        url,
                        nodes: Ok(nodes),
                        etag: previous_etag,
                        used_cached_fallback: true,
                    };
                }
            }
            Ok(Ok(FeedAttempt::Body(body, etag))) => {
                last_etag = etag.or(previous_etag.clone());
                let text = feed_body_text(&body);
                let mut nodes = Vec::new();
                parse_payload_limited(
                    &text,
                    &source_name,
                    None,
                    &mut nodes,
                    CATALOG_MAX_NODES_PER_SOURCE,
                );
                if !nodes.is_empty() {
                    return AsyncFeedOutcome {
                        source_name,
                        url,
                        nodes: Ok(nodes),
                        etag: last_etag,
                        used_cached_fallback: false,
                    };
                }
                last_error = String::from("returned no usable nodes");
            }
            Ok(Err(error)) => last_error = error,
            Err(_) => last_error = FEED_READ_TIMEOUT_MESSAGE.to_owned(),
        }

        let after = deadline.saturating_duration_since(Instant::now());
        if attempt + 1 < attempts
            && is_transient_feed_error(&last_error)
            && after > FEED_RETRY_BACKOFF + Duration::from_millis(300)
        {
            tokio::time::sleep(FEED_RETRY_BACKOFF).await;
            continue;
        }
        break;
    }

    // One feed failing must never evict its last-good rows from the catalog.
    if let Some(cached) = cached_nodes.filter(|cached| !cached.is_empty()) {
        return AsyncFeedOutcome {
            source_name,
            url,
            nodes: Ok(cached),
            etag: last_etag,
            used_cached_fallback: true,
        };
    }
    AsyncFeedOutcome {
        source_name,
        url,
        nodes: Err(last_error),
        etag: None,
        used_cached_fallback: false,
    }
}

fn is_transient_feed_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("request timed out")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("os error 11")
        || lower.contains("try again")
        || lower.contains("temporarily unavailable")
        || lower.contains("connection reset")
        || lower.contains("connection aborted")
        || lower.contains("broken pipe")
        || lower.contains("http 502")
        || lower.contains("http 503")
        || lower.contains("http 504")
}

fn feed_body_text(bytes: &[u8]) -> String {
    let truncated = bytes.len() >= CATALOG_MAX_FEED_BYTES;
    let text = String::from_utf8_lossy(bytes);
    if truncated && let Some(end) = text.rfind('\n') {
        return text[..end].to_owned();
    }
    text.into_owned()
}

fn feed_priority(source_name: &str, url: &str) -> (u8, String) {
    let custom = !is_curated_free_node_source_url(url);
    let lower = source_name.to_ascii_lowercase();
    let high_signal = is_verified_source(source_name) || lower.contains("reality");
    let rank = if custom {
        0
    } else if high_signal {
        1
    } else {
        2
    };
    (rank, lower)
}

fn cached_nodes_by_url(
    sources: &[FreeNodeSource],
    cache: Option<&FreeNodeCatalogCache>,
) -> HashMap<String, Vec<CompactFreeNode>> {
    let Some(cache) = cache else {
        return HashMap::new();
    };
    let by_name: HashMap<&str, &str> = sources
        .iter()
        .map(|source| (source.name.as_str(), source.url.as_str()))
        .collect();
    let mut by_url: HashMap<String, Vec<CompactFreeNode>> = HashMap::new();
    for node in &cache.nodes {
        for source_id in source_ids_for(node) {
            let Some(name) = free_node_source_name(source_id) else {
                continue;
            };
            if let Some(url) = by_name.get(name) {
                by_url
                    .entry((*url).to_owned())
                    .or_default()
                    .push(node.clone());
            }
        }
    }
    by_url
}

async fn wait_for_abort(abort: Option<Arc<AtomicBool>>) {
    let Some(flag) = abort else {
        std::future::pending::<()>().await;
        return;
    };
    while !flag.load(Ordering::Relaxed) {
        tokio::time::sleep(CATALOG_ABORT_POLL).await;
    }
}

fn filter_catalog_nodes(
    nodes: Vec<CompactFreeNode>,
    country: Option<&str>,
) -> Vec<CompactFreeNode> {
    match country {
        Some(code) => nodes
            .into_iter()
            .filter(|node| node.country_code() == code)
            .collect(),
        None => nodes,
    }
}

fn is_v2nodes_source(source: &FreeNodeSource) -> bool {
    source
        .url
        .trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(V2NODES_HOME.trim_end_matches('/'))
}

/// Drop every source cache so the next fetch performs a real Refresh.
pub fn clear_free_node_cache() {
    let mut cache = source_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache.clear();
    cache.shrink_to_fit();
    let mut cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache.clear();
    cache.shrink_to_fit();
    V2NODES_HOME_CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .take();
}

fn source_cache() -> &'static Mutex<HashMap<String, Vec<CompactFreeNode>>> {
    V2NODES_SOURCE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_source_nodes(key: &str, nodes: &[CompactFreeNode]) {
    if nodes.is_empty() {
        return;
    }
    let mut cache = source_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let retained: usize = cache.values().map(Vec::len).sum();
    if cache.len() >= 128 || retained.saturating_add(nodes.len()) > SOURCE_CACHE_NODE_LIMIT {
        cache.clear();
        cache.shrink_to_fit();
    }
    cache.insert(key.to_owned(), nodes.to_vec());
}

fn cached_source_nodes(key: &str) -> Option<Vec<CompactFreeNode>> {
    source_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(key)
        .cloned()
}

fn cached_v2nodes(key: &str) -> Option<Vec<CompactFreeNode>> {
    let mut nodes = cached_source_nodes(key)?;
    nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
    nodes.sort_by_key(|node| protocol_priority(node.protocol));
    Some(nodes)
}

fn v2nodes_aborted(abort: Option<&AtomicBool>) -> bool {
    abort.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

fn fetch_v2nodes_until(
    country: Option<&(String, String)>,
    deadline: Instant,
    abort: Option<Arc<AtomicBool>>,
) -> (Vec<CompactFreeNode>, Vec<String>) {
    set_v2nodes_warning(None);
    if v2nodes_aborted(abort.as_deref()) {
        return (Vec::new(), Vec::new());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let subscription_country = country.cloned();
    std::thread::spawn(move || {
        let result = fetch_v2nodes_subscription_until(subscription_country.as_ref(), deadline);
        let _ = tx.send(result);
    });
    let (mut nodes, mut errors) = fetch_v2nodes_pages_until(country, deadline, abort.clone());
    if v2nodes_aborted(abort.as_deref()) {
        let nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
        let cache_key = country.map(|(code, _)| code.as_str()).unwrap_or("ALL");
        cache_source_nodes(cache_key, &nodes);
        return (nodes, errors);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        errors.push(String::from(
            "V2Nodes subscription worker did not finish in time",
        ));
    } else {
        match rx.recv_timeout(remaining) {
            Ok((subscription_nodes, subscription_errors)) => {
                nodes.extend(subscription_nodes);
                errors.extend(subscription_errors);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                errors.push(String::from(
                    "V2Nodes subscription worker did not finish in time",
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                errors.push(String::from(
                    "V2Nodes subscription worker stopped without a result",
                ));
            }
        }
    }
    if let Some((code, _)) = country {
        nodes.extend(cached_country_nodes(code));
    }
    let nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
    if nodes.is_empty() {
        let reason = if errors.is_empty() {
            String::from("no usable nodes")
        } else {
            errors
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join("; ")
        };
        set_v2nodes_warning(Some(format!("V2Nodes fetch returned 0 nodes: {reason}")));
    }
    let cache_key = country.map(|(code, _)| code.as_str()).unwrap_or("ALL");
    cache_source_nodes(cache_key, &nodes);
    (nodes, errors)
}

fn fetch_v2nodes_subscription_until(
    country: Option<&(String, String)>,
    deadline: Instant,
) -> (Vec<CompactFreeNode>, Vec<String>) {
    let mut errors = Vec::new();
    let (key, _active_countries) = match v2nodes_home_until(deadline) {
        Ok(home) => home,
        Err(error) => {
            errors.push(error);
            return (Vec::new(), errors);
        }
    };
    let job = if let Some((code, name)) = country {
        FeedJob {
            source_name: String::from(V2NODES_NAME),
            url: v2nodes_feed_url(&code.to_ascii_lowercase(), &key),
            forced: Some((code.clone(), name.clone())),
        }
    } else {
        FeedJob {
            source_name: String::from(V2NODES_NAME),
            url: v2nodes_feed_url("all", &key),
            forced: None,
        }
    };
    let mut nodes = Vec::new();
    collect_jobs_until(
        vec![job],
        BROWSER_USER_AGENT,
        V2NODES_REQUEST_TIMEOUT,
        deadline,
        &mut nodes,
        &mut errors,
    );
    (nodes, errors)
}

fn fetch_v2nodes_pages_until(
    country: Option<&(String, String)>,
    deadline: Instant,
    abort: Option<Arc<AtomicBool>>,
) -> (Vec<CompactFreeNode>, Vec<String>) {
    let mut errors = Vec::new();
    if v2nodes_aborted(abort.as_deref()) {
        return (Vec::new(), errors);
    }
    let first_url = v2nodes_page_url(country, 1);
    let first = fetch_v2nodes_html_until(&first_url, deadline)
        .map_err(|error| format!("V2Nodes server list page 1: {error}"));
    let first = match first {
        Ok(html) => html,
        Err(error) => return (Vec::new(), vec![error]),
    };
    let page_count = extract_v2nodes_page_count(&first);
    let mut server_ids = extract_v2nodes_server_ids(&first);
    if page_count > 1 {
        let urls: Vec<String> = (2..=page_count)
            .map(|page| v2nodes_page_url(country, page))
            .collect();
        for (url, result) in fetch_text_pages_until(urls, deadline, abort.clone()) {
            match result {
                Ok(html) => server_ids.extend(extract_v2nodes_server_ids(&html)),
                Err(error) => errors.push(format!("V2Nodes server list {url}: {error}")),
            }
        }
    }
    let mut seen = HashSet::new();
    server_ids.retain(|id| seen.insert(id.clone()));
    server_ids.truncate(V2NODES_MAX_SERVERS);
    if server_ids.is_empty() {
        errors.push(String::from("V2Nodes server list had no server links"));
        return (Vec::new(), errors);
    }
    let jobs: Vec<FeedJob> = server_ids
        .into_iter()
        .map(|id| FeedJob {
            source_name: String::from(V2NODES_NAME),
            url: v2nodes_server_url(&id),
            forced: None,
        })
        .collect();
    let mut nodes = Vec::new();
    collect_jobs_until_with(
        jobs,
        BROWSER_USER_AGENT,
        FeedFetchOptions {
            connect_timeout: V2NODES_REQUEST_TIMEOUT,
            request_timeout: V2NODES_REQUEST_TIMEOUT,
            workers: V2NODES_DETAIL_WORKERS,
            max_bytes: V2NODES_PAGE_BYTES,
            max_nodes: usize::MAX,
            truncate: false,
            abort: abort.clone(),
        },
        deadline,
        &mut nodes,
        &mut errors,
        None,
    );
    (nodes, errors)
}

fn fetch_v2nodes_html_until(url: &str, deadline: Instant) -> Result<String, String> {
    let mut last_error = None;
    for attempt in 0..FEED_MAX_ATTEMPTS {
        if attempt > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining <= FEED_RETRY_BACKOFF + Duration::from_millis(400) {
                break;
            }
            std::thread::sleep(FEED_RETRY_BACKOFF);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(FEED_READ_TIMEOUT_MESSAGE.to_owned());
        }
        let timeout = remaining.min(V2NODES_REQUEST_TIMEOUT);
        let result = http::get_text_before_deadline(
            url,
            BROWSER_USER_AGENT,
            "text/html,application/xhtml+xml",
            Some(BROWSER_LANGUAGE),
            V2NODES_PAGE_BYTES,
            timeout,
            timeout,
            deadline,
        );
        match result {
            Ok(html) => return Ok(html),
            Err(error) => {
                if !is_transient_feed_error(&error) {
                    return Err(error);
                }
                last_error = Some(error);
            }
        }
    }
    Err(last_error.unwrap_or_else(|| FEED_READ_TIMEOUT_MESSAGE.to_owned()))
}

fn fetch_text_pages_until(
    urls: Vec<String>,
    deadline: Instant,
    abort: Option<Arc<AtomicBool>>,
) -> Vec<(String, Result<String, String>)> {
    let count = urls.len();
    if count == 0 {
        return Vec::new();
    }
    let queue = Arc::new(Mutex::new(urls.into_iter()));
    let (tx, rx) = std::sync::mpsc::channel();
    let workers = V2NODES_PAGE_WORKERS.min(count).max(1);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        let abort = abort.clone();
        std::thread::spawn(move || {
            loop {
                if v2nodes_aborted(abort.as_deref()) {
                    break;
                }
                let url = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.next()
                };
                let Some(url) = url else {
                    break;
                };
                let result = fetch_v2nodes_html_until(&url, deadline);
                let _ = tx.send((url, result));
            }
        });
    }
    drop(tx);
    let mut pages = Vec::with_capacity(count);
    for _ in 0..count {
        if v2nodes_aborted(abort.as_deref()) {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(page) => pages.push(page),
            Err(_) => break,
        }
    }
    pages
}

fn v2nodes_page_url(country: Option<&(String, String)>, page: u32) -> String {
    if let Some((code, _)) = country {
        format!(
            "https://www.v2nodes.com/country/{}/?page={page}",
            code.to_ascii_lowercase()
        )
    } else {
        format!("{V2NODES_HOME}?page={page}")
    }
}

fn v2nodes_server_url(id: &str) -> String {
    format!("https://www.v2nodes.com/servers/{id}/")
}

fn extract_v2nodes_page_count(html: &str) -> u32 {
    let mut highest = 1u32;
    let mut offset = 0usize;
    while let Some(found) = html[offset..].find("?page=") {
        let start = offset + found + "?page=".len();
        let digits: String = html[start..]
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .collect();
        if let Ok(page) = digits.parse::<u32>() {
            highest = highest.max(page);
        }
        offset = start;
    }
    highest.clamp(1, V2NODES_MAX_SERVER_PAGES)
}

fn extract_v2nodes_server_ids(html: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut offset = 0usize;
    while let Some(found) = html[offset..].find("/servers/") {
        let start = offset + found + "/servers/".len();
        let tail = &html[start..];
        let id: String = tail
            .chars()
            .take_while(|character| character.is_ascii_digit())
            .collect();
        if !id.is_empty() && tail[id.len()..].starts_with('/') {
            ids.push(id);
        }
        offset = start;
    }
    ids
}

fn v2nodes_feed_url(slug: &str, key: &str) -> String {
    format!("{V2NODES_FEED_BASE}/{slug}/?key={key}")
}

#[derive(Clone)]
struct FeedFetchOptions {
    connect_timeout: Duration,
    request_timeout: Duration,
    workers: usize,
    max_bytes: usize,
    max_nodes: usize,
    truncate: bool,
    abort: Option<Arc<AtomicBool>>,
}

fn collect_jobs_until(
    jobs: Vec<FeedJob>,
    user_agent: &str,
    request_timeout: Duration,
    deadline: Instant,
    collected: &mut Vec<CompactFreeNode>,
    errors: &mut Vec<String>,
) {
    collect_jobs_until_with(
        jobs,
        user_agent,
        FeedFetchOptions {
            connect_timeout: request_timeout,
            request_timeout,
            workers: FETCH_WORKERS,
            max_bytes: MAX_FEED_BYTES,
            max_nodes: usize::MAX,
            truncate: false,
            abort: None,
        },
        deadline,
        collected,
        errors,
        None,
    );
}

fn collect_jobs_until_with(
    jobs: Vec<FeedJob>,
    user_agent: &str,
    options: FeedFetchOptions,
    deadline: Instant,
    collected: &mut Vec<CompactFreeNode>,
    errors: &mut Vec<String>,
    progress: Option<&Sender<FreeNodeFetchProgress>>,
) {
    if jobs.is_empty() {
        return;
    }
    let count = jobs.len();
    if let Some(progress) = progress {
        let _ = progress.send(FreeNodeFetchProgress {
            completed: 0,
            total: count,
            unique_nodes: 0,
        });
    }
    let mut completed = 0usize;
    let mut unique = HashSet::new();
    let queue = Arc::new(Mutex::new(jobs.into_iter()));
    let (tx, rx) = std::sync::mpsc::channel();
    let workers = options.workers.min(count).max(1);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        let user_agent = user_agent.to_owned();
        let options = options.clone();
        std::thread::spawn(move || {
            loop {
                if options
                    .abort
                    .as_ref()
                    .is_some_and(|flag| flag.load(Ordering::Relaxed))
                {
                    break;
                }
                let job = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.next()
                };
                let Some(job) = job else {
                    break;
                };
                let mut attempt = 0usize;
                let payload = loop {
                    attempt += 1;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break Err(FEED_READ_TIMEOUT_MESSAGE.to_owned());
                    }
                    let read_timeout = options.request_timeout.min(remaining);
                    let connect_timeout = options.connect_timeout.min(remaining);
                    let result = if options.truncate {
                        http::get_text_prefix_with_timeout(
                            &job.url,
                            &user_agent,
                            "text/plain,text/html,*/*",
                            None,
                            options.max_bytes,
                            connect_timeout,
                            read_timeout,
                        )
                    } else {
                        http::get_text_before_deadline(
                            &job.url,
                            &user_agent,
                            "text/plain,text/html,*/*",
                            None,
                            options.max_bytes,
                            connect_timeout,
                            read_timeout,
                            deadline,
                        )
                    };
                    match result {
                        Err(error)
                            if attempt < FEED_MAX_ATTEMPTS && is_transient_feed_error(&error) =>
                        {
                            let after = deadline.saturating_duration_since(Instant::now());
                            if after > FEED_RETRY_BACKOFF + Duration::from_millis(300) {
                                std::thread::sleep(FEED_RETRY_BACKOFF);
                                continue;
                            }
                            break Err(error);
                        }
                        other => break other,
                    }
                };
                let _ = tx.send(FeedPayload {
                    source_name: job.source_name,
                    forced: job.forced,
                    payload,
                });
            }
        });
    }
    drop(tx);

    for _ in 0..count {
        if options
            .abort
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let result = match rx.recv_timeout(remaining) {
            Ok(result) => result,
            Err(_) => break,
        };
        completed += 1;
        match result.payload {
            Ok(payload) => {
                let mut parsed = Vec::new();
                let forced = result
                    .forced
                    .as_ref()
                    .map(|(code, name)| (code.as_str(), name.as_str()));
                parse_payload_limited(
                    &payload,
                    &result.source_name,
                    forced,
                    &mut parsed,
                    options.max_nodes,
                );
                if let Some((code, _)) = forced {
                    parsed.retain(|node| node.country_code() == code);
                }
                if parsed.is_empty() {
                    errors.push(format!("{} returned no usable nodes", result.source_name));
                }
                for node in &parsed {
                    unique.insert(node_digest_key(node));
                }
                collected.extend(parsed);
            }
            Err(error) => errors.push(format!("{}: {error}", result.source_name)),
        }
        if let Some(progress) = progress {
            let _ = progress.send(FreeNodeFetchProgress {
                completed,
                total: count,
                unique_nodes: unique.len(),
            });
        }
    }
}

fn cached_country_nodes(code: &str) -> Vec<CompactFreeNode> {
    let cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache
        .values()
        .filter(|node| node.country_code() == code)
        .filter(|node| node.source_name() == Some(V2NODES_NAME))
        .cloned()
        .collect()
}

/// Measure a node's liveness with the fast fail-fast path.
///
/// Stage one opens the endpoint TCP socket with `TCP_NODELAY` and a 1.5-second
/// cap. Stage two performs one proxy handshake and one `generate_204` exchange
/// inside the remaining 2.5-second budget. Dead hosts therefore fail fast
/// instead of waiting through a TLS handshake and a two-sample RTT loop.
pub fn ping_free_nodes(node_ids: Vec<String>) -> Vec<FreeNodePing> {
    ping_free_nodes_with_speed(node_ids, false)
}

/// Measure Free Nodes liveness and, optionally, one opt-in download sample.
///
/// `measure_download` is the explicit Speed-test checkbox; normal Ping and
/// Alive Check calls pass `false`, so they never transfer the 256 KiB sample.
pub fn ping_free_nodes_with_speed(
    node_ids: Vec<String>,
    measure_download: bool,
) -> Vec<FreeNodePing> {
    let requested = node_ids.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    ping_free_nodes_streaming(
        node_ids,
        measure_download,
        Arc::new(AtomicBool::new(false)),
        tx,
    );
    let mut results = HashMap::new();
    for ping in rx {
        results.insert(ping.id.clone(), ping);
    }
    requested
        .into_iter()
        .map(|id| {
            results.remove(&id).unwrap_or(FreeNodePing {
                id,
                latency_ms: None,
                download_kbps: None,
            })
        })
        .collect()
}

/// Run up to 48 fail-fast probes concurrently and stream each result as soon
/// as it finishes.
///
/// The caller owns a cancellation flag; setting it makes parked and in-flight
/// probe futures stop within one 25 ms watchdog tick. Unknown ids are reported
/// immediately with `latency_ms = None`.
pub fn ping_free_nodes_streaming(
    node_ids: Vec<String>,
    measure_download: bool,
    cancel: Arc<AtomicBool>,
    results: Sender<FreeNodePing>,
) {
    if node_ids.is_empty() {
        return;
    }
    // Only the compact raw URI crosses into the workers; each probe task
    // materializes its own temporary profile for Stage 2 and drops it as
    // soon as that single node's probe completes.
    let mut targets: Vec<(String, Box<str>)> = Vec::new();
    {
        let cache = node_cache()
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        for id in node_ids {
            match cache.get(&id) {
                Some(node) => targets.push((id, node.raw_uri.clone())),
                None => {
                    let _ = results.send(FreeNodePing {
                        id,
                        latency_ms: None,
                        download_kbps: None,
                    });
                }
            }
        }
    }
    if targets.is_empty() {
        return;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("netrust-free-nodes")
        .max_blocking_threads(8)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            for (id, _) in targets {
                let _ = results.send(FreeNodePing {
                    id,
                    latency_ms: None,
                    download_kbps: None,
                });
            }
            return;
        }
    };

    runtime.block_on(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(PING_CONCURRENCY));
        let mut handles = Vec::with_capacity(targets.len());
        for (id, raw_uri) in targets {
            let semaphore = Arc::clone(&semaphore);
            let cancel = Arc::clone(&cancel);
            let results = results.clone();
            handles.push(tokio::spawn(async move {
                let Ok(_permit) = semaphore.acquire_owned().await else {
                    return;
                };
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                // Lazy Stage-2 materialization: parse this one node's URI,
                // probe through the temporary profile, then drop it.
                let profile = match parser::parse_uri(&raw_uri) {
                    Ok(profile) => profile,
                    Err(_) => {
                        let _ = results.send(FreeNodePing {
                            id,
                            latency_ms: None,
                            download_kbps: None,
                        });
                        return;
                    }
                };
                let outcome = tokio::select! {
                    _ = wait_for_probe_cancel(Arc::clone(&cancel)) => None,
                    outcome = crate::core::xray_engine::probe_proxy_profile_fail_fast(
                        &profile,
                        measure_download,
                    ) => Some(outcome),
                };
                let Some(outcome) = outcome else {
                    return;
                };
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let (latency_ms, download_kbps) = match outcome {
                    Ok(metrics) => (Some(metrics.latency_ms), metrics.download_kbps),
                    Err(_) => (None, None),
                };
                let _ = results.send(FreeNodePing {
                    id,
                    latency_ms,
                    download_kbps,
                });
            }));
        }
        for handle in handles {
            let _ = handle.await;
        }
    });
}

async fn wait_for_probe_cancel(cancel: Arc<AtomicBool>) {
    while !cancel.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn node_cache() -> &'static Mutex<HashMap<String, CompactFreeNode>> {
    NODE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cache_nodes(nodes: &[CompactFreeNode]) {
    let mut cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if cache.len().saturating_add(nodes.len()) > NODE_CACHE_LIMIT {
        cache.clear();
        cache.shrink_to_fit();
    }
    for node in nodes {
        cache.insert(node.id.to_string(), node.clone());
    }
}

fn v2nodes_home_until(deadline: Instant) -> Result<(String, Vec<FreeNodeCountry>), String> {
    let cache = V2NODES_HOME_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(cache) = cache.lock()
        && let Some(home) = cache.as_ref()
        && home.fetched_at.elapsed() < V2NODES_KEY_TTL
        && let Some(key) = home.key.as_ref()
    {
        return Ok((key.clone(), home.countries.clone()));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(String::from("the V2Nodes deadline expired"));
    }
    let html = http::get_text_with_timeout(
        V2NODES_HOME,
        BROWSER_USER_AGENT,
        BROWSER_ACCEPT,
        Some(BROWSER_LANGUAGE),
        4 * 1024 * 1024,
        remaining.min(V2NODES_REQUEST_TIMEOUT),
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
            if (8..=128).contains(&key.len())
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            {
                return Some(key);
            }
        }
        rest = &rest[index + needle.len()..];
    }
    None
}

fn canonical_source_url(url: &str) -> String {
    let url = url.trim();
    let url = url.split_once('#').map(|(base, _)| base).unwrap_or(url);
    url.trim_end_matches('/').to_owned()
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
        if !seen.insert(canonical_source_url(url)) {
            continue;
        }
        let base = if name.is_empty() {
            "Custom source"
        } else {
            name
        };
        normalized.push(FreeNodeSource {
            name: unique_source_name(&normalized, base),
            url: url.to_owned(),
            enabled: source.enabled,
        });
    }
    Ok(normalized)
}

fn unique_source_name(existing: &[FreeNodeSource], base: &str) -> String {
    if !existing.iter().any(|source| source.name == base) {
        return base.to_owned();
    }
    for suffix_index in 2..1000 {
        let suffix = format!(" ({suffix_index})");
        let max_base_bytes = MAX_SOURCE_NAME.saturating_sub(suffix.len());
        let mut shortened = String::new();
        for character in base.chars() {
            if shortened.len() + character.len_utf8() > max_base_bytes {
                break;
            }
            shortened.push(character);
        }
        let candidate = format!("{shortened}{suffix}");
        if !existing.iter().any(|source| source.name == candidate) {
            return candidate;
        }
    }
    let mut fallback = String::from("Custom source");
    let mut suffix_index = 2;
    while existing.iter().any(|source| source.name == fallback) {
        fallback = format!("Custom source ({suffix_index})");
        suffix_index += 1;
    }
    fallback
}

#[cfg(test)]
fn parse_payload(
    payload: &str,
    source_name: &str,
    forced_country: Option<(&str, &str)>,
    out: &mut Vec<CompactFreeNode>,
) {
    parse_payload_limited(payload, source_name, forced_country, out, usize::MAX);
}

fn parse_payload_limited(
    payload: &str,
    source_name: &str,
    forced_country: Option<(&str, &str)>,
    out: &mut Vec<CompactFreeNode>,
    limit: usize,
) {
    let max_len = out.len().saturating_add(limit);
    if out.len() >= max_len {
        return;
    }
    let decoded = decode_payload(payload);
    // Intern the source once per payload instead of per parsed line.
    let source_id = intern_source_id(source_name);
    for line in decoded.lines() {
        if out.len() >= max_len {
            break;
        }
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        let decoded_line = decode_html_entities(line);
        let lower = decoded_line.to_ascii_lowercase();
        if lower.starts_with("vless://")
            || lower.starts_with("vmess://")
            || lower.starts_with("trojan://")
            || lower.starts_with("ss://")
        {
            for uri in parser::split_link_text(&decoded_line) {
                if out.len() >= max_len {
                    break;
                }
                add_config_uri(&uri, source_id, forced_country, out);
            }
            continue;
        }
        if !decoded_line.contains("://") {
            continue;
        }
        // A subscription endpoint can return an HTML page wrapping the same
        // URIs in anchors or textareas. Pull every supported inline URI out of
        // that markup instead of requiring one bare URI per line.
        for uri in inline_config_uris(&decoded_line) {
            if out.len() >= max_len {
                break;
            }
            add_config_uri(&uri, source_id, forced_country, out);
        }
    }
}

fn add_config_uri(
    line: &str,
    source_id: u16,
    forced_country: Option<(&str, &str)>,
    out: &mut Vec<CompactFreeNode>,
) {
    let Ok(profile) = parser::parse_uri(line) else {
        return;
    };
    if !matches!(
        profile.protocol,
        Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
    ) {
        return;
    }
    let country_code: &str = match forced_country {
        Some((code, _name)) => code,
        None => infer_country_with_address(&profile.name, &profile.address).0,
    };
    let mut profile = profile;
    profile.name = clean_remark(&profile.name);
    if profile.name.trim().is_empty() {
        profile.name = profile.address.clone();
    }
    // Compact immediately: the parsed profile (and every heap string
    // in it) drops at the end of this iteration.
    if let Some(node) = compact_from_profile(&profile, country_code, &[source_id]) {
        out.push(node);
    }
}

fn inline_config_uris(text: &str) -> Vec<String> {
    let starts = parser::proxy_scheme_starts(text, true);
    let mut uris = Vec::with_capacity(starts.len());
    for (position, start) in starts.iter().copied().enumerate() {
        let next_start = starts.get(position + 1).copied().unwrap_or(text.len());
        let tail = &text[start..next_start];
        let end = tail
            .find(|character: char| {
                character.is_whitespace()
                    || matches!(character, '"' | '\'' | '<' | '>' | '`' | '\\')
            })
            .map(|offset| start + offset)
            .unwrap_or(next_start);
        let uri = text[start..end].trim();
        if !uri.is_empty() {
            uris.push(uri.to_owned());
        }
    }
    uris
}

/// Decode the HTML character references a subscription feed can wrap a share
/// link in.
///
/// Decoding runs in one left-to-right pass: rewriting `&amp;` first and then
/// the rest (as a chain of `replace` calls does) would turn `&amp;lt;` into
/// `&lt;` and then into `<`, corrupting a literal `&lt;` in a remark. Both
/// named and numeric (`&#38;`, `&#x26;`) forms are handled, and an entity that
/// is not a known reference or whose code point is a control character is left
/// exactly as it arrived.
fn decode_html_entities(text: &str) -> Cow<'_, str> {
    let Some(first) = text.find('&') else {
        return Cow::Borrowed(text);
    };
    let mut decoded = String::with_capacity(text.len());
    decoded.push_str(&text[..first]);
    let mut rest = &text[first..];
    while let Some(ampersand) = rest.find('&') {
        decoded.push_str(&rest[..ampersand]);
        rest = &rest[ampersand..];
        let Some(semicolon) = rest.find(';') else {
            break;
        };
        // A URL query separator is `&name=value`, not an entity: only a short
        // `&…;` run without whitespace can be a character reference.
        let character = {
            let entity = &rest[1..semicolon];
            if entity.is_empty()
                || entity.chars().count() > 10
                || entity.contains(|character: char| character.is_whitespace() || character == '&')
            {
                None
            } else {
                decode_entity(entity)
            }
        };
        match character {
            Some(character) => {
                decoded.push(character);
                rest = &rest[semicolon + 1..];
            }
            None => {
                decoded.push('&');
                rest = &rest[1..];
            }
        }
    }
    decoded.push_str(rest);
    Cow::Owned(decoded)
}

/// Resolve one character reference body (the text between `&` and `;`).
fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" | "AMP" => Some('&'),
        "lt" | "LT" => Some('<'),
        "gt" | "GT" => Some('>'),
        "quot" | "QUOT" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        _ => decode_numeric_entity(entity),
    }
}

/// Numeric reference body: hex (`#x26`) first, then decimal (`#38`).
fn decode_numeric_entity(entity: &str) -> Option<char> {
    if let Some(digits) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        return printable_entity(u32::from_str_radix(digits, 16).ok()?);
    }
    numeric_entity(entity)
}

/// Numeric reference body (`&#38;`) or nothing when it is not decimal digits.
fn numeric_entity(entity: &str) -> Option<char> {
    let digits = entity.strip_prefix('#')?;
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    printable_entity(digits.parse::<u32>().ok()?)
}

/// Reject the control range so a feed cannot inject an invisible separator.
fn printable_entity(code: u32) -> Option<char> {
    if code < 0x20 || code == 0x7F {
        return None;
    }
    char::from_u32(code)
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

fn node_has_source(node: &CompactFreeNode, source_name: &str) -> bool {
    node.source_indices
        .iter()
        .any(|source_id| free_node_source_name(*source_id) == Some(source_name))
}

fn node_has_custom_source(node: &CompactFreeNode, curated: &HashSet<String>) -> bool {
    node.source_indices.iter().any(|source_id| {
        free_node_source_name(*source_id).is_some_and(|name| !curated.contains(name))
    })
}

fn retain_top_nodes(nodes: Vec<CompactFreeNode>, limit: usize) -> Vec<CompactFreeNode> {
    retain_top_nodes_with_quotas(
        nodes,
        limit,
        V2NODES_RETENTION_QUOTA,
        CUSTOM_RETENTION_QUOTA,
    )
}

fn retain_top_nodes_with_quotas(
    mut nodes: Vec<CompactFreeNode>,
    limit: usize,
    v2nodes_quota: usize,
    custom_quota: usize,
) -> Vec<CompactFreeNode> {
    if nodes.len() <= limit {
        nodes.shrink_to_fit();
        return nodes;
    }
    if limit == 0 {
        return Vec::new();
    }
    nodes.sort_by(|left, right| {
        right
            .liveness_score
            .cmp(&left.liveness_score)
            .then_with(|| right.source_indices.len().cmp(&left.source_indices.len()))
            .then_with(|| protocol_priority(left.protocol).cmp(&protocol_priority(right.protocol)))
            .then_with(|| left.name.cmp(&right.name))
    });
    let curated: HashSet<String> = default_free_node_sources()
        .into_iter()
        .map(|source| source.name)
        .collect();
    let mut keep = vec![false; nodes.len()];
    let mut kept = 0usize;
    for (index, node) in nodes.iter().enumerate() {
        if kept >= v2nodes_quota.min(limit) {
            break;
        }
        if node_has_source(node, V2NODES_NAME) {
            keep[index] = true;
            kept += 1;
        }
    }
    let custom_budget = custom_quota.min(limit.saturating_sub(kept));
    let mut custom_kept = 0usize;
    if custom_budget > 0 {
        for (index, node) in nodes.iter().enumerate() {
            if custom_kept >= custom_budget {
                break;
            }
            if !keep[index] && node_has_custom_source(node, &curated) {
                keep[index] = true;
                kept += 1;
                custom_kept += 1;
            }
        }
    }
    let mut countries: HashSet<&str> = HashSet::new();
    for (index, node) in nodes.iter().enumerate() {
        if keep[index] {
            countries.insert(node.country_code());
        }
    }
    for (index, node) in nodes.iter().enumerate() {
        if kept >= limit {
            break;
        }
        if !keep[index] && countries.insert(node.country_code()) {
            keep[index] = true;
            kept += 1;
        }
    }
    if kept < limit {
        for index in 0..nodes.len() {
            if !keep[index] {
                keep[index] = true;
                kept += 1;
                if kept >= limit {
                    break;
                }
            }
        }
    }
    drop(countries);
    let mut retained: Vec<CompactFreeNode> = nodes
        .into_iter()
        .zip(keep)
        .filter_map(|(node, keep)| keep.then_some(node))
        .collect();
    retained.shrink_to_fit();
    retained
}

fn deduplicate(nodes: Vec<CompactFreeNode>) -> Vec<CompactFreeNode> {
    let curated_sources: HashSet<String> = default_free_node_sources()
        .into_iter()
        .map(|source| source.name)
        .collect();
    let mut seen: HashMap<[u8; 8], usize> = HashMap::new();
    let mut source_sets: Vec<HashSet<u16>> = Vec::new();
    let mut out: Vec<CompactFreeNode> = Vec::with_capacity(nodes.len());
    for node in nodes {
        let digest = node_digest_key(&node);
        if let Some(&index) = seen.get(&digest) {
            if display_name_quality(&node.name, &node.address)
                > display_name_quality(&out[index].name, &out[index].address)
            {
                out[index].name = node.name.clone();
                out[index].country = node.country;
            }
            for source_id in source_ids_for(&node) {
                source_sets[index].insert(source_id);
            }
        } else {
            seen.insert(digest, out.len());
            source_sets.push(source_ids_for(&node).into_iter().collect());
            out.push(node);
        }
    }
    for (index, node) in out.iter_mut().enumerate() {
        let sources = &source_sets[index];
        let mut verified = false;
        let mut custom = false;
        for source_id in sources {
            if let Some(name) = free_node_source_name(*source_id) {
                verified |= is_verified_source(name);
                custom |= !curated_sources.contains(name);
            }
        }
        // Materialize one profile at a time for the heuristic inputs the
        // compact summary does not retain (credential, SNI, REALITY key),
        // then drop it before moving to the next unique node.
        node.liveness_score = match node.to_profile() {
            Ok(profile) => heuristic_liveness_score(&profile, sources.len(), verified, custom),
            Err(_) => heuristic_liveness_score_from_compact(node, sources.len(), verified, custom),
        };
        let mut indices: Vec<u16> = sources.iter().copied().collect();
        indices.sort_unstable();
        indices.dedup();
        node.source_indices = indices.into_boxed_slice();
    }
    out.sort_by(|left, right| {
        left.country_name()
            .cmp(right.country_name())
            .then_with(|| protocol_key(left.protocol).cmp(protocol_key(right.protocol)))
            .then_with(|| left.name.cmp(&right.name))
    });
    out
}

fn source_ids_for(node: &CompactFreeNode) -> Vec<u16> {
    let mut ids: Vec<u16> = node.source_indices.iter().copied().collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn is_verified_source(source: &str) -> bool {
    const QUALITY_FEED_HINTS: &[&str] = &[
        "verified/configs.txt",
        "reachable-fast.txt",
        "alive-stable",
        "highspeed.txt",
        "fast/configs.txt",
        "all_valid_proxies.txt",
    ];
    let source = source.to_ascii_lowercase();
    QUALITY_FEED_HINTS.iter().any(|hint| source.contains(hint))
}

fn heuristic_liveness_score(
    profile: &Profile,
    consensus: usize,
    verified_source: bool,
    custom_source: bool,
) -> u8 {
    let mut score: i32 = 30;
    if consensus >= 2 {
        score += 18 + (consensus.min(5) as i32 - 2) * 3;
    }
    if verified_source {
        score += 12;
    }
    if custom_source && !verified_source {
        score += 6;
    }
    if !profile.credential.trim().is_empty() {
        score += 4;
    }
    if endpoint_is_bogon(&profile.address) {
        score -= 30;
    } else {
        score += 8;
    }
    if matches!(profile.port, 443 | 2053 | 2083 | 2087 | 2096 | 8443) {
        score += 7;
    }
    if has_valid_sni(profile) {
        score += 5;
    }
    score += match (profile.protocol, profile.security, profile.transport) {
        (Protocol::Vless, Security::Reality, _)
            if !profile.reality_public_key.trim().is_empty() && has_valid_sni(profile) =>
        {
            18
        }
        (Protocol::Vless, Security::Tls, Transport::Ws) if has_valid_sni(profile) => 15,
        (Protocol::Trojan, Security::Tls, _) if has_valid_sni(profile) => 14,
        _ => 0,
    };
    score.clamp(0, 100) as u8
}

/// Fallback heuristic using only compact fields, for a node whose raw URI
/// cannot be parsed back into a profile. Mirrors the consensus / verified /
/// custom / port / bogon terms of [`heuristic_liveness_score`]; credential,
/// SNI, and REALITY-key terms are unavailable without materializing.
fn heuristic_liveness_score_from_compact(
    node: &CompactFreeNode,
    consensus: usize,
    verified_source: bool,
    custom_source: bool,
) -> u8 {
    let mut score: i32 = 30;
    if consensus >= 2 {
        score += 18 + (consensus.min(5) as i32 - 2) * 3;
    }
    if verified_source {
        score += 12;
    }
    if custom_source && !verified_source {
        score += 6;
    }
    if endpoint_is_bogon(&node.address) {
        score -= 30;
    } else {
        score += 8;
    }
    if matches!(node.port, 443 | 2053 | 2083 | 2087 | 2096 | 8443) {
        score += 7;
    }
    score += match (node.protocol, node.security, node.transport) {
        (Protocol::Vless, Security::Reality, _) => 10,
        (Protocol::Vless, Security::Tls, Transport::Ws) => 8,
        (Protocol::Trojan, Security::Tls, _) => 8,
        _ => 0,
    };
    score.clamp(0, 100) as u8
}

/// Deduplication/progress key derived from the node's 16-hex id (the first
/// 8 bytes of its technical-identity digest), avoiding a per-node profile
/// resurrection or full digest recomputation. Falls back to hashing the
/// raw URI when an id is not well-formed hex.
fn node_digest_key(node: &CompactFreeNode) -> [u8; 8] {
    let id: &str = &node.id;
    let bytes = id.as_bytes();
    if bytes.len() == 16 && bytes.iter().all(|byte| byte.is_ascii_hexdigit()) {
        let mut key = [0u8; 8];
        for (index, pair) in bytes.chunks_exact(2).enumerate() {
            let high =
                u8::from_str_radix(std::str::from_utf8(pair).unwrap_or("00"), 16).unwrap_or(0);
            key[index] = high;
        }
        return key;
    }
    let digest = Sha256::digest(node.raw_uri.as_bytes());
    let mut key = [0u8; 8];
    key.copy_from_slice(&digest[..8]);
    key
}

fn has_valid_sni(profile: &Profile) -> bool {
    let sni = profile.sni.trim();
    !sni.is_empty() && sni.parse::<IpAddr>().is_err() && !endpoint_is_bogon(sni)
}

fn endpoint_is_bogon(address: &str) -> bool {
    let address = address.trim();
    let address = address
        .strip_prefix('[')
        .and_then(|rest| rest.split(']').next())
        .unwrap_or(address);
    address.parse::<IpAddr>().map(is_bogon_ip).unwrap_or(false)
}

fn is_bogon_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            let octets = address.octets();
            address.is_private()
                || address.is_loopback()
                || address.is_link_local()
                || address.is_unspecified()
                || address.is_multicast()
                || octets == [255, 255, 255, 255]
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
                || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
        }
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                return is_bogon_ip(IpAddr::V4(mapped));
            }
            let first = address.segments()[0];
            address.is_loopback()
                || address.is_unspecified()
                || address.is_multicast()
                || first & 0xfe00 == 0xfc00
                || first & 0xffc0 == 0xfe80
        }
    }
}

fn identity_digest(profile: &Profile) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hash_identity_field(&mut hasher, protocol_key(profile.protocol));
    hash_identity_field(
        &mut hasher,
        profile.address.trim().to_ascii_lowercase().as_str(),
    );
    hasher.update(profile.port.to_le_bytes());
    hash_identity_field(&mut hasher, profile.credential.trim());
    hash_identity_field(&mut hasher, profile.security.label());
    hash_identity_field(&mut hasher, profile.transport.label());
    hash_identity_field(
        &mut hasher,
        profile.host.trim().to_ascii_lowercase().as_str(),
    );
    hash_identity_field(&mut hasher, canonical_identity_path(&profile.path).as_str());
    hash_identity_field(
        &mut hasher,
        profile.sni.trim().to_ascii_lowercase().as_str(),
    );
    hash_identity_field(
        &mut hasher,
        profile.fingerprint.trim().to_ascii_lowercase().as_str(),
    );
    hash_identity_field(&mut hasher, canonical_identity_alpn(&profile.alpn).as_str());
    hash_identity_field(&mut hasher, normalize_vless_flow(&profile.flow).as_str());
    hash_identity_field(&mut hasher, profile.reality_public_key.trim());
    hash_identity_field(
        &mut hasher,
        profile
            .reality_short_id
            .trim()
            .to_ascii_lowercase()
            .as_str(),
    );
    hash_identity_field(
        &mut hasher,
        canonical_identity_path(&profile.reality_spider_x).as_str(),
    );
    hash_identity_field(&mut hasher, profile.custom_payload.trim());
    hash_identity_field(
        &mut hasher,
        profile.grpc_mode.trim().to_ascii_lowercase().as_str(),
    );
    hash_identity_field(
        &mut hasher,
        profile.grpc_authority.trim().to_ascii_lowercase().as_str(),
    );
    hash_identity_field(
        &mut hasher,
        normalize_xhttp_mode(profile.xhttp_mode.as_deref().unwrap_or("")).as_str(),
    );
    hash_identity_field(
        &mut hasher,
        canonical_identity_json(profile.xhttp_extra.as_deref().unwrap_or("")).as_str(),
    );
    hash_identity_field(&mut hasher, profile.username.trim());
    hash_identity_field(&mut hasher, profile.ssh_username.trim());
    hash_identity_field(&mut hasher, profile.ssh_password.trim());
    hash_identity_field(&mut hasher, profile.ssh_private_key_path.trim());
    hash_identity_field(&mut hasher, profile.ssh_key_passphrase.trim());
    hasher.update([u8::from(profile.allow_insecure)]);
    hasher.update([u8::from(profile.mux_enabled)]);
    hasher.update(profile.mux_concurrency.to_le_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&digest);
    bytes
}

fn hash_identity_field(hasher: &mut Sha256, value: &str) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value.as_bytes());
}

fn canonical_identity_path(raw: &str) -> String {
    let mut decoded = raw.trim().to_owned();
    for _ in 0..2 {
        let next = percent_decode_str(&decoded)
            .decode_utf8_lossy()
            .into_owned();
        if next == decoded {
            break;
        }
        decoded = next;
    }
    let decoded = decoded.trim();
    if decoded.is_empty() {
        String::new()
    } else if decoded.starts_with('/') {
        decoded.to_owned()
    } else {
        format!("/{decoded}")
    }
}

fn canonical_identity_alpn(raw: &str) -> String {
    let mut values: Vec<String> = raw
        .split(',')
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())
        .collect();
    values.sort();
    values.dedup();
    values.join(",")
}

fn canonical_identity_json(raw: &str) -> String {
    let raw = raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    serde_json::from_str::<serde_json::Value>(raw)
        .map(|value| value.to_string())
        .unwrap_or_else(|_| raw.to_owned())
}

fn display_name_quality(name: &str, address: &str) -> usize {
    let name = name.trim();
    if name.is_empty() {
        return 0;
    }
    if name.eq_ignore_ascii_case(address.trim()) {
        return 1;
    }
    1 + name
        .chars()
        .filter(|character| character.is_alphanumeric())
        .count()
}

fn identity_key(profile: &Profile) -> String {
    let mut output = String::with_capacity(64);
    for byte in identity_digest(profile) {
        let _ = write!(&mut output, "{byte:02x}");
    }
    output
}

/// Stable identifier for a profile, shared with the desktop saved-state cache
/// and the Android inspector.
pub fn free_node_id(profile: &Profile) -> String {
    identity_key(profile)[..16].to_owned()
}

fn node_id(profile: &Profile) -> String {
    free_node_id(profile)
}

/// Strip flag emojis, pictographs, separators, and broken leading bracket
/// artifacts from a remark. The canonical implementation lives in
/// `models` so storage/import boundaries clean names the same way; country
/// inference always runs on the raw remark before this is applied. An empty
/// result means no usable text remained and callers substitute the address.
fn clean_remark(name: &str) -> String {
    crate::models::clean_display_name(name)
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

/// Prefer the remark's flag/name/tag, then fall back to hostname/TLD hints.
fn infer_country_with_address(name: &str, address: &str) -> (&'static str, &'static str) {
    let (code, country) = infer_country(name);
    if code != "UN" {
        return (code, country);
    }
    infer_country_from_host(address).unwrap_or(("UN", "Global"))
}

fn country_from_token(token: &str) -> Option<(&'static str, &'static str)> {
    let token = token.trim().to_ascii_uppercase();
    if token.is_empty() {
        return None;
    }
    let code = ALIASES
        .iter()
        .find(|(alias, _)| *alias == token.as_str())
        .map(|(_, code)| *code)
        .unwrap_or(token.as_str());
    COUNTRIES
        .iter()
        .find(|(candidate, _)| *candidate == code)
        .copied()
}

/// Endpoint hints are deliberately conservative: a last-label ccTLD or a
/// country code directly embedded in a hostname label (`de-node`, `us1`). A
/// bare two-letter label such as `in.example.com` is not enough because it is
/// too often an English word rather than a country tag.
fn infer_country_from_host(address: &str) -> Option<(&'static str, &'static str)> {
    let mut host = address.trim();
    if host.starts_with('[') {
        host = host.strip_prefix('[')?.split(']').next()?;
    } else if let Some((candidate, port)) = host.rsplit_once(':')
        && !port.is_empty()
        && port.chars().all(|character| character.is_ascii_digit())
    {
        host = candidate;
    }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    if labels.len() < 2 {
        return None;
    }
    let tld = labels.last().copied()?;
    if !GENERIC_COUNTRY_TLDS.contains(&tld)
        && let Some(country) = country_from_token(tld)
    {
        return Some(country);
    }
    let role_words = [
        "cdn", "edge", "exit", "gateway", "host", "node", "proxy", "relay", "server", "vps",
    ];
    for label in labels.iter().take(labels.len() - 1) {
        let parts: Vec<&str> = label
            .split(['-', '_'])
            .filter(|part| !part.is_empty())
            .collect();
        for (index, part) in parts.iter().enumerate() {
            let part = *part;
            let (code, explicit) = if part.len() == 2 && part.is_ascii() {
                (part, false)
            } else if part.len() > 2
                && part.is_ascii()
                && part[..2].chars().all(|c| c.is_ascii_alphabetic())
                && part[2..].chars().all(|c| c.is_ascii_digit())
            {
                (&part[..2], true)
            } else {
                continue;
            };
            let adjacent_role = index
                .checked_sub(1)
                .and_then(|index| parts.get(index))
                .is_some_and(|candidate| role_words.contains(candidate))
                || parts
                    .get(index + 1)
                    .is_some_and(|candidate| role_words.contains(candidate));
            if !explicit
                && !adjacent_role
                && AMBIGUOUS_HOST_CODES
                    .iter()
                    .any(|candidate| candidate.eq_ignore_ascii_case(code))
            {
                continue;
            }
            if let Some(country) = country_from_token(code) {
                return Some(country);
            }
        }
    }
    None
}

/// ccTLDs that are routinely used as generic brand domains and therefore make
/// poor country evidence. The remark's explicit country name/flag still wins.
const GENERIC_COUNTRY_TLDS: &[&str] = &["ai", "cc", "co", "fm", "io", "me", "tv", "ws"];
const AMBIGUOUS_HOST_CODES: &[&str] = &[
    "AM", "AT", "BE", "DO", "GD", "IN", "IS", "IT", "LA", "ME", "MS", "MY", "NO", "SH", "SO", "TO",
    "VC",
];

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
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    const SYNTHETIC_VLESS_URI: &str = "vless://00000000-0000-4000-8000-000000000001@node-b.example.com:443?security=tls&type=tcp#SourceB";

    fn spawn_feed_server(
        responses: Vec<String>,
        response_delay: Duration,
    ) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock feed");
        let address = listener.local_addr().expect("mock address");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let hits = Arc::new(AtomicUsize::new(0));
        let thread_hits = Arc::clone(&hits);
        thread::spawn(move || {
            let stop_at = Instant::now() + Duration::from_secs(12);
            let mut index = 0usize;
            while index < responses.len() && Instant::now() < stop_at {
                match listener.accept() {
                    Ok((mut socket, _)) => {
                        thread_hits.fetch_add(1, Ordering::SeqCst);
                        let _ = socket.set_nonblocking(false);
                        let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut request = Vec::new();
                        let mut buffer = [0u8; 1024];
                        while !request.ends_with(b"\r\n\r\n") {
                            match socket.read(&mut buffer) {
                                Ok(0) | Err(_) => break,
                                Ok(read) => {
                                    request.extend_from_slice(&buffer[..read]);
                                    if request.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        if response_delay > Duration::ZERO {
                            thread::sleep(response_delay);
                        }
                        let _ = socket.write_all(responses[index].as_bytes());
                        let _ = socket.flush();
                        index += 1;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (format!("http://{address}/feed"), hits)
    }

    fn http_response(status: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }

    fn test_feed_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(800))
            .build()
            .expect("test client")
    }

    #[test]
    fn transient_feed_errors_are_classified_for_retry() {
        assert!(is_transient_feed_error(
            "request timed out while reading feed"
        ));
        assert!(is_transient_feed_error("Try again (os error 11)"));
        assert!(is_transient_feed_error(
            "feed server returned HTTP 503 Service Unavailable"
        ));
        assert!(!is_transient_feed_error("invalid feed URL"));
    }

    #[test]
    fn multi_source_fetch_keeps_source_b_when_source_a_returns_502() {
        let (url_a, hits_a) = spawn_feed_server(
            vec![
                http_response("502 Bad Gateway", ""),
                http_response("502 Bad Gateway", ""),
            ],
            Duration::ZERO,
        );
        let (url_b, _) = spawn_feed_server(
            vec![http_response("200 OK", SYNTHETIC_VLESS_URI)],
            Duration::ZERO,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let outcomes = runtime.block_on(async {
            let shared = Arc::new(Mutex::new(Vec::new()));
            run_catalog_fetch(
                test_feed_client(),
                vec![
                    AsyncFeedJob {
                        source_name: String::from("Source A"),
                        url: url_a,
                        cached_nodes: None,
                    },
                    AsyncFeedJob {
                        source_name: String::from("Source B"),
                        url: url_b,
                        cached_nodes: None,
                    },
                ],
                HashMap::new(),
                Arc::clone(&shared),
                None,
                Instant::now() + Duration::from_secs(6),
            )
            .await;
            let mut guard = shared.lock().unwrap_or_else(|error| error.into_inner());
            std::mem::take(&mut *guard)
        });

        let merged: Vec<CompactFreeNode> = outcomes
            .into_iter()
            .flat_map(|outcome| outcome.nodes.unwrap_or_default())
            .collect();
        assert!(
            !merged.is_empty(),
            "Source B nodes must survive Source A failure"
        );
        assert!(
            merged
                .iter()
                .any(|node| &*node.address == "node-b.example.com")
        );
        assert_eq!(hits_a.load(Ordering::SeqCst), 2, "Source A retried once");
    }

    #[test]
    fn transient_503_feed_retries_once_and_succeeds() {
        let (url, hits) = spawn_feed_server(
            vec![
                http_response("503 Service Unavailable", "busy"),
                http_response("200 OK", SYNTHETIC_VLESS_URI),
            ],
            Duration::ZERO,
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let outcome = runtime.block_on(fetch_catalog_feed_with_policy(
            test_feed_client(),
            AsyncFeedJob {
                source_name: String::from("Retry Feed"),
                url,
                cached_nodes: None,
            },
            None,
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(1_000),
            2,
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(!outcome.used_cached_fallback);
        let nodes = outcome.nodes.expect("retry should succeed");
        assert_eq!(nodes.len(), 1);
        assert_eq!(&*nodes[0].address, "node-b.example.com");
    }

    #[test]
    fn timed_out_feed_without_cache_returns_clean_timeout_error() {
        let (url, _) = spawn_feed_server(
            vec![http_response("200 OK", SYNTHETIC_VLESS_URI)],
            Duration::from_millis(450),
        );
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let outcome = runtime.block_on(fetch_catalog_feed_with_policy(
            test_feed_client(),
            AsyncFeedJob {
                source_name: String::from("Slow Feed"),
                url,
                cached_nodes: None,
            },
            None,
            Instant::now() + Duration::from_secs(3),
            Duration::from_millis(100),
            1,
        ));
        let error = match outcome.nodes {
            Ok(_) => panic!("stalled feed must fail"),
            Err(error) => error,
        };
        assert!(error.contains("request timed out"), "{error}");
        assert!(!error.contains("os error 11"), "{error}");
    }

    #[test]
    fn extracts_the_dynamic_v2nodes_key_from_a_subscription_url() {
        let html = r#"<a href="https://www.v2nodes.com/subscriptions/country/fr/?key=AbC123xyz789">FR</a>"#;
        assert_eq!(extract_v2nodes_key(html).as_deref(), Some("AbC123xyz789"));
        assert!(extract_v2nodes_key("<html>no key here</html>").is_none());
    }

    #[test]
    fn discovers_v2nodes_server_pages_and_links() {
        let html = r#"
            <div class="servers" data-id="16251721"><a href="/servers/16251721/">Node</a></div>
            <div class="servers" data-id="918477"><a href="/servers/918477/">Node</a></div>
            <ul><li><a href="?page=2">2</a></li><li><a href="?page=17">Last</a></li></ul>
        "#;
        let ids = extract_v2nodes_server_ids(html);
        assert_eq!(ids.len(), 2);
        assert_eq!(ids[0], "16251721");
        assert_eq!(ids[1], "918477");
        assert_eq!(extract_v2nodes_page_count(html), V2NODES_MAX_SERVER_PAGES);
        assert_eq!(v2nodes_page_url(None, 2), "https://www.v2nodes.com/?page=2");
        assert_eq!(
            v2nodes_page_url(
                Some(&(String::from("US"), String::from("United States"))),
                2
            ),
            "https://www.v2nodes.com/country/us/?page=2"
        );
        assert_eq!(
            v2nodes_server_url("16251721"),
            "https://www.v2nodes.com/servers/16251721/"
        );
    }

    #[test]
    fn decodes_plain_and_base64_feeds_and_filters_unsupported_rows() {
        let plain = "vless://id@example.com:443?security=tls#Paris\nss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#NL\nssh://user@host:22\nbroken\n";
        let mut nodes = Vec::new();
        parse_payload(plain, "plain", None, &mut nodes);
        assert_eq!(nodes.len(), 2);
        assert!(
            nodes
                .iter()
                .all(|node| matches!(node.protocol, Protocol::Vless | Protocol::Shadowsocks))
        );

        let encoded = STANDARD.encode(plain);
        let mut decoded = Vec::new();
        parse_payload(&encoded, "base64", None, &mut decoded);
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn extracts_config_uris_wrapped_in_html_markup() {
        let html = r#"<div><a href="vless://id@example.com:443?security=tls&amp;type=tcp#Paris">Paris</a>
            <textarea>trojan://pw@trojan.example.com:443?sni=cdn.example.com&amp;type=tcp#Rome</textarea></div>"#;
        let mut nodes = Vec::new();
        parse_payload(html, "html-feed", None, &mut nodes);
        assert_eq!(nodes.len(), 2);
        assert!(nodes.iter().any(|node| &*node.address == "example.com"));
        assert!(
            nodes
                .iter()
                .any(|node| &*node.address == "trojan.example.com")
        );
        assert_eq!(nodes[0].source_name(), Some("html-feed"));
    }

    #[test]
    fn splits_concatenated_uris_in_plain_and_base64_feeds() {
        let plain = "vless://00000000-0000-4000-8000-000000000001@node1.example.com:443?security=tls#Node1vless://00000000-0000-4000-8000-000000000002@node2.example.com:443?security=tls#Node2ss://YWVzLTEyOC1nY206dGVzdA@node3.example.com:8388#Node3";
        let mut nodes = Vec::new();
        parse_payload(plain, "plain", None, &mut nodes);
        assert_eq!(nodes.len(), 3);
        assert_eq!(&*nodes[0].name, "Node1");
        assert_eq!(&*nodes[1].name, "Node2");
        assert_eq!(&*nodes[2].name, "Node3");

        let encoded = STANDARD.encode(plain);
        let mut decoded = Vec::new();
        parse_payload(&encoded, "base64", None, &mut decoded);
        assert_eq!(decoded.len(), 3);
        assert_eq!(&*decoded[0].name, "Node1");
        assert_eq!(&*decoded[1].name, "Node2");
        assert_eq!(&*decoded[2].name, "Node3");
    }

    #[test]
    fn extracts_concatenated_uris_from_html_markup() {
        let html = r#"<div><a href="vless://00000000-0000-4000-8000-000000000001@node1.example.com:443?security=tls#Node1vless://00000000-0000-4000-8000-000000000002@node2.example.com:443?security=tls#Node2">nodes</a></div>"#;
        let mut nodes = Vec::new();
        parse_payload(html, "html-feed", None, &mut nodes);
        assert_eq!(nodes.len(), 2);
        assert_eq!(&*nodes[0].name, "Node1");
        assert_eq!(&*nodes[1].name, "Node2");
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
    fn infers_country_from_endpoint_hints_when_the_remark_is_unlabeled() {
        assert_eq!(
            infer_country_with_address("random node", "de.example.com"),
            ("DE", "Germany")
        );
        assert_eq!(
            infer_country_with_address("random node", "edge-us1.example.com"),
            ("US", "United States")
        );
        assert_eq!(
            infer_country_with_address("random node", "in.example.com"),
            ("UN", "Global")
        );
        assert_eq!(
            infer_country_with_address("🇫🇷 Paris", "de.example.com"),
            ("FR", "France")
        );
    }

    #[test]
    fn heuristic_score_rewards_consensus_and_verified_quality() {
        let profile = parser::parse_uri(
            "vless://id@example.com:443?security=tls&type=ws&sni=example.com#Node",
        )
        .expect("valid profile");
        let baseline = heuristic_liveness_score(&profile, 1, false, false);
        let boosted = heuristic_liveness_score(&profile, 3, true, false);
        assert!(boosted > baseline);
        assert!(boosted <= 100);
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
    fn deduplicated_nodes_keep_every_contributing_source() {
        let mut combined = Vec::new();
        parse_payload(
            "vless://id@example.com:443#Alpha",
            "feed-a",
            None,
            &mut combined,
        );
        parse_payload(
            "vless://id@example.com:443#Beta",
            "feed-b",
            None,
            &mut combined,
        );
        let unique = deduplicate(combined);
        assert_eq!(unique.len(), 1);
        let mut names: Vec<&str> = unique[0]
            .source_indices
            .iter()
            .filter_map(|source_id| free_node_source_name(*source_id))
            .collect();
        names.sort_unstable();
        assert_eq!(names, vec!["feed-a", "feed-b"]);
        let counts = source_counts(&unique);
        assert_eq!(counts.get("feed-a"), Some(&1));
        assert_eq!(counts.get("feed-b"), Some(&1));
    }

    #[test]
    fn retention_caps_nodes_and_keeps_the_best_per_country() {
        let mut nodes = Vec::new();
        parse_payload(
            r#"vless://id@a.example.com:443#A
vless://id@b.example.com:443#B
vless://id@c.example.com:443#C"#,
            "feed",
            None,
            &mut nodes,
        );
        for (node, (country, score)) in nodes.iter_mut().zip([("FR", 90u8), ("US", 80), ("DE", 70)])
        {
            node.country = country_bytes(country);
            node.liveness_score = score;
        }
        let retained = retain_top_nodes(nodes, 2);
        assert_eq!(retained.len(), 2);
        assert!(retained.iter().any(|node| node.country_code() == "FR"));
        assert!(retained.iter().any(|node| node.country_code() == "US"));
    }

    #[test]
    fn retention_reserves_v2nodes_and_custom_quota_slots() {
        let curated_name = default_free_node_sources()[1].name.clone();
        let mut nodes = Vec::new();
        for (index, (source, country)) in [
            (V2NODES_NAME, "US"),
            (V2NODES_NAME, "DE"),
            (V2NODES_NAME, "FR"),
            ("custom-feed", "GB"),
            ("custom-feed", "NL"),
            ("custom-feed", "SE"),
            (curated_name.as_str(), "JP"),
            (curated_name.as_str(), "KR"),
            (curated_name.as_str(), "BR"),
        ]
        .into_iter()
        .enumerate()
        {
            let uri = format!(
                "vless://id@node-{index}.example.com:443?security=tls&type=tcp#Node {index}"
            );
            let profile = parser::parse_uri(&uri).expect("synthetic profile");
            let mut node = compact_from_profile(&profile, country, &[intern_source_id(source)])
                .expect("compact node");
            node.liveness_score = 90 - index as u8;
            nodes.push(node);
        }
        let retained = retain_top_nodes_with_quotas(nodes, 7, 2, 2);
        assert_eq!(retained.len(), 7);
        assert!(
            retained
                .iter()
                .filter(|node| node_has_source(node, V2NODES_NAME))
                .count()
                >= 2
        );
        let curated: HashSet<String> = default_free_node_sources()
            .into_iter()
            .map(|source| source.name)
            .collect();
        assert!(
            retained
                .iter()
                .filter(|node| node_has_custom_source(node, &curated))
                .count()
                >= 2
        );
        assert!(
            retained
                .iter()
                .any(|node| node_has_source(node, &curated_name))
        );
    }

    #[test]
    fn exact_technical_identity_ignores_only_name_and_path_encoding() {
        let mut nodes = Vec::new();
        parse_payload(
            r#"vless://id@example.com:443?security=tls&type=ws&path=%2Fvless&fp=chrome#A
vless://id@example.com:443?security=tls&type=ws&path=/vless&fp=chrome#Much Cleaner Name
vless://id@example.com:443?security=tls&type=ws&path=/vless#No fingerprint
vless://id@1.2.3.4:443?security=tls&type=ws&path=/vless&fp=chrome#IP host"#,
            "feed",
            None,
            &mut nodes,
        );
        let unique = deduplicate(nodes);
        assert_eq!(unique.len(), 3);
        let domain = unique
            .iter()
            .find(|node| {
                &*node.address == "example.com"
                    && node
                        .to_profile()
                        .is_ok_and(|profile| !profile.fingerprint.is_empty())
            })
            .expect("domain fingerprint row");
        assert_eq!(&*domain.name, "Much Cleaner Name");
    }

    #[test]
    fn compact_node_round_trips_and_materializes_profile_lazily() {
        let mut nodes = Vec::new();
        parse_payload(
            "vless://id@example.com:443?security=tls&type=ws&sni=example.com#Paris\n",
            "feed",
            None,
            &mut nodes,
        );
        assert_eq!(nodes.len(), 1);
        let node = &nodes[0];
        assert_eq!(node.protocol, Protocol::Vless);
        assert_eq!(node.security, Security::Tls);
        assert_eq!(node.transport, Transport::Ws);
        assert_eq!(node.port, 443);
        assert_eq!(&*node.address, "example.com");
        assert_eq!(&*node.name, "Paris");
        assert_eq!(node.country_code(), "UN");
        assert!(!node.has_host);
        assert!(node.has_sni);
        assert!(node.raw_uri.starts_with("vless://"));
        let profile = node.to_profile().expect("compact node materializes");
        assert_eq!(profile.address, "example.com");
        assert_eq!(profile.credential, "id");
        assert_eq!(profile.name, "Paris");
        let json = serde_json::to_string(node).expect("compact node serializes");
        assert!(json.contains("\"raw_uri\""), "json was: {json}");
        assert!(json.contains("\"country\":\"UN\""), "json was: {json}");
        assert!(!json.contains("\"profile\""), "json was: {json}");
        let back: CompactFreeNode = serde_json::from_str(&json).expect("compact node deserializes");
        assert_eq!(back.id, node.id);
        assert_eq!(back.raw_uri, node.raw_uri);
        assert_eq!(back.country, node.country);
        assert_eq!(back.has_host, node.has_host);
        assert_eq!(back.has_sni, node.has_sni);
        assert_eq!(back.source_indices, node.source_indices);
        assert_eq!(back.to_profile().expect("round-trip parses").port, 443);
    }

    #[test]
    fn schema_three_cache_rows_recompute_host_and_sni_flags() {
        let profile = parser::parse_uri(
            "vless://id@example.com:443?security=tls&type=ws&host=cdn.example.com&sni=example.com#Edge",
        )
        .expect("valid profile");
        let node = compact_from_profile(&profile, "DE", &[intern_source_id("feed")])
            .expect("compact node");
        assert!(node.has_host);
        assert!(node.has_sni);
        let mut value = serde_json::to_value(&node).expect("serializes");
        let object = value.as_object_mut().expect("object");
        assert!(object.remove("has_host").is_some());
        assert!(object.remove("has_sni").is_some());
        let back: CompactFreeNode = serde_json::from_value(value).expect("old cache row parses");
        assert!(back.has_host);
        assert!(back.has_sni);
    }

    #[test]
    fn legacy_free_node_json_deserializes_into_a_compact_node() {
        let profile = parser::parse_uri(
            "vless://00000000-0000-4000-8000-000000000006@example.com:443?security=tls&type=tcp#Berlin",
        )
        .expect("valid profile");
        let legacy = serde_json::json!({
            "id": "0123456789abcdef",
            "profile": profile,
            "country_code": "DE",
            "country_name": "Germany",
            "source_name": "feed-x",
            "source_ids": ["feed-x"],
            "liveness_score": 55,
            "latency_ms": null,
        })
        .to_string();
        let node: CompactFreeNode =
            serde_json::from_str(&legacy).expect("legacy node deserializes");
        assert_eq!(node.country_code(), "DE");
        assert_eq!(node.country_name(), "Germany");
        assert_eq!(node.source_name(), Some("feed-x"));
        assert_eq!(node.liveness_score, 55);
        assert!(!node.has_host);
        // The parser fills an omitted TLS SNI from the server address, so the
        // exported legacy profile carries SNI even though the original URI did
        // not spell it out.
        assert!(node.has_sni);
        assert_eq!(&*node.address, "example.com");
        let materialized = node.to_profile().expect("legacy node materializes");
        assert_eq!(materialized.address, "example.com");
        assert_eq!(
            materialized.credential,
            "00000000-0000-4000-8000-000000000006"
        );
    }

    #[test]
    fn strips_flag_emoji_and_separators_from_remarks() {
        assert_eq!(clean_remark("🇫🇷 Paris"), "Paris");
        assert_eq!(clean_remark("🇺🇸 | Los Angeles"), "Los Angeles");
        assert_eq!(clean_remark("Amsterdam NL"), "Amsterdam NL");
        // A flag-only remark has no usable text left; callers fall back to
        // the profile address.
        assert_eq!(clean_remark("🇩🇪"), "");
        assert_eq!(clean_remark("Paris 🇫🇷 France"), "Paris France");
        assert_eq!(clean_remark("🚀 Tokyo ★"), "Tokyo");
        assert_eq!(clean_remark("www.v2nodes.com] 🇩🇪 Berlin"), "Berlin");
        assert_eq!(clean_remark("[www.v2nodes.com] Berlin"), "Berlin");
        assert_eq!(clean_remark("🇯🇵 日本語 東京"), "日本語 東京");
        assert_eq!(clean_remark("👨‍💻 Dev"), "Dev");
        assert_eq!(
            clean_remark(
                "YFZ 840 @Outline_Vpnvless://00000000-0000-4000-8000-000000000001@node1.example.com:443#Node1",
            ),
            "YFZ 840 @Outline_Vpn"
        );
    }

    #[test]
    fn details_expose_parameters_and_a_share_uri() {
        let uri = "vless://00000000-0000-4000-8000-000000000007@example.com:443?security=tls&type=tcp&sni=example.com#Paris";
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
    fn source_filters_accept_v2nodes_and_all_only() {
        normalize_source_filter("").expect("empty default");
        normalize_source_filter("V2Nodes").expect("case-insensitive");
        normalize_source_filter("all").expect("all");
        assert!(normalize_source_filter("slow-feed").is_err());
    }

    #[test]
    fn country_codes_are_restricted_to_two_ascii_letters() {
        assert_eq!(normalize_country_code(None).expect("none"), None);
        assert_eq!(
            normalize_country_code(Some(String::from(" all "))).expect("all"),
            None
        );
        assert_eq!(
            normalize_country_code(Some(String::from("eg"))).expect("lowercase"),
            Some(String::from("EG"))
        );
        for hostile in ["../../etc", "EG?key=x", "E", "EGY", "E1", "EG/"] {
            assert!(
                normalize_country_code(Some(hostile.to_owned())).is_err(),
                "{hostile}"
            );
        }
    }

    #[test]
    fn dynamic_key_extraction_rejects_url_metacharacters() {
        let html =
            r#"<a href="https://www.v2nodes.com/subscriptions/country/all/?key=abc/def?x=1">x</a>"#;
        assert_eq!(extract_v2nodes_key(html), None);
        let html =
            r#"<a href="https://www.v2nodes.com/subscriptions/country/all/?key=abc12345">x</a>"#;
        assert_eq!(extract_v2nodes_key(html), Some(String::from("abc12345")));
    }

    #[test]
    fn default_sources_are_v2nodes_plus_the_curated_enabled_feeds() {
        let sources = default_free_node_sources();
        assert!(sources.len() >= 556, "expected at least 556 feeds");
        assert_eq!(sources.len(), curated_free_node_source_urls().len() + 1);
        assert_eq!(sources[0].name, V2NODES_NAME);
        assert_eq!(sources[0].url, V2NODES_HOME);
        assert!(sources.iter().all(|source| source.enabled));
        assert!(
            sources
                .iter()
                .all(|source| source.url.starts_with("https://"))
        );
        assert!(sources.iter().all(|source| {
            !LEGACY_SOURCE_URLS.contains(&source.url.as_str())
                && !RETIRED_SOURCE_URLS.contains(&source.url.as_str())
        }));
        let names: HashSet<&str> = sources.iter().map(|source| source.name.as_str()).collect();
        assert_eq!(names.len(), sources.len());
    }

    #[test]
    fn source_labels_come_from_github_owner_and_repo_paths() {
        assert_eq!(
            free_node_source_label(
                "https://raw.githubusercontent.com/noahclanman/free-xray-gcp/main/output/transports/reality.txt"
            ),
            "noahclanman/free-xray-gcp · reality.txt"
        );
        assert_eq!(
            free_node_source_label(
                "https://raw.githubusercontent.com/10ium/V2Hub3/refs/heads/main/Split/Normal/reality"
            ),
            "10ium/V2Hub3 · reality"
        );
        assert_eq!(
            free_node_source_label("https://example.com/feed.txt"),
            "example.com · feed.txt"
        );
    }

    #[test]
    fn normalizes_duplicate_names_and_urls_for_the_source_selector() {
        let duplicate_name = FreeNodeSource {
            name: String::from("same"),
            url: String::from("https://example.com/a.txt"),
            enabled: true,
        };
        let duplicate_url = FreeNodeSource {
            name: String::from("other"),
            url: String::from("https://example.com/a.txt"),
            enabled: true,
        };
        let same_name = FreeNodeSource {
            name: String::from("same"),
            url: String::from("https://example.com/b.txt"),
            enabled: true,
        };
        let normalized =
            normalize_sources(vec![duplicate_name, duplicate_url, same_name]).expect("valid");
        assert_eq!(normalized.len(), 2);
        assert_eq!(normalized[0].name, "same");
        assert_eq!(normalized[1].name, "same (2)");
    }

    #[test]
    fn duplicate_unicode_source_names_stay_within_the_byte_limit() {
        let name = "س".repeat(40);
        assert_eq!(name.len(), 80);
        let first = FreeNodeSource {
            name: name.clone(),
            url: String::from("https://example.com/a.txt"),
            enabled: true,
        };
        let second = FreeNodeSource {
            name: name.clone(),
            url: String::from("https://example.com/b.txt"),
            enabled: true,
        };
        let normalized = normalize_sources(vec![first, second]).expect("valid");
        assert_eq!(normalized.len(), 2);
        assert!(normalized[1].name.len() <= MAX_SOURCE_NAME);
        assert!(normalized[1].name.ends_with(" (2)"));
        assert!(normalize_sources(normalized).is_ok());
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
        let migrated = migrate_legacy_sources(vec![legacy, custom]);
        assert_eq!(migrated.len(), default_free_node_sources().len() + 1);
        assert!(migrated.iter().any(|source| source.name == "custom"));
        assert_eq!(
            migrate_legacy_sources(Vec::new()).len(),
            default_free_node_sources().len()
        );
    }

    #[test]
    fn migrates_retired_defaults_and_keeps_custom_entries() {
        let retired = FreeNodeSource {
            name: String::from("Mahdibland Eternity"),
            url: String::from(RETIRED_SOURCE_URLS[1]),
            enabled: true,
        };
        let custom = FreeNodeSource {
            name: String::from("custom"),
            url: String::from("https://example.com/feed.txt"),
            enabled: false,
        };
        let migrated = migrate_legacy_sources(vec![retired, custom.clone()]);
        assert_eq!(migrated.len(), default_free_node_sources().len() + 1);
        assert_eq!(migrated.last(), Some(&custom));
    }

    #[test]
    fn expands_the_schema_three_catalog_and_keeps_custom_entries() {
        let curated = default_free_node_sources();
        let disabled = FreeNodeSource {
            name: curated[0].name.clone(),
            url: curated[0].url.clone(),
            enabled: false,
        };
        let custom = FreeNodeSource {
            name: String::from("custom"),
            url: String::from("https://example.com/feed.txt"),
            enabled: true,
        };
        let expanded = expand_curated_sources(vec![disabled, custom.clone()]);
        assert_eq!(expanded.len(), curated.len() + 1);
        assert!(!expanded[0].enabled);
        assert_eq!(expanded.last(), Some(&custom));
    }

    #[test]
    fn restores_v2nodes_in_schema_four_without_reviving_removed_feeds() {
        let custom = FreeNodeSource {
            name: String::from("custom"),
            url: String::from("https://example.com/feed.txt"),
            enabled: false,
        };
        let restored = restore_v2nodes_source(vec![custom.clone()]);
        assert_eq!(restored[0], v2nodes_source());
        assert_eq!(restored.last(), Some(&custom));
        let mut disabled = v2nodes_source();
        disabled.enabled = false;
        let restored = restore_v2nodes_source(vec![disabled]);
        assert_eq!(restored.len(), 1);
        assert!(!restored[0].enabled);
    }
}
