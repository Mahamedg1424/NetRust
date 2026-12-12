//! Free Nodes directory: multi-country subscription resolution and local
//! latency benchmarking.
//!
//! The desktop catalog is a curated set of raw HTTPS subscription feeds. The
//! legacy V2Nodes (short-lived key) and OpenKeys (HTML directory) fetchers stay
//! available through the `v2nodes`/`openkeys`/`all` selector used by Android
//! and older hosts. Fetches and pings are blocking and belong on a worker
//! thread; the desktop page and the Android host call them that way.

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
const OPENKEYS_NAME: &str = "OpenKeys";
const OPENKEYS_HOME: &str = "https://openkeys.net/";
const OPENKEYS_PAGE_BASE: &str = "https://openkeys.net/protocols";
const OPENKEYS_DETAIL_BASE: &str = "https://openkeys.net/key";
const OPENKEYS_PROTOCOLS: &[&str] = &["vless", "trojan", "outline"];
const OPENKEYS_MAX_PAGES: u32 = 3;
const OPENKEYS_MAX_DETAILS: usize = 45;
const OPENKEYS_TIMEOUT: Duration = Duration::from_secs(6);
const OPENKEYS_DEADLINE: Duration = Duration::from_secs(12);
const OPENKEYS_DETAIL_WORKERS: usize = 15;
const OPENKEYS_MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;
const V2NODES_DEADLINE: Duration = Duration::from_secs(10);
const V2NODES_REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const ALL_SOURCE_DEADLINE: Duration = Duration::from_secs(12);
const CATALOG_FETCH_BUDGET: Duration = Duration::from_millis(9_500);
const CATALOG_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_200);
const CATALOG_REQUEST_TIMEOUT: Duration = Duration::from_millis(2_200);
const CATALOG_FETCH_CONCURRENCY: usize = 48;
const CATALOG_MAX_FEED_BYTES: usize = 196_608;
const CATALOG_MAX_NODES_PER_SOURCE: usize = 120;
const CATALOG_POOL_IDLE_PER_HOST: usize = 64;
const CATALOG_ABORT_POLL: Duration = Duration::from_millis(25);
const CACHE_SCHEMA_VERSION: u32 = 3;
const MAX_CATALOG_CACHE_BYTES: usize = 16 * 1024 * 1024;
const SOURCES_SCHEMA_VERSION: u32 = 4;
const MAX_FEED_BYTES: usize = 8 * 1024 * 1024;
const MAX_SOURCES: usize = 1_024;
const MAX_SOURCE_NAME: usize = 80;
const MAX_SOURCE_URL: usize = 2048;
const PING_CONCURRENCY: usize = 48;
const FETCH_WORKERS: usize = 8;
const NODE_CACHE_LIMIT: usize = 20_000;
/// Total nodes retained across every per-country source-cache entry. Each
/// country can carry the full retained pool, so a key-count-only ceiling would
/// allow hundreds of thousands of clones to stay resident for the process
/// lifetime. One full country page plus recent pages is plenty of reuse.
const SOURCE_CACHE_NODE_LIMIT: usize = 8_000;
const MAX_RETAINED_NODES: usize = 2_500;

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
    let mut table = source_name_table()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if let Some(index) = table.iter().position(|candidate| *candidate == name) {
        return index as u16;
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
        source_indices: indices.into_boxed_slice(),
        liveness_score: 0,
        latency_ms: None,
    })
}

impl Serialize for CompactFreeNode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;
        let mut state = serializer.serialize_struct("CompactFreeNode", 12)?;
        state.serialize_field("id", &self.id)?;
        state.serialize_field("raw_uri", &self.raw_uri)?;
        state.serialize_field("name", &self.name)?;
        state.serialize_field("address", &self.address)?;
        state.serialize_field("port", &self.port)?;
        state.serialize_field("protocol", &self.protocol)?;
        state.serialize_field("security", &self.security)?;
        state.serialize_field("transport", &self.transport)?;
        state.serialize_field("country", &country_str(&self.country))?;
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

/// Compact (schema 3) wire form.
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
            CompactFreeNodeWireEnum::Compact(wire) => Ok(CompactFreeNode {
                id: wire.id,
                raw_uri: wire.raw_uri,
                name: wire.name,
                address: wire.address,
                port: wire.port,
                protocol: wire.protocol,
                security: wire.security,
                transport: wire.transport,
                country: wire.country,
                source_indices: wire.source_indices,
                liveness_score: wire.liveness_score,
                latency_ms: wire.latency_ms,
            }),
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

/// Which built-in Free Nodes source(s) a fetch should read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FreeNodeSourceFilter {
    /// V2Nodes only, the fast default shown on startup.
    #[default]
    V2Nodes,
    /// The OpenKeys HTML directory only.
    OpenKeys,
    /// Both built-in sources, merged.
    All,
}

impl FreeNodeSourceFilter {
    /// Stable value used by the UniFFI boundary and UI caches.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V2Nodes => "v2nodes",
            Self::OpenKeys => "openkeys",
            Self::All => "all",
        }
    }

    /// Human label shown by the source selector.
    pub fn label(self) -> &'static str {
        match self {
            Self::V2Nodes => "V2Nodes",
            Self::OpenKeys => "OpenKeys",
            Self::All => "All Sources",
        }
    }

    /// Parse the UniFFI/UI value. Empty defaults to V2Nodes.
    pub fn parse(value: &str) -> Result<Self, String> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "v2nodes" => Ok(Self::V2Nodes),
            "openkeys" => Ok(Self::OpenKeys),
            "all" => Ok(Self::All),
            _ => Err(String::from(
                "unknown free-node source filter; use v2nodes, openkeys, or all",
            )),
        }
    }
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
static OPENKEYS_SOURCE_CACHE: OnceLock<Mutex<HashMap<String, Vec<CompactFreeNode>>>> =
    OnceLock::new();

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
    if label.chars().count() <= MAX_SOURCE_NAME {
        return label.to_owned();
    }
    let mut truncated: String = label.chars().take(MAX_SOURCE_NAME - 1).collect();
    truncated.push('…');
    truncated
}

/// The built-in curated feed list. Every entry is enabled by default.
pub fn default_free_node_sources() -> Vec<FreeNodeSource> {
    let sources = curated_free_node_source_urls()
        .into_iter()
        .map(|url| FreeNodeSource {
            name: free_node_source_label(&url),
            url,
            enabled: true,
        })
        .collect();
    normalize_sources(sources).unwrap_or_default()
}

/// True for the built-in OpenKeys crawler source. It is enabled and disabled
/// like a feed, but fetched by the HTML crawler instead of the raw-feed reader.
fn is_openkeys_source(source: &FreeNodeSource) -> bool {
    let url = source.url.trim();
    url == OPENKEYS_HOME.trim_end_matches('/') || url.starts_with(OPENKEYS_HOME)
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

/// Expand a schema-3 list that shipped with the 25-feed catalog into the full
/// curated catalog. Existing feeds keep their enabled/disabled choice; custom
/// entries are appended unchanged and new curated feeds start enabled.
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

/// Fetch one source (or both built-ins) for the global or one country feed.
///
/// The default filter is [`FreeNodeSourceFilter::V2Nodes`]. V2Nodes has a
/// strict 10s deadline and OpenKeys a strict 12s deadline; All waits only for
/// those bounded workers, merges whatever succeeded, and never lets a slow
/// source block the other. Source caches make a selector change instant until
/// the host calls [`clear_free_node_cache`] for Refresh.
pub fn fetch_free_nodes(
    country_code: Option<String>,
    source_filter: &str,
) -> Result<Vec<CompactFreeNode>, String> {
    let filter = FreeNodeSourceFilter::parse(source_filter)?;
    let requested = country_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map(|code| code.to_ascii_uppercase())
        .filter(|code| code != "ALL" && code != "UN");
    let country = requested
        .as_deref()
        .map(|code| (code.to_owned(), free_node_country_name(code)));
    let cache_key = requested.as_deref().unwrap_or("ALL");
    let openkeys_enabled = openkeys_source_enabled();

    if let Some(nodes) = cached_filtered_nodes(filter, cache_key, openkeys_enabled) {
        return Ok(nodes);
    }

    let mut collected = Vec::new();
    let mut errors = Vec::new();
    match filter {
        FreeNodeSourceFilter::V2Nodes => {
            let (mut nodes, mut source_errors) =
                fetch_v2nodes_until(country.as_ref(), Instant::now() + V2NODES_DEADLINE);
            collected.append(&mut nodes);
            errors.append(&mut source_errors);
        }
        FreeNodeSourceFilter::OpenKeys => {
            if openkeys_enabled {
                let (mut nodes, mut source_errors) =
                    fetch_openkeys_until(country.as_ref(), Instant::now() + OPENKEYS_DEADLINE);
                collected.append(&mut nodes);
                errors.append(&mut source_errors);
            } else {
                errors.push(String::from("OpenKeys is disabled in Free Node Sources"));
            }
        }
        FreeNodeSourceFilter::All => {
            let started = Instant::now();
            let v2_deadline = started + V2NODES_DEADLINE;
            let openkeys_deadline = started + OPENKEYS_DEADLINE;
            let all_deadline = started + ALL_SOURCE_DEADLINE;
            let (tx, rx) = std::sync::mpsc::channel();
            let mut expected = 0usize;

            if let Some(nodes) = cached_source_nodes(FreeNodeSourceFilter::V2Nodes, cache_key) {
                collected.extend(nodes);
            } else {
                let tx = tx.clone();
                let country = country.clone();
                expected += 1;
                std::thread::spawn(move || {
                    let (nodes, errors) = fetch_v2nodes_until(country.as_ref(), v2_deadline);
                    let _ = tx.send((FreeNodeSourceFilter::V2Nodes, nodes, errors));
                });
            }

            if openkeys_enabled {
                if let Some(nodes) = cached_source_nodes(FreeNodeSourceFilter::OpenKeys, cache_key)
                {
                    collected.extend(nodes);
                } else {
                    let tx = tx.clone();
                    let country = country.clone();
                    expected += 1;
                    std::thread::spawn(move || {
                        let (nodes, errors) =
                            fetch_openkeys_until(country.as_ref(), openkeys_deadline);
                        let _ = tx.send((FreeNodeSourceFilter::OpenKeys, nodes, errors));
                    });
                }
            }

            drop(tx);
            for _ in 0..expected {
                let remaining = all_deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match rx.recv_timeout(remaining) {
                    Ok((source, mut nodes, mut source_errors)) => {
                        let label = source.label();
                        if nodes.is_empty() {
                            source_errors.push(format!("{label} returned no usable nodes in time"));
                        }
                        collected.append(&mut nodes);
                        errors.append(&mut source_errors);
                    }
                    Err(_) => break,
                }
            }
        }
    }

    let mut nodes = retain_top_nodes(deduplicate(collected), MAX_RETAINED_NODES);
    nodes.sort_by_key(|node| protocol_priority(node.protocol));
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
/// complete result set locally, with exact per-source counts. V2Nodes and
/// OpenKeys are deliberately excluded here: they remain reachable through
/// [`fetch_free_nodes`] for Android and older hosts, but their crawler
/// deadlines would compete with the curated feed catalog. A non-empty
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
    let requested = country_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .map(|code| code.to_ascii_uppercase())
        .filter(|code| code != "ALL" && code != "UN");

    let selected: HashSet<String> = selected_sources
        .into_iter()
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .collect();
    let sources = get_free_node_sources().unwrap_or_else(|_| default_free_node_sources());
    let mut jobs: Vec<AsyncFeedJob> = sources
        .iter()
        .filter(|source| source.enabled)
        .filter(|source| selected.is_empty() || selected.contains(&source.name))
        .filter(|source| !is_openkeys_source(source) && !is_v2nodes_source(source))
        .map(|source| AsyncFeedJob {
            source_name: source.name.clone(),
            url: source.url.clone(),
            cached_nodes: None,
        })
        .collect();
    if jobs.is_empty() {
        return Err(if selected.is_empty() {
            String::from("no subscription feeds are enabled in Free Node Sources")
        } else {
            String::from("none of the selected subscription feeds are enabled")
        });
    }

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
                _ = run_catalog_fetch(client, jobs, request_etags, Arc::clone(&shared), progress) => {}
                _ = wait_for_abort(abort) => {}
            }
        };
        let _ = tokio::time::timeout(CATALOG_FETCH_BUDGET, network).await;
    });

    let outcomes = std::mem::take(&mut *shared.lock().unwrap_or_else(|error| error.into_inner()));
    let mut nodes = Vec::new();
    let mut errors = Vec::new();
    for outcome in outcomes {
        let AsyncFeedOutcome {
            source_name,
            url,
            nodes: result,
            etag,
        } = outcome;
        if let Some(etag) = etag {
            etags.insert(url, etag);
        }
        match result {
            Ok(mut parsed) => {
                if parsed.is_empty() {
                    errors.push(format!("{source_name} returned no usable nodes"));
                }
                nodes.append(&mut parsed);
            }
            Err(error) => errors.push(format!("{source_name}: {error}")),
        }
    }

    let mut nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
    if nodes.is_empty() {
        return Err(if errors.is_empty() {
            String::from("no free nodes are available from the subscription feeds")
        } else {
            format!("no free nodes could be loaded: {}", errors.join("; "))
        });
    }
    nodes.sort_by_key(|node| protocol_priority(node.protocol));
    let counts = source_counts(&nodes);
    let mut selected_list: Vec<String> = selected.iter().cloned().collect();
    selected_list.sort();
    cache_nodes(&nodes);
    let _ = save_free_node_catalog_cache(&nodes, &counts, &selected_list, &etags);
    Ok(filter_catalog_nodes(nodes, requested.as_deref()))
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
}

async fn run_catalog_fetch(
    client: reqwest::Client,
    jobs: Vec<AsyncFeedJob>,
    etags: HashMap<String, String>,
    shared: Arc<Mutex<Vec<AsyncFeedOutcome>>>,
    progress: Option<Sender<FreeNodeFetchProgress>>,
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
        fetch_catalog_feed(client, job, etag)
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
) -> AsyncFeedOutcome {
    let AsyncFeedJob {
        source_name,
        url,
        cached_nodes,
    } = job;
    let mut request = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "text/plain,text/html,*/*");
    if let (Some(etag), Some(_)) = (previous_etag.as_deref(), cached_nodes.as_ref()) {
        request = request.header(reqwest::header::IF_NONE_MATCH, etag);
    }
    let mut response = match request.send().await {
        Ok(response) => response,
        Err(error) => {
            return AsyncFeedOutcome {
                source_name,
                url,
                nodes: Err(error.without_url().to_string()),
                etag: None,
            };
        }
    };
    let status = response.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
        let nodes = cached_nodes.unwrap_or_default();
        let result = if nodes.is_empty() {
            Err(String::from("server returned 304 without cached nodes"))
        } else {
            Ok(nodes)
        };
        return AsyncFeedOutcome {
            source_name,
            url,
            nodes: result,
            etag: previous_etag,
        };
    }
    if !status.is_success() {
        return AsyncFeedOutcome {
            source_name,
            url,
            nodes: Err(format!("feed server returned HTTP {status}")),
            etag: None,
        };
    }
    let etag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned)
        .or(previous_etag);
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
            Err(error) => {
                return AsyncFeedOutcome {
                    source_name,
                    url,
                    nodes: Err(error.without_url().to_string()),
                    etag,
                };
            }
        }
    }
    let text = feed_body_text(&body);
    let mut nodes = Vec::new();
    parse_payload_limited(
        &text,
        &source_name,
        None,
        &mut nodes,
        CATALOG_MAX_NODES_PER_SOURCE,
    );
    let result = if nodes.is_empty() {
        Err(String::from("returned no usable nodes"))
    } else {
        Ok(nodes)
    };
    AsyncFeedOutcome {
        source_name,
        url,
        nodes: result,
        etag,
    }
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
    for cache in [
        source_cache(FreeNodeSourceFilter::V2Nodes),
        source_cache(FreeNodeSourceFilter::OpenKeys),
    ] {
        let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
        cache.clear();
        cache.shrink_to_fit();
    }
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

fn openkeys_source_enabled() -> bool {
    let sources = get_free_node_sources().unwrap_or_else(|_| default_free_node_sources());
    // OpenKeys is no longer part of the curated desktop catalog. Keep it
    // enabled for the legacy selector when no explicit OpenKeys entry exists,
    // so Android's `openkeys` filter continues to work.
    if !sources.iter().any(is_openkeys_source) {
        return true;
    }
    sources
        .iter()
        .any(|source| source.enabled && is_openkeys_source(source))
}

fn source_cache(
    filter: FreeNodeSourceFilter,
) -> &'static Mutex<HashMap<String, Vec<CompactFreeNode>>> {
    match filter {
        FreeNodeSourceFilter::OpenKeys => {
            OPENKEYS_SOURCE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
        }
        _ => V2NODES_SOURCE_CACHE.get_or_init(|| Mutex::new(HashMap::new())),
    }
}

fn cache_source_nodes(filter: FreeNodeSourceFilter, key: &str, nodes: &[CompactFreeNode]) {
    if nodes.is_empty() {
        return;
    }
    let mut cache = source_cache(filter)
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let retained: usize = cache.values().map(Vec::len).sum();
    if cache.len() >= 128 || retained.saturating_add(nodes.len()) > SOURCE_CACHE_NODE_LIMIT {
        cache.clear();
        cache.shrink_to_fit();
    }
    cache.insert(key.to_owned(), nodes.to_vec());
}

fn cached_source_nodes(filter: FreeNodeSourceFilter, key: &str) -> Option<Vec<CompactFreeNode>> {
    source_cache(filter)
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(key)
        .cloned()
}

fn cached_filtered_nodes(
    filter: FreeNodeSourceFilter,
    key: &str,
    openkeys_enabled: bool,
) -> Option<Vec<CompactFreeNode>> {
    let v2nodes = cached_source_nodes(FreeNodeSourceFilter::V2Nodes, key);
    let openkeys = if openkeys_enabled {
        cached_source_nodes(FreeNodeSourceFilter::OpenKeys, key)
    } else {
        None
    };
    let mut nodes = match filter {
        FreeNodeSourceFilter::V2Nodes => v2nodes?,
        FreeNodeSourceFilter::OpenKeys => openkeys?,
        FreeNodeSourceFilter::All => match (v2nodes, openkeys) {
            (Some(mut v2nodes), Some(openkeys)) => {
                v2nodes.extend(openkeys);
                v2nodes
            }
            _ => return None,
        },
    };
    nodes = retain_top_nodes(deduplicate(nodes), MAX_RETAINED_NODES);
    nodes.sort_by_key(|node| protocol_priority(node.protocol));
    Some(nodes)
}

fn fetch_v2nodes_until(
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
    let user_agent = format!("NetRust/{}", env!("CARGO_PKG_VERSION"));
    let mut jobs = Vec::new();
    if let Some((code, name)) = country {
        jobs.push(FeedJob {
            source_name: String::from("V2Nodes"),
            url: v2nodes_feed_url(&code.to_ascii_lowercase(), &key),
            forced: Some((code.clone(), name.clone())),
        });
    } else {
        // Startup stays fast: the global feed contains the primary pool. The
        // live country list is still discovered from the homepage and each
        // selected country is fetched on demand.
        jobs.push(FeedJob {
            source_name: String::from("V2Nodes"),
            url: v2nodes_feed_url("all", &key),
            forced: None,
        });
    }
    let mut nodes = Vec::new();
    collect_jobs_until(
        jobs,
        &user_agent,
        V2NODES_REQUEST_TIMEOUT,
        deadline,
        &mut nodes,
        &mut errors,
    );
    if let Some((code, _)) = country {
        nodes.extend(cached_country_nodes(code, FreeNodeSourceFilter::V2Nodes));
    }
    let cache_key = country.map(|(code, _)| code.as_str()).unwrap_or("ALL");
    cache_source_nodes(FreeNodeSourceFilter::V2Nodes, cache_key, &nodes);
    (nodes, errors)
}

fn fetch_openkeys_until(
    country: Option<&(String, String)>,
    deadline: Instant,
) -> (Vec<CompactFreeNode>, Vec<String>) {
    let (mut nodes, mut errors) = crawl_openkeys_until(deadline);
    if let Some((code, _)) = country {
        nodes.retain(|node| node.country_code() == code.as_str());
    }
    let cache_key = country.map(|(code, _)| code.as_str()).unwrap_or("ALL");
    if nodes.is_empty() && errors.is_empty() {
        errors.push(String::from("OpenKeys returned no online keys in time"));
    }
    cache_source_nodes(FreeNodeSourceFilter::OpenKeys, cache_key, &nodes);
    (nodes, errors)
}

fn v2nodes_feed_url(slug: &str, key: &str) -> String {
    format!("{V2NODES_FEED_BASE}/{slug}/?key={key}")
}

#[derive(Clone, Debug)]
struct OpenKeysLink {
    id: String,
    title: String,
}

type OpenKeysPageResult = Result<(Vec<OpenKeysLink>, bool), String>;

fn openkeys_list_url(protocol: &str, page: u32) -> String {
    format!("{OPENKEYS_PAGE_BASE}/{protocol}/?protocol={protocol}&page={page}")
}

fn openkeys_get_until(url: &str, deadline: Instant) -> Result<String, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(String::from("the OpenKeys deadline expired"));
    }
    http::get_text_with_timeout(
        url,
        BROWSER_USER_AGENT,
        BROWSER_ACCEPT,
        Some(BROWSER_LANGUAGE),
        OPENKEYS_MAX_PAGE_BYTES,
        remaining.min(OPENKEYS_TIMEOUT),
    )
}

/// Crawl OpenKeys within one hard deadline.
///
/// The nine listing pages are fetched in parallel, then up to 45 online key
/// details are interleaved per protocol and fetched by 15 workers. A worker
/// that outlives the deadline is detached; it can never extend the caller's
/// wait or publish into the returned result.
fn crawl_openkeys_until(deadline: Instant) -> (Vec<CompactFreeNode>, Vec<String>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let mut expected = 0usize;
    for (protocol_index, protocol) in OPENKEYS_PROTOCOLS.iter().enumerate() {
        for page in 1..=OPENKEYS_MAX_PAGES {
            let url = openkeys_list_url(protocol, page);
            let tx = tx.clone();
            expected += 1;
            std::thread::spawn(move || {
                let result = openkeys_get_until(&url, deadline);
                let _ = tx.send((protocol_index, page, result));
            });
        }
    }
    drop(tx);

    let mut pages: Vec<Vec<(u32, OpenKeysPageResult)>> =
        (0..OPENKEYS_PROTOCOLS.len()).map(|_| Vec::new()).collect();
    let mut errors = Vec::new();
    for _ in 0..expected {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok((protocol, page, result)) => {
                let result = match result {
                    Ok(html) => Ok(extract_openkeys_cards(&html, page)),
                    Err(error) => {
                        errors.push(format!(
                            "{} page {page}: {error}",
                            OPENKEYS_PROTOCOLS[protocol]
                        ));
                        Err(error)
                    }
                };
                pages[protocol].push((page, result));
            }
            Err(_) => break,
        }
    }

    let mut groups: Vec<Vec<OpenKeysLink>> = Vec::new();
    for protocol_pages in &mut pages {
        protocol_pages.sort_by_key(|(page, _)| *page);
        let mut links = Vec::new();
        for (page, result) in protocol_pages.iter() {
            let Ok((page_links, has_next)) = result else {
                break;
            };
            if page_links.is_empty() {
                break;
            }
            links.extend(page_links.iter().cloned());
            if !*has_next || *page >= OPENKEYS_MAX_PAGES {
                break;
            }
        }
        groups.push(links);
    }

    let mut seen = HashSet::new();
    let mut selected = Vec::new();
    let mut index = 0usize;
    while selected.len() < OPENKEYS_MAX_DETAILS {
        let mut added = false;
        for group in &groups {
            let Some(link) = group.get(index) else {
                continue;
            };
            added = true;
            if seen.insert(link.id.clone()) {
                selected.push(link.clone());
                if selected.len() >= OPENKEYS_MAX_DETAILS {
                    break;
                }
            }
        }
        if !added {
            break;
        }
        index += 1;
    }
    if selected.is_empty() {
        return (Vec::new(), errors);
    }
    let (nodes, mut detail_errors) = fetch_openkeys_details_until(selected, deadline);
    errors.append(&mut detail_errors);
    (nodes, errors)
}

fn fetch_openkeys_details_until(
    links: Vec<OpenKeysLink>,
    deadline: Instant,
) -> (Vec<CompactFreeNode>, Vec<String>) {
    enum DetailResult {
        Node(Box<CompactFreeNode>),
        Error(String),
    }

    let count = links.len();
    let queue = Arc::new(Mutex::new(links));
    let (tx, rx) = std::sync::mpsc::channel();
    let workers = OPENKEYS_DETAIL_WORKERS.min(count);
    for _ in 0..workers {
        let queue = Arc::clone(&queue);
        let tx = tx.clone();
        std::thread::spawn(move || {
            loop {
                let link = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.pop()
                };
                let Some(link) = link else {
                    break;
                };
                if Instant::now() >= deadline {
                    break;
                }
                let url = format!("{OPENKEYS_DETAIL_BASE}/{}/", link.id);
                let html = match openkeys_get_until(&url, deadline) {
                    Ok(html) => html,
                    Err(error) => {
                        let _ = tx.send(DetailResult::Error(format!(
                            "{} detail: {error}",
                            link.title
                        )));
                        continue;
                    }
                };
                let Some(uri) = extract_openkeys_config(&html) else {
                    let _ = tx.send(DetailResult::Error(format!(
                        "{} detail: no supported URI",
                        link.title
                    )));
                    continue;
                };
                let Ok(profile) = parser::parse_uri(&uri) else {
                    let _ = tx.send(DetailResult::Error(format!(
                        "{} detail: invalid URI",
                        link.title
                    )));
                    continue;
                };
                if !matches!(
                    profile.protocol,
                    Protocol::Vless | Protocol::Vmess | Protocol::Trojan | Protocol::Shadowsocks
                ) {
                    let _ = tx.send(DetailResult::Error(format!(
                        "{} detail: unsupported protocol",
                        link.title
                    )));
                    continue;
                }
                let (country_code, _country_name) =
                    infer_country_with_address(&link.title, &profile.address);
                let mut profile = profile;
                profile.name = clean_remark(&link.title);
                if profile.name.trim().is_empty() {
                    profile.name = profile.address.clone();
                }
                if let Some(node) =
                    compact_from_profile(&profile, country_code, &[intern_source_id(OPENKEYS_NAME)])
                {
                    let _ = tx.send(DetailResult::Node(Box::new(node)));
                }
                // The transient profile drops here; only the compact node
                // (and its raw URI) is retained.
            }
        });
    }
    drop(tx);

    let mut nodes = Vec::with_capacity(count);
    let mut errors = Vec::new();
    for _ in 0..count {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok(DetailResult::Node(node)) => nodes.push(*node),
            Ok(DetailResult::Error(error)) => errors.push(error),
            Err(_) => break,
        }
    }
    (nodes, errors)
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

#[derive(Clone, Copy)]
struct FeedFetchOptions {
    connect_timeout: Duration,
    request_timeout: Duration,
    workers: usize,
    max_bytes: usize,
    max_nodes: usize,
    truncate: bool,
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
        std::thread::spawn(move || {
            loop {
                let job = {
                    let mut queue = queue.lock().unwrap_or_else(|error| error.into_inner());
                    queue.next()
                };
                let Some(job) = job else {
                    break;
                };
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let read_timeout = options.request_timeout.min(remaining);
                let connect_timeout = options.connect_timeout.min(remaining);
                let payload = if options.truncate {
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
                    http::get_text_with_timeout(
                        &job.url,
                        &user_agent,
                        "text/plain,text/html,*/*",
                        None,
                        options.max_bytes,
                        read_timeout,
                    )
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

fn cached_country_nodes(code: &str, filter: FreeNodeSourceFilter) -> Vec<CompactFreeNode> {
    let cache = node_cache()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    cache
        .values()
        .filter(|node| node.country_code() == code)
        .filter(|node| match filter {
            FreeNodeSourceFilter::V2Nodes => node.source_name() == Some("V2Nodes"),
            FreeNodeSourceFilter::OpenKeys => node.source_name() == Some(OPENKEYS_NAME),
            FreeNodeSourceFilter::All => true,
        })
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
        .worker_threads(4)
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
            if key.len() >= 8 {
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
        let max_base = MAX_SOURCE_NAME.saturating_sub(suffix.chars().count());
        let shortened: String = base.chars().take(max_base).collect();
        let candidate = format!("{shortened}{suffix}");
        if !existing.iter().any(|source| source.name == candidate) {
            return candidate;
        }
    }
    String::from("Custom source")
}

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

fn retain_top_nodes(mut nodes: Vec<CompactFreeNode>, limit: usize) -> Vec<CompactFreeNode> {
    if nodes.len() <= limit {
        nodes.shrink_to_fit();
        return nodes;
    }
    nodes.sort_by(|left, right| {
        right
            .liveness_score
            .cmp(&left.liveness_score)
            .then_with(|| right.source_indices.len().cmp(&left.source_indices.len()))
            .then_with(|| protocol_priority(left.protocol).cmp(&protocol_priority(right.protocol)))
            .then_with(|| left.name.cmp(&right.name))
    });
    let mut keep = vec![false; nodes.len()];
    let mut countries: HashSet<&str> = HashSet::new();
    let mut kept = 0usize;
    for (index, node) in nodes.iter().enumerate() {
        if countries.insert(node.country_code()) {
            keep[index] = true;
            kept += 1;
            if kept >= limit {
                break;
            }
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
            if !explicit && !adjacent_role && AMBIGUOUS_HOST_CODES.contains(&code) {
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
        assert_eq!(back.source_indices, node.source_indices);
        assert_eq!(back.to_profile().expect("round-trip parses").port, 443);
    }

    #[test]
    fn legacy_free_node_json_deserializes_into_a_compact_node() {
        let profile = parser::parse_uri(
            "vless://01234567-89ab-cdef-0123-456789abcdef@example.com:443?security=tls&type=tcp#Berlin",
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
        assert_eq!(&*node.address, "example.com");
        let materialized = node.to_profile().expect("legacy node materializes");
        assert_eq!(materialized.address, "example.com");
        assert_eq!(
            materialized.credential,
            "01234567-89ab-cdef-0123-456789abcdef"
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
    fn source_filters_default_to_v2nodes_and_reject_unknown_values() {
        assert_eq!(
            FreeNodeSourceFilter::parse("").expect("empty default"),
            FreeNodeSourceFilter::V2Nodes
        );
        assert_eq!(
            FreeNodeSourceFilter::parse("OpenKeys").expect("case-insensitive"),
            FreeNodeSourceFilter::OpenKeys
        );
        assert_eq!(
            FreeNodeSourceFilter::parse("all").expect("all"),
            FreeNodeSourceFilter::All
        );
        assert!(FreeNodeSourceFilter::parse("slow-feed").is_err());
        assert_eq!(
            FreeNodeSourceFilter::default(),
            FreeNodeSourceFilter::V2Nodes
        );
    }

    #[test]
    fn default_sources_are_the_curated_enabled_feeds() {
        let sources = default_free_node_sources();
        assert!(sources.len() >= 555, "expected at least 555 feeds");
        assert_eq!(sources.len(), curated_free_node_source_urls().len());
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
        assert!(!sources.iter().any(is_openkeys_source));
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
        assert!(!migrated.iter().any(is_openkeys_source));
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
