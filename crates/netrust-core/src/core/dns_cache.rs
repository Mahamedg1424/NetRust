//! Bounded in-memory TTL cache for DNS responses intercepted in TUN mode.
//!
//! The interceptor in [`crate::core::tun_dns`] forwards every non-suppressed
//! lookup to the configured resolver through the tunnel. A page load repeats
//! the same A/AAAA questions across sockets, so caching the raw response for
//! its DNS TTL removes most of those round trips without changing what the
//! browser sees.
//!
//! The cache is deliberately small and simple: one [`std::sync::Mutex`] around
//! a map, a strict entry cap, expired-first eviction followed by
//! least-recently-used eviction, and raw packet replay with the transaction ID
//! rewritten to the incoming query's ID (clients drop replies whose ID does not
//! match). A session stop clears it; DNS answers are not shared across profiles
//! or tunnels.
//!
//! Entries are revalidated in the background before they expire. If the
//! resolver is temporarily slow, an expired entry may be served for a short
//! stale window with its answer TTLs rewritten to one second, so clients retry
//! promptly while the refresh is in flight. Every cache entry carries the
//! generation it was created under; a refresh that finishes after the session
//! was cleared is rejected.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::core::tun_dns::{Question, parse_question};

/// Hard upper bound on cached answers, independent of TTLs.
pub const DNS_CACHE_CAPACITY: usize = 1024;
/// Shortest TTL a cached answer is allowed to keep (RFC 1035 minimum used by
/// real resolvers is commonly 30 s; clients still re-query on their own TTL).
pub const DNS_CACHE_MIN_TTL: u32 = 30;
/// Longest TTL a cached answer is allowed to keep, so a long-lived VPN session
/// cannot pin a stale record for hours.
pub const DNS_CACHE_MAX_TTL: u32 = 300;
/// `NXDOMAIN` responses carry no useful record TTL; cache them briefly.
pub const DNS_CACHE_NXDOMAIN_TTL: u32 = 30;
/// How long before expiry a background revalidation starts.
pub const DNS_CACHE_REFRESH_AHEAD: u32 = 30;
/// How long an expired answer may still be served while a refresh is in flight.
pub const DNS_CACHE_STALE_GRACE: u32 = 30;
/// Delay before a failed refresh may be retried.
pub const DNS_CACHE_REFRESH_RETRY: Duration = Duration::from_secs(2);
/// How long a single-flight refresh may hold its slot before another caller is
/// allowed to retry. Without this, a refresh task dropped by a cancelled or
/// aborted relay would leave `refreshing` set forever and the entry would serve
/// only its one-second stale answers until the stale window expired.
pub const DNS_CACHE_REFRESH_SLOT_TIMEOUT: Duration = Duration::from_secs(8);
/// Largest response kept in the cache. Combined with the entry cap this bounds
/// the cache at roughly 8 MiB even if a resolver returns EDNS-sized packets;
/// larger answers are relayed but not cached.
pub const DNS_CACHE_MAX_RESPONSE: usize = 4 * 1024;

const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;
const HEADER_LEN: usize = 12;

/// Normalized question key: lowercase name, type, and class.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    /// Lowercase name without the trailing root dot.
    pub name: String,
    pub query_type: u16,
    pub query_class: u16,
}

impl CacheKey {
    /// Normalize the first question of a message into a cache key.
    pub fn from_question(question: &Question) -> Self {
        Self {
            // `parse_question` already lowercases every label; clone to keep
            // the key independent of the caller's buffer.
            name: question.name.clone(),
            query_type: question.query_type,
            query_class: question.query_class,
        }
    }
}

struct Entry {
    response: Vec<u8>,
    expires_at: Instant,
    refresh_at: Instant,
    stale_until: Instant,
    last_used: u64,
    refreshing: bool,
    refresh_retry_at: Instant,
    /// When the in-flight refresh claimed the single-flight slot. Used to
    /// release a slot abandoned by a dropped refresh task.
    refresh_started_at: Instant,
}

struct State {
    entries: HashMap<CacheKey, Entry>,
    tick: u64,
    generation: u64,
}

/// One cache result. `stale` means the answer is past its TTL but still inside
/// [`DNS_CACHE_STALE_GRACE`]; `refresh` is set exactly once for a single-flight
/// background revalidation.
pub struct CacheHit {
    pub response: Vec<u8>,
    pub stale: bool,
    pub refresh: Option<CacheRefresh>,
}

/// Token proving this caller owns the refresh for one cache key. It also
/// carries the cache generation so a refresh cannot repopulate a stopped or
/// switched session.
#[derive(Clone, Debug)]
pub struct CacheRefresh {
    key: CacheKey,
    generation: u64,
}

/// Thread-safe, strictly bounded TTL cache for raw DNS response packets.
pub struct DnsCache {
    capacity: usize,
    state: Mutex<State>,
}

impl fmt::Debug for DnsCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DnsCache")
            .field("capacity", &self.capacity)
            .field("len", &self.len())
            .finish()
    }
}

impl DnsCache {
    /// Create a cache that never stores more than `capacity` entries.
    pub fn new(capacity: usize) -> Self {
        Self {
            // A zero capacity would mean "store nothing"; keep one slot so the
            // eviction loop below can never spin without progress.
            capacity: capacity.clamp(1, DNS_CACHE_CAPACITY),
            state: Mutex::new(State {
                entries: HashMap::new(),
                tick: 0,
                generation: 0,
            }),
        }
    }

    /// Maximum number of entries this cache may hold.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current number of entries (expired entries are not counted until the
    /// next lookup/insertion purges them).
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .len()
    }

    /// Whether the cache currently holds no entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop every cached answer. Called when a VPN session stops or switches.
    /// Bumping the generation also invalidates any refresh already in flight.
    pub fn clear(&self) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.entries.clear();
        // A long-lived tunnel can grow this map past its typical size; release
        // the buckets at the session boundary instead of keeping them until the
        // next profile fills them again.
        state.entries.shrink_to_fit();
    }

    /// Remove answers whose stale window has elapsed and release excess map
    /// capacity. Called by the engine's periodic maintenance sweep so idle
    /// long-lived sessions do not retain expired entries or oversized tables.
    pub fn maintenance(&self, now: Instant) -> usize {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let before = state.entries.len();
        state.entries.retain(|_, entry| entry.stale_until > now);
        if state.entries.capacity() > state.entries.len().saturating_mul(4).saturating_add(64) {
            state.entries.shrink_to_fit();
        }
        before.saturating_sub(state.entries.len())
    }

    /// Return a cached raw response for the given query, with the query's
    /// transaction ID written into the first two bytes.
    ///
    /// A fresh entry is returned as stored. An expired entry inside the stale
    /// window is returned with its answer TTLs lowered to one second and a
    /// refresh token. Beyond that window it is a miss. The caller must pass
    /// the refresh token to [`Self::store_refreshed`] or
    /// [`Self::refresh_failed`].
    pub fn lookup_for_query(&self, query: &[u8], now: Instant) -> Option<CacheHit> {
        let question = parse_question(query)?;
        let key = CacheKey::from_question(&question);
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let generation = state.generation;
        let (stale, refresh_needed, mut response) = {
            let entry = state.entries.get_mut(&key)?;
            if now >= entry.stale_until {
                state.entries.remove(&key);
                return None;
            }
            // An abandoned refresh slot is released so the entry can be
            // revalidated instead of serving one-second answers forever.
            if entry.refreshing
                && now.saturating_duration_since(entry.refresh_started_at)
                    >= DNS_CACHE_REFRESH_SLOT_TIMEOUT
            {
                entry.refreshing = false;
                entry.refresh_retry_at = now;
            }
            let stale = now >= entry.expires_at;
            // The stale reply is rewritten on a copy, never in place: writing
            // one-second TTLs into the stored packet permanently degraded every
            // later fresh hit for this name and forced needless re-queries.
            let mut response = entry.response.clone();
            if stale && !rewrite_answer_ttls(&mut response, 1) {
                state.entries.remove(&key);
                return None;
            }
            let refresh_needed =
                now >= entry.refresh_at && !entry.refreshing && now >= entry.refresh_retry_at;
            if refresh_needed {
                entry.refreshing = true;
                entry.refresh_started_at = now;
            }
            (stale, refresh_needed, response)
        };
        state.tick = state.tick.wrapping_add(1);
        let tick = state.tick;
        if let Some(entry) = state.entries.get_mut(&key) {
            entry.last_used = tick;
        }
        let refresh = refresh_needed.then(|| CacheRefresh {
            key: key.clone(),
            generation,
        });
        drop(state);
        // Critical wire detail: the client validates the reply against the ID
        // it chose, while the cached packet still carries the original ID.
        if response.len() >= 2 && query.len() >= 2 {
            response[..2].copy_from_slice(&query[..2]);
        }
        Some(CacheHit {
            response,
            stale,
            refresh,
        })
    }

    /// Fetch an unexpired response, marking it recently used. This is the
    /// fresh-only primitive used by tests and callers that do not revalidate.
    pub fn get(&self, key: &CacheKey, now: Instant) -> Option<Vec<u8>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let expired = {
            let entry = state.entries.get(key)?;
            entry.expires_at <= now
        };
        if expired {
            state.entries.remove(key);
            return None;
        }
        state.tick = state.tick.wrapping_add(1);
        let tick = state.tick;
        let entry = state.entries.get_mut(key)?;
        entry.last_used = tick;
        Some(entry.response.clone())
    }

    /// Cache a response for `ttl`, evicting expired and then least-recently
    /// used entries so the map never exceeds [`Self::capacity`].
    pub fn insert(&self, key: CacheKey, response: Vec<u8>, ttl: Duration, now: Instant) {
        if response.len() < HEADER_LEN || response.len() > DNS_CACHE_MAX_RESPONSE {
            return;
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Self::insert_locked(&mut state, self.capacity, key, response, ttl, now);
    }

    fn insert_locked(
        state: &mut State,
        capacity: usize,
        key: CacheKey,
        response: Vec<u8>,
        ttl: Duration,
        now: Instant,
    ) {
        state.tick = state.tick.wrapping_add(1);
        let tick = state.tick;
        let replacing = state.entries.contains_key(&key);
        if !replacing && state.entries.len() >= capacity {
            // Expired entries are always preferable victims.
            state.entries.retain(|_, entry| entry.expires_at > now);
            while state.entries.len() >= capacity {
                let Some(victim) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.last_used)
                    .map(|(key, _)| key.clone())
                else {
                    break;
                };
                state.entries.remove(&victim);
            }
        }
        let expires_at = now
            .checked_add(ttl)
            .unwrap_or_else(|| now + Duration::from_secs(DNS_CACHE_MAX_TTL as u64));
        let refresh_ahead = (ttl / 5)
            .min(Duration::from_secs(u64::from(DNS_CACHE_REFRESH_AHEAD)))
            .max(Duration::from_secs(1));
        let refresh_at = expires_at.checked_sub(refresh_ahead).unwrap_or(now);
        let stale_until = expires_at
            .checked_add(Duration::from_secs(u64::from(DNS_CACHE_STALE_GRACE)))
            .unwrap_or(expires_at);
        state.entries.insert(
            key,
            Entry {
                response,
                expires_at,
                refresh_at,
                stale_until,
                last_used: tick,
                refreshing: false,
                refresh_retry_at: now,
                refresh_started_at: now,
            },
        );
    }

    /// Cache `response` for `query` if the wire answer is eligible.
    ///
    /// Returns whether anything was cached. A response is eligible only when
    /// it answers the same normalized question, is not truncated, has a
    /// usable rcode (`NOERROR` with answers, or `NXDOMAIN`), and its minimum
    /// answer TTL clamped into [`DNS_CACHE_MIN_TTL`, `DNS_CACHE_MAX_TTL`].
    pub fn cache_response(&self, query: &[u8], response: &[u8], now: Instant) -> bool {
        let (Some(query_question), Some(response_question)) =
            (parse_question(query), parse_question(response))
        else {
            return false;
        };
        if !same_question(&query_question, &response_question) {
            return false;
        }
        if response.len() > DNS_CACHE_MAX_RESPONSE {
            return false;
        }
        let Some(ttl) = response_ttl(response) else {
            return false;
        };
        self.insert(
            CacheKey::from_question(&query_question),
            response.to_vec(),
            ttl,
            now,
        );
        true
    }

    /// Store the result of a background refresh, unless the session that
    /// started it has since been cleared or switched.
    pub fn store_refreshed(
        &self,
        refresh: CacheRefresh,
        query: &[u8],
        response: &[u8],
        now: Instant,
    ) -> bool {
        let (Some(query_question), Some(response_question)) =
            (parse_question(query), parse_question(response))
        else {
            return false;
        };
        if !same_question(&query_question, &response_question) {
            return false;
        }
        if response.len() > DNS_CACHE_MAX_RESPONSE {
            return false;
        }
        let Some(ttl) = response_ttl(response) else {
            return false;
        };
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.generation != refresh.generation {
            return false;
        }
        Self::insert_locked(
            &mut state,
            self.capacity,
            refresh.key,
            response.to_vec(),
            ttl,
            now,
        );
        true
    }

    /// Release a refresh slot after a failed background revalidation and
    /// schedule a short retry.
    pub fn refresh_failed(&self, refresh: CacheRefresh, now: Instant) {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.generation != refresh.generation {
            return;
        }
        if let Some(entry) = state.entries.get_mut(&refresh.key) {
            entry.refreshing = false;
            entry.refresh_retry_at = now + DNS_CACHE_REFRESH_RETRY;
        }
    }
}

/// Rewrite every answer TTL in a well-formed DNS response. Used only for a
/// stale cache hit, where the client must be told to retry promptly instead of
/// retaining the old packet for its original TTL.
fn rewrite_answer_ttls(response: &mut [u8], ttl: u32) -> bool {
    if response.len() < HEADER_LEN {
        return false;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    if flags & 0x8000 == 0 || flags & 0x0200 != 0 {
        return false;
    }
    if u16::from_be_bytes([response[4], response[5]]) != 1 {
        return false;
    }
    let answer_count = u16::from_be_bytes([response[6], response[7]]);
    if answer_count == 0 {
        return false;
    }
    let Some(question) = parse_question(response) else {
        return false;
    };
    let mut offset = question.end;
    for _ in 0..answer_count {
        let Some(next) = skip_name(response, offset) else {
            return false;
        };
        offset = next;
        let Some(header) = response.get(offset..offset + 10) else {
            return false;
        };
        let length = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let Some(record_end) = offset.checked_add(10 + length) else {
            return false;
        };
        if record_end > response.len() {
            return false;
        }
        response[offset + 4..offset + 8].copy_from_slice(&ttl.to_be_bytes());
        offset = record_end;
    }
    true
}

fn same_question(left: &Question, right: &Question) -> bool {
    left.name == right.name
        && left.query_type == right.query_type
        && left.query_class == right.query_class
}

/// Minimum answer TTL of a DNS response in seconds, clamped to the module
/// bounds. `NXDOMAIN` is cached for [`DNS_CACHE_NXDOMAIN_TTL`] regardless of
/// any SOA record TTL because there is no positive answer to honor.
pub fn response_ttl(response: &[u8]) -> Option<Duration> {
    if response.len() < HEADER_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([response[2], response[3]]);
    let is_response = flags & 0x8000 != 0;
    let is_truncated = flags & 0x0200 != 0;
    if !is_response || is_truncated {
        return None;
    }
    let question_count = u16::from_be_bytes([response[4], response[5]]);
    if question_count != 1 {
        return None;
    }
    let answer_count = u16::from_be_bytes([response[6], response[7]]);
    let rcode = flags & 0x000F;
    let question = parse_question(response)?;

    if rcode == RCODE_NXDOMAIN {
        return Some(Duration::from_secs(u64::from(DNS_CACHE_NXDOMAIN_TTL)));
    }
    if rcode != RCODE_NOERROR || answer_count == 0 {
        return None;
    }

    let mut offset = question.end;
    let mut minimum = u32::MAX;
    for _ in 0..answer_count {
        offset = skip_name(response, offset)?;
        let header = response.get(offset..offset + 10)?;
        let ttl = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
        let length = usize::from(u16::from_be_bytes([header[8], header[9]]));
        offset = offset.checked_add(10 + length)?;
        if offset > response.len() {
            return None;
        }
        minimum = minimum.min(ttl);
    }
    if minimum == u32::MAX {
        return None;
    }
    Some(Duration::from_secs(u64::from(
        minimum.clamp(DNS_CACHE_MIN_TTL, DNS_CACHE_MAX_TTL),
    )))
}

/// Skip one (possibly compressed) DNS name and return the offset just past it.
fn skip_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = usize::from(*message.get(offset)?);
        if length == 0 {
            return offset.checked_add(1);
        }
        match length & 0xC0 {
            // Ordinary label.
            0x00 => {
                if length > 63 {
                    return None;
                }
                offset = offset.checked_add(1 + length)?;
                if offset > message.len() {
                    return None;
                }
            }
            // Compression pointer: the encoded name ends after these 2 bytes.
            0xC0 => {
                message.get(offset + 1)?;
                return offset.checked_add(2);
            }
            // Reserved label kinds are invalid in a well-formed message.
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal DNS message with one question.
    fn query(name: &str, query_type: u16) -> Vec<u8> {
        let mut message = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            message.push(label.len() as u8);
            message.extend_from_slice(label.as_bytes());
        }
        message.push(0);
        message.extend_from_slice(&query_type.to_be_bytes());
        message.extend_from_slice(&1u16.to_be_bytes());
        message
    }

    /// A response with one A answer for `name` and `ttl`.
    fn answer(name: &str, query_type: u16, ttl: u32, transaction_id: u16) -> Vec<u8> {
        let mut response = query(name, query_type);
        response[..2].copy_from_slice(&transaction_id.to_be_bytes());
        response[2] = 0x81;
        response[3] = 0x80;
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&[0xC0, 0x0C]);
        response.extend_from_slice(&query_type.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&ttl.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&[203, 0, 113, 5]);
        response
    }

    fn nxdomain(name: &str, query_type: u16) -> Vec<u8> {
        let mut response = query(name, query_type);
        response[2] = 0x81;
        response[3] = 0x80 | 0x03;
        response
    }

    fn key(name: &str, query_type: u16) -> CacheKey {
        CacheKey {
            name: String::from(name),
            query_type,
            query_class: 1,
        }
    }

    #[test]
    fn cache_hit_rewrites_the_transaction_id() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        let cached = answer("example.com", 1, 60, 0xABCD);
        assert!(cache.cache_response(&query("example.com", 1), &cached, now));

        // A different query ID must still get the cached packet back with its
        // own ID in bytes 0..2.
        let hit = cache
            .lookup_for_query(&query("example.com", 1), now)
            .expect("cache hit");
        assert_eq!(&hit.response[..2], &[0x12, 0x34]);
        assert_eq!(&hit.response[2..], &cached[2..], "only the ID may change");
    }

    #[test]
    fn cache_keys_are_normalized_and_typed() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        assert!(cache.cache_response(
            &query("Example.COM", 1),
            &answer("example.com", 1, 60, 1),
            now
        ));
        assert!(
            cache
                .lookup_for_query(&query("EXAMPLE.com", 1), now)
                .is_some()
        );
        // A different qtype must not match even though the name matches.
        assert!(
            cache
                .lookup_for_query(&query("example.com", 28), now)
                .is_none()
        );
    }

    #[test]
    fn expired_entries_are_not_served() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        let response = answer("expired.example", 1, 30, 7);
        assert!(cache.cache_response(&query("expired.example", 1), &response, now));

        assert!(
            cache
                .get(&key("expired.example", 1), now + Duration::from_secs(29))
                .is_some()
        );
        assert!(
            cache
                .get(&key("expired.example", 1), now + Duration::from_secs(30))
                .is_none()
        );
        assert_eq!(cache.len(), 0, "the expired entry is purged on read");
    }

    #[test]
    fn stale_hits_lower_ttls_and_allow_one_refresh() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        let response = answer("stale.example", 1, 30, 7);
        assert!(cache.cache_response(&query("stale.example", 1), &response, now));

        let hit = cache
            .lookup_for_query(&query("stale.example", 1), now + Duration::from_secs(31))
            .expect("stale hit");
        assert!(hit.stale);
        assert!(hit.refresh.is_some());
        // The answer starts with a 2-byte compression pointer, 2-byte type,
        // 2-byte class, then the 4-byte TTL.
        let ttl_offset = parse_question(&response).expect("question").end + 2 + 2 + 2;
        assert_eq!(
            &hit.response[ttl_offset..ttl_offset + 4],
            &1u32.to_be_bytes()
        );
        assert!(
            cache
                .lookup_for_query(&query("stale.example", 1), now + Duration::from_secs(31))
                .expect("second stale hit")
                .refresh
                .is_none(),
            "a second lookup must not start a duplicate refresh"
        );
    }

    #[test]
    fn stale_hit_expires_after_the_grace_window() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        assert!(cache.cache_response(
            &query("gone.example", 1),
            &answer("gone.example", 1, 30, 9),
            now
        ));
        assert!(
            cache
                .lookup_for_query(&query("gone.example", 1), now + Duration::from_secs(61))
                .is_none()
        );
    }

    #[test]
    fn refresh_token_is_rejected_after_clear() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        assert!(cache.cache_response(
            &query("refresh.example", 1),
            &answer("refresh.example", 1, 30, 11),
            now
        ));
        let refresh = cache
            .lookup_for_query(&query("refresh.example", 1), now + Duration::from_secs(31))
            .and_then(|hit| hit.refresh)
            .expect("refresh token");
        cache.clear();
        assert!(!cache.store_refreshed(
            refresh,
            &query("refresh.example", 1),
            &answer("refresh.example", 1, 30, 12),
            now + Duration::from_secs(31)
        ));
    }

    #[test]
    fn response_ttl_is_clamped_and_nxdomain_is_short_lived() {
        assert_eq!(
            response_ttl(&answer("short.example", 1, 1, 1)),
            Some(Duration::from_secs(u64::from(DNS_CACHE_MIN_TTL)))
        );
        assert_eq!(
            response_ttl(&answer("long.example", 1, 86_400, 1)),
            Some(Duration::from_secs(u64::from(DNS_CACHE_MAX_TTL)))
        );
        assert_eq!(
            response_ttl(&nxdomain("missing.example", 1)),
            Some(Duration::from_secs(u64::from(DNS_CACHE_NXDOMAIN_TTL)))
        );
        // A SERVFAIL (rcode 2) is never cached.
        assert!(response_ttl(&[0x00, 0x01, 0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn capacity_is_never_exceeded() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        for index in 0..128u32 {
            let name = format!("host{index}.example");
            let response = answer(&name, 1, 300, index as u16);
            assert!(cache.cache_response(&query(&name, 1), &response, now));
            assert!(
                cache.len() <= cache.capacity(),
                "cache grew past its cap: {} > {}",
                cache.len(),
                cache.capacity()
            );
        }
        assert_eq!(cache.len(), 8);
        assert_eq!(cache.capacity(), 8);
    }

    #[test]
    fn capacity_is_clamped_and_maintenance_purges_expired_entries() {
        let cache = DnsCache::new(usize::MAX);
        assert_eq!(cache.capacity(), DNS_CACHE_CAPACITY);
        assert_eq!(DNS_CACHE_CAPACITY, 1024);

        let now = Instant::now();
        let key = CacheKey {
            name: "expired.example".into(),
            query_type: 1,
            query_class: 1,
        };
        cache.insert(
            key,
            answer("expired.example", 1, 1, 1),
            Duration::from_secs(1),
            now,
        );
        assert_eq!(cache.len(), 1);
        // Past the TTL plus stale grace, maintenance must reclaim it even if
        // no lookup ever touches this cache again.
        let purged = cache.maintenance(now + Duration::from_secs(120));
        assert_eq!(purged, 1);
        assert!(cache.is_empty());
    }

    #[test]
    fn expired_entries_are_evicted_before_live_ones() {
        let cache = DnsCache::new(2);
        let now = Instant::now();
        // Two entries: one expires immediately, one lives for an hour.
        assert!(cache.cache_response(
            &query("stale.example", 1),
            &answer("stale.example", 1, 30, 1),
            now
        ));
        assert!(cache.cache_response(
            &query("fresh.example", 1),
            &answer("fresh.example", 1, 3600, 2),
            now
        ));
        // Advance past the short TTL; inserting a third entry must drop the
        // stale one rather than the live one.
        let later = now + Duration::from_secs(31);
        assert!(cache.cache_response(
            &query("third.example", 1),
            &answer("third.example", 1, 300, 3),
            later
        ));
        assert!(cache.get(&key("fresh.example", 1), later).is_some());
        assert!(cache.get(&key("stale.example", 1), later).is_none());
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn clear_drops_every_entry() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        assert!(cache.cache_response(
            &query("flush.example", 1),
            &answer("flush.example", 1, 300, 1),
            now
        ));
        assert!(!cache.is_empty());
        cache.clear();
        assert_eq!(cache.len(), 0);
        assert!(
            cache
                .lookup_for_query(&query("flush.example", 1), now)
                .is_none()
        );
    }

    #[test]
    fn mismatched_question_is_not_cached() {
        let cache = DnsCache::new(8);
        let now = Instant::now();
        let wrong = answer("other.example", 1, 300, 1);
        assert!(!cache.cache_response(&query("example.com", 1), &wrong, now));
        assert!(cache.is_empty());
    }
}
