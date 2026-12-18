//! Canonical tunnel-configuration fingerprints.
//!
//! UI display fields and inactive routing rules must never make the service
//! replace a live tunnel. These hashes cover only inputs that can change the
//! tunnel, listener, DNS interception, or routing behavior.

use std::net::IpAddr;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::models::{Profile, RouteAction, RoutingPolicy, RuleMatchType};

/// Settings inputs that can affect how the tunnel or listener is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelSettingsFingerprint {
    pub primary_dns: String,
    pub secondary_dns: String,
    pub mtu: u16,
    pub ipv6_leak_block: bool,
    pub block_quic_udp: bool,
    pub bypass_packages: Vec<String>,
    pub allow_lan: bool,
    pub lan_port: u16,
    pub lan_username: String,
    pub lan_password: String,
}

/// Independent and combined canonical tunnel hashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelConfigHashes {
    pub profile: String,
    pub routing: String,
    pub settings: String,
    pub combined: String,
}

#[derive(Serialize)]
struct CanonicalRoutingRule<'a> {
    match_type: RuleMatchType,
    pattern: &'a str,
    action: RouteAction,
}

#[derive(Serialize)]
struct CanonicalRouting<'a> {
    default_action: RouteAction,
    rules: Vec<CanonicalRoutingRule<'a>>,
}

#[derive(Serialize)]
struct CanonicalSettings<'a> {
    primary_dns: &'a str,
    secondary_dns: &'a str,
    mtu: u16,
    ipv6_leak_block: bool,
    block_quic_udp: bool,
    allow_lan: bool,
    lan_port: u16,
    lan_username: &'a str,
    lan_password: &'a str,
    bypass_packages: Vec<String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn canonical_dns(value: &str, default: &str) -> String {
    let value = value.trim();
    let value = if value.is_empty() { default } else { value };
    value
        .parse::<IpAddr>()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| value.to_ascii_lowercase())
}

/// Hash only tunnel-affecting profile fields. The saved display name, id,
/// group, and country badge are deliberately cleared before serialization.
pub fn profile_fingerprint(profile: &Profile) -> Result<String, String> {
    let mut canonical = profile.clone();
    canonical.id = 0;
    canonical.name.clear();
    canonical.group = None;
    canonical.country_code = None;
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|error| format!("could not encode the canonical profile: {error}"))?;
    Ok(sha256_hex(&bytes))
}

/// Hash the effective routing policy. Disabled rules and rule ids/names are
/// ignored; the order of enabled rules and their match/action semantics remain.
pub fn routing_fingerprint(policy: &RoutingPolicy) -> Result<String, String> {
    let routes: Vec<_> = policy
        .rules
        .iter()
        .filter(|rule| rule.enabled)
        .map(|rule| CanonicalRoutingRule {
            match_type: rule.match_type,
            pattern: rule.pattern.trim(),
            action: rule.action,
        })
        .collect();
    let canonical = CanonicalRouting {
        default_action: policy.default_action,
        rules: routes,
    };
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|error| format!("could not encode the canonical routing: {error}"))?;
    Ok(sha256_hex(&bytes))
}

/// Hash settings that influence the current route. LAN credentials/port are
/// irrelevant while LAN sharing is disabled and are normalized out.
pub fn settings_fingerprint(settings: &TunnelSettingsFingerprint) -> String {
    let primary = canonical_dns(&settings.primary_dns, crate::models::DEFAULT_TUN_DNS);
    let secondary = canonical_dns(
        &settings.secondary_dns,
        crate::models::DEFAULT_TUN_DNS_SECONDARY,
    );
    let username = if settings.allow_lan {
        settings.lan_username.trim()
    } else {
        ""
    };
    let password = if settings.allow_lan {
        settings.lan_password.as_str()
    } else {
        ""
    };
    let lan_port = if settings.allow_lan {
        settings.lan_port
    } else {
        0
    };
    let mut bypass_packages: Vec<String> = settings
        .bypass_packages
        .iter()
        .map(|package| package.trim().to_owned())
        .filter(|package| !package.is_empty())
        .collect();
    bypass_packages.sort();
    bypass_packages.dedup();
    let canonical = CanonicalSettings {
        primary_dns: &primary,
        secondary_dns: &secondary,
        mtu: settings.mtu,
        ipv6_leak_block: settings.ipv6_leak_block,
        block_quic_udp: settings.block_quic_udp,
        allow_lan: settings.allow_lan,
        lan_port,
        lan_username: username,
        lan_password: password,
        bypass_packages,
    };
    match serde_json::to_vec(&canonical) {
        Ok(bytes) => sha256_hex(&bytes),
        Err(_) => String::new(),
    }
}

/// Combine the independent hashes into one idempotency key.
pub fn combined_fingerprint(profile: &str, routing: &str, settings: &str) -> String {
    let material = format!("p:{profile}\nr:{routing}\ns:{settings}");
    sha256_hex(material.as_bytes())
}

/// Compute all hashes from already-parsed, normalized engine inputs.
pub fn tunnel_config_hashes(
    profile: &Profile,
    policy: &RoutingPolicy,
    settings: &TunnelSettingsFingerprint,
) -> Result<TunnelConfigHashes, String> {
    let profile_hash = profile_fingerprint(profile)?;
    let routing_hash = routing_fingerprint(policy)?;
    let settings_hash = settings_fingerprint(settings);
    let combined = combined_fingerprint(&profile_hash, &routing_hash, &settings_hash);
    Ok(TunnelConfigHashes {
        profile: profile_hash,
        routing: routing_hash,
        settings: settings_hash,
        combined,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{
        Profile, Protocol, RouteAction, RoutingPolicy, RoutingRule, RuleMatchType,
    };

    fn profile() -> Profile {
        let mut profile = Profile::new(
            17,
            Protocol::Vless,
            String::from("display name"),
            String::from("example.com"),
            443,
        );
        profile.group = Some(String::from("group"));
        profile.country_code = Some(String::from("US"));
        profile.credential = String::from("not-a-real-secret");
        profile
    }

    fn route_rule(id: u64, name: &str, enabled: bool, pattern: &str) -> RoutingRule {
        RoutingRule {
            id,
            enabled,
            name: name.to_owned(),
            match_type: RuleMatchType::DomainSuffix,
            pattern: pattern.to_owned(),
            action: RouteAction::ProxyAuto,
        }
    }

    fn policy() -> RoutingPolicy {
        RoutingPolicy {
            default_action: RouteAction::ProxyAuto,
            rules: vec![
                route_rule(1, "rule one", true, "example.com"),
                route_rule(2, "disabled", false, "disabled.example"),
            ],
        }
    }

    fn settings(allow_lan: bool) -> TunnelSettingsFingerprint {
        TunnelSettingsFingerprint {
            primary_dns: String::from("1.1.1.1"),
            secondary_dns: String::from("1.0.0.1"),
            mtu: 1380,
            ipv6_leak_block: true,
            block_quic_udp: false,
            bypass_packages: vec![String::from("com.example.bypass")],
            allow_lan,
            lan_port: 18080,
            lan_username: String::from("user"),
            lan_password: String::from("password"),
        }
    }

    #[test]
    fn profile_hash_ignores_display_only_fields() {
        let original = profile();
        let mut display_changed = original.clone();
        display_changed.id = 999;
        display_changed.name = String::from("renamed");
        display_changed.group = Some(String::from("another"));
        display_changed.country_code = Some(String::from("DE"));
        assert_eq!(
            profile_fingerprint(&original).unwrap(),
            profile_fingerprint(&display_changed).unwrap()
        );

        let mut tunnel_changed = original.clone();
        tunnel_changed.address = String::from("other.example");
        assert_ne!(
            profile_fingerprint(&original).unwrap(),
            profile_fingerprint(&tunnel_changed).unwrap()
        );
    }

    #[test]
    fn routing_hash_ignores_inactive_and_label_fields() {
        let original = policy();
        let mut labeled = policy();
        labeled.rules[0].id = 77;
        labeled.rules[0].name = String::from("renamed");
        labeled.rules[1].id = 99;
        labeled.rules[1].name = String::from("also renamed");
        assert_eq!(
            routing_fingerprint(&original).unwrap(),
            routing_fingerprint(&labeled).unwrap()
        );

        let mut toggled = policy();
        toggled.rules[1].enabled = true;
        assert_ne!(
            routing_fingerprint(&original).unwrap(),
            routing_fingerprint(&toggled).unwrap()
        );

        let mut reordered = policy();
        reordered.rules[0].pattern = String::from("other.example");
        reordered.rules.swap(0, 1);
        reordered
            .rules
            .iter_mut()
            .for_each(|rule| rule.enabled = true);
        let mut original_both_enabled = policy();
        original_both_enabled.rules[1].enabled = true;
        assert_ne!(
            routing_fingerprint(&original_both_enabled).unwrap(),
            routing_fingerprint(&reordered).unwrap()
        );
    }

    #[test]
    fn settings_hash_ignores_lan_fields_while_sharing_is_disabled() {
        let off = settings(false);
        let mut changed_off = settings(false);
        changed_off.lan_port = 19999;
        changed_off.lan_username = String::from("other");
        changed_off.lan_password = String::from("different");
        assert_eq!(
            settings_fingerprint(&off),
            settings_fingerprint(&changed_off)
        );
        let mut changed_bypass = off.clone();
        changed_bypass.bypass_packages = vec![String::from("com.example.other")];
        assert_ne!(
            settings_fingerprint(&off),
            settings_fingerprint(&changed_bypass)
        );
        let mut reordered_bypass = off.clone();
        reordered_bypass.bypass_packages = vec![
            String::from(" com.example.bypass "),
            String::from("com.example.bypass"),
        ];
        assert_eq!(
            settings_fingerprint(&off),
            settings_fingerprint(&reordered_bypass)
        );

        let on = settings(true);
        let mut changed_on = settings(true);
        changed_on.lan_port = 19999;
        assert_ne!(settings_fingerprint(&on), settings_fingerprint(&changed_on));
    }

    #[test]
    fn combined_hash_changes_for_any_tunnel_affecting_input() {
        let p = profile();
        let r = policy();
        let s = settings(false);
        let base = tunnel_config_hashes(&p, &r, &s).unwrap();
        assert_eq!(base.combined.len(), 64);
        assert_eq!(base.profile.len(), 64);
        assert_eq!(base.routing.len(), 64);
        assert_eq!(base.settings.len(), 64);

        let mut changed_settings = s.clone();
        changed_settings.mtu = 1400;
        let changed = tunnel_config_hashes(&p, &r, &changed_settings).unwrap();
        assert_ne!(base.combined, changed.combined);
        assert_eq!(base.profile, changed.profile);
        assert_eq!(base.routing, changed.routing);
    }

    #[test]
    fn toggling_allow_insecure_changes_the_canonical_profile_hash() {
        let mut tolerant = profile();
        tolerant.allow_insecure = true;
        let mut strict = tolerant.clone();
        strict.allow_insecure = false;
        assert_ne!(
            profile_fingerprint(&tolerant).expect("tolerant profile hash"),
            profile_fingerprint(&strict).expect("strict profile hash"),
            "allow_insecure must participate in the canonical profile fingerprint"
        );
        let hashes = tunnel_config_hashes(&tolerant, &policy(), &settings(true))
            .expect("combined tunnel hashes");
        let strict_hashes =
            tunnel_config_hashes(&strict, &policy(), &settings(true)).expect("combined hashes");
        assert_ne!(hashes.combined, strict_hashes.combined);
    }
}
