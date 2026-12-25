//! Versioned, bounded NetRust profile files (`.nr`).
//!
//! A `.nr` file is a small JSON envelope whose payload is compressed with
//! raw DEFLATE. Unlocked files are portable exchange documents; locked files
//! encrypt the compressed payload with AES-256-GCM using a key derived from
//! the user's passphrase with Argon2id. The KDF parameters and cipher metadata
//! are authenticated as associated data, so weakening a header cannot be used
//! to make an unlocked copy of a locked file.
//!
//! Both export and import apply hard size, entry-count and decompression caps.
//! Errors never include profile contents or passphrases.

use std::fmt;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::models::Profile;

/// Envelope identifier written to every `.nr` document.
pub const NR_FORMAT: &str = "netrust-profile-file";
/// Payload schema identifier. Bump only when the payload stops being readable
/// by the previous importer; additive optional fields keep version `1`.
pub const NR_PAYLOAD_FORMAT: &str = "netrust-profiles";
/// Current `.nr` format version.
pub const NR_VERSION: u32 = 1;
/// Largest file accepted from disk, a content URI, or a QR transfer.
pub const MAX_NR_BYTES: usize = 4 * 1024 * 1024;
/// Largest inflated payload. This is the decompression-bomb ceiling.
pub const MAX_NR_EXPANDED_BYTES: usize = 8 * 1024 * 1024;
/// Largest number of profiles in one archive.
pub const MAX_NR_PROFILES: usize = 500;
/// Longest accepted export/import passphrase in UTF-8 bytes.
pub const MAX_NR_PASSWORD_BYTES: usize = 1024;
/// Single string field ceiling, generous for private-key blobs but bounded.
const MAX_FIELD_BYTES: usize = 256 * 1024;
/// Largest optional human-readable archive note (never used as a credential).
pub const MAX_NR_NOTE_BYTES: usize = 1024;
/// Default interactive KDF memory (19 MiB, the OWASP minimum) for mobile and
/// desktop clients. Tests use the private low-cost parameters instead.
const KDF_MEMORY_KIB: u32 = 19 * 1024;
const KDF_ITERATIONS: u32 = 2;
const KDF_PARALLELISM: u32 = 1;
const KDF_VERSION: u32 = 19;
const KDF_OUTPUT_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 12;
const KDF_ALGORITHM: &str = "argon2id";
const CIPHER_ALGORITHM: &str = "aes-256-gcm";

/// Failure categories returned by `.nr` export/import.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NrError {
    /// The document is not a NetRust profile file or its outer JSON is bad.
    InvalidFormat,
    /// The envelope was produced by a newer incompatible format.
    UnsupportedVersion(u32),
    /// A locked file needs a non-empty passphrase.
    PasswordRequired,
    /// A passphrase was supplied for an unlocked file.
    PasswordNotRequired,
    /// Header fields, compression, or payload content failed validation.
    InvalidData(String),
    /// A hard byte, entry, or KDF-parameter ceiling was exceeded.
    LimitExceeded(String),
    /// Authentication failed: wrong passphrase or a modified file.
    WrongPasswordOrCorrupt,
}

impl fmt::Display for NrError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => formatter.write_str("not a valid NetRust profile file"),
            Self::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "unsupported NetRust profile file version {version}"
                )
            }
            Self::PasswordRequired => {
                formatter.write_str("this profile file is locked; enter its password")
            }
            Self::PasswordNotRequired => formatter
                .write_str("this profile file is not encrypted; clear the password to import it"),
            Self::InvalidData(message) => {
                write!(formatter, "invalid NetRust profile file: {message}")
            }
            Self::LimitExceeded(message) => {
                write!(formatter, "NetRust profile file limit: {message}")
            }
            Self::WrongPasswordOrCorrupt => {
                formatter.write_str("wrong password, or the profile file has been modified")
            }
        }
    }
}

impl std::error::Error for NrError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum NrCompression {
    Deflate,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NrKdf {
    algorithm: String,
    version: u32,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct NrCipher {
    algorithm: String,
    nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct NrEnvelope {
    format: String,
    version: u32,
    locked: bool,
    compression: NrCompression,
    payload: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kdf: Option<NrKdf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cipher: Option<NrCipher>,
}

#[derive(Serialize)]
struct NrAssociatedData<'a> {
    format: &'a str,
    version: u32,
    locked: bool,
    compression: NrCompression,
    kdf: Option<&'a NrKdf>,
    cipher: Option<&'a NrCipher>,
}

impl NrEnvelope {
    fn associated_data(&self) -> Result<Vec<u8>, NrError> {
        serde_json::to_vec(&NrAssociatedData {
            format: &self.format,
            version: self.version,
            locked: self.locked,
            compression: self.compression,
            kdf: self.kdf.as_ref(),
            cipher: self.cipher.as_ref(),
        })
        .map_err(|_| NrError::InvalidData(String::from("could not encode header")))
    }
}

#[derive(Serialize)]
struct NrPayloadRef<'a> {
    format: &'a str,
    version: u32,
    exported_at: u64,
    app_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'a str>,
    profiles: &'a [Profile],
}

#[derive(Deserialize)]
struct NrPayload {
    format: String,
    version: u32,
    #[serde(default)]
    exported_at: u64,
    #[serde(default)]
    app_version: String,
    #[serde(default)]
    note: String,
    profiles: Vec<Profile>,
}

/// Result of decrypting and validating a `.nr` file.
///
/// `Debug` deliberately omits profile data because the records contain
/// credentials. Importers should show a preview and allocate fresh profile
/// IDs instead of trusting IDs stored in an exchange file.
pub struct NrImport {
    pub format_version: u32,
    pub encrypted: bool,
    pub exported_at: u64,
    pub app_version: String,
    pub note: String,
    pub profiles: Vec<Profile>,
}

impl fmt::Debug for NrImport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NrImport")
            .field("format_version", &self.format_version)
            .field("encrypted", &self.encrypted)
            .field("exported_at", &self.exported_at)
            .field("app_version", &self.app_version)
            .field("profile_count", &self.profiles.len())
            .finish()
    }
}

fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn deflate_bounded(source: &[u8]) -> Result<Vec<u8>, NrError> {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::new(6));
    encoder
        .write_all(source)
        .map_err(|_| NrError::InvalidData(String::from("could not compress payload")))?;
    encoder
        .finish()
        .map_err(|_| NrError::InvalidData(String::from("could not finish payload compression")))
}

fn inflate_bounded(source: &[u8]) -> Result<Zeroizing<Vec<u8>>, NrError> {
    let decoder = DeflateDecoder::new(source);
    let mut output = Zeroizing::new(Vec::new());
    decoder
        .take((MAX_NR_EXPANDED_BYTES as u64).saturating_add(1))
        .read_to_end(&mut output)
        .map_err(|_| NrError::InvalidData(String::from("compressed payload is corrupt")))?;
    if output.len() > MAX_NR_EXPANDED_BYTES {
        return Err(NrError::LimitExceeded(format!(
            "expanded payload exceeds {} bytes",
            MAX_NR_EXPANDED_BYTES
        )));
    }
    Ok(output)
}

fn derive_key(
    password: &str,
    kdf: &NrKdf,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KDF_OUTPUT_BYTES]>, NrError> {
    if kdf.algorithm != KDF_ALGORITHM || kdf.version != KDF_VERSION {
        return Err(NrError::InvalidData(String::from(
            "unsupported key derivation",
        )));
    }
    if !(8 * 1024..=256 * 1024).contains(&kdf.memory_kib)
        || !(1..=10).contains(&kdf.iterations)
        || !(1..=8).contains(&kdf.parallelism)
    {
        return Err(NrError::LimitExceeded(String::from(
            "key derivation parameters are outside the supported range",
        )));
    }
    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(KDF_OUTPUT_BYTES),
    )
    .map_err(|_| NrError::InvalidData(String::from("invalid key derivation parameters")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KDF_OUTPUT_BYTES]);
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|_| NrError::InvalidData(String::from("could not derive encryption key")))?;
    Ok(key)
}

#[cfg(test)]
fn export_with_kdf(
    profiles: &[Profile],
    password: Option<&str>,
    params: (u32, u32, u32),
) -> Result<Vec<u8>, NrError> {
    export_with_note_and_kdf(profiles, password, None, params)
}

fn export_with_note_and_kdf(
    profiles: &[Profile],
    password: Option<&str>,
    note: Option<&str>,
    params: (u32, u32, u32),
) -> Result<Vec<u8>, NrError> {
    if profiles.is_empty() {
        return Err(NrError::InvalidData(String::from(
            "there are no profiles to export",
        )));
    }
    if profiles.len() > MAX_NR_PROFILES {
        return Err(NrError::LimitExceeded(format!(
            "at most {MAX_NR_PROFILES} profiles can be exported"
        )));
    }
    for profile in profiles {
        validate_profile(profile)?;
    }
    let password = password.filter(|value| !value.is_empty());
    if let Some(password) = password
        && password.len() > MAX_NR_PASSWORD_BYTES
    {
        return Err(NrError::LimitExceeded(format!(
            "password is longer than {MAX_NR_PASSWORD_BYTES} bytes"
        )));
    }
    let note = note.map(str::trim).filter(|value| !value.is_empty());
    if let Some(note) = note
        && note.len() > MAX_NR_NOTE_BYTES
    {
        return Err(NrError::LimitExceeded(format!(
            "the archive note is longer than {MAX_NR_NOTE_BYTES} bytes"
        )));
    }

    let payload = NrPayloadRef {
        format: NR_PAYLOAD_FORMAT,
        version: NR_VERSION,
        exported_at: now_unix_seconds(),
        app_version: env!("CARGO_PKG_VERSION"),
        note,
        profiles,
    };
    let encoded = Zeroizing::new(
        serde_json::to_vec(&payload)
            .map_err(|_| NrError::InvalidData(String::from("could not encode profiles")))?,
    );
    if encoded.len() > MAX_NR_EXPANDED_BYTES {
        return Err(NrError::LimitExceeded(format!(
            "uncompressed payload exceeds {MAX_NR_EXPANDED_BYTES} bytes"
        )));
    }
    let compressed = Zeroizing::new(deflate_bounded(&encoded)?);

    let (payload, kdf, cipher) = if let Some(password) = password {
        let mut salt = [0u8; SALT_BYTES];
        let mut nonce = [0u8; NONCE_BYTES];
        let mut random = rand::rngs::OsRng;
        random.fill_bytes(&mut salt);
        random.fill_bytes(&mut nonce);
        let kdf = NrKdf {
            algorithm: String::from(KDF_ALGORITHM),
            version: KDF_VERSION,
            memory_kib: params.0,
            iterations: params.1,
            parallelism: params.2,
            salt: STANDARD.encode(salt),
        };
        let cipher_info = NrCipher {
            algorithm: String::from(CIPHER_ALGORITHM),
            nonce: STANDARD.encode(nonce),
        };
        let envelope = NrEnvelope {
            format: String::from(NR_FORMAT),
            version: NR_VERSION,
            locked: true,
            compression: NrCompression::Deflate,
            payload: String::new(),
            kdf: Some(kdf.clone()),
            cipher: Some(cipher_info.clone()),
        };
        let aad = envelope.associated_data()?;
        let key = derive_key(password, &kdf, &salt)?;
        let cipher = Aes256Gcm::new_from_slice(&key[..])
            .map_err(|_| NrError::InvalidData(String::from("could not initialize cipher")))?;
        let sealed = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: compressed.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| NrError::InvalidData(String::from("could not encrypt profiles")))?;
        (STANDARD.encode(sealed), Some(kdf), Some(cipher_info))
    } else {
        (STANDARD.encode(compressed.as_slice()), None, None)
    };

    let envelope = NrEnvelope {
        format: String::from(NR_FORMAT),
        version: NR_VERSION,
        locked: kdf.is_some(),
        compression: NrCompression::Deflate,
        payload,
        kdf,
        cipher,
    };
    let bytes = serde_json::to_vec(&envelope)
        .map_err(|_| NrError::InvalidData(String::from("could not encode envelope")))?;
    if bytes.len() > MAX_NR_BYTES {
        return Err(NrError::LimitExceeded(format!(
            "file would exceed {MAX_NR_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Export profiles as a portable `.nr` file. A non-empty `password` produces
/// an authenticated, AES-256-GCM encrypted file; `None` or an empty password
/// produces an unlocked file and never emits a fake ciphertext.
pub fn export_profiles(profiles: &[Profile], password: Option<&str>) -> Result<Vec<u8>, NrError> {
    export_profiles_with_note(profiles, password, None)
}

/// Export profiles with an optional, bounded note stored inside the payload
/// (encrypted when a password is supplied).
pub fn export_profiles_with_note(
    profiles: &[Profile],
    password: Option<&str>,
    note: Option<&str>,
) -> Result<Vec<u8>, NrError> {
    export_with_note_and_kdf(
        profiles,
        password,
        note,
        (KDF_MEMORY_KIB, KDF_ITERATIONS, KDF_PARALLELISM),
    )
}

/// Export exactly one profile. Sibling profiles are never consulted.
pub fn export_single_profile(
    profile: &Profile,
    password: Option<&str>,
    note: Option<&str>,
) -> Result<Vec<u8>, NrError> {
    export_profiles_with_note(std::slice::from_ref(profile), password, note)
}

/// Export only profiles whose normalized group matches `group`. An empty
/// selection is rejected rather than silently exporting every other group.
pub fn export_profile_group(
    profiles: &[Profile],
    group: &str,
    password: Option<&str>,
    note: Option<&str>,
) -> Result<Vec<u8>, NrError> {
    let selected: Vec<Profile> = profiles
        .iter()
        .filter(|profile| profile.group_name().eq_ignore_ascii_case(group.trim()))
        .cloned()
        .collect();
    if selected.is_empty() {
        return Err(NrError::InvalidData(String::from(
            "the selected group has no profiles to export",
        )));
    }
    export_profiles_with_note(&selected, password, note)
}

/// Turn a profile/group label into a single portable filename stem.
///
/// Unicode letters (including Arabic) are preserved. Path separators,
/// Windows-reserved punctuation, control characters and device names are
/// neutralized, leading/trailing dots and spaces cannot form traversal names,
/// and the result is capped to 80 characters / 180 UTF-8 bytes plus `.nr`.
pub fn export_file_name(label: &str) -> String {
    let mut cleaned = String::new();
    let mut pending_gap = false;
    let mut last_dash = false;
    for ch in label.chars() {
        if ch == '/' || ch == '\\' || matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
            if !last_dash && !cleaned.is_empty() {
                cleaned.push('-');
                last_dash = true;
            }
            pending_gap = false;
            continue;
        }
        if ch.is_whitespace() || ch == '.' || ch == '-' || ch == '_' {
            pending_gap = true;
            continue;
        }
        if !ch.is_alphanumeric() && ch != '\u{0660}' && !ch.is_control() {
            // Keep harmless non-ASCII marks, replace symbols/control with '-'.
            if !ch.is_alphabetic() {
                if !last_dash && !cleaned.is_empty() {
                    cleaned.push('-');
                    last_dash = true;
                }
                continue;
            }
        }
        if ch.is_control() {
            continue;
        }
        if pending_gap && !cleaned.is_empty() && !last_dash {
            cleaned.push('-');
        }
        cleaned.push(ch);
        pending_gap = false;
        last_dash = false;
    }
    let mut stem: String = cleaned
        .trim_matches(|ch| matches!(ch, '-' | '.' | ' '))
        .chars()
        .take(80)
        .collect();
    // The byte ceiling matters on filesystems that count UTF-8 bytes.
    while stem.len() > 180 {
        stem.pop();
    }
    let base = stem.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || ((base.starts_with("COM") || base.starts_with("LPT"))
            && base.len() == 4
            && base.as_bytes()[3].is_ascii_digit()
            && base.as_bytes()[3] != b'0');
    if reserved {
        stem.insert(0, '_');
    }
    if stem.is_empty() {
        String::from("netrust-export.nr")
    } else {
        format!("{stem}.nr")
    }
}

/// Cheaply recognize a `.nr` envelope by its identifier without decrypting it.
pub fn is_nr_bytes(bytes: &[u8]) -> bool {
    if bytes.len() > MAX_NR_BYTES || bytes.is_empty() {
        return false;
    }
    serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|value| value.get("format")?.as_str().map(str::to_owned))
        .is_some_and(|format| format == NR_FORMAT)
}

/// Decrypt (when needed) and validate a `.nr` file.
///
/// The file is not trusted until the outer and inner versions, KDF bounds,
/// ciphertext tag, decompression ceiling, profile count and fields all pass.
pub fn import_profiles(bytes: &[u8], password: Option<&str>) -> Result<NrImport, NrError> {
    if bytes.is_empty() {
        return Err(NrError::InvalidFormat);
    }
    if bytes.len() > MAX_NR_BYTES {
        return Err(NrError::LimitExceeded(format!(
            "file exceeds {MAX_NR_BYTES} bytes"
        )));
    }
    let envelope: NrEnvelope = serde_json::from_slice(bytes).map_err(|_| NrError::InvalidFormat)?;
    if envelope.format != NR_FORMAT {
        return Err(NrError::InvalidFormat);
    }
    if envelope.version != NR_VERSION {
        return Err(NrError::UnsupportedVersion(envelope.version));
    }

    // Keep the decoded payload in the zeroizing wrapper too: an unlocked file
    // still contains compressed credentials until validation finishes.
    let decoded = Zeroizing::new(
        STANDARD
            .decode(envelope.payload.as_bytes())
            .map_err(|_| NrError::InvalidData(String::from("payload is not valid base64")))?,
    );

    let expanded = if envelope.locked {
        let password = password
            .filter(|value| !value.is_empty())
            .ok_or(NrError::PasswordRequired)?;
        if password.len() > MAX_NR_PASSWORD_BYTES {
            return Err(NrError::LimitExceeded(format!(
                "password is longer than {MAX_NR_PASSWORD_BYTES} bytes"
            )));
        }
        let kdf = envelope
            .kdf
            .as_ref()
            .ok_or_else(|| NrError::InvalidData(String::from("locked file has no KDF header")))?;
        let cipher = envelope.cipher.as_ref().ok_or_else(|| {
            NrError::InvalidData(String::from("locked file has no cipher header"))
        })?;
        if cipher.algorithm != CIPHER_ALGORITHM {
            return Err(NrError::InvalidData(String::from("unsupported cipher")));
        }
        let salt = STANDARD
            .decode(kdf.salt.as_bytes())
            .map_err(|_| NrError::InvalidData(String::from("salt is not valid base64")))?;
        let nonce = STANDARD
            .decode(cipher.nonce.as_bytes())
            .map_err(|_| NrError::InvalidData(String::from("nonce is not valid base64")))?;
        if salt.len() != SALT_BYTES || nonce.len() != NONCE_BYTES {
            return Err(NrError::InvalidData(String::from(
                "invalid salt or nonce length",
            )));
        }
        let aad = envelope.associated_data()?;
        let key = derive_key(password, kdf, &salt)?;
        let aes = Aes256Gcm::new_from_slice(&key[..])
            .map_err(|_| NrError::InvalidData(String::from("could not initialize cipher")))?;
        let plaintext = Zeroizing::new(
            aes.decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &decoded,
                    aad: &aad,
                },
            )
            .map_err(|_| NrError::WrongPasswordOrCorrupt)?,
        );
        inflate_bounded(&plaintext)?
    } else {
        if envelope.kdf.is_some() || envelope.cipher.is_some() {
            return Err(NrError::InvalidData(String::from(
                "unlocked file must not carry encryption headers",
            )));
        }
        if password.is_some_and(|value| !value.is_empty()) {
            return Err(NrError::PasswordNotRequired);
        }
        inflate_bounded(&decoded)?
    };

    let payload: NrPayload = serde_json::from_slice(&expanded)
        .map_err(|_| NrError::InvalidData(String::from("payload JSON is invalid")))?;
    if payload.format != NR_PAYLOAD_FORMAT {
        return Err(NrError::InvalidData(String::from(
            "payload has an unexpected format identifier",
        )));
    }
    if payload.version != NR_VERSION {
        return Err(NrError::UnsupportedVersion(payload.version));
    }
    if payload.profiles.is_empty() {
        return Err(NrError::InvalidData(String::from(
            "file contains no profiles",
        )));
    }
    if payload.profiles.len() > MAX_NR_PROFILES {
        return Err(NrError::LimitExceeded(format!(
            "file contains more than {MAX_NR_PROFILES} profiles"
        )));
    }
    if payload.note.len() > MAX_NR_NOTE_BYTES {
        return Err(NrError::LimitExceeded(format!(
            "the archive note is longer than {MAX_NR_NOTE_BYTES} bytes"
        )));
    }
    for profile in &payload.profiles {
        validate_profile(profile)?;
    }
    Ok(NrImport {
        format_version: envelope.version,
        encrypted: envelope.locked,
        exported_at: payload.exported_at,
        app_version: payload.app_version,
        note: payload.note,
        profiles: payload.profiles,
    })
}

fn validate_profile(profile: &Profile) -> Result<(), NrError> {
    if profile.address.trim().is_empty() || profile.port == 0 {
        return Err(NrError::InvalidData(String::from(
            "a profile has no usable endpoint",
        )));
    }
    let fields: [&str; 17] = [
        &profile.name,
        &profile.address,
        &profile.credential,
        &profile.username,
        &profile.ssh_username,
        &profile.ssh_password,
        &profile.ssh_private_key_path,
        &profile.ssh_key_passphrase,
        &profile.sni,
        &profile.fingerprint,
        &profile.reality_public_key,
        &profile.reality_short_id,
        &profile.reality_spider_x,
        &profile.path,
        &profile.host,
        &profile.alpn,
        &profile.custom_payload,
    ];
    let optional = [
        profile.group.as_deref(),
        profile.country_code.as_deref(),
        profile.xhttp_mode.as_deref(),
        profile.xhttp_extra.as_deref(),
        Some(profile.grpc_authority.as_str()),
        Some(profile.grpc_mode.as_str()),
        Some(profile.flow.as_str()),
    ];
    if fields.iter().any(|field| field.len() > MAX_FIELD_BYTES)
        || optional
            .iter()
            .flatten()
            .any(|field| field.len() > MAX_FIELD_BYTES)
    {
        return Err(NrError::LimitExceeded(format!(
            "a profile field exceeds {MAX_FIELD_BYTES} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Protocol, Security, Transport};

    fn profile() -> Profile {
        let mut profile = Profile::new(7, Protocol::Vless, "edge.example", "secret-id", 443);
        profile.name = String::from("Test edge");
        profile.transport = Transport::Ws;
        profile.security = Security::Tls;
        profile.path = String::from("/ws?ed=2048");
        profile.group = Some(String::from("Travel"));
        profile.credential = String::from("private-test-credential");
        profile
    }

    fn fast_export(profiles: &[Profile], password: Option<&str>) -> Result<Vec<u8>, NrError> {
        export_with_kdf(profiles, password, (8 * 1024, 1, 1))
    }

    #[test]
    fn plaintext_export_round_trips_every_profile_field() {
        let original = profile();
        let bytes = fast_export(std::slice::from_ref(&original), None).expect("export");
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(text.contains(NR_FORMAT));
        assert!(!text.contains("private-test-credential"));
        let imported = import_profiles(&bytes, None).expect("import");
        assert_eq!(imported.format_version, NR_VERSION);
        assert!(!imported.encrypted);
        assert_eq!(imported.profiles, vec![original]);
        assert!(is_nr_bytes(&bytes));
    }

    #[test]
    fn locked_export_authenticates_and_never_stores_plaintext() {
        let original = profile();
        let bytes = fast_export(
            std::slice::from_ref(&original),
            Some("correct horse battery staple"),
        )
        .expect("export");
        let text = String::from_utf8(bytes.clone()).expect("utf8");
        assert!(!text.contains("private-test-credential"));
        assert!(!text.contains("edge.example"));
        assert!(matches!(
            import_profiles(&bytes, None),
            Err(NrError::PasswordRequired)
        ));
        assert!(matches!(
            import_profiles(&bytes, Some("wrong password")),
            Err(NrError::WrongPasswordOrCorrupt)
        ));
        let imported =
            import_profiles(&bytes, Some("correct horse battery staple")).expect("unlock");
        assert!(imported.encrypted);
        assert_eq!(imported.profiles, vec![original]);
    }

    #[test]
    fn tampering_with_header_or_ciphertext_is_rejected() {
        let bytes = fast_export(&[profile()], Some("passphrase")).expect("export");
        let mut envelope: NrEnvelope = serde_json::from_slice(&bytes).expect("envelope");
        envelope.locked = false;
        let downgraded = serde_json::to_vec(&envelope).expect("json");
        assert!(import_profiles(&downgraded, Some("passphrase")).is_err());

        let mut envelope: NrEnvelope = serde_json::from_slice(&bytes).expect("envelope");
        let mut sealed = STANDARD
            .decode(envelope.payload.as_bytes())
            .expect("base64");
        let last = sealed.last_mut().expect("tag byte");
        *last ^= 0x01;
        envelope.payload = STANDARD.encode(sealed);
        let modified = serde_json::to_vec(&envelope).expect("json");
        assert!(matches!(
            import_profiles(&modified, Some("passphrase")),
            Err(NrError::WrongPasswordOrCorrupt)
        ));
    }

    #[test]
    fn outer_and_inner_versions_and_limits_fail_closed() {
        let bytes = fast_export(&[profile()], None).expect("export");
        let mut envelope: NrEnvelope = serde_json::from_slice(&bytes).expect("envelope");
        envelope.version = 99;
        assert!(matches!(
            import_profiles(&serde_json::to_vec(&envelope).unwrap(), None),
            Err(NrError::UnsupportedVersion(99))
        ));
        let mut envelope: NrEnvelope = serde_json::from_slice(&bytes).expect("envelope");
        envelope.kdf = Some(NrKdf {
            algorithm: String::from(KDF_ALGORITHM),
            version: KDF_VERSION,
            memory_kib: KDF_MEMORY_KIB,
            iterations: KDF_ITERATIONS,
            parallelism: KDF_PARALLELISM,
            salt: STANDARD.encode([0u8; SALT_BYTES]),
        });
        assert!(matches!(
            import_profiles(&serde_json::to_vec(&envelope).unwrap(), None),
            Err(NrError::InvalidData(_))
        ));
        assert!(matches!(
            import_profiles(&vec![b' '; MAX_NR_BYTES + 1], None),
            Err(NrError::LimitExceeded(_))
        ));
        assert!(matches!(
            export_with_kdf(&[], None, (8 * 1024, 1, 1)),
            Err(NrError::InvalidData(_))
        ));
    }

    #[test]
    fn compressed_payload_bomb_is_stopped_by_expanded_cap() {
        // A short raw-DEFLATE stream that inflates far past the file ceiling.
        let zeros = Zeroizing::new(vec![0u8; MAX_NR_EXPANDED_BYTES + 1024]);
        let compressed = deflate_bounded(&zeros).expect("bomb fixture");
        assert!(compressed.len() < MAX_NR_BYTES / 8);
        let envelope = NrEnvelope {
            format: String::from(NR_FORMAT),
            version: NR_VERSION,
            locked: false,
            compression: NrCompression::Deflate,
            payload: STANDARD.encode(compressed),
            kdf: None,
            cipher: None,
        };
        let bytes = serde_json::to_vec(&envelope).expect("json");
        assert!(matches!(
            import_profiles(&bytes, None),
            Err(NrError::LimitExceeded(_))
        ));
    }

    #[test]
    fn scoped_single_profile_export_never_leaks_siblings() {
        let mut chosen = profile();
        chosen.id = 41;
        chosen.name = String::from("سيرفر الرياض");
        chosen.allow_insecure = false;
        let mut sibling = profile();
        sibling.id = 42;
        sibling.name = String::from("Sibling");
        sibling.credential = String::from("must-not-leak");
        for locked in [false, true] {
            let password = locked.then_some("scoped-passphrase");
            let bytes =
                export_single_profile(&chosen, password, Some("  سفر  ")).expect("scoped export");
            if locked {
                assert!(matches!(
                    import_profiles(&bytes, None),
                    Err(NrError::PasswordRequired)
                ));
                assert!(matches!(
                    import_profiles(&bytes, Some("wrong")),
                    Err(NrError::WrongPasswordOrCorrupt)
                ));
            }
            let imported = import_profiles(&bytes, password).expect("import scoped");
            assert_eq!(imported.profiles.len(), 1);
            assert_eq!(imported.profiles[0].id, 41);
            assert_eq!(imported.profiles[0].name, "سيرفر الرياض");
            assert!(!imported.profiles[0].allow_insecure);
            assert_eq!(imported.note, "سفر");
            assert!(!String::from_utf8_lossy(&bytes).contains("must-not-leak"));
        }
    }

    #[test]
    fn multi_profile_array_round_trips_plaintext_and_password_protected() {
        let mut alpha = profile();
        alpha.id = 101;
        alpha.name = String::from("Alpha");
        alpha.address = String::from("alpha.example.com");
        let mut beta = profile();
        beta.id = 102;
        beta.name = String::from("Beta");
        beta.address = String::from("beta.example.com");
        let pair = vec![alpha, beta];
        for password in [None, Some("group-passphrase-19")] {
            let bytes = fast_export(&pair, password).expect("multi export");
            let imported = import_profiles(&bytes, password).expect("multi import");
            assert_eq!(imported.profiles, pair);
            assert_eq!(imported.encrypted, password.is_some());
        }
    }

    #[test]
    fn group_export_filters_case_insensitively_and_rejects_empty() {
        let mut one = profile();
        one.id = 1;
        one.name = String::from("One");
        one.group = Some(String::from("فريق العمل"));
        let mut two = profile();
        two.id = 2;
        two.name = String::from("Two");
        two.group = Some(String::from("فريق العمل"));
        let mut other = profile();
        other.id = 3;
        other.name = String::from("Other");
        other.group = Some(String::from("Personal"));
        let all = vec![one.clone(), two.clone(), other];
        let bytes = export_profile_group(&all, "فريق العمل", None, None).expect("group export");
        let imported = import_profiles(&bytes, None).expect("import group");
        let ids: Vec<u64> = imported.profiles.iter().map(|p| p.id).collect();
        assert_eq!(ids, vec![1, 2]);
        assert!(matches!(
            export_profile_group(&all, "Does Not Exist", None, None),
            Err(NrError::InvalidData(_))
        ));
        assert!(matches!(
            export_profile_group(&[], "فريق العمل", None, None),
            Err(NrError::InvalidData(_))
        ));
    }

    #[test]
    fn filename_sanitizer_preserves_unicode_and_blocks_traversal_and_devices() {
        assert_eq!(export_file_name("سيرفر الرياض"), "سيرفر-الرياض.nr");
        for hostile in [
            "../../etc/passwd",
            "..\\..\\Windows\\system32",
            "a<b>c:d\"e|f?g*h",
            " ... ",
        ] {
            let name = export_file_name(hostile);
            assert!(
                !name.contains('/') && !name.contains('\\') && !name.contains(".."),
                "{name}"
            );
            assert!(
                !name.contains(|ch| matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*')),
                "{name}"
            );
            assert!(name.ends_with(".nr"));
        }
        assert_eq!(export_file_name("CON"), "_CON.nr");
        assert_eq!(export_file_name("nul"), "_nul.nr");
        assert_eq!(export_file_name(""), "netrust-export.nr");
        assert!(export_file_name(&"اسم-".repeat(120)).len() <= 183);
    }
}
