//! Persistent crash forensics for a release GUI binary.
//!
//! Windows release builds have no console, so a panic or an `eframe` startup
//! failure leaves the user with a window that simply disappears. The hook
//! appends one sanitized line per panic to `crash.log` in the config
//! directory. The active file is capped at 256 KiB and one previous file is
//! retained, so a panic loop cannot fill the disk.
//!
//! Never write a raw panic payload: it can contain a proxy URI, UUID, key, or
//! password copied from a profile. Every entry passes through [`redact`].

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const CRASH_LOG_FILE: &str = "crash.log";
const CRASH_LOG_PREVIOUS: &str = "crash.log.1";
const MAX_CRASH_LOG_BYTES: u64 = 256 * 1024;
const MAX_REDACTED_CHARS: usize = 512;

/// Install the process-wide panic hook. Call once before any thread starts.
pub fn install_panic_hook() {
    // The default hook prints an unredacted payload, so replace it instead of
    // chaining to it. The eprintln below is the terminal equivalent.
    let _ = std::panic::take_hook();
    std::panic::set_hook(Box::new(|info| {
        let thread = std::thread::current();
        let thread_name = thread.name().unwrap_or("unnamed");
        let message = if let Some(value) = info.payload().downcast_ref::<&str>() {
            *value
        } else if let Some(value) = info.payload().downcast_ref::<String>() {
            value.as_str()
        } else {
            "non-string panic payload"
        };
        let location = info
            .location()
            .map(|location| {
                format!(
                    "{}:{}:{}",
                    location.file(),
                    location.line(),
                    location.column()
                )
            })
            .unwrap_or_else(|| String::from("unknown location"));
        let redacted = redact(message);
        let entry = format!(
            "[{}] netrust {} thread={} panic at {}: {}\n",
            utc_timestamp(),
            env!("CARGO_PKG_VERSION"),
            redact(thread_name),
            location,
            redacted,
        );
        eprintln!(
            "netrust: fatal panic on {}: {redacted}",
            redact(thread_name)
        );
        append_entry(&entry);
    }));
}

/// Log a fatal startup/runtime error that is not a panic.
pub fn record_fatal(context: &str, message: impl std::fmt::Display) {
    let context = redact(context);
    let message = redact(&message.to_string());
    let entry = format!(
        "[{}] netrust {} fatal {}: {}\n",
        utc_timestamp(),
        env!("CARGO_PKG_VERSION"),
        context,
        message,
    );
    eprintln!("netrust: {context}: {message}");
    append_entry(&entry);
}

fn append_entry(entry: &str) {
    let Ok(directory) = crate::storage::config_dir() else {
        return;
    };
    let _ = fs::create_dir_all(&directory);
    let path = directory.join(CRASH_LOG_FILE);
    rotate_if_needed(&directory, &path, entry.len() as u64);
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(entry.as_bytes());
        let _ = file.flush();
    }
}

fn rotate_if_needed(directory: &Path, path: &Path, incoming: u64) {
    let length = fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    if length.saturating_add(incoming) <= MAX_CRASH_LOG_BYTES {
        return;
    }
    let previous = directory.join(CRASH_LOG_PREVIOUS);
    let _ = fs::remove_file(&previous);
    if fs::rename(path, &previous).is_err() {
        // A virus scanner or a locked file can block the rename. Keep the
        // active log bounded even when rotation is impossible.
        if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(path) {
            let _ = file.set_len(0);
        }
    }
}

/// Remove URI credentials, UUIDs, and likely secrets from one message.
pub(crate) fn redact(message: &str) -> String {
    let cleaned: String = message
        .chars()
        .take(MAX_REDACTED_CHARS)
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let mut output = String::with_capacity(cleaned.len());
    for token in cleaned.split_whitespace() {
        if !output.is_empty() {
            output.push(' ');
        }
        output.push_str(if is_sensitive(token) {
            "[redacted]"
        } else {
            token
        });
    }
    output
}

fn is_sensitive(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower.contains("://")
        || lower.contains("password")
        || lower.contains("passwd")
        || lower.contains("passphrase")
        || lower.contains("secret")
        || lower.contains("token")
        || lower.contains("credential")
        || lower.contains("uuid")
        || lower.contains("private_key")
        || lower.contains("private-key")
        || lower.contains("auth_key")
        || lower.contains("auth-key")
        || lower.contains("api_key")
        || lower.contains("apikey")
        || lower.contains("authorization:")
        || lower.contains("bearer")
    {
        return true;
    }
    if has_uuid_shape(token) {
        return true;
    }
    if token.contains('@') && token.contains(':') {
        return true;
    }
    // A single opaque blob is more likely a key than prose. URLs were handled
    // above; this catches base64/hex credentials without hiding file paths.
    token.len() > 96
}

fn has_uuid_shape(token: &str) -> bool {
    let trimmed =
        token.trim_matches(|character: char| !character.is_ascii_hexdigit() && character != '-');
    let parts: Vec<&str> = trimmed.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(parts.iter())
            .all(|(length, part)| {
                *length == part.len() && part.chars().all(|c| c.is_ascii_hexdigit())
            })
}

pub(crate) fn utc_timestamp() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let day_seconds = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        day_seconds / 3_600,
        (day_seconds % 3_600) / 60,
        day_seconds % 60
    )
}

/// Convert days since the Unix epoch to a civil date (Howard Hinnant's
/// `civil_from_days`, valid for every positive date this application can see).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_uris_uuids_and_secrets() {
        let redacted = redact(
            "failed vless://uuid@example.com:443 password=hunter2 \
             00000000-0000-4000-8000-00000000000a",
        );
        assert!(!redacted.contains("example.com"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("00000000-0000-4000"));
        assert_eq!(redacted.matches("[redacted]").count(), 3);
    }

    #[test]
    fn redacts_credential_uuid_and_key_assignments() {
        let redacted = redact(
            "credential=opaque uuid=00000000-0000-4000-8000-00000000000a \
             private_key=abc auth_key=def passphrase=ghi",
        );
        assert!(!redacted.contains("opaque"));
        assert!(!redacted.contains("00000000-0000-4000"));
        assert!(!redacted.contains("abc"));
        assert!(!redacted.contains("def"));
        assert!(!redacted.contains("ghi"));
        assert_eq!(redacted.matches("[redacted]").count(), 5);
    }

    #[test]
    fn keeps_ordinary_panic_text_readable() {
        assert_eq!(
            redact("called `Option::unwrap()` on a `None` value"),
            "called `Option::unwrap()` on a `None` value"
        );
    }

    #[test]
    fn formats_known_epoch_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_000), (2024, 10, 4));
    }
}
