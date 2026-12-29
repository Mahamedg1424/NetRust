//! Per-user "launch on system startup" registration for the desktop shell.
//!
//! Linux writes an XDG Autostart entry at
//! `$XDG_CONFIG_HOME/autostart/netrust.desktop` (falling back to
//! `~/.config/autostart/netrust.desktop`). Windows writes the per-user
//! `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `NetRust`.
//! Neither path requires administrator privileges.

#[cfg(any(target_os = "linux", target_os = "windows", test))]
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::path::PathBuf;
use std::time::Duration;

#[cfg(any(target_os = "linux", test))]
const APP_NAME: &str = "NetRust";
#[cfg(any(target_os = "linux", test))]
const DESKTOP_FILE: &str = "netrust.desktop";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(target_os = "windows")]
const WINDOWS_RUN_VALUE: &str = "NetRust";

/// Bounded retry delays after an auto-connect failure at login. The total
/// budget is 19 s, short enough that a network that appears later still gets
/// a connection without a tight retry loop during boot.
const STARTUP_RETRY_DELAYS: [Duration; 5] = [
    Duration::from_secs(1),
    Duration::from_secs(2),
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(8),
];

/// Return the retry delay for a startup auto-connect failure. `attempt` is
/// zero-based; `None` means the bounded retry budget is exhausted.
pub fn startup_retry_delay(attempt: usize) -> Option<Duration> {
    STARTUP_RETRY_DELAYS.get(attempt).copied()
}

/// Number of bounded startup auto-connect retries.
pub fn startup_retry_attempts() -> usize {
    STARTUP_RETRY_DELAYS.len()
}

/// XDG autostart entry path. `xdg_config_home` takes precedence when it is
/// set and non-empty; otherwise the entry lives under `home/.config`.
#[cfg(any(target_os = "linux", test))]
pub fn linux_autostart_path(
    xdg_config_home: Option<&Path>,
    home: Option<&Path>,
) -> Option<PathBuf> {
    let base = xdg_config_home
        .filter(|path| !path.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| {
            home.filter(|path| !path.as_os_str().is_empty())
                .map(|path| path.join(".config"))
        })?;
    Some(base.join("autostart").join(DESKTOP_FILE))
}

/// Quote one `Exec=` argument per the freedesktop Desktop Entry
/// specification: wrap it in double quotes and backslash-escape `"`, `` ` ``,
/// `$`, and `\`.
#[cfg(any(target_os = "linux", test))]
pub fn desktop_exec_quote(argument: &str) -> String {
    let mut quoted = String::with_capacity(argument.len() + 2);
    quoted.push('"');
    for character in argument.chars() {
        match character {
            '"' | '`' | '$' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            '%' => quoted.push_str("%%"),
            _ => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

/// Executable path written into `Exec=`. An AppImage mounts itself under an
/// ephemeral `/tmp/.mount_*` directory, so prefer `$APPIMAGE` when present.
#[cfg(any(target_os = "linux", test))]
pub fn linux_launch_executable(current_exe: &Path, appimage: Option<&str>) -> PathBuf {
    appimage
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| current_exe.to_path_buf())
}

/// Complete XDG desktop entry for NetRust.
#[cfg(any(target_os = "linux", test))]
pub fn linux_desktop_entry(executable: &Path) -> String {
    let exec = desktop_exec_quote(&executable.to_string_lossy());
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Version=1.0\n\
         Name={APP_NAME}\n\
         Comment=Start {APP_NAME} when you sign in\n\
         Exec={exec}\n\
         Terminal=false\n\
         X-GNOME-Autostart-enabled=true\n"
    )
}

/// Write the entry atomically so a crash cannot leave a half-written file.
#[cfg(any(target_os = "linux", test))]
pub fn linux_write_entry(path: &Path, executable: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("Could not create {}: {error}", parent.display()))?;
    }
    let temp = path.with_extension("desktop.tmp");
    std::fs::write(&temp, linux_desktop_entry(executable))
        .map_err(|error| format!("Could not write {}: {error}", temp.display()))?;
    std::fs::rename(&temp, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        format!("Could not install {}: {error}", path.display())
    })
}

/// Remove the entry; an already-missing file counts as success.
#[cfg(any(target_os = "linux", test))]
pub fn linux_remove_entry(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("Could not remove {}: {error}", path.display())),
    }
}

/// Quote the executable path for the Windows `Run` value. The value is
/// always double-quoted; embedded quotes are escaped and trailing backslashes
/// before the closing quote are doubled following the CommandLineToArgvW
/// rules.
#[cfg(any(target_os = "windows", test))]
pub fn windows_run_value(executable: &Path) -> String {
    let text = executable.to_string_lossy();
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('"');
    let mut backslashes = 0usize;
    for character in text.chars() {
        match character {
            '\\' => {
                backslashes += 1;
                quoted.push('\\');
            }
            '"' => {
                for _ in 0..=backslashes {
                    quoted.push('\\');
                }
                backslashes = 0;
                quoted.push('"');
            }
            other => {
                backslashes = 0;
                quoted.push(other);
            }
        }
    }
    for _ in 0..backslashes {
        quoted.push('\\');
    }
    quoted.push('"');
    quoted
}

/// Whether the OS currently has a startup registration for NetRust.
pub fn is_registered() -> Result<bool, String> {
    #[cfg(target_os = "linux")]
    {
        let path = linux_entry_path()?;
        match std::fs::metadata(&path) {
            Ok(metadata) => Ok(metadata.is_file()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(format!("Could not inspect {}: {error}", path.display())),
        }
    }
    #[cfg(target_os = "windows")]
    {
        windows_is_registered()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(String::from(
            "Launch on system startup is only supported on Linux and Windows.",
        ))
    }
}

/// Register or remove the per-user startup entry.
pub fn set_enabled(enabled: bool) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let path = linux_entry_path()?;
        if enabled {
            let executable = linux_launch_path()?;
            linux_write_entry(&path, &executable)
        } else {
            linux_remove_entry(&path)
        }
    }
    #[cfg(target_os = "windows")]
    {
        windows_set_enabled(enabled)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = enabled;
        Err(String::from(
            "Launch on system startup is only supported on Linux and Windows.",
        ))
    }
}

#[cfg(target_os = "linux")]
fn linux_entry_path() -> Result<PathBuf, String> {
    let xdg = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    linux_autostart_path(xdg.as_deref(), home.as_deref()).ok_or_else(|| {
        String::from(
            "Neither XDG_CONFIG_HOME nor HOME is set; cannot locate the autostart directory.",
        )
    })
}

#[cfg(target_os = "linux")]
fn linux_launch_path() -> Result<PathBuf, String> {
    let current = std::env::current_exe()
        .map_err(|error| format!("Could not determine the NetRust executable path: {error}"))?;
    let appimage = std::env::var("APPIMAGE").ok();
    Ok(linux_launch_executable(&current, appimage.as_deref()))
}

#[cfg(target_os = "windows")]
fn windows_reg(args: &[&str]) -> Result<std::process::Output, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("reg.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| format!("Could not run reg.exe: {error}"))
}

#[cfg(target_os = "windows")]
fn windows_is_registered() -> Result<bool, String> {
    let output = windows_reg(&["query", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE])?;
    Ok(output.status.success())
}

#[cfg(target_os = "windows")]
fn windows_set_enabled(enabled: bool) -> Result<(), String> {
    if enabled {
        let executable = std::env::current_exe()
            .map_err(|error| format!("Could not determine the NetRust executable path: {error}"))?;
        let value = windows_run_value(&executable);
        let output = windows_reg(&[
            "add",
            WINDOWS_RUN_KEY,
            "/v",
            WINDOWS_RUN_VALUE,
            "/t",
            "REG_SZ",
            "/d",
            value.as_str(),
            "/f",
        ])?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "Could not update the startup registry value: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    } else {
        let output = windows_reg(&["delete", WINDOWS_RUN_KEY, "/v", WINDOWS_RUN_VALUE, "/f"])?;
        if output.status.success() || !windows_is_registered()? {
            Ok(())
        } else {
            Err(format!(
                "Could not remove the startup registry value: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("netrust-autostart-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temp dir");
        path
    }

    #[test]
    fn xdg_path_prefers_config_home_and_falls_back_to_home() {
        assert_eq!(
            linux_autostart_path(
                Some(Path::new("/tmp/xdg-config")),
                Some(Path::new("/home/example")),
            ),
            Some(PathBuf::from("/tmp/xdg-config/autostart/netrust.desktop"))
        );
        assert_eq!(
            linux_autostart_path(None, Some(Path::new("/home/example"))),
            Some(PathBuf::from(
                "/home/example/.config/autostart/netrust.desktop"
            ))
        );
        assert_eq!(
            linux_autostart_path(Some(Path::new("")), Some(Path::new("/home/example"))),
            Some(PathBuf::from(
                "/home/example/.config/autostart/netrust.desktop"
            ))
        );
        assert_eq!(linux_autostart_path(None, None), None);
    }

    #[test]
    fn desktop_entry_quotes_exec_and_prefers_appimage() {
        assert_eq!(
            desktop_exec_quote("/opt/Net Rust/netrust"),
            "\"/opt/Net Rust/netrust\""
        );
        assert_eq!(
            desktop_exec_quote("/tmp/a\"b$c`d\\e"),
            "\"/tmp/a\\\"b\\$c\\`d\\\\e\""
        );
        assert_eq!(desktop_exec_quote("/tmp/100%/app"), "\"/tmp/100%%/app\"");

        let mounted = Path::new("/tmp/.mount_netrus/netrust");
        let appimage = linux_launch_executable(mounted, Some("/home/example/NetRust.AppImage"));
        assert_eq!(appimage, PathBuf::from("/home/example/NetRust.AppImage"));
        assert_eq!(
            linux_launch_executable(mounted, Some("")),
            mounted.to_path_buf()
        );
        assert_eq!(
            linux_launch_executable(mounted, None),
            mounted.to_path_buf()
        );

        let entry = linux_desktop_entry(&appimage);
        assert!(entry.contains("[Desktop Entry]"));
        assert!(entry.contains("Name=NetRust"));
        assert!(entry.contains("Exec=\"/home/example/NetRust.AppImage\""));
        assert!(entry.contains("Terminal=false"));
        assert!(entry.contains("X-GNOME-Autostart-enabled=true"));
    }

    #[test]
    fn linux_entry_is_written_and_removed_under_a_temp_config_home() {
        let dir = temp_dir("xdg");
        let path = linux_autostart_path(Some(&dir), None).expect("xdg path");
        let executable = Path::new("/opt/Net Rust/netrust");
        linux_write_entry(&path, executable).expect("write entry");
        let written = std::fs::read_to_string(&path).expect("entry exists");
        assert!(written.contains("Exec=\"/opt/Net Rust/netrust\""));
        assert!(!path.with_extension("desktop.tmp").exists());

        linux_remove_entry(&path).expect("remove entry");
        assert!(!path.exists());
        linux_remove_entry(&path).expect("removing a missing entry is idempotent");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_run_value_quotes_spaces_quotes_and_trailing_backslashes() {
        assert_eq!(
            windows_run_value(Path::new(r"C:\Program Files\NetRust\netrust.exe")),
            r#""C:\Program Files\NetRust\netrust.exe""#
        );
        assert_eq!(
            windows_run_value(Path::new(r"C:\NetRust\netrust.exe")),
            r#""C:\NetRust\netrust.exe""#
        );
        assert_eq!(
            windows_run_value(Path::new("C:\\Dir with \"quote\"\\netrust.exe")),
            r#""C:\Dir with \"quote\"\netrust.exe""#
        );
        assert_eq!(windows_run_value(Path::new(r"C:\Dir\")), r#""C:\Dir\\""#);
    }

    #[test]
    fn startup_retry_delay_is_bounded() {
        let total: Duration = (0..).map_while(startup_retry_delay).sum();
        assert!(startup_retry_delay(0).is_some());
        assert_eq!(startup_retry_delay(5), None);
        assert_eq!(total, Duration::from_secs(19));
    }
}
