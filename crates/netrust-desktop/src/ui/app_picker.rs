//! XDG desktop-entry discovery, freedesktop `Exec` parsing, and launch argv
//! construction for the secondary-proxy application picker.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::SecondaryAppEntry;

/// One discovered desktop application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopApp {
    pub desktop_id: String,
    pub name: String,
    pub executable: String,
    pub exec: Vec<String>,
    pub icon: Option<String>,
    pub try_exec: Option<String>,
    #[allow(dead_code)]
    pub working_dir: Option<String>,
    pub terminal: bool,
}

#[derive(Debug, Default)]
struct RawEntry {
    name: Option<String>,
    exec: Option<String>,
    icon: Option<String>,
    try_exec: Option<String>,
    working_dir: Option<String>,
    terminal: bool,
    hidden: bool,
    no_display: bool,
    is_application: bool,
}

/// Parse one `.desktop` file. Returns `None` for non-application, hidden, or
/// malformed entries.
pub fn parse_desktop_entry(desktop_id: &str, contents: &str) -> Option<DesktopApp> {
    let raw = parse_desktop_file(contents)?;
    if !raw.is_application || raw.hidden || raw.no_display {
        return None;
    }
    let name = raw.name?.trim().to_owned();
    if name.is_empty() {
        return None;
    }
    let exec = parse_exec_line(raw.exec.as_deref()?);
    let executable = exec.first()?.clone();
    if executable.trim().is_empty() {
        return None;
    }
    Some(DesktopApp {
        desktop_id: desktop_id.to_owned(),
        name,
        executable,
        exec,
        icon: raw
            .icon
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        try_exec: raw
            .try_exec
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        working_dir: raw
            .working_dir
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty()),
        terminal: raw.terminal,
    })
}

fn parse_desktop_file(contents: &str) -> Option<RawEntry> {
    let mut entry = RawEntry::default();
    let mut in_desktop_entry = false;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_desktop_entry = line == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let value = value.trim();
        match key {
            "Type" => entry.is_application = value == "Application",
            "Name" => entry.name = Some(value.to_owned()),
            "Exec" => entry.exec = Some(value.to_owned()),
            "Icon" => entry.icon = Some(value.to_owned()),
            "TryExec" => entry.try_exec = Some(value.to_owned()),
            "Path" => entry.working_dir = Some(value.to_owned()),
            "Terminal" => entry.terminal = value.eq_ignore_ascii_case("true"),
            "Hidden" => entry.hidden = value.eq_ignore_ascii_case("true"),
            "NoDisplay" => entry.no_display = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    Some(entry)
}

/// XDG application directories in precedence order (user directories first).
pub fn desktop_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = env::var_os("HOME").map(PathBuf::from);
    match env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
        Some(value) => dirs.push(PathBuf::from(value).join("applications")),
        None => {
            if let Some(home) = &home {
                dirs.push(home.join(".local/share/applications"));
            }
        }
    }
    let data_dirs = env::var_os("XDG_DATA_DIRS")
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| String::from("/usr/local/share:/usr/share"));
    for dir in data_dirs.split(':') {
        if !dir.trim().is_empty() {
            dirs.push(PathBuf::from(dir).join("applications"));
        }
    }
    if let Some(home) = &home {
        dirs.push(home.join(".local/share/flatpak/exports/share/applications"));
    }
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
    dirs.push(PathBuf::from("/var/lib/snapd/desktop/applications"));
    dirs
}

/// Scan the XDG application directories. A higher-precedence entry with the
/// same desktop ID masks lower-precedence copies, including hidden ones.
pub fn discover_desktop_apps() -> Vec<DesktopApp> {
    let terminal_program = terminal_emulator();
    discover_in_dirs(&desktop_search_dirs(), terminal_program.as_deref())
}

fn discover_in_dirs(dirs: &[PathBuf], terminal_program: Option<&str>) -> Vec<DesktopApp> {
    let mut seen = std::collections::HashSet::new();
    let mut apps = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("desktop") {
                continue;
            }
            let Some(desktop_id) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if !seen.insert(desktop_id.to_owned()) {
                continue;
            }
            let Ok(contents) = fs::read_to_string(&path) else {
                continue;
            };
            if contents.len() > 256 * 1024 {
                continue;
            }
            let Some(mut app) = parse_desktop_entry(desktop_id, &contents) else {
                continue;
            };
            if let Some(try_exec) = app.try_exec.as_deref()
                && !try_exec_available(try_exec)
            {
                continue;
            }
            if app.terminal {
                let Some(terminal) = terminal_program else {
                    continue;
                };
                app.exec = wrap_terminal_argv(terminal, &app.exec);
                app.executable = app.exec[0].clone();
            }
            apps.push(app);
        }
    }
    apps.sort_by(|left, right| {
        left.name
            .to_lowercase()
            .cmp(&right.name.to_lowercase())
            .then_with(|| left.desktop_id.cmp(&right.desktop_id))
    });
    apps
}

/// Whether a `TryExec` program exists as an absolute/relative path or on PATH.
pub fn try_exec_available(program: &str) -> bool {
    let program = program.trim();
    if program.is_empty() {
        return false;
    }
    if program.contains('/') || program.contains('\\') {
        return Path::new(program).is_file();
    }
    executable_in_path(program)
}

fn executable_in_path(program: &str) -> bool {
    if program.contains('/') || program.contains('\\') {
        return Path::new(program).is_file();
    }
    let Some(path) = env::var_os("PATH") else {
        return false;
    };
    env::split_paths(&path).any(|dir| dir.join(program).is_file())
}

fn terminal_emulator() -> Option<String> {
    if let Some(terminal) = env::var_os("TERMINAL").filter(|value| !value.is_empty()) {
        let terminal = terminal.to_string_lossy().into_owned();
        if executable_in_path(&terminal) {
            return Some(terminal);
        }
    }
    for candidate in [
        "konsole",
        "xterm",
        "gnome-terminal",
        "kgx",
        "alacritty",
        "kitty",
    ] {
        if executable_in_path(candidate) {
            return Some(candidate.to_owned());
        }
    }
    None
}

/// Wrap an argv so `Terminal=true` desktop entries open in a terminal.
pub fn wrap_terminal_argv(terminal: &str, argv: &[String]) -> Vec<String> {
    let mut wrapped = Vec::with_capacity(argv.len() + 2);
    wrapped.push(terminal.to_owned());
    let base = Path::new(terminal)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(terminal);
    match base {
        "gnome-terminal" | "kgx" => wrapped.push(String::from("--")),
        _ => wrapped.push(String::from("-e")),
    }
    wrapped.extend_from_slice(argv);
    wrapped
}

/// Parse a desktop `Exec=` value per the Desktop Entry Specification:
/// double-quoted arguments with `\"`, `` \` ``, `\$`, `\\` escapes, and
/// field-code removal (`%%` becomes `%`).
pub fn parse_exec_line(line: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut in_arg = false;
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            ' ' | '\t' => {
                if in_arg {
                    args.push(std::mem::take(&mut current));
                    in_arg = false;
                }
            }
            '"' => {
                in_arg = true;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => break,
                        '\\' => match chars.next() {
                            Some(escaped @ ('"' | '`' | '$' | '\\')) => current.push(escaped),
                            Some(other) => {
                                current.push('\\');
                                current.push(other);
                            }
                            None => current.push('\\'),
                        },
                        other => current.push(other),
                    }
                }
            }
            '\\' => {
                in_arg = true;
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            _ => {
                in_arg = true;
                current.push(character);
            }
        }
    }
    if in_arg {
        args.push(current);
    }
    args.into_iter()
        .filter_map(|arg| {
            let expanded = expand_field_codes(&arg);
            (!expanded.is_empty()).then_some(expanded)
        })
        .collect()
}

fn expand_field_codes(argument: &str) -> String {
    let mut expanded = String::with_capacity(argument.len());
    let mut chars = argument.chars();
    while let Some(character) = chars.next() {
        if character != '%' {
            expanded.push(character);
            continue;
        }
        match chars.next() {
            Some('%') => expanded.push('%'),
            Some('f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k' | 'd' | 'D' | 'n' | 'N' | 'v' | 'm') => {}
            Some(other) => {
                expanded.push('%');
                expanded.push(other);
            }
            None => expanded.push('%'),
        }
    }
    expanded
}

const CHROMIUM_PREFIXES: &[&str] = &[
    "google-chrome",
    "chromium",
    "brave",
    "msedge",
    "microsoft-edge",
    "vivaldi",
    "opera",
    "electron",
    "code",
    "cursor",
    "discord",
    "slack",
    "notion",
    "chrome",
    "capy",
];

fn basename_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(path)
        .to_ascii_lowercase()
}

fn stem_matches(name: &str) -> bool {
    CHROMIUM_PREFIXES.iter().any(|prefix| {
        name == *prefix
            || name.starts_with(&format!("{prefix}-"))
            || name.starts_with(&format!("{prefix}."))
            || name.starts_with(&format!("{prefix}_"))
    })
}

/// Detect Chromium/Electron browsers and apps by desktop ID or executable
/// basename prefixes, including Flatpak app IDs.
pub fn is_chromium_like(desktop_id: Option<&str>, argv: &[String]) -> bool {
    if let Some(id) = desktop_id {
        let id = id.trim().trim_end_matches(".desktop").to_ascii_lowercase();
        let last = id.rsplit('.').next().unwrap_or(&id);
        if stem_matches(&id)
            || stem_matches(last)
            || id.contains("chromium")
            || id.contains("chrome")
            || id.contains("brave")
            || id.contains("edge")
            || id.contains("vivaldi")
            || id.contains("opera")
            || id.contains("electron")
        {
            return true;
        }
    }
    for token in argv.iter().take(12) {
        if token.starts_with('-') {
            continue;
        }
        let base = basename_lower(token);
        let stem = Path::new(&base)
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or(&base);
        if stem_matches(stem) || stem_matches(&base) {
            return true;
        }
        // `flatpak run <app-id>`: inspect the reverse-DNS app ID token.
        if base.contains('.') {
            let app = base.trim_end_matches(".desktop");
            let last = app.rsplit('.').next().unwrap_or(app);
            if stem_matches(app)
                || stem_matches(last)
                || app.contains("chromium")
                || app.contains("chrome")
                || app.contains("brave")
                || app.contains("edge")
                || app.contains("electron")
            {
                return true;
            }
        }
    }
    false
}

pub fn browser_flags(proxy: &str) -> Vec<String> {
    vec![
        format!("--proxy-server=socks5://{proxy}"),
        String::from("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"),
    ]
}

const FLATPAK_OPTIONS_WITH_VALUES: &[&str] = &[
    "--branch",
    "--arch",
    "--command",
    "--env",
    "--filesystem",
    "--share",
    "--unshare",
    "--socket",
    "--device",
    "--allow",
    "--disallow",
    "--metadata",
    "--runtime",
    "--app",
    "--installation",
    "--own-name",
    "--talk-name",
    "--persist",
];

/// Insert browser flags into an argv. For `flatpak run <app-id>` the flags
/// are placed after the app ID so they reach the browser, not flatpak.
pub fn inject_browser_flags(argv: &mut Vec<String>, flags: &[String]) {
    if let Some(run_index) = argv.iter().position(|token| token == "run") {
        let base = argv
            .first()
            .map(|program| basename_lower(program))
            .unwrap_or_default();
        if base == "flatpak" || base == "flatpak-spawn" {
            let mut index = run_index + 1;
            while index < argv.len() {
                let token = argv[index].clone();
                if token == "--" {
                    index += 1;
                    continue;
                }
                if token.starts_with('-') {
                    let name = token.split('=').next().unwrap_or(&token);
                    index += if !token.contains('=') && FLATPAK_OPTIONS_WITH_VALUES.contains(&name)
                    {
                        2
                    } else {
                        1
                    };
                    continue;
                }
                break;
            }
            let insert_at = if index < argv.len() { index + 1 } else { index };
            for (offset, flag) in flags.iter().enumerate() {
                argv.insert(insert_at + offset, flag.clone());
            }
            return;
        }
    }
    argv.extend(flags.iter().cloned());
}

/// Build the final launch argv for a stored secondary app entry.
pub fn launch_argv_for_entry(entry: &SecondaryAppEntry, proxy: &str) -> Vec<String> {
    let mut argv = match entry.exec.as_ref().filter(|argv| !argv.is_empty()) {
        Some(exec) => exec.clone(),
        None => vec![entry.path.clone()],
    };
    if is_chromium_like(entry.desktop_id.as_deref(), &argv) {
        let flags = browser_flags(proxy);
        inject_browser_flags(&mut argv, &flags);
    }
    argv
}

/// Resolve a PNG icon cheaply: absolute PNG paths and the standard 48x48
/// `hicolor` application directories (user, system, Flatpak, Snap). Missing
/// icons fall back to the picker's monogram so no icon-theme or SVG stack is
/// pulled in.
fn resolve_png_icon(icon: &str) -> Option<PathBuf> {
    let icon = icon.trim();
    if icon.is_empty() {
        return None;
    }
    let path = Path::new(icon);
    if path.is_absolute() {
        let is_png = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("png"));
        return (is_png && path.is_file()).then(|| path.to_path_buf());
    }
    if icon.contains('/') || icon.contains('\\') {
        return None;
    }
    let file_name = if icon.to_ascii_lowercase().ends_with(".png") {
        icon.to_owned()
    } else {
        format!("{icon}.png")
    };
    let mut dirs = Vec::new();
    if let Some(data_home) = env::var_os("XDG_DATA_HOME").filter(|value| !value.is_empty()) {
        dirs.push(PathBuf::from(data_home).join("icons/hicolor/48x48/apps"));
    } else if let Some(home) = env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/icons/hicolor/48x48/apps"));
    }
    if let Some(home) = env::var_os("HOME") {
        dirs.push(
            PathBuf::from(home).join(".local/share/flatpak/exports/share/icons/hicolor/48x48/apps"),
        );
    }
    dirs.push(PathBuf::from("/usr/share/icons/hicolor/48x48/apps"));
    dirs.push(PathBuf::from("/usr/local/share/icons/hicolor/48x48/apps"));
    dirs.push(PathBuf::from(
        "/var/lib/flatpak/exports/share/icons/hicolor/48x48/apps",
    ));
    dirs.push(PathBuf::from(
        "/var/lib/snapd/desktop/icons/hicolor/48x48/apps",
    ));
    dirs.into_iter()
        .map(|dir| dir.join(&file_name))
        .find(|candidate| candidate.is_file())
}

const MAX_CACHED_APP_ICONS: usize = 64;
const APP_ICON_CACHE_ID: &str = "netrust_app_icon_cache";

#[derive(Clone)]
struct AppIconTextureEntry {
    path: String,
    texture: eframe::egui::TextureHandle,
    last_used: u64,
}

#[derive(Clone, Default)]
struct AppIconTextureCache {
    tick: u64,
    entries: Vec<AppIconTextureEntry>,
}

/// Load a desktop entry's PNG icon when one is cheaply resolvable.
pub fn app_icon_texture(
    ctx: &eframe::egui::Context,
    icon: &str,
) -> Option<eframe::egui::TextureHandle> {
    let resolved_id = eframe::egui::Id::unique(format!("netrust_app_icon_path:{icon}"));
    let path = match ctx.data(|data| data.get_temp::<Option<PathBuf>>(resolved_id)) {
        Some(cached) => cached,
        None => {
            let resolved = resolve_png_icon(icon);
            ctx.data_mut(|data| data.insert_temp(resolved_id, resolved.clone()));
            resolved
        }
    }?;
    let cache_key = path.to_string_lossy().into_owned();
    let cache_id = eframe::egui::Id::unique(APP_ICON_CACHE_ID);
    let mut cache = ctx
        .data(|data| data.get_temp::<AppIconTextureCache>(cache_id))
        .unwrap_or_default();
    cache.tick = cache.tick.wrapping_add(1);
    let tick = cache.tick;
    if let Some(entry) = cache
        .entries
        .iter_mut()
        .find(|entry| entry.path == cache_key)
    {
        entry.last_used = tick;
        let texture = entry.texture.clone();
        ctx.data_mut(|data| data.insert_temp(cache_id, cache));
        return Some(texture);
    }
    let bytes = fs::read(&path).ok()?;
    let image = image::load_from_memory(&bytes).ok()?.to_rgba8();
    let size = [image.width() as usize, image.height() as usize];
    let color_image = eframe::egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
    let texture = ctx.load_texture(
        format!("app-icon-{cache_key}"),
        color_image,
        eframe::egui::TextureOptions::LINEAR,
    );
    if cache.entries.len() >= MAX_CACHED_APP_ICONS {
        let oldest = cache
            .entries
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(index, _)| index);
        if let Some(index) = oldest {
            cache.entries.swap_remove(index);
        }
    }
    cache.entries.push(AppIconTextureEntry {
        path: cache_key,
        texture: texture.clone(),
        last_used: tick,
    });
    ctx.data_mut(|data| data.insert_temp(cache_id, cache));
    Some(texture)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| String::from(*item)).collect()
    }

    const FIREFOX: &str = "[Desktop Entry]\nType=Application\nName=Firefox\nExec=/usr/lib/firefox/firefox %U\nIcon=firefox\nTerminal=false\n";

    #[test]
    fn desktop_entry_parser_reads_application_fields() {
        let app = parse_desktop_entry("firefox.desktop", FIREFOX).expect("firefox entry");
        assert_eq!(app.desktop_id, "firefox.desktop");
        assert_eq!(app.name, "Firefox");
        assert_eq!(app.exec, vec![String::from("/usr/lib/firefox/firefox")]);
        assert_eq!(app.executable, "/usr/lib/firefox/firefox");
        assert_eq!(app.icon.as_deref(), Some("firefox"));
        assert!(!app.terminal);
    }

    #[test]
    fn desktop_entry_parser_skips_hidden_non_app_and_no_display_entries() {
        assert!(
            parse_desktop_entry("x.desktop", "[Desktop Entry]\nType=Link\nName=X\nExec=x\n")
                .is_none()
        );
        assert!(
            parse_desktop_entry(
                "x.desktop",
                "[Desktop Entry]\nType=Application\nName=X\nExec=x\nHidden=true\n"
            )
            .is_none()
        );
        assert!(
            parse_desktop_entry(
                "x.desktop",
                "[Desktop Entry]\nType=Application\nName=X\nExec=x\nNoDisplay=true\n"
            )
            .is_none()
        );
        assert!(
            parse_desktop_entry("x.desktop", "[Desktop Entry]\nType=Application\nName=X\n")
                .is_none()
        );
        let actions_only = "[Desktop Entry]\nType=Application\nName=X\nExec=x\n\n[Desktop Action new]\nName=New\nExec=x --new\n";
        let app =
            parse_desktop_entry("x.desktop", actions_only).expect("desktop entry section only");
        assert_eq!(app.exec, vec![String::from("x")]);
    }

    #[test]
    fn desktop_entry_parser_reads_try_exec_terminal_and_path() {
        let entry = "[Desktop Entry]\nType=Application\nName=Terminal Tool\nExec=/usr/bin/tool %F\nTryExec=/usr/bin/tool\nTerminal=true\nPath=/tmp\n";
        let app = parse_desktop_entry("tool.desktop", entry).expect("tool entry");
        assert_eq!(app.try_exec.as_deref(), Some("/usr/bin/tool"));
        assert!(app.terminal);
        assert_eq!(app.working_dir.as_deref(), Some("/tmp"));
    }

    #[test]
    fn exec_parser_handles_quoting_escapes_and_field_codes() {
        assert_eq!(
            parse_exec_line(r#""/opt/My App/app" --name="Hello World" %F"#),
            strings(&["/opt/My App/app", "--name=Hello World"])
        );
        assert_eq!(
            parse_exec_line(r#"sh -c "echo \"hi\" \$HOME \\ done" %u"#),
            strings(&["sh", "-c", r#"echo "hi" $HOME \ done"#])
        );
        assert_eq!(
            parse_exec_line("app %% --file=%f --url=%u %i %c %k %d %D %n %N %v %m"),
            strings(&["app", "%", "--file=", "--url="])
        );
        assert_eq!(
            parse_exec_line("app 100%%done %U"),
            strings(&["app", "100%done"])
        );
    }

    #[test]
    fn chromium_detection_matches_desktop_ids_and_basenames() {
        assert!(is_chromium_like(
            Some("google-chrome.desktop"),
            &[String::from("google-chrome-stable")]
        ));
        assert!(is_chromium_like(
            Some("brave-browser.desktop"),
            &[String::from("/usr/bin/brave-browser")]
        ));
        assert!(is_chromium_like(
            Some("microsoft-edge.desktop"),
            &[String::from("/usr/bin/microsoft-edge-stable")]
        ));
        assert!(is_chromium_like(
            Some("com.google.Chrome.desktop"),
            &[
                String::from("/usr/bin/flatpak"),
                String::from("run"),
                String::from("com.google.Chrome")
            ]
        ));
        assert!(is_chromium_like(
            None,
            &[
                String::from("env"),
                String::from("FOO=1"),
                String::from("/usr/bin/google-chrome-stable")
            ]
        ));
        assert!(!is_chromium_like(
            Some("firefox.desktop"),
            &[String::from("/usr/lib/firefox/firefox")]
        ));
        assert!(!is_chromium_like(
            Some("org.gnome.Nautilus.desktop"),
            &[String::from("nautilus")]
        ));
    }

    #[test]
    fn flatpak_browser_flags_are_placed_after_the_app_id() {
        let mut argv = vec![
            String::from("/usr/bin/flatpak"),
            String::from("run"),
            String::from("--branch=stable"),
            String::from("--arch=x86_64"),
            String::from("--command=chrome"),
            String::from("com.google.Chrome"),
            String::from("--incognito"),
        ];
        let flags = browser_flags("127.0.0.1:10809");
        inject_browser_flags(&mut argv, &flags);
        assert_eq!(
            argv,
            strings(&[
                "/usr/bin/flatpak",
                "run",
                "--branch=stable",
                "--arch=x86_64",
                "--command=chrome",
                "com.google.Chrome",
                "--proxy-server=socks5://127.0.0.1:10809",
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
                "--incognito",
            ])
        );
    }

    #[test]
    fn flatpak_flags_handle_options_with_separate_values() {
        let mut argv = vec![
            String::from("flatpak"),
            String::from("run"),
            String::from("--branch"),
            String::from("stable"),
            String::from("org.chromium.Chromium"),
        ];
        let flags = browser_flags("127.0.0.1:10809");
        inject_browser_flags(&mut argv, &flags);
        assert_eq!(argv[4], "org.chromium.Chromium");
        assert_eq!(argv[5], "--proxy-server=socks5://127.0.0.1:10809");
        assert_eq!(argv.len(), 7);
    }

    #[test]
    fn non_flatpak_browser_flags_are_appended() {
        let mut argv = vec![String::from("/usr/bin/google-chrome-stable")];
        let flags = browser_flags("127.0.0.1:10809");
        inject_browser_flags(&mut argv, &flags);
        assert_eq!(argv.len(), 3);
        assert!(argv[1].starts_with("--proxy-server="));
    }

    #[test]
    fn launch_argv_for_entry_uses_stored_exec_and_injects_flags() {
        let entry = SecondaryAppEntry {
            path: String::from("/usr/bin/google-chrome-stable"),
            name: String::from("Chrome"),
            desktop_id: Some(String::from("google-chrome.desktop")),
            exec: Some(vec![
                String::from("/usr/bin/google-chrome-stable"),
                String::from("%U"),
            ]),
            icon: None,
        };
        let argv = launch_argv_for_entry(&entry, "127.0.0.1:10809");
        assert_eq!(argv[0], "/usr/bin/google-chrome-stable");
        assert!(
            argv.iter()
                .any(|arg| arg == "--proxy-server=socks5://127.0.0.1:10809")
        );

        let plain = SecondaryAppEntry::new("/usr/bin/firefox");
        assert_eq!(
            launch_argv_for_entry(&plain, "127.0.0.1:10809"),
            strings(&["/usr/bin/firefox"])
        );
    }

    #[test]
    fn terminal_wrapping_uses_terminal_specific_argument_form() {
        let argv = vec![String::from("/usr/bin/htop")];
        assert_eq!(
            wrap_terminal_argv("konsole", &argv),
            strings(&["konsole", "-e", "/usr/bin/htop"])
        );
        assert_eq!(
            wrap_terminal_argv("gnome-terminal", &argv),
            strings(&["gnome-terminal", "--", "/usr/bin/htop"])
        );
    }

    #[test]
    fn try_exec_checks_absolute_paths() {
        let current = std::env::current_exe().expect("current exe");
        assert!(try_exec_available(current.to_string_lossy().as_ref()));
        assert!(!try_exec_available("/definitely/missing/netrust-try-exec"));
        assert!(!try_exec_available(""));
    }

    #[test]
    fn png_icon_resolution_accepts_absolute_png_files_only() {
        let base =
            std::env::temp_dir().join(format!("netrust-app-icon-test-{}", std::process::id()));
        fs::create_dir_all(&base).expect("icon fixture dir");
        let png = base.join("icon.png");
        fs::write(&png, b"not decoded here").expect("png fixture");
        let text = png.to_string_lossy().into_owned();
        assert_eq!(resolve_png_icon(&text), Some(png.clone()));
        let svg = base.join("icon.svg");
        fs::write(&svg, b"<svg/>").expect("svg fixture");
        assert_eq!(resolve_png_icon(svg.to_string_lossy().as_ref()), None);
        let missing = format!("netrust-missing-icon-{}", std::process::id());
        assert_eq!(resolve_png_icon(&missing), None);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn app_icon_texture_cache_evicts_least_recently_used() {
        let base =
            std::env::temp_dir().join(format!("netrust-app-icon-evict-{}", std::process::id()));
        fs::create_dir_all(&base).expect("icon cache fixture dir");
        let mut png = Vec::new();
        image::DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
            1,
            1,
            image::Rgba([10u8, 20, 30, 255]),
        ))
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .expect("encode fixture png");
        let mut paths = Vec::new();
        for index in 0..(MAX_CACHED_APP_ICONS + 2) {
            let path = base.join(format!("icon-{index}.png"));
            fs::write(&path, &png).expect("write fixture png");
            paths.push(path.to_string_lossy().into_owned());
        }
        let ctx = eframe::egui::Context::default();
        let input = eframe::egui::RawInput {
            screen_rect: Some(eframe::egui::Rect::from_min_size(
                eframe::egui::Pos2::ZERO,
                eframe::egui::vec2(200.0, 200.0),
            )),
            ..Default::default()
        };
        let mut loaded = 0usize;
        let mut output = ctx.run_ui(input, |ctx| {
            for path in &paths {
                if app_icon_texture(ctx, path).is_some() {
                    loaded += 1;
                }
            }
        });
        output.textures_delta.clear();
        assert_eq!(loaded, paths.len());
        let cache_id = eframe::egui::Id::unique(APP_ICON_CACHE_ID);
        let cache = ctx
            .data(|data| data.get_temp::<AppIconTextureCache>(cache_id))
            .expect("icon texture cache");
        assert_eq!(cache.entries.len(), MAX_CACHED_APP_ICONS);
        assert!(
            cache
                .entries
                .iter()
                .all(|entry| entry.path != paths[0] && entry.path != paths[1])
        );
        assert!(
            cache
                .entries
                .iter()
                .any(|entry| entry.path == paths[paths.len() - 1])
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn discovery_gives_user_directory_precedence_and_hidden_masks_lower_entries() {
        let base =
            std::env::temp_dir().join(format!("netrust-app-picker-test-{}", std::process::id()));
        let user = base.join("user");
        let system = base.join("system");
        fs::create_dir_all(&user).expect("user fixture dir");
        fs::create_dir_all(&system).expect("system fixture dir");
        fs::write(
            system.join("firefox.desktop"),
            "[Desktop Entry]\nType=Application\nName=System Firefox\nExec=/usr/lib/firefox/firefox %U\n",
        )
        .expect("system firefox");
        fs::write(
            user.join("firefox.desktop"),
            "[Desktop Entry]\nType=Application\nName=User Firefox\nExec=/opt/firefox/firefox %U\n",
        )
        .expect("user firefox");
        fs::write(
            system.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden System\nExec=/usr/bin/hidden\n",
        )
        .expect("system hidden");
        fs::write(
            user.join("hidden.desktop"),
            "[Desktop Entry]\nType=Application\nName=Hidden User\nExec=/usr/bin/hidden\nHidden=true\n",
        )
        .expect("user hidden");
        fs::write(
            system.join("only-system.desktop"),
            "[Desktop Entry]\nType=Application\nName=Only System\nExec=/usr/bin/only\n",
        )
        .expect("only system");
        let apps = discover_in_dirs(&[user, system], None);
        assert_eq!(apps.len(), 2);
        let firefox = apps
            .iter()
            .find(|app| app.desktop_id == "firefox.desktop")
            .expect("user firefox wins");
        assert_eq!(firefox.name, "User Firefox");
        assert_eq!(firefox.exec, vec![String::from("/opt/firefox/firefox")]);
        assert!(apps.iter().all(|app| app.desktop_id != "hidden.desktop"));
        assert!(
            apps.iter()
                .any(|app| app.desktop_id == "only-system.desktop")
        );
        let _ = fs::remove_dir_all(&base);
    }
}
