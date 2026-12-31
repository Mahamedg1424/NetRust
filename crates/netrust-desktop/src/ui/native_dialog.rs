//! Native file-dialog helper with a `kdialog` to `zenity` fallback on Linux.
//!
//! Dialogs run on a worker thread with a bounded wait so a stuck dialog
//! cannot leave the secondary-proxy picker spinning forever. Exit code 1 is
//! treated as a clean cancel, zenity's exit code 5 and our own timeout are
//! reported as a timeout, and any other failure surfaces stderr in a toast.

use std::path::PathBuf;

#[cfg(any(target_os = "linux", test))]
use std::io::Read;
#[cfg(any(target_os = "linux", test))]
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(any(target_os = "linux", test))]
use std::thread;
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};

/// Maximum time to wait for a native dialog to return.
#[cfg(any(target_os = "linux", test))]
pub const DIALOG_TIMEOUT: Duration = Duration::from_secs(300);

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
pub struct ProcessOutput {
    pub status: Option<ExitStatus>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// Wait for a child process with a hard deadline, capturing stdout/stderr on
/// reader threads so the child cannot block on a full pipe.
#[cfg(any(target_os = "linux", test))]
pub fn run_with_timeout(mut child: Child, timeout: Duration) -> std::io::Result<ProcessOutput> {
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stdout {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(mut pipe) = stderr {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    timed_out = true;
                    let _ = child.kill();
                    break child.wait().ok();
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(error);
            }
        }
    };
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    Ok(ProcessOutput {
        status,
        stdout,
        stderr,
        timed_out,
    })
}

#[cfg(any(target_os = "linux", test))]
enum DialogAttempt {
    Picked(PathBuf),
    Cancelled,
    TimedOut,
    Failed(String),
    Unavailable,
}

#[cfg(any(target_os = "linux", test))]
fn interpret_dialog_result(
    tool: &str,
    code: Option<i32>,
    stdout: &str,
    stderr: &str,
    timeout_code: Option<i32>,
) -> Result<Option<PathBuf>, DialogFailure> {
    match code {
        Some(0) => {
            let chosen = stdout.trim();
            if chosen.is_empty() {
                Ok(None)
            } else {
                Ok(Some(PathBuf::from(chosen)))
            }
        }
        Some(1) => Ok(None),
        Some(code) if timeout_code == Some(code) => Err(DialogFailure::TimedOut),
        Some(code) => {
            let detail = stderr.trim();
            Err(DialogFailure::Failed(if detail.is_empty() {
                format!("{tool} exited with status {code}")
            } else {
                format!("{tool} failed: {detail}")
            }))
        }
        None => {
            let detail = stderr.trim();
            Err(DialogFailure::Failed(if detail.is_empty() {
                format!("{tool} terminated unexpectedly")
            } else {
                format!("{tool} terminated unexpectedly: {detail}")
            }))
        }
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug)]
enum DialogFailure {
    TimedOut,
    Failed(String),
}

#[cfg(any(target_os = "linux", test))]
fn run_dialog(program: &str, args: &[String]) -> DialogAttempt {
    let child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return DialogAttempt::Unavailable;
        }
        Err(error) => {
            return DialogAttempt::Failed(format!("could not start {program}: {error}"));
        }
    };
    let output = match run_with_timeout(child, DIALOG_TIMEOUT) {
        Ok(output) => output,
        Err(error) => {
            return DialogAttempt::Failed(format!("could not wait for {program}: {error}"));
        }
    };
    if output.timed_out {
        return DialogAttempt::TimedOut;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let code = output.status.and_then(|status| status.code());
    let timeout_code = if program == "zenity" { Some(5) } else { None };
    match interpret_dialog_result(program, code, &stdout, &stderr, timeout_code) {
        Ok(Some(path)) => DialogAttempt::Picked(path),
        Ok(None) => DialogAttempt::Cancelled,
        Err(DialogFailure::TimedOut) => DialogAttempt::TimedOut,
        Err(DialogFailure::Failed(message)) => DialogAttempt::Failed(message),
    }
}

#[cfg(any(target_os = "linux", test))]
fn home_dir_string() -> String {
    std::env::var("HOME")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| String::from("."))
}

#[cfg(any(target_os = "linux", test))]
fn finish_attempts(
    kdialog: DialogAttempt,
    zenity: DialogAttempt,
) -> Result<Option<PathBuf>, String> {
    let mut first_failure: Option<String> = None;
    for attempt in [kdialog, zenity] {
        match attempt {
            DialogAttempt::Picked(path) => return Ok(Some(path)),
            DialogAttempt::Cancelled => return Ok(None),
            DialogAttempt::TimedOut => return Err(String::from("the file dialog timed out")),
            DialogAttempt::Failed(message) => {
                if first_failure.is_none() {
                    first_failure = Some(message);
                }
            }
            DialogAttempt::Unavailable => {}
        }
    }
    if let Some(message) = first_failure {
        return Err(message);
    }
    Err(String::from(
        "no native file dialog is available; install kdialog or zenity, or type the path manually",
    ))
}

#[cfg(any(target_os = "linux", test))]
fn run_dialog_with_fallback(
    kdialog_args: &[String],
    zenity_args: &[String],
) -> Result<Option<PathBuf>, String> {
    match run_dialog("kdialog", kdialog_args) {
        DialogAttempt::Picked(path) => Ok(Some(path)),
        DialogAttempt::Cancelled => Ok(None),
        DialogAttempt::TimedOut => Err(String::from("the file dialog timed out")),
        other @ (DialogAttempt::Failed(_) | DialogAttempt::Unavailable) => {
            let zenity = run_dialog("zenity", zenity_args);
            finish_attempts(other, zenity)
        }
    }
}

/// Open a native file chooser on Linux using kdialog, falling back to zenity.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn open_file_dialog(
    title: &str,
    filter: Option<(&str, &str)>,
) -> Result<Option<PathBuf>, String> {
    #[cfg(target_os = "linux")]
    {
        let start_dir = home_dir_string();
        let mut kdialog_args = vec![
            String::from("--title"),
            title.to_owned(),
            String::from("--getopenfilename"),
            start_dir,
        ];
        if let Some((name, patterns)) = filter {
            kdialog_args.push(format!("{patterns}|{name}"));
        }
        let mut zenity_args = vec![String::from("--file-selection"), format!("--title={title}")];
        if let Some((name, patterns)) = filter {
            zenity_args.push(format!("--file-filter={name} | {patterns}"));
        }
        run_dialog_with_fallback(&kdialog_args, &zenity_args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (title, filter);
        Err(String::from(
            "the native dialog helper is only available on Linux",
        ))
    }
}

/// Save-file chooser on Linux using kdialog, falling back to zenity.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn save_file_dialog(
    title: &str,
    suggested_name: &str,
    filter: Option<(&str, &str)>,
) -> Result<Option<PathBuf>, String> {
    #[cfg(target_os = "linux")]
    {
        let start_dir = home_dir_string();
        let start_path = format!("{start_dir}/{suggested_name}");
        let mut kdialog_args = vec![
            String::from("--title"),
            title.to_owned(),
            String::from("--getsavefilename"),
            start_path.clone(),
        ];
        if let Some((name, patterns)) = filter {
            kdialog_args.push(format!("{patterns}|{name}"));
        }
        let mut zenity_args = vec![
            String::from("--file-selection"),
            String::from("--save"),
            String::from("--confirm-overwrite"),
            format!("--title={title}"),
            format!("--filename={start_path}"),
        ];
        if let Some((name, patterns)) = filter {
            zenity_args.push(format!("--file-filter={name} | {patterns}"));
        }
        run_dialog_with_fallback(&kdialog_args, &zenity_args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (title, suggested_name, filter);
        Err(String::from(
            "the native dialog helper is only available on Linux",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zenity_exit_codes_map_to_pick_cancel_timeout_and_error() {
        assert_eq!(
            interpret_dialog_result("zenity", Some(0), "/tmp/app.desktop\n", "", Some(5))
                .expect("picked"),
            Some(PathBuf::from("/tmp/app.desktop"))
        );
        assert_eq!(
            interpret_dialog_result("zenity", Some(1), "", "", Some(5)).expect("cancel"),
            None
        );
        assert!(matches!(
            interpret_dialog_result("zenity", Some(5), "", "", Some(5)),
            Err(DialogFailure::TimedOut)
        ));
        match interpret_dialog_result("zenity", Some(2), "", "display unavailable", Some(5)) {
            Err(DialogFailure::Failed(message)) => {
                assert!(message.contains("zenity failed: display unavailable"));
            }
            _ => panic!("expected failure"),
        }
    }

    #[test]
    fn kdialog_exit_codes_map_to_pick_cancel_and_error() {
        assert_eq!(
            interpret_dialog_result("kdialog", Some(0), "/home/user/file.nr\n", "", None)
                .expect("picked"),
            Some(PathBuf::from("/home/user/file.nr"))
        );
        assert_eq!(
            interpret_dialog_result("kdialog", Some(1), "", "", None).expect("cancel"),
            None
        );
        assert!(matches!(
            interpret_dialog_result("kdialog", Some(3), "", "", None),
            Err(DialogFailure::Failed(message)) if message.contains("status 3")
        ));
        assert_eq!(
            interpret_dialog_result("kdialog", Some(0), "", "", None).expect("empty"),
            None
        );
    }

    #[test]
    fn empty_pick_and_missing_tool_are_handled_cleanly() {
        assert!(matches!(
            finish_attempts(DialogAttempt::Unavailable, DialogAttempt::Unavailable),
            Err(message) if message.contains("no native file dialog")
        ));
        assert_eq!(
            finish_attempts(DialogAttempt::Unavailable, DialogAttempt::Cancelled)
                .expect("zenity cancel"),
            None
        );
        assert!(matches!(
            finish_attempts(DialogAttempt::TimedOut, DialogAttempt::Unavailable),
            Err(message) if message.contains("timed out")
        ));
        assert_eq!(
            finish_attempts(
                DialogAttempt::Failed(String::from("kdialog failed")),
                DialogAttempt::Picked(PathBuf::from("/tmp/app"))
            )
            .expect("zenity fallback"),
            Some(PathBuf::from("/tmp/app"))
        );
        assert!(matches!(
            finish_attempts(
                DialogAttempt::Failed(String::from("kdialog failed")),
                DialogAttempt::Unavailable
            ),
            Err(message) if message.contains("kdialog failed")
        ));
    }

    #[cfg(unix)]
    #[test]
    fn bounded_wait_times_out_and_captures_output() {
        let quick = Command::new("sh")
            .args(["-c", "printf hello; printf warn >&2"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn quick child");
        let output = run_with_timeout(quick, Duration::from_secs(5)).expect("quick output");
        assert!(!output.timed_out);
        assert_eq!(String::from_utf8_lossy(&output.stdout), "hello");
        assert_eq!(String::from_utf8_lossy(&output.stderr), "warn");

        let slow = Command::new("sh")
            .args(["-c", "sleep 5"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn slow child");
        let output = run_with_timeout(slow, Duration::from_millis(60)).expect("slow output");
        assert!(output.timed_out);
    }
}
