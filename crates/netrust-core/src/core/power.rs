//! Process-wide power requests for an active tunnel.
//!
//! Windows can put an idle laptop into connected standby while a proxy
//! listener and engine task are still supposed to be running. The desktop
//! shell asks the OS to keep the system awake only while the tunnel is
//! connected, then clears the request on disconnect, failure, or exit. The
//! call is thread-scoped, so every caller must be the same UI/engine thread.

/// Apply or clear the "system required" execution state.
///
/// This is a no-op on non-Windows hosts. The request deliberately does not
/// include `ES_DISPLAY_REQUIRED`: the screen may turn off, but the session
/// must keep running.
pub fn set_system_required(active: bool) {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Power::{
            ES_CONTINUOUS, ES_SYSTEM_REQUIRED, EXECUTION_STATE, SetThreadExecutionState,
        };
        let mut flags: EXECUTION_STATE = ES_CONTINUOUS;
        if active {
            flags |= ES_SYSTEM_REQUIRED;
        }
        // SetThreadExecutionState fails only for invalid flags. The current
        // values are constants, so a failure is not actionable; returning
        // success keeps the caller free of platform-specific error handling.
        unsafe {
            SetThreadExecutionState(flags);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = active;
    }
}
