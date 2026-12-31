//! Structured lifecycle reasons shared by the engine supervisor and embedders.
//!
//! The same labels are written by the Android persistent lifecycle ring. Keep
//! them stable: diagnostics compare these strings across releases and process
//! restarts. A reason describes *why* a transition happened; it must never
//! contain a credential, profile URI, or UUID.

/// Why a tunnel, route, or diagnostic lifecycle transition occurred.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LifecycleReason {
    /// An explicit user/service start request.
    UserStart,
    /// An explicit user/service stop request.
    UserStop,
    /// A start request matched the live canonical tunnel configuration.
    DuplicateStartIgnored,
    /// A canonical profile, routing, or settings input changed.
    ConfigChanged,
    /// Android redelivered a sticky START with no action/configuration.
    IntentNullStickyRestart,
    /// The active physical network identity changed.
    NetworkHandleChanged,
    /// A network callback did not change the physical identity.
    NetworkCallbackIgnored,
    /// An active health probe confirmed a real upstream stall.
    WatchdogStallConfirmed,
    /// The upstream transport failed and recovery was required.
    UpstreamError,
    /// A large route-health tick gap was treated as a wake/Doze grace period.
    WakeClockJumpIgnored,
    /// The upstream route was rebuilt and is connected again.
    UpstreamReconnected,
    /// A live profile switch started while the tunnel stayed connected.
    ProfileSwitching,
    /// A live profile switch completed; new flows use the replacement.
    ProfileSwitched,
    /// A live profile switch failed its bounded preflight; the old upstream stayed live.
    ProfileSwitchFailed,
    /// The physical network was lost and stayed lost past the settle window.
    NetworkLost,
    /// The 60-second maintenance path reported a recoverable error.
    MaintenanceError,
    /// The Android service was destroyed by the system/user.
    ServiceOnDestroy,
    /// Android reported task removal without stopping the tunnel.
    TaskRemoved,
    /// A fatal process/service error caused teardown.
    FatalCrash,
    /// The embedding host is shutting down or dropping the engine handle.
    EngineShutdown,
    /// Android recorded process startup.
    ProcessStart,
    /// Android appended historical process-exit information.
    ProcessExitInfo,
    /// Android created the foreground service.
    ServiceCreate,
    /// Android recorded a UI attach/resume observation.
    UiAttached,
    /// Android recorded a UI detach/stop observation.
    UiDetached,
    /// A LAN listener setting changed.
    LanSettingsChanged,
    /// Android revoked the VPN because another VPN app replaced it.
    VpnRevoked,
    /// The service received an action it does not own.
    ServiceActionIgnored,
    /// The canonical tunnel hash could not be computed; the live session was kept.
    ConfigHashFailed,
}

impl LifecycleReason {
    /// Stable diagnostic label written to logs and the Android lifecycle ring.
    pub const fn label(self) -> &'static str {
        match self {
            Self::UserStart => "UserStart",
            Self::UserStop => "UserStop",
            Self::DuplicateStartIgnored => "DuplicateStartIgnored",
            Self::ConfigChanged => "ConfigChanged",
            Self::IntentNullStickyRestart => "IntentNullStickyRestart",
            Self::NetworkHandleChanged => "NetworkHandleChanged",
            Self::NetworkCallbackIgnored => "NetworkCallbackIgnored",
            Self::WatchdogStallConfirmed => "WatchdogStallConfirmed",
            Self::UpstreamError => "UpstreamError",
            Self::WakeClockJumpIgnored => "WakeClockJumpIgnored",
            Self::UpstreamReconnected => "UpstreamReconnected",
            Self::ProfileSwitching => "ProfileSwitching",
            Self::ProfileSwitched => "ProfileSwitched",
            Self::ProfileSwitchFailed => "ProfileSwitchFailed",
            Self::NetworkLost => "NetworkLost",
            Self::MaintenanceError => "MaintenanceError",
            Self::ServiceOnDestroy => "ServiceOnDestroy",
            Self::TaskRemoved => "TaskRemoved",
            Self::FatalCrash => "FatalCrash",
            Self::EngineShutdown => "EngineShutdown",
            Self::ProcessStart => "ProcessStart",
            Self::ProcessExitInfo => "ProcessExitInfo",
            Self::ServiceCreate => "ServiceCreate",
            Self::UiAttached => "UiAttached",
            Self::UiDetached => "UiDetached",
            Self::LanSettingsChanged => "LanSettingsChanged",
            Self::VpnRevoked => "VpnRevoked",
            Self::ServiceActionIgnored => "ServiceActionIgnored",
            Self::ConfigHashFailed => "ConfigHashFailed",
        }
    }

    /// Parse a stable label supplied by a host. Unknown labels are rejected so
    /// a typo cannot silently turn into an innocent-looking lifecycle reason.
    pub fn from_label(value: &str) -> Option<Self> {
        let label = value.trim();
        [
            Self::UserStart,
            Self::UserStop,
            Self::DuplicateStartIgnored,
            Self::ConfigChanged,
            Self::IntentNullStickyRestart,
            Self::NetworkHandleChanged,
            Self::NetworkCallbackIgnored,
            Self::WatchdogStallConfirmed,
            Self::UpstreamError,
            Self::WakeClockJumpIgnored,
            Self::UpstreamReconnected,
            Self::ProfileSwitching,
            Self::ProfileSwitched,
            Self::ProfileSwitchFailed,
            Self::NetworkLost,
            Self::MaintenanceError,
            Self::ServiceOnDestroy,
            Self::TaskRemoved,
            Self::FatalCrash,
            Self::EngineShutdown,
            Self::ProcessStart,
            Self::ProcessExitInfo,
            Self::ServiceCreate,
            Self::UiAttached,
            Self::UiDetached,
            Self::LanSettingsChanged,
            Self::VpnRevoked,
            Self::ServiceActionIgnored,
            Self::ConfigHashFailed,
        ]
        .into_iter()
        .find(|reason| reason.label() == label)
    }
}

#[cfg(test)]
mod tests {
    use super::LifecycleReason;

    #[test]
    fn lifecycle_labels_are_stable_and_nonempty() {
        for reason in [
            LifecycleReason::UserStart,
            LifecycleReason::DuplicateStartIgnored,
            LifecycleReason::NetworkHandleChanged,
            LifecycleReason::NetworkCallbackIgnored,
            LifecycleReason::WatchdogStallConfirmed,
            LifecycleReason::WakeClockJumpIgnored,
            LifecycleReason::ServiceOnDestroy,
            LifecycleReason::TaskRemoved,
            LifecycleReason::ProcessExitInfo,
        ] {
            assert!(!reason.label().is_empty());
        }
        assert_eq!(
            LifecycleReason::WatchdogStallConfirmed.label(),
            "WatchdogStallConfirmed"
        );
        assert_eq!(
            LifecycleReason::NetworkCallbackIgnored.label(),
            "NetworkCallbackIgnored"
        );
    }
}
