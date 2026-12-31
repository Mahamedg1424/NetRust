package com.netrust.app.ui

/**
 * Pure row-state policy for live profile switching. Kept free of Android
 * imports so plain JUnit tests cover eligibility, active-row exclusion,
 * in-progress disabling, and free-node save-then-switch ordering.
 */
enum class ProfileSwitchRowState {
    Hidden,
    Enabled,
    DisabledSwitching,
}

fun profileSwitchRowState(
    connected: Boolean,
    active: Boolean,
    switching: Boolean,
): ProfileSwitchRowState = when {
    !connected || active -> ProfileSwitchRowState.Hidden
    switching -> ProfileSwitchRowState.DisabledSwitching
    else -> ProfileSwitchRowState.Enabled
}

fun profileSwitchLabel(switching: Boolean): String =
    if (switching) "Switching..." else "Switch"

data class FreeNodeActionState(
    val showSwitch: Boolean,
    val switchEnabled: Boolean,
    val label: String,
    val connectEnabled: Boolean,
)

data class FreeNodeSwitchPlan(
    val requiresSave: Boolean,
    val canSwitch: Boolean,
    val action: FreeNodeActionState,
)

fun freeNodeActionState(
    connected: Boolean,
    active: Boolean,
    activeNode: Boolean,
    switching: Boolean,
): FreeNodeActionState = when {
    !connected -> FreeNodeActionState(
        showSwitch = false,
        switchEnabled = false,
        label = "Connect",
        connectEnabled = !active,
    )
    activeNode -> FreeNodeActionState(
        showSwitch = false,
        switchEnabled = false,
        label = "Connected",
        connectEnabled = false,
    )
    switching -> FreeNodeActionState(
        showSwitch = true,
        switchEnabled = false,
        label = "Switching...",
        connectEnabled = false,
    )
    else -> FreeNodeActionState(
        showSwitch = true,
        switchEnabled = true,
        label = "Switch",
        connectEnabled = false,
    )
}

/** Save the node first when it has no persisted profile id yet. */
fun planFreeNodeSwitch(
    savedProfileId: Long?,
    connected: Boolean,
    active: Boolean,
    activeNode: Boolean,
    switching: Boolean,
): FreeNodeSwitchPlan = FreeNodeSwitchPlan(
    requiresSave = savedProfileId == null || savedProfileId <= 0L,
    canSwitch = connected && !activeNode && !switching,
    action = freeNodeActionState(connected, active, activeNode, switching),
)
