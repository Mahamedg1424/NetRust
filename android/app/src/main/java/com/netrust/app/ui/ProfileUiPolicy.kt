package com.netrust.app.ui

/** Server-card action model shared by the UI and plain JUnit tests. */
enum class ProfileCardAction(val label: String, val isDestructive: Boolean = false) {
    Ping("Ping"),
    ShowQr("Show QR"),
    ExportNr("Export .nr"),
    Edit("Edit"),
    Delete("Delete", isDestructive = true),
}

fun profileQuickActions(): List<ProfileCardAction> = listOf(ProfileCardAction.Ping)

fun profileOverflowActions(): List<ProfileCardAction> = listOf(
    ProfileCardAction.ShowQr,
    ProfileCardAction.ExportNr,
    ProfileCardAction.Edit,
    ProfileCardAction.Delete,
)

fun profileCardActions(): List<ProfileCardAction> = profileQuickActions() + profileOverflowActions()

/** Header `⋮` overflow entries. */
enum class ProfileHeaderAction(val label: String) {
    CreateProfile("Create profile"),
    NewGroup("New group"),
    ImportNr("Import .nr"),
    ExportNr("Export .nr"),
    ExportGroupNr("Export Group .nr"),
}

fun profileHeaderActions(): List<ProfileHeaderAction> = listOf(
    ProfileHeaderAction.CreateProfile,
    ProfileHeaderAction.NewGroup,
    ProfileHeaderAction.ImportNr,
    ProfileHeaderAction.ExportNr,
    ProfileHeaderAction.ExportGroupNr,
)

/** Four rows rendered inside the Import ModalBottomSheet. */
enum class ImportSheetMethod(val label: String) {
    PasteBatch("Paste link / batch"),
    ScanQr("Scan QR code"),
    QrImage("Import QR image"),
    ImportNr("Import .nr archive"),
}

fun importSheetMethods(): List<ImportSheetMethod> = ImportSheetMethod.entries

const val PROFILE_IMPORT_CAPTION: String =
    "Supported: vless:// vmess:// trojan:// ss:// socks5://"

/** Compact `Default ▾` label with a literal caret, never a download arrow. */
fun groupChipLabel(group: String): String {
    val cleaned = group.trim().replace(Regex("\\s+"), " ").ifBlank { "Default" }.take(24)
    return "$cleaned ▾"
}

fun serverCountLabel(count: Int): String =
    "$count ${if (count == 1) "server" else "servers"}"

fun profileProtocolPill(raw: String): String = when (raw.trim().lowercase()) {
    "vless" -> "VLESS"
    "vmess" -> "VMess"
    "trojan" -> "Trojan"
    "shadowsocks" -> "Shadowsocks"
    "ssh" -> "SSH"
    "socks5" -> "SOCKS5"
    "http" -> "HTTP"
    else -> raw.trim().take(12).ifBlank { "VLESS" }
}

fun profileTransportPill(raw: String): String = when (raw.trim()) {
    "", "Tcp" -> "TCP"
    "Ws" -> "WS"
    "Grpc" -> "gRPC"
    "Http2" -> "HTTP/2"
    "Xhttp" -> "XHTTP"
    else -> raw.trim().take(10).uppercase()
}

fun profileSecurityPill(raw: String): String? = when (raw.trim().lowercase()) {
    "", "none" -> null
    "tls" -> "TLS"
    "reality" -> "REALITY"
    else -> raw.trim().take(12).uppercase()
}

/** Safe `host:port` display text; strips credentials/paths/control characters. */
fun sanitizeProfileEndpoint(rawAddress: String, port: Int): String {
    val host = rawAddress
        .filter { it.code in 33..126 }
        .substringAfterLast('@')
        .substringBefore('/')
        .substringBefore('?')
        .substringBefore('#')
        .trim()
        .take(120)
    if (host.isEmpty()) return ""
    if (port !in 1..65535) return host
    return if (host.contains(':') && !host.startsWith('[')) "[$host]:$port" else "$host:$port"
}

fun profileLatencyLabel(latencyMs: Int?): String =
    latencyMs?.let { "$it ms" } ?: "—"
