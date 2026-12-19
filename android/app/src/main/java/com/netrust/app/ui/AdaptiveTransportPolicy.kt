package com.netrust.app.ui

data class WsFields(val host: String, val path: String)

/**
 * Protocol/transport rules shared by the profile editor and JVM unit tests.
 * Trojan is unusual: TCP always uses its internal TLS adapter, while WS and
 * XHTTP use the shared transport chain and may be plaintext or TLS.
 */
object AdaptiveTransportPolicy {
    fun transportChoices(protocolJson: String): List<String> =
        if (protocolJson == "Trojan") {
            listOf("Tcp", "Ws", "Xhttp")
        } else {
            listOf("Tcp", "Ws", "Grpc", "Http2", "Xhttp")
        }

    fun effectiveTransport(protocolJson: String, selectedTransportJson: String): String =
        if (protocolJson == "Trojan") {
            when (selectedTransportJson) {
                "Ws" -> "Ws"
                "Xhttp" -> "Xhttp"
                else -> "Tcp"
            }
        } else {
            selectedTransportJson
        }

    fun effectiveSecurity(
        protocolJson: String,
        selectedTransportJson: String,
        selectedSecurityJson: String,
    ): String =
        if (protocolJson == "Trojan" &&
            selectedTransportJson != "Ws" && selectedTransportJson != "Xhttp"
        ) {
            "Tls"
        } else {
            selectedSecurityJson
        }

    fun wsFieldsFor(transportJson: String, host: String, path: String): WsFields =
        if (transportJson == "Ws") {
            WsFields(host.trim(), path.trim())
        } else {
            WsFields("", "")
        }

    fun shouldClearWsFields(previousTransportJson: String, nextTransportJson: String): Boolean =
        previousTransportJson == "Ws" && nextTransportJson != "Ws"
}
