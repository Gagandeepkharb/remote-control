package com.example.remotecontrol

import java.net.Inet6Address
import java.net.InetAddress

/**
 * Pairing data from a scanned QR code. Matches pairing_payload() in
 * agent/remotecontrol/qr.py:
 *
 *   rc1:<code>:<host_id>:<host>:<port>:<helper_port>:<mac>
 *
 * <host> is an IPv4 address, a host name, or an IPv6 address in brackets.
 */
data class QrPairing(
    val code: String,
    val hostId: String,
    val host: String,
    val port: Int,
    val helperPort: Int,
    val mac: String,
)

private val QR_HOST_ID_RE = Regex("^[0-9a-f]{16}$")
private val QR_MAC_RE = Regex("^[0-9a-f]{12}$")
private val QR_HOST_RE = Regex("^[A-Za-z0-9.-]{1,253}$")

/** True for an IPv6 address literal (with or without brackets). */
private fun isIpv6Host(host: String): Boolean {
    val text = host.removePrefix("[").removeSuffix("]")
    if (!text.contains(':')) return false
    return try {
        InetAddress.getByName(text) is Inet6Address
    } catch (_: Exception) {
        false
    }
}

fun parseQrPairing(text: String): QrPairing? {
    val trimmed = text.trim()
    // The host can hold an IPv6 address with colons, so split only the two
    // fields before it, then the three fields after it.
    val head = trimmed.split(":", limit = 4)
    if (head.size != 4 || head[0] != "rc1") return null
    val code = head[1]
    if (code.length !in 6..64 || code.any { it.isWhitespace() }) return null
    val hostId = head[2].lowercase()
    if (!QR_HOST_ID_RE.matches(hostId)) return null
    var rest = head[3]
    val host: String
    if (rest.startsWith("[")) {
        val end = rest.indexOf(']')
        if (end < 0) return null
        val inner = rest.substring(1, end)
        if (!isIpv6Host(inner)) return null
        if (end + 1 >= rest.length || rest[end + 1] != ':') return null
        host = inner
        rest = rest.substring(end + 2)
    } else {
        val idx = rest.indexOf(':')
        if (idx < 0) return null
        host = rest.substring(0, idx)
        if (!QR_HOST_RE.matches(host)) return null
        rest = rest.substring(idx + 1)
    }
    val tail = rest.split(":")
    if (tail.size != 3) return null
    val port = tail[0].toIntOrNull() ?: return null
    if (port !in 1..65535) return null
    val helperPort = tail[1].toIntOrNull() ?: return null
    if (helperPort !in 0..65535) return null
    val mac = tail[2].lowercase()
    if (mac.isNotEmpty() && !QR_MAC_RE.matches(mac)) return null
    return QrPairing(code, hostId, host, port, helperPort, mac)
}
