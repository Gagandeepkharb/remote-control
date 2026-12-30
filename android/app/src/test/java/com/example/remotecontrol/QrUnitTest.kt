package com.example.remotecontrol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import java.util.Properties

/**
 * JVM tests for the QR pairing text parser and the pure-Kotlin QR decoder.
 * The matrices come from the Python encoder (agent/tools/gen_vectors.py).
 */
class QrUnitTest {
    private val props: Properties = Properties().also { p ->
        val stream = javaClass.classLoader!!.getResourceAsStream("qr_vectors.properties")
        assertNotNull("qr_vectors.properties missing; run agent/tools/gen_vectors.py", stream)
        stream!!.use { p.load(it) }
    }

    private fun matrix(key: String, version: Int): Array<BooleanArray> {
        val text = props.getProperty(key)
        val size = 4 * version + 17
        assertEquals(size * size, text.length)
        return Array(size) { r ->
            BooleanArray(size) { c -> text[r * size + c] == '1' }
        }
    }

    /** Draw a clean module grid on a light background, like a screen shows it. */
    private fun luma(matrix: Array<BooleanArray>, scale: Int, quiet: Int): ByteArray {
        val size = matrix.size
        val dim = (size + 2 * quiet) * scale
        val out = ByteArray(dim * dim) { 255.toByte() }
        for (r in 0 until size) {
            for (c in 0 until size) {
                if (!matrix[r][c]) continue
                for (dy in 0 until scale) {
                    for (dx in 0 until scale) {
                        val y = (r + quiet) * scale + dy
                        val x = (c + quiet) * scale + dx
                        out[y * dim + x] = 0
                    }
                }
            }
        }
        return out
    }

    @Test
    fun parsesPairingPayload() {
        val text = props.getProperty("qr_pairing")
        val p = parseQrPairing(text)
        assertNotNull(p)
        assertEquals("123456", p!!.code)
        assertEquals("0011223344556677", p.hostId)
        assertEquals("192.168.1.20", p.host)
        assertEquals(47800, p.port)
        assertEquals(47822, p.helperPort)
        assertEquals("aabbccddeeff", p.mac)

        val long = parseQrPairing(props.getProperty("qr_long"))
        assertNotNull(long)
        assertEquals(64, long!!.code.length)
        assertEquals(0, long.helperPort)
        assertEquals("", long.mac)
        assertEquals("192.168.100.200", long.host)
    }

    @Test
    fun parsesIpv6PairingPayload() {
        val v6 = "rc1:123456:0011223344556677:[2001:db8::1]:47800:47822:aabbccddeeff"
        val p = parseQrPairing(v6)
        assertNotNull(p)
        assertEquals("2001:db8::1", p!!.host)
        assertEquals(47800, p.port)
        assertEquals(47822, p.helperPort)
        assertEquals("aabbccddeeff", p.mac)
        // Loopback and full form work too.
        val loop = parseQrPairing("rc1:123456:0011223344556677:[::1]:47800:0:")
        assertNotNull(loop)
        assertEquals("::1", loop!!.host)
        // A bad IPv6 host or a missing bracket is rejected.
        assertNull(parseQrPairing("rc1:123456:0011223344556677:[2001:db8:::1]:47800:0:"))
        assertNull(parseQrPairing("rc1:123456:0011223344556677:[2001:db8::1:47800:0:"))
        assertNull(parseQrPairing("rc1:123456:0011223344556677:2001:db8::1:47800:0:"))
    }

    @Test
    fun rejectsBadPairingText() {
        val good = props.getProperty("qr_pairing")
        assertNull(parseQrPairing(""))
        assertNull(parseQrPairing("hello"))
        assertNull(parseQrPairing(good.replace("rc1:", "rc2:")))
        assertNull(parseQrPairing(good.replace(":123456:", ":12345:")))
        assertNull(parseQrPairing(good.replace(":47800:", ":0:")))
        assertNull(parseQrPairing(good.replace(":47822:", ":70000:")))
        assertNull(parseQrPairing("$good:extra"))
        assertNull(parseQrPairing(good.replace("0011223344556677", "00112233445566")))
        assertNull(parseQrPairing(good.replace("aabbccddeeff", "aabbccddee")))
        assertNull(parseQrPairing(good.replace("192.168.1.20", "a b")))
        assertNull(parseQrPairing(good.replace(":123456:", ":12 345:")))
    }

    @Test
    fun decodesPythonMatrices() {
        val shortVersion = props.getProperty("qr_short_version").toInt()
        val shortMatrix = matrix("qr_short_matrix", shortVersion)
        assertEquals(props.getProperty("qr_pairing"), QrDecoder.decodeMatrix(shortMatrix, shortVersion))

        val longVersion = props.getProperty("qr_long_version").toInt()
        val longMatrix = matrix("qr_long_matrix", longVersion)
        assertEquals(props.getProperty("qr_long"), QrDecoder.decodeMatrix(longMatrix, longVersion))

        // The wrong version is rejected.
        assertNull(QrDecoder.decodeMatrix(shortMatrix, longVersion))
    }

    @Test
    fun decodesLumaImageOfPythonMatrix() {
        val version = props.getProperty("qr_short_version").toInt()
        val m = matrix("qr_short_matrix", version)
        val image = luma(m, scale = 8, quiet = 4)
        val dim = (m.size + 8) * 8
        assertEquals(props.getProperty("qr_pairing"), QrDecoder.decodeLuma(image, dim, dim))
        // A blank frame has no QR code.
        assertNull(QrDecoder.decodeLuma(ByteArray(dim * dim) { 255.toByte() }, dim, dim))
    }
}
