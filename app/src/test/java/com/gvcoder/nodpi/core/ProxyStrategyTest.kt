package com.gvcoder.nodpi.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class ProxyStrategyTest {

    @Test
    fun factoryCreatesBothStrategies() {
        val config = ProxyConfig()
        assertEquals(ProxyProtocol.HTTP, ProxyStrategyFactory.create(ProxyProtocol.HTTP, config).protocol)
        assertEquals(ProxyProtocol.SOCKS5, ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, config).protocol)
    }

    @Test
    fun socksConnectWithoutAuthWhenAuthIsDisabled() {
        val config = ProxyConfig()
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, config)
        val input = greeting(0) + socksRequest("example.com", 443)
        val output = ByteArrayOutputStream()
        val io = ProxyClientIo(ByteArrayInputStream(input), output) {}

        val request = strategy.accept(io)
        assertEquals("example.com", request.host)
        assertEquals(443, request.port)
        assertEquals("SOCKS5", request.method)
        assertEquals(ProxyMode.TUNNEL, request.mode)
        assertEquals(input.size, request.handshakeBytes)
        assertArrayEquals(byteArrayOf(5, 0), output.toByteArray())

        strategy.onConnected(io, request)
        assertArrayEquals(byteArrayOf(5, 0) + successReply(), output.toByteArray())
    }

    @Test
    fun socksUsesSameCredentialsWhenAuthIsEnabled() {
        val config = ProxyConfig(username = "user", password = "secret")
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, config)
        val input = greeting(0, 2) + credentials("user", "secret") + socksRequest("example.com", 80)
        val output = ByteArrayOutputStream()

        val request = strategy.accept(ProxyClientIo(ByteArrayInputStream(input), output) {})

        assertEquals("example.com", request.host)
        assertArrayEquals(byteArrayOf(5, 2, 1, 0), output.toByteArray())
    }

    @Test
    fun socksRejectsNoAuthWhenAuthIsEnabled() {
        val config = ProxyConfig(username = "user", password = "secret")
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, config)
        val output = ByteArrayOutputStream()

        assertThrows(ProxyRejected::class.java) {
            strategy.accept(ProxyClientIo(ByteArrayInputStream(greeting(0)), output) {})
        }
        assertArrayEquals(byteArrayOf(5, 0xFF.toByte()), output.toByteArray())
    }

    @Test
    fun socksRejectsWrongPasswordAndAcceptsEmptyPassword() {
        val config = ProxyConfig(username = "user", password = "secret")
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, config)
        val wrongOutput = ByteArrayOutputStream()
        assertThrows(ProxyRejected::class.java) {
            strategy.accept(
                ProxyClientIo(
                    ByteArrayInputStream(greeting(2) + credentials("user", "wrong")),
                    wrongOutput,
                ) {},
            )
        }
        assertArrayEquals(byteArrayOf(5, 2, 1, 1), wrongOutput.toByteArray())

        val emptyPasswordConfig = ProxyConfig(username = "user", password = "")
        val emptyStrategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, emptyPasswordConfig)
        val request = emptyStrategy.accept(
            ProxyClientIo(
                ByteArrayInputStream(greeting(0, 2) + credentials("user", "") + socksRequest("example.com", 80)),
                ByteArrayOutputStream(),
            ) {},
        )
        assertEquals("example.com", request.host)
    }

    @Test
    fun socksParsesIpv4AndIpv6Targets() {
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, ProxyConfig())

        val ipv4 = strategy.accept(
            ProxyClientIo(
                ByteArrayInputStream(greeting(0) + ipRequest(byteArrayOf(127, 0, 0, 1), 8080)),
                ByteArrayOutputStream(),
            ) {},
        )
        assertEquals("127.0.0.1", ipv4.host)
        assertEquals(8080, ipv4.port)

        val ipv6Bytes = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)
        val ipv6 = strategy.accept(
            ProxyClientIo(
                ByteArrayInputStream(greeting(0) + ipRequest(ipv6Bytes, 8443, addressType = 4)),
                ByteArrayOutputStream(),
            ) {},
        )
        assertEquals("0:0:0:0:0:0:0:1", ipv6.host)
        assertEquals(8443, ipv6.port)
    }

    @Test
    fun socksRejectsUnsupportedCommandAndAddressType() {
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, ProxyConfig())

        val commandOutput = ByteArrayOutputStream()
        assertThrows(ProxyRejected::class.java) {
            strategy.accept(
                ProxyClientIo(
                    ByteArrayInputStream(greeting(0) + byteArrayOf(5, 2, 0, 1)),
                    commandOutput,
                ) {},
            )
        }
        assertArrayEquals(byteArrayOf(5, 0, 5, 7, 0, 1, 0, 0, 0, 0, 0, 0), commandOutput.toByteArray())

        val addressOutput = ByteArrayOutputStream()
        assertThrows(ProxyRejected::class.java) {
            strategy.accept(
                ProxyClientIo(
                    ByteArrayInputStream(greeting(0) + byteArrayOf(5, 1, 0, 9)),
                    addressOutput,
                ) {},
            )
        }
        assertArrayEquals(byteArrayOf(5, 0, 5, 8, 0, 1, 0, 0, 0, 0, 0, 0), addressOutput.toByteArray())
    }

    @Test
    fun socksRejectsTruncatedHandshake() {
        val strategy = ProxyStrategyFactory.create(ProxyProtocol.SOCKS5, ProxyConfig())
        val rejected = assertThrows(ProxyRejected::class.java) {
            strategy.accept(
                ProxyClientIo(ByteArrayInputStream(greeting(0) + byteArrayOf(5, 1, 0, 3, 4, 'a'.code.toByte())), ByteArrayOutputStream()) {},
            )
        }
        assertTrue(rejected.handshakeBytes > 0)
    }

    @Test
    fun startsBothListenersOnLanHostAndSharesStats() {
        val httpPort = freePort()
        var socksPort = freePort()
        while (socksPort == httpPort) socksPort = freePort()
        assertNotEquals(httpPort, socksPort)

        val config = ProxyConfig(host = "0.0.0.0", port = httpPort, socksPort = socksPort, disorder = false)
        val stats = ProxyStats()
        val blacklist = DomainBlacklist(emptyList(), DomainMatching.STRICT)
        val proxy = ProxyServer(config, blacklist, stats, ProxyLog())
        val httpTarget = ResponseServer()
        val echoTarget = EchoServer()
        try {
            proxy.start()

            val response = Socket("127.0.0.1", httpPort).use { socket ->
                socket.soTimeout = 3000
                val request = "GET http://127.0.0.1:${httpTarget.port}/ HTTP/1.1\r\n" +
                    "Host: 127.0.0.1:${httpTarget.port}\r\nConnection: close\r\n\r\n"
                socket.getOutputStream().write(request.toByteArray())
                socket.getInputStream().bufferedReader().use { it.readText() }
            }
            assertTrue(response.startsWith("HTTP/1.1 200 OK"))

            val tlsRecord = byteArrayOf(0x16, 0x03, 0x01, 0x00, 0x05, 1, 2, 3, 4, 5)
            Socket("127.0.0.1", socksPort).use { socket ->
                socket.soTimeout = 3000
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                output.write(greeting(0))
                output.flush()
                assertArrayEquals(byteArrayOf(5, 0), input.readExactly(2))
                output.write(socksRequest("127.0.0.1", echoTarget.port))
                output.flush()
                assertArrayEquals(successReply(), input.readExactly(10))
                output.write(tlsRecord)
                output.flush()
                assertArrayEquals(tlsRecord, input.readExactly(tlsRecord.size))
            }

            val snapshot = stats.tick()
            assertTrue("HTTP and SOCKS5 must share one counter", snapshot.total >= 2)
            assertTrue(snapshot.direct >= 2)
            assertTrue(snapshot.trafficOut > 0)
            assertTrue(snapshot.trafficIn > 0)
        } finally {
            proxy.stop()
            httpTarget.close()
            echoTarget.close()
        }
    }

    @Test
    fun socksRequiresSharedCredentialsWhenAuthIsEnabled() {
        val httpPort = freePort()
        var socksPort = freePort()
        while (socksPort == httpPort) socksPort = freePort()
        val config = ProxyConfig(
            host = "127.0.0.1",
            port = httpPort,
            socksPort = socksPort,
            disorder = false,
            username = "user",
            password = "secret",
        )
        val proxy = ProxyServer(
            config,
            DomainBlacklist(emptyList(), DomainMatching.STRICT),
            ProxyStats(),
            ProxyLog(),
        )
        val echoTarget = EchoServer()
        try {
            proxy.start()

            Socket("127.0.0.1", socksPort).use { socket ->
                socket.soTimeout = 3000
                socket.getOutputStream().write(greeting(0))
                socket.getOutputStream().flush()
                assertArrayEquals(byteArrayOf(5, 0xFF.toByte()), socket.getInputStream().readExactly(2))
            }

            Socket("127.0.0.1", socksPort).use { socket ->
                socket.soTimeout = 3000
                val input = socket.getInputStream()
                val output = socket.getOutputStream()
                output.write(greeting(0, 2))
                output.flush()
                assertArrayEquals(byteArrayOf(5, 2), input.readExactly(2))
                output.write(credentials("user", "secret"))
                output.flush()
                assertArrayEquals(byteArrayOf(1, 0), input.readExactly(2))
                output.write(socksRequest("127.0.0.1", echoTarget.port))
                output.flush()
                assertArrayEquals(successReply(), input.readExactly(10))
                output.write("hello".toByteArray())
                output.flush()
                assertArrayEquals("hello".toByteArray(), input.readExactly(5))
            }
        } finally {
            proxy.stop()
            echoTarget.close()
        }
    }

    @Test
    fun socksUsesFragmentationForBlockedDomain() {
        val httpPort = freePort()
        var socksPort = freePort()
        while (socksPort == httpPort) socksPort = freePort()
        val config = ProxyConfig(host = "127.0.0.1", port = httpPort, socksPort = socksPort, disorder = false)
        val proxy = ProxyServer(
            config,
            DomainBlacklist(listOf("127.0.0.1"), DomainMatching.STRICT),
            ProxyStats(),
            ProxyLog(),
        )
        val body = clientHelloBody("blocked.example")
        val record = byteArrayOf(0x16, 0x03, 0x01, (body.size ushr 8).toByte(), body.size.toByte()) + body
        val expected = TlsFragmenter.fragment(record.copyOfRange(0, 5), body).join()
        val target = CaptureServer(expected.size)
        try {
            proxy.start()
            Socket("127.0.0.1", socksPort).use { socket ->
                socket.soTimeout = 3000
                val output = socket.getOutputStream()
                val input = socket.getInputStream()
                output.write(greeting(0))
                output.flush()
                input.readExactly(2)
                output.write(socksRequest("127.0.0.1", target.port))
                output.flush()
                input.readExactly(10)
                output.write(record)
                output.flush()
                assertTrue("target did not receive the fragmented record", target.latch.await(3, TimeUnit.SECONDS))
            }
            assertArrayEquals(expected, target.captured!!)
        } finally {
            proxy.stop()
            target.close()
        }
    }

    @Test
    fun startRejectsEqualPortsAndBindFailureLeavesNoListener() {
        val httpPort = freePort()
        var socksPort = freePort()
        while (socksPort == httpPort) socksPort = freePort()

        val equal = ProxyServer(
            ProxyConfig(host = "127.0.0.1", port = httpPort, socksPort = httpPort, disorder = false),
            DomainBlacklist(emptyList(), DomainMatching.STRICT),
            ProxyStats(),
            ProxyLog(),
        )
        val conflict = assertThrows(ProxyStartException::class.java) { equal.start() }
        assertTrue(conflict.portConflict)
        assertFree(httpPort)

        val occupied = ServerSocket().use { socket ->
            socket.reuseAddress = true
            socket.bind(InetSocketAddress("127.0.0.1", socksPort))
            val busy = ProxyServer(
                ProxyConfig(host = "127.0.0.1", port = httpPort, socksPort = socksPort, disorder = false),
                DomainBlacklist(emptyList(), DomainMatching.STRICT),
                ProxyStats(),
                ProxyLog(),
            )
            val failure = assertThrows(ProxyStartException::class.java) { busy.start() }
            assertFalse(failure.portConflict)
            assertTrue(failure.address.startsWith("SOCKS5 "))
            socket.localPort
        }
        assertEquals(socksPort, occupied)
        assertFree(httpPort)
    }

    @Test
    fun stopReleasesBothPortsForImmediateRestart() {
        val httpPort = freePort()
        var socksPort = freePort()
        while (socksPort == httpPort) socksPort = freePort()
        val config = ProxyConfig(host = "127.0.0.1", port = httpPort, socksPort = socksPort, disorder = false)
        val blacklist = DomainBlacklist(emptyList(), DomainMatching.STRICT)
        val proxy = ProxyServer(config, blacklist, ProxyStats(), ProxyLog())
        proxy.start()

        val httpClient = Socket("127.0.0.1", httpPort)
        val socksClient = Socket("127.0.0.1", socksPort)
        try {
            proxy.stop()
            proxy.stop()

            repeat(3) {
                val next = ProxyServer(config, blacklist, ProxyStats(), ProxyLog())
                next.start()
                next.stop()
            }
        } finally {
            runCatching { httpClient.close() }
            runCatching { socksClient.close() }
        }
    }

    private fun assertFree(port: Int) {
        ServerSocket().use { socket ->
            socket.reuseAddress = true
            socket.bind(InetSocketAddress("127.0.0.1", port))
        }
    }

    private fun greeting(vararg methods: Int): ByteArray =
        byteArrayOf(5, methods.size.toByte()) + ByteArray(methods.size) { methods[it].toByte() }

    private fun credentials(username: String, password: String): ByteArray =
        byteArrayOf(1, username.length.toByte()) + username.toByteArray() +
            byteArrayOf(password.length.toByte()) + password.toByteArray()

    private fun socksRequest(host: String, port: Int): ByteArray {
        val address = host.toByteArray(StandardCharsets.US_ASCII)
        return byteArrayOf(5, 1, 0, 3, address.size.toByte()) + address + portBytes(port)
    }

    private fun ipRequest(address: ByteArray, port: Int, addressType: Int = 1): ByteArray =
        byteArrayOf(5, 1, 0, addressType.toByte()) + address + portBytes(port)

    private fun portBytes(port: Int) = byteArrayOf((port ushr 8).toByte(), port.toByte())

    private fun successReply() = byteArrayOf(5, 0, 0, 1, 0, 0, 0, 0, 0, 0)

    private fun freePort(): Int = ServerSocket(0).use { it.localPort }

    private fun InputStream.readExactly(count: Int): ByteArray {
        val data = readNBytes(count)
        assertEquals("Expected $count bytes, got ${data.size}", count, data.size)
        return data
    }

    private fun clientHelloBody(name: String): ByteArray {
        val nameBytes = name.toByteArray()
        val listLen = nameBytes.size + 3
        val extLen = listLen + 2
        val sni = byteArrayOf(
            0x00, 0x00,
            0x00, extLen.toByte(),
            0x00, listLen.toByte(),
            0x00,
            0x00, nameBytes.size.toByte(),
        ) + nameBytes
        val prefix = ByteArray(40) { (it % 200 + 1).toByte() }
        val suffix = ByteArray(25) { (it % 100 + 7).toByte() }
        return prefix + sni + suffix
    }

    private class EchoServer : Closeable {
        private val server = ServerSocket(0)
        val port: Int get() = server.localPort
        private val thread = Thread {
            while (!server.isClosed) {
                val client = try {
                    server.accept()
                } catch (_: IOException) {
                    break
                }
                Thread {
                    client.use { socket ->
                        runCatching { socket.getInputStream().copyTo(socket.getOutputStream()) }
                    }
                }.apply { isDaemon = true }.start()
            }
        }.apply {
            isDaemon = true
            start()
        }

        override fun close() {
            runCatching { server.close() }
        }
    }

    private class ResponseServer : Closeable {
        private val server = ServerSocket(0)
        val port: Int get() = server.localPort
        private val thread = Thread {
            try {
                server.accept().use { socket ->
                    socket.soTimeout = 3000
                    runCatching { socket.getInputStream().read(ByteArray(2048)) }
                    val out = socket.getOutputStream()
                    out.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK".toByteArray())
                    out.flush()
                    Thread.sleep(100)
                }
            } catch (_: Exception) {
            }
        }.apply {
            isDaemon = true
            start()
        }

        override fun close() {
            runCatching { server.close() }
        }
    }

    private class CaptureServer(private val expectedBytes: Int) : Closeable {
        private val server = ServerSocket(0)
        val port: Int get() = server.localPort
        @Volatile
        var captured: ByteArray? = null
        val latch = CountDownLatch(1)
        private val thread = Thread {
            try {
                server.accept().use { socket ->
                    socket.soTimeout = 3000
                    captured = socket.getInputStream().readNBytes(expectedBytes)
                    latch.countDown()
                }
            } catch (_: Exception) {
                latch.countDown()
            }
        }.apply {
            isDaemon = true
            start()
        }

        override fun close() {
            runCatching { server.close() }
        }
    }
}
