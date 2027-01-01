package com.gvcoder.nodpi.core

import android.util.Base64
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.ConnectException
import java.net.InetAddress
import java.net.NoRouteToHostException
import java.nio.charset.StandardCharsets

internal enum class ProxyProtocol(val label: String) {
    HTTP("HTTP"),
    SOCKS5("SOCKS5"),
}

internal enum class ProxyMode {
    /** Inspect the first TLS record and apply the blacklist, then pipe both ways */
    TUNNEL,

    /** Send the initial request to the target unchanged, then pipe both ways */
    FORWARD,
}

internal data class ProxyRequest(
    val host: String,
    val port: Int,
    val method: String,
    val mode: ProxyMode,
    /** FORWARD: the request to send to the target; TUNNEL: bytes read past the handshake */
    val initialData: ByteArray = ByteArray(0),
    /** Protocol bytes read from the client that are not included in [initialData] */
    val handshakeBytes: Int = 0,
)

/** The client request was rejected after a protocol response was already sent */
internal class ProxyRejected(val handshakeBytes: Int = 0) : Exception()

/** Client stream plus counted protocol replies */
internal class ProxyClientIo(
    val input: InputStream,
    private val output: OutputStream,
    private val onBytesSent: (Int) -> Unit,
) {
    var bytesSent = 0L
        private set

    fun send(bytes: ByteArray) {
        output.write(bytes)
        bytesSent += bytes.size
        onBytesSent(bytes.size)
    }

    fun send(text: String) = send(text.toByteArray(StandardCharsets.ISO_8859_1))
}

internal interface ProxyStrategy {
    val protocol: ProxyProtocol

    /** Reads the client handshake; throws [ProxyRejected] after sending a rejection */
    fun accept(io: ProxyClientIo): ProxyRequest

    /** Writes the protocol's success response after the target is connected */
    fun onConnected(io: ProxyClientIo, request: ProxyRequest)

    /** Writes a protocol error when the target could not be connected */
    fun onFailure(io: ProxyClientIo, request: ProxyRequest?, error: Throwable)
}

/** The only place that knows concrete strategies */
internal object ProxyStrategyFactory {
    fun create(protocol: ProxyProtocol, config: ProxyConfig): ProxyStrategy = when (protocol) {
        ProxyProtocol.HTTP -> HttpProxyStrategy(config)
        ProxyProtocol.SOCKS5 -> Socks5ProxyStrategy(config)
    }
}

private class HttpProxyStrategy(private val config: ProxyConfig) : ProxyStrategy {

    override val protocol = ProxyProtocol.HTTP

    override fun accept(io: ProxyClientIo): ProxyRequest {
        val head = readRequestHead(io.input) ?: throw ProxyRejected()
        val request = HttpRequest.parse(head.bytes, head.headerEnd)

        if (!isAuthorized(request)) {
            io.send(PROXY_AUTH_REQUIRED)
            throw ProxyRejected(head.bytes.size)
        }

        if (request.isConnect) {
            return ProxyRequest(
                host = request.host,
                port = request.port,
                method = CONNECT_METHOD,
                mode = ProxyMode.TUNNEL,
                initialData = head.bytes.copyOfRange(head.headerEnd, head.bytes.size),
                handshakeBytes = head.headerEnd,
            )
        }

        return ProxyRequest(
            host = request.host,
            port = request.port,
            method = request.method,
            mode = ProxyMode.FORWARD,
            initialData = head.bytes,
        )
    }

    override fun onConnected(io: ProxyClientIo, request: ProxyRequest) {
        if (request.mode == ProxyMode.TUNNEL) {
            io.send(CONNECTION_ESTABLISHED)
        }
    }

    override fun onFailure(io: ProxyClientIo, request: ProxyRequest?, error: Throwable) {
        io.send(INTERNAL_ERROR)
    }

    private fun isAuthorized(request: HttpRequest): Boolean {
        if (!config.authEnabled) {
            return true
        }
        val value = request.header("proxy-authorization") ?: return false
        val parts = value.trim().split(' ', limit = 2)
        if (parts.size != 2 || !parts[0].equals("basic", ignoreCase = true)) {
            return false
        }
        val decoded = try {
            String(Base64.decode(parts[1].trim(), Base64.DEFAULT), Charsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            return false
        }
        val separator = decoded.indexOf(':')
        if (separator < 0) {
            return false
        }
        return decoded.substring(0, separator) == config.username && decoded.substring(separator + 1) == config.password
    }

    private class RequestHead(val bytes: ByteArray, val headerEnd: Int)

    private fun readRequestHead(input: InputStream): RequestHead? {
        val buffer = ByteArrayOutputStream()
        val chunk = ByteArray(4096)
        while (buffer.size() < MAX_HEAD_SIZE) {
            val read = input.read(chunk)
            if (read < 0) break
            buffer.write(chunk, 0, read)
            val bytes = buffer.toByteArray()
            val end = indexOf(bytes, HEADER_END)
            if (end >= 0) {
                return RequestHead(bytes, end + HEADER_END.size)
            }
        }
        val bytes = buffer.toByteArray()
        return if (bytes.isEmpty()) null else RequestHead(bytes, bytes.size)
    }

    private fun indexOf(data: ByteArray, pattern: ByteArray): Int {
        outer@ for (i in 0..data.size - pattern.size) {
            for (j in pattern.indices) {
                if (data[i + j] != pattern[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private companion object {
        const val CONNECT_METHOD = "CONNECT"
        const val MAX_HEAD_SIZE = 64 * 1024
        val CONNECTION_ESTABLISHED = "HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray()
        val INTERNAL_ERROR = "HTTP/1.1 500 Internal Server Error\r\n\r\n".toByteArray()
        val PROXY_AUTH_REQUIRED = (
            "HTTP/1.1 407 Proxy Authentication Required\r\n" +
                "Proxy-Authenticate: Basic realm=\"NoDPI Proxy\"\r\n" +
                "Content-Length: 0\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray()
        val HEADER_END = "\r\n\r\n".toByteArray()
    }
}

private class Socks5ProxyStrategy(private val config: ProxyConfig) : ProxyStrategy {

    override val protocol = ProxyProtocol.SOCKS5

    override fun accept(io: ProxyClientIo): ProxyRequest {
        val input = CountingInputStream(io.input)
        try {
            val version = input.readByte()
            if (version != VERSION) {
                throw ProxyRejected(input.count)
            }
            val methodCount = input.readByte()
            if (methodCount == 0) {
                io.send(byteArrayOf(VERSION.toByte(), NO_ACCEPTABLE_METHODS.toByte()))
                throw ProxyRejected(input.count)
            }
            val methods = input.readBytes(methodCount)
            val desired = if (config.authEnabled) USER_PASSWORD else NO_AUTHENTICATION
            if (methods.none { (it.toInt() and 0xFF) == desired }) {
                io.send(byteArrayOf(VERSION.toByte(), NO_ACCEPTABLE_METHODS.toByte()))
                throw ProxyRejected(input.count)
            }
            io.send(byteArrayOf(VERSION.toByte(), desired.toByte()))

            if (config.authEnabled) {
                authenticate(io, input)
            }

            val requestVersion = input.readByte()
            val command = input.readByte()
            val reserved = input.readByte()
            if (requestVersion != VERSION || reserved != 0) {
                io.send(reply(REP_GENERAL_FAILURE))
                throw ProxyRejected(input.count)
            }
            if (command != CMD_CONNECT) {
                io.send(reply(REP_COMMAND_NOT_SUPPORTED))
                throw ProxyRejected(input.count)
            }

            val host = when (val addressType = input.readByte()) {
                ATYP_IPV4 -> InetAddress.getByAddress(input.readBytes(4)).hostAddress
                ATYP_DOMAIN -> {
                    val length = input.readByte()
                    if (length == 0) {
                        io.send(reply(REP_GENERAL_FAILURE))
                        throw ProxyRejected(input.count)
                    }
                    String(input.readBytes(length), StandardCharsets.US_ASCII)
                }
                ATYP_IPV6 -> InetAddress.getByAddress(input.readBytes(16)).hostAddress
                else -> {
                    io.send(reply(REP_ADDRESS_TYPE_NOT_SUPPORTED))
                    throw ProxyRejected(input.count)
                }
            }
            val port = (input.readByte() shl 8) or input.readByte()
            if (host.isEmpty() || port == 0) {
                io.send(reply(REP_GENERAL_FAILURE))
                throw ProxyRejected(input.count)
            }

            return ProxyRequest(
                host = host,
                port = port,
                method = "SOCKS5",
                mode = ProxyMode.TUNNEL,
                handshakeBytes = input.count,
            )
        } catch (_: EOFException) {
            throw ProxyRejected(input.count)
        }
    }

    override fun onConnected(io: ProxyClientIo, request: ProxyRequest) {
        io.send(reply(REP_SUCCEEDED))
    }

    override fun onFailure(io: ProxyClientIo, request: ProxyRequest?, error: Throwable) {
        if (request == null) {
            return
        }
        val code = when (error) {
            is ConnectException -> REP_CONNECTION_REFUSED
            is NoRouteToHostException -> REP_HOST_UNREACHABLE
            else -> REP_GENERAL_FAILURE
        }
        io.send(reply(code))
    }

    private fun authenticate(io: ProxyClientIo, input: CountingInputStream) {
        val version = input.readByte()
        if (version != AUTH_VERSION) {
            io.send(byteArrayOf(AUTH_VERSION.toByte(), AUTH_FAILURE.toByte()))
            throw ProxyRejected(input.count)
        }
        val usernameLength = input.readByte()
        if (usernameLength == 0) {
            io.send(byteArrayOf(AUTH_VERSION.toByte(), AUTH_FAILURE.toByte()))
            throw ProxyRejected(input.count)
        }
        val username = String(input.readBytes(usernameLength), StandardCharsets.UTF_8)
        val passwordLength = input.readByte()
        val password = String(input.readBytes(passwordLength), StandardCharsets.UTF_8)
        if (username != config.username || password != config.password) {
            io.send(byteArrayOf(AUTH_VERSION.toByte(), AUTH_FAILURE.toByte()))
            throw ProxyRejected(input.count)
        }
        io.send(byteArrayOf(AUTH_VERSION.toByte(), AUTH_SUCCESS.toByte()))
    }

    private fun reply(code: Int): ByteArray = byteArrayOf(
        VERSION.toByte(), code.toByte(), 0, ATYP_IPV4.toByte(),
        0, 0, 0, 0, 0, 0,
    )

    private class CountingInputStream(private val source: InputStream) {
        var count: Int = 0
            private set

        fun readByte(): Int {
            val value = source.read()
            if (value < 0) {
                throw EOFException()
            }
            count++
            return value
        }

        fun readBytes(length: Int): ByteArray {
            val out = ByteArray(length)
            var offset = 0
            while (offset < length) {
                val read = source.read(out, offset, length - offset)
                if (read < 0) {
                    throw EOFException()
                }
                count += read
                offset += read
            }
            return out
        }
    }

    private companion object {
        const val VERSION = 5
        const val AUTH_VERSION = 1
        const val NO_AUTHENTICATION = 0x00
        const val USER_PASSWORD = 0x02
        const val NO_ACCEPTABLE_METHODS = 0xFF
        const val AUTH_SUCCESS = 0x00
        const val AUTH_FAILURE = 0x01
        const val CMD_CONNECT = 0x01
        const val ATYP_IPV4 = 0x01
        const val ATYP_DOMAIN = 0x03
        const val ATYP_IPV6 = 0x04
        const val REP_SUCCEEDED = 0x00
        const val REP_GENERAL_FAILURE = 0x01
        const val REP_HOST_UNREACHABLE = 0x04
        const val REP_CONNECTION_REFUSED = 0x05
        const val REP_COMMAND_NOT_SUPPORTED = 0x07
        const val REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08
    }
}

/** First line and headers of a proxy request */
internal class HttpRequest(
    val method: String,
    val host: String,
    val port: Int,
    private val headers: List<String>,
) {
    val isConnect: Boolean get() = method == "CONNECT"

    fun header(name: String): String? {
        val prefix = "$name:"
        return headers.firstOrNull { it.startsWith(prefix, ignoreCase = true) }?.substring(prefix.length)?.trim()
    }

    companion object {
        fun parse(bytes: ByteArray, headerEnd: Int): HttpRequest {
            val lines = String(bytes, 0, headerEnd, Charsets.ISO_8859_1).split("\r\n")
            val first = lines[0].split(' ')
            require(first.size >= 2) { "Malformed request line" }
            val method = first[0]
            val headers = lines.drop(1).filter { it.isNotEmpty() }

            if (method == "CONNECT") {
                val (host, port) = splitHostPort(first[1], 443)
                return HttpRequest(method, host, port, headers)
            }

            val hostHeader = headers.firstOrNull { it.startsWith("host:", ignoreCase = true) }
                ?.substring(5)?.trim()
                ?: throw IllegalArgumentException("Missing Host header")
            val (host, port) = splitHostPort(hostHeader, 80)
            return HttpRequest(method, host, port, headers)
        }

        /** Splits `host:port` and `[ipv6]:port` */
        fun splitHostPort(value: String, defaultPort: Int): Pair<String, Int> {
            if (value.startsWith("[")) {
                val close = value.indexOf(']')
                require(close > 0) { "Malformed host: $value" }
                val host = value.substring(1, close)
                val port = value.substring(close + 1).removePrefix(":").toIntOrNull() ?: defaultPort
                return host to port
            }
            val colon = value.lastIndexOf(':')
            if (colon < 0 || value.indexOf(':') != colon) {
                return value to defaultPort
            }
            return value.substring(0, colon) to (value.substring(colon + 1).toIntOrNull() ?: defaultPort)
        }
    }
}
