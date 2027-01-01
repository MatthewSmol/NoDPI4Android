package com.gvcoder.nodpi.core

import java.io.ByteArrayInputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.SequenceInputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong

/** The listener could not be bound; [address] names the protocol and endpoint */
internal class ProxyStartException(
    val address: String,
    val portConflict: Boolean = false,
    cause: Throwable? = null,
) : IOException(
    if (portConflict) "HTTP and SOCKS5 ports must differ" else "Cannot bind $address",
    cause,
)

/**
 * Shared proxy engine: listeners -> protocol strategy -> blacklist -> fragmentation -> pipe.
 *
 * HTTP and SOCKS5 only differ in [ProxyStrategy]. All traffic of both listeners is counted by
 * the single [ProxyStats] and logged to the single [ProxyLog] passed by the service.
 */
class ProxyServer(
    private val config: ProxyConfig,
    private val blacklist: Blacklist,
    private val stats: ProxyStats,
    private val log: ProxyLog,
) {

    private val executor: ExecutorService = Executors.newCachedThreadPool { task ->
        Thread(task, "nodpi-proxy").apply { isDaemon = true }
    }
    private val sockets = ConcurrentHashMap.newKeySet<Socket>()
    private val lifecycleLock = Any()
    private val socketsLock = Any()

    @Volatile
    private var running = false
    private var started = false
    private var listeners: List<Listener> = emptyList()

    /**
     * Binds both listening sockets, then accepts connections for each protocol.
     *
     * Throws [ProxyStartException] if an endpoint is unavailable. On failure no listener stays
     * open, so the service never runs only one of the two protocols.
     */
    fun start() {
        synchronized(lifecycleLock) {
            check(!started) { "ProxyServer already started" }
            started = true
        }

        if (config.port == config.socksPort) {
            throw ProxyStartException("${ProxyProtocol.HTTP.label} ${config.port}", portConflict = true)
        }

        val address = InetAddress.getByName(config.host)
        val bound = mutableListOf<Listener>()
        try {
            for ((protocol, port) in listOf(
                ProxyProtocol.HTTP to config.port,
                ProxyProtocol.SOCKS5 to config.socksPort,
            )) {
                val label = "${protocol.label} ${endpointAddress(config.host, port)}"
                val server = ServerSocket()
                try {
                    server.reuseAddress = true
                    server.bind(InetSocketAddress(address, port), BACKLOG)
                } catch (e: IOException) {
                    runCatching { server.close() }
                    throw ProxyStartException(label, cause = e)
                }
                bound += Listener(server, ProxyStrategyFactory.create(protocol, config))
            }
        } catch (e: Exception) {
            bound.forEach { runCatching { it.server.close() } }
            throw e
        }

        synchronized(lifecycleLock) {
            listeners = bound
            running = true
        }
        try {
            bound.forEach { listener ->
                executor.execute { acceptLoop(listener.server, listener.strategy) }
            }
        } catch (e: RejectedExecutionException) {
            stop()
            throw ProxyStartException("proxy executor", cause = e)
        }
    }

    /** Closes both listeners first, then all active sockets; idempotent and never waits for DNS */
    fun stop() {
        val current: List<Listener>
        synchronized(lifecycleLock) {
            running = false
            current = listeners
            listeners = emptyList()
        }

        current.forEach { runCatching { it.server.close() } }

        val active = synchronized(socketsLock) {
            val copy = sockets.toList()
            sockets.clear()
            copy
        }
        active.forEach { runCatching { it.close() } }
        executor.shutdownNow()
    }

    private fun acceptLoop(server: ServerSocket, strategy: ProxyStrategy) {
        while (running && !server.isClosed) {
            val client = try {
                server.accept()
            } catch (_: IOException) {
                if (!running) break
                continue
            }
            if (!register(client)) {
                runCatching { client.close() }
                break
            }
            try {
                executor.execute { handleConnection(client, strategy) }
            } catch (_: RejectedExecutionException) {
                close(client)
            }
        }
    }

    private fun handleConnection(client: Socket, strategy: ProxyStrategy) {
        var remote: Socket? = null
        var info: ConnectionInfo? = null
        var request: ProxyRequest? = null
        var io: ProxyClientIo? = null
        var beforeTunnel = true
        try {
            client.tcpNoDelay = true
            client.soTimeout = REQUEST_TIMEOUT_MS
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()
            val clientIo = ProxyClientIo(clientIn, clientOut) { bytes ->
                stats.addIncoming(bytes)
                info?.trafficIn?.addAndGet(bytes.toLong())
            }
            io = clientIo

            try {
                val accepted = strategy.accept(clientIo)
                request = accepted
                stats.addOutgoing(accepted.handshakeBytes)
                val connectionInfo = ConnectionInfo(accepted.host, accepted.method)
                connectionInfo.trafficOut.addAndGet(accepted.handshakeBytes.toLong())
                connectionInfo.trafficIn.addAndGet(clientIo.bytesSent)
                info = connectionInfo

                if (accepted.mode == ProxyMode.TUNNEL) {
                    blacklist.check(accepted.host)
                }
                val connected = connectRemote(accepted.host, accepted.port)
                remote = connected

                if (accepted.mode == ProxyMode.TUNNEL) {
                    beforeTunnel = false
                    strategy.onConnected(clientIo, accepted)
                    val tunnelIn = if (accepted.initialData.isEmpty()) {
                        clientIn
                    } else {
                        SequenceInputStream(ByteArrayInputStream(accepted.initialData), clientIn)
                    }
                    client.soTimeout = 0
                    if (!sendInitialTlsData(tunnelIn, connected, connectionInfo)) {
                        close(connected)
                        close(client)
                        return
                    }
                    pipeBothWays(client, tunnelIn, connected, connectionInfo)
                } else {
                    beforeTunnel = false
                    stats.countDirect()
                    connectionInfo.kind = LogKind.PLAIN
                    connected.getOutputStream().write(accepted.initialData)
                    stats.addOutgoing(accepted.initialData.size)
                    connectionInfo.trafficOut.addAndGet(accepted.initialData.size.toLong())
                    client.soTimeout = 0
                    pipeBothWays(client, clientIn, connected, connectionInfo)
                }
            } catch (e: ProxyRejected) {
                stats.addOutgoing(e.handshakeBytes)
                close(client)
                return
            }
        } catch (e: Exception) {
            if (running) {
                val clientIo = io
                if (beforeTunnel && clientIo != null) {
                    try {
                        strategy.onFailure(clientIo, request, e)
                    } catch (_: IOException) {
                    }
                }
                stats.countError()
                log.error(
                    info?.host ?: "?",
                    info?.method ?: "?",
                    describe(e),
                )
            }
            remote?.let(::close)
            close(client)
        }
    }

    /** Reads the first TLS record and sends it, fragmented if the domain is blocked. False if the client left */
    private fun sendInitialTlsData(input: InputStream, remote: Socket, info: ConnectionInfo): Boolean {
        val first = input.read()
        if (first < 0) {
            return false
        }

        val header = ByteArray(TlsFragmenter.RECORD_HEADER_SIZE)
        header[0] = first.toByte()
        readFully(input, header, 1, header.size - 1)
        val out = remote.getOutputStream()

        if (header[0] != TlsFragmenter.HANDSHAKE_CONTENT_TYPE) {
            out.write(header)
            stats.addOutgoing(header.size)
            info.trafficOut.addAndGet(header.size.toLong())
            info.kind = LogKind.PLAIN
            return true
        }

        val length = ((header[3].toInt() and 0xFF) shl 8) or (header[4].toInt() and 0xFF)
        val body = ByteArray(length)
        readFully(input, body, 0, length)

        val blocked = blacklist.isBlocked(info.host)
        val cloudflare = blocked && CloudflareRanges.contains(remote.inetAddress)
        if (!blocked || cloudflare) {
            stats.countDirect()
            info.kind = LogKind.DIRECT
            info.cloudflare = cloudflare
            val record = header + body
            out.write(record)
            stats.addOutgoing(record.size)
            info.trafficOut.addAndGet(record.size.toLong())
            return true
        }

        stats.countUnblocked()
        info.kind = LogKind.UNBLOCKED

        val parts = TlsFragmenter.fragment(header, body)
        if (config.disorder && parts.size > 2) {
            Disorder.send(remote, parts[0] + parts[1], parts.subList(2, parts.size).join())
        } else {
            out.write(parts.join())
        }

        val sent = parts.sumOf { it.size }
        stats.addOutgoing(sent)
        info.trafficOut.addAndGet(sent.toLong())
        return true
    }

    private fun pipeBothWays(client: Socket, clientIn: InputStream, remote: Socket, info: ConnectionInfo) {
        try {
            executor.execute { pipe(remote.getInputStream(), remote, client, incoming = true, info) }
        } catch (e: RejectedExecutionException) {
            close(remote)
            close(client)
            return
        }
        pipe(clientIn, client, remote, incoming = false, info)
    }

    private fun pipe(input: InputStream, source: Socket, target: Socket, incoming: Boolean, info: ConnectionInfo) {
        val buffer = ByteArray(BUFFER_SIZE)
        try {
            val out = target.getOutputStream()
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                out.write(buffer, 0, read)
                if (incoming) {
                    stats.addIncoming(read)
                    info.trafficIn.addAndGet(read.toLong())
                } else {
                    stats.addOutgoing(read)
                    info.trafficOut.addAndGet(read.toLong())
                }
            }
        } catch (_: IOException) {
            // Peer closed or reset the connection: the tunnel is over
        } finally {
            // Closing the target also breaks the opposite pipe, which reads from it
            close(target)
            if (info.pipes.decrementAndGet() == 0) {
                close(source)
                log.access(info.kind, info.host, info.method, info.trafficIn.get(), info.trafficOut.get(), info.cloudflare)
            }
        }
    }

    private fun connectRemote(host: String, port: Int): Socket {
        val target = InetSocketAddress(host, port)
        if (!running) {
            throw IOException("Proxy stopped")
        }
        val socket = Socket(Proxy.NO_PROXY)
        if (!register(socket)) {
            runCatching { socket.close() }
            throw IOException("Proxy stopped")
        }
        try {
            socket.tcpNoDelay = true
            socket.connect(target, CONNECT_TIMEOUT_MS)
        } catch (e: IOException) {
            close(socket)
            throw e
        }
        return socket
    }

    private fun register(socket: Socket): Boolean = synchronized(socketsLock) {
        if (!running) {
            return false
        }
        sockets += socket
        true
    }

    private fun close(socket: Socket) {
        sockets -= socket
        runCatching { socket.close() }
    }

    private class Listener(val server: ServerSocket, val strategy: ProxyStrategy)

    private class ConnectionInfo(val host: String, val method: String) {
        @Volatile
        var kind: LogKind = LogKind.PLAIN

        /** Blocked domain on Cloudflare: its ClientHello was deliberately left unfragmented */
        @Volatile
        var cloudflare = false
        val trafficIn = AtomicLong()
        val trafficOut = AtomicLong()
        val pipes = AtomicInteger(2)
    }

    companion object {
        private const val BACKLOG = 128
        private const val BUFFER_SIZE = 16 * 1024
        private const val REQUEST_TIMEOUT_MS = 60_000
        private const val CONNECT_TIMEOUT_MS = 15_000

        private fun endpointAddress(host: String, port: Int): String =
            if (host.contains(':')) "[$host]:$port" else "$host:$port"

        private fun readFully(input: InputStream, target: ByteArray, offset: Int, length: Int) {
            var done = 0
            while (done < length) {
                val read = input.read(target, offset + done, length - done)
                if (read < 0) throw EOFException("Connection closed after $done of $length bytes")
                done += read
            }
        }

        private fun describe(error: Throwable): String =
            listOfNotNull(error.javaClass.simpleName, error.message).joinToString(": ")
    }
}
