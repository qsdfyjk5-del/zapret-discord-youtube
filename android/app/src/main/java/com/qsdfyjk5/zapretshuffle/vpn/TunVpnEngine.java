package com.qsdfyjk5.zapretshuffle.vpn;

import android.net.VpnService;

import com.qsdfyjk5.zapretshuffle.engine.DesyncTransformer;
import com.qsdfyjk5.zapretshuffle.engine.DomainMatcher;
import com.qsdfyjk5.zapretshuffle.engine.DpiStrategy;
import com.qsdfyjk5.zapretshuffle.engine.PacketCodec;
import com.qsdfyjk5.zapretshuffle.engine.RuntimeState;
import com.qsdfyjk5.zapretshuffle.engine.TlsHttpParser;

import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * On-device IPv4 TCP/UDP TUN packet forwarder applying TLS record splitting,
 * jittered TCP segmentation, HTTP header desync, and UDP decoy burst shuffling.
 */
public final class TunVpnEngine {

    private static final int TCP_MSS = 1360;
    private static final int TCP_CONNECT_TIMEOUT_MS = 6000;
    private static final long UDP_IDLE_TIMEOUT_MS = 45000L;

    private final VpnService vpnService;
    private final FileDescriptor tunFd;
    private final DpiStrategy strategy;
    private final DomainMatcher domainMatcher;
    private final boolean filterByLists;
    private final boolean udpShuffleEnabled;
    private final List<byte[]> udpBlobs;
    private final int dnsOverrideIp;

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicInteger ipIdCounter = new AtomicInteger(1000);
    private final Object tunWriteLock = new Object();
    private final Random rng = new Random();

    private final ConcurrentHashMap<String, TcpSession> tcpSessions = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, UdpSession> udpSessions = new ConcurrentHashMap<>();
    private final ExecutorService workers = Executors.newCachedThreadPool();

    private FileInputStream tunIn;
    private FileOutputStream tunOut;
    private Thread readerThread;

    public TunVpnEngine(
            VpnService vpnService,
            FileDescriptor tunFd,
            DpiStrategy strategy,
            DomainMatcher domainMatcher,
            boolean filterByLists,
            boolean udpShuffleEnabled,
            List<byte[]> udpBlobs,
            String dnsOverride) {
        this.vpnService = vpnService;
        this.tunFd = tunFd;
        this.strategy = strategy;
        this.domainMatcher = domainMatcher;
        this.filterByLists = filterByLists;
        this.udpShuffleEnabled = udpShuffleEnabled;
        this.udpBlobs = udpBlobs;
        this.dnsOverrideIp = (dnsOverride != null && !dnsOverride.trim().isEmpty())
                ? PacketCodec.parseIpv4Address(dnsOverride)
                : 0;
    }

    public void start() {
        if (!running.compareAndSet(false, true)) return;
        tunIn = new FileInputStream(tunFd);
        tunOut = new FileOutputStream(tunFd);

        readerThread = new Thread(this::readLoop, "zapret-tun-reader");
        readerThread.start();

        workers.execute(this::cleanupLoop);
    }

    public void stop() {
        if (!running.compareAndSet(true, false)) return;
        for (TcpSession s : tcpSessions.values()) {
            s.closeQuietly();
        }
        tcpSessions.clear();
        for (UdpSession u : udpSessions.values()) {
            u.closeQuietly();
        }
        udpSessions.clear();
        workers.shutdownNow();
        if (readerThread != null) {
            readerThread.interrupt();
        }
        RuntimeState.get().setActiveSessions(0);
    }

    private void readLoop() {
        byte[] buf = new byte[32767];
        while (running.get()) {
            try {
                int len = tunIn.read(buf);
                if (len <= 0) continue;
                PacketCodec.ParsedPacket pkt = PacketCodec.parseIpv4(buf, len);
                if (pkt == null) continue;

                if (pkt.protocol == PacketCodec.PROTO_TCP) {
                    handleTcpPacket(pkt);
                } else if (pkt.protocol == PacketCodec.PROTO_UDP) {
                    handleUdpPacket(pkt);
                }
            } catch (IOException e) {
                if (running.get()) {
                    RuntimeState.get().log("TUN read stopped: " + e.getMessage());
                }
                break;
            } catch (Throwable t) {
                if (running.get()) {
                    RuntimeState.get().log("Packet error: " + t.getMessage());
                }
            }
        }
    }

    private void cleanupLoop() {
        while (running.get()) {
            try {
                Thread.sleep(10000L);
            } catch (InterruptedException e) {
                break;
            }
            long now = System.currentTimeMillis();
            for (Map.Entry<String, UdpSession> entry : udpSessions.entrySet()) {
                if (now - entry.getValue().lastActiveMs > UDP_IDLE_TIMEOUT_MS) {
                    UdpSession removed = udpSessions.remove(entry.getKey());
                    if (removed != null) removed.closeQuietly();
                }
            }
            RuntimeState.get().setActiveSessions(tcpSessions.size() + udpSessions.size());
        }
    }

    private void writeTun(byte[] packet) {
        if (!running.get() || packet == null) return;
        synchronized (tunWriteLock) {
            try {
                tunOut.write(packet);
            } catch (IOException ignored) {}
        }
    }

    private static String sessionKey(int srcIp, int srcPort, int dstIp, int dstPort) {
        return srcIp + ":" + srcPort + "->" + dstIp + ":" + dstPort;
    }

    // ==================== TCP HANDLING ====================

    private void handleTcpPacket(PacketCodec.ParsedPacket pkt) {
        String key = sessionKey(pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort);
        boolean syn = (pkt.tcpFlags & PacketCodec.TCP_SYN) != 0;
        boolean ack = (pkt.tcpFlags & PacketCodec.TCP_ACK) != 0;
        boolean rst = (pkt.tcpFlags & PacketCodec.TCP_RST) != 0;
        boolean fin = (pkt.tcpFlags & PacketCodec.TCP_FIN) != 0;

        if (syn && !ack) {
            TcpSession old = tcpSessions.remove(key);
            if (old != null) old.closeQuietly();

            TcpSession session = new TcpSession(key, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort, pkt.seqNum);
            tcpSessions.put(key, session);
            RuntimeState.get().setActiveSessions(tcpSessions.size() + udpSessions.size());
            workers.execute(session::connectAndPump);
            return;
        }

        TcpSession session = tcpSessions.get(key);
        if (session == null) {
            if (!rst) {
                // Reply RST for unknown stale flows
                byte[] rstPkt = PacketCodec.buildTcpIpv4(
                        pkt.dstIp, pkt.srcIp, pkt.dstPort, pkt.srcPort,
                        pkt.ackNum, (pkt.seqNum + Math.max(1, pkt.payloadLen)) & 0xFFFFFFFFL,
                        PacketCodec.TCP_RST | PacketCodec.TCP_ACK, 0,
                        null, 0, 0, ipIdCounter.incrementAndGet());
                writeTun(rstPkt);
            }
            return;
        }

        if (rst) {
            tcpSessions.remove(key);
            session.closeQuietly();
            return;
        }

        if (pkt.payloadLen > 0) {
            byte[] payload = pkt.extractPayload();
            session.onClientPayload(pkt.seqNum, payload);
        }

        if (fin) {
            session.onClientFin(pkt.seqNum, pkt.payloadLen);
        }
    }

    private final class TcpSession {
        final String key;
        final int clientIp;
        final int clientPort;
        final int remoteIp;
        final int remotePort;

        volatile Socket socket;
        volatile OutputStream remoteOut;
        volatile boolean closed = false;
        volatile boolean firstPayloadHandled = false;

        long serverSeq;
        long clientNextSeq;
        final Object writeLock = new Object();

        TcpSession(String key, int clientIp, int clientPort, int remoteIp, int remotePort, long clientIsn) {
            this.key = key;
            this.clientIp = clientIp;
            this.clientPort = clientPort;
            this.remoteIp = remoteIp;
            this.remotePort = remotePort;
            this.serverSeq = (rng.nextInt() & 0x7FFFFFFFL) + 1000L;
            this.clientNextSeq = (clientIsn + 1L) & 0xFFFFFFFFL;
        }

        void connectAndPump() {
            try {
                Socket s = new Socket();
                if (!vpnService.protect(s)) {
                    throw new IOException("VpnService.protect(Socket) returned false");
                }
                s.setTcpNoDelay(true);
                InetAddress dstAddr = PacketCodec.intToInetAddress(remoteIp);
                s.connect(new InetSocketAddress(dstAddr, remotePort), TCP_CONNECT_TIMEOUT_MS);
                this.socket = s;
                this.remoteOut = s.getOutputStream();

                // Complete 3-way handshake back to TUN client
                synchronized (writeLock) {
                    byte[] synAck = PacketCodec.buildTcpIpv4(
                            remoteIp, clientIp, remotePort, clientPort,
                            serverSeq, clientNextSeq,
                            PacketCodec.TCP_SYN | PacketCodec.TCP_ACK, 65535,
                            null, 0, 0, ipIdCounter.incrementAndGet());
                    serverSeq = (serverSeq + 1L) & 0xFFFFFFFFL;
                    writeTun(synAck);
                }

                InputStream in = s.getInputStream();
                byte[] buf = new byte[TCP_MSS];
                int n;
                while (running.get() && !closed && (n = in.read(buf)) != -1) {
                    if (n == 0) continue;
                    synchronized (writeLock) {
                        byte[] dataPkt = PacketCodec.buildTcpIpv4(
                                remoteIp, clientIp, remotePort, clientPort,
                                serverSeq, clientNextSeq,
                                PacketCodec.TCP_PSH | PacketCodec.TCP_ACK, 65535,
                                buf, 0, n, ipIdCounter.incrementAndGet());
                        serverSeq = (serverSeq + n) & 0xFFFFFFFFL;
                        writeTun(dataPkt);
                    }
                }

                if (!closed && running.get()) {
                    synchronized (writeLock) {
                        byte[] finPkt = PacketCodec.buildTcpIpv4(
                                remoteIp, clientIp, remotePort, clientPort,
                                serverSeq, clientNextSeq,
                                PacketCodec.TCP_FIN | PacketCodec.TCP_ACK, 65535,
                                null, 0, 0, ipIdCounter.incrementAndGet());
                        serverSeq = (serverSeq + 1L) & 0xFFFFFFFFL;
                        writeTun(finPkt);
                    }
                }
            } catch (Throwable e) {
                sendRst();
            } finally {
                tcpSessions.remove(key);
                closeQuietly();
                RuntimeState.get().setActiveSessions(tcpSessions.size() + udpSessions.size());
            }
        }

        void onClientPayload(long seq, byte[] payload) {
            if (closed) return;
            // Ignore retransmissions already ACKed
            long diff = (seq - clientNextSeq) & 0xFFFFFFFFL;
            if (diff > 0x7FFFFFFFL) {
                sendAck();
                return;
            }
            if (diff > 0) {
                // Out-of-order segment from local stack; ACK expected seq to prompt resend
                sendAck();
                return;
            }

            clientNextSeq = (clientNextSeq + payload.length) & 0xFFFFFFFFL;
            sendAck();

            OutputStream out = remoteOut;
            if (out == null) return;

            workers.execute(() -> {
                try {
                    synchronized (out) {
                        if (!firstPayloadHandled) {
                            firstPayloadHandled = true;
                            sendFirstPayloadWithDesync(out, payload);
                        } else {
                            out.write(payload);
                            out.flush();
                        }
                    }
                } catch (IOException e) {
                    sendRst();
                    tcpSessions.remove(key);
                    closeQuietly();
                }
            });
        }

        private void sendFirstPayloadWithDesync(OutputStream out, byte[] payload) throws IOException {
            if (TlsHttpParser.isTlsClientHello(payload)) {
                TlsHttpParser.HostSpan span = TlsHttpParser.parseTlsSni(payload);
                String host = (span != null) ? span.host : PacketCodec.ipToString(remoteIp);
                if (domainMatcher.shouldBypass(span != null ? span.host : null, filterByLists)) {
                    byte[] recSplit = DesyncTransformer.splitTlsRecords(
                            payload, span, strategy.tlsRecordSlices, strategy.splitJitter, rng);
                    // Re-locate SNI if single record, or slice across transformed record boundaries
                    List<byte[]> segments = DesyncTransformer.planTcpSegments(
                            recSplit,
                            recSplit.length == payload.length ? span : null,
                            strategy.tcpSplitChunks,
                            strategy.splitJitter,
                            rng);
                    writeSegments(out, segments);
                    RuntimeState.get().incTcpDesync();
                    RuntimeState.get().log("TCP TLS [" + host + "] -> " + strategy.id
                            + " (" + strategy.tlsRecordSlices + " rec, " + segments.size() + " seg)");
                    return;
                }
            } else if (TlsHttpParser.isHttpRequest(payload)) {
                TlsHttpParser.HttpHeaderInfo info = TlsHttpParser.parseHttpHost(payload);
                String host = (info != null) ? info.hostSpan.host : PacketCodec.ipToString(remoteIp);
                if (domainMatcher.shouldBypass(info != null ? info.hostSpan.host : null, filterByLists)) {
                    byte[] modified = DesyncTransformer.transformHttpRequest(
                            payload, strategy.httpHostCase, strategy.httpDomCase, strategy.httpUnixEol);
                    TlsHttpParser.HttpHeaderInfo newInfo = TlsHttpParser.parseHttpHost(modified);
                    List<byte[]> segments = DesyncTransformer.planTcpSegments(
                            modified,
                            newInfo != null ? newInfo.hostSpan : null,
                            strategy.tcpSplitChunks,
                            strategy.splitJitter,
                            rng);
                    writeSegments(out, segments);
                    RuntimeState.get().incTcpDesync();
                    RuntimeState.get().log("TCP HTTP [" + host + "] -> " + strategy.id
                            + " (" + segments.size() + " seg)");
                    return;
                }
            }

            out.write(payload);
            out.flush();
        }

        private void writeSegments(OutputStream out, List<byte[]> segments) throws IOException {
            for (int i = 0; i < segments.size(); i++) {
                byte[] seg = segments.get(i);
                if (seg.length == 0) continue;
                out.write(seg);
                out.flush();
                if (strategy.splitDelayMs > 0 && i + 1 < segments.size()) {
                    try {
                        Thread.sleep(strategy.splitDelayMs);
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                }
            }
        }

        void onClientFin(long seq, int payloadLen) {
            if (closed) return;
            clientNextSeq = (seq + payloadLen + 1L) & 0xFFFFFFFFL;
            sendAck();
            Socket s = socket;
            if (s != null) {
                try {
                    s.shutdownOutput();
                } catch (IOException ignored) {}
            }
        }

        void sendAck() {
            synchronized (writeLock) {
                byte[] ackPkt = PacketCodec.buildTcpIpv4(
                        remoteIp, clientIp, remotePort, clientPort,
                        serverSeq, clientNextSeq,
                        PacketCodec.TCP_ACK, 65535,
                        null, 0, 0, ipIdCounter.incrementAndGet());
                writeTun(ackPkt);
            }
        }

        void sendRst() {
            if (closed) return;
            synchronized (writeLock) {
                byte[] rstPkt = PacketCodec.buildTcpIpv4(
                        remoteIp, clientIp, remotePort, clientPort,
                        serverSeq, clientNextSeq,
                        PacketCodec.TCP_RST | PacketCodec.TCP_ACK, 0,
                        null, 0, 0, ipIdCounter.incrementAndGet());
                writeTun(rstPkt);
            }
        }

        void closeQuietly() {
            closed = true;
            Socket s = socket;
            if (s != null) {
                try {
                    s.close();
                } catch (IOException ignored) {}
            }
        }
    }

    // ==================== UDP HANDLING ====================

    private void handleUdpPacket(PacketCodec.ParsedPacket pkt) {
        if (pkt.payloadLen <= 0) return;
        byte[] payload = pkt.extractPayload();
        String key = sessionKey(pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort);

        UdpSession session = udpSessions.get(key);
        if (session == null) {
            try {
                DatagramSocket ds = new DatagramSocket();
                if (!vpnService.protect(ds)) {
                    ds.close();
                    return;
                }
                int targetIp = (pkt.dstPort == 53 && dnsOverrideIp != 0) ? dnsOverrideIp : pkt.dstIp;
                session = new UdpSession(key, ds, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort, targetIp);
                udpSessions.put(key, session);
                RuntimeState.get().setActiveSessions(tcpSessions.size() + udpSessions.size());
                workers.execute(session::receiveLoop);
            } catch (IOException e) {
                return;
            }
        }

        final UdpSession active = session;
        active.lastActiveMs = System.currentTimeMillis();
        workers.execute(() -> active.sendOutbound(payload));
    }

    private final class UdpSession {
        final String key;
        final DatagramSocket socket;
        final int clientIp;
        final int clientPort;
        final int originalDstIp;
        final int dstPort;
        final int targetIp;
        volatile long lastActiveMs = System.currentTimeMillis();
        volatile boolean closed = false;
        volatile boolean firstBurstDone = false;

        UdpSession(String key, DatagramSocket socket, int clientIp, int clientPort,
                   int originalDstIp, int dstPort, int targetIp) {
            this.key = key;
            this.socket = socket;
            this.clientIp = clientIp;
            this.clientPort = clientPort;
            this.originalDstIp = originalDstIp;
            this.dstPort = dstPort;
            this.targetIp = targetIp;
        }

        void sendOutbound(byte[] payload) {
            if (closed) return;
            try {
                InetAddress dst = PacketCodec.intToInetAddress(targetIp);
                String proto = TlsHttpParser.detectUdpProtocol(payload, dstPort);
                boolean shouldShuffle = udpShuffleEnabled
                        && !firstBurstDone
                        && dstPort != 53
                        && !udpBlobs.isEmpty()
                        && !"unknown".equals(proto);

                if (shouldShuffle) {
                    firstBurstDone = true;
                    boolean isQuic = "quic_initial".equals(proto);
                    List<DesyncTransformer.UdpBurstItem> burst = DesyncTransformer.buildUdpShuffleBurst(
                            payload,
                            udpBlobs,
                            strategy.udpFakeCount,
                            strategy.udpRealPos,
                            isQuic ? strategy.udpPadMin : 0,
                            isQuic ? strategy.udpPadMax : 0,
                            1100,
                            1350,
                            rng);
                    for (DesyncTransformer.UdpBurstItem item : burst) {
                        socket.send(new DatagramPacket(item.data, item.data.length, dst, dstPort));
                    }
                    RuntimeState.get().incUdpBurst();
                    RuntimeState.get().log("UDP " + proto + " [" + PacketCodec.ipToString(targetIp)
                            + ":" + dstPort + "] -> " + strategy.udpFakeCount + " shuffled fakes");
                } else {
                    socket.send(new DatagramPacket(payload, payload.length, dst, dstPort));
                }
            } catch (IOException ignored) {}
        }

        void receiveLoop() {
            byte[] buf = new byte[4096];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            while (running.get() && !closed) {
                try {
                    socket.receive(resp);
                    lastActiveMs = System.currentTimeMillis();
                    byte[] replyPkt = PacketCodec.buildUdpIpv4(
                            originalDstIp, clientIp, dstPort, clientPort,
                            resp.getData(), resp.getOffset(), resp.getLength(),
                            ipIdCounter.incrementAndGet());
                    writeTun(replyPkt);
                } catch (IOException e) {
                    break;
                }
            }
            udpSessions.remove(key);
            closeQuietly();
        }

        void closeQuietly() {
            closed = true;
            socket.close();
        }
    }
}
