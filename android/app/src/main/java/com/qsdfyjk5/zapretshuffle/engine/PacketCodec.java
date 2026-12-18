package com.qsdfyjk5.zapretshuffle.engine;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Low-level IPv4 / TCP / UDP binary packet decoder and encoder with
 * RFC 1071 IPv4 header and TCP/UDP pseudo-header checksum computation.
 */
public final class PacketCodec {

    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;

    public static final int TCP_FIN = 0x01;
    public static final int TCP_SYN = 0x02;
    public static final int TCP_RST = 0x04;
    public static final int TCP_PSH = 0x08;
    public static final int TCP_ACK = 0x10;

    public static final class ParsedPacket {
        public final int version;
        public final int protocol;
        public final int ipHeaderLen;
        public final int totalLen;
        public final int srcIp;
        public final int dstIp;
        public final int srcPort;
        public final int dstPort;

        // TCP fields
        public final long seqNum;
        public final long ackNum;
        public final int tcpFlags;
        public final int tcpWindow;

        public final int payloadOffset;
        public final int payloadLen;
        public final byte[] raw;

        public ParsedPacket(
                int version,
                int protocol,
                int ipHeaderLen,
                int totalLen,
                int srcIp,
                int dstIp,
                int srcPort,
                int dstPort,
                long seqNum,
                long ackNum,
                int tcpFlags,
                int tcpWindow,
                int payloadOffset,
                int payloadLen,
                byte[] raw) {
            this.version = version;
            this.protocol = protocol;
            this.ipHeaderLen = ipHeaderLen;
            this.totalLen = totalLen;
            this.srcIp = srcIp;
            this.dstIp = dstIp;
            this.srcPort = srcPort;
            this.dstPort = dstPort;
            this.seqNum = seqNum;
            this.ackNum = ackNum;
            this.tcpFlags = tcpFlags;
            this.tcpWindow = tcpWindow;
            this.payloadOffset = payloadOffset;
            this.payloadLen = payloadLen;
            this.raw = raw;
        }

        public byte[] extractPayload() {
            byte[] out = new byte[payloadLen];
            if (payloadLen > 0) {
                System.arraycopy(raw, payloadOffset, out, 0, payloadLen);
            }
            return out;
        }
    }

    private PacketCodec() {}

    public static ParsedPacket parseIpv4(byte[] buf, int len) {
        if (buf == null || len < 20) return null;
        int version = (buf[0] >>> 4) & 0x0F;
        if (version != 4) return null;
        int ihl = (buf[0] & 0x0F) * 4;
        if (ihl < 20 || len < ihl) return null;

        int totalLen = Math.min(len, u16(buf, 2));
        if (totalLen < ihl) return null;

        int proto = buf[9] & 0xFF;
        int srcIp = u32(buf, 12);
        int dstIp = u32(buf, 16);

        if (proto == PROTO_TCP) {
            if (totalLen < ihl + 20) return null;
            int srcPort = u16(buf, ihl);
            int dstPort = u16(buf, ihl + 2);
            long seq = u32Unsigned(buf, ihl + 4);
            long ack = u32Unsigned(buf, ihl + 8);
            int dataOff = ((buf[ihl + 12] >>> 4) & 0x0F) * 4;
            if (dataOff < 20 || ihl + dataOff > totalLen) return null;
            int flags = buf[ihl + 13] & 0x3F;
            int win = u16(buf, ihl + 14);
            int payloadOff = ihl + dataOff;
            int payloadLen = totalLen - payloadOff;
            return new ParsedPacket(
                    4, PROTO_TCP, ihl, totalLen, srcIp, dstIp,
                    srcPort, dstPort, seq, ack, flags, win, payloadOff, payloadLen, buf);
        } else if (proto == PROTO_UDP) {
            if (totalLen < ihl + 8) return null;
            int srcPort = u16(buf, ihl);
            int dstPort = u16(buf, ihl + 2);
            int udpLen = u16(buf, ihl + 4);
            int payloadOff = ihl + 8;
            int payloadLen = Math.max(0, Math.min(totalLen - payloadOff, udpLen - 8));
            return new ParsedPacket(
                    4, PROTO_UDP, ihl, totalLen, srcIp, dstIp,
                    srcPort, dstPort, 0L, 0L, 0, 0, payloadOff, payloadLen, buf);
        }
        return null;
    }

    public static byte[] buildTcpIpv4(
            int srcIp, int dstIp,
            int srcPort, int dstPort,
            long seqNum, long ackNum,
            int flags, int window,
            byte[] payload, int payloadOffset, int payloadLen,
            int ipId) {
        int plen = (payload == null) ? 0 : Math.max(0, payloadLen);
        int totalLen = 20 + 20 + plen;
        byte[] pkt = new byte[totalLen];

        // IPv4 header
        pkt[0] = 0x45;
        pkt[1] = 0x00;
        putU16(pkt, 2, totalLen);
        putU16(pkt, 4, ipId & 0xFFFF);
        putU16(pkt, 6, 0x4000); // DF
        pkt[8] = 64;            // TTL
        pkt[9] = PROTO_TCP;
        putU32(pkt, 12, srcIp);
        putU32(pkt, 16, dstIp);
        putU16(pkt, 10, ipv4HeaderChecksum(pkt, 0, 20));

        // TCP header
        putU16(pkt, 20, srcPort);
        putU16(pkt, 22, dstPort);
        putU32(pkt, 24, (int) (seqNum & 0xFFFFFFFFL));
        putU32(pkt, 28, (int) (ackNum & 0xFFFFFFFFL));
        pkt[32] = 0x50; // 20 bytes
        pkt[33] = (byte) (flags & 0x3F);
        putU16(pkt, 34, window & 0xFFFF);
        // checksum at 36..37, urgent ptr at 38..39

        if (plen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, 40, plen);
        }
        putU16(pkt, 36, transportChecksum(srcIp, dstIp, PROTO_TCP, pkt, 20, 20 + plen));
        return pkt;
    }

    public static byte[] buildUdpIpv4(
            int srcIp, int dstIp,
            int srcPort, int dstPort,
            byte[] payload, int payloadOffset, int payloadLen,
            int ipId) {
        int plen = (payload == null) ? 0 : Math.max(0, payloadLen);
        int udpLen = 8 + plen;
        int totalLen = 20 + udpLen;
        byte[] pkt = new byte[totalLen];

        pkt[0] = 0x45;
        pkt[1] = 0x00;
        putU16(pkt, 2, totalLen);
        putU16(pkt, 4, ipId & 0xFFFF);
        putU16(pkt, 6, 0x0000);
        pkt[8] = 64;
        pkt[9] = PROTO_UDP;
        putU32(pkt, 12, srcIp);
        putU32(pkt, 16, dstIp);
        putU16(pkt, 10, ipv4HeaderChecksum(pkt, 0, 20));

        putU16(pkt, 20, srcPort);
        putU16(pkt, 22, dstPort);
        putU16(pkt, 24, udpLen);
        if (plen > 0) {
            System.arraycopy(payload, payloadOffset, pkt, 28, plen);
        }
        int sum = transportChecksum(srcIp, dstIp, PROTO_UDP, pkt, 20, udpLen);
        putU16(pkt, 26, sum == 0 ? 0xFFFF : sum);
        return pkt;
    }

    public static int ipv4HeaderChecksum(byte[] buf, int offset, int length) {
        long sum = 0;
        int end = offset + length;
        for (int i = offset; i < end; i += 2) {
            int word = ((buf[i] & 0xFF) << 8) | ((i + 1 < end) ? (buf[i + 1] & 0xFF) : 0);
            sum += word;
        }
        return finishChecksum(sum);
    }

    public static int transportChecksum(int srcIp, int dstIp, int proto, byte[] buf, int offset, int length) {
        long sum = 0;
        sum += (srcIp >>> 16) & 0xFFFF;
        sum += srcIp & 0xFFFF;
        sum += (dstIp >>> 16) & 0xFFFF;
        sum += dstIp & 0xFFFF;
        sum += proto & 0xFF;
        sum += length & 0xFFFF;

        int end = offset + length;
        for (int i = offset; i < end; i += 2) {
            int word = ((buf[i] & 0xFF) << 8) | ((i + 1 < end) ? (buf[i + 1] & 0xFF) : 0);
            sum += word;
        }
        return finishChecksum(sum);
    }

    private static int finishChecksum(long sum) {
        while ((sum >>> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >>> 16);
        }
        return (int) ((~sum) & 0xFFFF);
    }

    public static InetAddress intToInetAddress(int ip) throws UnknownHostException {
        byte[] b = new byte[] {
                (byte) ((ip >>> 24) & 0xFF),
                (byte) ((ip >>> 16) & 0xFF),
                (byte) ((ip >>> 8) & 0xFF),
                (byte) (ip & 0xFF)
        };
        return InetAddress.getByAddress(b);
    }

    public static String ipToString(int ip) {
        return ((ip >>> 24) & 0xFF) + "."
                + ((ip >>> 16) & 0xFF) + "."
                + ((ip >>> 8) & 0xFF) + "."
                + (ip & 0xFF);
    }

    public static int parseIpv4Address(String ip) {
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return 0;
        int res = 0;
        for (String p : parts) {
            res = (res << 8) | (Integer.parseInt(p) & 0xFF);
        }
        return res;
    }

    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static int u32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }

    private static long u32Unsigned(byte[] b, int off) {
        return u32(b, off) & 0xFFFFFFFFL;
    }

    private static void putU16(byte[] b, int off, int val) {
        b[off] = (byte) ((val >>> 8) & 0xFF);
        b[off + 1] = (byte) (val & 0xFF);
    }

    private static void putU32(byte[] b, int off, int val) {
        b[off] = (byte) ((val >>> 24) & 0xFF);
        b[off + 1] = (byte) ((val >>> 16) & 0xFF);
        b[off + 2] = (byte) ((val >>> 8) & 0xFF);
        b[off + 3] = (byte) (val & 0xFF);
    }
}
