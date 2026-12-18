package com.qsdfyjk5.zapretshuffle.engine;

import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Binary parsers for TLS ClientHello SNI, HTTP requests, and UDP protocols
 * (QUIC Initial, STUN, Discord Voice discovery).
 */
public final class TlsHttpParser {

    public static final class HostSpan {
        public final String host;
        /** Inclusive 0-based byte offset of hostname start in the full payload. */
        public final int hostStart;
        /** Exclusive 0-based byte offset of hostname end in the full payload. */
        public final int hostEnd;
        /** Start of second-level domain (SLD) within the payload. */
        public final int sldStart;
        /** Midpoint of SLD within the payload. */
        public final int midSld;

        public HostSpan(String host, int hostStart, int hostEnd) {
            this.host = host;
            this.hostStart = hostStart;
            this.hostEnd = hostEnd;

            int firstDot = host.indexOf('.');
            int lastDot = host.lastIndexOf('.');
            int relSldStart = (firstDot >= 0 && lastDot > firstDot) ? (firstDot + 1) : 0;
            int relSldEnd = (lastDot > 0) ? lastDot : host.length();
            this.sldStart = hostStart + relSldStart;
            this.midSld = hostStart + (relSldStart + relSldEnd) / 2;
        }
    }

    public static final class HttpHeaderInfo {
        public final HostSpan hostSpan;
        public final int headerNameStart;
        public final int headerNameEnd;

        public HttpHeaderInfo(HostSpan hostSpan, int headerNameStart, int headerNameEnd) {
            this.hostSpan = hostSpan;
            this.headerNameStart = headerNameStart;
            this.headerNameEnd = headerNameEnd;
        }
    }

    private static final String[] HTTP_METHODS = {
            "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
    };

    private TlsHttpParser() {}

    public static boolean isTlsClientHello(byte[] data) {
        if (data == null || data.length < 43) return false;
        // ContentType = Handshake (0x16), Legacy version = 0x03 0x00..0x04
        if ((data[0] & 0xFF) != 0x16) return false;
        if ((data[1] & 0xFF) != 0x03) return false;
        int minor = data[2] & 0xFF;
        if (minor > 0x04) return false;
        int recordLen = u16(data, 3);
        if (recordLen < 38 || 5 + recordLen > data.length) return false;
        // HandshakeType = ClientHello (0x01)
        return (data[5] & 0xFF) == 0x01;
    }

    /**
     * Walks a TLS ClientHello record to extract the exact SNI hostname and byte offsets.
     */
    public static HostSpan parseTlsSni(byte[] data) {
        if (!isTlsClientHello(data)) return null;
        int recordEnd = 5 + u16(data, 3);
        int handshakeLen = u24(data, 6);
        int hsEnd = Math.min(recordEnd, 9 + handshakeLen);

        int pos = 9; // past handshake header (4 bytes)
        if (pos + 2 + 32 + 1 > hsEnd) return null;
        pos += 2;  // client_version
        pos += 32; // random

        int sessionIdLen = data[pos++] & 0xFF;
        pos += sessionIdLen;
        if (pos + 2 > hsEnd) return null;

        int cipherSuitesLen = u16(data, pos);
        pos += 2 + cipherSuitesLen;
        if (pos + 1 > hsEnd) return null;

        int compressionLen = data[pos++] & 0xFF;
        pos += compressionLen;
        if (pos + 2 > hsEnd) return null;

        int extensionsLen = u16(data, pos);
        pos += 2;
        int extEnd = Math.min(hsEnd, pos + extensionsLen);

        while (pos + 4 <= extEnd) {
            int extType = u16(data, pos);
            int extLen = u16(data, pos + 2);
            pos += 4;
            if (pos + extLen > extEnd) break;

            if (extType == 0x0000) { // server_name extension
                int sniPos = pos;
                int sniEnd = pos + extLen;
                if (sniPos + 2 > sniEnd) return null;
                int listLen = u16(data, sniPos);
                sniPos += 2;
                int listEnd = Math.min(sniEnd, sniPos + listLen);

                while (sniPos + 3 <= listEnd) {
                    int nameType = data[sniPos] & 0xFF;
                    int nameLen = u16(data, sniPos + 1);
                    sniPos += 3;
                    if (sniPos + nameLen > listEnd) break;
                    if (nameType == 0x00 && nameLen > 0) {
                        String host = new String(data, sniPos, nameLen, StandardCharsets.US_ASCII)
                                .toLowerCase(Locale.US);
                        return new HostSpan(host, sniPos, sniPos + nameLen);
                    }
                    sniPos += nameLen;
                }
            }
            pos += extLen;
        }
        return null;
    }

    public static boolean isHttpRequest(byte[] data) {
        if (data == null || data.length < 16) return false;
        int probeLen = Math.min(data.length, 10);
        String prefix = new String(data, 0, probeLen, StandardCharsets.US_ASCII);
        for (String method : HTTP_METHODS) {
            if (prefix.startsWith(method)) return true;
        }
        return false;
    }

    public static HttpHeaderInfo parseHttpHost(byte[] data) {
        if (!isHttpRequest(data)) return null;
        String text = new String(data, StandardCharsets.ISO_8859_1);
        int headerEnd = text.indexOf("\r\n\r\n");
        if (headerEnd < 0) headerEnd = text.indexOf("\n\n");
        int limit = (headerEnd > 0) ? headerEnd : text.length();

        int lineStart = text.indexOf('\n');
        if (lineStart < 0 || lineStart >= limit) return null;
        lineStart += 1;

        while (lineStart < limit) {
            int lineEnd = text.indexOf('\n', lineStart);
            if (lineEnd < 0 || lineEnd > limit) lineEnd = limit;
            int contentEnd = (lineEnd > lineStart && text.charAt(lineEnd - 1) == '\r')
                    ? (lineEnd - 1) : lineEnd;

            int colon = text.indexOf(':', lineStart);
            if (colon > lineStart && colon < contentEnd) {
                String name = text.substring(lineStart, colon);
                if (name.equalsIgnoreCase("Host")) {
                    int valStart = colon + 1;
                    while (valStart < contentEnd && (text.charAt(valStart) == ' ' || text.charAt(valStart) == '\t')) {
                        valStart++;
                    }
                    int valEnd = contentEnd;
                    while (valEnd > valStart && (text.charAt(valEnd - 1) == ' ' || text.charAt(valEnd - 1) == '\t')) {
                        valEnd--;
                    }
                    // Strip optional :port from host for domain matching
                    int hostEnd = valEnd;
                    int portColon = text.indexOf(':', valStart);
                    if (portColon > valStart && portColon < valEnd) {
                        hostEnd = portColon;
                    }
                    if (hostEnd > valStart) {
                        String host = text.substring(valStart, hostEnd).toLowerCase(Locale.US);
                        HostSpan span = new HostSpan(host, valStart, hostEnd);
                        return new HttpHeaderInfo(span, lineStart, colon);
                    }
                }
            }
            lineStart = lineEnd + 1;
        }
        return null;
    }

    /**
     * Detects QUIC Initial (Long Header, v1 or v2), STUN Binding, or Discord Voice UDP packets.
     */
    public static String detectUdpProtocol(byte[] data, int dstPort) {
        if (data == null || data.length < 16) return "unknown";

        // QUIC Long Header: Form bit (0x80) + Fixed bit (0x40)
        int first = data[0] & 0xFF;
        if ((first & 0xC0) == 0xC0 && data.length >= 1200) {
            int ver = u32(data, 1);
            // QUIC v1 (0x00000001) or QUIC v2 (0x6b3343cf) or draft versions
            if (ver == 0x00000001 || ver == 0x6B3343CF || (ver & 0xFFFFFF00) == 0xFF000000) {
                return "quic_initial";
            }
        }

        // STUN magic cookie 0x2112A442 at bytes 4..7
        if (data.length >= 20 && u32(data, 4) == 0x2112A442) {
            return "stun";
        }

        // Discord IP discovery: 74-byte packet starting with 0x00 0x01 0x00 0x46
        if (data.length == 74 && data[0] == 0x00 && data[1] == 0x01 && data[2] == 0x00 && data[3] == 0x46) {
            return "discord_ip_discovery";
        }

        if (dstPort == 443 && (first & 0x80) != 0) {
            return "quic_initial";
        }
        if ((dstPort >= 19294 && dstPort <= 19344) || (dstPort >= 50000 && dstPort <= 50100)) {
            return "discord_voice";
        }

        return "unknown";
    }

    private static int u16(byte[] b, int off) {
        return ((b[off] & 0xFF) << 8) | (b[off + 1] & 0xFF);
    }

    private static int u24(byte[] b, int off) {
        return ((b[off] & 0xFF) << 16) | ((b[off + 1] & 0xFF) << 8) | (b[off + 2] & 0xFF);
    }

    private static int u32(byte[] b, int off) {
        return ((b[off] & 0xFF) << 24)
                | ((b[off + 1] & 0xFF) << 16)
                | ((b[off + 2] & 0xFF) << 8)
                | (b[off + 3] & 0xFF);
    }
}
